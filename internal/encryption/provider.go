// Package encryption provides SQLCipher encryption key management for msgvault.
package encryption

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"go.kenn.io/msgvault/internal/config"
)

// ErrKeyNotFound is returned when a KeyProvider cannot find the encryption key.
var ErrKeyNotFound = errors.New("encryption key not found")

const (
	// KeySize is the required key length in bytes (256 bits).
	KeySize = 32
	// EnvVarName is the environment variable read by the "env" provider.
	EnvVarName = "MSGVAULT_ENCRYPTION_KEY"
)

// KeyProvider obtains the 32-byte archive encryption key.
type KeyProvider interface {
	GetKey(ctx context.Context) ([]byte, error)
}

// ValidateKey checks that key is exactly KeySize bytes.
func ValidateKey(key []byte) error {
	if len(key) != KeySize {
		return fmt.Errorf("invalid key size: got %d bytes, want %d", len(key), KeySize)
	}
	return nil
}

// GenerateKey generates a random 256-bit encryption key.
func GenerateKey() ([]byte, error) {
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generating random key: %w", err)
	}
	return key, nil
}

// KeyFingerprint returns a short SHA-256 fingerprint of key for display.
func KeyFingerprint(key []byte) string {
	if len(key) == 0 {
		return "no key"
	}
	h := sha256.Sum256(key)
	return fmt.Sprintf("SHA-256: %x", h[:8])
}

// NewProvider creates a KeyProvider from the encryption configuration.
// dbPath scopes keys stored in the OS keyring.
func NewProvider(cfg config.EncryptionConfig, dbPath string) (KeyProvider, error) {
	switch cfg.Provider {
	case "keyring", "":
		return NewKeyringProvider(dbPath), nil
	case "keyfile":
		if cfg.Keyfile.Path == "" {
			return nil, fmt.Errorf("encryption provider %q requires [encryption.keyfile] path", cfg.Provider)
		}
		return &keyfileProvider{path: cfg.Keyfile.Path}, nil
	case "env":
		return &envProvider{}, nil
	case "exec":
		if cfg.Exec.Command == "" {
			return nil, fmt.Errorf("encryption provider %q requires [encryption.exec] command", cfg.Provider)
		}
		return &execProvider{command: cfg.Exec.Command}, nil
	default:
		return nil, fmt.Errorf("unknown encryption provider %q", cfg.Provider)
	}
}

func decodeBase64Key(raw, source string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("decoding %s: %w", source, err)
	}
	if err := ValidateKey(key); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	return key, nil
}

type keyfileProvider struct{ path string }

func (p *keyfileProvider) GetKey(context.Context) ([]byte, error) {
	data, err := os.ReadFile(p.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %v", ErrKeyNotFound, err)
		}
		return nil, fmt.Errorf("reading key file %q: %w", p.path, err)
	}
	return decodeBase64Key(string(data), fmt.Sprintf("key file %q", p.path))
}

type envProvider struct{}

func (p *envProvider) GetKey(context.Context) ([]byte, error) {
	raw, ok := os.LookupEnv(EnvVarName)
	if !ok {
		return nil, fmt.Errorf("environment variable %q is not set", EnvVarName)
	}
	return decodeBase64Key(raw, fmt.Sprintf("env %q", EnvVarName))
}

type execProvider struct{ command string }

func (p *execProvider) GetKey(ctx context.Context) ([]byte, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
	}
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		// #nosec G204 -- user-configured [encryption.exec] command in local config.toml.
		cmd = exec.CommandContext(ctx, "cmd", "/c", p.command)
	} else {
		// #nosec G204 -- user-configured [encryption.exec] command in local config.toml.
		cmd = exec.CommandContext(ctx, "sh", "-c", p.command)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("running key command %q: %w (stderr: %s)", p.command, err, strings.TrimSpace(stderr.String()))
	}
	return decodeBase64Key(stdout.String(), fmt.Sprintf("key command %q", p.command))
}
