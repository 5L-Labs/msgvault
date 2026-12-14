package encryption

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/zalando/go-keyring"
)

const keyringService = "msgvault"

// KeyringProvider stores and retrieves encryption keys from the OS keychain
// (macOS Keychain, GNOME Keyring, Windows Credential Manager).
type KeyringProvider struct {
	dbPath string
}

// NewKeyringProvider returns a provider that uses the OS keychain, scoped to dbPath.
func NewKeyringProvider(dbPath string) *KeyringProvider {
	return &KeyringProvider{dbPath: dbPath}
}

// GetKey retrieves the encryption key from the OS keychain.
func (p *KeyringProvider) GetKey(context.Context) ([]byte, error) {
	encoded, err := keyring.Get(keyringService, p.dbPath)
	if err != nil {
		if errors.Is(err, keyring.ErrNotFound) {
			return nil, fmt.Errorf("%w for %q: %v", ErrKeyNotFound, p.dbPath, err)
		}
		return nil, fmt.Errorf("reading key from OS keyring: %w", err)
	}
	return decodeBase64Key(encoded, "key from OS keyring")
}

// SetKey stores an encryption key in the OS keychain.
func (p *KeyringProvider) SetKey(key []byte) error {
	if err := ValidateKey(key); err != nil {
		return err
	}
	if err := keyring.Set(keyringService, p.dbPath, base64.StdEncoding.EncodeToString(key)); err != nil {
		return fmt.Errorf("storing key in OS keyring: %w", err)
	}
	return nil
}
