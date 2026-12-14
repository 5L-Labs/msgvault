package encryption_test

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zalando/go-keyring"

	"go.kenn.io/msgvault/internal/config"
	"go.kenn.io/msgvault/internal/encryption"
)

func TestGenerateValidateAndFingerprint(t *testing.T) {
	req := require.New(t)
	ast := assert.New(t)

	k1, err := encryption.GenerateKey()
	req.NoError(err)
	req.Len(k1, encryption.KeySize)
	req.NoError(encryption.ValidateKey(k1))

	k2, err := encryption.GenerateKey()
	req.NoError(err)
	ast.NotEqual(k1, k2)
	ast.Equal(encryption.KeyFingerprint(k1), encryption.KeyFingerprint(k1))
	ast.NotEqual(encryption.KeyFingerprint(k1), encryption.KeyFingerprint(k2))
	ast.Equal("no key", encryption.KeyFingerprint(nil))
	ast.Error(encryption.ValidateKey(make([]byte, 16)))
}

func TestNewProviderValidation(t *testing.T) {
	_, err := encryption.NewProvider(config.EncryptionConfig{Provider: "keyfile"}, "/tmp/db")
	require.Error(t, err)

	_, err = encryption.NewProvider(config.EncryptionConfig{Provider: "exec"}, "/tmp/db")
	require.Error(t, err)

	_, err = encryption.NewProvider(config.EncryptionConfig{Provider: "vault"}, "/tmp/db")
	require.Error(t, err)
}

func TestKeyfileProvider(t *testing.T) {
	req := require.New(t)
	key, err := encryption.GenerateKey()
	req.NoError(err)

	path := filepath.Join(t.TempDir(), "archive.key")
	p, err := encryption.NewProvider(config.EncryptionConfig{
		Provider: "keyfile",
		Keyfile:  config.KeyfileConfig{Path: path},
	}, "/tmp/db")
	req.NoError(err)

	_, err = p.GetKey(t.Context())
	req.ErrorIs(err, encryption.ErrKeyNotFound)

	req.NoError(os.WriteFile(path, []byte("  "+base64.StdEncoding.EncodeToString(key)+"\n"), 0o600))
	got, err := p.GetKey(t.Context())
	req.NoError(err)
	assert.Equal(t, key, got)
}

func TestEnvProvider(t *testing.T) {
	req := require.New(t)
	key, err := encryption.GenerateKey()
	req.NoError(err)

	p, err := encryption.NewProvider(config.EncryptionConfig{Provider: "env"}, "/tmp/db")
	req.NoError(err)

	t.Setenv(encryption.EnvVarName, base64.StdEncoding.EncodeToString(key))
	got, err := p.GetKey(t.Context())
	req.NoError(err)
	assert.Equal(t, key, got)
}

func TestExecProvider(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX echo command")
	}
	req := require.New(t)
	key, err := encryption.GenerateKey()
	req.NoError(err)

	p, err := encryption.NewProvider(config.EncryptionConfig{
		Provider: "exec",
		Exec:     config.ExecConfig{Command: "echo " + base64.StdEncoding.EncodeToString(key)},
	}, "/tmp/db")
	req.NoError(err)

	got, err := p.GetKey(t.Context())
	req.NoError(err)
	assert.Equal(t, key, got)
}

func TestKeyringProvider(t *testing.T) {
	keyring.MockInit()
	req := require.New(t)

	p := encryption.NewKeyringProvider("/tmp/msgvault.db")
	_, err := p.GetKey(t.Context())
	req.ErrorIs(err, encryption.ErrKeyNotFound)

	key, err := encryption.GenerateKey()
	req.NoError(err)
	req.NoError(p.SetKey(key))

	got, err := p.GetKey(t.Context())
	req.NoError(err)
	assert.Equal(t, key, got)
}
