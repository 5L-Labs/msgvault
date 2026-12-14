package cmd

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zalando/go-keyring"
	"go.kenn.io/msgvault/internal/config"
	"go.kenn.io/msgvault/internal/encryption"
	"go.kenn.io/msgvault/internal/sqliteutil"
	"go.kenn.io/msgvault/internal/store"
)

func init() {
	keyring.MockInit()
}

var cfg *config.Config

func setupKeyTest(t *testing.T) (string, func()) {
	t.Helper()
	tmpDir := t.TempDir()
	origCfg := cfg
	cfg = config.NewDefaultConfig()
	cfg.HomeDir = tmpDir
	cfg.Data.DataDir = tmpDir
	return tmpDir, func() { cfg = origCfg }
}

func testCmd(t *testing.T) *cobra.Command {
	t.Helper()
	cmd := &cobra.Command{Use: "test"}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	cmd.SetContext(withInvocation(t.Context(), &invocation{cfg: cfg, logger: logger}))
	return cmd
}

func TestKeyInitAndRefuseOnExistingPlaintextDB(t *testing.T) {
	req := require.New(t)
	ast := assert.New(t)

	tmpDir, cleanup := setupKeyTest(t)
	defer cleanup()

	// Byte-zero setup: key init before msgvault.db exists succeeds.
	keyPath := filepath.Join(tmpDir, "archive.key")
	cmd := testCmd(t)
	cmd.Flags().String("provider", "keyfile", "")
	cmd.Flags().String("keyfile-path", keyPath, "")
	req.NoError(keyInitCmd.RunE(cmd, nil))
	ast.True(cfg.Encryption.Enabled)
	ast.Equal("keyfile", cfg.Encryption.Provider)
	ast.Equal(keyPath, cfg.Encryption.Keyfile.Path)

	// Duplicate init refuses overwrite.
	dup := testCmd(t)
	dup.Flags().String("provider", "keyfile", "")
	dup.Flags().String("keyfile-path", keyPath, "")
	req.ErrorContains(keyInitCmd.RunE(dup, nil), "already exists")

	// Existing plaintext msgvault.db refuses key init and directs to msgvault encrypt.
	tmpPlain, cleanupPlain := setupKeyTest(t)
	defer cleanupPlain()
	plainDB, err := sql.Open(sqliteutil.DriverName(), cfg.DatabaseDSN())
	req.NoError(err)
	_, err = plainDB.ExecContext(t.Context(), "CREATE TABLE t (id INTEGER PRIMARY KEY);")
	req.NoError(err)
	req.NoError(plainDB.Close())

	refuse := testCmd(t)
	refuse.Flags().String("provider", "keyfile", "")
	refuse.Flags().String("keyfile-path", filepath.Join(tmpPlain, "k.key"), "")
	req.ErrorContains(keyInitCmd.RunE(refuse, nil), "msgvault encrypt")
}

func TestKeyExportImportAndFingerprint(t *testing.T) {
	req := require.New(t)
	ast := assert.New(t)

	_, cleanup := setupKeyTest(t)
	defer cleanup()

	initCmd := testCmd(t)
	initCmd.Flags().String("provider", "keyring", "")
	initCmd.Flags().String("keyfile-path", "", "")
	req.NoError(keyInitCmd.RunE(initCmd, nil))

	var fpOut bytes.Buffer
	fpCmd := testCmd(t)
	fpCmd.SetOut(&fpOut)
	req.NoError(keyFingerprintCmd.RunE(fpCmd, nil))
	fp1 := strings.TrimSpace(fpOut.String())
	ast.Contains(fp1, "SHA-256:")

	var expOut bytes.Buffer
	expCmd := testCmd(t)
	expCmd.Flags().String("out", "", "")
	expCmd.Flags().Bool("stdout", true, "")
	expCmd.SetOut(&expOut)
	req.NoError(keyExportCmd.RunE(expCmd, nil))
	rawKey, err := base64.StdEncoding.DecodeString(strings.TrimSpace(expOut.String()))
	req.NoError(err)
	req.Equal(fp1, encryption.KeyFingerprint(rawKey))

	// Import from stdin into a fresh keyfile provider.
	tmpDir2, cleanup2 := setupKeyTest(t)
	defer cleanup2()
	keyPath2 := filepath.Join(tmpDir2, "imported.key")
	impCmd := testCmd(t)
	impCmd.Flags().String("from", "", "")
	impCmd.Flags().Bool("stdin", true, "")
	impCmd.Flags().String("provider", "keyfile", "")
	impCmd.Flags().String("keyfile-path", keyPath2, "")
	impCmd.SetIn(strings.NewReader(expOut.String() + "\n"))
	req.NoError(keyImportCmd.RunE(impCmd, nil))

	fpOut.Reset()
	fpCmd2 := testCmd(t)
	fpCmd2.SetOut(&fpOut)
	req.NoError(keyFingerprintCmd.RunE(fpCmd2, nil))
	ast.Equal(fp1, strings.TrimSpace(fpOut.String()))
}

func TestEncryptRotateAndDecrypt_LockstepMainAndVectorsDB(t *testing.T) {
	req := require.New(t)
	ast := assert.New(t)

	tmpDir, cleanup := setupKeyTest(t)
	defer cleanup()

	st, err := store.OpenContext(t.Context(), cfg.DatabaseDSN())
	req.NoError(err)
	req.NoError(st.InitSchemaContext(t.Context()))
	_, err = st.GetOrCreateSourceContext(t.Context(), "gmail", "lockstep@example.com")
	req.NoError(err)
	req.NoError(st.Close())

	vecPath := filepath.Join(tmpDir, "vectors.db")
	vecDB, err := sql.Open(sqliteutil.DriverName(), vecPath)
	req.NoError(err)
	_, err = vecDB.ExecContext(t.Context(), "CREATE TABLE vec_meta (id INTEGER PRIMARY KEY, name TEXT); INSERT INTO vec_meta VALUES (1, 'ok');")
	req.NoError(err)
	req.NoError(vecDB.Close())

	keyPath := filepath.Join(tmpDir, "lockstep.key")
	enc := testCmd(t)
	enc.Flags().String("provider", "keyfile", "")
	enc.Flags().String("keyfile-path", keyPath, "")
	req.NoError(encryptCmd.RunE(enc, nil))

	for _, p := range []string{cfg.DatabaseDSN(), vecPath} {
		raw, readErr := os.ReadFile(p)
		req.NoError(readErr)
		req.GreaterOrEqual(len(raw), 16)
		ast.NotEqual("SQLite format 3\x00", string(raw[:16]), filepath.Base(p))
	}

	keyBefore, err := os.ReadFile(keyPath)
	req.NoError(err)
	req.NoError(rotateKeyCmd.RunE(testCmd(t), nil))
	keyAfter, err := os.ReadFile(keyPath)
	req.NoError(err)
	ast.NotEqual(string(keyBefore), string(keyAfter))

	installEncryptionKeyResolver(cfg)
	reopened, err := store.OpenReadOnlyContext(t.Context(), cfg.DatabaseDSN())
	req.NoError(err)
	req.NoError(reopened.Close())
	sqliteutil.SetEncryptionKeyResolver(nil)

	req.NoError(decryptCmd.RunE(testCmd(t), nil))
	for _, p := range []string{cfg.DatabaseDSN(), vecPath} {
		raw, readErr := os.ReadFile(p)
		req.NoError(readErr)
		req.GreaterOrEqual(len(raw), 16)
		ast.Equal("SQLite format 3\x00", string(raw[:16]), filepath.Base(p))
	}
}

func TestEncrypt_RefusesWhenWriteLockHeld(t *testing.T) {
	req := require.New(t)
	tmpDir, cleanup := setupKeyTest(t)
	defer cleanup()

	lock, err := tryAcquireWriteOwnerLock(tmpDir)
	req.NoError(err)
	defer func() { _ = lock.Close() }()

	enc := testCmd(t)
	enc.Flags().String("provider", "keyfile", "")
	enc.Flags().String("keyfile-path", filepath.Join(tmpDir, "key"), "")
	req.ErrorContains(encryptCmd.RunE(enc, nil), "owned by another msgvault process")
}

func TestRebuildCacheAfterWrite_SkipsEncryptedArchive(t *testing.T) {
	req := require.New(t)
	ast := assert.New(t)

	tmpDir, cleanup := setupKeyTest(t)
	defer cleanup()

	keyPath := filepath.Join(tmpDir, "enc.key")
	initCmd := testCmd(t)
	initCmd.Flags().String("provider", "keyfile", "")
	initCmd.Flags().String("keyfile-path", keyPath, "")
	req.NoError(keyInitCmd.RunE(initCmd, nil))

	installEncryptionKeyResolver(cfg)
	t.Cleanup(func() { sqliteutil.SetEncryptionKeyResolver(nil) })

	st, err := store.OpenContext(t.Context(), cfg.DatabaseDSN())
	req.NoError(err)
	req.NoError(st.InitSchemaContext(t.Context()))
	req.NoError(st.Close())

	cmd := testCmd(t)
	req.NoError(rebuildCacheAfterWrite(cmd.Context(), cfg.DatabaseDSN(), invocationFromCommand(cmd)))
	ast.NoDirExists(cfg.AnalyticsDir())
}
