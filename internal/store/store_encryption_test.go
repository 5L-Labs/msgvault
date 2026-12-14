package store_test

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.kenn.io/msgvault/internal/encryption"
	"go.kenn.io/msgvault/internal/sqliteutil"
	"go.kenn.io/msgvault/internal/store"
)

func useTestKey(t *testing.T, key []byte) {
	t.Helper()
	sqliteutil.SetEncryptionKeyResolver(func(context.Context) ([]byte, error) {
		return key, nil
	})
	t.Cleanup(func() { sqliteutil.SetEncryptionKeyResolver(nil) })
}

func TestOpenEncryptedLifecycleAndKeyEnforcement(t *testing.T) {
	req := require.New(t)
	ast := assert.New(t)

	key1, err := encryption.GenerateKey()
	req.NoError(err)
	key2, err := encryption.GenerateKey()
	req.NoError(err)

	dbPath := filepath.Join(t.TempDir(), "msgvault.db")
	useTestKey(t, key1)

	st, err := store.OpenContext(t.Context(), dbPath)
	req.NoError(err)
	req.NoError(st.InitSchemaContext(t.Context()))

	// Encrypted connections apply the bounded 16 MiB decrypted page cache.
	var cacheSize int64
	req.NoError(st.DB().QueryRowContext(t.Context(), "PRAGMA cache_size;").Scan(&cacheSize))
	ast.Equal(int64(-16384), cacheSize)

	src, err := st.GetOrCreateSourceContext(t.Context(), "gmail", "roundtrip@example.com")
	req.NoError(err)
	ast.NotZero(src.ID)
	req.NoError(st.Close())

	// Raw file on disk must not expose plaintext SQLite magic.
	raw, err := os.ReadFile(dbPath)
	req.NoError(err)
	req.GreaterOrEqual(len(raw), 16)
	ast.NotEqual("SQLite format 3\x00", string(raw[:16]))

	// Reopen read-only with correct key succeeds.
	ro, err := store.OpenReadOnlyContext(t.Context(), dbPath)
	req.NoError(err)
	stats, err := ro.GetStatsContext(t.Context())
	req.NoError(err)
	ast.Equal(int64(1), stats.SourceCount)
	req.NoError(ro.Close())

	// Wrong key fails with clear error.
	sqliteutil.SetEncryptionKeyResolver(func(context.Context) ([]byte, error) { return key2, nil })
	_, err = store.OpenContext(t.Context(), dbPath)
	req.ErrorContains(err, "wrong encryption key")

	// Invalid key length fails cleanly.
	sqliteutil.SetEncryptionKeyResolver(func(context.Context) ([]byte, error) { return []byte("short"), nil })
	_, err = store.OpenContext(t.Context(), dbPath)
	req.ErrorContains(err, "32 bytes")

	// Missing key fails cleanly.
	sqliteutil.SetEncryptionKeyResolver(nil)
	_, err = store.OpenContext(t.Context(), dbPath)
	req.Error(err)
}

func TestSQLCipherDriverLinked(t *testing.T) {
	req := require.New(t)
	ast := assert.New(t)

	db, err := sql.Open(sqliteutil.DriverName(), ":memory:")
	req.NoError(err)
	defer func() { _ = db.Close() }()

	var cipherName string
	if err := db.QueryRowContext(t.Context(), "PRAGMA cipher = sqlcipher;").Scan(&cipherName); err != nil {
		req.ErrorIs(err, sql.ErrNoRows)
	}
	var readBack string
	req.NoError(db.QueryRowContext(t.Context(), "PRAGMA cipher;").Scan(&readBack))
	ast.Equal("sqlcipher", readBack, "go.mod must link the sqlite3mc driver with SQLCipher support")
}

func TestCreateSubset_Encrypted(t *testing.T) {
	req := require.New(t)
	ast := assert.New(t)

	useTestKey(t, bytes.Repeat([]byte{0x33}, 32))

	srcPath := filepath.Join(t.TempDir(), "src.db")
	st, err := store.OpenContext(t.Context(), srcPath)
	req.NoError(err)
	req.NoError(st.InitSchemaContext(t.Context()))

	src, err := st.GetOrCreateSourceContext(t.Context(), "gmail", "subset@example.com")
	req.NoError(err)
	convID, err := st.EnsureConversation(t.Context(), src.ID, "c1", "Encrypted Thread")
	req.NoError(err)
	_, err = st.UpsertMessageContext(t.Context(), &store.Message{
		ConversationID:  convID,
		SourceID:        src.ID,
		SourceMessageID: "m1",
		MessageType:     "email",
		Subject:         sql.NullString{String: "Secret Subject", Valid: true},
	})
	req.NoError(err)
	req.NoError(st.Close())

	dstDir := filepath.Join(t.TempDir(), "subset")
	res, err := store.CopySubsetWithOptions(t.Context(), srcPath, dstDir, 10, store.CopySubsetOptions{})
	req.NoError(err)
	ast.Equal(int64(1), res.Messages)

	dstPath := filepath.Join(dstDir, "msgvault.db")
	subStore, err := store.OpenReadOnlyContext(t.Context(), dstPath)
	req.NoError(err)
	stats, err := subStore.GetStatsContext(t.Context())
	req.NoError(err)
	ast.Equal(int64(1), stats.MessageCount)
	req.NoError(subStore.Close())

	sqliteutil.SetEncryptionKeyResolver(nil)
	_, err = store.OpenReadOnlyContext(t.Context(), dstPath)
	req.Error(err)
}
