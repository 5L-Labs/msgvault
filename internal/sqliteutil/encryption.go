package sqliteutil

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
)

// EncryptedPageCacheParams raises each encrypted SQLite connection's decrypted
// B-tree page cache from SQLite's 2 MiB default (-2000 KiB) to a bounded
// 16 MiB (-16384 KiB). Encrypted archives disable the DuckDB/Parquet cache
// (engine = "sql") and OS page cache holds ciphertext, so 16 MiB avoids page
// re-decryption thrashing while bounding Store's 4-connection pool to ~64 MiB.
const EncryptedPageCacheParams = "&_cache_size=-16384"

var (
	processKeyMu       sync.RWMutex
	processKeyResolver func(context.Context) ([]byte, error)
)

// SetEncryptionKeyResolver installs a process-wide resolver returning the
// 32-byte SQLCipher key for local SQLite databases. Passing nil clears it.
func SetEncryptionKeyResolver(fn func(context.Context) ([]byte, error)) {
	processKeyMu.Lock()
	defer processKeyMu.Unlock()
	processKeyResolver = fn
}

// EncryptionConfigured reports whether a process-wide SQLCipher key resolver
// is installed.
func EncryptionConfigured() bool {
	processKeyMu.RLock()
	defer processKeyMu.RUnlock()
	return processKeyResolver != nil
}

// ProcessEncryptionKey resolves the active 32-byte SQLCipher key, or returns
// (nil, nil) when encryption is not configured.
func ProcessEncryptionKey(ctx context.Context) ([]byte, error) {
	processKeyMu.RLock()
	fn := processKeyResolver
	processKeyMu.RUnlock()
	if fn == nil {
		return nil, nil
	}
	key, err := fn(ctx)
	if err != nil {
		return nil, fmt.Errorf("retrieving encryption key: %w", err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("encryption key must be 32 bytes, got %d", len(key))
	}
	return key, nil
}

// EncryptedDSNParams returns the sqlite3mc DSN query parameters that enable
// SQLCipher v4 mode with a raw 32-byte blob-literal key (no PBKDF2).
//
// SECURITY: the returned string contains the hex key; never log or surface it.
func EncryptedDSNParams(key []byte) string {
	return "&_cipher=sqlcipher&_legacy=4&_key=x'" + hex.EncodeToString(key) + "'"
}

// BlobKeyLiteral formats a 32-byte key as SQLCipher's raw blob key literal
// ("x'<64-hex>'"), suitable for PRAGMA key/rekey or ATTACH ... KEY.
//
// SECURITY: the returned string contains the hex key; never log or surface it.
func BlobKeyLiteral(key []byte) string {
	return "x'" + hex.EncodeToString(key) + "'"
}

// AppendDSNParams appends query parameters (with or without leading '?' or '&')
// onto a SQLite DSN or file URI.
func AppendDSNParams(dsn, params string) string {
	if params == "" {
		return dsn
	}
	trimmed := strings.TrimLeft(params, "?&")
	if trimmed == "" {
		return dsn
	}
	if strings.Contains(dsn, "?") {
		return dsn + "&" + trimmed
	}
	return dsn + "?" + trimmed
}

// PrepareDSN resolves any configured SQLCipher key and, when active, appends
// EncryptedPageCacheParams and EncryptedDSNParams onto dsn. Unencrypted DSNs
// are returned unchanged.
//
// SECURITY: when encrypted is true, prepared contains the hex key; never log it.
func PrepareDSN(ctx context.Context, dsn string) (prepared string, encrypted bool, err error) {
	key, err := ProcessEncryptionKey(ctx)
	if err != nil {
		return "", false, err
	}
	if key == nil {
		return dsn, false, nil
	}
	return AppendDSNParams(dsn, EncryptedPageCacheParams+EncryptedDSNParams(key)), true, nil
}

// NormalizeOpenError translates go-sqlite3's "file is not a database" open/ping
// failure on encrypted connections into a clear user-facing key mismatch error.
func NormalizeOpenError(encrypted bool, err error) error {
	if encrypted && err != nil && strings.Contains(err.Error(), "not a database") {
		return errors.New("wrong encryption key or database is not encrypted")
	}
	return nil
}

// VerifyEncryptionKey probes sqlite_master when filesystemPath already exists
// and is non-empty, returning a clear error when the key is wrong or the file
// is unencrypted.
func VerifyEncryptionKey(ctx context.Context, db *sql.DB, filesystemPath string) error {
	if filesystemPath != "" && filesystemPath != ":memory:" && !strings.Contains(filesystemPath, ":memory:") {
		info, err := os.Stat(filesystemPath)
		if err != nil || info.Size() == 0 {
			return nil
		}
	}
	if _, err := db.ExecContext(ctx, "SELECT count(*) FROM sqlite_master"); err != nil {
		if mismatch := NormalizeOpenError(true, err); mismatch != nil {
			return mismatch
		}
		return fmt.Errorf("verify encryption key: %w", err)
	}
	return nil
}

// AttachDatabase executes ATTACH DATABASE for path under alias ("src" or "vec"),
// supplying the process SQLCipher key when encryption is configured.
func AttachDatabase(ctx context.Context, db *sql.DB, path, alias string) error {
	for i := 0; i < len(alias); i++ {
		c := alias[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (i > 0 && c >= '0' && c <= '9') || c == '_') {
			return fmt.Errorf("invalid ATTACH alias %q", alias)
		}
	}
	key, err := ProcessEncryptionKey(ctx)
	if err != nil {
		return err
	}
	if key != nil {
		_, err = db.ExecContext(ctx, "ATTACH DATABASE ? AS "+alias+" KEY ?", path, BlobKeyLiteral(key))
	} else {
		_, err = db.ExecContext(ctx, "ATTACH DATABASE ? AS "+alias, path)
	}
	return err
}
