// Package encryption: SQLCipher-compatible SQLite open helper for use by
// commands that need a raw *sql.DB (e.g. build-cache, encrypt, rotate).
package encryption

import (
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	_ "github.com/mattn/go-sqlite3"
)

// OpenSQLCipherDB opens a *sql.DB at dbPath using sqlite3mc with SQLCipher
// v4-compatible encryption. The 32-byte key is supplied via DSN as a SQLite
// blob literal (`x'<hex>'`); SQLCipher recognises that pattern as a request
// to use the bytes directly without PBKDF2 — the same wire format the
// previous mutecomm/go-sqlcipher driver produced, so existing on-disk
// databases stay readable.
//
// All cipher params are in the DSN so they apply BEFORE the driver's
// implicit busy_timeout PRAGMA, which would otherwise error on an already-
// encrypted file before the key is set.
//
// extraParams is appended after the cipher params and may be empty. It must
// start with '&' if non-empty (e.g. "&mode=ro").
func OpenSQLCipherDB(dbPath string, key []byte, extraParams string) (*sql.DB, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("encryption key must be 32 bytes, got %d", len(key))
	}

	hexKey := hex.EncodeToString(key)
	dsn := dbPath + "?_journal_mode=WAL&_busy_timeout=5000&_cipher=sqlcipher" +
		"&_legacy=4&_key=x'" + hexKey + "'" + extraParams

	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, fmt.Errorf("open encrypted sqlite: %w", err)
	}

	skipVerify := false
	if dbPath != ":memory:" && !strings.Contains(dbPath, ":memory:") {
		if info, statErr := os.Stat(dbPath); statErr != nil || info.Size() == 0 {
			skipVerify = true
		}
	}
	if !skipVerify {
		if _, err := db.Exec("SELECT count(*) FROM sqlite_master"); err != nil {
			_ = db.Close()
			if strings.Contains(err.Error(), "not a database") {
				return nil, fmt.Errorf("wrong encryption key or database is not encrypted")
			}
			return nil, fmt.Errorf("verify encryption key: %w", err)
		}
	}
	return db, nil
}

// SQLCipherDSNParams is retained for any external caller that previously
// concatenated cipher params from this package. It now returns "" because
// callers should use OpenSQLCipherDB instead.
func SQLCipherDSNParams() string { return "" }
