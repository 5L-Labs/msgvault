package cmd

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"

	_ "github.com/mattn/go-sqlite3"
	"github.com/spf13/cobra"
	"github.com/wesm/msgvault/internal/encryption"
	"github.com/wesm/msgvault/internal/fileutil"
)

var encryptCmd = &cobra.Command{
	Use:   "encrypt",
	Short: "Encrypt existing database",
	Long: `Encrypt the existing SQLite database at rest using SQLCipher.

If no encryption key exists, it generates one and stores it using the configured
provider (default: OS keyring).`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := MustBeLocal("encrypt"); err != nil {
			return err
		}

		dbPath := cfg.DatabaseDSN()

		// Get or generate encryption key
		var key []byte
		provider := cfg.Encryption.Provider
		if provider == "" {
			provider = "keyring"
		}

		switch provider {
		case "keyring":
			p := encryption.NewKeyringProvider(dbPath)
			var err error
			key, err = p.GetKey(context.Background())
			if err != nil {
				if errors.Is(err, encryption.ErrKeyNotFound) {
					// No existing key — generate one
					key, err = encryption.GenerateKey()
					if err != nil {
						return fmt.Errorf("generating key: %w", err)
					}
					if err := p.SetKey(key); err != nil {
						return fmt.Errorf("storing key: %w", err)
					}
					fmt.Printf("🔑 Generated new encryption key (stored in OS keyring)\n")
				} else {
					return fmt.Errorf("retrieving key from keyring: %w", err)
				}
			}
		case "keyfile":
			p, err := encryption.NewProvider(cfg.Encryption, dbPath)
			if err != nil {
				return fmt.Errorf("creating key provider: %w", err)
			}
			key, err = p.GetKey(cmd.Context())
			if err != nil {
				if errors.Is(err, encryption.ErrKeyNotFound) {
					// No existing key — generate one
					key, err = encryption.GenerateKey()
					if err != nil {
						return fmt.Errorf("generating key: %w", err)
					}
					// Store key in file
					path := cfg.Encryption.Keyfile.Path
					encoded := base64.StdEncoding.EncodeToString(key)
					if err := os.WriteFile(path, []byte(encoded+"\n"), 0600); err != nil {
						return fmt.Errorf("storing key in file: %w", err)
					}
					fmt.Printf("🔑 Generated new encryption key (stored in %s)\n", path)
				} else {
					return fmt.Errorf("retrieving key from file: %w", err)
				}
			}
		default:
			p, err := encryption.NewProvider(cfg.Encryption, dbPath)
			if err != nil {
				return fmt.Errorf("creating key provider: %w", err)
			}
			key, err = p.GetKey(cmd.Context())
			if err != nil {
				return fmt.Errorf("retrieving key: %w", err)
			}
		}

		// Encrypt SQLite database with SQLCipher
		if _, err := os.Stat(dbPath); err == nil {
			fmt.Println("Encrypting database with SQLCipher...")
			if err := encryptDatabase(dbPath, key); err != nil {
				return fmt.Errorf("encrypting database: %w", err)
			}
			fmt.Println("  Database encrypted successfully")
		}

		// Update config
		cfg.Encryption.Enabled = true
		if cfg.Encryption.Provider == "" {
			cfg.Encryption.Provider = provider
		}
		if err := cfg.Save(); err != nil {
			return fmt.Errorf("saving config: %w", err)
		}

		fmt.Printf("✅ Encryption enabled for database\n")
		fmt.Printf("   Fingerprint: %s\n", encryption.KeyFingerprint(key))
		fmt.Printf("\n⚠️  Back up your key: msgvault key export --out ~/msgvault-key-backup.txt\n")

		return nil
	},
}

var decryptCmd = &cobra.Command{
	Use:   "decrypt",
	Short: "Decrypt database for export or migration",
	Long: `Decrypt the SQLite database that was encrypted by msgvault.

This command reverses the encryption applied by 'msgvault encrypt', restoring
the SQLite database to its original unencrypted state.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := MustBeLocal("decrypt"); err != nil {
			return err
		}

		if !cfg.Encryption.Enabled {
			return fmt.Errorf("encryption is not enabled")
		}

		provider, err := encryption.NewProvider(cfg.Encryption, cfg.DatabaseDSN())
		if err != nil {
			return fmt.Errorf("creating key provider: %w", err)
		}

		key, err := provider.GetKey(cmd.Context())
		if err != nil {
			return fmt.Errorf("retrieving key: %w", err)
		}

		// Decrypt SQLite database
		dbPath := cfg.DatabaseDSN()
		if _, err := os.Stat(dbPath); err == nil {
			fmt.Println("Decrypting database...")
			if err := decryptDatabase(dbPath, key); err != nil {
				return fmt.Errorf("decrypting database: %w", err)
			}
			fmt.Println("  Database decrypted successfully")
		}

		// Update config
		cfg.Encryption.Enabled = false
		if err := cfg.Save(); err != nil {
			return fmt.Errorf("saving config: %w", err)
		}

		fmt.Printf("✅ Database decrypted\n")
		return nil
	},
}

// encryptDatabase encrypts a plaintext SQLite database into a SQLCipher v4
// file. To preserve atomicity, the original is copied to a temp sibling
// (dbPath + ".encrypted"), the cipher is applied to the copy via PRAGMA
// hexrekey, and the result is atomically swapped into place. If anything
// fails before the swap, the temp file is removed and the original is left
// untouched.
func encryptDatabase(dbPath string, key []byte) error {
	tmpPath := dbPath + ".encrypted"

	// Clean up any leftover temp from a previous failed run.
	_ = os.Remove(tmpPath)
	_ = os.Remove(tmpPath + "-wal")
	_ = os.Remove(tmpPath + "-shm")

	if err := copyFile(dbPath, tmpPath); err != nil {
		return fmt.Errorf("copy database to temp: %w", err)
	}

	if err := rekeyToEncrypted(tmpPath, key); err != nil {
		_ = os.Remove(tmpPath)
		_ = os.Remove(tmpPath + "-wal")
		_ = os.Remove(tmpPath + "-shm")
		return err
	}

	// Atomic swap: only after this point is the original replaced.
	_ = os.Remove(dbPath + "-wal")
	_ = os.Remove(dbPath + "-shm")
	if err := fileutil.AtomicRename(tmpPath, dbPath); err != nil {
		return fmt.Errorf("swap encrypted db into place: %w "+
			"(your encrypted database is at %s)", err, tmpPath)
	}
	return nil
}

// decryptDatabase decrypts a SQLCipher-encrypted SQLite database. Same
// safety pattern as encryptDatabase: copy → rekey-to-empty → atomic swap.
// The original encrypted file is preserved if any step fails.
func decryptDatabase(dbPath string, key []byte) error {
	tmpPath := dbPath + ".decrypted"

	_ = os.Remove(tmpPath)
	_ = os.Remove(tmpPath + "-wal")
	_ = os.Remove(tmpPath + "-shm")

	if err := copyFile(dbPath, tmpPath); err != nil {
		return fmt.Errorf("copy database to temp: %w", err)
	}

	if err := rekeyToPlaintext(tmpPath, key); err != nil {
		_ = os.Remove(tmpPath)
		_ = os.Remove(tmpPath + "-wal")
		_ = os.Remove(tmpPath + "-shm")
		return err
	}

	_ = os.Remove(dbPath + "-wal")
	_ = os.Remove(dbPath + "-shm")
	if err := fileutil.AtomicRename(tmpPath, dbPath); err != nil {
		return fmt.Errorf("swap decrypted db into place: %w "+
			"(your decrypted database is at %s)", err, tmpPath)
	}
	return nil
}

// rekeyToEncrypted opens an unencrypted SQLite file and applies SQLCipher
// v4 encryption via PRAGMA rekey. SQLCipher rejects rekey under WAL
// journal mode, so the file is opened in DELETE mode (which also drains
// any leftover WAL from the source). The cipher params (cipher, legacy,
// kdf_iter=0) match OpenEncrypted exactly so the resulting file is
// readable by the same DSN that OpenEncrypted constructs. The file is
// rewritten in place; the caller handles the copy/swap that gives atomic
// semantics.
func rekeyToEncrypted(path string, key []byte) error {
	db, err := sql.Open("sqlite3", path+"?_journal_mode=DELETE&_busy_timeout=5000")
	if err != nil {
		return fmt.Errorf("open unencrypted db: %w", err)
	}
	db.SetMaxOpenConns(1)
	defer db.Close()

	if err := db.Ping(); err != nil {
		return fmt.Errorf("cannot read database (already encrypted?): %w", err)
	}
	if _, err := db.Exec("PRAGMA cipher = sqlcipher;"); err != nil {
		return fmt.Errorf("set cipher: %w", err)
	}
	if _, err := db.Exec("PRAGMA legacy = 4;"); err != nil {
		return fmt.Errorf("set legacy: %w", err)
	}
	// kdf_iter=0 must be set BEFORE rekey so the hex-string key is used
	// directly without PBKDF2. This matches the open path, which sets
	// kdf_iter=0 in the DSN before _key.
	if _, err := db.Exec("PRAGMA kdf_iter = 0;"); err != nil {
		return fmt.Errorf("set kdf_iter: %w", err)
	}
	hexKey := hex.EncodeToString(key)
	if _, err := db.Exec(fmt.Sprintf(`PRAGMA rekey = "%s";`, hexKey)); err != nil {
		return fmt.Errorf("apply rekey to encrypt: %w", err)
	}
	return nil
}

// rekeyToPlaintext opens a SQLCipher-encrypted SQLite file and strips the
// cipher via PRAGMA rekey with an empty value. SQLCipher rejects rekey in
// WAL mode, so the file is opened in DELETE mode. The file is rewritten
// in place; the caller handles the copy/swap.
func rekeyToPlaintext(path string, key []byte) error {
	hexKey := hex.EncodeToString(key)
	dsn := path + "?_journal_mode=DELETE&_busy_timeout=5000" +
		"&_cipher=sqlcipher&_legacy=4&_kdf_iter=0&_key=" + hexKey
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return fmt.Errorf("open encrypted db: %w", err)
	}
	db.SetMaxOpenConns(1)
	defer db.Close()
	if _, err := db.Exec(`PRAGMA rekey = "";`); err != nil {
		return fmt.Errorf("apply empty rekey to decrypt: %w", err)
	}
	return nil
}

func init() {
	rootCmd.AddCommand(encryptCmd)
	rootCmd.AddCommand(decryptCmd)
}
