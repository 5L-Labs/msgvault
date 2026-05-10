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

// encryptDatabase encrypts an existing plaintext SQLite database in place
// using sqlite3mc's PRAGMA hexrekey. The database file is rewritten with
// SQLCipher v4-compatible encryption applied; no temporary file or attach
// step is required.
func encryptDatabase(dbPath string, key []byte) error {
	db, err := sql.Open("sqlite3", dbPath+"?_journal_mode=WAL&_busy_timeout=5000")
	if err != nil {
		return fmt.Errorf("open unencrypted db: %w", err)
	}
	db.SetMaxOpenConns(1)
	defer db.Close()

	if err := db.Ping(); err != nil {
		return fmt.Errorf("cannot read database (already encrypted?): %w", err)
	}

	// Configure the SQLCipher v4 cipher BEFORE issuing rekey so the rewrite
	// uses the right scheme. cipher → legacy → hexrekey is the same order
	// OpenSQLCipherDB applies for opening, just with rekey instead of key.
	if _, err := db.Exec("PRAGMA cipher = sqlcipher;"); err != nil {
		return fmt.Errorf("set cipher: %w", err)
	}
	if _, err := db.Exec("PRAGMA legacy = 4;"); err != nil {
		return fmt.Errorf("set legacy: %w", err)
	}
	hexKey := hex.EncodeToString(key)
	if _, err := db.Exec(fmt.Sprintf(`PRAGMA hexrekey = "%s";`, hexKey)); err != nil {
		return fmt.Errorf("apply hexrekey to encrypt: %w", err)
	}
	return nil
}

// decryptDatabase decrypts an existing SQLCipher-encrypted SQLite database
// in place using PRAGMA rekey with an empty value. The database file is
// rewritten as plaintext.
func decryptDatabase(dbPath string, key []byte) error {
	db, err := encryption.OpenSQLCipherDB(dbPath, key, "")
	if err != nil {
		return fmt.Errorf("open encrypted db: %w", err)
	}
	defer db.Close()

	// An empty rekey strips encryption.
	if _, err := db.Exec(`PRAGMA rekey = "";`); err != nil {
		return fmt.Errorf("apply empty rekey to decrypt: %w", err)
	}
	return nil
}

func init() {
	rootCmd.AddCommand(encryptCmd)
	rootCmd.AddCommand(decryptCmd)
}
