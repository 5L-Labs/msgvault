package cmd

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/mattn/go-isatty"
	"github.com/spf13/cobra"
	"go.kenn.io/msgvault/internal/encryption"
	"go.kenn.io/msgvault/internal/fileutil"
	"go.kenn.io/msgvault/internal/providercredentials"
)

var encryptCmd = &cobra.Command{
	Use:   "encrypt",
	Short: "Encrypt existing database",
	Long: `Encrypt the SQLite archive databases (msgvault.db and vectors.db) at rest using SQLCipher.

If no encryption key exists yet for keyring or keyfile providers, one is generated
and stored automatically.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := localEncryptionConfig(cmd, "encrypt")
		if err != nil {
			return err
		}
		releaseLock, err := acquireEncryptionExclusiveLock(cmd, cfg, "encrypt")
		if err != nil {
			return err
		}
		defer releaseLock()

		provider := cfg.Encryption.Provider
		if flagProvider, _ := cmd.Flags().GetString("provider"); flagProvider != "" {
			provider = flagProvider
		}
		if provider == "" {
			provider = "keyring"
		}
		if flagKeyfile, _ := cmd.Flags().GetString("keyfile-path"); flagKeyfile != "" {
			cfg.Encryption.Keyfile.Path = flagKeyfile
		}
		cfg.Encryption.Provider = provider

		p, err := encryption.NewProvider(cfg.Encryption, cfg.DatabaseDSN())
		if err != nil {
			return fmt.Errorf("creating key provider: %w", err)
		}
		key, err := p.GetKey(cmd.Context())
		if err != nil {
			if !errors.Is(err, encryption.ErrKeyNotFound) || (provider != "keyring" && provider != "keyfile") {
				return fmt.Errorf("retrieving key: %w", err)
			}
			key, err = encryption.GenerateKey()
			if err != nil {
				return fmt.Errorf("generating key: %w", err)
			}
			loc, saveErr := saveProviderKey(cmd.Context(), cfg, provider, "", key, false)
			if saveErr != nil {
				return saveErr
			}
			fmt.Printf("🔑 Generated new encryption key (stored in %s)\n", loc)
		}

		targets, err := localExistingSQLiteTargets(cfg)
		if err != nil {
			return err
		}
		if len(targets) > 0 {
			fmt.Println("Encrypting database with SQLCipher...")
			if err := rekeyTargetsStaged(cmd.Context(), targets, ".encrypted", nil, key, nil); err != nil {
				return fmt.Errorf("encrypting database: %w", err)
			}
			fmt.Println("  Database encrypted successfully")
		}

		if err := os.RemoveAll(cfg.AnalyticsDir()); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: failed to delete plaintext analytics cache: %v\n", err)
		}

		cfg.Encryption.Enabled = true
		cfg.Encryption.Provider = provider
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
	Long:  `Decrypt SQLCipher-encrypted archive databases (msgvault.db and vectors.db) back to plaintext SQLite.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := localEncryptionConfig(cmd, "decrypt")
		if err != nil {
			return err
		}
		if !cfg.Encryption.Enabled {
			return errors.New("encryption is not enabled")
		}
		releaseLock, err := acquireEncryptionExclusiveLock(cmd, cfg, "decrypt")
		if err != nil {
			return err
		}
		defer releaseLock()

		provider, err := encryption.NewProvider(cfg.Encryption, cfg.DatabaseDSN())
		if err != nil {
			return fmt.Errorf("creating key provider: %w", err)
		}
		key, err := provider.GetKey(cmd.Context())
		if err != nil {
			return fmt.Errorf("retrieving key: %w", err)
		}

		targets, err := localExistingSQLiteTargets(cfg)
		if err != nil {
			return err
		}
		if len(targets) > 0 {
			fmt.Println("Decrypting database...")
			if err := rekeyTargetsStaged(cmd.Context(), targets, ".decrypted", key, nil, nil); err != nil {
				return fmt.Errorf("decrypting database: %w", err)
			}
			fmt.Println("  Database decrypted successfully")
		}

		cfg.Encryption.Enabled = false
		if err := cfg.Save(); err != nil {
			return fmt.Errorf("saving config: %w", err)
		}
		fmt.Printf("✅ Database decrypted\n")
		return nil
	},
}

var keyCmd = &cobra.Command{
	Use:   "key",
	Short: "Manage encryption keys",
}

var keyInitCmd = &cobra.Command{
	Use:   "init",
	Short: "Initialize a new encryption key",
	Long: `Generate a new encryption key before creating an archive and enable encryption in config.toml.

If an unencrypted database already exists on disk, use 'msgvault encrypt' instead.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := localEncryptionConfig(cmd, "key")
		if err != nil {
			return err
		}
		targets, err := localExistingSQLiteTargets(cfg)
		if err != nil {
			return err
		}
		for _, target := range targets {
			if isPlaintextSQLiteFile(target) {
				return fmt.Errorf(
					"unencrypted database already exists at %s; run 'msgvault encrypt' to encrypt existing data safely",
					target,
				)
			}
		}

		provider := cfg.Encryption.Provider
		if flagProvider, _ := cmd.Flags().GetString("provider"); flagProvider != "" {
			provider = flagProvider
		}
		if provider == "" {
			provider = "keyring"
		}
		flagKeyfile, _ := cmd.Flags().GetString("keyfile-path")

		key, err := encryption.GenerateKey()
		if err != nil {
			return fmt.Errorf("generating key: %w", err)
		}
		loc, err := saveProviderKey(cmd.Context(), cfg, provider, flagKeyfile, key, false)
		if err != nil {
			return err
		}

		cfg.Encryption.Enabled = true
		cfg.Encryption.Provider = provider
		if err := cfg.Save(); err != nil {
			return fmt.Errorf("saving config: %w", err)
		}

		fmt.Printf("🔑 Encryption key generated and stored in %s\n", loc)
		fmt.Printf("   Fingerprint: %s\n", encryption.KeyFingerprint(key))
		return nil
	},
}

var keyExportCmd = &cobra.Command{
	Use:   "export",
	Short: "Export the encryption key",
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := localEncryptionConfig(cmd, "key")
		if err != nil {
			return err
		}
		outPath, _ := cmd.Flags().GetString("out")
		toStdout, _ := cmd.Flags().GetBool("stdout")
		if !toStdout && outPath == "" {
			return errors.New("specify --out <file> or --stdout")
		}

		provider, err := encryption.NewProvider(cfg.Encryption, cfg.DatabaseDSN())
		if err != nil {
			return fmt.Errorf("creating key provider: %w", err)
		}
		key, err := provider.GetKey(cmd.Context())
		if err != nil {
			return fmt.Errorf("retrieving key: %w", err)
		}
		encoded := base64.StdEncoding.EncodeToString(key)
		if toStdout {
			_, _ = fmt.Fprint(cmd.OutOrStdout(), encoded)
			return nil
		}
		if err := fileutil.SecureReplaceFile(outPath, []byte(encoded+"\n"), 0o600); err != nil {
			return fmt.Errorf("writing key file: %w", err)
		}
		fmt.Printf("🔑 Key exported to %s\n   Fingerprint: %s\n", outPath, encryption.KeyFingerprint(key))
		return nil
	},
}

var keyImportCmd = &cobra.Command{
	Use:   "import",
	Short: "Import an encryption key",
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := localEncryptionConfig(cmd, "key")
		if err != nil {
			return err
		}
		fromPath, _ := cmd.Flags().GetString("from")
		fromStdin, _ := cmd.Flags().GetBool("stdin")
		if fromPath == "" && !fromStdin {
			return errors.New("specify --from <file> or --stdin")
		}

		var encoded string
		if fromStdin {
			encoded, err = providercredentials.ReadSecret(cmd.InOrStdin())
			if err != nil {
				return fmt.Errorf("reading stdin: %w", err)
			}
		} else {
			data, readErr := os.ReadFile(fromPath) // #nosec G304 -- explicit --from CLI flag.
			if readErr != nil {
				return fmt.Errorf("reading key file: %w", readErr)
			}
			encoded = strings.TrimSpace(string(data))
		}

		key, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return fmt.Errorf("decoding key: %w", err)
		}
		if err := encryption.ValidateKey(key); err != nil {
			return err
		}

		toProvider, _ := cmd.Flags().GetString("provider")
		if toProvider == "" {
			toProvider = cfg.Encryption.Provider
		}
		if toProvider == "" {
			toProvider = "keyring"
		}
		flagKeyfile, _ := cmd.Flags().GetString("keyfile-path")
		loc, err := saveProviderKey(cmd.Context(), cfg, toProvider, flagKeyfile, key, true)
		if err != nil {
			return err
		}

		cfg.Encryption.Enabled = true
		cfg.Encryption.Provider = toProvider
		if err := cfg.Save(); err != nil {
			return fmt.Errorf("saving config: %w", err)
		}
		fmt.Printf("🔑 Key imported to %s\n   Fingerprint: %s\n", loc, encryption.KeyFingerprint(key))
		return nil
	},
}

var keyFingerprintCmd = &cobra.Command{
	Use:   "fingerprint",
	Short: "Show the encryption key fingerprint",
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := localEncryptionConfig(cmd, "key")
		if err != nil {
			return err
		}
		provider, err := encryption.NewProvider(cfg.Encryption, cfg.DatabaseDSN())
		if err != nil {
			return fmt.Errorf("creating key provider: %w", err)
		}
		key, err := provider.GetKey(cmd.Context())
		if err != nil {
			return fmt.Errorf("retrieving key: %w", err)
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), encryption.KeyFingerprint(key))
		return nil
	},
}

var rotateKeyCmd = &cobra.Command{
	Use:   "rotate",
	Short: "Rotate the encryption key",
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := localEncryptionConfig(cmd, "key rotate")
		if err != nil {
			return err
		}
		if !cfg.Encryption.Enabled {
			return errors.New("encryption is not enabled; run 'msgvault encrypt' first")
		}
		releaseLock, err := acquireEncryptionExclusiveLock(cmd, cfg, "key rotate")
		if err != nil {
			return err
		}
		defer releaseLock()

		providerName := cfg.Encryption.Provider
		if providerName == "" {
			providerName = "keyring"
		}
		if providerName != "keyring" && providerName != "keyfile" && !isatty.IsTerminal(os.Stdin.Fd()) {
			return fmt.Errorf("provider %q is read-only; run 'key rotate' from an interactive terminal to update the external key source before swapping", providerName)
		}

		provider, err := encryption.NewProvider(cfg.Encryption, cfg.DatabaseDSN())
		if err != nil {
			return fmt.Errorf("creating key provider: %w", err)
		}
		oldKey, err := provider.GetKey(cmd.Context())
		if err != nil {
			return fmt.Errorf("retrieving current key: %w", err)
		}
		newKey, err := encryption.GenerateKey()
		if err != nil {
			return fmt.Errorf("generating new key: %w", err)
		}
		fmt.Printf("Current key fingerprint: %s\n", encryption.KeyFingerprint(oldKey))

		persistNewKey := func() error {
			if providerName == "keyring" || providerName == "keyfile" {
				_, saveErr := saveProviderKey(cmd.Context(), cfg, providerName, "", newKey, true)
				return saveErr
			}
			fmt.Printf("\n⚠️  Provider %q is read-only. Update the external secret before continuing.\n", providerName)
			fmt.Printf("   New key (base64): %s\n   Press Enter once updated...", base64.StdEncoding.EncodeToString(newKey))
			_, readErr := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
			return readErr
		}

		targets, err := localExistingSQLiteTargets(cfg)
		if err != nil {
			return err
		}
		if len(targets) > 0 {
			fmt.Println("Re-keying database...")
			if err := rekeyTargetsStaged(cmd.Context(), targets, ".rotated", oldKey, newKey, persistNewKey); err != nil {
				return fmt.Errorf("rotating key: %w", err)
			}
		} else if err := persistNewKey(); err != nil {
			return err
		}

		_ = os.RemoveAll(cfg.AnalyticsDir())
		fmt.Printf("New key fingerprint: %s\nKey rotation complete.\n", encryption.KeyFingerprint(newKey))
		return nil
	},
}

func init() {
	encryptCmd.Flags().String("provider", "", "key provider (keyring, keyfile, env, exec)")
	encryptCmd.Flags().String("keyfile-path", "", "path for keyfile provider")
	rootCmd.AddCommand(encryptCmd)
	rootCmd.AddCommand(decryptCmd)

	rootCmd.AddCommand(keyCmd)
	keyInitCmd.Flags().String("provider", "", "key provider (keyring, keyfile)")
	keyInitCmd.Flags().String("keyfile-path", "", "path for keyfile provider")
	keyCmd.AddCommand(keyInitCmd)

	keyExportCmd.Flags().String("out", "", "output file path")
	keyExportCmd.Flags().Bool("stdout", false, "write key to stdout")
	keyCmd.AddCommand(keyExportCmd)

	keyImportCmd.Flags().String("from", "", "key file to import")
	keyImportCmd.Flags().Bool("stdin", false, "read key from stdin")
	keyImportCmd.Flags().String("provider", "", "target provider (keyring, keyfile)")
	keyImportCmd.Flags().String("keyfile-path", "", "path for keyfile provider")
	keyCmd.AddCommand(keyImportCmd)

	keyCmd.AddCommand(keyFingerprintCmd)
	keyCmd.AddCommand(rotateKeyCmd)
}
