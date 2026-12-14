package cmd

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/spf13/cobra"
	"go.kenn.io/kit/atomicfile"
	"go.kenn.io/msgvault/internal/config"
	"go.kenn.io/msgvault/internal/encryption"
	"go.kenn.io/msgvault/internal/fileutil"
	"go.kenn.io/msgvault/internal/sqliteutil"
	"go.kenn.io/msgvault/internal/store"
)

const rekeyConnectionParams = "_journal_mode=DELETE&_busy_timeout=5000&_cache_size=-16384&_temp_store=FILE"

// errEncryptedNoCache is returned when `msgvault build-cache` is run explicitly
// on an encrypted archive. Automatic post-write refreshes skip silently.
var errEncryptedNoCache = errors.New(
	"analytics cache is disabled for encrypted archives (analytics are served from SQLite)")

// installEncryptionKeyResolver wires the configured SQLCipher key provider into
// sqliteutil so Store, sqlitevec, and CLI metadata commands open encrypted
// databases transparently.
func installEncryptionKeyResolver(c *config.Config) {
	if c == nil || !c.Encryption.Enabled || store.IsPostgresURL(c.DatabaseDSN()) {
		sqliteutil.SetEncryptionKeyResolver(nil)
		return
	}
	var (
		mu  sync.Mutex
		key []byte
	)
	encCfg, dbPath := c.Encryption, c.DatabaseDSN()
	sqliteutil.SetEncryptionKeyResolver(func(ctx context.Context) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		if key != nil {
			return key, nil
		}
		provider, err := encryption.NewProvider(encCfg, dbPath)
		if err != nil {
			return nil, fmt.Errorf("creating encryption provider: %w", err)
		}
		k, err := provider.GetKey(ctx)
		if err != nil {
			return nil, err
		}
		key = k
		return key, nil
	})
}

func localEncryptionConfig(cmd *cobra.Command, name string) (*config.Config, error) {
	inv := invocationFromCommand(cmd)
	if IsRemoteMode(inv) {
		return nil, fmt.Errorf("%s is local-only; run it on the archive host or pass --local", name)
	}
	c, _ := invocationConfigLogger(inv)
	if c == nil {
		return nil, errors.New("configuration is unavailable")
	}
	if store.IsPostgresURL(c.DatabaseDSN()) {
		return nil, fmt.Errorf("%s is only supported for local SQLite archives", name)
	}
	return c, nil
}

func acquireEncryptionExclusiveLock(cmd *cobra.Command, c *config.Config, name string) (func(), error) {
	if rt := findAnyDaemonRuntimeContext(cmd.Context(), c.Data.DataDir); rt != nil {
		return nil, fmt.Errorf(
			"%s: the msgvault archive is owned by the running daemon at %s; stop it with `msgvault daemon stop`, then retry",
			name, urlFromDaemonRuntime(rt),
		)
	}
	if held, err := daemonOwnerLockHeld(c.Data.DataDir); err != nil {
		return nil, fmt.Errorf("%s: inspect daemon lock: %w", name, err)
	} else if held {
		return nil, fmt.Errorf(
			"%s: a msgvault daemon holds the archive lock; stop it with `msgvault daemon stop`, then retry",
			name,
		)
	}
	return acquireDirectSQLiteWriteLock(cmd.Context(), c, invocationFromCommand(cmd))
}

// localExistingSQLiteTargets returns existing, non-empty archive SQLite files
// (msgvault.db and, if present, vectors.db) so encrypt, decrypt, and key rotate
// keep them in lockstep.
func localExistingSQLiteTargets(c *config.Config) ([]string, error) {
	mainPath, err := c.DatabasePath()
	if err != nil {
		return nil, err
	}
	vecDSN := c.Vector.DBPath
	if vecDSN == "" && c.Data.DataDir != "" {
		vecDSN = filepath.Join(c.Data.DataDir, "vectors.db")
	}
	vecPath := vecDSN
	if vecDSN != "" {
		if _, resolved, resolveErr := sqliteutil.ResolveDSN(vecDSN); resolveErr == nil {
			vecPath = resolved
		}
	}

	candidates := []string{mainPath}
	if vecPath != "" && filepath.Clean(vecPath) != filepath.Clean(mainPath) {
		candidates = append(candidates, vecPath)
	}

	var targets []string
	for _, p := range candidates {
		if info, statErr := os.Stat(p); statErr == nil && !info.IsDir() && info.Size() > 0 {
			targets = append(targets, p)
		}
	}
	return targets, nil
}

func isPlaintextSQLiteFile(path string) bool {
	f, err := os.Open(path) // #nosec G304 -- local archive SQLite target path.
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	var header [16]byte
	n, err := f.Read(header[:])
	return err == nil && n == 16 && string(header[:]) == "SQLite format 3\x00"
}

// saveProviderKey persists key to keyring or keyfile (using atomic owner-only
// SecureReplaceFile) and updates c.Encryption.Keyfile.Path when set.
func saveProviderKey(
	ctx context.Context,
	c *config.Config,
	provider, keyfileOverride string,
	key []byte,
	allowOverwrite bool,
) (string, error) {
	dbPath := c.DatabaseDSN()
	switch provider {
	case "keyring":
		p := encryption.NewKeyringProvider(dbPath)
		if !allowOverwrite {
			if _, err := p.GetKey(ctx); err == nil {
				return "", fmt.Errorf("encryption key already exists in OS keyring for %s\n\nUse 'msgvault key rotate' to change the key", dbPath)
			}
		}
		if err := p.SetKey(key); err != nil {
			return "", fmt.Errorf("storing key in OS keyring: %w", err)
		}
		return "OS keyring", nil
	case "keyfile":
		path := c.Encryption.Keyfile.Path
		if keyfileOverride != "" {
			path = keyfileOverride
		}
		if path == "" {
			return "", errors.New("keyfile provider requires path; use --keyfile-path or set [encryption.keyfile] path in config")
		}
		if !allowOverwrite {
			if _, err := os.Stat(path); err == nil {
				return "", fmt.Errorf("encryption key already exists at %s\n\nUse 'msgvault key rotate' to change the key", path)
			}
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return "", fmt.Errorf("creating keyfile directory: %w", err)
		}
		encoded := base64.StdEncoding.EncodeToString(key) + "\n"
		if err := fileutil.SecureReplaceFile(path, []byte(encoded), 0o600); err != nil {
			return "", fmt.Errorf("writing key file: %w", err)
		}
		c.Encryption.Keyfile.Path = path
		return path, nil
	default:
		return "", fmt.Errorf("saving keys only supports 'keyring' and 'keyfile' providers; got %q", provider)
	}
}

func cleanupStagedFiles(paths []string) {
	for _, p := range paths {
		_ = os.Remove(p)
		_ = os.Remove(p + "-wal")
		_ = os.Remove(p + "-shm")
	}
}

// rekeyTargetsStaged copies each target SQLite file to a sibling staged file,
// runs PRAGMA rekey (encrypting when oldKey==nil, rotating when both keys are
// set, or decrypting to plaintext when newKey==nil), invokes beforeSwap (if
// non-nil) before committing any rename, and atomically replaces all targets.
func rekeyTargetsStaged(
	ctx context.Context,
	targets []string,
	suffix string,
	oldKey, newKey []byte,
	beforeSwap func() error,
) error {
	staged := make([]string, 0, len(targets))
	for _, target := range targets {
		tmpPath := target + suffix
		if err := stageRekeyedDatabase(ctx, target, tmpPath, oldKey, newKey); err != nil {
			cleanupStagedFiles(staged)
			return fmt.Errorf("%s: %w", filepath.Base(target), err)
		}
		staged = append(staged, tmpPath)
	}
	if beforeSwap != nil {
		if err := beforeSwap(); err != nil {
			cleanupStagedFiles(staged)
			return err
		}
	}
	for i, dst := range targets {
		src := staged[i]
		_ = os.Remove(dst + "-wal")
		_ = os.Remove(dst + "-shm")
		if err := atomicfile.Replace(src, dst); err != nil {
			return fmt.Errorf("swap %s into %s: %w (staged database remains at %s)", src, dst, err, src)
		}
		_ = os.Remove(src + "-wal")
		_ = os.Remove(src + "-shm")
	}
	return nil
}

func stageRekeyedDatabase(ctx context.Context, srcPath, dstPath string, oldKey, newKey []byte) (retErr error) {
	cleanupStagedFiles([]string{dstPath})
	if err := copyFile(srcPath, dstPath); err != nil {
		return fmt.Errorf("copy database: %w", err)
	}
	defer func() {
		if retErr != nil {
			cleanupStagedFiles([]string{dstPath})
		}
	}()

	dsn := sqliteutil.AppendDSNParams(dstPath, rekeyConnectionParams)
	if oldKey != nil {
		dsn = sqliteutil.AppendDSNParams(dsn, sqliteutil.EncryptedDSNParams(oldKey))
	}
	db, err := sql.Open(sqliteutil.DriverName(), dsn)
	if err != nil {
		return fmt.Errorf("open staged database: %w", err)
	}
	db.SetMaxOpenConns(1)
	defer func() { _ = db.Close() }()

	if oldKey != nil {
		if err := sqliteutil.VerifyEncryptionKey(ctx, db, dstPath); err != nil {
			return err
		}
	} else {
		if err := db.PingContext(ctx); err != nil {
			return fmt.Errorf("cannot read plaintext database (already encrypted?): %w", err)
		}
		if _, err := db.ExecContext(ctx, "PRAGMA cipher = sqlcipher; PRAGMA legacy = 4;"); err != nil {
			return fmt.Errorf("configure SQLCipher v4: %w", err)
		}
	}

	rekeyStmt := `PRAGMA rekey = "";`
	if newKey != nil {
		rekeyStmt = fmt.Sprintf(`PRAGMA rekey = "%s";`, sqliteutil.BlobKeyLiteral(newKey))
	}
	if _, err := db.ExecContext(ctx, rekeyStmt); err != nil {
		return fmt.Errorf("apply PRAGMA rekey: %w", err)
	}
	return nil
}
