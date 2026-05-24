# Encryption at Rest

msgvault encrypts its core SQLite database at rest using SQLCipher, so that physical access to the storage medium does not expose email metadata, bodies, or the search index.

## What Gets Encrypted

| Data | Method | Details |
|---|---|---|
| SQLite database | SQLCipher (AES-256-CBC) | All tables, FTS5 index, metadata. Transparent to queries. |
| Message bodies | SQLCipher | Included in database encryption. |
| Raw MIME blobs | SQLCipher | Included in database encryption. |
| Parquet cache | DuckDB Modular Encryption | Analytics cache files encrypted with AES-256-GCM. |

*Note: Attachment and OAuth token file encryption are planned for a future update.*

## Quick Start

### Encrypt an existing database

```bash
# Generate key (stored in OS keychain) and encrypt the database
msgvault encrypt
```

This command:
1. Generates a 256-bit encryption key (if none exists)
2. Stores the key in your OS keychain
3. Migrates the SQLite database to SQLCipher via `sqlcipher_export()`
4. Updates `config.toml` to enable encryption

After encrypting, back up your key immediately:

```bash
msgvault key export --out ~/msgvault-key-backup.txt
```

### Decrypt for export or migration

```bash
msgvault decrypt
```

This reverses the encryption, restoring the SQLite database to its original unencrypted state.

## Key Providers

The encryption key comes from a configurable provider. Set the provider in `config.toml`:

```toml
[encryption]
enabled = true
provider = "keyring"  # keyring | keyfile | env | exec
```

### keyring (default)

Stores the key in your OS keychain. Zero friction — no passphrase to type, no key file to manage.

| OS | Backend |
|---|---|
| macOS | Keychain Services |
| Linux | Secret Service D-Bus API (GNOME Keyring, KWallet) |
| Windows | Credential Manager |

Each database gets an independent key, scoped by database path.

### keyfile

Reads a base64-encoded 256-bit key from a file. Good for automated and container deployments.

```toml
[encryption.keyfile]
path = "/run/secrets/msgvault-key"
```

### env

Reads a base64-encoded key from the `MSGVAULT_ENCRYPTION_KEY` environment variable.

### exec

Runs an external command and reads the base64-encoded key from stdout. Use this to integrate with password managers (like 1Password `op`), cloud KMS, or custom key retrieval.

```toml
[encryption.exec]
command = "op read op://vault/msgvault/key"
```

## Key Management

### Export (backup) a key

```bash
msgvault key export --out ~/msgvault-key-backup.txt
```

**Treat the exported key like a password.** Store it in a password manager or safe.

### Import a key

```bash
msgvault key import --from ~/msgvault-key-backup.txt
```

### Rotate the key

```bash
msgvault key rotate
```

This generates a new key and re-encrypts the SQLCipher database using a transaction-safe export-and-swap method. The Parquet cache is deleted and rebuilt on the next TUI launch.

### Verify key fingerprint

Compare fingerprints across machines without exposing the key:

```bash
msgvault key fingerprint
# SHA-256: a1b2c3d4e5f6a7b8
```

## Migrating an Encrypted Archive Between Machines

The encrypted `msgvault.db` file is platform-independent — it is standard
SQLCipher page format, so the same file opens on macOS, Linux, and Windows.
There are two ways to move an archive between machines:

| Path | Plaintext exposure | Keys |
|---|---|---|
| [Simple](#simple-path-decrypt--ship--encrypt) | DB is plaintext on disk on both ends and in transit (ssh-protected) | Each side has its own independent key |
| [Paranoid](#paranoid-path-export-key--ship-encrypted-db--import-key) | DB stays encrypted the entire way | Both sides share the same key; fingerprints match |

A single 256-bit key covers both the SQLCipher database and the Parquet
analytics cache, so one key is all you need on either end.

> **Either path needs a working key provider on the destination.** If the
> destination is a NAS, server, or container with no desktop keyring, read
> [Headless Linux servers](#headless-linux-servers-nas--no-desktop-keyring)
> first — both paths fail on the destination with the same
> `org.freedesktop.secrets` error otherwise.

### Simple path: decrypt → ship → encrypt

Easiest to reason about. Decrypt locally, copy the plaintext DB over ssh, then
re-encrypt on the destination with a freshly generated key. The two copies are
afterwards independent encrypted archives.

```bash
# --- on macOS (source) ---
msgvault decrypt                                  # in-place, atomic
scp ~/.msgvault/msgvault.db lunarbeacon:/srv/msgvault/msgvault.db
msgvault encrypt                                  # re-encrypt the local copy
                                                  # (skip if you don't keep one)

# --- on lunarbeacon (destination) ---
# IMPORTANT: configure a non-keyring provider in config.toml FIRST, or encrypt
# fails the same way `key import` would. See "Headless Linux servers" below.
msgvault encrypt
# Generates a new key, stores it via the configured provider, encrypts the DB.

rm -rf /srv/msgvault/analytics/                   # cache will rebuild on next TUI
```

Trade-offs to know:

- **Plaintext on disk** on both source and destination during the gap between
  `decrypt` and `encrypt`. Inside ssh the wire is fine; what's exposed is
  whatever can read the host filesystem in that window.
- **Independent keys** — `msgvault key fingerprint` will *not* match across
  machines. That's expected; the archives are now two separate things sharing
  history.
- **Don't shortcut `encrypt` on the destination** — leaving the plaintext DB in
  place is the default state if you forget.

### Paranoid path: export key → ship encrypted DB → import key

The DB never leaves disk in plaintext. Both sides end up using the same key, so
fingerprints match and you can verify the transfer cryptographically.

The encryption key is *not* stored inside the database, and the OS keyring is
scoped by the database's absolute path (`~/.msgvault/msgvault.db`), which
differs per machine. Never copy raw keychain entries between machines — always
go through `key export` / `key import`, which re-scopes the key under the
destination's path.

```bash
# --- on macOS (source) ---
msgvault key export --out msgvault-key.txt        # reads from macOS Keychain
scp ~/.msgvault/msgvault.db lunarbeacon:/srv/msgvault/msgvault.db
scp msgvault-key.txt lunarbeacon:/srv/msgvault/   # treat like a password

# --- on lunarbeacon (destination) ---
msgvault key import --from /srv/msgvault/msgvault-key.txt
shred -u /srv/msgvault/msgvault-key.txt           # destroy the transit copy
rm -rf /srv/msgvault/analytics/                    # cache rebuilds on next TUI
```

`key import` writes the key using the configured provider (default: OS keyring),
re-scopes it under the local database path, and sets `enabled = true` in the
local `config.toml`.

Verify both machines share the same key:

```bash
msgvault key fingerprint   # run on both; the fingerprints must match
```

### Headless Linux servers (NAS / no desktop keyring)

Server and container deployments usually have no Secret Service / D-Bus
keyring, so the default `keyring` provider will fail with an error like:

```
reading key from OS keyring: The name org.freedesktop.secrets was not provided by any .service files
```

Import into a file-based provider instead:

```bash
msgvault key import --from msgvault-key.txt \
  --provider keyfile --keyfile-path /run/secrets/msgvault-key
```

Or use the `env` / `exec` providers (see [Key Providers](#key-providers)) to
pull the key from an environment variable or a secrets manager at runtime.

### Running in Docker

The official image (`Dockerfile`) sets `MSGVAULT_HOME=/data` and runs as the
`msgvault` user (uid 1000). Bind-mount a host directory for persistence and
inject the key with one of the providers below.

**Option A — `env` provider (simplest for one-off runs):**

```bash
# on macOS: capture the base64 key
KEY=$(msgvault key export --stdout)

# transfer KEY to the lunarBeacon host securely (ssh env, secret store, etc.)
# place the encrypted msgvault.db at /srv/msgvault/msgvault.db, then:
docker run --rm -v /srv/msgvault:/data \
  -e MSGVAULT_ENCRYPTION_KEY="$KEY" \
  msgvault:enc key fingerprint
# fingerprint must match `msgvault key fingerprint` on macOS

docker run --rm -v /srv/msgvault:/data \
  -e MSGVAULT_ENCRYPTION_KEY="$KEY" \
  msgvault:enc stats
```

For this to work, `config.toml` at `/srv/msgvault/config.toml` must select the
`env` provider:

```toml
[encryption]
enabled = true
provider = "env"
```

**Option B — `keyfile` provider (recommended for long-running `serve`):**

```bash
# on lunarBeacon
mkdir -p /srv/msgvault/secrets
cp msgvault-key.b64 /srv/msgvault/secrets/msgvault-key
chmod 600 /srv/msgvault/secrets/msgvault-key
```

Edit `/srv/msgvault/config.toml` to point at the in-container path:

```toml
[encryption]
enabled = true
provider = "keyfile"

[encryption.keyfile]
path = "/data/secrets/msgvault-key"
```

Then verify and run:

```bash
docker run --rm -v /srv/msgvault:/data msgvault:enc key fingerprint
docker run -d --name msgvault \
  -v /srv/msgvault:/data \
  -p 8080:8080 \
  msgvault:enc serve
```

### Known gaps in `key import`

`msgvault key import --provider keyfile --keyfile-path PATH` writes the key
file and saves `enabled = true` / `provider = "keyfile"` to `config.toml`,
but it does **not** persist `[encryption.keyfile].path` into the saved
config. Subsequent commands will fail to find the key until you add the
path block to `config.toml` by hand:

```toml
[encryption.keyfile]
path = "/path/you/passed/to/--keyfile-path"
```

This will be smoothed out in a follow-up; for now the manual edit is the
reliable path.

### Notes

- **Do not copy `config.toml` wholesale** — data paths differ per machine.
- **Rebuild the Parquet cache** on the target rather than copying it; deleting
  `~/.msgvault/analytics/` and relaunching the TUI is simpler and cheap.

## How It Works

### Database encryption (SQLCipher)

msgvault uses [SQLCipher](https://www.zetetic.net/sqlcipher/)-compatible
encryption via the [SQLite3MultipleCiphers](https://utelle.github.io/SQLite3MultipleCiphers/)
(`sqlite3mc`) fork of `mattn/go-sqlite3`, applied through a `go.mod` replace
directive. It bundles its own SQLite and adds transparent AES-256-CBC
encryption of every database page.

- The 32-byte key is passed in the DSN as a SQLite blob literal
  (`_key=x'<hex>'`) alongside `_cipher=sqlcipher&_legacy=4`, which tells the
  cipher to use the raw bytes directly without PBKDF2 stretching. This matches
  the on-disk format produced by the older `mutecomm/go-sqlcipher` driver, so
  databases written before the fork switch stay readable.
- FTS5 full-text search works unchanged (encryption is below the SQL layer).
- HMAC per page provides tamper detection.

### DuckDB sqlite_scanner limitation

DuckDB's `sqlite_scanner` extension cannot read SQLCipher-encrypted databases. When encryption is enabled, msgvault automatically uses a CSV fallback path: it reads the SQLite database using Go's SQLCipher driver, exports tables to temporary CSV files, and imports them into DuckDB. This is transparent — all aggregate queries work the same way.

## FAQ

### What happens with the wrong key?

Opening an encrypted database with the wrong key fails immediately. No data is corrupted; the database is intact, just inaccessible.

### What's the performance impact?

Measured on Apple M2 Max:
- **Inserts**: ~5.0x overhead on bulk inserts (164 µs -> 833 µs) due to SQLCipher's strict HMAC and WAL synchronization requirements.
- **Queries**: Negligible (<1%) overhead for typical read queries and FTS5 searches.
- **File I/O**: AES-GCM is hardware-accelerated (2.7 GB/s encryption, 4.4 GB/s decryption).
- **Cache Build**: Parquet cache encryption adds ~2.5x overhead to the one-time cache building process.
