# Encryption at Rest (5l-labs Fork)

This build encrypts msgvault's SQLite archive databases at rest using SQLCipher v4 (`sqlite3mc`), so physical access to unencrypted disks does not expose message metadata, bodies, raw MIME payloads, FTS5 indexes, or vector embeddings.

For all non-encryption commands, importers, and API documentation, see the upstream msgvault documentation.

## What Gets Encrypted

| Data | Method | Details |
|---|---|---|
| Main archive (`msgvault.db` + `-wal`) | SQLCipher v4 (AES-256-CBC + HMAC-SHA512) | All tables, `message_bodies`, compressed `message_raw`, FTS5 indexes, people/metadata. |
| Vector database (`vectors.db` + `-wal`) | SQLCipher v4 (AES-256-CBC + HMAC-SHA512) | `sqlite-vec` / `vec1` embedding tables and metadata, keyed with the same 256-bit key in lockstep. |
| Parquet cache (`analytics/`) | Not built | Disabled when `[encryption].enabled = true`: analytics run directly against SQLite (`[analytics] engine = "sql"`, `auto_build_cache = false` at runtime without rewriting `config.toml`), and `encrypt` deletes any existing `analytics/` directory. |
| Loose sidecars (`attachments/`, `tokens/`, `logs/`) | Not encrypted by SQLCipher | Omit or keep on encrypted storage; on read-only/MCP replicas, pass `--no-log-file` and omit `attachments/` and `tokens/` (`message_raw` inside `msgvault.db` retains full raw MIME). |

## Quick Start

### Encrypt an existing archive

```bash
msgvault daemon stop
msgvault encrypt
msgvault key export --out ~/msgvault-key-backup.txt
```

`msgvault encrypt`:
1. Acquires an exclusive archive write lock (refusing to run if `msgvault serve` owns the archive).
2. Generates a 256-bit key (if none exists yet) and stores it in the configured provider (default: OS keyring).
3. Stages and re-keys `msgvault.db` (and `vectors.db` when present) via `PRAGMA rekey`, then atomically swaps the encrypted files into place.
4. Removes any plaintext `analytics/` Parquet directory and sets `[encryption] enabled = true` in `config.toml`.

### Initialize encryption before first import (byte-zero setup)

```bash
msgvault key init --provider keyfile --keyfile-path /run/user/1000/msgvault/key
msgvault import-mbox you@example.com archive.mbox
```

### Rotate or decrypt

```bash
msgvault daemon stop
msgvault key rotate   # stages re-keyed msgvault.db + vectors.db, updates provider, swaps atomically
msgvault decrypt      # restores plaintext SQLite files and sets enabled = false
```

## Key Providers

```toml
[encryption]
enabled = true
provider = "keyring"  # keyring | keyfile | env | exec
```

- **`keyring` (default)**: macOS Keychain, Linux Secret Service (`org.freedesktop.secrets`), or Windows Credential Manager, scoped by database path.
- **`keyfile`**: Base64-encoded 32-byte key in an owner-only (`0600`) file (`[encryption.keyfile] path = "/run/secrets/msgvault-key"`).
- **`env`**: Base64-encoded 32-byte key in `MSGVAULT_ENCRYPTION_KEY`.
- **`exec`**: External command printing the base64 key on stdout (`[encryption.exec] command = "op read op://vault/msgvault/key"`).

## Migrating an Encrypted Archive to a Headless / Unencrypted-Disk Linux Host

1. **Export key and copy encrypted databases**:
   ```bash
   # Source (macOS)
   msgvault daemon stop
   msgvault key export --out msgvault-key.txt
   scp ~/.msgvault/msgvault.db linux-host:/srv/msgvault/msgvault.db
   # Copy vectors.db too if semantic/hybrid search embeddings are built:
   scp ~/.msgvault/vectors.db linux-host:/srv/msgvault/vectors.db
   scp msgvault-key.txt linux-host:/run/user/1000/msgvault/
   ```
2. **Import key into RAM-only `tmpfs` on Linux**:
   ```bash
   # Destination (Linux)
   msgvault key import --from /run/user/1000/msgvault/msgvault-key.txt \
     --provider keyfile --keyfile-path /run/user/1000/msgvault/key
   shred -u /run/user/1000/msgvault/msgvault-key.txt
   rm -rf /srv/msgvault/analytics/
   msgvault key fingerprint   # verify match with source machine
   ```

### Hardening Linux Hosts Without Full-Disk Encryption (LUKS)

1. **Keep the keyfile in RAM `tmpfs`** (`/run/user/$UID/msgvault/key`, provisioned over SSH after boot) or fetch via `exec`. Never store the keyfile on `/srv` or in `podman secret` (which writes unencrypted files under `/var/lib/containers`).
2. **Mount `/tmp` as a 2 GiB RAM `tmpfs`** (`--tmpfs /tmp:rw,size=2g` in Podman/Docker) so SQLite temporary sort B-trees never spill to an unencrypted root disk.
3. **Disable unencrypted disk swap** (`swapoff -a`, or use `zram` / encrypted `dm-crypt` swap).
4. **Run read/MCP replicas with `--no-log-file`** and without `attachments/` or `tokens/` directories (`see deploy/mcp/`).

## Architecture & Performance Notes

- **Driver**: Uses the `sqlite3mc` (`jgiannuzzi/go-sqlite3`) `go.mod` replacement bundling SQLite 3.51+ with SQLCipher v4 (`_cipher=sqlcipher&_legacy=4&_key=x'<hex>'`), maintaining binary compatibility with `mutecomm/go-sqlcipher` v4 databases while supporting FTS5 and `sqlite-vec` / `vec1`.
- **Bounded `O(1)` memory**: Encrypted connections set `_cache_size=-16384` (16 MiB decrypted B-tree cache per pooled connection, ~64 MiB max across `Store`'s 4-connection pool) and skip DuckDB initialization (`engine = "sql"`), keeping `serve` RSS around ~160–185 MiB and `encrypt`/`rotate`/`decrypt` RSS around ~88–110 MiB regardless of archive size.
