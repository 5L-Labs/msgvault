# msgvault MCP — plain-podman + nginx TLS deployment

Run `msgvault serve` (exposing native read-only `/mcp` over Streamable HTTP)
behind nginx with TLS + HTTP Basic auth using plain rootless Podman.

Designed for **headless Linux hosts whose physical disks are not encrypted at rest**:
- Both `msgvault.db` and `vectors.db` stay SQLCipher-encrypted on disk (`engine = "sql"`, no DuckDB buffer pool and no plaintext Parquet/CSV cache).
- The SQLCipher key and internal daemon Bearer token live only in **host RAM `tmpfs`** (`/run/user/$UID/msgvault/`) and are bind-mounted read-only (`podman secret` is avoided because Podman stores secrets unencrypted under `/var/lib/containers/`).
- `/tmp` inside `msgvault-mcp` is a **2 GiB RAM `tmpfs`** (`TMPFS_SIZE=2g`) so SQLite temporary sort B-trees on 40+ GB archives never hit `ENOSPC` or touch physical disks.

## Configuration (`$DATA_DIR/config.toml`)

```toml
[data]
data_dir = "/data/mbox"

[encryption]
enabled = true
provider = "keyfile"

[encryption.keyfile]
path = "/run/user/1000/msgvault/key"
```

## Setup & Lifecycle

```bash
# 1. Build the binary on the Linux host (Note: upstream requires Go 1.27.5+)
make build

# 2. Provision the base64 SQLCipher key into RAM tmpfs (after each host reboot)
install -d -m 0700 "/run/user/$(id -u)/msgvault"
install -m 0400 /path/to/exported-key.b64 "/run/user/$(id -u)/msgvault/key"

# 3. Create deploy/mcp/htpasswd (once)
podman run --rm -i httpd:alpine sh -c 'htpasswd -nB operator' > deploy/mcp/htpasswd
chmod 600 deploy/mcp/htpasswd

# 4. Start
BIND_ADDR=192.168.100.10 ./deploy/mcp/mcp.sh up
./deploy/mcp/mcp.sh status
./deploy/mcp/mcp.sh smoke
```

Disable unencrypted disk swap on the Linux host (`swapoff -a`, or use `zram` / encrypted swap) so decrypted 16 MiB SQLite page-cache frames and `tmpfs` pages cannot be paged to disk.
