# msgvault MCP — plain-podman + nginx TLS deployment

Run the MCP server behind nginx with TLS + HTTP Basic auth. Uses plain
podman (no compose tool required) and `podman secret` for the encryption
key. Container is hardened: read-only rootfs, all caps dropped,
no-new-privileges, rootless-aware userns, runs as uid 1000.

## Topology

```
[ client ] ──TLS:9443──▶ [ msgvault-nginx ] ──HTTP:8765──▶ [ msgvault-mcp ]
                          basic auth + LE cert              debian:trixie-slim
                          host: 192.168.100.10:9443         binary bind-mounted
                          internal port for MCP itself      podman secret (key)
                          is not published                  RO rootfs / cap-drop ALL
```

## What goes where

| Thing | Host path | In msgvault-mcp | How |
|---|---|---|---|
| Binary | `~/dev/msgvault/msgvault` | `/usr/local/bin/msgvault` | RO bind-mount |
| Data dir (DB, WAL, attachments, tokens, config) | `/data/mbox` | `/data/mbox` (RW) | bind-mount, **literal path** preserved |
| Encryption key | `/data/mbox/key` (host 0600) | `/data/mbox/key` (0400, tmpfs) | **podman secret**, not a bind-mount |
| `nginx.conf`, `htpasswd` | `~/dev/msgvault/deploy/mcp/` | `/etc/nginx/...` (in nginx container) | RO bind-mount |
| TLS cert + key | `/etc/letsencrypt/server.{cert,key}` (symlinks → `newyork.nicklange.family.*`) | `/etc/nginx/certs/{cert,key}.pem` (in nginx container) | RO bind-mount |

The encryption key is **not** a directory bind-mount. `mcp.sh up` calls
`podman secret create msgvault-key /data/mbox/key`, which copies the
file's bytes into podman's secret store. Inside the container the file
appears as a tmpfs file at exactly `/data/mbox/key` (matching the path
in `config.toml`), mode 0400, owned by uid 1000.

The msgvault binary is launched with `--config /data/mbox/config.toml`
so the absolute paths in the config (DB, key, analytics, attachments)
all resolve unchanged inside the container.

## URL

```
https://newyork.nicklange.family:9443/mcp
```

Exact path, **no trailing slash** (mcp-go v0.52 registers `/mcp` as an
exact match). nginx 308-redirects `/mcp/` → `/mcp` as a courtesy.

| From | Notes |
|---|---|
| lunarBeacon itself | `https://newyork.nicklange.family:9443/mcp` (DNS resolves locally) |
| Other LAN hosts (e.g. `192.168.100.23`) | Same URL; add `192.168.100.10 newyork.nicklange.family` to `/etc/hosts` or pass `--resolve` to curl if no LAN DNS |

`/healthz` is open (no auth). Everything else under `/` is 404.

## One-time setup

```bash
# 1. Build the binary on the host
cd ~/dev/msgvault
make build                                           # produces ./msgvault

# 2. Create the htpasswd file (preshared u/p; bcrypt)
cd deploy/mcp
podman run --rm -i httpd:alpine sh -c 'htpasswd -nB njl' > htpasswd
#   ^ prompts for password on stdin; never appears in shell history.
chmod 600 htpasswd

# 3. Bring it up
./mcp.sh up
./mcp.sh logs                                        # confirm clean startup
./mcp.sh status
```

## Rebuild loop

```bash
cd ~/dev/msgvault
make build
./deploy/mcp/mcp.sh restart                          # picks up new binary
```

No image rebuild. The binary is bind-mounted, so a container restart is enough.

## Key rotation

```bash
# Replace the key file on disk (whatever procedure), then:
./mcp.sh restart
# `mcp.sh up` and `restart`'s preflight both recreate the podman secret
# from the file, so the in-container copy refreshes too.
```

## Manual end-to-end smoke

```bash
# Initialize (note: -H Accept includes text/event-stream — required by mcp-go)
curl -sS -u njl -X POST \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"smoke","version":"0"}}}' \
  https://newyork.nicklange.family:9443/mcp
# → {"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"...","capabilities":{"tools":{}},"serverInfo":{"name":"msgvault","version":"1.0.0"}}}
```

To exercise a tool, you have to extract the `Mcp-Session-Id` from the
initialize response headers, send a `notifications/initialized`, then
call `tools/list` or `tools/call`. The `mcp.sh smoke` subcommand does
this for the loopback case.

## Client wiring (Claude Code / Codex / etc.)

```jsonc
{
  "mcpServers": {
    "msgvault": {
      "transport": "http",
      "url": "https://newyork.nicklange.family:9443/mcp",
      "headers": {
        "Authorization": "Basic <base64(njl:YOUR_PASSWORD)>"
      }
    }
  }
}
```

## What's hardened

`msgvault-mcp`:
- `--read-only` rootfs, `--tmpfs /tmp` for SQLite scratch
- `--cap-drop ALL` (msgvault binds an unprivileged port and reads files;
  needs no caps)
- `--security-opt no-new-privileges`
- `--user 1000:1000` + `--userns=keep-id` (rootless podman: host uid 1000
  maps cleanly to container uid 1000, so files msgvault creates via the
  RW `/data/mbox` mount land owned by njl, not root or a subuid)
- Encryption key via `--secret`, not a directory bind-mount
- No published port — only reachable via the `msgvault-net` Docker
  network from `msgvault-nginx`

`msgvault-nginx`:
- `--security-opt no-new-privileges`
- Publishes **only** on `192.168.100.10:9443` (LAN interface, not 0.0.0.0)
- TLS-only (no HTTP listener)
- Default caps left in place — needs `CAP_NET_BIND_SERVICE` to listen
  on 443 inside its netns

## Intentionally not done (yet)

- **HSTS** — commented out in `nginx.conf` until TLS is proven stable in
  long-term use. Flip on when ready.
- **systemd unit** — containers don't auto-start on reboot. Run
  `./mcp.sh up` from a `@reboot` cron, or write a Quadlet unit.
- **Tailscale** — the LAN-trust posture assumes nobody untrusted on
  `192.168.100.0/24`. For internet-facing reach, prefer `tailscale serve`
  or a Tailscale Funnel front instead of opening the firewall.

## Files in this directory

| File | Role |
|---|---|
| `mcp.sh` | Orchestration (up / down / restart / logs / status / smoke) |
| `nginx.conf` | TLS reverse proxy: basic auth, exact `/mcp`, `/mcp/` 308 fallback |
| `htpasswd` | Bcrypt-hashed user:password (you generate this; **gitignored**) |
| `podman-compose.yml` | Reference compose equivalent; `mcp.sh` is the active runner |
| `README.md` | This file |

## Validated

The full chain was exercised end-to-end:
- 42 GB SQLCipher-encrypted DB on host
- `OpenReadOnlyEncrypted` cipher-aware open (msgvault PR #1 fix)
- mcp-go v0.52 StreamableHTTP on `/mcp` inside container netns
- Session establishment + `tools/list` returning all 10 tools
- nginx TLS termination with a Let's Encrypt wildcard cert
- nginx 401 gate working; `/mcp/` 308 → `/mcp` working with port preserved

The basic-auth-pass-through to msgvault is nginx stock behaviour; if
the bare-no-auth flow works (it does), auth flows the same way.
