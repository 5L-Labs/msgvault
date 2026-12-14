#!/usr/bin/env bash
# deploy/mcp/mcp.sh — msgvault daemon + native MCP behind nginx TLS via plain podman.
#
# Topology:
#   [ client ] ──TLS:9443──▶ [ msgvault-nginx ] ──HTTP:8765──▶ [ msgvault-mcp (serve) ]
#                            HTTP Basic auth + TLS              read-only rootfs, 2G RAM /tmp,
#                            replaces Authorization with        RAM-tmpfs SQLCipher key + API key
#                            internal Bearer API key
#
# Security & memory posture for unencrypted-disk Linux hosts:
#   - Single foreground `msgvault serve` process (nginx proxies native read-only /mcp;
#     DuckDB is disabled on encrypted archives).
#   - SQLCipher key is bind-mounted read-only from host RAM tmpfs (/run/user/UID/msgvault/key)
#     rather than `podman secret`, avoiding persistent secret copies under
#     /var/lib/containers/storage/ on unencrypted root disks.
#   - /tmp inside msgvault-mcp is a 2 GiB RAM tmpfs so SQLite temporary sort
#     B-trees on 40+ GB archives stay in RAM and never hit 64 MiB ENOSPC or physical disk.
#
# Subcommands: up | down | restart | logs | status | smoke

set -euo pipefail

UID_NUM="$(id -u)"
GID_NUM="$(id -g)"
RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$UID_NUM}/msgvault"

REPO_ROOT="${REPO_ROOT:-$HOME/dev/msgvault}"
BINARY="${BINARY:-$REPO_ROOT/msgvault}"
DATA_DIR="${DATA_DIR:-/data/mbox}"
KEY_FILE="${KEY_FILE:-$RUNTIME_DIR/key}"
if [[ ! -f "$KEY_FILE" && -f "$DATA_DIR/key" ]]; then
  KEY_FILE="$DATA_DIR/key"
fi
KEY_TARGET="${KEY_TARGET:-$KEY_FILE}"
DEPLOY_DIR="${DEPLOY_DIR:-$REPO_ROOT/deploy/mcp}"
NETWORK="${NETWORK:-msgvault-net}"
RUNTIME_IMAGE="${RUNTIME_IMAGE:-debian:trixie-slim}"
NGINX_IMAGE="${NGINX_IMAGE:-nginx:alpine}"
BIND_ADDR="${BIND_ADDR:-127.0.0.1}"
HOST_TLS_PORT="${HOST_TLS_PORT:-9443}"
CERT_FILE="${CERT_FILE:-/etc/letsencrypt/server.cert}"
KEY_FILE_TLS="${KEY_FILE_TLS:-/etc/letsencrypt/server.key}"
TMPFS_SIZE="${TMPFS_SIZE:-2g}"

API_KEY_FILE="$RUNTIME_DIR/api-key"
UPSTREAM_AUTH_INC="$RUNTIME_DIR/upstream_auth.inc"

red()   { printf '\033[31m%s\033[0m\n' "$*"; }
yellow(){ printf '\033[33m%s\033[0m\n' "$*"; }
green() { printf '\033[32m%s\033[0m\n' "$*"; }
info()  { printf '\033[36m[mcp]\033[0m %s\n' "$*"; }

preflight() {
  [[ -x "$BINARY"                ]] || { red "missing or non-executable: $BINARY (run: make build)"; exit 1; }
  [[ -f "$KEY_FILE"              ]] || { red "missing SQLCipher key file: $KEY_FILE"; exit 1; }
  [[ -d "$DATA_DIR"              ]] || { red "missing data dir:          $DATA_DIR"; exit 1; }
  [[ -f "$DEPLOY_DIR/nginx.conf" ]] || { red "missing nginx.conf:        $DEPLOY_DIR/nginx.conf"; exit 1; }
  [[ -f "$DEPLOY_DIR/htpasswd"   ]] || { red "missing htpasswd:          $DEPLOY_DIR/htpasswd (see README)"; exit 1; }
  [[ -r "$CERT_FILE"             ]] || { red "missing/unreadable cert:   $CERT_FILE"; exit 1; }
  [[ -r "$KEY_FILE_TLS"          ]] || { red "missing/unreadable key:    $KEY_FILE_TLS"; exit 1; }

  case "$KEY_FILE" in
    /run/*|/dev/shm/*) ;;
    *) yellow "[warn] KEY_FILE ($KEY_FILE) is not on /run or /dev/shm tmpfs; move it to RAM tmpfs if host disks lack LUKS/FDE." ;;
  esac
}

ensure_network() {
  podman network exists "$NETWORK" || {
    info "creating network $NETWORK"
    podman network create "$NETWORK" >/dev/null
  }
}

ensure_runtime_auth() {
  install -d -m 0700 "$RUNTIME_DIR"
  if [[ ! -s "$API_KEY_FILE" ]]; then
    umask 077
    od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > "$API_KEY_FILE"
    printf '\n' >> "$API_KEY_FILE"
  fi
  local token
  token="$(tr -d ' \r\n' < "$API_KEY_FILE")"
  umask 077
  printf 'proxy_set_header Authorization "Bearer %s";\n' "$token" > "$UPSTREAM_AUTH_INC"
  # 0644 is required because rootless nginx:alpine workers run as mapped container UID 101;
  # $RUNTIME_DIR's 0700 mode enforces host-user-only confidentiality.
  chmod 0644 "$UPSTREAM_AUTH_INC"
}

run_mcp() {
  podman container exists msgvault-mcp && podman rm -f msgvault-mcp >/dev/null
  info "starting msgvault-mcp (image: $RUNTIME_IMAGE, /tmp tmpfs: $TMPFS_SIZE)"
  podman run -d \
    --name msgvault-mcp \
    --restart=unless-stopped \
    --network="$NETWORK" \
    --user "$UID_NUM:$GID_NUM" \
    --userns=keep-id \
    --read-only \
    --tmpfs "/tmp:rw,size=$TMPFS_SIZE" \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    --env "MSGVAULT_API_KEY_FILE=/run/secrets/msgvault-api-key" \
    --volume "$BINARY:/usr/local/bin/msgvault:ro" \
    --volume "$DATA_DIR:$DATA_DIR" \
    --volume "$KEY_FILE:$KEY_TARGET:ro" \
    --volume "$API_KEY_FILE:/run/secrets/msgvault-api-key:ro" \
    --entrypoint /usr/local/bin/msgvault \
    "$RUNTIME_IMAGE" \
    --config "$DATA_DIR/config.toml" serve --bind 0.0.0.0 --port 8765 --no-log-file \
    >/dev/null
}

run_nginx() {
  podman container exists msgvault-nginx && podman rm -f msgvault-nginx >/dev/null
  info "starting msgvault-nginx (publishing $BIND_ADDR:$HOST_TLS_PORT)"
  podman run -d \
    --name msgvault-nginx \
    --restart=unless-stopped \
    --network="$NETWORK" \
    --publish "$BIND_ADDR:$HOST_TLS_PORT:443" \
    --security-opt no-new-privileges \
    --volume "$DEPLOY_DIR/nginx.conf:/etc/nginx/conf.d/default.conf:ro" \
    --volume "$UPSTREAM_AUTH_INC:/etc/nginx/upstream_auth.inc:ro" \
    --volume "$DEPLOY_DIR/htpasswd:/etc/nginx/htpasswd:ro" \
    --volume "$CERT_FILE:/etc/nginx/certs/cert.pem:ro" \
    --volume "$KEY_FILE_TLS:/etc/nginx/certs/key.pem:ro" \
    "$NGINX_IMAGE" \
    >/dev/null
}

case "${1:-}" in
  up)
    preflight
    ensure_network
    ensure_runtime_auth
    run_mcp
    run_nginx
    green "up. tail logs: $0 logs"
    ;;

  down)
    info "removing containers"
    podman rm -f msgvault-nginx msgvault-mcp 2>/dev/null || true
    rm -f "$API_KEY_FILE" "$UPSTREAM_AUTH_INC"
    info "(network kept; remove with: podman network rm $NETWORK)"
    ;;

  restart)
    preflight
    ensure_network
    ensure_runtime_auth
    run_mcp
    run_nginx
    green "msgvault-mcp and msgvault-nginx recreated and restarted"
    ;;

  logs)
    podman logs -f --tail=50 msgvault-mcp
    ;;

  status)
    podman ps -a --filter "name=msgvault-" \
      --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
    ;;

  smoke)
    set +e
    echo "1) /healthz (no auth, expect 200):"
    curl -ksS -o /dev/null -w "   HTTP %{http_code}\n" "https://$BIND_ADDR:$HOST_TLS_PORT/healthz"
    echo "2) /mcp no creds (expect 401):"
    curl -ksS -o /dev/null -w "   HTTP %{http_code}\n" "https://$BIND_ADDR:$HOST_TLS_PORT/mcp"
    echo "3) /mcp initialize (paste creds when prompted, expect 200):"
    read -r -p "   user:pass > " creds
    curl -ksS -o /dev/null -w "   HTTP %{http_code}\n" \
      -u "$creds" -X POST \
      -H 'Content-Type: application/json' \
      -H 'Accept: application/json, text/event-stream' \
      --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"smoke","version":"0"}}}' \
      "https://$BIND_ADDR:$HOST_TLS_PORT/mcp"
    ;;

  *)
    cat <<USAGE
usage: $0 {up|down|restart|logs|status|smoke}

  up        create network + ephemeral API token + start both containers
  down      stop and remove containers + ephemeral API token
  restart   recreate msgvault-mcp + msgvault-nginx (refreshes tmpfs mounts & rebuilt binary)
  logs      tail msgvault-mcp logs
  status    show container state
  smoke     curl /healthz, /mcp (no auth), /mcp initialize with creds
USAGE
    exit 1
    ;;
esac
