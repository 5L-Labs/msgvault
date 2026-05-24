#!/usr/bin/env bash
# deploy/mcp/mcp.sh — msgvault MCP behind nginx, plain podman, no compose.
#
# Topology:
#   [ client ] ──▶ [ nginx (127.0.0.1:8080) ] ──▶ [ msgvault-mcp:8765 ]
#                    basic auth + proxy             debian-slim + bind-mounted binary
#                    no external port for MCP itself
#
# Security posture (explicit):
#   - msgvault binary bind-mounted read-only from the host repo
#   - msgvault container: rootfs read-only, /tmp tmpfs, ALL caps dropped,
#     no-new-privileges, uid 1000 (njl) — same uid as the host data files
#   - encryption key handled via `podman secret`, not a bind mount: stored
#     in podman's secret store, mounted into the container as a tmpfs file
#     at exactly /data/mbox/key (matches [encryption.keyfile].path) at mode
#     0400, owned by uid 1000
#   - msgvault listens on 0.0.0.0:8765 *inside its network namespace only*;
#     no host port published. nginx is the sole entry point.
#   - nginx publishes only TLS on 192.168.100.10:9443 (LAN-reachable)
#
# Subcommands: up | down | restart | logs | status | smoke

set -euo pipefail

REPO_ROOT="$HOME/dev/msgvault"
BINARY="$REPO_ROOT/msgvault"
DATA_DIR="/data/mbox"
KEY_FILE="$DATA_DIR/key"
DEPLOY_DIR="$REPO_ROOT/deploy/mcp"
NETWORK="msgvault-net"
SECRET="msgvault-key"
RUNTIME_IMAGE="debian:trixie-slim"   # glibc 2.41, libstdc++ in base
NGINX_IMAGE="nginx:alpine"
BIND_ADDR="192.168.100.10"
HOST_TLS_PORT="9443"        # HTTPS (the real public surface)
CERT_FILE="/etc/letsencrypt/server.cert"
KEY_FILE_TLS="/etc/letsencrypt/server.key"

red()   { printf '\033[31m%s\033[0m\n' "$*"; }
green() { printf '\033[32m%s\033[0m\n' "$*"; }
info()  { printf '\033[36m[mcp]\033[0m %s\n' "$*"; }

preflight() {
  [[ -x "$BINARY"        ]] || { red "missing or non-executable: $BINARY (run: make build)"; exit 1; }
  [[ -f "$KEY_FILE"      ]] || { red "missing key file:         $KEY_FILE"; exit 1; }
  [[ -d "$DATA_DIR"      ]] || { red "missing data dir:         $DATA_DIR"; exit 1; }
  [[ -f "$DEPLOY_DIR/nginx.conf" ]] || { red "missing nginx.conf:       $DEPLOY_DIR/nginx.conf"; exit 1; }
  [[ -f "$DEPLOY_DIR/htpasswd"   ]] || { red "missing htpasswd:         $DEPLOY_DIR/htpasswd (see README)"; exit 1; }
  [[ -r "$CERT_FILE"           ]] || { red "missing/unreadable cert:   $CERT_FILE"; exit 1; }
  [[ -r "$KEY_FILE_TLS"        ]] || { red "missing/unreadable key:    $KEY_FILE_TLS"; exit 1; }
}

ensure_network() {
  podman network exists "$NETWORK" || {
    info "creating network $NETWORK"
    podman network create "$NETWORK" >/dev/null
  }
}

ensure_secret() {
  # Always recreate so file edits propagate. The secret is a COPY of the
  # file's bytes; rotation = update file, then `mcp.sh restart`.
  if podman secret exists "$SECRET" 2>/dev/null; then
    podman secret rm "$SECRET" >/dev/null
  fi
  info "creating secret $SECRET from $KEY_FILE"
  podman secret create "$SECRET" "$KEY_FILE" >/dev/null
}

run_mcp() {
  podman container exists msgvault-mcp && podman rm -f msgvault-mcp >/dev/null
  info "starting msgvault-mcp (image: $RUNTIME_IMAGE)"
  podman run -d \
    --name msgvault-mcp \
    --restart=unless-stopped \
    --network="$NETWORK" \
    --user "1000:1000" \
    --userns=keep-id \
    --read-only \
    --tmpfs /tmp:rw,size=64m \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    --volume "$BINARY:/usr/local/bin/msgvault:ro" \
    --volume "$DATA_DIR:$DATA_DIR" \
    --secret "$SECRET,target=$KEY_FILE,mode=0400,uid=1000,gid=1000" \
    --entrypoint /usr/local/bin/msgvault \
    "$RUNTIME_IMAGE" \
    --config $DATA_DIR/config.toml mcp --http 0.0.0.0:8765 --http-allow-insecure \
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
    ensure_secret
    run_mcp
    run_nginx
    green "up. tail logs: $0 logs"
    ;;

  down)
    info "removing containers"
    podman rm -f msgvault-nginx msgvault-mcp 2>/dev/null || true
    info "removing secret (key file on disk is untouched)"
    podman secret rm "$SECRET" 2>/dev/null || true
    info "(network kept; remove with: podman network rm $NETWORK)"
    ;;

  restart)
    # Rebuild flow: `make build` then `mcp.sh restart` picks up the new binary.
    preflight
    podman restart msgvault-mcp >/dev/null
    green "msgvault-mcp restarted"
    ;;

  logs)
    podman logs -f --tail=50 msgvault-mcp
    ;;

  status)
    podman ps -a --filter "name=msgvault-" \
      --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
    echo
    podman secret ls --filter "name=$SECRET"
    ;;

  smoke)
    set +e
    echo "1) /healthz (no auth, expect 200):"
    curl -ksS -o /dev/null -w "   HTTP %{http_code}\n" "https://$BIND_ADDR:$HOST_TLS_PORT/healthz"
    echo "2) /mcp/ no creds (expect 401):"
    curl -ksS -o /dev/null -w "   HTTP %{http_code}\n" "https://$BIND_ADDR:$HOST_TLS_PORT/mcp/"
    echo "3) /mcp/ initialize (paste creds when prompted, expect 200):"
    read -r -p "   user:pass > " creds
    curl -s -o /dev/null -w "   HTTP %{http_code}\n" \
      -u "$creds" -X POST -H 'Content-Type: application/json' \
      --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"smoke","version":"0"}}}' \
      "https://$BIND_ADDR:$HOST_TLS_PORT/mcp/"
    ;;

  *)
    cat <<USAGE
usage: $0 {up|down|restart|logs|status|smoke}

  up        create network + secret + start both containers
  down      stop and remove containers + secret (host files untouched)
  restart   restart msgvault-mcp (use after \`make build\` to pick up new binary)
  logs      tail msgvault-mcp logs
  status    show container + secret state
  smoke     curl /healthz, /mcp/ (no auth), /mcp/ initialize with creds
USAGE
    exit 1
    ;;
esac
