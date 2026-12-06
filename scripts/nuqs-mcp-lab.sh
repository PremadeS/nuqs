#!/usr/bin/env bash
# Run the Nuqs MCP server (HTTP) and the web approvals GUI together, as root,
# sharing ONE data store, so a gated action an opencode agent requests shows up
# for a human to approve at the web UI's /approvals page (and via this script's
# `approvals`/`approve` subcommands).
#
# Why root + HTTP: raw-packet scans and RF/deauth need euid 0 (nuqs checks its
# own euid), and running the server yourself over HTTP keeps opencode out of the
# privilege/stdin dance — opencode just connects to the URL. Approvals live in
# nuqs's SQLite store at NUQS_DATA_DIR, so the server and whoever approves must
# use the SAME user (root here) and the SAME NUQS_DATA_DIR, or the queue looks
# empty. This script pins both.
#
# Usage:
#   sudo -E scripts/nuqs-mcp-lab.sh              # start MCP + web GUI (Ctrl-C stops both)
#   sudo -E scripts/nuqs-mcp-lab.sh approvals    # list pending approvals
#   sudo -E scripts/nuqs-mcp-lab.sh approve <id> # approve one
#   sudo -E scripts/nuqs-mcp-lab.sh deny <id>    # deny one
#
# Point opencode at the MCP server (remote, not local):
#   { "mcp": { "nuqs": { "type": "remote", "url": "http://127.0.0.1:9003/mcp", "enabled": true } } }
#
# Override any of these with env vars:
set -uo pipefail

NUQS_BIN="${NUQS_BIN:-/home/premades/Documents/nuqs/nuqs}"
export NUQS_DATA_DIR="${NUQS_DATA_DIR:-/var/lib/nuqs}"
MCP_ADDR="${MCP_ADDR:-127.0.0.1:9003}"
WEB_ADDR="${WEB_ADDR:-127.0.0.1:9002}"
RF_IFACE="${RF_IFACE:-}"   # e.g. wlp0s20f3 (nuqs switches it to monitor per approved check and restores it); empty => dry-run
LOG_DIR="${LOG_DIR:-/var/lib/nuqs/logs}"

die() { echo "error: $*" >&2; exit 1; }

require_root() {
  [ "$(id -u)" -eq 0 ] || die "needs root (raw scans / RF). Re-run: sudo -E $0 $*
   or keep env explicitly: sudo env NUQS_DATA_DIR=$NUQS_DATA_DIR RF_IFACE=$RF_IFACE $0 $*"
}

check_bin() {
  [ -x "$NUQS_BIN" ] || command -v "$NUQS_BIN" >/dev/null 2>&1 \
    || die "nuqs binary not found at '$NUQS_BIN' (build it: go build -o nuqs ./cmd/nuqs, or set NUQS_BIN)"
}

cmd="${1:-start}"

case "$cmd" in
  approvals|list)
    require_root "$@"; check_bin
    exec "$NUQS_BIN" approvals list
    ;;
  approve)
    require_root "$@"; check_bin
    [ -n "${2:-}" ] || die "usage: $0 approve <approval-id>"
    exec "$NUQS_BIN" approvals approve "$2" --reason "approved via nuqs-mcp-lab"
    ;;
  deny)
    require_root "$@"; check_bin
    [ -n "${2:-}" ] || die "usage: $0 deny <approval-id>"
    exec "$NUQS_BIN" approvals deny "$2" --reason "denied via nuqs-mcp-lab"
    ;;
  start)
    : # fall through
    ;;
  -h|--help|help)
    sed -n '2,30p' "$0"; exit 0
    ;;
  *)
    die "unknown command '$cmd' (try: start, approvals, approve <id>, deny <id>)"
    ;;
esac

# ---- start both servers ----
require_root
check_bin
mkdir -p "$NUQS_DATA_DIR" "$LOG_DIR" || die "cannot create $NUQS_DATA_DIR / $LOG_DIR"

mcp_args=(mcp --http "$MCP_ADDR" --allow-destructive --allow-apply)
if [ -n "$RF_IFACE" ]; then
  mcp_args+=(--rf-iface "$RF_IFACE")
fi

echo "data store : $NUQS_DATA_DIR"
echo "MCP server : http://$MCP_ADDR/mcp        <- point opencode here (type: remote)"
echo "web GUI    : http://$WEB_ADDR            <- approvals at /approvals"
if [ -z "$RF_IFACE" ]; then
  echo "RF/deauth  : DRY-RUN only (set RF_IFACE=wlp0s20f3 to arm; nuqs manages monitor mode)"
else
  echo "RF/deauth  : armed on $RF_IFACE (still needs per-step approval)"
fi
echo

"$NUQS_BIN" "${mcp_args[@]}" >"$LOG_DIR/mcp.log" 2>&1 &
MCP_PID=$!
"$NUQS_BIN" serve --addr "$WEB_ADDR" >"$LOG_DIR/web.log" 2>&1 &
WEB_PID=$!

cleanup() {
  echo
  echo "stopping (mcp=$MCP_PID web=$WEB_PID)..."
  kill "$MCP_PID" "$WEB_PID" 2>/dev/null || true
  wait "$MCP_PID" "$WEB_PID" 2>/dev/null || true
}
trap cleanup INT TERM

# Give them a moment, then confirm both are alive and surface the web setup code.
sleep 1
kill -0 "$MCP_PID" 2>/dev/null || { echo "MCP server exited early:"; tail -n 20 "$LOG_DIR/mcp.log"; cleanup; exit 1; }
kill -0 "$WEB_PID" 2>/dev/null || { echo "web server exited early:"; tail -n 20 "$LOG_DIR/web.log"; cleanup; exit 1; }

if grep -qi 'setup code' "$LOG_DIR/web.log"; then
  echo "--- first-time web setup (create your login) ---"
  grep -iA2 'First-time setup\|setup code\|/setup' "$LOG_DIR/web.log" | head -8
  echo "------------------------------------------------"
fi

echo "logs       : $LOG_DIR/mcp.log  $LOG_DIR/web.log"
echo "approve CLI: sudo -E $0 approvals   then   sudo -E $0 approve <id>"
echo "Ctrl-C to stop both."
wait "$MCP_PID" "$WEB_PID" 2>/dev/null || true
cleanup
