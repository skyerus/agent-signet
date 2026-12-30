#!/usr/bin/env bash
# Agent Signet — VPS Ops vs Signet Control Plane Privilege Separation.
#
# Creates an unprivileged `ops` SSH account that autonomous agents can use to
# manage application services (Hermes, Riptide, Caddy, Docker, web apps, logs)
# while completely blocking read/write/restart access to Agent Signet itself:
#   - /opt/agent-signet          (root:root, 0750 — ops cannot read/modify code)
#   - /var/lib/agent-signet      (root:root, 0700 — ops cannot read admin.token or signet.db)
#   - /etc/credstore.encrypted   (root:root, 0700 — ops cannot read encrypted credentials)
#   - agent-signet.service       (excluded from /etc/sudoers.d/signet-ops)
#
# Usage (as root on Linux VPS):
#   OPS_SSH_PUBKEY="ssh-ed25519 AAAA... vps-ops" bash deploy/vps-split-ops.sh
#   DRY_RUN=1 bash deploy/vps-split-ops.sh

set -euo pipefail

OPS_USER="${OPS_USER:-ops}"
SIGNET_HOST_USER="${SIGNET_HOST_USER:-signet-host}"
OPS_SSH_PUBKEY="${OPS_SSH_PUBKEY:-}"
SIGNET_CODE_DIR="${SIGNET_CODE_DIR:-/opt/agent-signet}"
SIGNET_MCP_NODE_DIR="${SIGNET_MCP_NODE_DIR:-/opt/agent-signet-mcp-node}"
SIGNET_DATA_DIR="${SIGNET_DATA_DIR:-/var/lib/agent-signet}"
CREDSTORE_DIR="${CREDSTORE_DIR:-/etc/credstore.encrypted}"
OPS_LOGS_WRAPPER="${OPS_LOGS_WRAPPER:-/usr/local/sbin/signet-ops-logs}"
DRY_RUN="${DRY_RUN:-0}"
DRY_RUN_OUT_DIR="${DRY_RUN_OUT_DIR:-}"

run() {
  if [ "$DRY_RUN" = "1" ]; then
    echo "[dry-run] $*"
  else
    "$@"
  fi
}

render_ops_logs_wrapper() {
  cat <<'EOF'
#!/usr/bin/env bash
# Managed by Agent Signet (deploy/vps-split-ops.sh)
# Root-owned allowlist wrapper for non-privileged ops log inspection.
# Blocks unit spoofing (`-u`/`--unit`), arbitrary journal directories/files, and pager escapes.
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "Usage: signet-ops-logs <allowed-unit> [-n LINES] [--since SPEC] [--until SPEC] [-p PRIORITY] [-r]" >&2
  exit 2
fi

UNIT="$1"
shift

case "$UNIT" in
  caddy.service|\
  hermes-gateway.service|\
  riptide-acp-daemon.service|\
  riptide-agent-bridge.service|\
  riptide-hermes-attention.service|\
  sable-actions.service|\
  learnharness.service|\
  authelia.service)
    ;;
  *)
    echo "ERROR: Unit '${UNIT}' is not in the ops log allowlist." >&2
    exit 1
    ;;
esac

JCTL_ARGS=(--no-pager -u "$UNIT")

while [ "$#" -gt 0 ]; do
  case "$1" in
    -n|--lines)
      if [ "$#" -lt 2 ] || ! [[ "${2-}" =~ ^[0-9]+$ ]] || [ "${2}" -lt 1 ] || [ "${2}" -gt 5000 ]; then
        echo "ERROR: $1 requires an integer between 1 and 5000." >&2
        exit 2
      fi
      JCTL_ARGS+=(-n "$2")
      shift 2
      ;;
    --lines=*)
      val="${1#--lines=}"
      if ! [[ "$val" =~ ^[0-9]+$ ]] || [ "$val" -lt 1 ] || [ "$val" -gt 5000 ]; then
        echo "ERROR: --lines requires an integer between 1 and 5000." >&2
        exit 2
      fi
      JCTL_ARGS+=(-n "$val")
      shift
      ;;
    --since|--until)
      if [ "$#" -lt 2 ] || [ -z "${2-}" ] || [[ "${2}" == -* ]] || ! [[ "${2}" =~ ^[A-Za-z0-9:._\ +-]{1,64}$ ]]; then
        echo "ERROR: Invalid $1 timespec." >&2
        exit 2
      fi
      JCTL_ARGS+=("$1" "$2")
      shift 2
      ;;
    -p|--priority)
      if [ "$#" -lt 2 ] || ! [[ "${2-}" =~ ^(emerg|alert|crit|err|warning|notice|info|debug|[0-7])(\.\.(emerg|alert|crit|err|warning|notice|info|debug|[0-7]))?$ ]]; then
        echo "ERROR: Invalid priority value." >&2
        exit 2
      fi
      JCTL_ARGS+=(-p "$2")
      shift 2
      ;;
    -r|--reverse)
      JCTL_ARGS+=(--reverse)
      shift
      ;;
    --no-pager)
      shift
      ;;
    *)
      echo "ERROR: Disallowed journalctl option or extra argument: $1" >&2
      exit 2
      ;;
  esac
done

exec "${SIGNET_JOURNALCTL_BIN:-/usr/bin/journalctl}" "${JCTL_ARGS[@]}"
EOF
}

if [ "$DRY_RUN" != "1" ] && [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: vps-split-ops.sh must run as root." >&2
  exit 1
fi

echo "==> 1. Provisioning '${OPS_USER}' user"
if ! id -u "$OPS_USER" >/dev/null 2>&1; then
  run useradd --create-home --shell /bin/bash "$OPS_USER"
fi
# Deliberately do NOT add OPS_USER to root-equivalent groups (sudo, wheel, docker, adm).

if [ -n "$OPS_SSH_PUBKEY" ]; then
  echo "==> 2. Installing authorized SSH key for '${OPS_USER}'"
  if [ "$DRY_RUN" = "1" ]; then
    echo "[dry-run] install authorized_keys for ${OPS_USER}"
  else
    SSH_DIR="/home/${OPS_USER}/.ssh"
    install -d -m 0700 -o "$OPS_USER" -g "$OPS_USER" "$SSH_DIR"
    AUTH_FILE="${SSH_DIR}/authorized_keys"
    touch "$AUTH_FILE"
    grep -qxF "$OPS_SSH_PUBKEY" "$AUTH_FILE" || printf '%s\n' "$OPS_SSH_PUBKEY" >> "$AUTH_FILE"
    chown "$OPS_USER:$OPS_USER" "$AUTH_FILE"
    chmod 0600 "$AUTH_FILE"
  fi
fi

echo "==> 3. Locking Agent Signet control plane directories"
CODE_GROUP="root"
if id -u "$SIGNET_HOST_USER" >/dev/null 2>&1 && getent group "$SIGNET_HOST_USER" >/dev/null 2>&1; then
  CODE_GROUP="$SIGNET_HOST_USER"
fi
if [ -d "$SIGNET_CODE_DIR" ]; then
  run chown -R "root:${CODE_GROUP}" "$SIGNET_CODE_DIR"
  run chmod 0750 "$SIGNET_CODE_DIR"
fi
if [ -d "$SIGNET_MCP_NODE_DIR" ]; then
  run chown -R "root:${CODE_GROUP}" "$SIGNET_MCP_NODE_DIR"
  run chmod 0750 "$SIGNET_MCP_NODE_DIR"
fi
if [ -d "$SIGNET_DATA_DIR" ]; then
  run chown -R root:root "$SIGNET_DATA_DIR"
  run chmod 0700 "$SIGNET_DATA_DIR"
fi
if [ -d "$CREDSTORE_DIR" ]; then
  run chown -R root:root "$CREDSTORE_DIR"
  run chmod 0700 "$CREDSTORE_DIR"
fi

echo "==> 4. Installing root-owned ops log allowlist wrapper (${OPS_LOGS_WRAPPER})"
if [ "$DRY_RUN" = "1" ]; then
  echo "[dry-run] install ${OPS_LOGS_WRAPPER} (root:root 0755)"
  if [ -n "$DRY_RUN_OUT_DIR" ]; then
    mkdir -p "$DRY_RUN_OUT_DIR"
    render_ops_logs_wrapper > "${DRY_RUN_OUT_DIR}/signet-ops-logs"
    chmod 0755 "${DRY_RUN_OUT_DIR}/signet-ops-logs"
  fi
else
  TMP_WRAP="$(mktemp "$(dirname "$OPS_LOGS_WRAPPER")/.signet-ops-logs.XXXXXX")"
  trap 'rm -f "${TMP_WRAP:-}" "${TMP_SUDO:-}"' EXIT
  render_ops_logs_wrapper > "$TMP_WRAP"
  chown root:root "$TMP_WRAP"
  chmod 0755 "$TMP_WRAP"
  mv "$TMP_WRAP" "$OPS_LOGS_WRAPPER"
  TMP_WRAP=""
fi

echo "==> 5. Installing scoped sudoers policy (/etc/sudoers.d/signet-ops)"
SUDOERS_CONTENT="# Managed by Agent Signet (deploy/vps-split-ops.sh)
# Allows ${OPS_USER} to operate application services while denying all Agent Signet control plane access.
Defaults:${OPS_USER} !requiretty, env_reset

Cmnd_Alias OPS_APP_SYSTEMCTL = \\
    /usr/bin/systemctl status caddy.service, \\
    /usr/bin/systemctl restart caddy.service, \\
    /usr/bin/systemctl reload caddy.service, \\
    /usr/bin/systemctl status hermes-gateway.service, \\
    /usr/bin/systemctl restart hermes-gateway.service, \\
    /usr/bin/systemctl status riptide-acp-daemon.service, \\
    /usr/bin/systemctl restart riptide-acp-daemon.service, \\
    /usr/bin/systemctl status riptide-agent-bridge.service, \\
    /usr/bin/systemctl restart riptide-agent-bridge.service, \\
    /usr/bin/systemctl status riptide-hermes-attention.service, \\
    /usr/bin/systemctl restart riptide-hermes-attention.service, \\
    /usr/bin/systemctl status sable-actions.service, \\
    /usr/bin/systemctl restart sable-actions.service, \\
    /usr/bin/systemctl status learnharness.service, \\
    /usr/bin/systemctl restart learnharness.service, \\
    /usr/bin/systemctl status authelia.service, \\
    /usr/bin/systemctl restart authelia.service, \\
    /usr/bin/systemctl is-active *

Cmnd_Alias OPS_APP_LOGS = \\
    ${OPS_LOGS_WRAPPER} *

${OPS_USER} ALL=(root) NOPASSWD: OPS_APP_SYSTEMCTL
${OPS_USER} ALL=(root) NOPASSWD: NOEXEC: OPS_APP_LOGS
"

if [ "$DRY_RUN" = "1" ]; then
  echo "[dry-run] write /etc/sudoers.d/signet-ops and validate with visudo -cf"
  if [ -n "$DRY_RUN_OUT_DIR" ]; then
    mkdir -p "$DRY_RUN_OUT_DIR"
    printf '%s' "$SUDOERS_CONTENT" > "${DRY_RUN_OUT_DIR}/signet-ops.sudoers"
    chmod 0440 "${DRY_RUN_OUT_DIR}/signet-ops.sudoers"
  fi
else
  TMP_SUDO="$(mktemp /etc/sudoers.d/.signet-ops.XXXXXX)"
  trap 'rm -f "${TMP_WRAP:-}" "${TMP_SUDO:-}"' EXIT
  printf '%s' "$SUDOERS_CONTENT" > "$TMP_SUDO"
  chmod 0440 "$TMP_SUDO"
  visudo -cf "$TMP_SUDO"
  mv "$TMP_SUDO" /etc/sudoers.d/signet-ops
  TMP_SUDO=""
fi

echo "Done. '${OPS_USER}' can operate app services and has zero access to Agent Signet."
