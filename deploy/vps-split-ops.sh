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
OPS_SSH_PUBKEY="${OPS_SSH_PUBKEY:-}"
SIGNET_CODE_DIR="${SIGNET_CODE_DIR:-/opt/agent-signet}"
SIGNET_MCP_NODE_DIR="${SIGNET_MCP_NODE_DIR:-/opt/agent-signet-mcp-node}"
SIGNET_DATA_DIR="${SIGNET_DATA_DIR:-/var/lib/agent-signet}"
CREDSTORE_DIR="${CREDSTORE_DIR:-/etc/credstore.encrypted}"
DRY_RUN="${DRY_RUN:-0}"

run() {
  if [ "$DRY_RUN" = "1" ]; then
    echo "[dry-run] $*"
  else
    "$@"
  fi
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

echo "==> 3. Locking Agent Signet control plane directories to root-only"
if [ -d "$SIGNET_CODE_DIR" ]; then
  run chown -R root:root "$SIGNET_CODE_DIR"
  run chmod 0750 "$SIGNET_CODE_DIR"
fi
if [ -d "$SIGNET_MCP_NODE_DIR" ]; then
  run chown -R root:root "$SIGNET_MCP_NODE_DIR"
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

echo "==> 4. Installing scoped sudoers policy (/etc/sudoers.d/signet-ops)"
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
    /usr/bin/journalctl -u caddy.service *, \\
    /usr/bin/journalctl -u hermes-gateway.service *, \\
    /usr/bin/journalctl -u riptide-acp-daemon.service *, \\
    /usr/bin/journalctl -u riptide-agent-bridge.service *, \\
    /usr/bin/journalctl -u sable-actions.service *, \\
    /usr/bin/journalctl -u learnharness.service *

${OPS_USER} ALL=(root) NOPASSWD: OPS_APP_SYSTEMCTL, OPS_APP_LOGS
"

if [ "$DRY_RUN" = "1" ]; then
  echo "[dry-run] write /etc/sudoers.d/signet-ops and validate with visudo -cf"
else
  TMP_SUDO="/etc/sudoers.d/.signet-ops.tmp"
  printf '%s' "$SUDOERS_CONTENT" > "$TMP_SUDO"
  chmod 0440 "$TMP_SUDO"
  visudo -cf "$TMP_SUDO"
  mv "$TMP_SUDO" /etc/sudoers.d/signet-ops
fi

echo "Done. '${OPS_USER}' can operate app services and has zero access to Agent Signet."
