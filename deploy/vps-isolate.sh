#!/usr/bin/env bash
# Reproducible Linux VPS two-user privilege separation for Agent Signet (`isolated_host`).
#
# Splits the VPS agent runtime across two dedicated unprivileged OS users:
#   1. `signet-host` — runs the gateway/harness ingress (Hermes / Riptide ACP), holds
#      systemd `LoadCredentialEncrypted=` agent tokens and host signing keys in memory-only
#      `$CREDENTIALS_DIRECTORY`, pushes verified human prompts to `/v1/intent/append`, and
#      runs the Signet MCP bridge.
#   2. `agent-exec`  — unprivileged workspace execution account with ZERO access to
#      `/etc/credstore.encrypted`, `/var/lib/agent-signet`, `$CREDENTIALS_DIRECTORY`,
#      gateway sockets, or Hub admin credentials.
#
# Usage:
#   sudo ./deploy/vps-isolate.sh [--dry-run] [--agents "agent1 agent2"] [--units "hermes-gateway.service riptide-acp-daemon.service"]
set -euo pipefail

DRY_RUN=0
SIGNET_HOST_USER="${SIGNET_HOST_USER:-signet-host}"
AGENT_EXEC_USER="${AGENT_EXEC_USER:-agent-exec}"
SIGNET_DATA_DIR="${SIGNET_DATA_DIR:-/var/lib/agent-signet}"
CREDSTORE_DIR="${CREDSTORE_DIR:-/etc/credstore.encrypted}"
WORKSPACE_ROOT="${WORKSPACE_ROOT:-/srv/agent-workspaces}"
SYSTEMD_UNITS="${SYSTEMD_UNITS:-hermes-gateway.service riptide-acp-daemon.service}"
AGENT_IDS="${SIGNET_AGENTS:-}"
OUT_DIR=""

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --agents) AGENT_IDS="$2"; shift 2 ;;
    --units) SYSTEMD_UNITS="$2"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [ "$DRY_RUN" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: run as root (or pass --dry-run to preview generated config)." >&2
  exit 1
fi

render_exec_wrapper() {
  cat <<EOF
#!/usr/bin/env bash
# Fixed execution boundary: allows ${SIGNET_HOST_USER} to run workspace commands strictly
# as ${AGENT_EXEC_USER} with scrubbed environment and zero access to Signet credentials.
set -euo pipefail
if command -v bwrap >/dev/null 2>&1; then
  exec sudo -n -u ${AGENT_EXEC_USER} -- bwrap \\
    --ro-bind /usr /usr \\
    --ro-bind /bin /bin \\
    --ro-bind /lib /lib \\
    --ro-bind-try /lib64 /lib64 \\
    --ro-bind /etc /etc \\
    --tmpfs /tmp \\
    --proc /proc \\
    --dev /dev \\
    --bind "${WORKSPACE_ROOT}" "${WORKSPACE_ROOT}" \\
    --chdir "${WORKSPACE_ROOT}" \\
    --unshare-pid \\
    --die-with-parent \\
    -- "\$@"
else
  exec sudo -n -u ${AGENT_EXEC_USER} -- "\$@"
fi
EOF
}

render_sudoers() {
  cat <<EOF
# Managed by Agent Signet vps-isolate.sh — strictly scoped agent execution drop-down.
Defaults:${SIGNET_HOST_USER} env_reset, !setenv, !requiretty
${SIGNET_HOST_USER} ALL=(${AGENT_EXEC_USER}) NOPASSWD: ALL
EOF
}

render_unit_dropin() {
  local unit="$1"
  cat <<EOF
# Managed by Agent Signet vps-isolate.sh — isolated host boundary for ${unit}
[Service]
User=${SIGNET_HOST_USER}
Group=${SIGNET_HOST_USER}
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=${WORKSPACE_ROOT}
Environment=SIGNET_EXEC_WRAPPER=/usr/local/bin/signet-exec-as-agent
EOF
  for aid in $AGENT_IDS; do
    local safe_id
    safe_id="$(echo "$aid" | tr -cd 'A-Za-z0-9._-')"
    echo "LoadCredentialEncrypted=signet-host-key-${safe_id}:${CREDSTORE_DIR}/signet-host-key-${safe_id}.cred"
  done
}

if [ "$DRY_RUN" -eq 1 ]; then
  TARGET_OUT="${OUT_DIR:-/tmp/signet-vps-isolate-preview}"
  mkdir -p "$TARGET_OUT/systemd" "$TARGET_OUT/sudoers.d" "$TARGET_OUT/bin"
  render_exec_wrapper > "$TARGET_OUT/bin/signet-exec-as-agent"
  chmod 0755 "$TARGET_OUT/bin/signet-exec-as-agent"
  render_sudoers > "$TARGET_OUT/sudoers.d/signet-agent-exec"
  chmod 0440 "$TARGET_OUT/sudoers.d/signet-agent-exec"
  for unit in $SYSTEMD_UNITS; do
    render_unit_dropin "$unit" > "$TARGET_OUT/systemd/${unit}.signet-isolation.conf"
  done
  echo "DRY RUN complete. Rendered files under: $TARGET_OUT"
  exit 0
fi

# 1. Create dedicated system users if absent
id -u "$SIGNET_HOST_USER" >/dev/null 2>&1 || useradd --system --create-home --shell /usr/sbin/nologin "$SIGNET_HOST_USER"
id -u "$AGENT_EXEC_USER" >/dev/null 2>&1 || useradd --system --create-home --shell /bin/bash "$AGENT_EXEC_USER"

# 2. Lock down directories so agent-exec can NEVER read Hub data, credstore, or signet-host state
mkdir -p "$WORKSPACE_ROOT" "$CREDSTORE_DIR"
chown "${SIGNET_HOST_USER}:${AGENT_EXEC_USER}" "$WORKSPACE_ROOT"
chmod 0770 "$WORKSPACE_ROOT"
chmod 0700 "$CREDSTORE_DIR"
if [ -d "$SIGNET_DATA_DIR" ]; then
  chmod 0700 "$SIGNET_DATA_DIR"
fi

# 3. Export & encrypt per-agent host keys into systemd credstore (zero plaintext on disk)
if [ -n "$AGENT_IDS" ]; then
  if [ ! -e /var/lib/systemd/credential.secret ]; then
    systemd-creds setup
  fi
  for aid in $AGENT_IDS; do
    safe_id="$(echo "$aid" | tr -cd 'A-Za-z0-9._-')"
    tmp_key="$(mktemp)"
    chmod 0600 "$tmp_key"
    rm -f "$tmp_key"
    python3 -m agent_signet --data-dir "$SIGNET_DATA_DIR" export-host-key --id "$aid" --out "$tmp_key"
    systemd-creds encrypt --name="signet-host-key-${safe_id}" "$tmp_key" "${CREDSTORE_DIR}/signet-host-key-${safe_id}.cred"
    rm -f "$tmp_key"
    chmod 0400 "${CREDSTORE_DIR}/signet-host-key-${safe_id}.cred"
    python3 -m agent_signet --data-dir "$SIGNET_DATA_DIR" set-assurance-tier --id "$aid" --tier isolated_host
  done
fi

# 4. Install execution wrapper and scoped sudoers rule
render_exec_wrapper > /usr/local/bin/signet-exec-as-agent
chmod 0755 /usr/local/bin/signet-exec-as-agent
render_sudoers > /etc/sudoers.d/signet-agent-exec
chmod 0440 /etc/sudoers.d/signet-agent-exec
visudo -cf /etc/sudoers.d/signet-agent-exec

# 5. Install systemd drop-ins for each active service
for unit in $SYSTEMD_UNITS; do
  if [ -f "/etc/systemd/system/${unit}" ]; then
    mkdir -p "/etc/systemd/system/${unit}.d"
    render_unit_dropin "$unit" > "/etc/systemd/system/${unit}.d/signet-isolation.conf"
  fi
done

systemctl daemon-reload
echo "VPS two-user isolation configured (${SIGNET_HOST_USER} -> ${AGENT_EXEC_USER}). Restart target units after verifying workspace ownership."
