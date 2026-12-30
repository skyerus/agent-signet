#!/usr/bin/env bash
# Reproducible, mcp-node-safe VPS deployment script for Agent Signet Hub (/opt/agent-signet).
#
# Solves the git-archive code-swap failure mode where replacing /opt/agent-signet dropped
# /opt/agent-signet/mcp-node (holding mcp-server-supabase, netlify-mcp, and porkbun-mcp).
#
# Behavior:
#   1. Keeps Node MCP dependencies in a persistent deploy-safe directory outside the code tree
#      (default: /opt/agent-signet-mcp-node) and symlinks /opt/agent-signet/mcp-node -> it.
#   2. Auto-migrates an existing in-tree /opt/agent-signet/mcp-node (or rescues from the newest
#      /opt/agent-signet.bak.*/mcp-node backup if needed) into /opt/agent-signet-mcp-node.
#   3. Extracts the new release into a staging directory, links mcp-node, and verifies all
#      required MCP Node binaries (mcp-server-supabase, netlify-mcp, porkbun-mcp) BEFORE
#      swapping /opt/agent-signet atomically.
#   4. Preserves root:root 0750 control-plane permissions (when run as root), restarts
#      agent-signet.service (and any active companion units such as hermes-gateway.service),
#      and verifies Hub /healthz returns HTTP 200.
#
# Examples (from local workstation):
#   # Standard deploy once vps-deploy.sh is installed on the VPS:
#   git archive --format=tar origin/main | \
#     ssh root@your-vps '/opt/agent-signet/deploy/vps-deploy.sh --tar-stdin'
#
#   # Bootstrap / deploy from a tarball on the VPS:
#   ./deploy/vps-deploy.sh --tarball /tmp/agent-signet.tar
#
#   # Verify-only (and migrate in-tree mcp-node if not yet symlinked):
#   /opt/agent-signet/deploy/vps-deploy.sh --verify-only

set -euo pipefail

SIGNET_CODE_DIR="${SIGNET_CODE_DIR:-/opt/agent-signet}"
MCP_NODE_PERSIST_DIR="${MCP_NODE_PERSIST_DIR:-/opt/agent-signet-mcp-node}"
REQUIRED_MCP_NODE_BINS="${REQUIRED_MCP_NODE_BINS:-mcp-server-supabase netlify-mcp porkbun-mcp}"
SYSTEMD_UNITS="${SYSTEMD_UNITS:-agent-signet.service hermes-gateway.service}"
HEALTHZ_URL="${HEALTHZ_URL:-http://127.0.0.1:8787/healthz}"
HEALTHZ_TIMEOUT="${HEALTHZ_TIMEOUT:-15}"
HEALTHZ_INTERVAL="${HEALTHZ_INTERVAL:-1}"
KEEP_BACKUPS="${KEEP_BACKUPS:-3}"

TAR_STDIN=0
TARBALL=""
SOURCE_DIR=""
VERIFY_ONLY=0
NO_RESTART=0
NO_CHOWN=0
SKIP_HEALTHZ=0

usage() {
  cat <<'EOF'
Usage: deploy/vps-deploy.sh [options]

Release source (pick one, or --verify-only):
  --tar-stdin              Read a tar archive (e.g. from `git archive --format=tar main`) on stdin.
  --tarball PATH           Deploy from a local tar/tar.gz archive file.
  --source-dir PATH        Deploy from an existing unpacked source directory.
  --verify-only            Do not swap code; migrate/ensure mcp-node symlink and verify binaries.

Options:
  --code-dir PATH          Target code tree (default: /opt/agent-signet)
  --mcp-node-dir PATH      Persistent deploy-safe mcp-node dir (default: /opt/agent-signet-mcp-node)
  --required-bins "A B C"  Space-separated required mcp-node executables
                           (default: "mcp-server-supabase netlify-mcp porkbun-mcp")
  --restart-units "U1 U2"  Systemd units to restart after deploy
                           (default: "agent-signet.service hermes-gateway.service")
  --healthz-url URL        Health check URL (default: http://127.0.0.1:8787/healthz)
  --no-restart             Skip systemctl restarts and /healthz check
  --skip-healthz           Skip /healthz check after restart
  --no-chown               Skip root:root ownership adjustments
  -h, --help               Show this help text
EOF
}

require_opt_arg() {
  if [ "$#" -lt 2 ] || [ -z "${2-}" ]; then
    echo "ERROR: Option $1 requires a non-empty argument." >&2
    usage >&2
    exit 2
  fi
}

while [ $# -gt 0 ]; do
  case "$1" in
    --tar-stdin) TAR_STDIN=1; shift ;;
    --tarball) require_opt_arg "$1" "${2-}"; TARBALL="$2"; shift 2 ;;
    --source-dir) require_opt_arg "$1" "${2-}"; SOURCE_DIR="$2"; shift 2 ;;
    --verify-only) VERIFY_ONLY=1; shift ;;
    --code-dir) require_opt_arg "$1" "${2-}"; SIGNET_CODE_DIR="$2"; shift 2 ;;
    --mcp-node-dir) require_opt_arg "$1" "${2-}"; MCP_NODE_PERSIST_DIR="$2"; shift 2 ;;
    --required-bins) require_opt_arg "$1" "${2-}"; REQUIRED_MCP_NODE_BINS="$2"; shift 2 ;;
    --restart-units) require_opt_arg "$1" "${2-}"; SYSTEMD_UNITS="$2"; shift 2 ;;
    --healthz-url) require_opt_arg "$1" "${2-}"; HEALTHZ_URL="$2"; shift 2 ;;
    --no-restart) NO_RESTART=1; shift ;;
    --skip-healthz) SKIP_HEALTHZ=1; shift ;;
    --no-chown) NO_CHOWN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

mode_count=0
[ "$TAR_STDIN" -eq 1 ] && mode_count=$((mode_count + 1))
[ -n "$TARBALL" ] && mode_count=$((mode_count + 1))
[ -n "$SOURCE_DIR" ] && mode_count=$((mode_count + 1))
[ "$VERIFY_ONLY" -eq 1 ] && mode_count=$((mode_count + 1))
if [ "$mode_count" -ne 1 ]; then
  echo "ERROR: Specify exactly one of --tar-stdin, --tarball, --source-dir, or --verify-only." >&2
  usage >&2
  exit 2
fi

SIGNET_CODE_DIR="${SIGNET_CODE_DIR%/}"
MCP_NODE_PERSIST_DIR="${MCP_NODE_PERSIST_DIR%/}"
CODE_PARENT="$(dirname "$SIGNET_CODE_DIR")"
CODE_BASE="$(basename "$SIGNET_CODE_DIR")"

find_mcp_bin() {
  local base_dir="$1"
  local bin_name="$2"
  for candidate in \
    "${base_dir}/node_modules/.bin/${bin_name}" \
    "${base_dir}/.bin/${bin_name}" \
    "${base_dir}/bin/${bin_name}"; do
    if [ -x "$candidate" ]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

dir_has_all_bins() {
  local base_dir="$1"
  [ -d "$base_dir" ] || return 1
  local bin_name
  for bin_name in $REQUIRED_MCP_NODE_BINS; do
    if ! find_mcp_bin "$base_dir" "$bin_name" >/dev/null 2>&1; then
      return 1
    fi
  done
  return 0
}

verify_mcp_node_dir() {
  local link_or_dir="$1"
  if [ ! -d "$link_or_dir" ]; then
    echo "ERROR: mcp-node directory missing at ${link_or_dir}" >&2
    return 1
  fi
  local missing=0
  local bin_name found
  for bin_name in $REQUIRED_MCP_NODE_BINS; do
    if found="$(find_mcp_bin "$link_or_dir" "$bin_name")"; then
      echo "  [ok] ${bin_name} -> ${found}"
    else
      echo "  [MISSING] ${bin_name} not found/executable under ${link_or_dir}/node_modules/.bin" >&2
      missing=1
    fi
  done
  if [ "$missing" -ne 0 ]; then
    echo "ERROR: One or more required mcp-node executables are missing under ${link_or_dir}." >&2
    return 1
  fi
  return 0
}

ensure_persistent_mcp_node() {
  local in_tree="${SIGNET_CODE_DIR}/mcp-node"

  # 1. If in-tree mcp-node is a real directory (not a symlink), migrate it out of the code tree
  if [ -d "$in_tree" ] && [ ! -L "$in_tree" ]; then
    if [ ! -e "$MCP_NODE_PERSIST_DIR" ]; then
      echo "==> Migrating ${in_tree} -> ${MCP_NODE_PERSIST_DIR}"
      mv "$in_tree" "$MCP_NODE_PERSIST_DIR"
      ln -s "$MCP_NODE_PERSIST_DIR" "$in_tree"
    elif ! dir_has_all_bins "$MCP_NODE_PERSIST_DIR" && dir_has_all_bins "$in_tree"; then
      echo "==> Refreshing incomplete ${MCP_NODE_PERSIST_DIR} from ${in_tree}"
      local stale_bak="${MCP_NODE_PERSIST_DIR}.incomplete.$(date +%s)"
      mv "$MCP_NODE_PERSIST_DIR" "$stale_bak"
      mv "$in_tree" "$MCP_NODE_PERSIST_DIR"
      ln -s "$MCP_NODE_PERSIST_DIR" "$in_tree"
    else
      echo "==> Persistent ${MCP_NODE_PERSIST_DIR} already intact; replacing duplicate in-tree dir with symlink"
      rm -rf "$in_tree"
      ln -s "$MCP_NODE_PERSIST_DIR" "$in_tree"
    fi
  fi

  # 2. If persistent dir still does not exist (or is missing bins), rescue from newest backup if present
  if ! dir_has_all_bins "$MCP_NODE_PERSIST_DIR"; then
    local cand
    while IFS= read -r cand; do
      [ -n "$cand" ] || continue
      if [ -d "$cand" ] && [ ! -L "$cand" ] && dir_has_all_bins "$cand"; then
        echo "==> Rescuing mcp-node from backup: ${cand} -> ${MCP_NODE_PERSIST_DIR}"
        if [ -e "$MCP_NODE_PERSIST_DIR" ]; then
          mv "$MCP_NODE_PERSIST_DIR" "${MCP_NODE_PERSIST_DIR}.incomplete.$(date +%s)"
        fi
        cp -a "$cand" "$MCP_NODE_PERSIST_DIR"
        break
      fi
    done < <(ls -1dt "${CODE_PARENT}/${CODE_BASE}.bak."*/mcp-node 2>/dev/null || true)
  fi

  # 3. Verify persistent directory has all required binaries
  echo "==> Verifying persistent mcp-node at ${MCP_NODE_PERSIST_DIR}"
  verify_mcp_node_dir "$MCP_NODE_PERSIST_DIR"

  # 4. In verify-only mode, also ensure existing code dir has the symlink wired
  if [ "$VERIFY_ONLY" -eq 1 ] && [ -d "$SIGNET_CODE_DIR" ]; then
    if [ ! -e "$in_tree" ] || [ -L "$in_tree" ]; then
      ln -sfn "$MCP_NODE_PERSIST_DIR" "$in_tree"
    fi
    echo "==> Verifying symlinked mcp-node at ${in_tree}"
    verify_mcp_node_dir "$in_tree"
  fi
}

lock_permissions() {
  local target="$1"
  if [ "$NO_CHOWN" -eq 0 ] && [ "$(id -u)" -eq 0 ]; then
    chown -R root:root "$target"
    chmod 0750 "$target"
  fi
}

prune_old_backups() {
  local keep="$KEEP_BACKUPS"
  if ! [[ "$keep" =~ ^[0-9]+$ ]] || [ "$keep" -lt 1 ]; then
    return 0
  fi
  local idx=0
  local bak
  while IFS= read -r bak; do
    [ -n "$bak" ] || continue
    idx=$((idx + 1))
    if [ "$idx" -gt "$keep" ]; then
      rm -rf "$bak"
    fi
  done < <(ls -1dt "${CODE_PARENT}/${CODE_BASE}.bak."* 2>/dev/null || true)
}

# Always ensure persistent mcp-node is migrated and valid BEFORE staging or swapping!
ensure_persistent_mcp_node

if [ "$VERIFY_ONLY" -eq 1 ]; then
  echo "Verification passed: ${MCP_NODE_PERSIST_DIR} and ${SIGNET_CODE_DIR}/mcp-node are intact."
  exit 0
fi

TS="$(date +%s)"
STAGE_DIR="${CODE_PARENT}/${CODE_BASE}.stage.${TS}.$$"
BACKUP_DIR="${CODE_PARENT}/${CODE_BASE}.bak.${TS}"
cleanup_stage() {
  if [ -d "$STAGE_DIR" ]; then
    rm -rf "$STAGE_DIR"
  fi
}
trap cleanup_stage EXIT

mkdir -p "$STAGE_DIR"

echo "==> Staging release into ${STAGE_DIR}"
if [ "$TAR_STDIN" -eq 1 ]; then
  tar --no-same-owner --no-same-permissions -xf - -C "$STAGE_DIR"
elif [ -n "$TARBALL" ]; then
  if [ ! -f "$TARBALL" ]; then
    echo "ERROR: Tarball not found: ${TARBALL}" >&2
    exit 1
  fi
  tar --no-same-owner --no-same-permissions -xf "$TARBALL" -C "$STAGE_DIR"
elif [ -n "$SOURCE_DIR" ]; then
  if [ ! -d "$SOURCE_DIR" ]; then
    echo "ERROR: Source directory not found: ${SOURCE_DIR}" >&2
    exit 1
  fi
  (cd "$SOURCE_DIR" && tar -cf - --exclude='.git' --exclude='__pycache__' --exclude='mcp-node' .) | tar --no-same-owner --no-same-permissions -xf - -C "$STAGE_DIR"
fi

# Validate expected Agent Signet release layout before swapping
for expected in "src/agent_signet/__init__.py" "adapters/codemode_bridge.py" "deploy/vps-deploy.sh"; do
  if [ ! -f "${STAGE_DIR}/${expected}" ]; then
    echo "ERROR: Staged release is missing required file '${expected}'; aborting before swap." >&2
    exit 1
  fi
done

# Wire symlink to persistent deploy-safe mcp-node INSIDE staging tree before swap
rm -rf "${STAGE_DIR}/mcp-node"
ln -s "$MCP_NODE_PERSIST_DIR" "${STAGE_DIR}/mcp-node"

echo "==> Pre-swap verification of staged mcp-node symlink"
verify_mcp_node_dir "${STAGE_DIR}/mcp-node"

lock_permissions "$MCP_NODE_PERSIST_DIR"
lock_permissions "$STAGE_DIR"

echo "==> Swapping ${SIGNET_CODE_DIR} (backup: ${BACKUP_DIR})"
if [ -d "$SIGNET_CODE_DIR" ] || [ -L "$SIGNET_CODE_DIR" ]; then
  mv "$SIGNET_CODE_DIR" "$BACKUP_DIR"
fi
if ! mv "$STAGE_DIR" "$SIGNET_CODE_DIR"; then
  echo "ERROR: Failed to move ${STAGE_DIR} into ${SIGNET_CODE_DIR}; restoring backup." >&2
  if [ -e "$BACKUP_DIR" ] && [ ! -e "$SIGNET_CODE_DIR" ]; then
    mv "$BACKUP_DIR" "$SIGNET_CODE_DIR"
  fi
  exit 1
fi

restart_units() {
  if [ "$NO_RESTART" -eq 0 ] && command -v systemctl >/dev/null 2>&1; then
    local unit
    for unit in $SYSTEMD_UNITS; do
      if [ "$unit" = "agent-signet.service" ]; then
        echo "==> Restarting ${unit}"
        systemctl restart "$unit"
      elif systemctl list-unit-files "$unit" >/dev/null 2>&1 && systemctl is-active --quiet "$unit"; then
        echo "==> Restarting active unit ${unit}"
        systemctl restart "$unit"
      fi
    done
  fi
}

rollback_deploy() {
  echo "==> Rolling back ${SIGNET_CODE_DIR} from ${BACKUP_DIR}" >&2
  if [ -e "$BACKUP_DIR" ]; then
    local failed_dir="${CODE_PARENT}/${CODE_BASE}.failed.${TS}.$$"
    if [ -e "$SIGNET_CODE_DIR" ] || [ -L "$SIGNET_CODE_DIR" ]; then
      mv "$SIGNET_CODE_DIR" "$failed_dir" || true
    fi
    mv "$BACKUP_DIR" "$SIGNET_CODE_DIR"
    rm -rf "$failed_dir" || true
    restart_units || true
  else
    echo "WARNING: Backup directory ${BACKUP_DIR} not found; manual rollback required." >&2
  fi
}

echo "==> Post-swap verification of ${SIGNET_CODE_DIR}/mcp-node"
if [ ! -L "${SIGNET_CODE_DIR}/mcp-node" ] || ! verify_mcp_node_dir "${SIGNET_CODE_DIR}/mcp-node"; then
  echo "ERROR: Post-swap mcp-node verification failed; rolling back." >&2
  rollback_deploy
  exit 1
fi

if [ "$NO_RESTART" -eq 0 ] && command -v systemctl >/dev/null 2>&1; then
  if ! restart_units; then
    echo "ERROR: Service restart failed; rolling back." >&2
    rollback_deploy
    exit 1
  fi

  if [ "$SKIP_HEALTHZ" -eq 0 ] && command -v curl >/dev/null 2>&1; then
    echo "==> Waiting for Hub health check: ${HEALTHZ_URL}"
    ok=0
    for attempt in $(seq 1 "$HEALTHZ_TIMEOUT"); do
      if body="$(curl -fsS --max-time 3 "$HEALTHZ_URL" 2>/dev/null)"; then
        echo "  [ok] ${body}"
        ok=1
        break
      fi
      if [ "$attempt" -lt "$HEALTHZ_TIMEOUT" ] && [ "$HEALTHZ_INTERVAL" != "0" ]; then
        sleep "$HEALTHZ_INTERVAL"
      fi
    done
    if [ "$ok" -ne 1 ]; then
      echo "ERROR: Hub did not become healthy at ${HEALTHZ_URL} within ${HEALTHZ_TIMEOUT}s; rolling back." >&2
      rollback_deploy
      exit 1
    fi
  fi
fi

# Prune old backups ONLY after swap and /healthz verification succeed
prune_old_backups

echo "Deploy complete: ${SIGNET_CODE_DIR} (mcp-node -> $(readlink "${SIGNET_CODE_DIR}/mcp-node"))"
