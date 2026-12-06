#!/usr/bin/env sh
# Optional SSH local-forward tunnel for a remote Signet Hub:
#   SIGNET_SSH_HOST=user@your-server.example.com ./deploy/ssh-tunnel.sh
set -eu

if [ -z "${SIGNET_SSH_HOST:-}" ]; then
  echo "Set SIGNET_SSH_HOST (e.g. SIGNET_SSH_HOST=user@server.example.com)" >&2
  exit 1
fi

LOCAL_PORT="${SIGNET_LOCAL_PORT:-8787}"
REMOTE_PORT="${SIGNET_REMOTE_PORT:-8787}"

exec /usr/bin/ssh -N \
  -o ConnectTimeout=10 \
  -o ServerAliveInterval=30 \
  -o ServerAliveCountMax=3 \
  -o ExitOnForwardFailure=yes \
  -L "127.0.0.1:${LOCAL_PORT}:127.0.0.1:${REMOTE_PORT}" \
  "${SIGNET_SSH_HOST}"
