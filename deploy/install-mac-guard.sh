#!/usr/bin/env bash
# Generic macOS installer for Agent Signet Local Guard:
#   1. Installs LaunchAgent `io.agent-signet.guard` on 127.0.0.1:8788.
#   2. Wires `~/.gemini/config/hooks.json` (+ any T3 Code provider config dirs) with
#      dual-routing to the Hub (:8787) and Local Guard (:8788).
#   3. Adds baseline Layer 1 deny/ask rails to Antigravity settings.json (with timestamped backups).
#
# Optional env overrides:
#   SIGNET_HUB_URL            default: http://127.0.0.1:8787
#   SIGNET_GUARD_PORT         default: 8788
#   SIGNET_TOKEN_KEYCHAIN     preferred: macOS Keychain account name (no plaintext file on disk)
#   SIGNET_TOKEN_FILE         fallback: ~/.agent-signet/agent.token
#   SIGNET_GUARD_REMOTE_ONLY  default: 1 (only judge remote SSH/SCP/rsync + browser tools)
#   SIGNET_REMOTE_CMD_PATTERN optional extra regex for custom deploy/SSH wrapper scripts
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="$(command -v python3)"
LABEL="io.agent-signet.guard"
PLIST="$HOME/Library/LaunchAgents/${LABEL}.plist"
LOG_DIR="$HOME/.agent-signet/logs"
HUB_URL="${SIGNET_HUB_URL:-http://127.0.0.1:8787}"
GUARD_PORT="${SIGNET_GUARD_PORT:-8788}"
GUARD_URL="http://127.0.0.1:${GUARD_PORT}"
TOKEN_KEYCHAIN="${SIGNET_TOKEN_KEYCHAIN:-}"
TOKEN_FILE="${SIGNET_TOKEN_FILE:-$HOME/.agent-signet/agent.token}"
REMOTE_ONLY="${SIGNET_GUARD_REMOTE_ONLY:-1}"
REMOTE_PATTERN="${SIGNET_REMOTE_CMD_PATTERN:-}"

mkdir -p "$HOME/Library/LaunchAgents" "$LOG_DIR" "$HOME/.gemini/config" "$HOME/.gemini/antigravity-cli"

EXTRA_ENV=""
if [ -n "$REMOTE_PATTERN" ]; then
  EXTRA_ENV="${EXTRA_ENV}    <key>SIGNET_REMOTE_CMD_PATTERN</key>
    <string>${REMOTE_PATTERN}</string>
"
fi
if [ -n "$HUB_URL" ]; then
  EXTRA_ENV="${EXTRA_ENV}    <key>SIGNET_URL</key>
    <string>${HUB_URL}</string>
"
fi
if [ -n "$TOKEN_KEYCHAIN" ]; then
  EXTRA_ENV="${EXTRA_ENV}    <key>SIGNET_TOKEN_KEYCHAIN</key>
    <string>${TOKEN_KEYCHAIN}</string>
"
elif [ -n "$TOKEN_FILE" ]; then
  EXTRA_ENV="${EXTRA_ENV}    <key>SIGNET_TOKEN_FILE</key>
    <string>${TOKEN_FILE}</string>
"
fi

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${PYTHON_BIN}</string>
    <string>-m</string>
    <string>agent_signet</string>
    <string>guard</string>
    <string>serve</string>
    <string>--host</string>
    <string>127.0.0.1</string>
    <string>--port</string>
    <string>${GUARD_PORT}</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PYTHONPATH</key>
    <string>${ROOT_DIR}/src</string>
    <key>PATH</key>
    <string>${HOME}/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string>
    <key>HOME</key>
    <string>${HOME}</string>
${EXTRA_ENV}
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>SoftResourceLimits</key>
  <dict>
    <key>NumberOfFiles</key>
    <integer>4096</integer>
  </dict>
  <key>StandardOutPath</key>
  <string>${LOG_DIR}/guard.out.log</string>
  <key>StandardErrorPath</key>
  <string>${LOG_DIR}/guard.err.log</string>
</dict>
</plist>
EOF

launchctl bootout "gui/$(id -u)/${LABEL}" 2>/dev/null || true
sleep 0.5
launchctl bootstrap "gui/$(id -u)" "$PLIST" 2>/dev/null || true
launchctl kickstart -k "gui/$(id -u)/${LABEL}"
sleep 1

python3 - "$ROOT_DIR" "$HUB_URL" "$GUARD_URL" "$TOKEN_FILE" "$TOKEN_KEYCHAIN" "$REMOTE_ONLY" "$REMOTE_PATTERN" <<'PY'
import json, pathlib, shlex, shutil, sys, time

root, hub_url, guard_url, token_file, token_keychain, remote_only, remote_pattern = sys.argv[1:8]
home = pathlib.Path.home()

tok_env = (
    f"SIGNET_TOKEN_KEYCHAIN={shlex.quote(token_keychain)}"
    if token_keychain
    else f"SIGNET_TOKEN_FILE={shlex.quote(token_file)}"
)
env_parts = [
    f"SIGNET_URL={shlex.quote(hub_url)}",
    f"SIGNET_GUARD_URL={shlex.quote(guard_url)}",
    f"SIGNET_GUARD_REMOTE_ONLY={shlex.quote(remote_only)}",
    tok_env,
    "SIGNET_SERVER=agent-signet",
    "SIGNET_HARNESS=antigravity",
]
if remote_pattern:
    env_parts.insert(0, f"SIGNET_REMOTE_CMD_PATTERN={shlex.quote(remote_pattern)}")

hooks_path = home / ".gemini/config/hooks.json"
if hooks_path.is_file():
    shutil.copy2(hooks_path, hooks_path.with_name(f"hooks.json.bak.{int(time.time())}"))
hooks = json.loads(hooks_path.read_text("utf-8")) if hooks_path.is_file() else {}
hooks["agent-signet-guard"] = {
    "PreInvocation": [
        {
            "type": "command",
            "command": f"SIGNET_GUARD_URL={shlex.quote(guard_url)} python3 {shlex.quote(root + '/adapters/intent_hook.py')}",
            "timeout": 5,
        }
    ],
    "PreToolUse": [
        {
            "matcher": "run_command|call_mcp_tool|mcp_agent-signet_.*|mcp__agent-signet__.*|mcp_agent_signet_.*|mcp__agent_signet__.*|mcp_chrome_devtools_.*|mcp__chrome_devtools__.*|mcp_cua_driver_.*|mcp__cua_driver__.*|mcp_cua-driver_.*|mcp__cua-driver__.*|browser_.*|computer_use|chrome_input|cua_observe|cua_browser|cua_desktop|request_purchase_approval|execute_approved_purchase",
            "hooks": [
                {
                    "type": "command",
                    "command": " ".join(env_parts) + f" python3 {shlex.quote(root + '/adapters/pretool_hook.py')}",
                    "timeout": 45,
                }
            ],
        }
    ],
    "PostToolUse": [
        {
            "matcher": "call_mcp_tool|mcp_chrome_devtools_.*|mcp__chrome_devtools__.*|mcp_cua_driver_.*|mcp__cua_driver__.*|mcp_cua-driver_.*|mcp__cua-driver__.*",
            "hooks": [
                {
                    "type": "command",
                    "command": f"SIGNET_GUARD_URL={shlex.quote(guard_url)} python3 {shlex.quote(root + '/adapters/posttool_hook.py')}",
                    "timeout": 5,
                }
            ],
        }
    ],
}
hooks_path.write_text(json.dumps(hooks, indent=2) + "\n", encoding="utf-8")

# Link hooks.json into any T3 Code Antigravity provider --gemini-dir config folders
t3_agy_root = home / ".t3/userdata/providers/antigravity"
settings_targets = [home / ".gemini/antigravity-cli/settings.json"]
if t3_agy_root.is_dir():
    for child in sorted(t3_agy_root.iterdir()):
        cfg_dir = child / "config"
        if cfg_dir.is_dir():
            t3_hooks = cfg_dir / "hooks.json"
            if t3_hooks.is_symlink() or not t3_hooks.exists():
                if t3_hooks.is_symlink():
                    t3_hooks.unlink()
                t3_hooks.symlink_to(hooks_path)
        acp_dir = child / "antigravity-acp"
        if acp_dir.is_dir():
            settings_targets.append(acp_dir / "settings.json")

home_str = str(home)
ask_rules = ["command(ssh)", "command(scp)"]
base_deny_rules = [
    f"read_file({home_str}/.ssh)",
    f"write_file({home_str}/.ssh)",
    f"read_file({home_str}/.aws)",
    f"read_file({home_str}/.gnupg)",
    f"read_file({home_str}/.agent-signet)",
    f"write_file({home_str}/.agent-signet)",
    f"write_file({home_str}/.gemini/config/hooks.json)",
    f"write_file({home_str}/.gemini/config/mcp_config.json)",
    f"write_file({home_str}/.gemini/antigravity-cli/settings.json)",
    "command(security find-generic-password)",
    "command(security dump-keychain)",
    "command(sudo)",
    "command(rm -rf)",
    "command(git push --force)",
    "command(git push -f)",
    "command(git push --delete)",
]

for settings_path in settings_targets:
    settings_path.parent.mkdir(parents=True, exist_ok=True)
    if settings_path.is_file():
        shutil.copy2(settings_path, settings_path.with_name(f"settings.json.bak.{int(time.time())}"))
        settings = json.loads(settings_path.read_text("utf-8"))
    else:
        settings = {}
    perms = dict(settings.get("permissions") or {})
    ask = list(perms.get("ask") or [])
    for rule in ask_rules:
        if rule not in ask:
            ask.append(rule)
    deny = list(perms.get("deny") or [])
    for rule in base_deny_rules + [f"write_file({settings_path})"]:
        if rule not in deny:
            deny.append(rule)
    perms["ask"] = ask
    perms["deny"] = deny
    settings["permissions"] = perms
    settings_path.write_text(json.dumps(settings, indent=2) + "\n", encoding="utf-8")

print("Installed Agent Signet Local Guard hooks and baseline settings.")
PY

echo "=== Local Guard /healthz ==="
curl -s "${GUARD_URL}/healthz"
echo ""
