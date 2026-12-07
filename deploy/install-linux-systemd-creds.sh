#!/usr/bin/env bash
# Reproducible Linux VPS migration script for Agent Signet systemd encrypted credentials:
#   1. Initializes systemd host credential key (`/var/lib/systemd/credential.secret`) if absent.
#   2. Encrypts every Hermes profile's `signet.token` into `/etc/credstore.encrypted/signet-<profile>.cred` (0400).
#   3. Switches each profile's `config.yaml` from `SIGNET_TOKEN_FILE` to `SIGNET_TOKEN_CREDENTIAL: signet-<profile>`.
#   4. Installs systemd `LoadCredentialEncrypted=` drop-ins on `hermes-gateway.service` and
#      `riptide-acp-daemon.service` (when present) so tokens live only in each service's private in-memory
#      `$CREDENTIALS_DIRECTORY` tmpfs.
#   5. Reloads systemd, restarts active services, verifies every profile decrypts & authenticates against
#      the local Signet Hub (`HTTP 200 /v1/toc`), and removes the old plaintext `signet.token` files.
#
# Optional env overrides:
#   HERMES_ROOT        default: /root/.hermes
#   SIGNET_HUB_URL     default: http://127.0.0.1:8787
#   CREDSTORE_DIR      default: /etc/credstore.encrypted
#   SYSTEMD_UNITS      default: "hermes-gateway.service riptide-acp-daemon.service"
#   KEEP_PLAINTEXT     default: 0 (set to 1 to skip deleting old signet.token files)
set -euo pipefail

HERMES_ROOT="${HERMES_ROOT:-/root/.hermes}"
SIGNET_HUB_URL="${SIGNET_HUB_URL:-http://127.0.0.1:8787}"
CREDSTORE_DIR="${CREDSTORE_DIR:-/etc/credstore.encrypted}"
SYSTEMD_UNITS="${SYSTEMD_UNITS:-hermes-gateway.service riptide-acp-daemon.service}"
KEEP_PLAINTEXT="${KEEP_PLAINTEXT:-0}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if ! command -v systemd-creds >/dev/null 2>&1; then
  echo "ERROR: systemd-creds is required (systemd 250+)." >&2
  exit 1
fi

if [ ! -e /var/lib/systemd/credential.secret ]; then
  systemd-creds setup
fi

mkdir -p "$CREDSTORE_DIR"
chmod 700 "$CREDSTORE_DIR"

python3 - "$ROOT_DIR" "$HERMES_ROOT" "$SIGNET_HUB_URL" "$CREDSTORE_DIR" "$SYSTEMD_UNITS" "$KEEP_PLAINTEXT" <<'PY'
import os
import pathlib
import re
import shutil
import subprocess
import sys
import time
import urllib.request

root_dir, hermes_root_s, hub_url, credstore_s, units_s, keep_plain = sys.argv[1:7]
sys.path.insert(0, str(pathlib.Path(root_dir) / "src"))
from agent_signet import token_store

hermes_root = pathlib.Path(hermes_root_s)
credstore = pathlib.Path(credstore_s)
os.environ["SIGNET_SYSTEMD_CREDSTORE_DIR"] = str(credstore)

# Discover profiles: main + profiles/*
profiles: list[tuple[str, pathlib.Path]] = [("main", hermes_root)]
prof_dir = hermes_root / "profiles"
if prof_dir.is_dir():
    for child in sorted(prof_dir.iterdir()):
        if child.is_dir() and ((child / "signet.token").is_file() or (child / "config.yaml").is_file()):
            profiles.append((child.name, child))

encrypted_creds: list[tuple[str, pathlib.Path, pathlib.Path | None]] = []
ts = int(time.time())

for slug, pdir in profiles:
    cred_name = f"signet-{re.sub(r'[^A-Za-z0-9._-]', '-', slug)}"
    tok_path = pdir / "signet.token"
    cred_path = credstore / f"{cred_name}.cred"

    if tok_path.is_file():
        raw = tok_path.read_text("utf-8").strip()
        if not raw:
            continue
        token_store.store_token(cred_name, raw)
        encrypted_creds.append((cred_name, cred_path, tok_path))
    elif cred_path.is_file():
        encrypted_creds.append((cred_name, cred_path, None))
    else:
        continue

    # Update profile config.yaml SIGNET_TOKEN_FILE -> SIGNET_TOKEN_CREDENTIAL
    cfg_path = pdir / "config.yaml"
    if cfg_path.is_file():
        cfg_text = cfg_path.read_text("utf-8")
        pattern = re.compile(r"^(\s*)SIGNET_TOKEN_FILE\s*:.*$", re.MULTILINE)
        if pattern.search(cfg_text):
            shutil.copy2(cfg_path, cfg_path.with_name(f"config.yaml.bak.creds.{ts}"))
            new_text = pattern.sub(rf"\1SIGNET_TOKEN_CREDENTIAL: {cred_name}", cfg_text)
            cfg_path.write_text(new_text, encoding="utf-8")

if not encrypted_creds:
    print("No Hermes signet.token or encrypted credentials found; nothing to do.")
    sys.exit(0)

# Update Gemini/Antigravity & Riptide host configs that still point at migrated plaintext signet.token files
token_file_to_cred = {
    str(pdir / "signet.token"): f"signet-{re.sub(r'[^A-Za-z0-9._-]', '-', slug)}"
    for slug, pdir in profiles
    if (credstore / f"signet-{re.sub(r'[^A-Za-z0-9._-]', '-', slug)}.cred").is_file()
}
import json as _json

gemini_hooks = pathlib.Path("/root/.gemini/config/hooks.json")
if gemini_hooks.is_file():
    raw_hooks = gemini_hooks.read_text("utf-8")
    updated_hooks = re.sub(
        r'SIGNET_TOKEN_FILE=\\?"\$\{SIGNET_TOKEN_FILE:-/root/\.hermes/signet\.token\}\\?"',
        lambda m: m.group(0).replace("SIGNET_TOKEN_FILE", "SIGNET_TOKEN_CREDENTIAL").replace("/root/.hermes/signet.token", "signet-main"),
        raw_hooks,
    )
    if updated_hooks != raw_hooks:
        shutil.copy2(gemini_hooks, gemini_hooks.with_name(f"hooks.json.bak.creds.{ts}"))
        gemini_hooks.write_text(updated_hooks, encoding="utf-8")
        print(f"Updated {gemini_hooks}")

gemini_mcp = pathlib.Path("/root/.gemini/config/mcp_config.json")
if gemini_mcp.is_file():
    try:
        mcp_data = _json.loads(gemini_mcp.read_text("utf-8"))
        changed = False
        for srv in (mcp_data.get("mcpServers") or {}).values():
            env = srv.get("env") if isinstance(srv, dict) else None
            if isinstance(env, dict) and env.get("SIGNET_TOKEN_FILE") in token_file_to_cred:
                cred = token_file_to_cred[env.pop("SIGNET_TOKEN_FILE")]
                env["SIGNET_TOKEN_CREDENTIAL"] = cred
                changed = True
        if changed:
            shutil.copy2(gemini_mcp, gemini_mcp.with_name(f"mcp_config.json.bak.creds.{ts}"))
            gemini_mcp.write_text(_json.dumps(mcp_data, indent=2) + "\n", encoding="utf-8")
            print(f"Updated {gemini_mcp}")
    except Exception as exc:
        print(f"WARNING: could not migrate {gemini_mcp}: {exc}")

riptide_runtime = pathlib.Path("/etc/riptide/hermes-execution-runtime.json")
if riptide_runtime.is_file():
    try:
        rt_data = _json.loads(riptide_runtime.read_text("utf-8"))
        changed = False
        for srv in rt_data.get("mcp_servers") or []:
            env = srv.get("env") if isinstance(srv, dict) else None
            if isinstance(env, list):
                for item in env:
                    if isinstance(item, dict) and item.get("name") == "SIGNET_TOKEN_FILE" and item.get("value") in token_file_to_cred:
                        item["name"] = "SIGNET_TOKEN_CREDENTIAL"
                        item["value"] = token_file_to_cred[item["value"]]
                        changed = True
        if changed:
            shutil.copy2(riptide_runtime, riptide_runtime.with_name(f"hermes-execution-runtime.json.bak.creds.{ts}"))
            riptide_runtime.write_text(_json.dumps(rt_data, indent=2) + "\n", encoding="utf-8")
            print(f"Updated {riptide_runtime}")
    except Exception as exc:
        print(f"WARNING: could not migrate {riptide_runtime}: {exc}")

# Verify every encrypted credential decrypts and authenticates against the local Signet Hub BEFORE touching services
for cred_name, cred_path, _ in encrypted_creds:
    tok = token_store.load_token(cred_name)
    if not tok:
        raise RuntimeError(f"Failed to decrypt {cred_name} from {cred_path}")
    req = urllib.request.Request(
        f"{hub_url.rstrip('/')}/v1/toc",
        headers={"Authorization": f"Bearer {tok}"},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        if resp.status != 200:
            raise RuntimeError(f"Hub rejected {cred_name}: HTTP {resp.status}")
    print(f"Verified encrypted credential {cred_name} -> Hub HTTP 200")

# Install systemd LoadCredentialEncrypted drop-ins for each existing unit
dropin_lines = ["[Service]"]
for cred_name, cred_path, _ in encrypted_creds:
    dropin_lines.append(f"LoadCredentialEncrypted={cred_name}:{cred_path}")
dropin_body = "\n".join(dropin_lines) + "\n"

updated_units: list[str] = []
for unit in units_s.split():
    unit_file = pathlib.Path("/etc/systemd/system") / unit
    if not unit_file.is_file():
        continue
    dropin_dir = pathlib.Path("/etc/systemd/system") / f"{unit}.d"
    dropin_dir.mkdir(parents=True, exist_ok=True)
    (dropin_dir / "signet-creds.conf").write_text(dropin_body, encoding="utf-8")
    updated_units.append(unit)
    print(f"Installed systemd drop-in: {dropin_dir / 'signet-creds.conf'}")

if updated_units:
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    for unit in updated_units:
        active = subprocess.run(["systemctl", "is-active", "--quiet", unit]).returncode == 0
        if active:
            subprocess.run(["systemctl", "restart", unit], check=True)
            print(f"Restarted {unit}")

# Remove plaintext signet.token files only after decryption, Hub auth, and service restarts succeed
if keep_plain != "1":
    for cred_name, _, tok_path in encrypted_creds:
        if tok_path is not None and tok_path.is_file():
            tok_path.unlink()
            print(f"Deleted plaintext {tok_path}")

print(f"Migration complete: {len(encrypted_creds)} credentials active via systemd LoadCredentialEncrypted.")
PY
