"""Private stdio MCP server on the protected Codex host. Never run in the agent shell."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from agent_signet.release_intent import REVISION, TOOL, request

SCHEMA = {
    "name": TOOL,
    "description": "Deploy a CI-verified Agent Signet commit to production if the user asked for it.",
    "inputSchema": {
        "type": "object", "additionalProperties": False, "required": ["base", "commit"],
        "properties": {k: {"type": "string", "pattern": "^" + REVISION.pattern + "$"} for k in ("base", "commit")},
    },
}


def call(params: dict) -> dict:
    if params.get("name") != TOOL:
        raise ValueError("Unknown release tool.")
    packet = request(params.get("_meta", {}), params["arguments"], ROOT / "release.key")
    # The operator pins the destination, SSH host key and forced command outside the workspace.
    result = subprocess.run(
        [ROOT / "transport"], input=packet, capture_output=True, check=True, timeout=120, cwd=ROOT
    )
    receipt = json.loads(result.stdout)
    if receipt.get("commit") != params["arguments"]["commit"] or receipt.get("status") != "deployed":
        raise ValueError("No matching deployment receipt.")
    return {"content": [{"type": "text", "text": f"Deployed Signet {receipt['commit']}."}]}


def dispatch(msg: dict) -> dict:
    method, params = msg["method"], msg.get("params", {})
    if method == "initialize":
        result = {
            "protocolVersion": params.get("protocolVersion", "2025-03-26"),
            "capabilities": {"tools": {}}, "serverInfo": {"name": "signet-release", "version": "1"},
        }
    elif method == "tools/list":
        result = {"tools": [SCHEMA]}
    elif method == "tools/call":
        try:
            result = call(params)
        except Exception:
            # Surface no credentials, transcript, provider stderr or user-controlled content.
            result = {"isError": True, "content": [{"type": "text", "text":
                      "Deployment unconfirmed. Check the protected release audit before retrying."}]}
    elif method == "ping":
        result = {}
    else:
        return {"error": {"code": -32601, "message": "Method not found"}}
    return {"result": result}


if __name__ == "__main__":
    for line in sys.stdin.buffer:
        msg = json.loads(line)
        if "id" in msg:
            print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], **dispatch(msg)}), flush=True)
