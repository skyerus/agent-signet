"""Exercise the installed Codex client against an offline, scripted Responses endpoint."""

from __future__ import annotations

import http.server
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading


def run_codex(turn: str, code: str, url: str, token: str, key: Path) -> str:
    assert url.startswith("http://127.0.0.1:")
    answers = []

    class Fixture(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            results = [v for v in request["input"] if v["type"] == "custom_tool_call_output"]
            if not results:
                js = f"text(await tools.mcp__agent_signet__signet_execute({{code:{json.dumps(code)}}}))"
                item = dict(id="ctc_1", type="custom_tool_call", call_id="call_1", name="exec", input=js)
            else:
                answers.append(json.dumps(results[-1]["output"]))
                item = dict(
                    id="msg_1", type="message", role="assistant", content=[dict(type="output_text", text="Done")]
                )
            events = [
                dict(type="response.created", response=dict(id="r1")),
                dict(type="response.output_item.added", item=item, output_index=0),
                dict(type="response.output_item.done", item=item, output_index=0),
                dict(type="response.completed", response=dict(id="r1", status="completed", output=[item])),
            ]
            sse = "".join("event: " + e["type"] + "\ndata: " + json.dumps(e) + "\n\n" for e in events).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(sse)))
            self.end_headers()
            self.wfile.write(sse)

    with tempfile.TemporaryDirectory() as tmp, http.server.HTTPServer(("127.0.0.1", 0), Fixture) as server:
        home = Path(tmp).resolve()
        bridge = Path(__file__).resolve().parents[1] / "adapters" / "codemode_bridge.py"
        # No live environment, credentials, hook, or external model. Only the
        # disposable demo server is on the fixture's MCP tool allowlist.
        (home / "config.toml").write_text(
            f"""model_provider="fixture"
model="gpt-5.4"
[model_providers.fixture]
name="Fixture"
base_url="http://127.0.0.1:{server.server_port}/v1"
wire_api="responses"
request_max_retries=0
stream_max_retries=0
[features]
code_mode=true
code_mode_only=true
[mcp_servers.agent-signet]
command={json.dumps(sys.executable)}
args=[{json.dumps(str(bridge))}]
[mcp_servers.agent-signet.tools.signet_execute]
approval_mode="approve"
[mcp_servers.agent-signet.env]
PYTHONPATH={json.dumps(str(bridge.parents[1] / "src"))}
SIGNET_URL={json.dumps(url)}
SIGNET_TOKEN={json.dumps(token)}
SIGNET_HOST_KEY_FILE={json.dumps(str(key))}
SIGNET_ALLOW_CODEX_EXEC="1"
CODEX_HOME={json.dumps(str(home))}
"""
        )
        threading.Thread(target=server.serve_forever, kwargs=dict(poll_interval=0.02), daemon=True).start()
        try:
            proc = subprocess.run(
                ["codex", "exec", "--skip-git-repo-check", "--sandbox", "read-only", turn],
                cwd=home,
                env={
                    "HOME": str(home),
                    "CODEX_HOME": str(home),
                    "TMPDIR": str(home),
                    "PATH": os.environ["PATH"],
                    "TERM": "dumb",
                },
                capture_output=True,
                text=True,
                timeout=30,
            )
            if proc.returncode or len(answers) != 1:
                raise AssertionError(proc.stderr[-750:])
            return answers[0]
        finally:
            server.shutdown()
