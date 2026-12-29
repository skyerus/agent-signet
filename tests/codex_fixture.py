"""Exercise the installed Codex client against an offline, scripted Responses endpoint."""

from __future__ import annotations

import http.server
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading


def run_codex(turn: str, code: str, url: str, token: str, key: Path, *, yield_delay_ms: int = 0) -> str:
    assert url.startswith("http://127.0.0.1:")
    bridge = Path(__file__).resolve().parents[1] / "adapters" / "codemode_bridge.py"
    return run_mcp(
        turn,
        "agent-signet",
        "signet_execute",
        {"code": code},
        bridge,
        {"SIGNET_URL": url, "SIGNET_TOKEN": token, "SIGNET_HOST_KEY_FILE": str(key)},
        yield_delay_ms=yield_delay_ms,
    )


def run_mcp(
    turn: str,
    name: str,
    tool: str,
    arguments: dict,
    bridge: Path,
    env: dict,
    *,
    yield_delay_ms: int = 0,
) -> str:
    answers = []
    wait_seq = 0

    class Fixture(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            nonlocal wait_seq
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            results = [v for v in request["input"] if v["type"] in ("custom_tool_call_output", "function_call_output")]
            if not results:
                js = f"text(await tools.mcp__{name.replace('-', '_')}__{tool}({json.dumps(arguments)}))"
                if yield_delay_ms > 0:
                    js = (
                        '// @exec: {"yield_time_ms": 10}\n'
                        f"await new Promise(r => setTimeout(r, {int(yield_delay_ms)}));\n"
                        + js
                    )
                item = dict(id="ctc_1", type="custom_tool_call", call_id="call_1", name="exec", input=js)
            else:
                last_out = results[-1]["output"]
                first_txt = (
                    last_out
                    if isinstance(last_out, str)
                    else (last_out[0]["text"] if isinstance(last_out, list) and last_out else "")
                )
                running = re.match(r"^Script running with cell ID ([^\n]+)", str(first_txt))
                if running:
                    wait_seq += 1
                    item = dict(
                        id=f"fc_wait_{wait_seq}",
                        type="function_call",
                        call_id=f"call_wait_{wait_seq}",
                        name="wait",
                        arguments=json.dumps({"cell_id": running.group(1), "yield_time_ms": 10000}),
                    )
                else:
                    answers.append(json.dumps(last_out))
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
        merged_env = {
            "PYTHONPATH": str(bridge.parents[1] / "src"),
            "SIGNET_ALLOW_CODEX_EXEC": "1",
            **env,
            "CODEX_HOME": str(home),
        }
        config = "\n".join(f"{k}={json.dumps(v)}" for k, v in merged_env.items())
        # No live environment, credentials, hook, or external model. Only the
        # disposable test server is on the fixture's MCP tool allowlist.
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
plugins=false
apps=false
code_mode=true
code_mode_only=true
[mcp_servers.{name}]
command={json.dumps(sys.executable)}
args=[{json.dumps(str(bridge))}]
[mcp_servers.{name}.tools.{tool}]
approval_mode="approve"
[mcp_servers.{name}.env]
{config}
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
                timeout=65,
            )
            if proc.returncode or len(answers) != 1:
                raise AssertionError(proc.stderr[-750:])
            return answers[0]
        finally:
            server.shutdown()
