"""Tests for cross-platform (Windows + POSIX) hook command wiring and CLI flag overrides."""

from __future__ import annotations

import http.server
import io
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from agent_signet import cli

REPO_ROOT = Path(__file__).resolve().parent.parent
PRETOOL_HOOK = REPO_ROOT / "adapters" / "pretool_hook.py"
POSTTOOL_HOOK = REPO_ROOT / "adapters" / "posttool_hook.py"


class TestCrossPlatformHookWiring(unittest.TestCase):
    def test_windows_hook_commands_omit_posix_env_prefixes_and_quote_spaces(self) -> None:
        cmd = cli._build_pretool_hook_command(
            r"C:\Program Files\Python312\python.exe",
            Path(r"E:\Codex\agent signet\adapters\pretool_hook.py"),
            hub_url="http://127.0.0.1:8787",
            guard_url="http://127.0.0.1:8788",
            keychain="eric-win",
            server="agent-signet",
            harness="antigravity",
            escalation_mode="conversational_deny",
            platform_name="win32",
        )
        self.assertTrue(cmd.startswith(r'"C:\Program Files\Python312\python.exe"'))
        self.assertNotIn("SIGNET_URL=", cmd)
        self.assertNotIn("SIGNET_TOKEN_KEYCHAIN=", cmd)
        self.assertNotIn("SIGNET_HARNESS=", cmd)
        self.assertIn("--hub-url http://127.0.0.1:8787", cmd)
        self.assertIn("--guard-url http://127.0.0.1:8788", cmd)
        self.assertIn("--keychain eric-win", cmd)
        self.assertIn("--server agent-signet", cmd)
        self.assertIn("--harness antigravity", cmd)
        self.assertIn("--escalation-mode conversational_deny", cmd)

        post_cmd = cli._build_posttool_hook_command(
            r"C:\Program Files\Python312\python.exe",
            Path(r"E:\Codex\agent-signet\adapters\posttool_hook.py"),
            guard_url="http://127.0.0.1:8788",
            platform_name="win32",
        )
        self.assertTrue(post_cmd.startswith(r'"C:\Program Files\Python312\python.exe"'))
        self.assertNotIn("SIGNET_GUARD_URL=", post_cmd)
        self.assertIn("--guard-url http://127.0.0.1:8788", post_cmd)

    def test_hook_upgrade_preserves_independent_guards(self) -> None:
        other = {"matcher": "Bash", "hooks": [{"command": "check-commands"}]}
        observer = {"command": "log-mcp"}
        old = {"command": "python /opt/signet/pretool_hook.py --server agent-signet --harness codex"}
        original = {"command": "SIGNET_SERVER=agent-signet SIGNET_HARNESS=codex python3 /opt/signet/pretool_hook.py"}
        shared = {"matcher": "mcp__agent-signet__.*", "hooks": [observer, old, original]}
        current = {"matcher": "^mcp__agent[-_]signet__.*$", "hooks": [old]}
        self.assertEqual(
            cli._other_pretool_hooks({"PreToolUse": [other, shared, current]}),
            [other, {**shared, "hooks": [observer]}],
        )

    def test_connect_wires_all_harnesses_without_posix_env_prefixes(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="signet-connect-test-"))
        try:
            (tmp / ".gemini" / "config").mkdir(parents=True)
            (tmp / ".codex").mkdir(parents=True)
            (tmp / ".claude").mkdir(parents=True)

            with mock.patch.object(Path, "home", return_value=tmp), mock.patch("sys.stdout", new_callable=io.StringIO):
                rc = cli.main(
                    [
                        "connect",
                        "--harness",
                        "auto",
                        "--keychain",
                        "eric-win",
                        "--hub-url",
                        "http://127.0.0.1:8787",
                        "--guard-url",
                        "http://127.0.0.1:8788",
                    ]
                )
            self.assertEqual(rc, 0)

            agy_hooks = json.loads((tmp / ".gemini" / "config" / "hooks.json").read_text("utf-8"))
            agy_pre = agy_hooks["agent-signet-guard"]["PreToolUse"][0]["hooks"][0]["command"]
            agy_post = agy_hooks["agent-signet-guard"]["PostToolUse"][0]["hooks"][0]["command"]
            codex_hooks = json.loads((tmp / ".codex" / "hooks.json").read_text("utf-8"))
            matcher = codex_hooks["hooks"]["PreToolUse"][0]["matcher"]
            self.assertRegex("mcp__agent-signet__signet_execute", matcher)
            self.assertRegex("mcp__agent_signet__signet_execute", matcher)
            self.assertNotRegex("mcp__other__signet_execute", matcher)
            codex_pre = codex_hooks["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
            claude_settings = json.loads((tmp / ".claude" / "settings.json").read_text("utf-8"))
            claude_pre = claude_settings["hooks"]["PreToolUse"][0]["hooks"][0]["command"]

            for cmd_str in (agy_pre, agy_post, codex_pre, claude_pre):
                self.assertNotIn("SIGNET_URL=", cmd_str)
                self.assertNotIn("SIGNET_TOKEN_KEYCHAIN=", cmd_str)
                self.assertNotIn("SIGNET_GUARD_URL=", cmd_str)
                self.assertNotIn("SIGNET_HARNESS=", cmd_str)

            self.assertIn("--harness antigravity", agy_pre)
            self.assertIn("--keychain eric-win", agy_pre)
            self.assertIn("--guard-url http://127.0.0.1:8788", agy_post)
            self.assertIn("--harness codex", codex_pre)
            self.assertIn("--harness claude", claude_pre)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_pretool_hook_accepts_cli_flags_without_signet_env_vars(self) -> None:
        received: dict[str, object] = {}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                received["path"] = self.path
                received["auth"] = self.headers.get("Authorization")
                received["body"] = json.loads(self.rfile.read(length).decode("utf-8"))
                out = json.dumps({"decision": "allow", "reason": "ok via cli flags"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        t.start()

        tmp = Path(tempfile.mkdtemp(prefix="signet-hook-flag-test-"))
        try:
            tok_file = tmp / "tok"
            tok_file.write_text("asig_cli_flag_test_token\n", encoding="utf-8")
            cmd_str = cli._build_pretool_hook_command(
                sys.executable,
                PRETOOL_HOOK,
                hub_url=f"http://127.0.0.1:{port}",
                token_file=str(tok_file),
                server="agent-signet",
                harness="antigravity",
                escalation_mode="conversational_deny",
            )
            # Only the host credential is injected separately from agent CLI flags.
            clean_env = {k: v for k, v in os.environ.items() if not k.startswith(("SIGNET_", "AGENT_HUB_"))}
            key = tmp / "host.key"
            key.write_text(os.urandom(32).hex(), encoding="ascii")
            clean_env["SIGNET_HOST_KEY_FILE"] = str(key)
            payload = {
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "agent-signet",
                        "ToolName": "signet_execute",
                        "Arguments": {"code": "print('Sable House — Brand Assets')"},
                    },
                },
                "lastUserInput": "Upload Sable House — Brand Assets to Drive",
                "conversationId": "conv-win-1",
            }
            argv = shlex.split(cmd_str) if sys.platform != "win32" else cmd_str
            proc = subprocess.run(
                argv,
                input=json.dumps(payload),
                text=True,
                capture_output=True,
                env=clean_env,
                check=True,
            )
            resp = json.loads(proc.stdout)
            self.assertEqual(resp.get("decision"), "auto_approve")
            self.assertEqual(received.get("path"), "/v1/evaluate")
            self.assertEqual(received.get("auth"), "Bearer asig_cli_flag_test_token")
        finally:
            srv.shutdown()
            srv.server_close()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_posttool_hook_accepts_guard_url_cli_flag(self) -> None:
        received: dict[str, object] = {}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                received["path"] = self.path
                received["body"] = json.loads(self.rfile.read(length).decode("utf-8"))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        t.start()
        try:
            cmd_str = cli._build_posttool_hook_command(
                sys.executable,
                POSTTOOL_HOOK,
                guard_url=f"http://127.0.0.1:{port}",
            )
            clean_env = {k: v for k, v in os.environ.items() if not k.startswith(("SIGNET_", "AGENT_HUB_"))}
            payload = {
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {"ServerName": "chrome_devtools", "ToolName": "take_snapshot", "Arguments": {"pageId": "1"}},
                },
                "toolResult": "uid=1_0 RootWebArea 'Example'",
                "conversationId": "conv-post-1",
            }
            argv = shlex.split(cmd_str) if sys.platform != "win32" else cmd_str
            proc = subprocess.run(
                argv,
                input=json.dumps(payload),
                text=True,
                capture_output=True,
                env=clean_env,
                check=True,
            )
            self.assertEqual(json.loads(proc.stdout), {})
            self.assertEqual(received.get("path"), "/v1/browser/observe")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
