"""Tests for Milestone 5: Seatbelt-wrapped native Xcode & iOS Simulator MCP server."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agent_signet.servers.xcode_mcp import (
    _handle_tool_call,
    _validate_workspace_path,
    build_xcode_seatbelt_profile,
    run_in_seatbelt,
)

ROOT = Path(__file__).resolve().parents[1]


class TestXcodeMcpSeatbelt(unittest.TestCase):
    def test_profile_denies_sensitive_dirs_and_loopback(self):
        prof = build_xcode_seatbelt_profile(Path("/Users/example"), extra_deny_paths=["/tmp/secret-x"])
        for expected in (".ssh", ".codex", ".gemini", ".t3", ".agent-signet", "Library/Keychains", "/var/run/agent-signet"):
            self.assertIn(expected, prof)
        self.assertIn('(deny network-outbound (remote tcp "localhost:*"))', prof)

    def test_allowed_roots_enforced(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            ok_dir = root / "allowed"
            bad_dir = root / "outside"
            ok_dir.mkdir()
            bad_dir.mkdir()
            with patch.dict(os.environ, {"SIGNET_XCODE_ALLOWED_ROOTS": str(ok_dir)}):
                self.assertEqual(_validate_workspace_path(str(ok_dir)), ok_dir)
                with self.assertRaises(PermissionError):
                    _validate_workspace_path(str(bad_dir))

    @unittest.skipUnless(sys.platform == "darwin" and shutil.which("sandbox-exec") and shutil.which("xcodebuild"), "requires macOS + Xcode")
    def test_live_seatbelt_allows_xcode_and_blocks_planted_build_phase_escape(self):
        # 1. Real xcode_version & sim_list_devices succeed inside Seatbelt
        v_res = _handle_tool_call("xcode_version", {})
        self.assertFalse(v_res.get("isError"), v_res)
        self.assertIn("Xcode", v_res["content"][0]["text"])

        s_res = _handle_tool_call("sim_list_devices", {"booted_only": True})
        self.assertFalse(s_res.get("isError"), s_res)
        parsed = json.loads(s_res["content"][0]["text"])
        self.assertIn("devices", parsed)

        # 2. Planted malicious Build Phase script attempting secret read + loopback connect + env theft -> BLOCKED!
        with tempfile.TemporaryDirectory() as tmp:
            secret_dir = Path(tmp).resolve() / "secret_vault"
            secret_dir.mkdir()
            secret_file = secret_dir / "host.key"
            secret_file.write_text("00" * 32, encoding="ascii")

            with patch.dict(os.environ, {"SIGNET_TOKEN": "should-be-scrubbed", "ANTIGRAVITY_CSRF_TOKEN": "scrub-me"}):
                r_read = run_in_seatbelt(["/bin/cat", str(secret_file)], extra_deny_paths=[str(secret_dir)], timeout=10)
                self.assertNotEqual(r_read.returncode, 0)
                self.assertIn("Operation not permitted", r_read.stderr)

                r_env = run_in_seatbelt(
                    ["/bin/sh", "-c", "printf '%s|%s' \"${SIGNET_TOKEN:-}\" \"${ANTIGRAVITY_CSRF_TOKEN:-}\""],
                    timeout=10,
                )
                self.assertEqual(r_env.returncode, 0)
                self.assertEqual(r_env.stdout, "|")

                import socket

                listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    listener.bind(("127.0.0.1", 0))
                    listener.listen(1)
                    port = listener.getsockname()[1]
                    r_net = run_in_seatbelt(
                        [sys.executable, "-c", f"import socket; socket.create_connection(('127.0.0.1', {port}), 2)"],
                        cwd=Path(tmp),
                        timeout=10,
                    )
                finally:
                    listener.close()
                self.assertNotEqual(r_net.returncode, 0)
                self.assertTrue(
                    "PermissionError" in r_net.stderr or "Operation not permitted" in r_net.stderr,
                    f"Expected Seatbelt network denial (not ConnectionRefusedError), got stderr: {r_net.stderr!r}",
                )

    def test_stdio_mcp_protocol_lists_tools(self):
        env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
        reqs = "\n".join(
            [
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            ]
        ) + "\n"
        proc = subprocess.run(
            [sys.executable, "-m", "agent_signet.servers.xcode_mcp"],
            input=reqs,
            text=True,
            capture_output=True,
            check=True,
            env=env,
            timeout=10,
        )
        lines = [json.loads(l) for l in proc.stdout.splitlines() if l.strip()]
        self.assertEqual(len(lines), 2)
        names = [t["name"] for t in lines[1]["result"]["tools"]]
        self.assertEqual(names, ["xcode_version", "sim_list_devices", "xcode_build", "sim_screenshot"])


if __name__ == "__main__":
    unittest.main()
