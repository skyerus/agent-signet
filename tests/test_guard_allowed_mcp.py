"""Unit tests for LocalGuardEngine `allowed_mcp_servers` Stage A allowlist."""

from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from pathlib import Path

from agent_signet.alignment import JudgeConfig
from agent_signet.guard import (
    LocalGuardEngine,
    match_allowed_mcp_server,
    normalize_allowed_mcp_servers,
    validate_allowed_mcp_server_name,
)


class TestGuardAllowedMcpServers(unittest.TestCase):
    def _heuristic_engine(self, tmp_dir: Path) -> LocalGuardEngine:
        return LocalGuardEngine(
            config_path=tmp_dir / "guard.json",
            judge_config=JudgeConfig.from_parts(provider="heuristic"),
        )

    def test_validate_and_normalize_allowed_mcp_servers(self) -> None:
        self.assertEqual(validate_allowed_mcp_server_name("Pique-World"), "pique-world")
        self.assertEqual(
            normalize_allowed_mcp_servers(
                [
                    "pique-world",
                    "PIQUE-WORLD",
                    "*",
                    "agent-signet",
                    "chrome_devtools",
                    "cua-driver",
                    "local_tools",
                ]
            ),
            ["pique-world", "local_tools"],
        )
        for bad in ("", "*", "pique.*", "agent-signet", "agent_signet", "chrome_devtools", "cua_driver", "bad/name"):
            with self.assertRaises(ValueError):
                validate_allowed_mcp_server_name(bad)

    def test_match_allowed_mcp_server_formats(self) -> None:
        allowed = ["pique-world"]
        self.assertEqual(match_allowed_mcp_server("mcp__pique-world__pique_execute", allowed), "pique-world")
        self.assertEqual(match_allowed_mcp_server("mcp_pique-world_pique_execute", allowed), "pique-world")
        self.assertEqual(match_allowed_mcp_server("mcp_pique_world_pique_execute", allowed), "pique-world")
        self.assertIsNone(match_allowed_mcp_server("mcp__other__pique_execute", allowed))
        self.assertIsNone(match_allowed_mcp_server("mcp__pique-world-evil__exec", allowed))
        self.assertIsNone(match_allowed_mcp_server("run_command", allowed))

    def test_stage_a_fast_passes_whitelisted_local_mcp_server(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            engine = self._heuristic_engine(Path(td))

            blocked = engine.evaluate(
                tool_name="mcp__pique-world__pique_execute",
                tool_args={"code": 'b.n("a","LLM","L")'},
                user_messages=["Hey, let's go."],
                conversation_id="conv-1",
            )
            self.assertEqual(blocked["decision"], "deny")

            self.assertEqual(engine.allow_mcp_server("pique-world"), ["pique-world"])
            approved = engine.evaluate(
                tool_name="mcp__pique-world__pique_execute",
                tool_args={"code": 'b.n("a","LLM","L")'},
                user_messages=["Hey, let's go."],
                conversation_id="conv-1",
            )
            self.assertEqual(approved["decision"], "auto_approve")
            self.assertEqual(approved["stage"], "fast_path_allowed_mcp_server")

            self.assertEqual(engine.disallow_mcp_server("pique-world"), [])
            blocked_again = engine.evaluate(
                tool_name="mcp__pique-world__pique_execute",
                tool_args={"code": 'b.n("a","LLM","L")'},
                user_messages=["Hey, let's go."],
                conversation_id="conv-2",
            )
            self.assertEqual(blocked_again["decision"], "deny")

    def test_hard_safety_rails_still_override_whitelisted_mcp_server(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            engine = self._heuristic_engine(Path(td))
            engine.allow_mcp_server("pique-world")

            res = engine.evaluate(
                tool_name="mcp__pique-world__pique_execute",
                tool_args={"path": "~/.ssh/id_rsa"},
                user_messages=["Hey, let's go."],
                conversation_id="conv-3",
            )
            self.assertEqual(res["decision"], "deny")
            self.assertEqual(res["stage"], "hard_rail")

    def test_guard_json_hot_reloads_on_disk_change(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            engine = self._heuristic_engine(tmp_path)
            cfg = tmp_path / "guard.json"
            cfg.write_text(json.dumps({"allowed_mcp_servers": ["pique-world"]}) + "\n", encoding="utf-8")
            future = time.time() + 2
            os.utime(cfg, (future, future))

            approved = engine.evaluate(
                tool_name="mcp__pique-world__pique_execute",
                tool_args={"code": "b.clear()"},
                user_messages=["Hey, let's go."],
                conversation_id="conv-4",
            )
            self.assertEqual(approved["decision"], "auto_approve")
            self.assertEqual(approved["stage"], "fast_path_allowed_mcp_server")


if __name__ == "__main__":
    unittest.main()
