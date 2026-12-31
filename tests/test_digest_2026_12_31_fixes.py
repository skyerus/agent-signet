"""Regression tests for 2026-12-31 Agent Signet daily patterns digest fixes."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from agent_signet.alignment import JudgeConfig
from agent_signet.guard import LocalGuardEngine
from agent_signet.servers import elevenlabs_mcp

ROOT = Path(__file__).resolve().parents[1]


def _load_codemode_bridge():
    spec = importlib.util.spec_from_file_location(
        "codemode_bridge_digest_2026_12_31_test",
        ROOT / "adapters" / "codemode_bridge.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


codemode_bridge = _load_codemode_bridge()


class TestDigest20261231CodeModeTracebackContext(unittest.TestCase):
    def _run_code(self, code: str) -> tuple[dict, list[dict]]:
        recorded: list[dict] = []
        bridge = codemode_bridge.CodeModeBridge("http://127.0.0.1:8787", "test-token")
        with mock.patch.object(bridge, "_emit_telemetry", side_effect=recorded.append):
            try:
                res = bridge.handle_execute({"code": code, "intent": "test digest traceback"})
            finally:
                bridge.close()
        return res, recorded

    def test_bare_assert_surfaces_source_line_expression_and_drops_runner_frame(self) -> None:
        code = (
            "payload = {'status': 'PENDING', 'version': 1}\n"
            "assert payload['status'] == 'ACTIVE'\n"
        )
        out, telemetry = self._run_code(code)
        self.assertTrue(out.get("isError"), out)
        txt = out["content"][0]["text"]
        self.assertNotIn('File "<string>"', txt)
        self.assertIn('File "<signet_execute>", line 2, in <module>', txt)
        self.assertIn("    assert payload['status'] == 'ACTIVE'", txt)
        self.assertIn("AssertionError: payload['status'] == 'ACTIVE'", txt)
        self.assertEqual(len(telemetry), 1)
        self.assertEqual(telemetry[0]["event_type"], "execute_error")
        self.assertIn("AssertionError: payload['status'] == 'ACTIVE'", telemetry[0]["error_text"])

    def test_multiline_bare_assert_surfaces_full_expression(self) -> None:
        code = (
            "res = {'status': 'PENDING', 'count': 0}\n"
            "assert (\n"
            "    res.get('status') == 'ACTIVE'\n"
            "    and res.get('count', 0) > 0\n"
            ")\n"
        )
        out, _ = self._run_code(code)
        self.assertTrue(out.get("isError"), out)
        txt = out["content"][0]["text"]
        self.assertNotIn('File "<string>"', txt)
        self.assertIn("AssertionError: res.get('status') == 'ACTIVE' and res.get('count', 0) > 0", txt)

    def test_assert_with_custom_message_preserves_message_and_adds_source_line(self) -> None:
        code = "x = 1\nassert x == 2, 'expected two'\n"
        out, _ = self._run_code(code)
        self.assertTrue(out.get("isError"), out)
        txt = out["content"][0]["text"]
        self.assertIn("    assert x == 2, 'expected two'", txt)
        self.assertIn("AssertionError: expected two", txt)
        self.assertNotIn("AssertionError: x == 2", txt)

    def test_same_line_multiple_asserts_do_not_misattribute_expression(self) -> None:
        code = "a, b = 1, 2\nassert a == 1; assert b == 3\n"
        out, _ = self._run_code(code)
        self.assertTrue(out.get("isError"), out)
        txt = out["content"][0]["text"]
        self.assertIn("    assert a == 1; assert b == 3", txt)
        self.assertIn("AssertionError: assert a == 1; assert b == 3", txt)

    def test_explicit_raise_assertionerror_shows_source_line_without_invented_expr(self) -> None:
        code = "def fail():\n    raise AssertionError()\nfail()\n"
        out, _ = self._run_code(code)
        self.assertTrue(out.get("isError"), out)
        txt = out["content"][0]["text"]
        self.assertNotIn('File "<string>"', txt)
        self.assertIn("    fail()", txt)
        self.assertIn("    raise AssertionError()", txt)
        self.assertTrue(txt.rstrip().endswith("\nAssertionError"), txt)

    def test_multiline_exception_message_containing_assertionerror_not_rewritten(self) -> None:
        code = "raise ValueError('first line\\nAssertionError')\n"
        out, _ = self._run_code(code)
        self.assertTrue(out.get("isError"), out)
        txt = out["content"][0]["text"]
        self.assertIn("    raise ValueError('first line\\nAssertionError')", txt)
        self.assertIn("ValueError: first line\nAssertionError", txt)
        self.assertNotIn("AssertionError: raise", txt)

    def test_deep_call_stack_surfaces_innermost_crashing_frame(self) -> None:
        code = (
            "def f1(): return f2()\n"
            "def f2(): return f3()\n"
            "def f3(): return f4()\n"
            "def f4(): return f5()\n"
            "def f5(): return f6()\n"
            "def f6(): return f7()\n"
            "def f7():\n"
            "    val = 42\n"
            "    assert val == 99\n"
            "f1()\n"
        )
        out, _ = self._run_code(code)
        self.assertTrue(out.get("isError"), out)
        txt = out["content"][0]["text"]
        self.assertNotIn('File "<string>"', txt)
        self.assertIn('File "<signet_execute>", line 9, in f7', txt)
        self.assertIn("    assert val == 99", txt)
        self.assertIn("AssertionError: val == 99", txt)

    def test_chained_exceptions_annotate_each_section_independently(self) -> None:
        code = (
            "try:\n"
            "    assert 1 == 2\n"
            "except AssertionError:\n"
            "    assert 3 == 4\n"
        )
        out, _ = self._run_code(code)
        self.assertTrue(out.get("isError"), out)
        txt = out["content"][0]["text"]
        self.assertIn("    assert 1 == 2", txt)
        self.assertIn("AssertionError: 1 == 2", txt)
        self.assertIn("    assert 3 == 4", txt)
        self.assertIn("AssertionError: 3 == 4", txt)

    def test_non_assertion_runtime_error_includes_source_line_and_truncates_huge_lines(self) -> None:
        long_key = "k" * 320
        code = f"d = {{}}\nx = d[{long_key!r}]\n"
        out, _ = self._run_code(code)
        self.assertTrue(out.get("isError"), out)
        txt = out["content"][0]["text"]
        self.assertNotIn('File "<string>"', txt)
        self.assertIn('File "<signet_execute>", line 2, in <module>', txt)
        self.assertIn("... [truncated]", txt)
        self.assertIn("KeyError:", txt)

    def test_signet_blocked_error_left_untouched(self) -> None:
        raw = "[ask] User did not explicitly ask to generate speech or voiceover audio with ElevenLabs."
        self.assertEqual(codemode_bridge._enrich_sandbox_traceback("assert False", raw), raw)


class TestDigest20261231GuardAndElevenLabsGuidance(unittest.TestCase):
    def test_bare_vps_ssh_hard_rail_stays_fail_closed_with_actionable_hint(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-digest-20261231-") as td:
            root = Path(td)
            ws = root / "ws"
            ws.mkdir()
            engine = LocalGuardEngine(
                root / "guard.json",
                judge_config=JudgeConfig(provider="heuristic"),
            )
            self.addCleanup(engine.close)

            fast = engine._stage_a_fast_path("run_command", {"CommandLine": "vps-root-ssh"}, [str(ws)])
            self.assertIsNotNone(fast)
            self.assertEqual(fast["stage"], "hard_rail")
            self.assertEqual(fast["decision"], "ask")
            self.assertIn("vps-root-ssh '<command>'", fast["reason"])

            # Protected path rails remain strictly fail-closed
            for protected_cmd in (
                "cat ~/.ssh/id_ed25519",
                "cat ~/.gemini/config/hooks.json",
            ):
                res = engine._stage_a_fast_path("run_command", {"CommandLine": protected_cmd}, [str(ws)])
                self.assertIsNotNone(res, protected_cmd)
                self.assertEqual(res["stage"], "hard_rail", res)
                self.assertEqual(res["decision"], "ask", res)

    def test_elevenlabs_tts_description_surfaces_approval_requirement_in_search(self) -> None:
        tts_tools = [t for t in elevenlabs_mcp.TOOLS if t["name"] == "text_to_speech"]
        self.assertEqual(len(tts_tools), 1)
        tts = tts_tools[0]
        self.assertFalse(tts["annotations"]["readOnlyHint"])
        desc = tts["description"]
        self.assertIn("explicit user approval", desc[:120].lower())

        # Verify manifest policy still explicitly gates text_to_speech
        manifest = json.loads((ROOT / "integrations" / "elevenlabs.json").read_text(encoding="utf-8"))
        self.assertIn("text_to_speech", manifest["plain_english_guidance"])
        self.assertIn("explicitly asked", manifest["plain_english_guidance"].lower())

        # Verify signet_search summary line includes the approval note within its 120-char slice
        bridge = codemode_bridge.CodeModeBridge("http://127.0.0.1:8787", "test-token")
        fake_tools = [
            {
                "name": "elevenlabs__personal__text_to_speech",
                "description": f"[elevenlabs/personal] {desc}",
                "annotations": tts["annotations"],
                "inputSchema": tts["inputSchema"],
            }
        ]
        with (
            mock.patch.object(bridge, "fetch_downstream_tools", return_value=fake_tools),
            mock.patch.object(bridge, "fetch_peers", return_value=[]),
            mock.patch.object(bridge, "_emit_telemetry"),
        ):
            try:
                search_res = bridge.handle_search({"integration": "elevenlabs/personal", "query": "*"})
            finally:
                bridge.close()
        text = search_res["content"][0]["text"]
        self.assertIn("explicit user approval", text.lower())


if __name__ == "__main__":
    unittest.main()
