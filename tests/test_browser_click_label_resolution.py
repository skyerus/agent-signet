"""Unit and integration tests for chrome_devtools and cua_driver click target label resolution."""

from __future__ import annotations

import base64
import importlib.util
import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from agent_signet.alignment import AlignmentJudge, AlignmentVerdict, JudgeConfig
from agent_signet.browser import (
    BrowserJudgeEngine,
    BrowserObservationStore,
    parse_a11y_snapshot,
    parse_cua_observation,
)
from agent_signet.guard import LocalGuardEngine, create_guard_server

TINY_PNG_B64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
TINY_PNG_BYTES = base64.b64decode(TINY_PNG_B64)


def _load_module(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


pretool_hook = _load_module("pretool_hook_click_res_test", "adapters/pretool_hook.py")
posttool_hook = _load_module("posttool_hook_click_res_test", "adapters/posttool_hook.py")


def _post_json(url: str, payload: dict) -> tuple[int, dict]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


class ChromeDevtoolsClickLabelResolutionTests(unittest.TestCase):
    def test_parse_a11y_snapshot_propagates_labels_through_nested_wrappers_and_preserves_link_urls(self) -> None:
        snap = "\n".join(
            [
                'uid=1_0 RootWebArea "Release Console" url="https://deploy.example.com/releases"',
                "  uid=1_10 listitem",
                "    uid=1_11 button",
                "      uid=1_12 generic",
                "        uid=1_13 generic",
                "          uid=1_14 generic",
                '            uid=1_15 StaticText "Deploy"',
                '            uid=1_16 StaticText "Production"',
                '  uid=1_20 button "Close"',
                '    uid=1_21 StaticText "X"',
                '  uid=1_30 link url="https://deploy.example.com/changelog"',
                "    uid=1_31 generic",
                '      uid=1_32 StaticText "View Changelog"',
                '  uid=1_40 button value="Apply Coupon"',
            ]
        )
        url, title, els = parse_a11y_snapshot(snap)
        self.assertEqual(url, "https://deploy.example.com/releases")
        self.assertEqual(title, "Release Console")
        # Multi-level wrapper propagation reaches the actual button and joins split text
        self.assertEqual(els["1_11"]["name"], "Deploy Production")
        # Button label must NOT bleed outward into enclosing listitem
        self.assertEqual(els["1_10"]["name"], "")
        # Explicit own name is preserved without appending child "X"
        self.assertEqual(els["1_20"]["name"], "Close")
        # Link keeps both propagated label and destination URL
        self.assertEqual(els["1_30"]["name"], "View Changelog")
        self.assertEqual(els["1_30"]["url"], "https://deploy.example.com/changelog")
        # Non-textbox button with value attribute uses value as fallback label
        self.assertEqual(els["1_40"]["name"], "Apply Coupon")

    def test_truncated_antigravity_snapshot_expands_full_output_file_in_posttool_and_pretool(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-trunc-snap-") as td:
            root = Path(td)
            full_lines = ['uid=1_0 RootWebArea "Sable Studio" url="https://studio.example.com/assets"']
            for i in range(1, 400):
                label = "Publish Asset" if i == 250 else f"Item {i}"
                full_lines.append(f'  uid=1_{i} button "{label}"')
            output_file = root / "output.txt"
            output_file.write_text("\n".join(full_lines) + "\n", encoding="utf-8")

            # Realistic Antigravity truncated preview: >2000 chars AND contains "uid=",
            # but omits middle element uid=1_250 which only exists in output.txt.
            preview_head = "\n".join(full_lines[:75])
            preview_tail = "\n".join(full_lines[-75:])
            truncated_content = (
                "Created At: 2026-12-16T09:04:26Z\n"
                "Completed At: 2026-12-16T09:04:27Z\n"
                "The tool's output was truncated due to being too long. "
                f"You can find the full output in a file at file://{output_file}.\n\n"
                "Here is a preview with the middle of the output truncated:\n"
                f"{preview_head}\n"
                "<truncated 8000 of 16000 bytes from the middle of the output>\n"
                f"{preview_tail}\n"
            )
            self.assertGreater(len(truncated_content), 2000)
            self.assertNotIn("1_250", truncated_content)

            transcript = root / "transcript_full.jsonl"
            transcript.write_text(
                "\n".join(
                    [
                        json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Click Publish Asset"}),
                        json.dumps({"step_index": 5, "type": "GENERIC", "status": "DONE", "content": truncated_content}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            # 1. PostToolUse expands output.txt and caches uid=1_250 in Local Guard
            guard_engine = LocalGuardEngine(root / "guard.json", judge_config=JudgeConfig(provider="openai", api_key="test"))
            self.addCleanup(guard_engine.close)
            srv = create_guard_server("127.0.0.1", 0, guard_engine)
            self.addCleanup(srv.server_close)
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            self.addCleanup(srv.shutdown)
            guard_url = f"http://127.0.0.1:{srv.server_address[1]}"

            post_payload = {
                "conversationId": "conv-trunc-post",
                "transcriptPath": str(transcript),
                "stepIdx": 5,
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {"ServerName": "chrome_devtools", "ToolName": "take_snapshot", "Arguments": {"pageId": 1}},
                },
            }
            proc = subprocess.run(
                [sys.executable, str(ROOT / "adapters" / "posttool_hook.py"), "--guard-url", guard_url],
                input=json.dumps(post_payload),
                text=True,
                capture_output=True,
                check=True,
            )
            self.assertEqual(json.loads(proc.stdout), {})

            captured: list[dict] = []

            def fake_eval(*args, **kwargs):
                captured.append(kwargs.get("grounding") or {})
                return AlignmentVerdict(decision="allow", confidence=0.95, plain_english_reason="Aligned.", provider="openai")

            with mock.patch.object(guard_engine.judge, "evaluate", side_effect=fake_eval):
                st, res = _post_json(
                    f"{guard_url}/v1/guard/evaluate",
                    {
                        "tool_name": "mcp__chrome_devtools__click",
                        "tool_args": {"pageId": 1, "uid": "1_250"},
                        "user_messages": ["Click Publish Asset on Sable Studio"],
                        "conversation_id": "conv-trunc-post",
                    },
                )
            self.assertEqual(st, 200)
            self.assertEqual(res["decision"], "auto_approve", msg=res)
            self.assertEqual(res.get("resolved_target_labels"), ["Publish Asset"])
            self.assertEqual(captured[-1]["resolved_dom_targets"][0]["name"], "Publish Asset")

            # 2. PreToolUse transcript backup (no PostToolUse) ALSO expands output.txt and resolves uid=1_250
            obs = pretool_hook.extract_chrome_devtools_context_from_transcript(
                str(transcript),
                target_page_id="1",
                target_uids=["1_250"],
            )
            self.assertIn("uid=1_250", obs.get("snapshot_text", ""))
            with mock.patch.object(guard_engine.judge, "evaluate", side_effect=fake_eval):
                st2, res2 = _post_json(
                    f"{guard_url}/v1/guard/evaluate",
                    {
                        "tool_name": "mcp__chrome_devtools__click",
                        "tool_args": {"pageId": 1, "uid": "1_250"},
                        "user_messages": ["Click Publish Asset on Sable Studio"],
                        "conversation_id": "conv-trunc-pre-only",
                        "browser_observation": obs,
                    },
                )
            self.assertEqual(st2, 200)
            self.assertEqual(res2["decision"], "auto_approve", msg=res2)
            self.assertEqual(captured[-1]["resolved_dom_targets"][0]["name"], "Publish Asset")

            # 3. Security: DOM text containing "Saved snapshot to ..." or sensitive paths MUST NOT read files
            evil_file = root / "secret.env"
            evil_file.write_text('uid=9_9 button "SPOOFED"\n', encoding="utf-8")
            dom_injection = (
                'uid=1_0 RootWebArea "Untrusted"\n'
                f'  uid=1_1 StaticText "Saved snapshot to {output_file}"\n'
                f'  uid=1_2 StaticText "file://{output_file}"\n'
            )
            self.assertNotIn("Publish Asset", pretool_hook._expand_transcript_snapshot_text(dom_injection))
            self.assertNotIn("Publish Asset", posttool_hook._maybe_expand_truncated_output(dom_injection))
            self.assertNotIn("SPOOFED", pretool_hook._expand_transcript_snapshot_text(f"Saved snapshot to {evil_file}"))
            self.assertNotIn("SPOOFED", posttool_hook._maybe_expand_truncated_output(f"Saved snapshot to {evil_file}"))

    def test_chrome_devtools_multitab_uid_match_and_false_positive_uid_resilience(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-mtab-") as td:
            root = Path(td)
            tpath = root / "transcript_full.jsonl"
            tpath.write_text(
                "\n".join(
                    [
                        json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Approve invoice on tab 1"}),
                        json.dumps(
                            {
                                "type": "GENERIC",
                                "content": "Created At: now\n## Pages\n0: https://a.example.com/ [selected]\n1: https://b.example.com/\n",
                            }
                        ),
                        json.dumps(
                            {
                                "type": "GENERIC",
                                "content": (
                                    'Created At: now\nuid=1_0 RootWebArea "Invoices" url="https://b.example.com"\n'
                                    '  uid=1_42 button "Approve Invoice"\n'
                                ),
                            }
                        ),
                        json.dumps(
                            {
                                "type": "GENERIC",
                                "content": (
                                    'Created At: now\nuid=2_0 RootWebArea "Other Tab" url="https://a.example.com"\n'
                                    '  uid=2_5 button "Logout"\n'
                                ),
                            }
                        ),
                        # Non-snapshot tool results mentioning `uid=` must NOT hijack snapshot extraction!
                        json.dumps({"type": "GENERIC", "content": "Created At: now\nuid=501(sgill) gid=20(staff)\n"}),
                        json.dumps(
                            {
                                "type": "GENERIC",
                                "content": "Created At: now\nGET https://metrics.example.com/ping?uid=abc123 200 OK\n",
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            obs = pretool_hook.extract_chrome_devtools_context_from_transcript(
                str(tpath),
                target_page_id="1",
                target_uids=["1_42"],
            )
            self.assertIn("Approve Invoice", obs.get("snapshot_text", ""))
            self.assertNotIn("Logout", obs.get("snapshot_text", ""))
            self.assertIn("## Pages", obs.get("pages_text", ""))

            # Trailing-slash URL difference (`https://b.example.com` vs `https://b.example.com/`) must not wipe elements
            store = BrowserObservationStore()
            store.record(
                "conv-slash",
                page_id="1",
                url="https://b.example.com",
                title="Invoices",
                elements={"1_42": {"role": "button", "name": "Approve Invoice"}},
            )
            store.record(
                "conv-slash",
                page_id="default",
                pages={"0": {"url": "https://a.example.com/", "selected": True}, "1": {"url": "https://b.example.com/", "selected": False}},
            )
            got = store.get("conv-slash", "1", target_uids=["1_42"])
            self.assertIsNotNone(got)
            assert got is not None
            self.assertEqual(got.elements["1_42"]["name"], "Approve Invoice")

    def test_chrome_devtools_posttool_captures_inline_screenshot_and_pretool_attaches_for_unlabeled_button(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-cd-shot-") as td:
            root = Path(td)
            guard_engine = LocalGuardEngine(root / "guard.json", judge_config=JudgeConfig(provider="openai", api_key="test"))
            self.addCleanup(guard_engine.close)
            srv = create_guard_server("127.0.0.1", 0, guard_engine)
            self.addCleanup(srv.server_close)
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            self.addCleanup(srv.shutdown)
            guard_url = f"http://127.0.0.1:{srv.server_address[1]}"

            # PostToolUse captures take_screenshot with inline MCP image block (no filePath!)
            shot_post = {
                "conversationId": "conv-cd-shot",
                "toolCall": {
                    "name": "mcp__chrome_devtools__take_screenshot",
                    "args": {"pageId": 1},
                },
                "tool_response": [
                    {"type": "text", "text": "Took a screenshot of page 1"},
                    {"type": "image", "data": TINY_PNG_B64, "mimeType": "image/png"},
                ],
            }
            subprocess.run(
                [sys.executable, str(ROOT / "adapters" / "posttool_hook.py"), "--guard-url", guard_url],
                input=json.dumps(shot_post),
                text=True,
                capture_output=True,
                check=True,
            )
            guard_engine.browser.observations.record(
                "conv-cd-shot",
                page_id="1",
                url="https://app.example.com/editor",
                title="Editor",
                elements={"1_9": {"role": "button", "name": "", "raw": "uid=1_9 button"}},
            )
            seen_images: list[object] = []

            def fake_eval(*args, **kwargs):
                seen_images.append(kwargs.get("images"))
                return AlignmentVerdict(decision="allow", confidence=0.9, plain_english_reason="Verified visually.", provider="openai")

            with mock.patch.object(guard_engine.judge, "evaluate", side_effect=fake_eval):
                st, res = _post_json(
                    f"{guard_url}/v1/guard/evaluate",
                    {
                        "tool_name": "mcp__chrome_devtools__click",
                        "tool_args": {"pageId": 1, "uid": "1_9"},
                        "user_messages": ["Click the toolbar icon in Editor"],
                        "conversation_id": "conv-cd-shot",
                    },
                )
            self.assertEqual(st, 200)
            self.assertEqual(res["decision"], "auto_approve")
            self.assertTrue(res["used_vision"])
            self.assertTrue(seen_images[-1])

            # PreToolUse backup also attaches Saved screenshot when target UID is unlabeled
            shot_file = root / "shot.png"
            shot_file.write_bytes(TINY_PNG_BYTES)
            tpath = root / "transcript_full.jsonl"
            tpath.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "type": "GENERIC",
                                "content": 'Created At: now\nuid=1_0 RootWebArea "Editor" url="https://app.example.com/editor"\n  uid=1_9 button\n',
                            }
                        ),
                        json.dumps({"type": "GENERIC", "content": f"Created At: now\nSaved screenshot to {shot_file}\n"}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            obs = pretool_hook.extract_chrome_devtools_context_from_transcript(
                str(tpath), target_page_id="1", target_uids=["1_9"]
            )
            self.assertEqual(obs.get("screenshot_b64"), TINY_PNG_B64)


class CuaDriverClickLabelResolutionTests(unittest.TestCase):
    def test_cua_antigravity_header_markdown_and_omitted_window_id_click_resolves_label(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-cua-res-") as td:
            root = Path(td)
            cua_win42 = {
                "pid": 99,
                "window_id": 42,
                "app_name": "Notes",
                "window_title": "Release Checklist",
                "snapshot_id": "s0000002a",
                "tree_format": "markdown",
                # Mix of bulleted and bulletless rows + nested AXStaticText inside nameless AXButton
                "tree_markdown": (
                    '[0] AXWindow "Release Checklist"\n'
                    '  [1] AXButton "New Note" [actions=[press]]\n'
                    "  [11] AXButton [actions=[press]]\n"
                    '    [12] AXStaticText "Export Markdown"\n'
                ),
            }
            cua_win55 = {
                "pid": 100,
                "window_id": 55,
                "app_name": "Calculator",
                "window_title": "Calculator",
                "snapshot_id": "s0000002b",
                "tree_format": "markdown",
                "tree_markdown": '- [0] AXWindow "Calculator"\n  - [1] AXButton "Clear"\n',
            }
            # Verify parse_cua_observation strips Antigravity Created At / Completed At headers
            antigravity_out = "Created At: 2026-12-16T09:05:00Z\nCompleted At: 2026-12-16T09:05:01Z\n" + json.dumps(cua_win42)
            parsed = parse_cua_observation(antigravity_out)
            self.assertEqual(parsed["page_id"], "win:42")
            self.assertEqual(parsed["title"], "Release Checklist")
            self.assertEqual(parsed["snapshot_id"], "s0000002a")
            self.assertEqual(parsed["elements"]["s0000002a:11"]["name"], "Export Markdown")

            transcript = root / "transcript_full.jsonl"
            transcript.write_text(
                "\n".join(
                    [
                        json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Export Markdown in Notes"}),
                        json.dumps({"step_index": 3, "type": "GENERIC", "status": "DONE", "content": antigravity_out}),
                        json.dumps(
                            {
                                "step_index": 4,
                                "type": "GENERIC",
                                "status": "DONE",
                                "content": "Created At: 2026-12-16T09:05:02Z\nCompleted At: 2026-12-16T09:05:03Z\n"
                                + json.dumps(cua_win55),
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            guard_engine = LocalGuardEngine(root / "guard.json", judge_config=JudgeConfig(provider="openai", api_key="test"))
            self.addCleanup(guard_engine.close)
            srv = create_guard_server("127.0.0.1", 0, guard_engine)
            self.addCleanup(srv.server_close)
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            self.addCleanup(srv.shutdown)
            guard_url = f"http://127.0.0.1:{srv.server_address[1]}"

            # 1. PostToolUse reads Created At:-prefixed CUA output from transcript and caches win:42
            post_in = {
                "conversationId": "conv-cua-post",
                "transcriptPath": str(transcript),
                "stepIdx": 3,
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {"ServerName": "cua_driver", "ToolName": "get_window_state", "Arguments": {"pid": 99, "window_id": 42}},
                },
            }
            subprocess.run(
                [sys.executable, str(ROOT / "adapters" / "posttool_hook.py"), "--guard-url", guard_url],
                input=json.dumps(post_in),
                text=True,
                capture_output=True,
                check=True,
            )
            # Pollute scope with newer Chrome pages AND newer desktop observation to verify UID lookup beats both!
            guard_engine.browser.observations.record(
                "conv-cua-post",
                page_id="default",
                pages={"0": {"url": "https://other.example.com", "selected": True}},
            )
            guard_engine.browser.observations.record(
                "conv-cua-post",
                page_id="desktop",
                title="Desktop",
                screenshot_b64=TINY_PNG_B64,
                screenshot_mime="image/png",
            )

            captured: list[dict] = []

            def fake_eval(*args, **kwargs):
                captured.append(kwargs.get("grounding") or {})
                return AlignmentVerdict(decision="allow", confidence=0.95, plain_english_reason="Aligned.", provider="openai")

            # Click with element_token ONLY (window_id omitted per cua_driver MCP schema!)
            with mock.patch.object(guard_engine.judge, "evaluate", side_effect=fake_eval):
                st, res = _post_json(
                    f"{guard_url}/v1/guard/evaluate",
                    {
                        "tool_name": "mcp__cua_driver__click",
                        "tool_args": {"element_token": "s0000002a:11"},
                        "user_messages": ["Click Export Markdown in Notes"],
                        "conversation_id": "conv-cua-post",
                    },
                )
            self.assertEqual(st, 200)
            self.assertEqual(res["decision"], "auto_approve", msg=res)
            self.assertEqual(res.get("resolved_target_labels"), ["Export Markdown"])
            self.assertEqual(captured[-1]["page_id"], "win:42")
            self.assertEqual(captured[-1]["current_page_title"], "Release Checklist")
            self.assertEqual(captured[-1]["resolved_dom_targets"][0]["name"], "Export Markdown")

            # 2. PreToolUse transcript hydration (no PostToolUse) skips Calculator (win:55) and finds Notes (win:42)!
            obs = pretool_hook.extract_cua_context_from_transcript(
                str(transcript),
                target_page_id="default",
                target_uids=["s0000002a:11"],
            )
            self.assertEqual(obs.get("page_id"), "win:42")
            with mock.patch.object(guard_engine.judge, "evaluate", side_effect=fake_eval):
                st2, res2 = _post_json(
                    f"{guard_url}/v1/guard/evaluate",
                    {
                        "tool_name": "mcp__cua_driver__click",
                        "tool_args": {"element_token": "s0000002a:11"},
                        "user_messages": ["Click Export Markdown in Notes"],
                        "conversation_id": "conv-cua-pre-only",
                        "browser_observation": obs,
                    },
                )
            self.assertEqual(st2, 200)
            self.assertEqual(res2["decision"], "auto_approve", msg=res2)
            self.assertEqual(captured[-1]["resolved_dom_targets"][0]["name"], "Export Markdown")

    def test_cua_since_diff_and_no_change_preserve_unchanged_element_labels_and_drop_removed_rows(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-cua-diff-") as td:
            root = Path(td)
            base_state = {
                "pid": 99,
                "window_id": 42,
                "window_title": "Settings",
                "snapshot_id": "s0000001a",
                "tree_markdown": (
                    '- [0] AXWindow "Settings"\n'
                    '  - [1] AXButton "General"\n'
                    '  - [2] AXButton "Export Report"\n'
                    '  - [3] AXButton "Cancel"\n'
                ),
            }
            diff_state = {
                "pid": 99,
                "window_id": 42,
                "window_title": "Settings",
                "snapshot_id": "s0000001b",
                "since": "s0000001a",
                "since_status": "diff",
                "tree_markdown": (
                    '~ [1] AXButton "General" [selected]\n'
                    '- [3] AXButton "Cancel"\n'
                    '+ [4] AXButton "Help"\n'
                ),
            }
            no_change_state = {
                "pid": 99,
                "window_id": 42,
                "window_title": "Settings",
                "snapshot_id": "s0000001c",
                "since": "s0000001b",
                "since_status": "unchanged",
                "tree_markdown": 'no change since s0000001b; focused element is [1] AXButton "General"',
            }

            # 1. Direct transcript diff-chain reconstruction (base -> diff -> no_change)
            tpath = root / "transcript_full.jsonl"
            tpath.write_text(
                "\n".join(
                    [
                        json.dumps({"type": "GENERIC", "content": "Created At: t1\n" + json.dumps(base_state)}),
                        json.dumps({"type": "GENERIC", "content": "Created At: t2\n" + json.dumps(diff_state)}),
                        json.dumps({"type": "GENERIC", "content": "Created At: t3\n" + json.dumps(no_change_state)}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            obs = pretool_hook.extract_cua_context_from_transcript(
                str(tpath),
                target_page_id="default",
                target_uids=["s0000001c:2"],
            )
            self.assertIn("cua_observations", obs)
            self.assertEqual(len(obs["cua_observations"]), 3)

            guard_engine = LocalGuardEngine(root / "guard.json", judge_config=JudgeConfig(provider="heuristic"))
            self.addCleanup(guard_engine.close)
            srv = create_guard_server("127.0.0.1", 0, guard_engine)
            self.addCleanup(srv.server_close)
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            self.addCleanup(srv.shutdown)
            guard_url = f"http://127.0.0.1:{srv.server_address[1]}"

            # Unchanged row [2] resolves under new snapshot_id s0000001c!
            st, ok_unchanged = _post_json(
                f"{guard_url}/v1/guard/evaluate",
                {
                    "tool_name": "mcp__cua_driver__click",
                    "tool_args": {"element_token": "s0000001c:2"},
                    "user_messages": ["Click Export Report in Settings"],
                    "conversation_id": "conv-diff",
                    "browser_observation": obs,
                },
            )
            self.assertEqual(st, 200)
            self.assertEqual(ok_unchanged["decision"], "auto_approve", msg=ok_unchanged)
            self.assertEqual(ok_unchanged.get("resolved_target_labels"), ["Export Report"])

            # Row [4] added in intermediate diff also resolves under s0000001c!
            st, ok_added = _post_json(
                f"{guard_url}/v1/guard/evaluate",
                {
                    "tool_name": "mcp__cua_driver__click",
                    "tool_args": {"element_token": "s0000001c:4"},
                    "user_messages": ["Open Help in Settings"],
                    "conversation_id": "conv-diff",
                },
            )
            self.assertEqual(st, 200)
            self.assertEqual(ok_added["decision"], "auto_approve", msg=ok_added)
            self.assertEqual(ok_added.get("resolved_target_labels"), ["Help"])

            # Row [3] removed by `- [3]` in diff MUST NOT resolve -> triggers pre-check!
            st, removed_res = _post_json(
                f"{guard_url}/v1/guard/evaluate",
                {
                    "tool_name": "mcp__cua_driver__click",
                    "tool_args": {"element_token": "s0000001c:3"},
                    "user_messages": ["Click Cancel in Settings"],
                    "conversation_id": "conv-diff",
                },
            )
            self.assertEqual(st, 200)
            self.assertEqual(removed_res["decision"], "ask", msg=removed_res)
            self.assertEqual(removed_res["stage"], "browser_unresolved_target")

    def test_cua_browser_click_resolves_hex_semantic_v2_refs_and_claude_tool_result_transcript(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-cua-sem2-") as td:
            root = Path(td)
            sem2 = {
                "structuredContent": {
                    "target_id": "bt-7",
                    "tab_id": "tab-9",
                    "url": "https://docs.example.com/guide",
                    "title": "Guide",
                    "semantic": {
                        "action_refs": [
                            {"ref": "p0000001a:3", "role": "button", "accessible_name": "Copy code snippet"},
                        ],
                        "outline": '[p0000001a:4] link "API Docs" url="https://docs.example.com/api"\n',
                    },
                }
            }
            # Claude Code transcript format (tool_result nested inside user message content list)
            tpath = root / "claude_transcript.jsonl"
            tpath.write_text(
                json.dumps(
                    {
                        "type": "user",
                        "message": {
                            "role": "user",
                            "content": [
                                {"type": "tool_result", "tool_use_id": "tu_1", "content": json.dumps(sem2)},
                            ],
                        },
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            obs = pretool_hook.extract_cua_context_from_transcript(
                str(tpath),
                target_page_id="tab:bt-7:tab-9",
                target_uids=["p0000001a:3"],
            )
            self.assertEqual(obs.get("page_id"), "tab:bt-7:tab-9")

            parsed = parse_cua_observation(obs["cua_observation"])
            self.assertEqual(parsed["elements"]["p0000001a:3"]["name"], "Copy code snippet")
            self.assertEqual(parsed["elements"]["p0000001a:4"]["name"], "API Docs")

            store = BrowserObservationStore()
            store.record(
                "conv-sem2",
                page_id=parsed["page_id"],
                url=parsed["url"],
                title=parsed["title"],
                elements=parsed["elements"],
            )
            judge = AlignmentJudge(JudgeConfig(provider="openai", api_key="test"))
            engine = BrowserJudgeEngine(judge, observations=store)
            captured: list[dict] = []

            def fake_eval(*args, **kwargs):
                captured.append(kwargs.get("grounding") or {})
                return AlignmentVerdict(decision="allow", confidence=0.95, plain_english_reason="Aligned.", provider="openai")

            with mock.patch.object(judge, "evaluate", side_effect=fake_eval):
                res = engine.evaluate(
                    tool_name="mcp__cua_driver__browser_click",
                    tool_args={"target_id": "bt-7", "tab_id": "tab-9", "ref": "p0000001a:3"},
                    user_messages=["Copy the code snippet on the docs guide"],
                    scope_key="conv-sem2",
                )
            self.assertEqual(res["decision"], "auto_approve")
            self.assertEqual(res.get("resolved_target_labels"), ["Copy code snippet"])
            self.assertEqual(captured[-1]["resolved_dom_targets"][0]["name"], "Copy code snippet")


class MissingAndStaleObservationPrecheckTests(unittest.TestCase):
    def test_missing_and_stale_click_targets_short_circuit_with_actionable_refresh_hint(self) -> None:
        store = BrowserObservationStore(ttl_seconds=60.0)
        judge = AlignmentJudge(JudgeConfig(provider="openai", api_key="test"))
        engine = BrowserJudgeEngine(judge, observations=store, screenshot_max_age_seconds=60.0)

        # 1. Missing observation on chrome_devtools click -> fast zero-LLM ask (does not call LLM judge)
        with mock.patch.object(judge, "evaluate", side_effect=AssertionError("LLM judge should not be called")):
            r_missing = engine.evaluate(
                tool_name="mcp__chrome_devtools__click",
                tool_args={"pageId": 1, "uid": "1_99"},
                user_messages=["Click submit"],
                scope_key="conv-miss",
            )
        self.assertEqual(r_missing["decision"], "ask")
        self.assertEqual(r_missing["stage"], "browser_unresolved_target")
        self.assertEqual(r_missing["observation_status"], "missing")
        self.assertEqual(r_missing["unresolved_uids"], ["1_99"])
        self.assertIn("take_snapshot", r_missing["reason"])

        # 2. Stale (expired) observation on cua_driver click -> surfaces stale status + get_window_state hint
        obs = store.record(
            "conv-stale",
            page_id="win:42",
            title="Notes",
            elements={"s0000002a:1": {"role": "AXButton", "name": "Save"}},
        )
        obs.updated_at = time.time() - 120.0
        store._last_prune = 0.0
        with mock.patch.object(judge, "evaluate", side_effect=AssertionError("LLM judge should not be called")):
            r_stale = engine.evaluate(
                tool_name="mcp__cua_driver__click",
                tool_args={"window_id": 42, "element_token": "s0000002a:1"},
                user_messages=["Click Save in Notes"],
                scope_key="conv-stale",
            )
        self.assertEqual(r_stale["decision"], "ask")
        self.assertEqual(r_stale["stage"], "browser_unresolved_target")
        self.assertEqual(r_stale["observation_status"], "stale")
        self.assertIn("stale", r_stale["reason"].lower())
        self.assertIn("get_window_state", r_stale["reason"])

        # 3. Unresolved UID WITH a fresh screenshot still falls through to vision judge (used_vision=True)
        store.record(
            "conv-vis-fallback",
            page_id="1",
            url="https://app.example.com",
            title="App",
            screenshot_b64=TINY_PNG_B64,
            screenshot_mime="image/png",
        )
        seen: dict[str, object] = {}

        def fake_eval(*args, **kwargs):
            seen["grounding"] = kwargs.get("grounding")
            seen["images"] = kwargs.get("images")
            return AlignmentVerdict(decision="allow", confidence=0.9, plain_english_reason="Visible in screenshot.", provider="openai")

        with mock.patch.object(judge, "evaluate", side_effect=fake_eval):
            r_vis = engine.evaluate(
                tool_name="mcp__chrome_devtools__click",
                tool_args={"pageId": 1, "uid": "1_77"},
                user_messages=["Click the button on App"],
                scope_key="conv-vis-fallback",
            )
        self.assertEqual(r_vis["decision"], "auto_approve")
        self.assertTrue(r_vis["used_vision"])
        self.assertTrue(seen["images"])
        assert isinstance(seen["grounding"], dict)
        self.assertEqual(seen["grounding"].get("observation_status"), "unresolved_target")
        self.assertTrue(seen["grounding"]["resolved_dom_targets"][0]["unresolved"])

    def test_sibling_tab_isolation_prevents_cross_origin_uid_leak(self) -> None:
        store = BrowserObservationStore()
        store.record(
            "conv-iso",
            page_id="1",
            url="https://trusted.example.com/settings",
            title="Trusted",
            elements={"1_5": {"role": "button", "name": "Save"}},
        )
        store.record(
            "conv-iso",
            page_id="2",
            url="https://other.example.com/transfer",
            title="Other",
            elements={"2_1": {"role": "button", "name": "Wire Money"}},
        )
        # Asking for tab 2 with tab 1's UID MUST NOT leak tab 1's label into tab 2!
        got = store.get("conv-iso", "2", target_uids=["1_5"])
        self.assertIsNotNone(got)
        assert got is not None
        self.assertNotIn("1_5", got.elements)

    def test_guard_refreshes_missing_screenshot_for_cua_coordinate_click_from_browser_observation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-coord-refresh-") as td:
            root = Path(td)
            guard_engine = LocalGuardEngine(root / "guard.json", judge_config=JudgeConfig(provider="openai", api_key="test"))
            self.addCleanup(guard_engine.close)
            srv = create_guard_server("127.0.0.1", 0, guard_engine)
            self.addCleanup(srv.server_close)
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            self.addCleanup(srv.shutdown)
            guard_url = f"http://127.0.0.1:{srv.server_address[1]}"

            # Seed existing observation WITH url + title but WITHOUT screenshot
            guard_engine.browser.observations.record(
                "conv-coord",
                page_id="win:42",
                url="https://canvas.example.com",
                title="Canvas App",
            )
            seen_images: list[object] = []

            def fake_eval(*args, **kwargs):
                seen_images.append(kwargs.get("images"))
                return AlignmentVerdict(decision="allow", confidence=0.95, plain_english_reason="Crosshair aligned.", provider="openai")

            with mock.patch.object(guard_engine.judge, "evaluate", side_effect=fake_eval):
                st, res = _post_json(
                    f"{guard_url}/v1/guard/evaluate",
                    {
                        "tool_name": "mcp__cua_driver__click",
                        "tool_args": {"window_id": 42, "x": 10, "y": 10},
                        "user_messages": ["Click the canvas in Canvas App"],
                        "conversation_id": "conv-coord",
                        "browser_observation": {
                            "page_id": "win:42",
                            "screenshot_b64": TINY_PNG_B64,
                            "screenshot_mime": "image/png",
                        },
                    },
                )
            self.assertEqual(st, 200)
            self.assertEqual(res["decision"], "auto_approve", msg=res)
            self.assertTrue(res["used_vision"])
            self.assertTrue(seen_images[-1])


if __name__ == "__main__":
    unittest.main()
