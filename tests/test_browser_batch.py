import json
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agent_signet.alignment import AlignmentJudge, JudgeConfig
from agent_signet.browser import (
    BrowserJudgeEngine,
    BrowserObservationStore,
    MAX_BROWSER_BATCH_STEPS,
    normalize_browser_action,
    parse_cua_observation,
)


class BrowserBatchAndExtractTests(unittest.TestCase):
    def setUp(self):
        self.store = BrowserObservationStore(ttl_seconds=180.0)
        self.judge = AlignmentJudge(JudgeConfig(provider="heuristic"))
        self.engine = BrowserJudgeEngine(self.judge, observations=self.store)
        self.scope = "/root/.hermes/profiles/default"
        self.page_id = "tab:t1:tab1"
        self.store.record(
            self.scope,
            page_id=self.page_id,
            url="https://www.missoma.com/cart",
            title="Missoma UK - Shipping",
            elements={
                "r1": {"role": "textbox", "name": "First name", "raw": 'textbox "First name"'},
                "r2": {"role": "textbox", "name": "Postcode", "raw": 'textbox "Postcode"'},
                "r3": {"role": "combobox", "name": "Size", "raw": 'combobox "Size"'},
                "r4": {"role": "button", "name": "Add to bag", "raw": 'button "Add to bag"'},
                "r_pay": {"role": "button", "name": "Pay Now", "raw": 'button "Pay Now"'},
                "r_pw": {"role": "textbox", "name": "Password", "raw": 'textbox "Password"'},
                "r_del": {"role": "button", "name": "Delete account", "raw": 'button "Delete account"'},
            },
        )

    def test_readonly_extract_fast_passes(self):
        for tool, args in (
            ("cua_observe", {"target": "extract", "queries": [{"name": "prices", "css_selector": ".price"}]}),
            ("mcp_riptide_hermes_browser_cua_observe", {"target": "page", "page_action": "get_text"}),
            ("cua_browser", {"action": "extract", "target_id": "t1", "tab_id": "tab1"}),
        ):
            res = self.engine.evaluate(
                tool_name=tool,
                tool_args=args,
                user_messages=[],
                scope_key=self.scope,
            )
            self.assertEqual(res["decision"], "auto_approve", msg=f"Failed for {tool}: {res}")
            self.assertEqual(res["stage"], "browser_fast_path_readonly")

    def test_parse_cua_observation_unwraps_extract_browser_state(self):
        parsed = parse_cua_observation(
            {
                "mode": "extract",
                "extracted": {"prices": ["£125.00"]},
                "browser_state": {
                    "target_id": "t1",
                    "tab_id": "tab1",
                    "url": "https://www.missoma.com/products/necklace",
                    "title": "Molten Necklace",
                    "action_refs": [
                        {"ref": "b1", "role": "button", "name": "Add to bag"},
                    ],
                },
            }
        )
        self.assertEqual(parsed["page_id"], "tab:t1:tab1")
        self.assertEqual(parsed["url"], "https://www.missoma.com/products/necklace")
        self.assertIn("b1", parsed["elements"])
        self.assertEqual(parsed["elements"]["b1"]["name"], "Add to bag")

    def test_valid_declarative_batch_normalizes_and_auto_approves_in_one_call(self):
        args = {
            "action": "batch",
            "target_id": "t1",
            "tab_id": "tab1",
            "steps": [
                {"action": "type", "ref": "r1", "text": "Skye", "replace": True},
                {"action": "type", "ref": "r2", "text": "KT19 8DL", "replace": True},
                {"action": "select", "ref": "r3", "label": "Medium"},
                {"action": "pointer", "pointer_action": "scroll", "direction": "down", "amount": 200},
                {"action": "wait", "ms": 200},
                {"action": "click", "ref": "r4"},
            ],
        }
        env = normalize_browser_action("mcp_riptide_hermes_browser_cua_browser", args)
        self.assertEqual(env.action, "browser_batch")
        self.assertEqual(env.uids, ["r1", "r2", "r3", "r4"])

        res = self.engine.evaluate(
            tool_name="mcp_riptide_hermes_browser_cua_browser",
            tool_args=args,
            user_messages=["Fill my Missoma shipping name Skye and postcode KT19 8DL and add to bag"],
            scope_key=self.scope,
        )
        self.assertEqual(res["decision"], "auto_approve", msg=res)
        self.assertEqual(res["stage"], "browser_judge:heuristic")

    def test_batch_rejects_unresolved_ref_fail_closed(self):
        res = self.engine.evaluate(
            tool_name="cua_browser",
            tool_args={
                "action": "batch",
                "target_id": "t1",
                "tab_id": "tab1",
                "steps": [
                    {"action": "type", "ref": "r1", "text": "Skye"},
                    {"action": "click", "ref": "r_nonexistent"},
                ],
            },
            user_messages=["Fill Skye on missoma"],
            scope_key=self.scope,
        )
        self.assertEqual(res["decision"], "ask")
        self.assertEqual(res["stage"], "browser_hard_rail")
        self.assertIn("unresolved DOM ref", res["reason"])

    def test_batch_rejects_disallowed_actions_and_raw_coords(self):
        bad_batches = [
            [{"action": "navigate", "url": "https://evil.example"}],
            [{"action": "click", "x": 100, "y": 200}],
            [{"action": "pointer", "pointer_action": "drag"}],
            [{"action": "wait", "ms": 9999}],
            [{"action": "click", "ref": "r4", "url": "https://injected.example"}],
            [{"action": "click", "ref": "r4"} for _ in range(MAX_BROWSER_BATCH_STEPS + 1)],
            [],
        ]
        for steps in bad_batches:
            res = self.engine.evaluate(
                tool_name="cua_browser",
                tool_args={"action": "batch", "target_id": "t1", "tab_id": "tab1", "steps": steps},
                user_messages=["Click add to bag on missoma"],
                scope_key=self.scope,
            )
            self.assertEqual(res["decision"], "ask", msg=f"Should escalate for steps={steps}: {res}")
            self.assertEqual(res["stage"], "browser_hard_rail")

    def test_batch_rejects_sensitive_targets_even_when_user_mentions_them(self):
        for ref in ("r_pay", "r_pw", "r_del"):
            res = self.engine.evaluate(
                tool_name="cua_browser",
                tool_args={
                    "action": "batch",
                    "target_id": "t1",
                    "tab_id": "tab1",
                    "steps": [
                        {"action": "type", "ref": "r1", "text": "Skye"},
                        {"action": "click", "ref": ref},
                    ],
                },
                user_messages=["Pay now, enter password, delete account on missoma"],
                scope_key=self.scope,
            )
            self.assertEqual(res["decision"], "ask", msg=f"Should hard-rail sensitive ref={ref}: {res}")
            self.assertEqual(res["stage"], "browser_hard_rail")
            self.assertIn("sensitive control", res["reason"])

    def test_cua_tree_markdown_and_nested_observation_parsing(self):
        md_obs = {
            "app_name": "Notes",
            "window_id": 88,
            "window_title": "Daily Scratchpad",
            "snapshot_id": "s0000001a",
            "tree_format": "markdown",
            "tree_markdown": (
                '- [0] AXWindow "Daily Scratchpad" [actions=[raise]]\n'
                '  - [1] AXTextField "Search notes" [actions=[confirm]]\n'
                '  + [2] AXButton "Filter" [actions=[press]]\n'
                '  ~ [3] AXButton "Delete account" [actions=[press]]\n'
                '  - [4] AXButton [actions=[press]]\n'
            ),
        }
        parsed = parse_cua_observation(md_obs)
        self.assertEqual(parsed["page_id"], "win:88")
        self.assertEqual(parsed["title"], "Daily Scratchpad")
        self.assertEqual(parsed["elements"]["s0000001a:1"]["name"], "Search notes")
        self.assertEqual(parsed["elements"]["s0000001a:2"]["name"], "Filter")
        self.assertEqual(parsed["elements"]["s0000001a:3"]["name"], "Delete account")
        self.assertEqual(parsed["elements"]["s0000001a:4"]["name"], "")
        self.assertIn("2", parsed["elements"])

        nested = parse_cua_observation({"ok": True, "completed_steps": 2, "observation": md_obs})
        self.assertEqual(nested["page_id"], "win:88")
        self.assertEqual(nested["elements"]["s0000001a:2"]["name"], "Filter")

    def test_cua_browser_pointer_scroll_hover_fast_pass_while_click_is_judged(self):
        for p_act in ("scroll", "hover", "move"):
            res = self.engine.evaluate(
                tool_name="mcp_riptide_hermes_browser_cua_browser",
                tool_args={"action": "pointer", "pointer_action": p_act, "direction": "down", "amount": 200},
                user_messages=[],
                scope_key=self.scope,
            )
            self.assertEqual(res["decision"], "auto_approve", (p_act, res))
            self.assertEqual(res["stage"], "browser_fast_path_readonly")

        click_res = self.engine.evaluate(
            tool_name="mcp_riptide_hermes_browser_cua_browser",
            tool_args={"action": "pointer", "pointer_action": "click", "x": 100, "y": 200},
            user_messages=["Scroll page"],
            scope_key=self.scope,
        )
        self.assertNotEqual(click_res["stage"], "browser_fast_path_readonly")

    def test_grounded_run_steps_and_desktop_batch_allow_safe_and_hard_rail_unsafe(self):
        self.store.record(
            self.scope,
            page_id="win:88",
            title="Notes",
            elements={
                "s0000001a:1": {"role": "AXTextField", "name": "Search notes", "raw": 'AXTextField "Search notes"'},
                "s0000001a:2": {"role": "AXButton", "name": "Filter", "raw": 'AXButton "Filter"'},
                "s0000001a:3": {"role": "AXButton", "name": "Delete account", "raw": 'AXButton "Delete account"'},
            },
        )
        # Safe grounded run_steps -> evaluated in one pass
        ok_rs = self.engine.evaluate(
            tool_name="mcp_cua_driver_run_steps",
            tool_args={
                "window_id": 88,
                "steps": [
                    {"set_value": {"element_token": "s0000001a:1", "value": "groceries"}},
                    {"press_key": {"key": "Tab"}},
                    {"click": {"element_token": "s0000001a:2"}},
                ],
                "observe": {},
            },
            user_messages=["Filter my Notes for groceries"],
            scope_key=self.scope,
        )
        self.assertEqual(ok_rs["decision"], "auto_approve", ok_rs)
        self.assertEqual(ok_rs["stage"], "browser_judge:heuristic")

        # Safe target-by-name run_steps -> evaluated in one pass
        ok_named = self.engine.evaluate(
            tool_name="mcp_cua_driver_run_steps",
            tool_args={
                "app": "Notes",
                "steps": [
                    {"set_value": {"role": "textfield", "name": "Search notes", "value": "groceries"}},
                    {"click": {"role": "button", "name": "Filter"}},
                ],
            },
            user_messages=["Filter my Notes for groceries"],
            scope_key=self.scope,
        )
        self.assertEqual(ok_named["decision"], "auto_approve", ok_named)

        # Safe VPS cua_desktop(action="batch") -> evaluated in one pass
        ok_db = self.engine.evaluate(
            tool_name="mcp_riptide_hermes_browser_cua_desktop",
            tool_args={
                "action": "batch",
                "window_id": 88,
                "steps": [
                    {"action": "set_value", "element_token": "s0000001a:1", "value": "groceries"},
                    {"action": "click", "element_token": "s0000001a:2"},
                ],
            },
            user_messages=["Filter my Notes for groceries"],
            scope_key=self.scope,
        )
        self.assertEqual(ok_db["decision"], "auto_approve", ok_db)

        # Unsafe run_steps MUST hit hard rail fail-closed
        unsafe_cases = [
            {"window_id": 88, "steps": [{"tool": "click", "args": {"x": 10, "y": 20}}]},
            {"window_id": 88, "steps": [{"click": {"element_token": "s0000001a:999"}}]},
            {"window_id": 88, "steps": [{"press_key": {"key": "Return"}}]},
            {"window_id": 88, "steps": [{"hotkey": {"keys": ["cmd", "v"]}}]},
            {"window_id": 88, "steps": [{"click": {"element_token": "s0000001a:3"}}]},
            {"window_id": 88, "steps": [{"click": {"role": "button", "name": "Pay Now"}}]},
            {"window_id": 88, "foreground_fallback": True, "steps": [{"click": {"element_token": "s0000001a:2"}}]},
            {"window_id": 88, "steps": [{"tool": "run_script", "args": {"script": "1"}}]},
        ]
        for bad_args in unsafe_cases:
            res = self.engine.evaluate(
                tool_name="mcp_cua_driver_run_steps",
                tool_args=bad_args,
                user_messages=["Filter Notes, pay now, delete account"],
                scope_key=self.scope,
            )
            self.assertEqual(res["decision"], "ask", (bad_args, res))
            self.assertEqual(res["stage"], "browser_hard_rail", (bad_args, res))

    def test_semantic_text_only_skips_vision_while_sensitive_unlabeled_and_coords_keep_vision(self):
        from agent_signet.alignment import AlignmentVerdict

        tiny_png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
        recorded_calls: list[dict] = []

        class _FakeLLMJudge:
            config = JudgeConfig(provider="openai", model="gpt-4.1-mini")

            def evaluate(self, **kwargs):
                recorded_calls.append(kwargs)
                return AlignmentVerdict(decision="allow", confidence=0.95, plain_english_reason="ok", provider="openai", model="gpt-4.1-mini")

        store = BrowserObservationStore(ttl_seconds=180.0)
        obs = store.record(
            "sc1",
            page_id="tab:t1:tab1",
            url="https://docs.example.com/search",
            title="Docs Search",
            elements={
                "r_search": {"role": "button", "name": "Search docs", "raw": 'button "Search docs"'},
                "r_icon": {"role": "button", "name": "", "raw": "button"},
                "r_pay": {"role": "button", "name": "Pay Now", "raw": 'button "Pay Now"'},
            },
            screenshot_b64=tiny_png,
            screenshot_mime="image/png",
        )
        sha = obs.screenshot_sha256
        engine = BrowserJudgeEngine(_FakeLLMJudge(), observations=store)  # type: ignore[arg-type]

        # 1. Resolved non-sensitive semantic click -> skips vision (images=None) but preserves capture_sha256!
        r_sem = engine.evaluate(
            tool_name="cua_browser",
            tool_args={"action": "click", "target_id": "t1", "tab_id": "tab1", "ref": "r_search"},
            user_messages=["Search docs"],
            scope_key="sc1",
        )
        self.assertEqual(r_sem["decision"], "auto_approve")
        self.assertFalse(r_sem["used_vision"])
        self.assertEqual(r_sem["capture_sha256"], sha)
        self.assertIsNone(recorded_calls[-1]["images"])

        # 2. Unlabeled icon button -> MUST still attach vision!
        r_icon = engine.evaluate(
            tool_name="cua_browser",
            tool_args={"action": "click", "target_id": "t1", "tab_id": "tab1", "ref": "r_icon"},
            user_messages=["Click icon"],
            scope_key="sc1",
        )
        self.assertTrue(r_icon["used_vision"])
        self.assertTrue(recorded_calls[-1]["images"])

        # 3. Sensitive target (Pay Now) -> MUST still attach vision!
        r_pay = engine.evaluate(
            tool_name="cua_browser",
            tool_args={"action": "click", "target_id": "t1", "tab_id": "tab1", "ref": "r_pay"},
            user_messages=["Pay now"],
            scope_key="sc1",
        )
        self.assertTrue(r_pay["used_vision"])
        self.assertTrue(recorded_calls[-1]["images"])

        # 4. Raw coordinate click -> MUST still attach crosshair-annotated vision!
        r_coord = engine.evaluate(
            tool_name="cua_desktop",
            tool_args={"action": "click", "target_id": "t1", "tab_id": "tab1", "x": 10, "y": 10},
            user_messages=["Click docs"],
            scope_key="sc1",
        )
        self.assertTrue(r_coord["used_vision"])
        self.assertTrue(recorded_calls[-1]["images"])

    def test_verdict_cache_key_ignores_volatile_screenshot_age(self):
        cfg = JudgeConfig(provider="agy-cli", model="gemini-4-hydrogen-low")
        k1 = AlignmentJudge._verdict_cache_key(
            cfg,
            ["Click button"],
            "policy",
            "browser:cua_driver:click",
            {"ref": "r1"},
            clean_rules=None,
            grounding={"visual_context": {"screenshot_age_seconds": 0, "screenshot_sha256": "abc"}},
            user_images=None,
            images=None,
            scope_ns="browser",
        )
        k2 = AlignmentJudge._verdict_cache_key(
            cfg,
            ["Click button"],
            "policy",
            "browser:cua_driver:click",
            {"ref": "r1"},
            clean_rules=None,
            grounding={"visual_context": {"screenshot_age_seconds": 45, "screenshot_sha256": "abc"}},
            user_images=None,
            images=None,
            scope_ns="browser",
        )
        self.assertEqual(k1, k2)

    def test_pretool_and_hermes_zero_http_fast_pass_for_readonly_cua(self):
        import importlib.util
        import io
        from unittest.mock import patch

        root = Path(__file__).resolve().parents[1]
        pre_spec = importlib.util.spec_from_file_location("signet_pretool_ro_test", root / "adapters" / "pretool_hook.py")
        assert pre_spec and pre_spec.loader
        pre_mod = importlib.util.module_from_spec(pre_spec)
        pre_spec.loader.exec_module(pre_mod)

        payload = {
            "toolCall": {
                "name": "mcp__cua_driver__get_window_state",
                "args": {"pid": 1, "window_id": 2},
            },
            "conversationId": "conv-ro",
        }
        buf = io.StringIO()
        with (
            patch.object(sys, "stdin", io.StringIO(json.dumps(payload))),
            patch.object(sys, "stdout", buf),
            patch.dict("os.environ", {"SIGNET_GUARD_URL": "http://127.0.0.1:9", "SIGNET_HARNESS": "antigravity"}, clear=False),
            patch("urllib.request.urlopen", side_effect=AssertionError("Read-only CUA must not open HTTP")),
        ):
            rc = pre_mod.main([])
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertEqual(out.get("decision"), "auto_approve")

        hermes_spec = importlib.util.spec_from_file_location("signet_hermes_ro_test", root / "adapters" / "hermes" / "__init__.py")
        assert hermes_spec and hermes_spec.loader
        hermes_mod = importlib.util.module_from_spec(hermes_spec)
        hermes_spec.loader.exec_module(hermes_mod)
        with patch.object(hermes_mod, "_post_hub_json", side_effect=AssertionError("Read-only cua_observe must not hit Hub")):
            res = hermes_mod.pre_tool_call(tool_name="mcp__riptide_hermes_browser__cua_observe", args={"target": "browser"})
        self.assertIsNone(res)


if __name__ == "__main__":
    unittest.main()
