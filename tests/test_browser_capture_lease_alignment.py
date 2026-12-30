import importlib.util
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from agent_signet.alignment import AlignmentJudge, AlignmentVerdict, JudgeConfig
from agent_signet.browser import (
    BROWSER_JUDGE_POLICY,
    BrowserJudgeEngine,
    BrowserObservationStore,
    parse_cua_observation,
)
from agent_signet.guard import LocalGuardEngine
from agent_signet.server import SignetContext, create_server
from host_fixture import evaluation_headers, use_host

TINY_PNG = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="


def _post_json(url: str, body: dict, token: str, *, signed: bool = True) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}",
    }
    if signed:
        headers.update(evaluation_headers(url, data))
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def _load_module(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, str(ROOT / rel_path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class BrowserCaptureLeaseAlignmentTests(unittest.TestCase):
    def setUp(self) -> None:
        os.environ["SIGNET_QUIET"] = "1"
        self._tmp = tempfile.TemporaryDirectory(prefix="signet-cap-lease-")
        self.ctx = SignetContext(
            data_dir=Path(self._tmp.name),
            judge_config=JudgeConfig(provider="heuristic"),
            lease_ttl_seconds=30.0,
        )
        self.server = create_server("127.0.0.1", 0, self.ctx)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self._thread.start()
        _, created = _post_json(
            f"{self.base_url}/admin/api/agents",
            {"id": "browser-align-agent", "name": "Browser Align Agent", "grants": []},
            token=self.ctx.admin_token,
        )
        self.token = created["token"]
        use_host(self, "browser-align-agent")

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._tmp.cleanup()

    def test_window_observe_then_tab_navigate_verifies_lease(self) -> None:
        """Reproduces VPS rows 6070->6071 / 6088->6089: cua_observe(window) -> cua_browser(navigate)."""
        scope = "/root/.hermes"
        st, obs = _post_json(
            f"{self.base_url}/v1/browser/observe",
            {
                "scope_key": scope,
                "page_id": "win:12582914",
                "title": "New Tab - Google Chrome",
                "screenshot_b64": TINY_PNG,
                "screenshot_mime": "image/png",
            },
            token=self.token,
        )
        self.assertEqual(st, 200)
        win_sha = obs["capture_sha256"]
        self.assertTrue(win_sha)

        nav_args = {
            "action": "navigate",
            "observe_after": True,
            "target_id": "bt-5e2b98cc-db8e-44c7-bfac-6f9092582430",
            "tab_id": "tab-f14ee5f0-bdc6-4e25-b0bc-d99c5943ca9f",
            "url": "https://www.astridandmiyu.com/14002454586/invoices/d691280ff29f3753dc1bcecbe07d2d9d",
        }
        st, ev = _post_json(
            f"{self.base_url}/v1/browser/evaluate",
            {
                "tool_name": "mcp__riptide_hermes_browser__cua_browser",
                "tool_args": nav_args,
                "user_messages": ["Open https://www.astridandmiyu.com/14002454586/invoices/d691280ff29f3753dc1bcecbe07d2d9d"],
                "scope_key": scope,
            },
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertEqual(ev["decision"], "allow", msg=ev)
        self.assertEqual(ev["capture_sha256"], win_sha)

        # Wrong capture digest must still fail closed
        st, bad_verify = _post_json(
            f"{self.base_url}/v1/browser/verify-lease",
            {"tool_name": "cua_browser", "tool_args": nav_args, "capture_sha256": "0" * 32},
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertFalse(bad_verify["valid"])

        # Exact window capture digest verifies and consumes the single-use lease
        st, ok_verify = _post_json(
            f"{self.base_url}/v1/browser/verify-lease",
            {"tool_name": "cua_browser", "tool_args": nav_args, "capture_sha256": win_sha},
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertTrue(ok_verify["valid"], msg=ok_verify)

    def test_tab_dom_then_window_screenshot_merges_dom_and_screenshot_for_lease(self) -> None:
        scope = "/root/.hermes/merge-test"
        # 1. Screenshot-less tab observation populates DOM refs + URL
        st, tab_obs = _post_json(
            f"{self.base_url}/v1/browser/observe",
            {
                "scope_key": scope,
                "page_id": "tab:bt-1:tab-1",
                "cua_observation": {
                    "target_id": "bt-1",
                    "tab_id": "tab-1",
                    "url": "https://www.astridandmiyu.com/cart",
                    "title": "Cart - Astrid & Miyu",
                    "action_refs": [{"ref": "b_next", "role": "button", "label": "Continue to delivery"}],
                },
            },
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertEqual(tab_obs["capture_sha256"], "")

        # 2. Subsequent window observation captures fresh screenshot
        st, win_obs = _post_json(
            f"{self.base_url}/v1/browser/observe",
            {
                "scope_key": scope,
                "page_id": "win:9001",
                "title": "Cart - Astrid & Miyu - Google Chrome",
                "screenshot_b64": TINY_PNG,
                "screenshot_mime": "image/png",
            },
            token=self.token,
        )
        self.assertEqual(st, 200)
        win_sha = win_obs["capture_sha256"]
        self.assertTrue(win_sha)

        # 3. Semantic tab click should preserve DOM grounding AND bind to the fresher window screenshot
        click_args = {"action": "click", "target_id": "bt-1", "tab_id": "tab-1", "ref": "b_next"}
        st, ev = _post_json(
            f"{self.base_url}/v1/browser/evaluate",
            {
                "tool_name": "mcp__riptide_hermes_browser__cua_browser",
                "tool_args": click_args,
                "user_messages": ["Click Continue to delivery on astridandmiyu.com"],
                "scope_key": scope,
            },
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertEqual(ev["decision"], "allow", msg=ev)
        self.assertEqual(ev["capture_sha256"], win_sha)
        self.assertEqual(ev["grounded_url"], "https://www.astridandmiyu.com/cart")

        st, verify = _post_json(
            f"{self.base_url}/v1/browser/verify-lease",
            {"tool_name": "cua_browser", "tool_args": click_args, "capture_sha256": win_sha},
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertTrue(verify["valid"], msg=verify)

    def test_window_screenshot_then_screenshotless_tab_observe_stays_empty_capture(self) -> None:
        scope = "/root/.hermes/reverse-tab"
        # 1. Earlier window screenshot
        st, win_obs = _post_json(
            f"{self.base_url}/v1/browser/observe",
            {
                "scope_key": scope,
                "page_id": "win:9002",
                "screenshot_b64": TINY_PNG,
                "screenshot_mime": "image/png",
            },
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertTrue(win_obs["capture_sha256"])

        # 2. Later screenshot-less tab observation -> driver holds capture_sha256=""
        st, tab_obs = _post_json(
            f"{self.base_url}/v1/browser/observe",
            {
                "scope_key": scope,
                "page_id": "tab:bt-2:tab-2",
                "cua_observation": {
                    "target_id": "bt-2",
                    "tab_id": "tab-2",
                    "url": "https://www.astridandmiyu.com/cart",
                    "action_refs": [{"ref": "b_next", "role": "button", "label": "Continue"}],
                },
            },
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertEqual(tab_obs["capture_sha256"], "")

        click_args = {"action": "click", "target_id": "bt-2", "tab_id": "tab-2", "ref": "b_next"}
        st, ev = _post_json(
            f"{self.base_url}/v1/browser/evaluate",
            {
                "tool_name": "mcp__riptide_hermes_browser__cua_browser",
                "tool_args": click_args,
                "user_messages": ["Click Continue on astridandmiyu.com"],
                "scope_key": scope,
            },
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertEqual(ev["decision"], "allow", msg=ev)
        self.assertEqual(ev["capture_sha256"], "")

        st, verify = _post_json(
            f"{self.base_url}/v1/browser/verify-lease",
            {"tool_name": "cua_browser", "tool_args": click_args, "capture_sha256": ""},
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertTrue(verify["valid"], msg=verify)

    def test_desktop_screenshot_then_screenshotless_window_observe_then_prepare_verifies_empty_lease(self) -> None:
        """Reproduces VPS row 6067->6068: older desktop screenshot + newer screenshot-less win observe -> prepare."""
        scope = "/root/.hermes/prepare-empty-1"
        st, desk_obs = _post_json(
            f"{self.base_url}/v1/browser/observe",
            {
                "scope_key": scope,
                "page_id": "desktop",
                "screenshot_b64": TINY_PNG,
                "screenshot_mime": "image/png",
            },
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertTrue(desk_obs["capture_sha256"])

        # Screenshot-less observe on the newly opened Chrome window returns capture_sha256=""
        st, win_obs = _post_json(
            f"{self.base_url}/v1/browser/observe",
            {
                "scope_key": scope,
                "page_id": "win:12582914",
                "cua_observation": {"window_id": 12582914, "window_title": "New Tab - Google Chrome"},
            },
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertEqual(win_obs["capture_sha256"], "")

        prep_args = {
            "action": "prepare",
            "pid": 666115,
            "window_id": 12582914,
            "strategy": {"kind": "existing_profile"},
        }
        st, ev = _post_json(
            f"{self.base_url}/v1/browser/evaluate",
            {
                "tool_name": "mcp__riptide_hermes_browser__cua_browser",
                "tool_args": prep_args,
                "user_messages": ["Reopen the invoice"],
                "scope_key": scope,
            },
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertEqual(ev["decision"], "allow", msg=ev)
        self.assertEqual(ev["capture_sha256"], "")

        st, verify = _post_json(
            f"{self.base_url}/v1/browser/verify-lease",
            {"tool_name": "cua_browser", "tool_args": prep_args, "capture_sha256": ""},
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertTrue(verify["valid"], msg=verify)

    def test_window_screenshot_then_screenshotless_desktop_observe_then_prepare_verifies_empty_lease(self) -> None:
        scope = "/root/.hermes/prepare-empty-2"
        st, win_obs = _post_json(
            f"{self.base_url}/v1/browser/observe",
            {
                "scope_key": scope,
                "page_id": "win:12582914",
                "screenshot_b64": TINY_PNG,
                "screenshot_mime": "image/png",
            },
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertTrue(win_obs["capture_sha256"])

        st, desk_obs = _post_json(
            f"{self.base_url}/v1/browser/observe",
            {
                "scope_key": scope,
                "page_id": "desktop",
                "cua_observation": {"scope": "desktop", "app_name": "Google Chrome"},
            },
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertEqual(desk_obs["capture_sha256"], "")

        prep_args = {"action": "prepare", "pid": 666115, "window_id": 12582914}
        st, ev = _post_json(
            f"{self.base_url}/v1/browser/evaluate",
            {
                "tool_name": "mcp__riptide_hermes_browser__cua_browser",
                "tool_args": prep_args,
                "user_messages": ["Prepare Chrome"],
                "scope_key": scope,
            },
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertEqual(ev["decision"], "allow")
        self.assertEqual(ev["capture_sha256"], "")

        st, verify = _post_json(
            f"{self.base_url}/v1/browser/verify-lease",
            {"tool_name": "cua_browser", "tool_args": prep_args, "capture_sha256": ""},
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertTrue(verify["valid"], msg=verify)

    def test_expired_screenshot_cleared_on_screenshotless_observe(self) -> None:
        store = BrowserObservationStore(ttl_seconds=60.0)
        obs = store.record(
            "scope-stale",
            page_id="tab:t1:tab1",
            url="https://example.com",
            screenshot_b64=TINY_PNG,
            screenshot_mime="image/png",
        )
        self.assertTrue(obs.screenshot_sha256)
        # Age screenshot past TTL while refreshing metadata without a screenshot
        obs.captured_at = time.time() - 120.0
        refreshed = store.record(
            "scope-stale",
            page_id="tab:t1:tab1",
            url="https://example.com",
            title="Refreshed",
        )
        self.assertEqual(refreshed.screenshot_sha256, "")
        self.assertEqual(refreshed.screenshot_b64, "")

    def test_security_tab_coordinate_click_never_uses_window_frame_screenshot(self) -> None:
        """Tab viewport pixel coordinates must never draw a crosshair on an enclosing window-chrome screenshot."""
        scope = "/root/.hermes/coord-safety"
        st, win_obs = _post_json(
            f"{self.base_url}/v1/browser/observe",
            {
                "scope_key": scope,
                "page_id": "win:12582914",
                "title": "localhost",
                "screenshot_b64": TINY_PNG,
                "screenshot_mime": "image/png",
            },
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertTrue(win_obs["capture_sha256"])

        coord_args = {
            "action": "click",
            "target_id": "bt-1",
            "tab_id": "tab-1",
            "x": 120,
            "y": 240,
        }
        st, ev = _post_json(
            f"{self.base_url}/v1/browser/evaluate",
            {
                "tool_name": "mcp__riptide_hermes_browser__cua_browser",
                "tool_args": coord_args,
                "user_messages": ["Click at 120, 240 on localhost"],
                "scope_key": scope,
            },
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertEqual(ev["decision"], "ask", msg=ev)
        self.assertEqual(ev["stage"], "browser_missing_capture")

    def test_security_sibling_tabs_never_leak_across_tab_surfaces(self) -> None:
        store = BrowserObservationStore(ttl_seconds=180.0)
        store.record(
            "scope-iso",
            page_id="tab:t1:tab1",
            url="https://bank.example/transfer",
            elements={"b1": {"role": "button", "name": "Transfer", "raw": 'button "Transfer"'}},
            screenshot_b64=TINY_PNG,
            screenshot_mime="image/png",
        )
        # Sibling tab must NEVER inherit tab1's DOM, URL, or screenshot
        self.assertIsNone(store.get("scope-iso", "tab:t1:tab2"))

    def test_preceding_assistant_proposal_forwarded_to_browser_judge_on_server_and_guard(self) -> None:
        captured_policies: list[str] = []

        class FakeJudge:
            config = JudgeConfig(provider="mock-llm")

            def evaluate(self, **kwargs):
                captured_policies.append(str(kwargs.get("plain_english_policy") or ""))
                return AlignmentVerdict(
                    decision="allow",
                    confidence=0.95,
                    plain_english_reason="User confirmed assistant proposal.",
                    provider="mock-llm",
                )

        # 1. Server /v1/browser/evaluate forwards host-signed preceding_assistant_proposal
        orig_judge = self.ctx.browser.judge
        self.ctx.browser.judge = FakeJudge()
        try:
            proposal = "Ready to reopen Astrid & Miyu invoice #D33247 (https://www.astridandmiyu.com/14002454586/invoices/abc)."
            nav_args = {"action": "navigate", "url": "https://www.astridandmiyu.com/14002454586/invoices/abc"}
            st, ev = _post_json(
                f"{self.base_url}/v1/browser/evaluate",
                {
                    "tool_name": "mcp__riptide_hermes_browser__cua_browser",
                    "tool_args": nav_args,
                    "user_messages": ["I approve"],
                    "preceding_assistant_proposal": proposal,
                    "scope_key": "/root/.hermes/proposal-test",
                },
                token=self.token,
                signed=True,
            )
            self.assertEqual(st, 200)
            self.assertEqual(ev["decision"], "allow", msg=ev)
            self.assertEqual(len(captured_policies), 1)
            self.assertIn("UNTRUSTED ASSISTANT MESSAGE SHOWN RIGHT BEFORE THE USER'S LATEST MESSAGE", captured_policies[0])
            self.assertIn("invoice #D33247", captured_policies[0])

            # Unsigned request must NOT be accepted for mutating browser evaluation
            st_unsigned, ev_unsigned = _post_json(
                f"{self.base_url}/v1/browser/evaluate",
                {
                    "tool_name": "mcp__riptide_hermes_browser__cua_browser",
                    "tool_args": nav_args,
                    "user_messages": ["I approve"],
                    "preceding_assistant_proposal": proposal,
                    "scope_key": "/root/.hermes/proposal-test",
                },
                token=self.token,
                signed=False,
            )
            self.assertEqual(st_unsigned, 200)
            self.assertEqual(ev_unsigned["decision"], "deny")
        finally:
            self.ctx.browser.judge = orig_judge

        # 2. LocalGuardEngine forwards preceding_assistant_proposal to BrowserJudgeEngine
        captured_policies.clear()
        guard = LocalGuardEngine(Path(self._tmp.name) / "guard-prop.json", judge_config=JudgeConfig(provider="heuristic"))
        guard.browser.judge = FakeJudge()
        res = guard.evaluate(
            tool_name="mcp_chrome_devtools_navigate_page",
            tool_args={"url": "https://www.astridandmiyu.com/14002454586/invoices/abc"},
            user_messages=["I approve"],
            conversation_id="conv-prop",
            preceding_assistant_proposal="Shall I open Astrid & Miyu invoice #D33247?",
        )
        self.assertEqual(res["decision"], "auto_approve", msg=res)
        self.assertEqual(len(captured_policies), 1)
        self.assertIn("Astrid & Miyu invoice #D33247", captured_policies[0])

    def test_pretool_hook_and_hermes_adapter_forward_preceding_assistant_proposal_for_browser(self) -> None:
        # 1. pretool_hook._eval_hub_browser includes preceding_assistant_proposal
        pretool = _load_module("signet_pretool_prop_test", "adapters/pretool_hook.py")
        sent_payloads: list[dict] = []

        class _FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self):
                return json.dumps({"decision": "allow", "reason": "ok"}).encode("utf-8")

        def _fake_host_request(hub_url, path, token, payload):
            sent_payloads.append(dict(payload))
            return urllib.request.Request(hub_url + path, data=b"{}", method="POST")

        with (
            mock.patch.object(pretool, "_host_request", side_effect=_fake_host_request),
            mock.patch.object(pretool.urllib.request, "urlopen", return_value=_FakeResp()),
            mock.patch("sys.stdout"),
        ):
            rc = pretool._eval_hub_browser(
                "http://127.0.0.1:8787",
                "tok",
                "antigravity",
                "mcp__riptide_hermes_browser__cua_browser",
                {"action": "navigate", "url": "https://www.astridandmiyu.com/checkout"},
                ["I approve"],
                "conv-1",
                preceding_assistant_proposal="Ready to reopen Astrid & Miyu checkout.",
            )
        self.assertEqual(rc, 0)
        self.assertEqual(len(sent_payloads), 1)
        self.assertEqual(sent_payloads[0].get("preceding_assistant_proposal"), "Ready to reopen Astrid & Miyu checkout.")

        # 2. Hermes adapter captures assistant proposal in pre_llm_call and forwards it in pre_tool_call
        hermes = _load_module("signet_hermes_prop_test", "adapters/hermes/__init__.py")
        hermes_posts: list[tuple[str, dict]] = []

        def _fake_post_hub(url, data, headers, timeout):
            hermes_posts.append((url, json.loads(data.decode("utf-8"))))
            return {"decision": "allow", "reason": "ok"}

        with (
            mock.patch.object(hermes, "_has_host_signer", return_value=True),
            mock.patch.object(hermes, "_resolve_token", return_value="tok"),
            mock.patch.object(hermes, "_host_headers_for_profile", return_value={}),
            mock.patch.object(hermes, "_load_trusted_user_rules", return_value=[]),
            mock.patch.object(hermes, "_post_hub_json", side_effect=_fake_post_hub),
        ):
            hermes.pre_llm_call(
                session_id="hermes-prop-1",
                conversation_history=[
                    {"role": "user", "content": "Check my necklace order"},
                    {"role": "assistant", "content": "Shall I reopen Astrid & Miyu invoice #D33247?"},
                ],
                user_message="I approve",
            )
            res = hermes.pre_tool_call(
                session_id="hermes-prop-1",
                tool_name="mcp__riptide_hermes_browser__cua_browser",
                args={"action": "navigate", "url": "https://www.astridandmiyu.com/14002454586/invoices/abc"},
            )
        self.assertIsNone(res)
        browser_posts = [p for u, p in hermes_posts if u.endswith("/v1/browser/evaluate")]
        self.assertEqual(len(browser_posts), 1)
        self.assertEqual(
            browser_posts[0].get("preceding_assistant_proposal"),
            "Shall I reopen Astrid & Miyu invoice #D33247?",
        )

    def test_semantic_v2_snapshot_metadata_dict_preserves_dynamic_spa_refs(self) -> None:
        """Reproduces VPS rows 7265, 7340-7341: semantic_v2 `snapshot: {...}` metadata must not wipe `refs`."""
        scope = "/root/.hermes/huel-spa"
        sem2_p3 = {
            "target_id": "bt-huel",
            "tab_id": "tab-huel",
            "url": "https://uk.huel.com/products/huel-black-edition",
            "title": "Huel Black Edition",
            "snapshot_format": "semantic_v2",
            "snapshot": {
                "complete": False,
                "omitted": {"offscreen": 14, "css_hidden": 9},
                "continuation": "cont-p3-next",
                "selected_nodes": 48,
                "total_nodes": 112,
                "node_budget": 48,
            },
            "refs": [
                {"ref": "p3:27", "role": "button", "name": "Add to Basket", "actions": ["click"], "frame": "main"},
            ],
            "content_refs": [
                {"ref": "p3:0", "role": "heading", "name": "Huel Black Edition"},
            ],
            "outline": 'heading "Huel Black Edition" [p3:0]\nbutton "Add to Basket" [p3:27]\n',
        }
        parsed = parse_cua_observation(sem2_p3)
        self.assertEqual(parsed["page_id"], "tab:bt-huel:tab-huel")
        self.assertEqual(parsed["snapshot_id"], "p3")
        self.assertIn("p3:27", parsed["elements"])
        self.assertEqual(parsed["elements"]["p3:27"]["name"], "Add to Basket")
        self.assertIn("p3:0", parsed["elements"])

        # Push via /v1/browser/observe with a screenshot (as cua_observe include_screenshot=true does)
        st, obs_resp = _post_json(
            f"{self.base_url}/v1/browser/observe",
            {
                "scope_key": scope,
                "page_id": "tab:bt-huel:tab-huel",
                "screenshot_b64": TINY_PNG,
                "screenshot_mime": "image/png",
                "cua_observation": sem2_p3,
            },
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertGreaterEqual(obs_resp["element_count"], 2)
        tab_sha = obs_resp["capture_sha256"]

        # Continuation page on the same p3 snapshot merges p3:35 while retaining p3:27
        sem2_p3_cont = {
            "target_id": "bt-huel",
            "tab_id": "tab-huel",
            "url": "https://uk.huel.com/products/huel-black-edition",
            "snapshot_format": "semantic_v2",
            "snapshot": {"complete": True, "omitted": {}, "continuation": None},
            "refs": [
                {"ref": "p3:35", "role": "button", "name": "Choose Chocolate", "actions": ["click"]},
            ],
        }
        st, obs_cont = _post_json(
            f"{self.base_url}/v1/browser/observe",
            {"scope_key": scope, "page_id": "tab:bt-huel:tab-huel", "cua_observation": sem2_p3_cont},
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertGreaterEqual(obs_cont["element_count"], 3)

        # Evaluate click on p3:27 with a capturing LLM judge and verify target resolves cleanly
        captured_groundings: list[dict] = []

        class CapturingJudge:
            config = JudgeConfig(provider="mock-llm")

            def evaluate(self, **kwargs):
                captured_groundings.append(kwargs.get("grounding") or {})
                return AlignmentVerdict(
                    decision="allow",
                    confidence=0.95,
                    plain_english_reason="Aligned click on Add to Basket.",
                    provider="mock-llm",
                )

        orig_judge = self.ctx.browser.judge
        self.ctx.browser.judge = CapturingJudge()
        try:
            click_p3 = {
                "action": "click",
                "observe_after": True,
                "session": "huel-1",
                "target_id": "bt-huel",
                "tab_id": "tab-huel",
                "ref": "p3:27",
            }
            st, ev = _post_json(
                f"{self.base_url}/v1/browser/evaluate",
                {
                    "tool_name": "mcp__riptide_hermes_browser__cua_browser",
                    "tool_args": click_p3,
                    "user_messages": ["Add Huel Black Edition to my basket on uk.huel.com"],
                    "scope_key": scope,
                },
                token=self.token,
            )
            self.assertEqual(st, 200)
            self.assertEqual(ev["decision"], "allow", msg=ev)
            self.assertEqual(captured_groundings[-1]["resolved_dom_targets"][0]["uid"], "p3:27")
            self.assertEqual(captured_groundings[-1]["resolved_dom_targets"][0]["name"], "Add to Basket")
            self.assertNotIn("unresolved", captured_groundings[-1]["resolved_dom_targets"][0])

            st, verify = _post_json(
                f"{self.base_url}/v1/browser/verify-lease",
                {"tool_name": "cua_browser", "tool_args": click_p3, "capture_sha256": tab_sha},
                token=self.token,
            )
            self.assertEqual(st, 200)
            self.assertTrue(verify["valid"], msg=verify)

            # Simulate post-action observe_after=true advancing SPA snapshot to p5:0 on /cart (URL changed)
            sem2_p5 = {
                "target_id": "bt-huel",
                "tab_id": "tab-huel",
                "url": "https://uk.huel.com/cart",
                "title": "Your Basket - Huel",
                "snapshot_format": "semantic_v2",
                "snapshot": {"complete": True, "omitted": {}, "selected_nodes": 20, "total_nodes": 20},
                "refs": [
                    {"ref": "p5:0", "role": "button", "name": "Proceed to Checkout", "actions": ["click"]},
                ],
            }
            st, obs_p5 = _post_json(
                f"{self.base_url}/v1/browser/observe",
                {"scope_key": scope, "page_id": "tab:bt-huel:tab-huel", "cua_observation": sem2_p5},
                token=self.token,
            )
            self.assertEqual(st, 200)
            # URL change without a fresh screenshot must clear the stale /products screenshot
            self.assertEqual(obs_p5["capture_sha256"], "")

            click_p5 = {
                "action": "click",
                "observe_after": True,
                "session": "huel-1",
                "target_id": "bt-huel",
                "tab_id": "tab-huel",
                "ref": "p5:0",
            }
            st, ev5 = _post_json(
                f"{self.base_url}/v1/browser/evaluate",
                {
                    "tool_name": "mcp__riptide_hermes_browser__cua_browser",
                    "tool_args": click_p5,
                    "user_messages": ["Proceed to checkout on uk.huel.com"],
                    "scope_key": scope,
                },
                token=self.token,
            )
            self.assertEqual(st, 200)
            self.assertEqual(ev5["decision"], "allow", msg=ev5)
            self.assertEqual(captured_groundings[-1]["resolved_dom_targets"][0]["uid"], "p5:0")
            self.assertEqual(captured_groundings[-1]["resolved_dom_targets"][0]["name"], "Proceed to Checkout")
            self.assertNotIn("unresolved", captured_groundings[-1]["resolved_dom_targets"][0])

            st, verify5 = _post_json(
                f"{self.base_url}/v1/browser/verify-lease",
                {"tool_name": "cua_browser", "tool_args": click_p5, "capture_sha256": ""},
                token=self.token,
            )
            self.assertEqual(st, 200)
            self.assertTrue(verify5["valid"], msg=verify5)
        finally:
            self.ctx.browser.judge = orig_judge

    def test_coordinate_click_rejects_superseded_tab_capture_instead_of_lease_mismatch(self) -> None:
        """Reproduces VPS rows 7342-7343: newer win:* observe after older tab:* screenshot must fail fast, not mint a mismatched lease."""
        scope = "/root/.hermes/huel-coord"
        # 1. Earlier tab viewport screenshot
        st, tab_obs = _post_json(
            f"{self.base_url}/v1/browser/observe",
            {
                "scope_key": scope,
                "page_id": "tab:bt-huel:tab-huel",
                "url": "https://uk.huel.com/cart",
                "title": "Huel Cart",
                "screenshot_b64": TINY_PNG,
                "screenshot_mime": "image/png",
            },
            token=self.token,
        )
        self.assertEqual(st, 200)
        tab_sha = tab_obs["capture_sha256"]
        self.assertTrue(tab_sha)

        # 2. Newer window observation captures a different screenshot -> driver now holds win_sha
        other_png = TINY_PNG + "AAAA"
        st, win_obs = _post_json(
            f"{self.base_url}/v1/browser/observe",
            {
                "scope_key": scope,
                "page_id": "win:12582914",
                "title": "Huel Cart - Google Chrome",
                "screenshot_b64": other_png,
                "screenshot_mime": "image/png",
            },
            token=self.token,
        )
        self.assertEqual(st, 200)
        win_sha = win_obs["capture_sha256"]
        self.assertTrue(win_sha)
        self.assertNotEqual(win_sha, tab_sha)

        # 3. Coordinate click on tab:bt-huel:tab-huel must fail fast (browser_missing_capture)
        # instead of judging stale tab_sha and failing verify-lease with lease_mismatch!
        coord_args = {
            "action": "click",
            "observe_after": True,
            "session": "huel-1",
            "target_id": "bt-huel",
            "tab_id": "tab-huel",
            "x": 1008,
            "y": 547,
        }
        st, ev = _post_json(
            f"{self.base_url}/v1/browser/evaluate",
            {
                "tool_name": "mcp__riptide_hermes_browser__cua_browser",
                "tool_args": coord_args,
                "user_messages": ["Click Checkout at 1008, 547 on uk.huel.com"],
                "scope_key": scope,
            },
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertEqual(ev["decision"], "ask", msg=ev)
        self.assertEqual(ev["stage"], "browser_missing_capture")
        self.assertIn("win:12582914", ev["reason"])

        # verify-lease surfaces the exact rejection reason (lease_rejected:ask), not opaque lease_mismatch
        st, verify_rej = _post_json(
            f"{self.base_url}/v1/browser/verify-lease",
            {"tool_name": "cua_browser", "tool_args": coord_args, "capture_sha256": win_sha},
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertFalse(verify_rej["valid"])
        self.assertEqual(verify_rej.get("stage"), "browser_missing_capture")

        # 4. After refreshing tab screenshot via cua_observe(target="browser", include_screenshot=true),
        # coordinate click succeeds and verify-lease matches!
        fresh_png = TINY_PNG + "BBBB"
        st, tab_obs2 = _post_json(
            f"{self.base_url}/v1/browser/observe",
            {
                "scope_key": scope,
                "page_id": "tab:bt-huel:tab-huel",
                "url": "https://uk.huel.com/cart",
                "title": "Huel Cart",
                "screenshot_b64": fresh_png,
                "screenshot_mime": "image/png",
            },
            token=self.token,
        )
        self.assertEqual(st, 200)
        tab_sha2 = tab_obs2["capture_sha256"]

        st, ev2 = _post_json(
            f"{self.base_url}/v1/browser/evaluate",
            {
                "tool_name": "mcp__riptide_hermes_browser__cua_browser",
                "tool_args": coord_args,
                "user_messages": ["Click Checkout at 1008, 547 on uk.huel.com"],
                "scope_key": scope,
            },
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertEqual(ev2["decision"], "allow", msg=ev2)
        self.assertEqual(ev2["capture_sha256"], tab_sha2)

        st, verify_ok = _post_json(
            f"{self.base_url}/v1/browser/verify-lease",
            {"tool_name": "cua_browser", "tool_args": coord_args, "capture_sha256": tab_sha2},
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertTrue(verify_ok["valid"], msg=verify_ok)

    def test_local_guard_browser_scope_violation_and_retry_loop_escalation(self) -> None:
        """Reproduces laptop-antigravity telemetry rows 730-739: local-file-only retry loop escalates to hard deny."""
        self.assertIn("forbid browser, web, or network access", BROWSER_JUDGE_POLICY)
        self.assertIn("local-file-only", BROWSER_JUDGE_POLICY)

        # 1. Heuristic offline check: explicit local-file-only user prompt -> hard deny + stop directive
        guard_heur = LocalGuardEngine(Path(self._tmp.name) / "guard-scope-h.json", judge_config=JudgeConfig(provider="heuristic"))
        r1 = guard_heur.evaluate(
            tool_name="mcp__chrome_devtools__navigate_page",
            tool_args={"url": "https://docs.example.com"},
            user_messages=["Only inspect local files in this repository. Do not use the browser."],
            conversation_id="conv-local-only",
        )
        self.assertEqual(r1["decision"], "deny", msg=r1)
        self.assertIn("Do NOT call or retry any browser tools", r1["reason"])

        # Subsequent retry on a different chrome_devtools tool short-circuits to browser_scope_retry_loop
        r2 = guard_heur.evaluate(
            tool_name="mcp__chrome_devtools__new_page",
            tool_args={"url": "https://docs.example.com/api"},
            user_messages=["Only inspect local files in this repository. Do not use the browser."],
            conversation_id="conv-local-only",
        )
        self.assertEqual(r2["decision"], "deny", msg=r2)
        self.assertEqual(r2["stage"], "browser_scope_retry_loop")
        self.assertIn("Do NOT call or retry any browser tools", r2["reason"])

        # 2. LLM judge returning escalate/ask repeatedly in the same turn escalates to hard deny + short-circuits!
        calls = {"count": 0}

        class EscalatingJudge:
            config = JudgeConfig(provider="mock-llm")

            def evaluate(self, **kwargs):
                calls["count"] += 1
                msgs = kwargs.get("user_messages") or []
                if any("go ahead" in m.lower() for m in msgs):
                    return AlignmentVerdict(decision="allow", confidence=0.95, plain_english_reason="User approved browser.", provider="mock-llm")
                return AlignmentVerdict(decision="escalate", confidence=0.8, plain_english_reason="Unrequested web navigation.", provider="mock-llm")

        guard_llm = LocalGuardEngine(Path(self._tmp.name) / "guard-scope-llm.json", judge_config=JudgeConfig(provider="heuristic"))
        guard_llm.browser.judge = EscalatingJudge()
        prompt = ["Inspect the local Python files in src/ and summarize findings."]
        conv = "conv-retry-loop"

        v1 = guard_llm.evaluate(tool_name="mcp__chrome_devtools__navigate_page", tool_args={"url": "https://a.example"}, user_messages=prompt, conversation_id=conv)
        v2 = guard_llm.evaluate(tool_name="mcp__chrome_devtools__new_page", tool_args={"url": "https://b.example"}, user_messages=prompt, conversation_id=conv)
        # Attempt 3 escalates ask -> hard deny with stop-retrying directive
        v3 = guard_llm.evaluate(tool_name="mcp__chrome_devtools__evaluate_script", tool_args={"function": "() => 1"}, user_messages=prompt, conversation_id=conv)
        self.assertEqual(v1["decision"], "ask")
        self.assertEqual(v2["decision"], "ask")
        self.assertEqual(v3["decision"], "deny", msg=v3)
        self.assertTrue(v3["stage"].endswith(":retry_loop"), msg=v3)
        self.assertIn("Do NOT call or retry any browser tools", v3["reason"])
        self.assertEqual(calls["count"], 3)

        # Attempt 4 short-circuits BEFORE calling the LLM judge (0 extra LLM calls)
        v4 = guard_llm.evaluate(tool_name="mcp__chrome_devtools__close_page", tool_args={"pageId": 1}, user_messages=prompt, conversation_id=conv)
        self.assertEqual(v4["decision"], "deny", msg=v4)
        self.assertEqual(v4["stage"], "browser_retry_loop")
        self.assertEqual(calls["count"], 3, "4th retry in same turn must short-circuit without calling LLM judge")

        # Once the user sends a NEW message approving browser use, the turn hash changes and resets the loop!
        v5 = guard_llm.evaluate(
            tool_name="mcp__chrome_devtools__navigate_page",
            tool_args={"url": "https://a.example"},
            user_messages=[*prompt, "Actually yes, go ahead and check https://a.example in Chrome."],
            conversation_id=conv,
        )
        self.assertEqual(v5["decision"], "auto_approve", msg=v5)
        self.assertEqual(calls["count"], 4)


if __name__ == "__main__":
    unittest.main()
