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
from agent_signet.browser import BrowserJudgeEngine, BrowserObservationStore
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
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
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


if __name__ == "__main__":
    unittest.main()
