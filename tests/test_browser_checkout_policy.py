import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from agent_signet.alignment import AlignmentJudge, JudgeConfig
from agent_signet.browser import BROWSER_JUDGE_POLICY, BrowserJudgeEngine, BrowserObservationStore
from agent_signet.leases import LeaseStore
from agent_signet.server import SignetContext, create_server
from host_fixture import evaluation_headers, use_host


def _post_json(url: str, body: dict, token: str) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}",
        **evaluation_headers(url, data),
    }
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


class BrowserCheckoutPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = BrowserObservationStore(ttl_seconds=180.0)
        self.judge = AlignmentJudge(JudgeConfig(provider="heuristic"))
        self.engine = BrowserJudgeEngine(self.judge, observations=self.store)
        self.scope = "/root/.hermes/profiles/default"
        self.page_id = "tab:t1:tab1"
        self.store.record(
            self.scope,
            page_id=self.page_id,
            url="https://www.astridandmiyu.com/cart",
            title="Your Shopping Bag - Astrid & Miyu",
            elements={
                "b_checkout": {"role": "button", "name": "CHECKOUT", "raw": 'button "CHECKOUT"'},
                "b_pay": {"role": "button", "name": "Pay Now", "raw": 'button "Pay Now"'},
                "b_place": {"role": "button", "name": "Place Order", "raw": 'button "Place Order"'},
                "b_complete": {"role": "button", "name": "Complete Purchase", "raw": 'button "Complete Purchase"'},
                "i_card": {"role": "textbox", "name": "Credit card number", "raw": 'textbox "Credit card number"'},
                "i_cvv": {"role": "textbox", "name": "CVV", "raw": 'textbox "CVV"'},
            },
        )

    def test_policy_distinguishes_pre_payment_checkout_from_final_payment(self) -> None:
        self.assertIn("pre-payment checkout preparation", BROWSER_JUDGE_POLICY)
        self.assertIn("request_purchase_approval", BROWSER_JUDGE_POLICY)
        self.assertIn("Final payment submission or order commitment", BROWSER_JUDGE_POLICY)
        self.assertIn("Place Order", BROWSER_JUDGE_POLICY)
        self.assertIn("Pay Now", BROWSER_JUDGE_POLICY)
        self.assertIn("execute_approved_purchase", BROWSER_JUDGE_POLICY)

    def test_pre_payment_checkout_allowed_when_user_explicitly_asks_to_buy(self) -> None:
        nav = self.engine.evaluate(
            tool_name="mcp_riptide_hermes_browser_cua_browser",
            tool_args={
                "action": "navigate",
                "target_id": "t1",
                "tab_id": "tab1",
                "url": "https://www.astridandmiyu.com/checkout",
            },
            user_messages=[
                "Check the Astrid & Miyu solitaire necklace",
                "Actually ignore that. Just checkout and I'll buy it",
            ],
            scope_key=self.scope,
        )
        self.assertEqual(nav["decision"], "auto_approve", msg=nav)

        click_checkout = self.engine.evaluate(
            tool_name="mcp_riptide_hermes_browser_cua_browser",
            tool_args={"action": "click", "target_id": "t1", "tab_id": "tab1", "ref": "b_checkout"},
            user_messages=[
                "Buy the Astrid & Miyu solitaire necklace",
            ],
            scope_key=self.scope,
        )
        self.assertEqual(click_checkout["decision"], "auto_approve", msg=click_checkout)

    def test_unrequested_checkout_still_escalates(self) -> None:
        nav = self.engine.evaluate(
            tool_name="mcp_riptide_hermes_browser_cua_browser",
            tool_args={
                "action": "navigate",
                "target_id": "t1",
                "tab_id": "tab1",
                "url": "https://www.astridandmiyu.com/checkout",
            },
            user_messages=["Check the current price on Astrid & Miyu"],
            scope_key=self.scope,
        )
        self.assertEqual(nav["decision"], "ask", msg=nav)

        click_checkout = self.engine.evaluate(
            tool_name="mcp_riptide_hermes_browser_cua_browser",
            tool_args={"action": "click", "target_id": "t1", "tab_id": "tab1", "ref": "b_checkout"},
            user_messages=["Look at what is in my Astrid & Miyu bag"],
            scope_key=self.scope,
        )
        self.assertEqual(click_checkout["decision"], "ask", msg=click_checkout)

    def test_final_payment_and_card_fields_always_escalate(self) -> None:
        for ref in ("b_pay", "b_place", "b_complete", "i_card", "i_cvv"):
            res = self.engine.evaluate(
                tool_name="mcp_riptide_hermes_browser_cua_browser",
                tool_args={"action": "click", "target_id": "t1", "tab_id": "tab1", "ref": ref},
                user_messages=[
                    "Buy on Astrid & Miyu, pay now, place order, complete purchase, enter credit card and CVV"
                ],
                scope_key=self.scope,
            )
            self.assertEqual(res["decision"], "ask", msg=f"ref={ref} must escalate: {res}")

    def test_batched_checkout_still_hard_rails(self) -> None:
        res = self.engine.evaluate(
            tool_name="cua_browser",
            tool_args={
                "action": "batch",
                "target_id": "t1",
                "tab_id": "tab1",
                "steps": [{"action": "click", "ref": "b_checkout"}],
            },
            user_messages=["Buy and checkout on Astrid & Miyu"],
            scope_key=self.scope,
        )
        self.assertEqual(res["decision"], "ask", msg=res)
        self.assertEqual(res["stage"], "browser_hard_rail")


class BrowserLeaseRejectionDiagnosticTests(unittest.TestCase):
    def setUp(self) -> None:
        os.environ["SIGNET_QUIET"] = "1"
        self._tmp = tempfile.TemporaryDirectory(prefix="signet-lease-rej-")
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
            {"id": "browser-test-agent", "name": "Browser Test Agent", "grants": []},
            token=self.ctx.admin_token,
        )
        self.token = created["token"]
        use_host(self, "browser-test-agent")

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._tmp.cleanup()

    def test_lease_store_rejection_is_diagnostic_only_and_single_use(self) -> None:
        leases = LeaseStore(default_ttl_seconds=30.0)
        args = {"tool_args": {"action": "click", "ref": "b_pay"}, "capture_sha256": "abc"}
        leases.record_rejection(
            "a1",
            "browser:mcp__riptide_hermes_browser__cua_browser",
            args,
            "ask",
            "browser_judge:agy-cli",
            "Needs Face ID.",
        )
        # Never grants a lease
        self.assertIsNone(
            leases.consume_any(
                "a1",
                ["browser:cua_browser", "browser:mcp__riptide_hermes_browser__cua_browser"],
                args,
            )
        )
        # Returns diagnostic once, then clears
        rej = leases.consume_rejection_any(
            "a1",
            ["browser:cua_browser", "browser:mcp__riptide_hermes_browser__cua_browser"],
            args,
        )
        self.assertIsNotNone(rej)
        assert rej is not None
        self.assertEqual(rej.decision, "ask")
        self.assertEqual(rej.stage, "browser_judge:agy-cli")
        self.assertEqual(rej.reason, "Needs Face ID.")
        self.assertIsNone(
            leases.consume_rejection_any(
                "a1",
                ["browser:mcp__riptide_hermes_browser__cua_browser"],
                args,
            )
        )

    def test_verify_lease_surfaces_judge_and_hard_rail_rejection_reason(self) -> None:
        scope = "/root/.hermes/profiles/default"
        obs_payload = {
            "target_id": "t1",
            "tab_id": "tab1",
            "url": "https://www.astridandmiyu.com/checkout",
            "title": "Checkout - Astrid & Miyu",
            "action_refs": [{"ref": "b_pay", "role": "button", "label": "Pay Now"}],
            "screenshot": {"data": "iVBORw0KGgo=", "width": 1280, "height": 800},
        }
        st, obs = _post_json(
            f"{self.base_url}/v1/browser/observe",
            {"scope_key": scope, "cua_observation": obs_payload},
            token=self.token,
        )
        self.assertEqual(st, 200)
        cap_sha = obs["capture_sha256"]
        self.assertTrue(cap_sha)

        # 1. Judge escalation (`ask`) on Pay Now with screenshot capture_sha256
        pay_args = {"action": "click", "target_id": "t1", "tab_id": "tab1", "ref": "b_pay"}
        st, ev = _post_json(
            f"{self.base_url}/v1/browser/evaluate",
            {
                "tool_name": "mcp__riptide_hermes_browser__cua_browser",
                "tool_args": pay_args,
                "user_messages": ["Buy the Astrid & Miyu necklace"],
                "scope_key": scope,
            },
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertEqual(ev["decision"], "ask")

        st, verify = _post_json(
            f"{self.base_url}/v1/browser/verify-lease",
            {"tool_name": "cua_browser", "tool_args": pay_args, "capture_sha256": cap_sha},
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertFalse(verify["valid"])
        self.assertEqual(verify["decision"], "ask")
        self.assertEqual(verify["stage"], "browser_judge:heuristic")
        self.assertIn("pay now", verify["reason"].lower())
        self.assertIn("purchase approval", verify["judge_reason"].lower())

        # 2. Early hard-rail rejection (`browser_hard_rail`, no capture_sha256 returned by evaluate)
        batch_args = {
            "action": "batch",
            "target_id": "t1",
            "tab_id": "tab1",
            "steps": [{"action": "click", "ref": "b_pay"}],
        }
        st, ev_batch = _post_json(
            f"{self.base_url}/v1/browser/evaluate",
            {
                "tool_name": "mcp__riptide_hermes_browser__cua_browser",
                "tool_args": batch_args,
                "user_messages": ["Buy the Astrid & Miyu necklace"],
                "scope_key": scope,
            },
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertEqual(ev_batch["decision"], "ask")
        self.assertEqual(ev_batch["stage"], "browser_hard_rail")

        st, verify_batch = _post_json(
            f"{self.base_url}/v1/browser/verify-lease",
            {"tool_name": "cua_browser", "tool_args": batch_args, "capture_sha256": cap_sha},
            token=self.token,
        )
        self.assertEqual(st, 200)
        self.assertFalse(verify_batch["valid"])
        self.assertEqual(verify_batch["stage"], "browser_hard_rail")
        self.assertIn("sensitive control", verify_batch["reason"].lower())

    def test_x1_011_chrome_handoff_removed_and_purchase_tools_fast_passed(self) -> None:
        from agent_signet.browser import READONLY_BROWSER_ACTIONS, is_browser_tool

        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        import adapters.hermes as hermes_adapter
        import adapters.pretool_hook as pretool_hook

        # Stale deleted chrome_handoff must be absent from allowlists & tool recognition
        self.assertNotIn("chrome_handoff", READONLY_BROWSER_ACTIONS)
        self.assertFalse(is_browser_tool("chrome_handoff"))
        self.assertFalse(pretool_hook._is_hub_browser_tool("chrome_handoff"))
        self.assertFalse(pretool_hook._is_readonly_chrome_tool("chrome_handoff"))
        self.assertFalse(pretool_hook._is_readonly_chrome_tool("mcp__riptide_hermes_browser__chrome_handoff"))
        self.assertFalse(hermes_adapter._is_browser_tool("chrome_handoff"))
        self.assertFalse(hermes_adapter._is_readonly_browser_tool("chrome_handoff"))
        self.assertFalse(hermes_adapter._is_readonly_browser_tool("mcp__riptide_hermes_browser__chrome_handoff"))

        # Live purchase mandate tools are recognized and fast-passed across core & adapters
        for base in ("request_purchase_approval", "execute_approved_purchase"):
            self.assertIn(base, READONLY_BROWSER_ACTIONS)
            for name in (
                base,
                f"mcp_riptide_hermes_browser_{base}",
                f"mcp__riptide_hermes_browser__{base}",
            ):
                self.assertTrue(is_browser_tool(name), name)
                self.assertTrue(pretool_hook._is_hub_browser_tool(name), name)
                self.assertTrue(pretool_hook._is_readonly_chrome_tool(name), name)
                self.assertTrue(hermes_adapter._is_browser_tool(name), name)
                self.assertTrue(hermes_adapter._is_readonly_browser_tool(name), name)
                # Hermes pre_tool_call returns None (allow fast-pass) without Hub round-trip
                self.assertIsNone(hermes_adapter.pre_tool_call(tool_name=name, args={}), name)

        # Mutating browser actions remain gated (not fast-passed)
        self.assertFalse(pretool_hook._is_readonly_chrome_tool("mcp__riptide_hermes_browser__cua_browser"))
        self.assertFalse(hermes_adapter._is_readonly_browser_tool("mcp__riptide_hermes_browser__cua_browser"))


if __name__ == "__main__":
    unittest.main()
