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


if __name__ == "__main__":
    unittest.main()
