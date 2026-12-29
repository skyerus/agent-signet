import json
import unittest
from unittest import mock

from agent_signet.servers import freeagent_mcp as fa


class TestFreeAgentMcp(unittest.TestCase):
    def test_tool_catalog_uniqueness_and_annotations(self) -> None:
        names = [t["name"] for t in fa.TOOLS]
        self.assertEqual(len(names), len(set(names)), "Duplicate tool names in TOOLS")
        self.assertGreaterEqual(len(names), 100)

        read_prefixes = ("get_", "list_", "api_get")
        write_prefixes = ("create_", "update_", "delete_", "send_", "transition_", "add_", "api_mutate")
        for tool in fa.TOOLS:
            name = tool["name"]
            ann = tool.get("annotations") or {}
            self.assertIn("readOnlyHint", ann, f"Missing readOnlyHint on {name}")
            if name.startswith(read_prefixes):
                self.assertTrue(ann["readOnlyHint"], f"Expected readOnlyHint=True on {name}")
            elif name.startswith(write_prefixes):
                self.assertFalse(ann["readOnlyHint"], f"Expected readOnlyHint=False on {name}")
            else:
                self.fail(f"Unexpected tool prefix for {name}")

    def test_extract_id_and_normalize_path_guards(self) -> None:
        self.assertEqual(fa._extract_id("97158531"), "97158531")
        self.assertEqual(fa._extract_id("https://api.freeagent.com/v2/invoices/97158531"), "97158531")
        self.assertEqual(fa._extract_id("https://api.sandbox.freeagent.com/v2/bank_feeds/42"), "42")
        self.assertEqual(fa._extract_id("2027-05-31", "period_ends_on"), "2027-05-31")
        for bad_id in ("", "..", "../other", "123/pdf", "https://evil.example/v2/invoices/1", "12 34"):
            with self.assertRaises(ValueError, msg=f"Should reject id={bad_id!r}"):
                fa._extract_id(bad_id)

        self.assertEqual(fa._normalize_path("/bank_feeds"), "/bank_feeds")
        self.assertEqual(fa._normalize_path("invoices/123/pdf"), "/invoices/123/pdf")
        for bad_path in ("", "https://evil.example/x", "//evil.example/x", "/invoices/../secret", "/a\r\nb"):
            with self.assertRaises(ValueError, msg=f"Should reject path={bad_path!r}"):
                fa._normalize_path(bad_path)

    def test_all_tools_dispatch_cleanly(self) -> None:
        sample_args: dict[str, dict] = {
            "get_user": {"id": "https://api.freeagent.com/v2/users/1"},
            "get_category": {"nominal_code": "269"},
            "get_journal_set": {"id": "10"},
            "get_capital_asset": {"id": "11"},
            "get_bank_account": {"id": "1989812"},
            "get_bank_feed": {"id": "1062314"},
            "list_bank_transactions": {"bank_account": "https://api.freeagent.com/v2/bank_accounts/1989812"},
            "get_bank_transaction": {"id": "856877866"},
            "list_bank_transaction_explanations": {"bank_account": "https://api.freeagent.com/v2/bank_accounts/1989812"},
            "get_bank_transaction_explanation": {"id": "808282322"},
            "get_contact": {"id": "23791237"},
            "get_invoice": {"id": "97158531"},
            "get_invoice_pdf": {"id": "https://api.freeagent.com/v2/invoices/97158531"},
            "get_recurring_invoice": {"id": "12"},
            "get_credit_note": {"id": "13"},
            "get_credit_note_pdf": {"id": "13"},
            "get_estimate": {"id": "14"},
            "get_estimate_pdf": {"id": "14"},
            "get_project": {"id": "15"},
            "get_task": {"id": "16"},
            "get_timeslip": {"id": "17"},
            "get_bill": {"id": "18"},
            "get_expense": {"id": "19"},
            "get_attachment": {"id": "20"},
            "list_notes": {"contact": "https://api.freeagent.com/v2/contacts/23791237"},
            "get_note": {"id": "21"},
            "get_price_list_item": {"id": "22"},
            "get_stock_item": {"id": "23"},
            "get_corporation_tax_return": {"period_ends_on": "2027-05-31"},
            "get_final_accounts_report": {"period_ends_on": "2027-05-31"},
            "get_vat_return": {"period_ends_on": "2027-05-31"},
            "list_self_assessment_returns": {"user_id": "2295764"},
            "get_self_assessment_return": {"user_id": "2295764", "period_ends_on": "2027-04-05"},
            "list_payroll_periods": {"year": 2027},
            "get_payroll_period": {"year": 2027, "period": 0},
            "list_payroll_profiles": {"year": 2027},
            "api_get": {"path": "/bank_feeds", "query": {"per_page": 25}},
            "create_invoice": {"invoice": {"contact": "c1"}},
            "update_invoice": {"id": "1", "invoice": {"comments": "ok"}},
            "delete_invoice": {"id": "1"},
            "send_invoice_email": {"id": "1", "email": {"to": "a@example.com"}},
            "transition_invoice_status": {"id": "1", "transition": "mark_as_sent"},
            "create_credit_note": {"credit_note": {"contact": "c1"}},
            "update_credit_note": {"id": "1", "credit_note": {"comments": "ok"}},
            "delete_credit_note": {"id": "1"},
            "create_estimate": {"estimate": {"contact": "c1"}},
            "update_estimate": {"id": "1", "estimate": {"comments": "ok"}},
            "delete_estimate": {"id": "1"},
            "send_estimate_email": {"id": "1", "email": {"to": "a@example.com"}},
            "create_bill": {"bill": {"contact": "c1"}},
            "update_bill": {"id": "1", "bill": {"comments": "ok"}},
            "delete_bill": {"id": "1"},
            "create_expense": {"expense": {"category": "c1"}},
            "update_expense": {"id": "1", "expense": {"description": "ok"}},
            "delete_expense": {"id": "1"},
            "create_bank_transaction_explanation": {"bank_transaction_explanation": {"gross_value": "-10.00"}},
            "update_bank_transaction_explanation": {"id": "1", "bank_transaction_explanation": {"description": "ok"}},
            "delete_bank_transaction_explanation": {"id": "1"},
            "add_bank_transaction_explanation_attachments": {"id": "787911007", "attachments": [{"file_name": "r.pdf", "content_type": "application/x-pdf", "data": "AA=="}]},
            "create_contact": {"contact": {"organisation_name": "Acme"}},
            "update_contact": {"id": "1", "contact": {"organisation_name": "Acme"}},
            "delete_contact": {"id": "1"},
            "create_project": {"project": {"name": "P"}},
            "update_project": {"id": "1", "project": {"name": "P2"}},
            "delete_project": {"id": "1"},
            "create_task": {"project": "https://api.freeagent.com/v2/projects/1", "task": {"name": "T"}},
            "update_task": {"id": "1", "task": {"name": "T2"}},
            "delete_task": {"id": "1"},
            "create_timeslip": {"timeslip": {"hours": "1.0"}},
            "update_timeslip": {"id": "1", "timeslip": {"hours": "2.0"}},
            "delete_timeslip": {"id": "1"},
            "create_journal_set": {"journal_set": {"description": "J"}},
            "update_journal_set": {"id": "1", "journal_set": {"description": "J2"}},
            "delete_journal_set": {"id": "1"},
            "create_note": {"contact": "https://api.freeagent.com/v2/contacts/1", "note": {"note": "Hi"}},
            "update_note": {"id": "1", "note": {"note": "Hi2"}},
            "delete_note": {"id": "1"},
            "delete_attachment": {"id": "99"},
            "api_mutate": {"method": "POST", "path": "/invoices", "body": {"invoice": {}}},
        }

        calls: list[tuple] = []

        def fake_req(method, path, query=None, body=None, api_version=None):
            calls.append((method, path, query, body, api_version))
            return {"ok": True, "method": method, "path": path}

        with mock.patch.object(fa, "_fa_request", side_effect=fake_req):
            for tool in fa.TOOLS:
                name = tool["name"]
                res = fa._handle_call(name, sample_args.get(name, {}))
                self.assertFalse(res.get("isError"), f"Tool {name} errored: {res}")
                parsed = json.loads(res["content"][0]["text"])
                self.assertIsInstance(parsed, dict)

        # Spot-check key routes
        paths_by_method = {(m, p, v) for (m, p, _q, _b, v) in calls}
        self.assertIn(("GET", "/invoices/97158531/pdf", None), paths_by_method)
        self.assertIn(("GET", "/bank_feeds", None), paths_by_method)
        self.assertIn(("GET", "/accounting/trial_balance/summary", None), paths_by_method)
        self.assertIn(("GET", "/corporation_tax_returns/2027-05-31", None), paths_by_method)
        self.assertIn(("POST", "/bank_transaction_explanations/787911007/attachments", "2026-09-01"), paths_by_method)
        self.assertIn(("PUT", "/invoices/1/transitions/mark_as_sent", None), paths_by_method)

    def test_list_notes_requires_contact_or_project_preflight(self) -> None:
        calls: list[tuple] = []

        def fake_req(method, path, query=None, body=None, api_version=None):
            calls.append((method, path, query))
            return {"notes": []}

        with mock.patch.object(fa, "_fa_request", side_effect=fake_req):
            for bad_args in ({}, {"contact": "", "project": "   "}, {"contact": None, "project": None}):
                res = fa._handle_call("list_notes", bad_args)
                self.assertTrue(res.get("isError"), f"Expected pre-flight error for list_notes({bad_args})")
                text = res["content"][0]["text"]
                self.assertIn("contact", text)
                self.assertIn("project", text)
            self.assertEqual(calls, [], "Pre-flight validation must not issue upstream HTTP calls")

            ok_contact = fa._handle_call("list_notes", {"contact": "https://api.freeagent.com/v2/contacts/123"})
            self.assertFalse(ok_contact.get("isError"), ok_contact)
            ok_project = fa._handle_call("list_notes", {"project": "https://api.freeagent.com/v2/projects/456"})
            self.assertFalse(ok_project.get("isError"), ok_project)

        self.assertEqual(
            calls,
            [
                ("GET", "/notes", {"contact": "https://api.freeagent.com/v2/contacts/123", "project": None}),
                ("GET", "/notes", {"contact": None, "project": "https://api.freeagent.com/v2/projects/456"}),
            ],
        )

    def test_schema_guidance_for_list_notes_and_get_attachment(self) -> None:
        tools_by_name = {t["name"]: t for t in fa.TOOLS}

        notes_tool = tools_by_name["list_notes"]
        self.assertIn("contact", notes_tool["description"])
        self.assertIn("project", notes_tool["description"])
        self.assertIn("Requires either", notes_tool["description"])
        props = notes_tool["inputSchema"]["properties"]
        self.assertIn("Required unless", props["contact"]["description"])
        self.assertIn("Required unless", props["project"]["description"])

        att_tool = tools_by_name["get_attachment"]
        self.assertIn("list_attachments", att_tool["description"])
        self.assertIn("list_bills", att_tool["description"])
        self.assertIn("get_bill", att_tool["description"])
        self.assertIn("list_expenses", att_tool["description"])
        self.assertIn("get_expense", att_tool["description"])
        self.assertIn("bank transaction explanations", att_tool["description"])


if __name__ == "__main__":
    unittest.main()
