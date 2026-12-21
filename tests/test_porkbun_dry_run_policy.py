"""Unit and Hub /v1/evaluate tests for Porkbun `dry_run: true` read-only exemption."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path
from typing import Any
from unittest.mock import patch

from agent_signet.alignment import JudgeConfig
from agent_signet.policy import PORKBUN_DRY_RUN_TOOLS, evaluate_rbac_and_tier
from agent_signet.registry import IntegrationRegistry
from agent_signet.server import SignetContext, create_server

ROOT = Path(__file__).resolve().parents[1]

_CREATE_DNS_META: dict[str, Any] = {
    "name": "create_dns_record",
    "annotations": {"readOnlyHint": False, "destructiveHint": False},
    "inputSchema": {
        "type": "object",
        "properties": {
            "domain": {"type": "string"},
            "type": {"type": "string"},
            "name": {"type": "string"},
            "content": {"type": "string"},
            "ttl": {"type": "integer"},
            "dry_run": {"type": "boolean"},
        },
    },
}

_UPDATE_DNS_META: dict[str, Any] = {
    "name": "update_dns_record",
    "annotations": {"readOnlyHint": False, "destructiveHint": True},
    "inputSchema": {
        "type": "object",
        "properties": {
            "domain": {"type": "string"},
            "record_id": {"type": "string"},
            "dry_run": {"type": "boolean"},
        },
    },
}

_DELETE_DNS_META: dict[str, Any] = {
    "name": "delete_dns_record",
    "annotations": {"readOnlyHint": False, "destructiveHint": True},
    "inputSchema": {
        "type": "object",
        "properties": {
            "domain": {"type": "string"},
            "record_id": {"type": "string"},
            "dry_run": {"type": "boolean"},
        },
    },
}

_DELETE_URL_FORWARD_META: dict[str, Any] = {
    "name": "delete_url_forward",
    "annotations": {"readOnlyHint": False, "destructiveHint": True},
    "inputSchema": {
        "type": "object",
        "properties": {
            "domain": {"type": "string"},
            "record_id": {"type": "string"},
        },
    },
}

_SCHEMA_ONLY_DRY_RUN_META: dict[str, Any] = {
    "name": "restore_dns_zone",
    "annotations": {"readOnlyHint": False, "destructiveHint": True},
    "inputSchema": {
        "type": "object",
        "properties": {
            "domain": {"type": "string"},
            "dry_run": {"type": "boolean"},
        },
    },
}


class TestPorkbunDryRunPolicyUnit(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = IntegrationRegistry(ROOT / "integrations")
        self.default_grants = [{"integration": "porkbun", "instance": "sable-house"}]

    def test_manifest_clarifies_dry_run_readonly_and_mutation_confirmation(self) -> None:
        manifest = self.registry.get("porkbun")
        assert manifest is not None
        policy_text = str(manifest.get("policy") or "")
        self.assertIn("dry_run=true", policy_text)
        self.assertIn("wouldSucceed", policy_text)
        self.assertIn("explicit user confirmation", policy_text)

    def test_dry_run_true_fast_passes_known_porkbun_tools_including_destructive(self) -> None:
        base_args = {
            "domain": "sablehouse.studio",
            "type": "A",
            "name": "redline",
            "content": "169.58.118.175",
            "ttl": 300,
            "dry_run": True,
        }
        for tool_name, meta in (
            ("create_dns_record", _CREATE_DNS_META),
            ("update_dns_record", _UPDATE_DNS_META),
            ("delete_dns_record", _DELETE_DNS_META),
            ("update_nameservers", {"name": "update_nameservers", "annotations": {"readOnlyHint": False, "destructiveHint": True}}),
            ("register_domain", {"name": "register_domain", "annotations": {"readOnlyHint": False, "destructiveHint": False}}),
            ("renew_domain", None),
            ("transfer_domain", None),
        ):
            self.assertIn(tool_name, PORKBUN_DRY_RUN_TOOLS)
            dec = evaluate_rbac_and_tier(
                self.default_grants,
                f"mcp:porkbun/sable-house:{tool_name}",
                registry=self.registry,
                tool_meta=meta,
                tool_args=base_args,
                confirm_destructive=True,
            )
            self.assertTrue(dec.allowed_by_rbac)
            self.assertEqual(dec.tier, "silent_allow", f"Expected silent_allow for {tool_name} with dry_run=True")

    def test_dry_run_true_fast_passes_when_schema_declares_boolean_dry_run(self) -> None:
        dec = evaluate_rbac_and_tier(
            self.default_grants,
            "mcp:porkbun/sable-house:restore_dns_zone",
            registry=self.registry,
            tool_meta=_SCHEMA_ONLY_DRY_RUN_META,
            tool_args={"domain": "sablehouse.studio", "dry_run": True},
            confirm_destructive=True,
        )
        self.assertEqual(dec.tier, "silent_allow")

    def test_non_true_dry_run_values_remain_guarded(self) -> None:
        non_true_cases: list[dict[str, Any]] = [
            {"domain": "sablehouse.studio", "type": "A", "name": "redline", "content": "169.58.118.175"},
            {"domain": "sablehouse.studio", "type": "A", "name": "redline", "content": "169.58.118.175", "dry_run": False},
            {"domain": "sablehouse.studio", "type": "A", "name": "redline", "content": "169.58.118.175", "dry_run": "true"},
            {"domain": "sablehouse.studio", "type": "A", "name": "redline", "content": "169.58.118.175", "dry_run": 1},
            {"domain": "sablehouse.studio", "type": "A", "name": "redline", "content": "169.58.118.175", "dry_run": None},
        ]
        for args in non_true_cases:
            create_dec = evaluate_rbac_and_tier(
                self.default_grants,
                "mcp:porkbun/sable-house:create_dns_record",
                registry=self.registry,
                tool_meta=_CREATE_DNS_META,
                tool_args=args,
                confirm_destructive=True,
            )
            self.assertEqual(create_dec.tier, "alignment_judged", f"Unexpected tier for create_dns_record args={args!r}")

            delete_dec = evaluate_rbac_and_tier(
                self.default_grants,
                "mcp:porkbun/sable-house:delete_dns_record",
                registry=self.registry,
                tool_meta=_DELETE_DNS_META,
                tool_args=args,
                confirm_destructive=True,
            )
            self.assertEqual(delete_dec.tier, "hard_confirm", f"Unexpected tier for delete_dns_record args={args!r}")

            delete_non_destructive_dec = evaluate_rbac_and_tier(
                self.default_grants,
                "mcp:porkbun/sable-house:delete_dns_record",
                registry=self.registry,
                tool_meta=_DELETE_DNS_META,
                tool_args=args,
                confirm_destructive=False,
            )
            self.assertEqual(delete_non_destructive_dec.tier, "alignment_judged")

    def test_explicit_hard_confirm_and_auto_approve_reads_false_take_precedence(self) -> None:
        dry_args = {"domain": "sablehouse.studio", "type": "A", "name": "redline", "content": "169.58.118.175", "dry_run": True}

        for pats in (["create_dns_record"], ["*_dns_record"], ["*"]):
            dec = evaluate_rbac_and_tier(
                [{"integration": "porkbun", "instance": "sable-house", "hard_confirm": pats}],
                "mcp:porkbun/sable-house:create_dns_record",
                registry=self.registry,
                tool_meta=_CREATE_DNS_META,
                tool_args=dry_args,
                confirm_destructive=True,
            )
            self.assertEqual(dec.tier, "hard_confirm", f"hard_confirm={pats!r} must take precedence over dry_run=True")

        dec_deny = evaluate_rbac_and_tier(
            [{"integration": "porkbun", "instance": "sable-house", "deny": ["create_dns_record"]}],
            "mcp:porkbun/sable-house:create_dns_record",
            registry=self.registry,
            tool_meta=_CREATE_DNS_META,
            tool_args=dry_args,
            confirm_destructive=True,
        )
        self.assertEqual(dec_deny.tier, "denied")

        dec_no_auto = evaluate_rbac_and_tier(
            [{"integration": "porkbun", "instance": "sable-house", "auto_approve_reads": False}],
            "mcp:porkbun/sable-house:create_dns_record",
            registry=self.registry,
            tool_meta=_CREATE_DNS_META,
            tool_args=dry_args,
            confirm_destructive=True,
        )
        self.assertEqual(dec_no_auto.tier, "alignment_judged")

        dec_no_auto_del = evaluate_rbac_and_tier(
            [{"integration": "porkbun", "instance": "sable-house", "auto_approve_reads": False}],
            "mcp:porkbun/sable-house:delete_dns_record",
            registry=self.registry,
            tool_meta=_DELETE_DNS_META,
            tool_args={"domain": "sablehouse.studio", "record_id": "123", "dry_run": True},
            confirm_destructive=True,
        )
        self.assertEqual(dec_no_auto_del.tier, "hard_confirm")

    def test_unsupported_porkbun_tool_and_other_integrations_are_not_exempted(self) -> None:
        # Porkbun tool that does NOT support dry_run
        dec_unsupported = evaluate_rbac_and_tier(
            self.default_grants,
            "mcp:porkbun/sable-house:delete_url_forward",
            registry=self.registry,
            tool_meta=_DELETE_URL_FORWARD_META,
            tool_args={"domain": "sablehouse.studio", "record_id": "99", "dry_run": True},
            confirm_destructive=True,
        )
        self.assertEqual(dec_unsupported.tier, "hard_confirm")

        # Other integration with a boolean dry_run property must NOT be exempted
        dec_other_integ = evaluate_rbac_and_tier(
            [{"integration": "netlify", "instance": "sable-house"}],
            "mcp:netlify/sable-house:create_dns_record",
            registry=self.registry,
            tool_meta=_CREATE_DNS_META,
            tool_args={"domain": "sablehouse.studio", "dry_run": True},
            confirm_destructive=True,
        )
        self.assertEqual(dec_other_integ.tier, "alignment_judged")


class TestPorkbunDryRunHubEvaluate(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="signet-porkbun-dryrun-")
        self.addCleanup(self._tmp.cleanup)
        self.ctx = SignetContext(Path(self._tmp.name), judge_config=JudgeConfig(provider="openai", api_key="test"))
        self.addCleanup(self.ctx.close)
        self.ctx.store.upsert_upstream(
            "porkbun",
            "sable-house",
            "stdio",
            {"command": ["porkbun-mcp"]},
        )
        self.ctx.store.set_cached_tools(
            "porkbun/sable-house",
            [_CREATE_DNS_META, _UPDATE_DNS_META, _DELETE_DNS_META],
        )
        _, self.token = self.ctx.store.create_agent(
            "laptop-antigravity-test",
            "Laptop Antigravity",
            [{"integration": "porkbun", "instance": "sable-house"}],
            assurance_tier="standard",
        )
        self.srv = create_server("127.0.0.1", 0, self.ctx)
        self.addCleanup(self.srv.server_close)
        threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(self.srv.shutdown)
        self.base_url = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def _post_evaluate(self, payload: dict[str, Any]) -> dict[str, Any]:
        req = urllib.request.Request(
            f"{self.base_url}/v1/evaluate",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def test_hub_evaluate_silent_allows_porkbun_dry_run_without_invoking_judge(self) -> None:
        with patch.object(self.ctx.judge, "evaluate", side_effect=AssertionError("Judge should not be called")):
            for tool_name, args in (
                (
                    "porkbun__sable-house__create_dns_record",
                    {
                        "domain": "sablehouse.studio",
                        "type": "A",
                        "name": "redline",
                        "content": "169.58.118.175",
                        "ttl": 300,
                        "dry_run": True,
                    },
                ),
                (
                    "porkbun__sable-house__delete_dns_record",
                    {"domain": "sablehouse.studio", "record_id": "12345", "dry_run": True},
                ),
            ):
                verdict = self._post_evaluate({"tool_name": tool_name, "tool_args": args})
                self.assertEqual(verdict["decision"], "allow", f"Failed for {tool_name}: {verdict}")
                self.assertEqual(verdict["tier"], "silent_allow")


if __name__ == "__main__":
    unittest.main()
