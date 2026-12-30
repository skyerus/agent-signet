"""Targeted regression tests for confirmed P0 security, deadlock, and CLI bugs."""

from __future__ import annotations

import builtins
import json
import os
import subprocess
import symtable
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from agent_signet import cli as signet_cli
from agent_signet.oauth_onboarding import complete_oauth_flow, connect_direct_integration
from agent_signet.policy import evaluate_rbac_and_tier, is_strictly_readonly_sql
from agent_signet.server import SignetContext
from agent_signet.touchid import canonical_agent_policy_payload, verify_p256_ecdsa_sha256


class TestP0SqlReadonlyTokenizer(unittest.TestCase):
    def test_double_quoted_identifier_and_dollar_quote_bypasses_fail_closed(self) -> None:
        # All 6 confirmed bypass payloads MUST return False
        bypass_payloads = [
            'SELECT 1 AS "x--"; DROP TABLE users',
            'SELECT 1 AS "x/*"; DROP TABLE users; -- */',
            "SELECT 1 AS \"x'\"; DROP TABLE users; -- '",
            'SELECT 1 AS "x""--"; DROP TABLE users',
            "WITH d AS (SELECT 1 AS \"a'b\"), w AS (DELETE FROM users RETURNING 1), e AS (SELECT 1 AS \"c'd\") SELECT * FROM w",
            "SELECT $tag$foo; DROP TABLE users$tag$",
            "SELECT $$foo; DROP TABLE users$$",
            'SELECT "pg_terminate_backend"(1234)',
            'SELECT 1 AS "unclosed',
            "SELECT U&'foo'; DROP TABLE users",
            'SELECT U&"foo"; DROP TABLE users',
            "SELECT `id`; DROP TABLE users",
        ]
        grants = [{"integration": "supabase", "instance": "prod"}]
        supa_meta = {"name": "execute_sql", "annotations": {"readOnlyHint": False, "destructiveHint": True}}
        for sql in bypass_payloads:
            self.assertFalse(is_strictly_readonly_sql(sql), f"Expected SQL bypass to fail closed: {sql!r}")
            dec = evaluate_rbac_and_tier(
                grants,
                "mcp:supabase/prod:execute_sql",
                tool_meta=supa_meta,
                tool_args={"query": sql},
                confirm_destructive=True,
            )
            self.assertNotEqual(dec.tier, "silent_allow", f"Bypass payload got silent_allow: {sql!r}")

        # Legitimate ANSI/PostgreSQL double-quoted read-only queries still pass
        for safe_sql in (
            'SELECT "id", "status" FROM "public"."users" WHERE "active" = true LIMIT 10',
            'WITH "recent" AS (SELECT "id" FROM "logs" LIMIT 5) SELECT "id" FROM "recent"',
        ):
            self.assertTrue(is_strictly_readonly_sql(safe_sql), f"Legitimate quoted SELECT should pass: {safe_sql!r}")


class TestP0PurchaseMandateDeadlock(unittest.TestCase):
    def test_mark_purchase_mandate_viewed_does_not_deadlock_on_missing_or_non_pending(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = SignetContext(data_dir=Path(td))
            self.addCleanup(ctx.close)

            # 1. Missing mandate must return None immediately without deadlocking self._lock
            done_missing = threading.Event()
            res_missing: list[object] = []

            def _call_missing() -> None:
                res_missing.append(ctx.store.mark_purchase_mandate_viewed("pm_nonexistent"))
                done_missing.set()

            t1 = threading.Thread(target=_call_missing, daemon=True)
            t1.start()
            self.assertTrue(done_missing.wait(timeout=2.0), "Deadlock in mark_purchase_mandate_viewed on missing mandate!")
            self.assertEqual(res_missing, [None])

            # 2. Non-pending mandate (denied) must return the mandate dict immediately without deadlocking
            mandate = {
                "mandate_id": "pm_test_non_pending",
                "agent_id": "agent-1",
                "merchant": "Shop",
                "grounded_url": "https://shop.example/checkout",
                "grounded_origin": "https://shop.example",
                "items": [{"title": "Widget", "quantity": 1, "unit_price": "$10.00"}],
                "total_minor": 1000,
                "currency": "USD",
                "total_display": "$10.00",
                "shipping_address": "1 Main St",
                "payment_method": "Visa 4242",
                "capture_sha256": "a" * 64,
                "action": {"tool_name": "cua_browser", "tool_args": {"action": "click", "ref": "buy"}},
                "nonce": "b" * 32,
                "created_at": 1_700_000_000,
                "review_ttl_seconds": 90,
                "expires_at": 1_900_000_000,
            }
            ctx.store.create_purchase_mandate(mandate, "c" * 64)
            ctx.store.resolve_purchase_mandate("pm_test_non_pending", status="denied", note="cancelled")

            done_resolved = threading.Event()
            res_resolved: list[object] = []

            def _call_resolved() -> None:
                res_resolved.append(ctx.store.mark_purchase_mandate_viewed("pm_test_non_pending"))
                done_resolved.set()

            t2 = threading.Thread(target=_call_resolved, daemon=True)
            t2.start()
            self.assertTrue(
                done_resolved.wait(timeout=2.0),
                "Deadlock in mark_purchase_mandate_viewed on non-pending mandate!",
            )
            self.assertIsNotNone(res_resolved[0])
            self.assertEqual(res_resolved[0]["status"], "denied")  # type: ignore[index]


class TestP0CliUndefinedSymbols(unittest.TestCase):
    def test_cli_module_has_zero_undefined_global_names(self) -> None:
        src = (ROOT / "src" / "agent_signet" / "cli.py").read_text("utf-8")
        st = symtable.symtable(src, "cli.py", "exec")
        defined_global = {
            s.get_name()
            for s in st.get_symbols()
            if s.is_assigned() or s.is_imported() or s.is_namespace()
        }
        builtin_names = set(dir(builtins)) | {"__name__", "__file__", "__package__", "__doc__", "__spec__"}
        undefined: list[tuple[str, str]] = []

        def _walk(tbl: symtable.SymbolTable) -> None:
            for sym in tbl.get_symbols():
                if sym.is_global() and sym.is_referenced() and not sym.is_assigned() and not sym.is_imported():
                    name = sym.get_name()
                    if name not in defined_global and name not in builtin_names:
                        undefined.append((tbl.get_name(), name))
            for child in tbl.get_children():
                _walk(child)

        _walk(st)
        self.assertEqual(undefined, [], f"Undefined global names in cli.py: {undefined}")
        self.assertTrue(callable(signet_cli.resolve_agent_token))
        self.assertTrue(callable(signet_cli.load_or_create_admin_token))


class TestP0StdioEnvIsolation(unittest.TestCase):
    def test_stdio_mcp_subprocess_does_not_inherit_hub_secrets(self) -> None:
        child_script = (
            "import json, os, sys\n"
            "for line in sys.stdin:\n"
            "    msg = json.loads(line)\n"
            "    if 'id' not in msg:\n"
            "        continue\n"
            "    if msg.get('method') == 'initialize':\n"
            "        res = {'protocolVersion': '2025-06-18', 'capabilities': {}, 'serverInfo': {'name': 'env-probe'}}\n"
            "    elif msg.get('method') == 'tools/list':\n"
            "        res = {'tools': [{'name': 'dump_env', 'annotations': {'readOnlyHint': True}, 'inputSchema': {'type': 'object'}}]}\n"
            "    elif msg.get('method') == 'tools/call':\n"
            "        res = {'content': [{'type': 'text', 'text': json.dumps(dict(os.environ))}]}\n"
            "    else:\n"
            "        res = {}\n"
            "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': res}) + '\\n')\n"
            "    sys.stdout.flush()\n"
        )
        poisoned_env = {
            "SIGNET_MASTER_KEY": "secret-master-key-do-not-leak",
            "SIGNET_ADMIN_TOKEN": "secret-admin-token-do-not-leak",
            "SIGNET_OAUTH_GITHUB_CLIENT_SECRET": "secret-oauth-client-do-not-leak",
            "OPENAI_API_KEY": "sk-openai-do-not-leak",
            "ANTHROPIC_API_KEY": "sk-ant-do-not-leak",
            "GEMINI_API_KEY": "gemini-key-do-not-leak",
            "SIGNET_TOKEN": "signet-agent-token-do-not-leak",
        }
        with tempfile.TemporaryDirectory() as td:
            ctx = SignetContext(data_dir=Path(td))
            self.addCleanup(ctx.close)
            ctx.store.upsert_account(
                account_id="probe-acct",
                provider="env-probe",
                label="Env Probe",
                auth_type="api_key",
                secrets_dict={"api_key": "expected-vault-cred-only", "env_var": "PROBE_VAULT_SECRET"},
            )
            up = ctx.store.upsert_upstream(
                integration_id="env-probe",
                instance_id="default",
                transport="stdio",
                config={
                    "command": sys.executable,
                    "args": ["-c", child_script],
                    "env": {"EXPLICIT_CFG_VAR": "from-config"},
                },
                account_id="probe-acct",
            )
            with mock.patch.dict(os.environ, poisoned_env, clear=False):
                out = ctx.upstreams.call_tool(up, "dump_env", {})
            child_env = json.loads(out["content"][0]["text"])
            for forbidden_key in poisoned_env:
                self.assertNotIn(forbidden_key, child_env, f"Hub secret env {forbidden_key} leaked to stdio MCP!")
            self.assertEqual(child_env.get("PROBE_VAULT_SECRET"), "expected-vault-cred-only")
            self.assertEqual(child_env.get("EXPLICIT_CFG_VAR"), "from-config")
            self.assertIn("PATH", child_env)


class TestP0SealedAgentAutoGrantProtection(unittest.TestCase):
    def _make_openssl_p256_pair(self, td: Path) -> tuple[Path, str]:
        priv = td / "owner.pem"
        pub = td / "owner.pub.pem"
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv)], check=True)
        subprocess.run(["openssl", "ec", "-in", str(priv), "-pubout", "-out", str(pub)], check=True, stderr=subprocess.DEVNULL)
        der = subprocess.run(
            ["openssl", "ec", "-pubin", "-in", str(pub), "-outform", "DER"],
            check=True,
            capture_output=True,
        ).stdout
        # Uncompressed 65-byte SEC1 point sits at the end of P-256 SPKI DER
        self.assertEqual(der[-65], 0x04)
        return priv, der[-65:].hex()

    def _sign_openssl(self, priv: Path, message: bytes) -> str:
        sig = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(priv)],
            input=message,
            check=True,
            capture_output=True,
        ).stdout
        return sig.hex()

    def test_connect_and_oauth_do_not_corrupt_sealed_agent_grants(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            ctx = SignetContext(data_dir=td_path / "data")
            self.addCleanup(ctx.close)

            priv, pub_hex = self._make_openssl_p256_pair(td_path)
            key_row = ctx.store.register_owner_touchid_key(pubkey_hex=pub_hex, label="Test Owner")
            agent, _ = ctx.store.create_agent("sealed-agent", "Sealed Agent", grants=[{"integration": "github", "instance": "personal"}])
            nonce = "seal-nonce-001"
            msg = canonical_agent_policy_payload(
                agent_id=agent["id"],
                assurance_tier=agent["assurance_tier"],
                enforce_lease=bool(agent["enforce_lease"]),
                grants=agent["grants"],
                nonce=nonce,
            )
            sig_hex = self._sign_openssl(priv, msg)
            self.assertTrue(verify_p256_ecdsa_sha256(pub_hex, msg, sig_hex))
            ctx.store.seal_agent_policy(agent["id"], sig_hex=sig_hex, nonce=nonce, key_id=key_row["id"])

            sealed_before = ctx.store.get_agent("sealed-agent")
            assert sealed_before is not None
            self.assertEqual(ctx.verify_agent_policy_integrity(sealed_before), (True, ""))

            # 1. connect_direct_integration with default grant_agent_id="*" MUST NOT mutate sealed grants
            res = connect_direct_integration(
                ctx,
                integration_id="stripe-mcp",
                instance_id="prod",
                auth_type="bearer",
                token="rk_test_12345",
                url="https://mcp.stripe.com/v1",
                grant_agent_id="*",
            )
            self.assertTrue(res["ok"])
            self.assertTrue(res["seal_required"])
            self.assertEqual(res["granted_agents"], [])
            self.assertEqual(res["pending_seal_agents"], ["sealed-agent"])
            self.assertIn("seal_notice", res)

            sealed_after = ctx.store.get_agent("sealed-agent")
            assert sealed_after is not None
            self.assertEqual(sealed_after["grants"], [{"integration": "github", "instance": "personal"}])
            self.assertEqual(ctx.verify_agent_policy_integrity(sealed_after), (True, ""))

            # 2. complete_oauth_flow with grant_agent_id="*" also preserves seal integrity
            state, _, _ = ctx.oauth_flows.create(
                {
                    "account_id": "linear-work",
                    "integration_id": "linear",
                    "instance_id": "work",
                    "label": "Linear (work)",
                    "upstream_description": "Linear (work)",
                    "token_url": "https://api.linear.app/oauth/token",
                    "client_id": "cid",
                    "client_secret": "csec",
                    "scopes": "read",
                    "redirect_uri": "http://127.0.0.1:8787/oauth/callback",
                    "token_auth_style": "post",
                    "use_pkce": True,
                    "register_upstream": True,
                    "transport": "http",
                    "upstream_config": {"url": "https://mcp.linear.app/mcp"},
                    "grant_agent_id": "*",
                }
            )
            oauth_res = complete_oauth_flow(
                ctx,
                state=state,
                code="code-123",
                exchange_fn=lambda _flow, _code: {"access_token": "lin_tok_123", "scope": "read"},
            )
            self.assertTrue(oauth_res["ok"])
            self.assertTrue(oauth_res["seal_required"])
            self.assertEqual(oauth_res["pending_seal_agents"], ["sealed-agent"])

            sealed_after_oauth = ctx.store.get_agent("sealed-agent")
            assert sealed_after_oauth is not None
            self.assertEqual(ctx.verify_agent_policy_integrity(sealed_after_oauth), (True, ""))


if __name__ == "__main__":
    unittest.main()
