"""Targeted regression tests for confirmed P1 wire-contract & hard-rail fixes."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from agent_signet.alignment import JudgeConfig
from agent_signet.guard import (
    LocalGuardEngine,
    _command_references_protected_path,
    _is_protected_path,
    _is_safe_readonly_mcp_call,
)
from agent_signet.policy import normalize_cron_allowed_tools
from agent_signet.server import SignetContext, create_server


def _load_pretool_hook():
    spec = importlib.util.spec_from_file_location("pretool_hook_p1_test", ROOT / "adapters" / "pretool_hook.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _http_json(url: str, *, method: str = "GET", token: str = "", payload: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        return exc.code, json.loads(raw) if raw else {}


class TestP1ContractsAndHardRails(unittest.TestCase):
    def test_a5_001_signet_context_exec_contexts_ttl_at_least_300s(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = SignetContext(data_dir=Path(td))
            self.addCleanup(ctx.close)
            self.assertGreaterEqual(ctx.exec_contexts._ttl, 300.0)

    def test_a1_012_cross_provider_judge_hotswap_resets_base_url_and_api_key(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            clean_env = {
                k: v
                for k, v in os.environ.items()
                if k not in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY")
            }
            with mock.patch.dict(os.environ, clean_env, clear=True):
                # 1. SignetContext (Hub)
                ctx = SignetContext(
                    data_dir=root / "hub",
                    judge_config=JudgeConfig.from_parts(
                        provider="ollama",
                        model="qwen2.5:7b",
                        base_url="http://127.0.0.1:11434/v1/chat/completions",
                    ),
                )
                self.addCleanup(ctx.close)
                self.assertTrue(hasattr(ctx, "_config_lock"))
                swapped = ctx.set_judge_config("anthropic", model="claude-haiku-4-5")
                self.assertEqual(swapped.provider, "anthropic")
                self.assertEqual(swapped.base_url, "")
                self.assertEqual(swapped.api_key, "")

                # OpenAI -> Anthropic must NEVER leak OPENAI_API_KEY
                ctx.judge.update_config(
                    JudgeConfig.from_parts(provider="openai", model="gpt-4.1-mini", api_key="sk-openai-secret")
                )
                swapped2 = ctx.set_judge_config("anthropic", model="claude-haiku-4-5")
                self.assertEqual(swapped2.provider, "anthropic")
                self.assertEqual(swapped2.api_key, "")

                # Explicit base_url override is honored
                swapped3 = ctx.set_judge_config("anthropic", model="claude-haiku-4-5", base_url="https://proxy.example/v1")
                self.assertEqual(swapped3.base_url, "https://proxy.example/v1")

                # 2. LocalGuardEngine
                engine = LocalGuardEngine(
                    config_path=root / "guard.json",
                    judge_config=JudgeConfig.from_parts(
                        provider="openai",
                        model="gpt-4.1-mini",
                        base_url="https://api.openai.example/v1",
                        api_key="sk-openai-guard-secret",
                    ),
                )
                self.addCleanup(engine.close)
                g_swapped = engine.set_judge_config("anthropic", model="claude-haiku-4-5")
                self.assertEqual(g_swapped.provider, "anthropic")
                self.assertEqual(g_swapped.base_url, "")
                self.assertEqual(g_swapped.api_key, "")

    def test_a1_005_readonly_mcp_call_rejects_mutating_substring_bypasses(self) -> None:
        # All 5 confirmed fail-open bypasses MUST return False
        unsafe_tools = [
            "mcp__slack__thread_reply",
            "mcp__postgres__query",
            "mcp__k8s__target_terminate",
            "mcp__google-search-console__purge_index",
            "mcp__stripe__refund_budget",
            "mcp__supabase__execute_sql",
            "mcp__github__create_issue",
            "mcp__linear__update_status",
        ]
        for tool in unsafe_tools:
            self.assertFalse(_is_safe_readonly_mcp_call(tool, {}), f"Mutating tool failed open: {tool}")

        # Legitimate read-only local MCP tools still fast-pass
        safe_tools = [
            ("mcp__github__list_issues", {}),
            ("mcp__github__get_file_contents", {}),
            ("mcp__linear__search_issues", {}),
            ("mcp__t3-code__tool_search", {}),
            ("mcp__t3-code__tool_call", {"name": "t3_thread_read"}),
            ("mcp__t3-code__tool_call", {"name": "list_scheduled_tasks"}),
        ]
        for tool, args in safe_tools:
            self.assertTrue(_is_safe_readonly_mcp_call(tool, args), f"Safe read-only tool rejected: {tool}")

    def test_a1_006_case_insensitive_protected_paths_close_apfs_bypass(self) -> None:
        from agent_signet.guard import _is_sensitive_read_secret_path

        for variant in (
            "~/.SSH/id_rsa",
            "~/.SSH/ID_ED25519",
            "~/.AWS/Credentials",
            "~/.AGENT-SIGNET/MASTER.KEY",
            "~/.AGENT-SIGNET/ADMIN.TOKEN",
            "~/.GEMINI/CONFIG/HOOKS.JSON",
            "/tmp/secret.TOKEN",
        ):
            self.assertTrue(_is_protected_path(variant), f"APFS case variant bypassed _is_protected_path: {variant}")

        # .Env / .ENV.PRODUCTION also caught case-insensitively by sensitive-secret checks while templates remain allowed
        for env_variant in ("/tmp/project/.Env", "/tmp/project/.ENV.PRODUCTION"):
            self.assertTrue(_is_sensitive_read_secret_path(env_variant), f"APFS case variant bypassed secret check: {env_variant}")
        self.assertFalse(_is_sensitive_read_secret_path("/tmp/project/.env.example"))
        self.assertFalse(_is_sensitive_read_secret_path("/tmp/project/.ENV.TEMPLATE"))

        # Command protected-path checks are also case-insensitive
        for cmd in (
            "cat ~/.SSH/ID_RSA",
            "cat ~/.AGENT-SIGNET/MASTER.KEY",
            "cat /tmp/ADMIN.TOKEN",
        ):
            self.assertIsNotNone(_command_references_protected_path(cmd), f"APFS case variant bypassed cmd check: {cmd}")

    def test_x1_007_normalize_cron_allowed_tools_rejects_wildcard_only_patterns(self) -> None:
        for bad in ("*", "**", "?*", "*_*", "*-*", "mcp:*", "mcp:**", "mcp:?*", "mcp:*_*", "*/*:*", "*/work:tool", "supabase/prod:**"):
            with self.assertRaises(ValueError, msg=f"Expected ValueError for wildcard pattern {bad!r}"):
                normalize_cron_allowed_tools([bad])

        # Concrete integration/tool patterns still accepted
        self.assertEqual(
            normalize_cron_allowed_tools(["demo-mail/work:draft_email", "freeagent/sable:create_*"]),
            ["demo-mail/work:draft_email", "freeagent/sable:create_*"],
        )

    def test_a1_008_mcp_tools_call_enforces_confirm_destructive_on_standard_tier(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = SignetContext(data_dir=Path(td), judge_config=JudgeConfig(provider="heuristic"))
            self.addCleanup(ctx.close)
            ctx.store.upsert_upstream("demo-mail", "work", "builtin_demo", {})
            _, std_token = ctx.store.create_agent(
                "mac-std",
                "Mac Standard",
                grants=[{"integration": "demo-mail", "instance": "work", "auto_approve": ["*"]}],
                assurance_tier="standard",
            )
            srv = create_server("127.0.0.1", 0, ctx)
            self.addCleanup(srv.server_close)
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            self.addCleanup(srv.shutdown)
            base_url = f"http://127.0.0.1:{srv.server_address[1]}"

            destructive_meta = {"name": "delete_permanently", "annotations": {"readOnlyHint": False, "destructiveHint": True}}
            with mock.patch.object(ctx.upstreams, "get_tool_metadata", return_value=destructive_meta):
                st, resp = _http_json(
                    f"{base_url}/mcp",
                    method="POST",
                    token=std_token,
                    payload={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "demo-mail__work__delete_permanently", "arguments": {"id": "1"}},
                    },
                )
            self.assertEqual(st, 200)
            self.assertTrue(resp["result"].get("isError"), f"Expected destructive tool to require lease on /mcp: {resp}")
            self.assertIn("Lease Required", resp["result"]["content"][0]["text"])

    def test_a3_004_pretool_hook_fails_closed_for_hub_browser_when_token_and_guard_missing(self) -> None:
        pretool = _load_pretool_hook()
        stdin_payload = json.dumps(
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "mcp__cua_driver__click",
                "tool_input": {"x": 100, "y": 200},
            }
        )
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("SIGNET_", "AGENT_HUB_"))
        }
        buf = io.StringIO()
        with (
            mock.patch.dict(os.environ, clean_env, clear=True),
            mock.patch.object(pretool, "_resolve_hub_token", return_value=""),
            mock.patch.object(sys, "stdin", io.StringIO(stdin_payload)),
            redirect_stdout(buf),
        ):
            rc = pretool.main([])
        out_text = buf.getvalue()
        self.assertTrue(out_text.strip(), f"pretool_hook returned empty allow on missing token (rc={rc})!")
        parsed = json.loads(out_text)
        # Must fail closed (deny), never silent allow
        hook_out = parsed.get("hookSpecificOutput") or parsed
        decision = hook_out.get("permissionDecision") or hook_out.get("decision") or ""
        self.assertEqual(decision, "deny", f"Expected fail-closed deny, got {parsed}")

    @unittest.skipUnless(shutil.which("openssl") is not None, "requires openssl CLI")
    def test_a1_003_peer_access_endpoint_requires_owner_auth_and_reseals_policy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctx = SignetContext(data_dir=root / "hub", judge_config=JudgeConfig(provider="heuristic"))
            self.addCleanup(ctx.close)
            priv = root / "owner.pem"
            pub_der = root / "owner_pub.der"
            subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv)], check=True, capture_output=True)
            subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-outform", "DER", "-out", str(pub_der)], check=True, capture_output=True)
            spki = pub_der.read_bytes()
            pub_hex = spki[spki.rfind(b"\x03\x42\x00\x04") + 3 : spki.rfind(b"\x03\x42\x00\x04") + 68].hex()
            ctx.store.register_owner_touchid_key(pub_hex, label="Test Owner")

            ctx.store.create_agent("vps", "VPS", grants=[])
            ctx.store.upsert_peer(
                peer_id="macbook",
                name="MacBook",
                transport="none",
            )

            srv = create_server("127.0.0.1", 0, ctx)
            self.addCleanup(srv.server_close)
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            self.addCleanup(srv.shutdown)
            base_url = f"http://127.0.0.1:{srv.server_address[1]}"

            # 1. Without owner signature, POST /admin/api/peers/macbook/access MUST return 428
            st_428, body_428 = _http_json(
                f"{base_url}/admin/api/peers/macbook/access",
                method="POST",
                token=ctx.admin_token,
                payload={"agent_id": "vps", "allow": True},
            )
            self.assertEqual(st_428, 428, body_428)
            self.assertEqual(body_428["decision"], "owner_touchid_required")

            # 2. With valid owner signature, update succeeds AND cryptographically seals the agent policy
            ch = body_428["challenge"]
            sig_hex = subprocess.run(
                ["openssl", "dgst", "-sha256", "-sign", str(priv)],
                input=ch["payload_to_sign"].encode("utf-8"),
                check=True,
                capture_output=True,
            ).stdout.hex()
            st_ok, body_ok = _http_json(
                f"{base_url}/admin/api/peers/macbook/access",
                method="POST",
                token=ctx.admin_token,
                payload={
                    "agent_id": "vps",
                    "allow": True,
                    "owner_challenge_id": ch["challenge_id"],
                    "owner_signature_hex": sig_hex,
                },
            )
            self.assertEqual(st_ok, 200, body_ok)
            self.assertIn("vps", body_ok["peer"]["allowed_agents"])
            updated = ctx.store.get_agent("vps")
            assert updated is not None
            self.assertTrue(updated.get("policy_sig_hex"))
            self.assertEqual(ctx.verify_agent_policy_integrity(updated), (True, ""))


if __name__ == "__main__":
    unittest.main()
