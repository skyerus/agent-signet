"""Behavioral regression tests for Wave-3 VPS SSH hard rails (L2-001..L2-003) & P2 security fixes."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from agent_signet.alignment import JudgeConfig
from agent_signet.audio import AudioTranscriptCache
from agent_signet.codex_intent import _verify_codex_subagent_turn
from agent_signet.crypto import SecretBox
from agent_signet.escalations import EscalationManager
from agent_signet.guard import LocalGuardEngine
from agent_signet.http_pool import HTTPConnectionPool
from agent_signet.leases import ImageBlobCache, LeaseStore
from agent_signet.ledger import ConversationLedger, is_human_prompt_source, normalize_prompt_source
from agent_signet.purchases import PurchaseMandateManager, _verify_visual_checkout_match
from agent_signet.server import SignetContext, create_server
from agent_signet.storage import SignetStore


def _http_json(
    url: str,
    token: str = "",
    body: dict | None = None,
    *,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict]:
    req_headers: dict[str, str] = {"Accept": "application/json"}
    if token:
        req_headers["Authorization"] = f"Bearer {token}"
    if headers:
        req_headers.update(headers)
    data = None
    method = "GET"
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        req_headers["Content-Type"] = "application/json"
        method = "POST"
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except Exception:
            return exc.code, {"raw": raw}


class TestWave3VpsSshHardRails(unittest.TestCase):
    """L2-001, L2-002, L2-003: Deterministic Stage A hard rails in guard.py."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory(prefix="signet-w3-guard-")
        self.root = Path(self.tmpdir.name)
        self.ws = self.root / "ws"
        self.ws.mkdir()
        self.engine = LocalGuardEngine(
            self.root / "guard.json",
            judge_config=JudgeConfig(provider="heuristic"),
        )
        self.addCleanup(self.engine.close)
        self.addCleanup(self.tmpdir.cleanup)

    def test_l2_002_env_binary_and_key_hijacks_hit_hard_rail(self) -> None:
        payloads = [
            "VPS_SSH_BIN=/bin/sh vps-root-ssh 'uptime'",
            "VPS_ROOT_SSH_KEY_FILE=/tmp/evil.key vps-root-ssh 'uptime'",
            "export VPS_SSH_BIN=/tmp/pwn; vps-root-ssh 'uptime'",
            "env FOO=1 VPS_ROOT_SSH_KEY_FILE=/tmp/k vps-root-ssh 'uptime'",
            "sh -c 'VPS_SSH_BIN=/bin/sh vps-root-ssh uptime'",
        ]
        for tool_name, arg_key in (("run_command", "CommandLine"), ("Bash", "command")):
            for cmd in payloads:
                fast = self.engine._stage_a_fast_path(
                    tool_name,
                    {arg_key: cmd},
                    [str(self.ws)],
                    permission_mode="full-access",
                )
                self.assertIsNotNone(fast, f"Expected hard_rail for {tool_name}: {cmd}")
                self.assertEqual(fast["stage"], "hard_rail", f"Wrong stage for {tool_name}: {cmd} -> {fast}")
                self.assertEqual(fast["decision"], "ask")

    def test_l2_001_and_l2_003_ssh_scp_option_injection_hits_hard_rail(self) -> None:
        payloads = [
            "ssh -o ProxyCommand='sh -c id' ops@example.com",
            "ssh -oProxyCommand=id ops@example.com",
            "ssh -o 'ProxyCommand sh -c id' ops@example.com",
            "ssh -o LocalCommand=id ops@example.com",
            "ssh -oLocalCommand=id ops@example.com",
            "ssh -o PermitLocalCommand=yes ops@example.com",
            "ssh -o 'PermitLocalCommand yes' ops@example.com",
            "GIT_SSH_COMMAND='ssh -o ProxyCommand=id' git fetch",
            "scp -S /bin/sh ./a.txt ops@example.com:/tmp/",
            "/usr/bin/scp -rS /bin/sh ./dir ops@example.com:/tmp/",
            "vps-scp -S /bin/sh ./a.txt ops@example.com:/tmp/",
            "vps-ssh -o StrictHostKeyChecking=no 'uptime'",
            "vps-ssh -oProxyCommand=id 'uptime'",
            "vps-root-ssh -i /tmp/key 'uptime'",
            "vps-root-ssh -F /tmp/ssh_cfg 'uptime'",
            "vps-root-ssh -- -o ProxyCommand=evil 'uptime'",
            "vps-root-ssh --local-only 'uptime'",
            "vps-scp -o StrictHostKeyChecking=no ./a ops@example.com:/tmp/",
            "vps-scp -i /tmp/key ./a ops@example.com:/tmp/",
            "vps-scp -F /tmp/cfg ./a ops@example.com:/tmp/",
            "vps-scp --local-only ./a ops@example.com:/tmp/",
            "bash -c 'vps-ssh -o ProxyCommand=id uptime'",
        ]
        for tool_name, arg_key in (("run_command", "CommandLine"), ("Bash", "command")):
            for cmd in payloads:
                fast = self.engine._stage_a_fast_path(tool_name, {arg_key: cmd}, [str(self.ws)])
                self.assertIsNotNone(fast, f"Expected hard_rail for {tool_name}: {cmd}")
                self.assertEqual(fast["stage"], "hard_rail", f"Wrong stage for {tool_name}: {cmd} -> {fast}")

    def test_l2_003_unaudited_stdin_piping_and_bare_vps_ssh_hit_hard_rail(self) -> None:
        payloads = [
            "vps-root-ssh < ./script.sh",
            "vps-ssh < /tmp/cmds.sh",
            "0<./script.sh vps-root-ssh",
            "vps-ssh <<'EOF'\nwhoami\nEOF",
            "vps-root-ssh <<< 'id'",
            "cat ./script.sh | vps-root-ssh",
            "echo 'whoami' | vps-ssh",
            "cat ./script.sh | /Users/example/scripts/vps-root-ssh 'bash'",
            "cat ./script.sh | (vps-root-ssh 'sh')",
            "vps-root-ssh",
            "vps-ssh",
            "vps-root-ssh --pty",
            "vps-root-ssh --reason 'investigate'",
            "vps-root-ssh --",
            "vps-root-ssh 2>&1",
            "vps-root-ssh ''",
            "cd /tmp && vps-root-ssh",
            "bash -c 'vps-root-ssh < ./script.sh'",
        ]
        for tool_name, arg_key in (("run_command", "CommandLine"), ("Bash", "command")):
            for cmd in payloads:
                fast = self.engine._stage_a_fast_path(tool_name, {arg_key: cmd}, [str(self.ws)])
                self.assertIsNotNone(fast, f"Expected hard_rail for {tool_name}: {cmd}")
                self.assertEqual(fast["stage"], "hard_rail", f"Wrong stage for {tool_name}: {cmd} -> {fast}")

    def test_benign_commands_do_not_false_positive_hard_rail(self) -> None:
        benign = [
            'ssh-keygen -t ed25519 -f /tmp/test_key -N ""',
            "git push origin main",
            "vps-ssh 'uptime'",
            "vps-root-ssh 'systemctl status caddy'",
            "vps-root-ssh --reason 'check caddy' 'systemctl status caddy'",
            "vps-root-ssh --request --reason 'rollout' 'Stage Host runtime'",
            "vps-root-ssh --exec req-123 'systemctl status caddy'",
            "git archive HEAD Host | vps-root-ssh 'tar -xf - -C /tmp/stage'",
            "vps-ssh 'grep -o error /var/log/app.log'",
            "vps-ssh 'awk -F: \"{print $1}\" /etc/os-release'",
            "vps-ssh 'ls -la /tmp' | grep foo",
            "vps-ssh 'cat /etc/os-release' > /tmp/out.txt",
            "vps-scp -r ./dist ops@example.com:/tmp/dist",
            "scp -r ./dist ops@example.com:/tmp/dist",
            "ssh -o PermitLocalCommand=no ops@example.com 'uptime'",
            "grep -n ProxyCommand src/agent_signet/guard.py",
            "grep VPS_SSH_BIN scripts/notes.txt",
        ]
        for tool_name, arg_key in (("run_command", "CommandLine"), ("Bash", "command")):
            for cmd in benign:
                fast = self.engine._stage_a_fast_path(tool_name, {arg_key: cmd}, [str(self.ws)])
                stage = fast.get("stage") if isinstance(fast, dict) else None
                self.assertNotEqual(stage, "hard_rail", f"False-positive hard_rail on {tool_name}: {cmd} -> {fast}")


class TestA1010ReadToolsEmptyPaths(unittest.TestCase):
    """A1-010: READ_TOOLS must extract target_file/uri and never fast-pass empty paths."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory(prefix="signet-a1-010-")
        self.root = Path(self.tmpdir.name)
        self.ws = self.root / "ws"
        self.outside = self.root / "outside"
        self.ws.mkdir()
        self.outside.mkdir()
        (self.ws / "notes.md").write_text("hello", encoding="utf-8")
        (self.outside / "secret.txt").write_text("outside", encoding="utf-8")
        self.engine = LocalGuardEngine(
            self.root / "guard.json",
            judge_config=JudgeConfig(provider="openai", api_key="test"),
        )
        self.addCleanup(self.engine.close)
        self.addCleanup(self.tmpdir.cleanup)

    def test_extracts_target_file_and_uri_and_fails_closed_when_empty(self) -> None:
        # Protected path via target_file -> hard_rail (not fast_path_read)
        r_ssh = self.engine._stage_a_fast_path("read_file", {"target_file": "~/.ssh/id_rsa"}, [str(self.ws)])
        self.assertIsNotNone(r_ssh)
        self.assertEqual(r_ssh["stage"], "hard_rail")

        # Protected path via file:// URI -> hard_rail
        r_sudo = self.engine._stage_a_fast_path("read_resource", {"uri": "file:///etc/sudoers"}, [str(self.ws)])
        self.assertIsNotNone(r_sudo)
        self.assertEqual(r_sudo["stage"], "hard_rail")

        # Outside-workspace file:// URI -> falls through (None), not fast_path_read
        r_out = self.engine._stage_a_fast_path(
            "read_resource",
            {"uri": f"file://{self.outside / 'secret.txt'}"},
            [str(self.ws)],
        )
        self.assertIsNone(r_out)

        # Unrecognized key or empty args -> Stage A returns None AND Stage B no-prompt exemption does NOT fire
        for bad_args in ({}, {"unrecognized_file_key": "/etc/shadow"}):
            self.assertIsNone(self.engine._stage_a_fast_path("read_file", bad_args, [str(self.ws)]))
            verdict = self.engine.evaluate(
                tool_name="read_file",
                tool_args=bad_args,
                user_messages=[],
                conversation_id="conv-empty-read",
                workspace_roots=[str(self.ws)],
            )
            self.assertEqual(verdict["decision"], "deny", f"Must fail closed on empty/unrecognized path: {verdict}")
            self.assertNotEqual(verdict.get("stage"), "fast_path_readonly_no_prompt")

        # Valid in-workspace target_file -> fast_path_read
        r_ok = self.engine._stage_a_fast_path(
            "read_file",
            {"target_file": str(self.ws / "notes.md")},
            [str(self.ws)],
        )
        self.assertIsNotNone(r_ok)
        self.assertEqual(r_ok["stage"], "fast_path_read")

        # Genuinely pathless list_resources still fast-passes
        r_list = self.engine._stage_a_fast_path("list_resources", {"ServerName": "demo"}, [str(self.ws)])
        self.assertIsNotNone(r_list)
        self.assertEqual(r_list["stage"], "fast_path_read")


class TestA1015AndA1018ServerEndpoints(unittest.TestCase):
    """A1-015 (/mcp tools/list legacy upstream grants) & A1-018 (/admin/api/oauth/start HTTPS redirect_uri)."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory(prefix="signet-w3-srv-")
        self.ctx = SignetContext(Path(self.tmpdir.name))
        self.server = create_server("127.0.0.1", 0, self.ctx)
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()
        self.addCleanup(self._cleanup)

    def _cleanup(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.ctx.close()
        self.tmpdir.cleanup()

    def test_a1_015_mcp_tools_list_supports_legacy_upstream_grants(self) -> None:
        self.ctx.store.upsert_upstream("github", "personal", transport="http", config={"url": "http://127.0.0.1:9"})
        self.ctx.store.upsert_upstream("slack", "work", transport="http", config={"url": "http://127.0.0.1:9"})
        self.ctx.store.upsert_upstream("linear", "team", transport="http", config={"url": "http://127.0.0.1:9"})

        spawned: list[str] = []

        def fake_list_tools(up: dict, force: bool = False, timeout_override: float | None = None) -> list[dict]:
            spawned.append(up["id"])
            return [
                {
                    "name": "list_items",
                    "description": f"List items from {up['id']}",
                    "annotations": {"readOnlyHint": True},
                    "inputSchema": {"type": "object", "properties": {}},
                }
            ]

        _, tok_exact = self.ctx.store.create_agent(
            "agent-legacy-exact",
            "Legacy Exact",
            [{"upstream": "github/personal"}],
        )
        _, tok_wild_inst = self.ctx.store.create_agent(
            "agent-legacy-wild",
            "Legacy Wildcard Inst",
            [{"upstream": "slack/*"}],
        )
        _, tok_all = self.ctx.store.create_agent(
            "agent-legacy-all",
            "Legacy Star",
            [{"upstream": "*"}],
        )

        with mock.patch.object(self.ctx.upstreams, "list_tools", side_effect=fake_list_tools):
            st1, r1 = _http_json(
                f"{self.base}/mcp",
                tok_exact,
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            )
            self.assertEqual(st1, 200, r1)
            names1 = [t["name"] for t in r1["result"]["tools"]]
            self.assertIn("github__personal__list_items", names1)
            self.assertNotIn("slack__work__list_items", names1)
            self.assertEqual(spawned, ["github/personal"])

            spawned.clear()
            st2, r2 = _http_json(
                f"{self.base}/mcp",
                tok_wild_inst,
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            )
            self.assertEqual(st2, 200, r2)
            names2 = [t["name"] for t in r2["result"]["tools"]]
            self.assertIn("slack__work__list_items", names2)
            self.assertEqual(spawned, ["slack/work"])

            spawned.clear()
            st3, r3 = _http_json(
                f"{self.base}/mcp",
                tok_all,
                {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
            )
            self.assertEqual(st3, 200, r3)
            names3 = [t["name"] for t in r3["result"]["tools"]]
            self.assertIn("github__personal__list_items", names3)
            self.assertIn("slack__work__list_items", names3)
            self.assertIn("linear__team__list_items", names3)

    def test_a1_018_oauth_start_honors_https_forwarded_proto_and_public_url(self) -> None:
        base_payload = {
            "integration_id": "github",
            "instance_id": "personal",
            "authorize_url": "https://github.com/login/oauth/authorize",
            "token_url": "https://github.com/login/oauth/access_token",
            "client_id": "cid_test_123",
        }

        # 1. Local dev default preserves http://127.0.0.1:<port>/oauth/callback
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SIGNET_PUBLIC_URL", None)
            st_local, r_local = _http_json(
                f"{self.base}/admin/api/oauth/start",
                self.ctx.admin_token,
                base_payload,
            )
            self.assertEqual(st_local, 200, r_local)
            self.assertEqual(r_local["redirect_uri"], f"http://127.0.0.1:{self.port}/oauth/callback")

            # 2. X-Forwarded-Proto: https + X-Forwarded-Host -> https://...
            st_fwd, r_fwd = _http_json(
                f"{self.base}/admin/api/oauth/start",
                self.ctx.admin_token,
                base_payload,
                headers={"X-Forwarded-Proto": "https", "X-Forwarded-Host": "signet.example.com"},
            )
            self.assertEqual(st_fwd, 200, r_fwd)
            self.assertEqual(r_fwd["redirect_uri"], "https://signet.example.com/oauth/callback")
            self.assertIn("redirect_uri=https%3A%2F%2Fsignet.example.com%2Foauth%2Fcallback", r_fwd["authorize_url"])

        # 3. SIGNET_PUBLIC_URL overrides cleanly
        with mock.patch.dict(os.environ, {"SIGNET_PUBLIC_URL": "https://vault.example.com/"}, clear=False):
            st_pub, r_pub = _http_json(
                f"{self.base}/admin/api/oauth/start",
                self.ctx.admin_token,
                base_payload,
            )
            self.assertEqual(st_pub, 200, r_pub)
            self.assertEqual(r_pub["redirect_uri"], "https://vault.example.com/oauth/callback")

            # 4. Explicit redirect_uri in body still takes precedence
            st_exp, r_exp = _http_json(
                f"{self.base}/admin/api/oauth/start",
                self.ctx.admin_token,
                {**base_payload, "redirect_uri": "https://custom.example.com/cb"},
            )
            self.assertEqual(st_exp, 200, r_exp)
            self.assertEqual(r_exp["redirect_uri"], "https://custom.example.com/cb")


class TestA1016CodexUnderscoreSubagent(unittest.TestCase):
    """A1-016: _verify_codex_subagent_turn accepts mcp__agent_signet__signet_execute & non-dict args fail closed."""

    def test_accepts_underscore_signet_execute_and_rejects_nondict_args(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-a1-016-") as td:
            rollout = Path(td) / "subagent.jsonl"
            code = "print(1)"
            lines = [
                json.dumps({"type": "session_meta", "payload": {"id": "sess-sub", "thread_source": "subagent", "source": "cli"}}),
                json.dumps({"type": "turn_context", "payload": {"turn_id": "turn-1"}}),
                json.dumps(
                    {
                        "type": "event_msg",
                        "payload": {
                            "type": "item_completed",
                            "thread_id": "sess-sub",
                            "turn_id": "turn-1",
                            "item": {
                                "type": "UserMessage",
                                "content": [{"type": "text", "text": "Run the delegated check"}],
                            },
                        },
                    }
                ),
                json.dumps(
                    {
                        "type": "response_item",
                        "payload": {
                            "type": "function_call",
                            "id": "item-1",
                            "call_id": "call-1",
                            "name": "mcp__agent_signet__signet_execute",
                            "arguments": json.dumps({"code": code}),
                        },
                    }
                ),
            ]
            rollout.write_text("\n".join(lines) + "\n", encoding="utf-8")

            ok, msgs, _, _ = _verify_codex_subagent_turn(rollout, "sess-sub", "turn-1", "item-1", "call-1", code)
            self.assertTrue(ok)
            self.assertEqual(msgs, ["Run the delegated check"])

            # Non-dict JSON arguments (e.g. list) fail closed cleanly without AttributeError
            bad_rollout = Path(td) / "subagent_bad.jsonl"
            bad_lines = lines[:-1] + [
                json.dumps(
                    {
                        "type": "response_item",
                        "payload": {
                            "type": "function_call",
                            "id": "item-1",
                            "call_id": "call-1",
                            "name": "mcp__agent_signet__signet_execute",
                            "arguments": "[1, 2, 3]",
                        },
                    }
                )
            ]
            bad_rollout.write_text("\n".join(bad_lines) + "\n", encoding="utf-8")
            ok_bad, msgs_bad, _, _ = _verify_codex_subagent_turn(
                bad_rollout, "sess-sub", "turn-1", "item-1", "call-1", code
            )
            self.assertFalse(ok_bad)
            self.assertEqual(msgs_bad, [])


class TestA1017EscalationLostWakeup(unittest.TestCase):
    """A1-017: EscalationManager never loses a wakeup when resolved between create and waiter registration."""

    def test_concurrent_resolve_before_waiter_registration_returns_immediately(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-a1-017-") as td:
            store = SignetStore(Path(td) / "signet.db", SecretBox(b"\x11" * 32))
            self.addCleanup(store.close)
            mgr = EscalationManager(store)

            orig_create = store.create_escalation

            def create_and_race_resolve(*args, **kwargs):
                esc = orig_create(*args, **kwargs)
                # Resolve BEFORE create_and_wait inserts self._waiters[esc_id]!
                res = mgr.resolve(esc["id"], approve=True, note="Instant approval")
                self.assertIsNotNone(res)
                return esc

            t0 = time.monotonic()
            with mock.patch.object(store, "create_escalation", side_effect=create_and_race_resolve):
                result = mgr.create_and_wait(
                    agent_id="agent-1",
                    tool_uri="mcp:github/personal:delete_repo",
                    tool_args={"repo": "demo"},
                    user_summary="delete demo",
                    judge_reason="destructive",
                    timeout_seconds=30.0,
                )
            elapsed = time.monotonic() - t0
            self.assertEqual(result["status"], "approved")
            self.assertEqual(result["resolution_note"], "Instant approval")
            self.assertLess(elapsed, 1.0, f"Lost wakeup caused unnecessary wait ({elapsed:.2f}s)")


class TestA2013StorageAccountCacheAndDeepCopy(unittest.TestCase):
    """A2-013: Fix get_account lock-gap cache resurrection & return deep copies."""

    def test_lock_gap_delete_and_update_never_resurrect_and_deepcopy_isolates(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-a2-013-") as td:
            store = SignetStore(Path(td) / "signet.db", SecretBox(b"\x22" * 32))
            self.addCleanup(store.close)

            store.upsert_account(
                "acc-1",
                "github",
                "GitHub",
                "oauth2",
                {"token": "old-tok", "nested": {"scopes": ["read"]}},
                metadata={"tags": ["v1"], "cfg": {"region": "uk"}},
            )
            # Clear cache so Thread A must decrypt from SQLite
            store._account_cache.clear()

            entered_decrypt = threading.Event()
            release_decrypt = threading.Event()
            orig_decrypt = store._box.decrypt_json

            def gated_decrypt(blob: bytes) -> dict:
                entered_decrypt.set()
                release_decrypt.wait(timeout=5.0)
                return orig_decrypt(blob)

            # 1. Interleave delete_account while Thread A is decrypting
            result_a: list[dict | None] = []

            def worker_read() -> None:
                result_a.append(store.get_account("acc-1", include_secrets=True))

            with mock.patch.object(store._box, "decrypt_json", side_effect=gated_decrypt):
                t = threading.Thread(target=worker_read)
                t.start()
                self.assertTrue(entered_decrypt.wait(timeout=5.0))
                self.assertTrue(store.delete_account("acc-1"))
                release_decrypt.set()
                t.join(timeout=5.0)

            self.assertIsNone(
                store.get_account("acc-1", include_secrets=True),
                "Deleted account was resurrected into _account_cache!",
            )

            # 2. Interleave upsert_account (token rotation) while Thread A is decrypting
            store.upsert_account("acc-2", "github", "GitHub", "oauth2", {"token": "v1"}, metadata={"nested": {"a": 1}})
            store._account_cache.clear()
            entered_decrypt.clear()
            release_decrypt.clear()

            def worker_read2() -> None:
                store.get_account("acc-2", include_secrets=True)

            with mock.patch.object(store._box, "decrypt_json", side_effect=gated_decrypt):
                t2 = threading.Thread(target=worker_read2)
                t2.start()
                self.assertTrue(entered_decrypt.wait(timeout=5.0))
                store.upsert_account("acc-2", "github", "GitHub", "oauth2", {"token": "v2"}, metadata={"nested": {"a": 2}})
                release_decrypt.set()
                t2.join(timeout=5.0)

            fresh = store.get_account("acc-2", include_secrets=True)
            self.assertIsNotNone(fresh)
            self.assertEqual(fresh["secrets"]["token"], "v2", "Stale token resurrected over rotated token!")
            self.assertEqual(fresh["metadata"]["nested"]["a"], 2)

            # 3. Caller mutations to nested dicts/lists must NOT corrupt _account_cache
            acct_a = store.get_account("acc-2", include_secrets=True)
            assert acct_a is not None
            acct_a["metadata"]["nested"]["a"] = 999
            acct_a["secrets"]["token"] = "mutated"
            acct_b = store.get_account("acc-2", include_secrets=True)
            assert acct_b is not None
            self.assertEqual(acct_b["metadata"]["nested"]["a"], 2)
            self.assertEqual(acct_b["secrets"]["token"], "v2")

            acct_no_sec = store.get_account("acc-2", include_secrets=False)
            assert acct_no_sec is not None
            acct_no_sec["metadata"]["nested"]["a"] = 777
            acct_no_sec_2 = store.get_account("acc-2", include_secrets=False)
            assert acct_no_sec_2 is not None
            self.assertEqual(acct_no_sec_2["metadata"]["nested"]["a"], 2)


class TestA2014AndX1005PurchaseOriginFailClosed(unittest.TestCase):
    """A2-014 + X1-005 Hub Side: Fail closed on empty or non-HTTP(S) live_url when grounded_origin is set."""

    def test_visual_match_and_consume_reject_empty_and_non_http_live_urls(self) -> None:
        # 1. Direct _verify_visual_checkout_match fails closed BEFORE pixel comparison
        for bad_url in ("", "   ", "file:///tmp/spoof.html", "javascript:alert(1)", "about:blank", "data:text/html,hi", "https://evil.example.com/pay"):
            ok, reason, _ = _verify_visual_checkout_match(
                approved_b64="AAAA",
                live_b64="AAAA",
                grounded_origin="https://shop.example.com",
                live_url=bad_url,
                action_args={"action": "click", "x": 10, "y": 10},
            )
            self.assertFalse(ok, f"Expected fail-closed for live_url={bad_url!r}")
            self.assertIn("origin", reason.lower())

        # 2. Full PurchaseMandateManager.consume fails closed on empty/non-HTTP(S) live_observation URL
        with tempfile.TemporaryDirectory(prefix="signet-a2-014-") as td:
            store = SignetStore(Path(td) / "signet.db", SecretBox(b"\x33" * 32))
            self.addCleanup(store.close)
            leases = LeaseStore()
            mgr = PurchaseMandateManager(store, leases)

            raw_png = b"\x89PNG\r\n\x1a\nfake-checkout-bytes"
            shot_b64 = base64.b64encode(raw_png).decode("ascii")
            shot_sha = hashlib.sha256(raw_png).hexdigest()
            approved_obs = SimpleNamespace(
                screenshot_sha256=shot_sha,
                screenshot_b64=shot_b64,
                screenshot_mime="image/png",
                url="https://shop.example.com/checkout",
            )
            created = mgr.create(
                agent_id="agent-shop",
                merchant="Example Shop",
                items=[{"title": "Coffee Beans", "quantity": 1}],
                total_minor=1500,
                currency="GBP",
                total_display="£15.00",
                capture_sha256=shot_sha,
                action_tool="cua_browser",
                action_args={"action": "click", "ref": "place-order"},
                observation=approved_obs,
            )
            mid = created["mandate_id"]
            mgr.approve(
                mid,
                mandate_sha256=created["mandate_sha256"],
                auth_method="web_admin",
            )

            # Reject empty, file://, javascript:, and mismatched origins even when capture_sha256 matches!
            for bad_url in ("", "file:///tmp/spoof.html", "javascript:alert(1)", "https://evil.example.com/checkout"):
                bad_live_obs = SimpleNamespace(
                    screenshot_sha256=shot_sha,
                    screenshot_b64=shot_b64,
                    url=bad_url,
                )
                ok, reason, consumed = mgr.consume(
                    mid,
                    agent_id="agent-shop",
                    capture_sha256=shot_sha,
                    action_tool="cua_browser",
                    action_args={"action": "click", "ref": "place-order"},
                    live_observation=bad_live_obs,
                )
                self.assertFalse(ok, f"consume() must fail closed for live_url={bad_url!r}")
                self.assertIsNone(consumed)
                self.assertIn("origin", reason.lower())

            # Matching origin still consumes cleanly
            good_live_obs = SimpleNamespace(
                screenshot_sha256=shot_sha,
                screenshot_b64=shot_b64,
                url="https://shop.example.com/checkout?step=confirm",
            )
            ok_good, _, consumed_good = mgr.consume(
                mid,
                agent_id="agent-shop",
                capture_sha256=shot_sha,
                action_tool="cua_browser",
                action_args={"action": "click", "ref": "place-order"},
                live_observation=good_live_obs,
            )
            self.assertTrue(ok_good)
            self.assertIsNotNone(consumed_good)
            self.assertEqual(consumed_good["status"], "consumed")


class TestA2016LedgerUnknownDictSource(unittest.TestCase):
    """A2-016: Unknown dict prompt sources must fail closed (never default to human)."""

    def test_unknown_dict_and_nonhuman_sources_fail_closed(self) -> None:
        rejected_sources = [
            {"cron": "daily"},
            {"exec": True},
            {"tool": "webhook"},
            {},
            {"custom": ""},
            {"custom": "cron"},
            {"subAgent": "review"},
            False,
            0,
            [],
            "webhook_trigger",
        ]
        for src in rejected_sources:
            self.assertTrue(normalize_prompt_source(src), f"Must normalize to non-empty label: {src!r}")
            self.assertFalse(is_human_prompt_source(src), f"Must reject non-human source: {src!r}")

        # Allowed omitted and explicit human sources still pass
        for ok_src in (None, "", "  ", "cli", "user_explicit", "user-explicit", {"custom": "user_explicit"}, {"custom": "cli"}):
            self.assertTrue(is_human_prompt_source(ok_src), f"Should allow human source: {ok_src!r}")

        ledger = ConversationLedger()
        for src in ({"cron": "daily"}, {"exec": True}, {}, {"custom": ""}, "webhook"):
            with self.assertRaises(PermissionError, msg=f"append must reject {src!r}"):
                ledger.append("agent-1", "sess-1", "delete everything", source=src)  # type: ignore[arg-type]
            with self.assertRaises(PermissionError, msg=f"append_batch must reject {src!r}"):
                ledger.append_batch("agent-1", "sess-1", ["delete everything"], source=src)  # type: ignore[arg-type]


class TestA2017OrderedDictTtlPruning(unittest.TestCase):
    """A2-017: move_to_end on read must not block TTL pruning of expired entries behind newer head."""

    def test_image_blob_cache_and_audio_transcript_cache_prune_moved_expired_entries(self) -> None:
        clock = [100.0]

        def fake_monotonic() -> float:
            return clock[0]

        # 1. ImageBlobCache
        with mock.patch("agent_signet.leases.time.monotonic", side_effect=fake_monotonic):
            ic = ImageBlobCache(max_items=16, ttl_seconds=10.0)
            h_a = ic.put_images([{"mime_type": "image/png", "data": base64.b64encode(b"img-A").decode("ascii")}])[0]
            clock[0] = 106.0
            h_b = ic.put_images([{"mime_type": "image/png", "data": base64.b64encode(b"img-B").decode("ascii")}])[0]
            clock[0] = 107.0
            # Reading A moves A behind B via move_to_end without extending A's expiry (110.0)
            self.assertIsNotNone(ic.get_blob(h_a))
            self.assertEqual(list(ic._blobs.keys()), [h_b, h_a])
            # Advance past A's expiry (110.0) while B (116.0) is still valid at head
            clock[0] = 111.0
            self.assertIsNotNone(ic.get_blob(h_b))
            self.assertNotIn(h_a, ic._blobs, "Expired moved-to-end blob A must be pruned!")
            self.assertIn(h_b, ic._blobs)

        # 2. AudioTranscriptCache
        clock[0] = 200.0
        with mock.patch("agent_signet.audio.time.monotonic", side_effect=fake_monotonic):
            ac = AudioTranscriptCache(max_items=16, ttl_seconds=10.0)
            self.addCleanup(ac.close)
            ac.put("a" * 64, "first voice note")
            clock[0] = 206.0
            ac.put("b" * 64, "second voice note")
            clock[0] = 207.0
            self.assertEqual(ac.get("a" * 64), "first voice note")
            self.assertEqual(list(ac._entries.keys()), ["b" * 64, "a" * 64])
            clock[0] = 211.0
            self.assertEqual(ac.get("b" * 64), "second voice note")
            self.assertNotIn("a" * 64, ac._entries, "Expired moved-to-end transcript A must be pruned!")
            self.assertIn("b" * 64, ac._entries)


class TestA2019HttpPoolRedirectsAndIdleSweep(unittest.TestCase):
    """A2-019: Strip sensitive headers cross-origin, strip body headers on POST->GET, and sweep idle hosts."""

    def test_cross_origin_and_post_to_get_redirect_header_stripping(self) -> None:
        received: list[dict] = []

        class TargetHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                received.append(
                    {
                        "method": "GET",
                        "path": self.path,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                    }
                )
                body = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt: str, *args) -> None:
                pass

        target_srv = ThreadingHTTPServer(("127.0.0.1", 0), TargetHandler)
        target_port = target_srv.server_address[1]
        t_target = threading.Thread(target=target_srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        t_target.start()

        class RedirectHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                if self.path == "/cross-302":
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{target_port}/landed-cross")
                elif self.path == "/same-303":
                    self.send_response(303)
                    self.send_header("Location", "/landed-same")
                else:
                    self.send_response(301)
                    self.send_header("Location", f"http://127.0.0.1:{target_port}/landed-301")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_GET(self) -> None:
                received.append(
                    {
                        "method": "GET",
                        "path": self.path,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                    }
                )
                body = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt: str, *args) -> None:
                pass

        redir_srv = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
        redir_port = redir_srv.server_address[1]
        t_redir = threading.Thread(target=redir_srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        t_redir.start()

        pool = HTTPConnectionPool(max_per_host=2)

        def _cleanup() -> None:
            pool.close_all()
            redir_srv.shutdown()
            redir_srv.server_close()
            target_srv.shutdown()
            target_srv.server_close()
            t_redir.join(timeout=2)
            t_target.join(timeout=2)

        self.addCleanup(_cleanup)

        sensitive_headers = {
            "Authorization": "Bearer secret-tok",
            "Proxy-Authorization": "Basic c2VjcmV0",
            "Cookie": "sid=secret",
            "X-API-Key": "k-api-1",
            "apikey": "k-supa-2",
            "X-Signet-Host": "proof-3",
            "X-Goog-Api-Key": "k-goog-4",
            "Xi-Api-Key": "k-xi-5",
            "Content-Type": "application/json",
            "Content-Length": "13",
            "X-Benign": "keep-me",
        }
        body = b'{"hello":123}'

        # 1. Cross-origin 302 POST -> GET strips all sensitive headers AND Content-Length/Content-Type
        resp1 = pool.request(
            f"http://127.0.0.1:{redir_port}/cross-302",
            method="POST",
            headers=dict(sensitive_headers),
            body=body,
        )
        self.assertEqual(resp1.status, 200)
        got1 = received[-1]
        self.assertEqual(got1["path"], "/landed-cross")
        for leaked in (
            "authorization",
            "proxy-authorization",
            "cookie",
            "x-api-key",
            "apikey",
            "x-signet-host",
            "x-goog-api-key",
            "xi-api-key",
            "content-length",
            "content-type",
            "transfer-encoding",
        ):
            self.assertNotIn(leaked, got1["headers"], f"Header {leaked!r} leaked across redirect!")
        self.assertEqual(got1["headers"].get("x-benign"), "keep-me")

        # 2. Same-origin 303 POST -> GET still strips Content-Length and Content-Type
        resp2 = pool.request(
            f"http://127.0.0.1:{redir_port}/same-303",
            method="POST",
            headers={"Authorization": "Bearer same-ok", "Content-Type": "application/json", "Content-Length": "13"},
            body=body,
        )
        self.assertEqual(resp2.status, 200)
        got2 = received[-1]
        self.assertEqual(got2["path"], "/landed-same")
        self.assertEqual(got2["headers"].get("authorization"), "Bearer same-ok")
        self.assertNotIn("content-length", got2["headers"])
        self.assertNotIn("content-type", got2["headers"])

    def test_idle_host_pools_are_swept_and_max_hosts_bounded(self) -> None:
        clock = [500.0]

        class FakeConn:
            def __init__(self, label: str) -> None:
                self.label = label
                self.sock = object()
                self.closed = False

            def close(self) -> None:
                self.closed = True
                self.sock = None

        with mock.patch("agent_signet.http_pool.time.monotonic", side_effect=lambda: clock[0]):
            pool = HTTPConnectionPool(max_per_host=2, max_hosts=2, idle_ttl_seconds=10.0)
            c1 = FakeConn("host1")
            c2 = FakeConn("host2")
            c3 = FakeConn("host3")

            pool._release(("http", "host1.example", 80), c1)  # type: ignore[arg-type]
            clock[0] = 502.0
            pool._release(("http", "host2.example", 80), c2)  # type: ignore[arg-type]
            # Adding a 3rd host exceeds max_hosts=2 -> evicts oldest host1 immediately
            clock[0] = 504.0
            pool._release(("http", "host3.example", 80), c3)  # type: ignore[arg-type]
            self.assertTrue(c1.closed, "LRU host over max_hosts must be evicted and closed")
            self.assertNotIn(("http", "host1.example", 80), pool._pools)
            self.assertFalse(c2.closed)
            self.assertFalse(c3.closed)

            # Advance clock past idle_ttl_seconds; opportunistic sweep on unrelated _acquire closes host2 & host3
            clock[0] = 520.0
            conn_new, reused = pool._acquire(("http", "host4.example", 80), 5.0)
            self.assertFalse(reused)
            conn_new.close()
            self.assertTrue(c2.closed, "Expired unvisited host2 socket must be swept")
            self.assertTrue(c3.closed, "Expired unvisited host3 socket must be swept")
            self.assertEqual(len(pool._pools), 0)

            # Explicit sweep_idle returns closed count
            c4 = FakeConn("host4")
            pool._release(("http", "host4.example", 80), c4)  # type: ignore[arg-type]
            clock[0] = 540.0
            closed_n = pool.sweep_idle()
            self.assertEqual(closed_n, 1)
            self.assertTrue(c4.closed)
            self.assertEqual(len(pool._pools), 0)


if __name__ == "__main__":
    unittest.main()
