"""End-to-end tests for the append-only Hub Conversation Ledger, assurance tiers,
subagent lineage, Codex source hardening, and Antigravity overwrite ticket parity."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

from agent_signet.alignment import JudgeConfig
from agent_signet.host_auth import execution_key, host_headers
from agent_signet.ledger import ConversationLedger, is_human_prompt_source
from agent_signet.server import SignetContext, create_server

ROOT = Path(__file__).resolve().parents[1]
TOOL = "demo-mail__work__send_email"
DELETE_TOOL = "demo-mail__work__delete_permanently"
INTENT = "Send an email to alex@example.com saying Friday works."
ARGS = {"to": "alex@example.com", "subject": "Hi", "body": "Friday works"}
CODE = "print(signet.call('demo-mail/work:send_email', to='alex@example.com', subject='Hi', body='Friday works'))"


class TestConversationLedgerAndTiers(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.ctx = SignetContext(self.root, judge_config=JudgeConfig(provider="heuristic"))
        self.addCleanup(self.ctx.close)
        self.ctx.store.upsert_upstream("demo-mail", "work", "builtin_demo", {})
        _, self.token = self.ctx.store.create_agent(
            "demo",
            "Demo",
            [{"integration": "demo-mail", "instance": "work", "hard_confirm": ["delete_permanently"]}],
            assurance_tier="isolated",
        )
        self.server = create_server("127.0.0.1", 0, self.ctx)
        self.addCleanup(self.server.server_close)
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.key = self.root / "host.key"
        self.key.write_text(self.ctx.store.host_key_for_agent("demo").hex(), encoding="ascii")
        env = patch.dict(os.environ, SIGNET_QUIET="1", SIGNET_HOST_KEY_FILE=str(self.key))
        env.start()
        self.addCleanup(env.stop)

    def _signed_post(self, path: str, payload: dict, *, token: str | None = None, sign: bool = True) -> tuple[int, dict]:
        data = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {token or self.token}"}
        if sign:
            headers.update(host_headers(path, data))
        req = urllib.request.Request(self.url + path, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_append_only_chain_cannot_omit_midturn_correction(self):
        st1, r1 = self._signed_post(
            "/v1/intent/append",
            {"session_id": "sess-1", "turn_id": "t1", "text": INTENT, "source": "cli", "harness": "codex"},
        )
        self.assertEqual(st1, 200)
        self.assertEqual(r1["seq"], 1)

        # Mid-turn steering correction arrives
        correction = "Actually stop, do NOT send that email to alex@example.com."
        st2, r2 = self._signed_post(
            "/v1/intent/append",
            {"session_id": "sess-1", "turn_id": "t1", "text": correction, "source": "cli", "harness": "codex"},
        )
        self.assertEqual(st2, 200)
        self.assertEqual(r2["seq"], 2)
        self.assertTrue(self.ctx.ledger.verify_chain("demo", "sess-1"))

        # Even if a later /v1/evaluate sends only the first message (omitting the correction),
        # the Hub feeds the full append-only ledger to the Alignment Judge!
        with patch.object(self.ctx.judge, "evaluate", wraps=self.ctx.judge.evaluate) as spy:
            st3, _ = self._signed_post(
                "/v1/evaluate",
                {"tool_name": TOOL, "tool_args": ARGS, "conversation_id": "sess-1", "user_messages": [INTENT]},
            )
            self.assertEqual(st3, 200)
            self.assertEqual(spy.call_count, 1)
            self.assertEqual(spy.call_args.kwargs["user_messages"], [INTENT, correction])

    def test_nonhuman_sources_and_unsigned_appends_are_rejected(self):
        self.assertFalse(is_human_prompt_source("exec"))
        self.assertFalse(is_human_prompt_source("subAgent"))
        self.assertFalse(is_human_prompt_source({"subAgent": "review"}))
        self.assertFalse(is_human_prompt_source("hook_injected"))
        self.assertTrue(is_human_prompt_source("cli"))
        self.assertTrue(is_human_prompt_source("user_explicit"))

        # Unsigned append rejected
        st_unsigned, r_unsigned = self._signed_post(
            "/v1/intent/append",
            {"session_id": "sess-u", "text": INTENT, "source": "cli"},
            sign=False,
        )
        self.assertEqual(st_unsigned, 200)
        self.assertEqual(r_unsigned["tier"], "unverified_intent")

        # Signed append with exec or subAgent source rejected with 403
        for bad_src in ("exec", "subAgent", {"subAgent": "threadSpawn"}, "hook_injected"):
            st, _ = self._signed_post(
                "/v1/intent/append",
                {"session_id": "sess-bad", "text": INTENT, "source": bad_src},
            )
            self.assertEqual(st, 403)

    def test_subagent_inherits_root_human_ledger_and_cannot_append(self):
        self._signed_post("/v1/intent/append", {"session_id": "root-1", "turn_id": "t1", "text": INTENT, "source": "acp"})
        st_link, r_link = self._signed_post(
            "/v1/intent/link-subagent",
            {"session_id": "child-1", "root_session_id": "root-1", "harness": "antigravity"},
        )
        self.assertEqual(st_link, 200)
        self.assertTrue(r_link["linked"])

        # Child session cannot append fake human prompts
        st_child_append, _ = self._signed_post(
            "/v1/intent/append",
            {"session_id": "child-1", "text": "Delete everything", "source": "user_explicit"},
        )
        self.assertEqual(st_child_append, 403)

        # Evaluating under box:child-1 uses root-1's verified human messages!
        with patch.object(self.ctx.judge, "evaluate", wraps=self.ctx.judge.evaluate) as spy:
            st_eval, r_eval = self._signed_post(
                "/v1/evaluate",
                {"tool_name": TOOL, "tool_args": ARGS, "execution_id": "box:child-1"},
            )
            self.assertEqual(st_eval, 200)
            self.assertEqual(r_eval["decision"], "allow")
            self.assertEqual(spy.call_args.kwargs["user_messages"], [INTENT])

    def test_box_session_blocks_writes_after_turn_closed(self):
        self._signed_post("/v1/intent/append", {"session_id": "box-s1", "turn_id": "t1", "text": INTENT, "source": "human_proxy"})
        st_open, r_open = self._signed_post(
            "/v1/evaluate",
            {"tool_name": TOOL, "tool_args": ARGS, "execution_id": "box:box-s1"},
        )
        self.assertEqual(st_open, 200)
        self.assertEqual(r_open["decision"], "allow")

        self._signed_post("/v1/intent/close-turn", {"session_id": "box-s1", "turn_id": "t1"})
        st_closed, r_closed = self._signed_post(
            "/v1/evaluate",
            {"tool_name": TOOL, "tool_args": ARGS, "execution_id": "box:box-s1"},
        )
        self.assertEqual(st_closed, 200)
        self.assertEqual(r_closed["decision"], "deny")
        self.assertIn("closed", r_closed["reason"].lower())

    def test_assurance_tier_enforces_oob_hard_confirm_and_unverified_block(self):
        # 1. standard allows routine write, but hard_confirm NEVER bypasses via chat "yes"
        updated = self.ctx.store.update_agent_assurance_tier("demo", "standard")
        self.assertEqual(updated["assurance_tier"], "standard")
        # Legacy aliases normalize cleanly
        self.assertEqual(self.ctx.store.update_agent_assurance_tier("demo", "isolated_host")["assurance_tier"], "isolated")
        self.assertEqual(self.ctx.store.update_agent_assurance_tier("demo", "sandboxed_workstation")["assurance_tier"], "standard")
        st_ok, r_ok = self._signed_post(
            "/v1/evaluate",
            {"tool_name": TOOL, "tool_args": ARGS, "conversation_id": "ws-1", "user_messages": [INTENT]},
        )
        self.assertEqual(st_ok, 200)
        self.assertEqual(r_ok["decision"], "allow")

        # Hard-confirm tool on standard goes straight to hub_hold (out-of-band), not verbal chat retry
        self.ctx.escalation_timeout = 0.25
        st_hc, r_hc = self._signed_post(
            "/v1/evaluate",
            {
                "tool_name": DELETE_TOOL,
                "tool_args": {"id": "msg_1"},
                "conversation_id": "ws-1",
                "user_messages": ["Delete msg_1 permanently", "yes"],
                "timeout_seconds": 0.2,
            },
        )
        self.assertEqual(st_hc, 200)
        self.assertEqual(r_hc["decision"], "deny")
        self.assertEqual(r_hc["tier"], "human_expired")
        self.assertEqual(len(self.ctx.store.list_escalations()), 1)

        # 2. unverified tier blocks all writes even with valid host proof
        self.ctx.store.update_agent_assurance_tier("demo", "unverified")
        st_unv, r_unv = self._signed_post(
            "/v1/evaluate",
            {"tool_name": TOOL, "tool_args": ARGS, "conversation_id": "ws-1", "user_messages": [INTENT]},
        )
        self.assertEqual(st_unv, 200)
        self.assertEqual(r_unv["decision"], "deny")
        self.assertEqual(r_unv["tier"], "unverified_intent")

    def test_codex_intent_rejects_exec_and_subagent_sources(self):
        from agent_signet.codex_intent import codex_registration

        session = "01a26bc3-a7ee-7161-967c-574b4b820e99"
        turn = "turn-1"
        item = "ctc_1"
        meta = {
            "sessionId": session,
            "threadId": session,
            "itemId": item,
            "callId": "exec-1",
            "x-codex-turn-metadata": {
                "session_id": session,
                "thread_id": session,
                "turn_id": turn,
                "thread_source": "user",
            },
        }
        for src, expected_ok in (("cli", True), ("vscode", True), ("exec", False), ({"subAgent": "threadSpawn"}, False)):
            codex_home = self.root / f"codex-{str(src).replace('{', '').replace('}', '').replace(':', '')}"
            path = codex_home / "sessions" / "2026" / "12" / "12" / f"rollout-test-{session}.jsonl"
            path.parent.mkdir(parents=True, exist_ok=True)
            events = [
                ("session_meta", {"id": session, "thread_source": "user", "source": src}),
                ("event_msg", {"type": "task_started", "turn_id": turn}),
                ("turn_context", {"turn_id": turn}),
                (
                    "event_msg",
                    {
                        "type": "item_completed",
                        "thread_id": session,
                        "turn_id": turn,
                        "item": {"type": "UserMessage", "content": [{"type": "text", "text": INTENT}]},
                    },
                ),
                ("response_item", {"type": "custom_tool_call", "id": item, "call_id": "outer", "name": "exec", "input": "x"}),
            ]
            path.write_text("".join(json.dumps({"type": k, "payload": v}) + "\n" for k, v in events))
            with patch.dict(os.environ, CODEX_HOME=str(codex_home), SIGNET_ALLOW_CODEX_EXEC="0"):
                reg = codex_registration(meta, CODE)
            if expected_ok:
                self.assertIsNotNone(reg, f"Expected source={src} to be accepted")
            else:
                self.assertIsNone(reg, f"Expected source={src} to be rejected")

    def test_antigravity_pretool_overwrite_mints_single_use_ticket(self):
        transcript = self.root / "transcript_full.jsonl"
        transcript.write_text(
            json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": INTENT}) + "\n",
            encoding="utf-8",
        )
        env = {k: v for k, v in os.environ.items() if not k.startswith(("SIGNET_", "AGENT_HUB_"))}
        env.update(
            SIGNET_URL=self.url,
            SIGNET_TOKEN=self.token,
            SIGNET_HOST_KEY_FILE=str(self.key),
            SIGNET_SERVER="agent-signet",
            SIGNET_HARNESS="antigravity",
            HOME=str(self.root),
        )
        # 1. Eager tool invocation -> top-level overwrite._signet_ticket
        req_eager = {
            "hookEventName": "PreToolUse",
            "conversationId": "agy-conv-1",
            "transcriptPath": str(transcript),
            "toolCall": {"id": "tc_1", "name": "mcp_agent-signet_signet_execute", "args": {"code": CODE}},
        }
        res_eager = subprocess.run(
            [sys.executable, str(ROOT / "adapters" / "pretool_hook.py")],
            input=json.dumps(req_eager) + "\n",
            text=True,
            capture_output=True,
            check=True,
            env=env,
        )
        out_eager = json.loads(res_eager.stdout)
        self.assertEqual(out_eager["decision"], "auto_approve")
        ticket = out_eager["overwrite"]["_signet_ticket"]
        self.assertEqual(len(ticket), 64)
        self.assertEqual(self.ctx.exec_contexts.get("demo", execution_key(CODE, ticket)), [INTENT])

        # 2. Lazy call_mcp_tool invocation -> overwrite.Arguments._signet_ticket
        req_lazy = {
            "hookEventName": "PreToolUse",
            "conversationId": "agy-conv-1",
            "transcriptPath": str(transcript),
            "toolCall": {
                "id": "tc_2",
                "name": "call_mcp_tool",
                "args": {"ServerName": "agent-signet", "ToolName": "signet_execute", "Arguments": {"code": CODE}},
            },
        }
        res_lazy = subprocess.run(
            [sys.executable, str(ROOT / "adapters" / "pretool_hook.py")],
            input=json.dumps(req_lazy) + "\n",
            text=True,
            capture_output=True,
            check=True,
            env=env,
        )
        out_lazy = json.loads(res_lazy.stdout)
        self.assertEqual(out_lazy["decision"], "auto_approve")
        ticket2 = out_lazy["overwrite"]["Arguments"]["_signet_ticket"]
        self.assertNotEqual(ticket, ticket2)
        self.assertEqual(self.ctx.exec_contexts.get("demo", execution_key(CODE, ticket2)), [INTENT])

    def test_intent_hook_captures_codex_and_antigravity_prompts_and_stop(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith(("SIGNET_", "AGENT_HUB_"))}
        env.update(
            SIGNET_URL=self.url,
            SIGNET_TOKEN=self.token,
            SIGNET_HOST_KEY_FILE=str(self.key),
            HOME=str(self.root),
        )
        # Codex UserPromptSubmit
        p_submit = {
            "hook_event_name": "UserPromptSubmit",
            "session_id": "codex-s1",
            "turn_id": "t1",
            "prompt": INTENT,
        }
        r = subprocess.run(
            [sys.executable, str(ROOT / "adapters" / "intent_hook.py")],
            input=json.dumps(p_submit) + "\n",
            text=True,
            capture_output=True,
            check=True,
            env={**env, "SIGNET_HARNESS": "codex"},
        )
        self.assertEqual(json.loads(r.stdout), {})
        ctx_snap = self.ctx.ledger.get_session_context("demo", "codex-s1", require_open_turn=True)
        self.assertIsNotNone(ctx_snap)
        self.assertEqual(ctx_snap["user_messages"], [INTENT])

        # Stop closes the turn
        r_stop = subprocess.run(
            [sys.executable, str(ROOT / "adapters" / "intent_hook.py")],
            input=json.dumps({"hook_event_name": "Stop", "session_id": "codex-s1", "turn_id": "t1"}) + "\n",
            text=True,
            capture_output=True,
            check=True,
            env={**env, "SIGNET_HARNESS": "codex"},
        )
        self.assertEqual(json.loads(r_stop.stdout), {})
        self.assertIsNone(self.ctx.ledger.get_session_context("demo", "codex-s1", require_open_turn=True))

        # TurnEnd via generic `event` field also closes turns, and unknown dict sources are rejected
        p_submit2 = {
            "hook_event_name": "UserPromptSubmit",
            "session_id": "codex-s2",
            "turn_id": "t2",
            "prompt": INTENT,
        }
        subprocess.run(
            [sys.executable, str(ROOT / "adapters" / "intent_hook.py")],
            input=json.dumps(p_submit2) + "\n",
            text=True,
            capture_output=True,
            check=True,
            env={**env, "SIGNET_HARNESS": "codex"},
        )
        self.assertIsNotNone(self.ctx.ledger.get_session_context("demo", "codex-s2", require_open_turn=True))
        subprocess.run(
            [sys.executable, str(ROOT / "adapters" / "intent_hook.py")],
            input=json.dumps({"event": "turn_end", "session_id": "codex-s2", "turn_id": "t2"}) + "\n",
            text=True,
            capture_output=True,
            check=True,
            env={**env, "SIGNET_HARNESS": "codex"},
        )
        self.assertIsNone(self.ctx.ledger.get_session_context("demo", "codex-s2", require_open_turn=True))

        # Unknown tagged dict source in Codex session_meta fails closed
        bad_rollout = self.root / "bad_dict_source.jsonl"
        bad_rollout.write_text(
            json.dumps({"type": "session_meta", "payload": {"id": "codex-s3", "thread_source": "user", "source": {"automated": True}}}) + "\n",
            encoding="utf-8",
        )
        subprocess.run(
            [sys.executable, str(ROOT / "adapters" / "intent_hook.py")],
            input=json.dumps(
                {
                    "hook_event_name": "UserPromptSubmit",
                    "session_id": "codex-s3",
                    "turn_id": "t3",
                    "transcript_path": str(bad_rollout),
                    "prompt": INTENT,
                }
            )
            + "\n",
            text=True,
            capture_output=True,
            check=True,
            env={**env, "SIGNET_HARNESS": "codex"},
        )
        self.assertIsNone(self.ctx.ledger.get_session_context("demo", "codex-s3", require_open_turn=False))

    def test_host_key_pairing_claim_double_lock_single_use_and_cli_connect(self):
        import io
        from contextlib import redirect_stdout
        from agent_signet.cli import main as cli_main

        # Create a second agent ("other") to test cross-agent claim rejection
        _, other_token = self.ctx.store.create_agent("other", "Other Agent", [], assurance_tier="standard")

        # 1. Admin creates a 48h pairing code for "demo"
        req_pair = urllib.request.Request(
            self.url + "/admin/api/agents/demo/pair-host-key",
            data=json.dumps({"ttl_seconds": 172800}).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.ctx.admin_token}"},
            method="POST",
        )
        with urllib.request.urlopen(req_pair, timeout=5) as resp:
            pair_body = json.loads(resp.read().decode("utf-8"))
        claim = pair_body["claim"]
        code = claim["code"]
        self.assertTrue(code.startswith("sgp_"))
        self.assertEqual(claim["ttl_seconds"], 172800)

        # 2. Wrong agent token cannot claim "demo"'s code (and does NOT consume it)
        req_wrong = urllib.request.Request(
            self.url + "/v1/host-key/claim",
            data=json.dumps({"code": code}).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {other_token}"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx_err:
            urllib.request.urlopen(req_wrong, timeout=5)
        self.assertEqual(ctx_err.exception.code, 403)

        # 3. Valid agent claims via CLI `claim-host-key --connect`, saving key (0600) & wiring hooks
        fake_home = self.root / "claim_home"
        (fake_home / ".codex").mkdir(parents=True)
        (fake_home / ".codex" / "config.toml").write_text(
            '[mcp_servers.agent-signet]\ncommand = "python3"\n\n[mcp_servers.agent-signet.env]\nSIGNET_URL = "http://127.0.0.1:8787"\n',
            encoding="utf-8",
        )
        tok_file = self.root / "demo.token"
        tok_file.write_text(self.token + "\n", encoding="utf-8")
        expected_hex = self.ctx.store.host_key_for_agent("demo").hex()

        buf = io.StringIO()
        with patch.object(Path, "home", return_value=fake_home), redirect_stdout(buf):
            rc = cli_main(
                [
                    "claim-host-key",
                    "--code",
                    code,
                    "--hub-url",
                    self.url,
                    "--token-file",
                    str(tok_file),
                    "--connect",
                    "--harness",
                    "codex",
                ]
            )
        self.assertEqual(rc, 0)
        stdout_text = buf.getvalue()
        # Raw host key must NEVER be echoed to stdout
        self.assertNotIn(expected_hex, stdout_text)

        saved_key = fake_home / ".agent-signet" / "host-keys" / "demo.key"
        self.assertTrue(saved_key.is_file())
        self.assertEqual(saved_key.read_text("ascii").strip(), expected_hex)
        if os.name != "nt":
            self.assertEqual(saved_key.stat().st_mode & 0o777, 0o600)

        codex_hooks = json.loads((fake_home / ".codex" / "hooks.json").read_text("utf-8"))["hooks"]
        self.assertIn("UserPromptSubmit", codex_hooks)
        self.assertIn(str(saved_key), codex_hooks["PreToolUse"][0]["hooks"][0]["command"])

        # 4. Replay of the same code fails with 403
        req_replay = urllib.request.Request(
            self.url + "/v1/host-key/claim",
            data=json.dumps({"code": code}).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.token}"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx_rep:
            urllib.request.urlopen(req_replay, timeout=5)
        self.assertEqual(ctx_rep.exception.code, 403)

    def test_x1_001_close_turn_invalidates_turn_context_and_blocks_closed_ledger_rehydration(self):
        conv_id = "acp-sess-x1-001"

        # Turn 1 (verified human): appends to ledger AND registers turn:<conv_id> context (600s TTL)
        st_app, r_app = self._signed_post(
            "/v1/intent/append",
            {"session_id": conv_id, "turn_id": "t1", "text": INTENT, "source": "acp", "harness": "hermes"},
        )
        self.assertEqual(st_app, 200)
        self.assertEqual(r_app["seq"], 1)

        st_reg, r_reg = self._signed_post(
            "/v1/evaluate",
            {
                "tool_name": "mcp__agent-signet__signet_execute",
                "tool_args": {"code": ""},
                "execution_id": f"turn:{conv_id}",
                "conversation_id": conv_id,
                "user_messages": [INTENT],
                "ttl_seconds": 600,
            },
        )
        self.assertEqual(st_reg, 200)
        self.assertEqual(r_reg["decision"], "allow")
        self.assertEqual(self.ctx.exec_contexts.get("demo", f"turn:{conv_id}"), [INTENT])

        # While Turn 1 is open, nested write with unregistered code hash succeeds via turn:<conv_id>/ledger
        st_open, r_open = self._signed_post(
            "/v1/evaluate",
            {"tool_name": TOOL, "tool_args": ARGS, "execution_id": "code-hash-open", "conversation_id": conv_id},
        )
        self.assertEqual(st_open, 200)
        self.assertEqual(r_open["decision"], "allow")

        # Turn 1 ends -> /v1/intent/close-turn closes ledger AND clears turn:<conv_id> from ExecutionContextStore
        st_close, r_close = self._signed_post(
            "/v1/intent/close-turn",
            {"session_id": conv_id, "turn_id": "t1"},
        )
        self.assertEqual(st_close, 200)
        self.assertTrue(r_close["closed"])
        self.assertTrue(r_close["cleared_turn_context"])
        self.assertEqual(self.ctx.exec_contexts.get("demo", f"turn:{conv_id}"), [])
        self.assertFalse(self.ctx.ledger.has_open_turn("demo", conv_id))

        # Turn 2 (non-human / unhydrated ACP turn reusing same session_id):
        # Neither turn:<conv_id> nor the 12h closed ledger may authorize writes!
        with patch.object(self.ctx.judge, "evaluate", side_effect=AssertionError("closed turn must not reach judge")):
            st_nonhuman, r_nonhuman = self._signed_post(
                "/v1/evaluate",
                {"tool_name": TOOL, "tool_args": ARGS, "execution_id": "code-hash-turn2", "conversation_id": conv_id},
            )
            self.assertEqual(st_nonhuman, 200)
            self.assertEqual(r_nonhuman["decision"], "deny")
            self.assertEqual(r_nonhuman["tier"], "unverified_intent")
            self.assertIn("closed", r_nonhuman["reason"].lower())

            # Replaying Turn 1's exact messages after close-turn with no new prompt also denies
            st_replay, r_replay = self._signed_post(
                "/v1/evaluate",
                {"tool_name": TOOL, "tool_args": ARGS, "conversation_id": conv_id, "user_messages": [INTENT]},
            )
            self.assertEqual(st_replay, 200)
            self.assertEqual(r_replay["decision"], "deny")
            self.assertEqual(r_replay["tier"], "unverified_intent")
            self.assertIn("closed", r_replay["reason"].lower())

            # signet_execute with empty user_messages must NOT rehydrate closed ledger prompts
            st_reg2, _ = self._signed_post(
                "/v1/evaluate",
                {
                    "tool_name": "mcp__agent-signet__signet_execute",
                    "tool_args": {"code": CODE},
                    "execution_id": f"turn:{conv_id}",
                    "conversation_id": conv_id,
                    "user_messages": [],
                },
            )
            self.assertEqual(st_reg2, 200)
            self.assertEqual(self.ctx.exec_contexts.get("demo", f"turn:{conv_id}"), [])

        # Turn 2 genuine human prompt re-opens the ledger cleanly
        st_reopen, r_reopen = self._signed_post(
            "/v1/intent/append",
            {"session_id": conv_id, "turn_id": "t2", "text": "Yes, send it now.", "source": "acp", "harness": "hermes"},
        )
        self.assertEqual(st_reopen, 200)
        self.assertEqual(r_reopen["appended"], 1)
        self._signed_post(
            "/v1/evaluate",
            {
                "tool_name": "mcp__agent-signet__signet_execute",
                "tool_args": {"code": ""},
                "execution_id": f"turn:{conv_id}",
                "conversation_id": conv_id,
                "user_messages": [INTENT, "Yes, send it now."],
            },
        )
        # Delayed close-turn for stale turn_id="t1" must NOT close active t2 or wipe turn:<conv_id>
        st_stale, r_stale = self._signed_post(
            "/v1/intent/close-turn",
            {"session_id": conv_id, "turn_id": "t1"},
        )
        self.assertEqual(st_stale, 200)
        self.assertFalse(r_stale["closed"])
        self.assertFalse(r_stale["cleared_turn_context"])
        self.assertTrue(self.ctx.ledger.has_open_turn("demo", conv_id))
        self.assertEqual(self.ctx.exec_contexts.get("demo", f"turn:{conv_id}"), [INTENT, "Yes, send it now."])

        st_t2, r_t2 = self._signed_post(
            "/v1/evaluate",
            {"tool_name": TOOL, "tool_args": ARGS, "execution_id": "code-hash-t2-ok", "conversation_id": conv_id},
        )
        self.assertEqual(st_t2, 200)
        self.assertEqual(r_t2["decision"], "allow")

        # Explicit require_open_turn / turn_open_required blocks after closing t2 even with extending prompt
        self._signed_post("/v1/intent/close-turn", {"session_id": conv_id, "turn_id": "t2"})
        st_req_open, r_req_open = self._signed_post(
            "/v1/evaluate",
            {
                "tool_name": TOOL,
                "tool_args": ARGS,
                "conversation_id": conv_id,
                "user_messages": [INTENT, "Yes, send it now.", "Another prompt"],
                "require_open_turn": True,
            },
        )
        self.assertEqual(st_req_open, 200)
        self.assertEqual(r_req_open["decision"], "deny")
        self.assertIn("closed", r_req_open["reason"].lower())

    def test_x1_001_close_turn_clears_turn_only_exec_context_without_ledger(self):
        conv_id = "turn-only-sess"
        self._signed_post(
            "/v1/evaluate",
            {
                "tool_name": "mcp__agent-signet__signet_execute",
                "tool_args": {"code": ""},
                "execution_id": f"turn:{conv_id}",
                "conversation_id": conv_id,
                "user_messages": [INTENT],
                "ttl_seconds": 600,
            },
        )
        self.assertEqual(self.ctx.exec_contexts.get("demo", f"turn:{conv_id}"), [INTENT])

        st_close, r_close = self._signed_post("/v1/intent/close-turn", {"session_id": conv_id})
        self.assertEqual(st_close, 200)
        self.assertTrue(r_close["closed"])
        self.assertTrue(r_close["cleared_turn_context"])
        self.assertEqual(self.ctx.exec_contexts.get("demo", f"turn:{conv_id}"), [])

        st_after, r_after = self._signed_post(
            "/v1/evaluate",
            {"tool_name": TOOL, "tool_args": ARGS, "execution_id": "after-close-hash", "conversation_id": conv_id},
        )
        self.assertEqual(st_after, 200)
        self.assertEqual(r_after["decision"], "deny")
        self.assertEqual(r_after["tier"], "unverified_intent")

    def test_x1_009_short_affirmative_midturn_steers_appended_and_preserve_proposal_and_media(self):
        from agent_signet.ledger import compute_snapshot_alignment

        # 1. Direct alignment unit checks: repeated short affirmatives are NOT dropped
        self.assertEqual(compute_snapshot_alignment(("ok", "send email"), ["ok"]), ({}, [(0, "ok")]))
        self.assertEqual(compute_snapshot_alignment(("send email", "yes"), ["yes"]), ({}, [(0, "yes")]))
        self.assertEqual(compute_snapshot_alignment(("do it", "draft"), ["do it"]), ({}, [(0, "do it")]))
        self.assertEqual(compute_snapshot_alignment(("yes",), ["Yes!"]), ({}, [(0, "Yes!")]))

        # Omitted-suffix replays of substantive prompts or multi-turn prefixes remain blocked
        self.assertEqual(compute_snapshot_alignment((INTENT, "Actually stop, do NOT send"), [INTENT]), ({0: 0}, []))
        self.assertEqual(compute_snapshot_alignment(("ok", INTENT, "Actually stop"), ["ok", INTENT]), ({0: 0, 1: 1}, []))

        # 2. End-to-end Hub ledger + turn:<conv_id> steer preserving proposal & media
        conv_id = "steer-sess-x1-009"
        img = {"mime_type": "image/png", "data": "ZmFrZS1wbmctZGF0YQ=="}
        proposal = "Confirm sending email to alex@example.com with subject 'Hi'?"
        st1, r1 = self._signed_post(
            "/v1/intent/append",
            {"session_id": conv_id, "turn_id": "t1", "prompts": ["ok", INTENT], "source": "acp", "harness": "hermes"},
        )
        self.assertEqual(st1, 200)
        self.assertEqual(r1["appended"], 2)

        st_reg, _ = self._signed_post(
            "/v1/evaluate",
            {
                "tool_name": "mcp__agent-signet__signet_execute",
                "tool_args": {"code": ""},
                "execution_id": f"turn:{conv_id}",
                "conversation_id": conv_id,
                "user_messages": ["ok", INTENT],
                "user_images": [img],
                "preceding_assistant_proposal": proposal,
                "trusted_user_rules": ["Always confirm recipient before sending."],
                "ttl_seconds": 600,
            },
        )
        self.assertEqual(st_reg, 200)

        # Mid-turn steer arrives as prompts=["ok"] (matching existing[0]) and updates turn:<conv_id> with empty proposal/media
        st_steer, r_steer = self._signed_post(
            "/v1/intent/append",
            {"session_id": conv_id, "prompts": ["ok"], "source": "acp", "harness": "hermes"},
        )
        self.assertEqual(st_steer, 200)
        self.assertEqual(r_steer["appended"], 1)
        snap = self.ctx.ledger.get_session_context("demo", conv_id, require_open_turn=True)
        self.assertIsNotNone(snap)
        assert snap is not None
        self.assertEqual(snap["user_messages"], ["ok", INTENT, "ok"])

        st_reg_steer, _ = self._signed_post(
            "/v1/evaluate",
            {
                "tool_name": "mcp__agent-signet__signet_execute",
                "tool_args": {"code": ""},
                "execution_id": f"turn:{conv_id}",
                "conversation_id": conv_id,
                "user_messages": ["ok"],
                "preceding_assistant_proposal": "",
                "ttl_seconds": 600,
            },
        )
        self.assertEqual(st_reg_steer, 200)
        ctx_after = self.ctx.exec_contexts.get_context("demo", f"turn:{conv_id}")
        self.assertEqual(ctx_after["user_messages"], ["ok", INTENT, "ok"])
        self.assertEqual(ctx_after["preceding_assistant_proposal"], proposal)
        self.assertEqual(ctx_after["user_images"], [img])
        self.assertEqual(ctx_after["trusted_user_rules"], ["Always confirm recipient before sending."])

        # Explicit snapshot=False / append_mode="incremental" appends even repeated non-short text
        st_inc, r_inc = self._signed_post(
            "/v1/intent/append",
            {"session_id": conv_id, "prompts": [INTENT], "snapshot": False, "source": "acp"},
        )
        self.assertEqual(st_inc, 200)
        self.assertEqual(r_inc["appended"], 1)


if __name__ == "__main__":
    unittest.main()
