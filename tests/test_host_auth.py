"""Isolated Hub, actual stdio adapters, and a disposable in-memory demo mailbox."""

from __future__ import annotations

import concurrent.futures
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path
from unittest.mock import patch

from agent_signet.alignment import JudgeConfig
from agent_signet.host_auth import execution_key, host_headers
from agent_signet.server import SignetContext, create_server
from agent_signet.storage import SignetStore

ROOT = Path(__file__).resolve().parents[1]
PATH = "/v1/evaluate"
TOOL = "demo-mail__work__send_email"
INTENT = "Send an email to alex@example.com saying Friday works."
ARGS = {"to": "alex@example.com", "subject": "Hi", "body": "Friday works"}
CODE = "print(signet.call('demo-mail/work:send_email', to='alex@example.com', subject='Hi', body='Friday works'))"
WRITE = {"tool_name": TOOL, "tool_args": ARGS, "user_messages": [INTENT]}
REGISTER = {"tool_name": "signet_execute", "tool_args": {"code": CODE}, "user_messages": [INTENT]}


class TestHostAuth(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.ctx = SignetContext(self.root, judge_config=JudgeConfig(provider="heuristic"))
        self.addCleanup(self.ctx.close)
        self.ctx.store.upsert_upstream("demo-mail", "work", "builtin_demo", {})
        _, self.token = self.ctx.store.create_agent(
            "demo", "Demo", [{"integration": "demo-mail", "instance": "work"}]
        )
        self.server = create_server("127.0.0.1", 0, self.ctx)
        self.addCleanup(self.server.server_close)
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.key = self.root / "protected.key"
        self.key.write_text(self.ctx.store.host_key_for_agent("demo").hex(), encoding="ascii")
        env = patch.dict(os.environ, SIGNET_QUIET="1", SIGNET_HOST_KEY_FILE=str(self.key))
        env.start()
        self.addCleanup(env.stop)
        self.transcript = self.root / "session.jsonl"
        self.transcript.write_text(
            "\n".join(
                json.dumps(e)
                for e in [
                    {"type": "session_meta", "payload": {"id": "session"}},
                    {"type": "turn_context", "payload": {"turn_id": "turn"}},
                    {
                        "type": "response_item",
                        "payload": {
                            "type": "message",
                            "role": "user",
                            "content": [{"type": "input_text", "text": INTENT}],
                        },
                    },
                ]
            )
            + "\n",
            encoding="utf8",
        )

    def post(self, payload, proof=None, path=PATH, token=None):
        headers = {"Authorization": "Bearer " + (token or self.token), **(proof or {})}
        req = urllib.request.Request(self.url + path, json.dumps(payload).encode(), headers)
        with urllib.request.urlopen(req, timeout=3) as res:
            return json.load(res)

    def adapter(self, name, request, trusted=True):
        env = {k: v for k, v in os.environ.items() if not k.startswith(("SIGNET_", "AGENT_HUB_"))}
        env.update(
            SIGNET_URL=self.url,
            SIGNET_TOKEN=self.token,
            SIGNET_HARNESS="codex",
            SIGNET_SERVER="agent-signet",
            SIGNET_USER_PROMPT=INTENT,
            HOME=str(self.root),
        )
        if trusted:
            env["SIGNET_HOST_KEY_FILE"] = str(self.key)
        result = subprocess.run(
            [sys.executable, str(ROOT / "adapters" / name)],
            input=json.dumps(request) + "\n",
            text=True,
            capture_output=True,
            timeout=10,
            check=True,
            env=env,
        )
        return json.loads(result.stdout)

    def hook(self, trusted=True, **changes):
        request = dict(
            hook_event_name="PreToolUse",
            session_id="session",
            turn_id="turn",
            tool_use_id="call",
            transcript_path=str(self.transcript),
            tool_name="mcp__agent_signet__signet_execute",
            tool_input={"code": CODE},
        )
        return self.adapter("pretool_hook.py", {**request, **changes}, trusted)["hookSpecificOutput"]

    def bridge(self, args, trusted=True):
        return self.adapter(
            "codemode_bridge.py",
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "signet_execute", "arguments": args},
            },
            trusted,
        )["result"]

    def test_manual_hook_with_true_transcript_has_no_authority(self):
        out = self.hook(trusted=False)
        self.assertNotIn("updatedInput", out)
        self.assertIn("No host context", out["permissionDecisionReason"])
        self.assertTrue(self.bridge({"code": CODE}, trusted=False)["isError"])
        self.assertTrue(self.bridge({"code": CODE})["isError"])
        read = self.bridge({"code": "print(signet.call('demo-mail/work:list_messages'))"}, trusted=False)
        self.assertFalse(read.get("isError"), read)
        self.assertIn("messages", read["content"][0]["text"])

    def test_unsigned_context_never_reaches_judge_or_lease(self):
        with patch.object(self.ctx.judge, "evaluate", side_effect=AssertionError("unexpected judgment")):
            for p in [
                REGISTER,
                dict(REGISTER, execution_id="turn:test", conversation_id="test"),
                dict(
                    WRITE,
                    trusted_user_rules=[INTENT],
                    preceding_assistant_proposal=INTENT,
                    escalation_mode="harness_ask",
                    user_messages=["yes"],
                ),
            ]:
                result = self.post(p)
                self.assertEqual((result["decision"], result["tier"]), ("deny", "unverified_intent"))
            self.assertFalse(self.ctx.exec_contexts.get("demo", "turn:test"))
        res = self.post(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": TOOL, "arguments": ARGS}},
            path="/mcp",
        )
        self.assertTrue(res["result"]["isError"])
        self.assertIn("Lease Required", res["result"]["content"][0]["text"])

    def test_codex_handoff_is_bound_to_one_run_and_exact_code(self):
        first = self.hook()["updatedInput"]
        second = self.hook(tool_name="mcp__agent-signet__signet_execute", tool_use_id="other")["updatedInput"]
        self.assertNotEqual(first, second)
        key = execution_key(CODE, first["_signet_ticket"])
        self.assertEqual(self.ctx.exec_contexts.get("demo", key), [INTENT])
        self.assertEqual(self.post({"tool_name": TOOL, "tool_args": ARGS, "execution_id": key})["decision"], "deny")
        self.assertTrue(self.bridge(dict(first, code=CODE + "\n"))["isError"])
        self.assertTrue(self.bridge(first, trusted=False)["isError"])
        self.assertFalse(self.bridge(first).get("isError"))
        self.assertTrue(self.bridge(first)["isError"])
        self.assertFalse(self.bridge(second).get("isError"))

    def test_stale_session_wrong_turn_and_prompt_fallback_denied(self):
        for changes in [
            {"session_id": "wrong"},
            {"turn_id": "other"},
            {"tool_use_id": ""},
            {"hook_event_name": "PostToolUse"},
            {"transcript_path": ""},
        ]:
            self.assertEqual(self.hook(**changes)["permissionDecision"], "deny")
        with self.transcript.open("a") as f:
            f.write(
                json.dumps({"type": "event_msg", "payload": {"type": "task_complete", "turn_id": "turn"}}) + "\n"
            )
        self.assertEqual(self.hook(last_user_input=INTENT)["permissionDecision"], "deny")

    def test_proof_is_scoped_and_consumed_atomically(self):
        signed = host_headers(PATH, json.dumps(REGISTER).encode())
        _, other = self.ctx.store.create_agent("another", "Another", [])
        self.assertEqual(self.post(REGISTER, signed, token=other)["decision"], "deny")
        self.assertEqual(self.post(REGISTER, signed, path="/v1/browser/evaluate")["decision"], "deny")
        self.assertEqual(self.post(dict(REGISTER, conversation_id="other"), signed)["decision"], "deny")
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: self.post(REGISTER, signed)["decision"], range(4)))
        self.assertCountEqual(results, ["allow", "deny", "deny", "deny"])

    def test_expiry_and_token_rotation_invalidate_proofs(self):
        with patch("agent_signet.host_auth.time.time", return_value=1700000000):
            expired = host_headers(PATH, json.dumps(REGISTER).encode())
        self.assertEqual(self.post(REGISTER, expired)["decision"], "deny")
        _, new_token = self.ctx.store.rotate_agent_token("demo")
        signed = host_headers(PATH, json.dumps(REGISTER).encode())
        self.assertEqual(self.post(REGISTER, signed, token=new_token)["decision"], "deny")

    def test_consumed_proof_survives_storage_reopen(self):
        signed = host_headers(PATH, json.dumps(REGISTER).encode())
        self.assertEqual(self.post(REGISTER, signed)["decision"], "allow")
        _, stamp, nonce, _ = signed["X-Signet-Host"].split(":")
        reopened = SignetStore(self.root / "signet.db", self.ctx.secret_box)
        self.addCleanup(reopened.close)
        self.assertFalse(reopened.claim_host_nonce(nonce, int(stamp) + 60))

    def test_multiple_calls_in_one_script_share_a_run_but_not_the_next_run(self):
        code = CODE + "\n" + CODE
        request = self.hook(tool_input={"code": code})["updatedInput"]
        result = self.bridge(request)
        self.assertFalse(result.get("isError"), result)
        self.assertIn("sent_2", result["content"][0]["text"])
        self.assertTrue(self.bridge(request)["isError"])

    def test_unsigned_browser_observation_does_not_authorize_action(self):
        path = "/v1/browser/evaluate"
        observation = {"tool_name": "mcp__chrome_devtools__list_pages", "tool_args": {}}
        self.assertEqual(self.post(observation, path=path)["decision"], "allow")
        action = {
            "tool_name": "mcp__chrome_devtools__click",
            "tool_args": {"uid": "test"},
            "user_messages": ["Click test"],
        }
        self.assertEqual(self.post(action, path=path)["tier"], "unverified_intent")
        empty = dict(action, user_messages=[" ", None])
        proof = host_headers(path, json.dumps(empty).encode())
        self.assertEqual(self.post(empty, proof, path=path)["tier"], "unverified_intent")

    def test_no_turn_fallback_when_ticket_does_not_match(self):
        p = dict(REGISTER, execution_id="turn:abc", conversation_id="abc")
        self.assertEqual(self.post(p, host_headers(PATH, json.dumps(p).encode()))["decision"], "allow")
        nested = {
            "tool_name": TOOL,
            "tool_args": ARGS,
            "conversation_id": "abc",
            "execution_id": execution_key(CODE, "1" * 64),
        }
        self.assertEqual(self.post(nested, host_headers(PATH, json.dumps(nested).encode()))["decision"], "deny")

    def test_key_export_private_and_never_echoed(self):
        dest = self.root / "export.key"
        cmd = [
            sys.executable,
            "-m",
            "agent_signet",
            "--data-dir",
            str(self.root),
            "export-host-key",
            "--id",
            "demo",
            "--out",
            str(dest),
        ]
        res = subprocess.run(cmd, check=True, capture_output=True, text=True)
        self.assertEqual(dest.read_text().strip(), self.key.read_text())
        self.assertNotIn(self.key.read_text(), res.stdout + res.stderr)
        if os.name == "posix":
            self.assertEqual(dest.stat().st_mode & 0o777, 0o600)
        self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)
