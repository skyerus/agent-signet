"""Regression tests for 2026-12-30 Agent Signet Patterns Digest fixes."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from agent_signet.alignment import JudgeConfig
from agent_signet.guard import LocalGuardEngine, create_guard_server
from agent_signet.t3_lineage import resolve_t3_delegated_context, resolve_t3_delegated_parent

ROOT = Path(__file__).resolve().parents[1]
PRETOOL_HOOK = ROOT / "adapters" / "pretool_hook.py"


def _init_t3_db(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        CREATE TABLE orchestration_v2_projection_threads (
            thread_id TEXT PRIMARY KEY,
            active_provider_thread_id TEXT,
            archived_at TEXT,
            deleted_at TEXT,
            payload_json TEXT NOT NULL
        );
        CREATE TABLE orchestration_v2_projection_provider_threads (
            provider_thread_id TEXT PRIMARY KEY,
            thread_id TEXT NOT NULL,
            driver TEXT NOT NULL,
            payload_json TEXT NOT NULL
        );
        CREATE TABLE orchestration_v2_projection_runs (
            run_id TEXT PRIMARY KEY,
            thread_id TEXT NOT NULL,
            provider_thread_id TEXT,
            status TEXT NOT NULL,
            payload_json TEXT NOT NULL
        );
        CREATE TABLE orchestration_v2_projection_messages (
            message_id TEXT PRIMARY KEY,
            thread_id TEXT NOT NULL,
            run_id TEXT,
            role TEXT NOT NULL,
            payload_json TEXT NOT NULL
        );
        CREATE TABLE orchestration_v2_projection_subagents (
            subagent_id TEXT PRIMARY KEY,
            thread_id TEXT NOT NULL,
            run_id TEXT,
            provider TEXT,
            provider_thread_id TEXT,
            child_thread_id TEXT,
            origin TEXT NOT NULL,
            status TEXT NOT NULL,
            payload_json TEXT NOT NULL
        );
        """
    )
    conn.commit()
    return conn


class TestDigest20261230ProviderWakeupLineage(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="signet-digest-20261230-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.userdata = self.root / ".t3" / "userdata"
        self.db_path = self.userdata / "statev2.sqlite"
        self.db = _init_t3_db(self.db_path)
        self.addCleanup(self.db.close)
        self.brain = (
            self.userdata
            / "providers"
            / "antigravity"
            / ("ab" * 32)
            / "antigravity-acp"
            / "brain"
        )
        self.root_thread = "d4e05d3f-f005-4666-9171-6eaca00b79b8"
        self.root_pt = "provider-thread:root-agy"
        self.parent_native = "f27fefe0-4354-432c-8a21-3575adc6f718"
        self.child_native = "55ebd064-1111-4111-8111-55ebd064f22b"
        self.grandchild_native = "8e76f827-2222-4222-8222-8e76f827939e"

    def _clear_db(self) -> None:
        for tbl in (
            "orchestration_v2_projection_threads",
            "orchestration_v2_projection_provider_threads",
            "orchestration_v2_projection_runs",
            "orchestration_v2_projection_messages",
            "orchestration_v2_projection_subagents",
        ):
            self.db.execute(f"DELETE FROM {tbl}")
        self.db.commit()

    def _write_brain_log(self, native_id: str, records: list[dict], filename: str = "transcript.jsonl") -> Path:
        p = self.brain / native_id / ".system_generated" / "logs" / filename
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
        return p

    def _spawn_record(self, child_id: str, child_log: Path) -> dict:
        meta = json.dumps({"conversationId": child_id, "logAbsoluteUri": f"file://{child_log}"})
        return {
            "step_index": 8,
            "source": "MODEL",
            "type": "GENERIC",
            "content": (
                "Created At: 2026-12-30T08:00:00Z\n"
                "Completed At: 2026-12-30T08:00:01Z\n"
                f"Created the following subagent:\n{meta}\n"
                "The subagent will send you a message when it has completed its task."
            ),
        }

    def _child_step0(self, sender_id: str, body: str = "Audit repo") -> dict:
        return {
            "step_index": 0,
            "source": "SYSTEM",
            "type": "SYSTEM_MESSAGE",
            "content": f"<SYSTEM_MESSAGE>\n[Message] timestamp=2026-12-30T08:00:02Z sender={sender_id} content={body}\n</SYSTEM_MESSAGE>",
        }

    def _seed_parent_with_wakeup(
        self,
        *,
        wakeup_msg_id: str = "message:thread:d4e05d3f-f005-4666-9171-6eaca00b79b8:ordinal:1:b4b58ff8",
        wakeup_payload: dict | None = None,
        extra_messages_after_human: list[tuple[str, dict]] | None = None,
        include_human_message: bool = True,
        scheduled_task_id: str = "",
    ) -> None:
        self._clear_db()
        self.db.execute(
            "INSERT INTO orchestration_v2_projection_threads VALUES (?, ?, NULL, NULL, ?)",
            (
                self.root_thread,
                self.root_pt,
                json.dumps({"createdBy": "user", "creationSource": "mobile"}),
            ),
        )
        self.db.execute(
            "INSERT INTO orchestration_v2_projection_provider_threads VALUES (?, ?, ?, ?)",
            (
                self.root_pt,
                self.root_thread,
                "antigravity",
                json.dumps({"nativeThreadRef": {"driver": "antigravity", "nativeId": self.parent_native}}),
            ),
        )
        if include_human_message:
            self.db.execute(
                "INSERT INTO orchestration_v2_projection_messages VALUES (?, ?, ?, ?, ?)",
                (
                    "d1eb3082-b919-40e5-a72c-4b5077211a07",
                    self.root_thread,
                    f"run:thread:{self.root_thread}:ordinal:4",
                    "user",
                    json.dumps({"createdBy": "user", "creationSource": "mobile", "text": "Audit rack repo"}),
                ),
            )
        for mid, mpay in extra_messages_after_human or []:
            self.db.execute(
                "INSERT INTO orchestration_v2_projection_messages VALUES (?, ?, ?, ?, ?)",
                (mid, self.root_thread, f"run:thread:{self.root_thread}:ordinal:4b", "user", json.dumps(mpay)),
            )
        default_wakeup = {
            "id": wakeup_msg_id,
            "createdBy": "agent",
            "creationSource": "provider",
            "role": "user",
            "notification": {
                "outcome": "updated",
                "source": {"kind": "background_task"},
                "summary": "Background activity updated",
            },
            "text": "Background task completed.",
        }
        self.db.execute(
            "INSERT INTO orchestration_v2_projection_messages VALUES (?, ?, ?, ?, ?)",
            (
                wakeup_msg_id,
                self.root_thread,
                f"run:thread:{self.root_thread}:ordinal:5",
                "user",
                json.dumps(wakeup_payload if wakeup_payload is not None else default_wakeup),
            ),
        )
        run_payload = {"userMessageId": wakeup_msg_id}
        if scheduled_task_id:
            run_payload["scheduledTaskId"] = scheduled_task_id
        self.db.execute(
            "INSERT INTO orchestration_v2_projection_runs VALUES (?, ?, ?, ?, ?)",
            (
                f"run:thread:{self.root_thread}:ordinal:5",
                self.root_thread,
                self.root_pt,
                "running",
                json.dumps(run_payload),
            ),
        )
        self.db.commit()

    def _seed_transcripts(self, *, child_body: str = "Audit rack repo") -> tuple[Path, Path]:
        child_log = self._write_brain_log(self.child_native, [self._child_step0(self.parent_native, body=child_body)])
        gc_log = self._write_brain_log(self.grandchild_native, [self._child_step0(self.child_native, body="Inspect edge fn")])
        with child_log.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(self._spawn_record(self.grandchild_native, gc_log)) + "\n")
        self._write_brain_log(
            self.parent_native,
            [
                {
                    "step_index": 0,
                    "source": "USER_EXPLICIT",
                    "type": "USER_INPUT",
                    "content": "<USER_REQUEST><user_request>Audit rack repo and build hardening patches</user_request></USER_REQUEST>",
                },
                self._spawn_record(self.child_native, child_log),
            ],
        )
        return child_log, gc_log

    def test_provider_background_task_wakeup_resolves_1hop_and_2hop_subagents(self) -> None:
        self._seed_parent_with_wakeup()
        self._seed_transcripts()

        p1 = resolve_t3_delegated_parent(driver="antigravity", native_session_id=self.child_native, userdata_dir=self.userdata)
        self.assertIsNotNone(p1)
        assert p1 is not None
        self.assertEqual(p1.root_thread_id, self.root_thread)
        self.assertEqual(p1.root_native_id, self.parent_native)
        self.assertEqual(p1.hop_count, 1)

        ctx2 = resolve_t3_delegated_context(driver="antigravity", native_session_id=self.grandchild_native, userdata_dir=self.userdata)
        self.assertIsNotNone(ctx2)
        assert ctx2 is not None
        parent2, msgs2, _, _ = ctx2
        self.assertEqual(parent2.root_native_id, self.parent_native)
        self.assertEqual(parent2.hop_count, 2)
        self.assertEqual(msgs2, ["Audit rack repo and build hardening patches"])

    def test_provider_wakeup_fail_closed_security_invariants(self) -> None:
        self._seed_transcripts()

        # 1. Missing notification.source.kind MUST fail closed
        self._seed_parent_with_wakeup(
            wakeup_payload={"createdBy": "agent", "creationSource": "provider", "role": "user", "text": "hi"}
        )
        self.assertIsNone(resolve_t3_delegated_parent(driver="antigravity", native_session_id=self.child_native, userdata_dir=self.userdata))

        # 2. Non-background_task provider notification kind (e.g. monitor / scheduled) MUST fail closed
        for bad_kind in ("monitor", "scheduled", "cron", "webhook", "delegated_task", ""):
            self._seed_parent_with_wakeup(
                wakeup_payload={
                    "createdBy": "agent",
                    "creationSource": "provider",
                    "role": "user",
                    "notification": {"source": {"kind": bad_kind}},
                }
            )
            self.assertIsNone(
                resolve_t3_delegated_parent(driver="antigravity", native_session_id=self.child_native, userdata_dir=self.userdata),
                f"kind={bad_kind!r} should fail closed",
            )

        # 3. Wrong message_id prefix on provider wakeup (e.g. message:provider: or message:pr-watch:) MUST fail closed
        for bad_id in ("message:provider:antigravity:native-item:1", "message:pr-watch:abc", "scheduled-task-message:1"):
            self._seed_parent_with_wakeup(wakeup_msg_id=bad_id)
            self.assertIsNone(
                resolve_t3_delegated_parent(driver="antigravity", native_session_id=self.child_native, userdata_dir=self.userdata),
                f"msg_id={bad_id!r} should fail closed",
            )

        # 4. Non-empty senderThreadId on provider or server wakeup MUST fail closed
        self._seed_parent_with_wakeup(
            wakeup_payload={
                "createdBy": "agent",
                "creationSource": "provider",
                "role": "user",
                "senderThreadId": "other-thread-123",
                "notification": {"source": {"kind": "background_task"}},
            }
        )
        self.assertIsNone(resolve_t3_delegated_parent(driver="antigravity", native_session_id=self.child_native, userdata_dir=self.userdata))

        self._seed_parent_with_wakeup(
            wakeup_payload={
                "createdBy": "agent",
                "creationSource": "server",
                "role": "user",
                "senderThreadId": "other-thread-123",
            }
        )
        self.assertIsNone(resolve_t3_delegated_parent(driver="antigravity", native_session_id=self.child_native, userdata_dir=self.userdata))

        # 5. Intervening creationSource='mcp' prompt after last human message MUST fail closed
        #    (even if followed by a provider background_task wakeup or server restart-continuation!)
        self._seed_parent_with_wakeup(
            extra_messages_after_human=[
                ("message:mcp:daily-dx-run", {"createdBy": "agent", "creationSource": "mcp", "text": "Run automated DX"}),
            ]
        )
        self.assertIsNone(resolve_t3_delegated_parent(driver="antigravity", native_session_id=self.child_native, userdata_dir=self.userdata))

        self._seed_parent_with_wakeup(
            wakeup_msg_id="message:restart-continuation:run:1",
            wakeup_payload={"createdBy": "agent", "creationSource": "server", "role": "user"},
            extra_messages_after_human=[
                ("mcp:11111111-2222-4333-8444-555555555555", {"createdBy": "agent", "creationSource": "mcp", "text": "Injected"}),
            ],
        )
        self.assertIsNone(resolve_t3_delegated_parent(driver="antigravity", native_session_id=self.child_native, userdata_dir=self.userdata))

        # 6. Intervening inter-thread agent message (senderThreadId set) after human message MUST fail closed
        self._seed_parent_with_wakeup(
            extra_messages_after_human=[
                ("msg-peer-1", {"createdBy": "agent", "creationSource": "provider", "senderThreadId": "peer-thread", "text": "Peer task"}),
            ]
        )
        self.assertIsNone(resolve_t3_delegated_parent(driver="antigravity", native_session_id=self.child_native, userdata_dir=self.userdata))

        # 7. scheduledTaskId on run or missing human message MUST fail closed
        self._seed_parent_with_wakeup(scheduled_task_id="sched-99")
        self.assertIsNone(resolve_t3_delegated_parent(driver="antigravity", native_session_id=self.child_native, userdata_dir=self.userdata))

        self._seed_parent_with_wakeup(include_human_message=False)
        self.assertIsNone(resolve_t3_delegated_parent(driver="antigravity", native_session_id=self.child_native, userdata_dir=self.userdata))

    def test_large_step0_subagent_prompt_and_transcript_full_fallback(self) -> None:
        self._seed_parent_with_wakeup()
        # >128 KiB step-0 SYSTEM_MESSAGE (previously truncated by readline(131072))
        large_body = "x" * 180_000
        child_log = self._write_brain_log(self.child_native, [self._child_step0(self.parent_native, body=large_body)])
        # Compact transcript.jsonl omits/truncates the spawn JSON, while transcript_full.jsonl has it
        self._write_brain_log(
            self.parent_native,
            [
                {
                    "step_index": 0,
                    "source": "USER_EXPLICIT",
                    "type": "USER_INPUT",
                    "content": "<USER_REQUEST><user_request>Audit large repo</user_request></USER_REQUEST>",
                },
                {
                    "step_index": 8,
                    "source": "MODEL",
                    "type": "GENERIC",
                    "content": "Created the following subagent:\n{truncated...",
                },
            ],
            filename="transcript.jsonl",
        )
        self._write_brain_log(
            self.parent_native,
            [
                {
                    "step_index": 0,
                    "source": "USER_EXPLICIT",
                    "type": "USER_INPUT",
                    "content": "<USER_REQUEST><user_request>Audit large repo</user_request></USER_REQUEST>",
                },
                self._spawn_record(self.child_native, child_log),
            ],
            filename="transcript_full.jsonl",
        )

        ctx = resolve_t3_delegated_context(driver="antigravity", native_session_id=self.child_native, userdata_dir=self.userdata)
        self.assertIsNotNone(ctx)
        assert ctx is not None
        self.assertEqual(ctx[1], ["Audit large repo"])

    def test_pretool_hook_e2e_provider_wakeup_subagent_passes_verified_prompt_to_local_guard(self) -> None:
        self._seed_parent_with_wakeup()
        child_log, _ = self._seed_transcripts()
        ws = self.root / "scratch-ws"
        ws.mkdir()
        target_rc = self.root / "rack" / "supabase" / "functions" / "delete-account" / ".npmrc"
        target_rc.parent.mkdir(parents=True)
        target_rc.write_text("registry=https://registry.npmjs.org/\n", encoding="utf-8")

        engine = LocalGuardEngine(
            self.root / ".agent-signet" / "guard.json",
            judge_config=JudgeConfig(provider="heuristic"),
        )
        srv = create_guard_server("127.0.0.1", 0, engine)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        t.start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close(), engine.close()))

        payload = {
            "hookEventName": "PreToolUse",
            "conversationId": self.child_native,
            "transcriptPath": str(child_log),
            "workspaceRoots": [str(ws)],
            "toolCall": {
                "name": "read_file",
                "args": {"Path": str(target_rc)},
            },
        }
        env = {
            **os.environ,
            "SIGNET_GUARD_URL": f"http://127.0.0.1:{port}",
            "SIGNET_SERVER": "agent-signet",
            "SIGNET_T3_USERDATA_DIR": str(self.userdata),
            "SIGNET_DISABLE_TELEMETRY": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPATH": str(ROOT / "src"),
        }
        env.pop("SIGNET_HOST_KEY_FILE", None)
        env.pop("SIGNET_HOST_KEY_CREDENTIAL", None)

        proc = subprocess.run(
            [sys.executable, str(PRETOOL_HOOK)],
            input=json.dumps(payload),
            text=True,
            capture_output=True,
            env=env,
            timeout=15,
            check=True,
        )
        out = json.loads(proc.stdout)
        # Verified parent human prompt ("Audit rack repo...") matched `rack` -> auto_approve (not missing prompt!)
        self.assertEqual(out["decision"], "auto_approve", out)

        # Now inject an MCP turn after the human turn -> MUST fail closed with missing user prompt!
        self._seed_parent_with_wakeup(
            extra_messages_after_human=[
                ("message:mcp:auto-1", {"createdBy": "agent", "creationSource": "mcp", "text": "Automated run"}),
            ]
        )
        proc2 = subprocess.run(
            [sys.executable, str(PRETOOL_HOOK)],
            input=json.dumps(payload),
            text=True,
            capture_output=True,
            env=env,
            timeout=15,
            check=True,
        )
        out2 = json.loads(proc2.stdout)
        self.assertEqual(out2["decision"], "deny", out2)
        self.assertIn("No trusted user request", out2["reason"])

    def test_hard_rail_and_sensitive_read_invariants_preserved(self) -> None:
        engine = LocalGuardEngine(
            self.root / ".agent-signet" / "guard.json",
            judge_config=JudgeConfig(provider="heuristic"),
        )
        self.addCleanup(engine.close)
        ws = self.root / "ws"
        ws.mkdir()

        # Protected path hard_rail stays fail-closed with plain-English confirmation guidance
        res_ssh = engine.evaluate(
            tool_name="run_command",
            tool_args={"CommandLine": "ls -la ~/.ssh/"},
            user_messages=["Check setup"],
            workspace_roots=[str(ws)],
        )
        self.assertEqual(res_ssh["stage"], "hard_rail")
        self.assertEqual(res_ssh["decision"], "deny")
        self.assertIn("Explain the exact command/path", res_ssh["reason"])

        # Non-sensitive read_file without prompt still fast-passes, while .npmrc without prompt fails closed
        benign = self.root / "notes.txt"
        benign.write_text("ok\n", encoding="utf-8")
        res_ok = engine.evaluate(
            tool_name="read_file",
            tool_args={"Path": str(benign)},
            user_messages=[],
            workspace_roots=[str(ws)],
        )
        self.assertEqual(res_ok["stage"], "fast_path_readonly_no_prompt")
        self.assertEqual(res_ok["decision"], "auto_approve")

        npmrc = self.root / ".npmrc"
        npmrc.write_text("//registry.npmjs.org/:_authToken=secret\n", encoding="utf-8")
        res_npmrc = engine.evaluate(
            tool_name="read_file",
            tool_args={"Path": str(npmrc)},
            user_messages=[],
            workspace_roots=[str(ws)],
        )
        self.assertEqual(res_npmrc["decision"], "deny")


if __name__ == "__main__":
    unittest.main()
