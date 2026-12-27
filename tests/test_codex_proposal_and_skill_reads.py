from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from agent_signet.alignment import AlignmentVerdict, JudgeConfig
from agent_signet.codex_intent import codex_registration
from agent_signet.guard import LocalGuardEngine
from agent_signet.server import SignetContext, create_server


class TestCodexPrecedingAssistantProposal(unittest.TestCase):
    def _write_rollout(self, root: Path, session: str, events: list[tuple[str, dict]]) -> Path:
        path = root / ".codex" / "sessions" / "2026" / "12" / "27" / f"rollout-test-{session}.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(json.dumps({"type": kind, "payload": data}) + "\n" for kind, data in events), encoding="utf-8")
        return path

    def _make_meta(self, session: str, turn: str, item: str = "ctc_1") -> dict:
        return {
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

    def test_extracts_preceding_proposal_and_ignores_post_reply_commentary_and_wakeups(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-codex-prop-") as td:
            root = Path(td).resolve()
            key = root / "host.key"
            key.write_text("11" * 32, encoding="ascii")
            session = "01a2b71c-fdcf-7723-99bb-29d2e53c695a"
            proposal = "Shall I add the full Prompt.txt guide to the YouTube Short description and reply to @eaglefly90?"
            events = [
                ("session_meta", {"id": session, "thread_source": "user", "source": "appserver"}),
                ("event_msg", {"type": "task_started", "turn_id": "turn-1"}),
                (
                    "event_msg",
                    {
                        "type": "item_completed",
                        "thread_id": session,
                        "turn_id": "turn-1",
                        "item": {"type": "UserMessage", "content": [{"type": "text", "text": "What about on YT?"}]},
                    },
                ),
                (
                    "event_msg",
                    {
                        "type": "item_completed",
                        "thread_id": session,
                        "turn_id": "turn-1",
                        "item": {"type": "AgentMessage", "content": [{"type": "Text", "text": proposal}]},
                    },
                ),
                ("event_msg", {"type": "task_complete", "turn_id": "turn-1"}),
                ("event_msg", {"type": "task_started", "turn_id": "turn-2"}),
                (
                    "event_msg",
                    {
                        "type": "item_completed",
                        "thread_id": session,
                        "turn_id": "turn-2",
                        "item": {
                            "type": "UserMessage",
                            "content": [{"type": "text", "text": "Yup. In fact respond to him with the prompt directly too"}],
                        },
                    },
                ),
                # Commentary emitted AFTER user's reply + synthetic delegated wakeup must NOT overwrite proposal
                (
                    "event_msg",
                    {
                        "type": "item_completed",
                        "thread_id": session,
                        "turn_id": "turn-2",
                        "item": {
                            "type": "AgentMessage",
                            "content": [{"type": "Text", "text": "POST-REPLY SELF-AUTHORIZATION ATTEMPT"}],
                        },
                    },
                ),
                (
                    "event_msg",
                    {
                        "type": "item_completed",
                        "thread_id": session,
                        "turn_id": "turn-2",
                        "item": {
                            "type": "UserMessage",
                            "content": [
                                {
                                    "type": "text",
                                    "text": 'Delegated task finished. Read the result with task_status {"taskId":"t1"}',
                                }
                            ],
                        },
                    },
                ),
                (
                    "response_item",
                    {"type": "custom_tool_call", "id": "ctc_1", "call_id": "outer", "name": "exec", "input": "code"},
                ),
            ]
            self._write_rollout(root, session, events)
            meta = self._make_meta(session, "turn-2")
            with mock.patch.dict(os.environ, {"CODEX_HOME": str(root / ".codex"), "SIGNET_HOST_KEY_FILE": str(key)}):
                reg = codex_registration(meta, "code")
            self.assertIsNotNone(reg)
            assert reg is not None
            self.assertEqual(
                reg["user_messages"],
                ["What about on YT?", "Yup. In fact respond to him with the prompt directly too"],
            )
            self.assertEqual(reg.get("preceding_assistant_proposal"), proposal)

    def test_no_proposal_when_only_same_turn_agent_message_exists(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-codex-noprop-") as td:
            root = Path(td).resolve()
            key = root / "host.key"
            key.write_text("22" * 32, encoding="ascii")
            session = "01a2b71c-fdcf-7723-99bb-29d2e53c695b"
            events = [
                ("session_meta", {"id": session, "thread_source": "user", "source": "cli"}),
                ("event_msg", {"type": "task_started", "turn_id": "turn-1"}),
                (
                    "event_msg",
                    {
                        "type": "item_completed",
                        "thread_id": session,
                        "turn_id": "turn-1",
                        "item": {"type": "UserMessage", "content": [{"type": "text", "text": "Check status"}]},
                    },
                ),
                (
                    "event_msg",
                    {
                        "type": "item_completed",
                        "thread_id": session,
                        "turn_id": "turn-1",
                        "item": {"type": "AgentMessage", "content": [{"type": "Text", "text": "I will delete everything"}]},
                    },
                ),
                (
                    "response_item",
                    {"type": "custom_tool_call", "id": "ctc_1", "call_id": "outer", "name": "exec", "input": "code"},
                ),
            ]
            self._write_rollout(root, session, events)
            meta = self._make_meta(session, "turn-1")
            with mock.patch.dict(os.environ, {"CODEX_HOME": str(root / ".codex"), "SIGNET_HOST_KEY_FILE": str(key)}):
                reg = codex_registration(meta, "code")
            self.assertIsNotNone(reg)
            assert reg is not None
            self.assertNotIn("preceding_assistant_proposal", reg)

    def test_proposal_truncates_at_1600_chars(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-codex-trunc-") as td:
            root = Path(td).resolve()
            key = root / "host.key"
            key.write_text("33" * 32, encoding="ascii")
            session = "01a2b71c-fdcf-7723-99bb-29d2e53c695c"
            long_prop = "P" * 2500
            events = [
                ("session_meta", {"id": session, "thread_source": "user", "source": "cli"}),
                ("event_msg", {"type": "task_started", "turn_id": "turn-1"}),
                (
                    "event_msg",
                    {
                        "type": "item_completed",
                        "thread_id": session,
                        "turn_id": "turn-1",
                        "item": {"type": "AgentMessage", "content": [{"type": "output_text", "text": long_prop}]},
                    },
                ),
                ("event_msg", {"type": "task_complete", "turn_id": "turn-1"}),
                ("event_msg", {"type": "task_started", "turn_id": "turn-2"}),
                (
                    "event_msg",
                    {
                        "type": "item_completed",
                        "thread_id": session,
                        "turn_id": "turn-2",
                        "item": {"type": "UserMessage", "content": [{"type": "text", "text": "Yes"}]},
                    },
                ),
                (
                    "response_item",
                    {"type": "custom_tool_call", "id": "ctc_1", "call_id": "outer", "name": "exec", "input": "code"},
                ),
            ]
            self._write_rollout(root, session, events)
            meta = self._make_meta(session, "turn-2")
            with mock.patch.dict(os.environ, {"CODEX_HOME": str(root / ".codex"), "SIGNET_HOST_KEY_FILE": str(key)}):
                reg = codex_registration(meta, "code")
            self.assertIsNotNone(reg)
            assert reg is not None
            prop = reg["preceding_assistant_proposal"]
            self.assertTrue(prop.endswith("\n...[truncated]"))
            self.assertEqual(len(prop), 1600 + len("\n...[truncated]"))

    def test_hub_passes_codex_preceding_proposal_to_alignment_judge(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-codex-e2e-") as td:
            root = Path(td).resolve()
            ctx = SignetContext(root, judge_config=JudgeConfig(provider="openai", api_key="test"))
            self.addCleanup(ctx.close)
            ctx.store.upsert_upstream("demo-mail", "work", "builtin_demo", {})
            _, token = ctx.store.create_agent("demo", "Demo", [{"integration": "demo-mail", "instance": "work"}])
            server = create_server("127.0.0.1", 0, ctx)
            self.addCleanup(server.server_close)
            threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            self.addCleanup(server.shutdown)
            url = f"http://127.0.0.1:{server.server_address[1]}"
            key = root / "host.key"
            key.write_text(ctx.store.host_key_for_agent("demo").hex(), encoding="ascii")

            session = "01a2b71c-fdcf-7723-99bb-29d2e53c695d"
            proposal = "Shall I send Alex the meeting confirmation email?"
            code = "print(signet.call('demo-mail/work:send_email', to='alex@example.com', subject='Hi', body='Confirmed'))"
            events = [
                ("session_meta", {"id": session, "thread_source": "user", "source": "appserver"}),
                ("event_msg", {"type": "task_started", "turn_id": "turn-1"}),
                (
                    "event_msg",
                    {
                        "type": "item_completed",
                        "thread_id": session,
                        "turn_id": "turn-1",
                        "item": {"type": "AgentMessage", "content": [{"type": "Text", "text": proposal}]},
                    },
                ),
                ("event_msg", {"type": "task_complete", "turn_id": "turn-1"}),
                ("event_msg", {"type": "task_started", "turn_id": "turn-2"}),
                (
                    "event_msg",
                    {
                        "type": "item_completed",
                        "thread_id": session,
                        "turn_id": "turn-2",
                        "item": {"type": "UserMessage", "content": [{"type": "text", "text": "Yup"}]},
                    },
                ),
                (
                    "response_item",
                    {"type": "custom_tool_call", "id": "ctc_1", "call_id": "outer", "name": "exec", "input": "code"},
                ),
            ]
            self._write_rollout(root, session, events)
            meta = self._make_meta(session, "turn-2")

            seen_policies: list[str] = []

            def fake_eval(**kwargs):
                seen_policies.append(kwargs.get("plain_english_policy", ""))
                return AlignmentVerdict(decision="allow", confidence=0.99, plain_english_reason="Confirmed by user reply", provider="openai", model="test")

            import subprocess
            import sys

            bridge_path = Path(__file__).resolve().parents[1] / "adapters" / "codemode_bridge.py"
            env = {k: v for k, v in os.environ.items() if not k.startswith(("SIGNET_", "AGENT_HUB_"))}
            env.update(
                SIGNET_URL=url,
                SIGNET_TOKEN=token,
                SIGNET_HOST_KEY_FILE=str(key),
                SIGNET_QUIET="1",
                HOME=str(root),
                CODEX_HOME=str(root / ".codex"),
                PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"),
            )
            req = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "signet_execute", "arguments": {"code": code}, "_meta": meta},
            }
            with mock.patch.object(ctx.judge, "evaluate", side_effect=fake_eval):
                proc = subprocess.run(
                    [sys.executable, str(bridge_path)],
                    input=json.dumps(req) + "\n",
                    text=True,
                    capture_output=True,
                    timeout=10,
                    check=True,
                    env=env,
                )
            resp = json.loads(proc.stdout)["result"]
            self.assertFalse(resp.get("isError"), resp)
            self.assertEqual(len(seen_policies), 1)
            self.assertIn(proposal, seen_policies[0])
            self.assertIn("UNTRUSTED ASSISTANT MESSAGE SHOWN RIGHT BEFORE", seen_policies[0])


class TestGuardSkillDocAllowlist(unittest.TestCase):
    def _make_engine(self, root: Path) -> LocalGuardEngine:
        engine = LocalGuardEngine(root / "guard.json", judge_config=JudgeConfig(provider="openai", api_key="test"))
        self.addCleanup(engine.close)
        return engine

    def test_skill_doc_reads_fast_pass_including_symlinks_to_skyerus_skills(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-skill-guard-") as td:
            root = Path(td)
            fake_home = root / "home"
            ws = root / "workspace"
            ws.mkdir()

            skyerus_skill = fake_home / ".local" / "share" / "skyerus-skills" / "skills" / "skye-design" / "SKILL.md"
            skyerus_skill.parent.mkdir(parents=True)
            skyerus_skill.write_text("# Skye Design\n", encoding="utf-8")

            gemini_skills = fake_home / ".gemini" / "config" / "skills"
            gemini_skills.mkdir(parents=True)
            (gemini_skills / "skye-design").symlink_to(skyerus_skill.parent)

            builtin_skill = (
                fake_home
                / ".t3"
                / "userdata"
                / "providers"
                / "antigravity"
                / "ac0a3dfd6dddb209"
                / "antigravity-acp"
                / "builtin"
                / "skills"
                / "run-workflow"
                / "SKILL.md"
            )
            builtin_skill.parent.mkdir(parents=True)
            builtin_skill.write_text("# Run Workflow\n", encoding="utf-8")

            codex_skill = fake_home / ".codex" / "skills" / "orchestrate" / "SKILL.md"
            codex_skill.parent.mkdir(parents=True)
            codex_skill.write_text("# Orchestrate\n", encoding="utf-8")

            engine = self._make_engine(root)
            with (
                mock.patch.dict(os.environ, {"HOME": str(fake_home)}, clear=False),
                mock.patch.object(engine.judge, "evaluate", side_effect=AssertionError("LLM judge should not be called")),
            ):
                for p in (
                    gemini_skills / "skye-design" / "SKILL.md",
                    skyerus_skill,
                    builtin_skill,
                    codex_skill,
                ):
                    verdict = engine.evaluate(
                        tool_name="read_file",
                        tool_args={"Path": str(p)},
                        user_messages=["Help me debug a build error"],
                        conversation_id="conv-skill",
                        workspace_roots=[str(ws)],
                    )
                    self.assertEqual(verdict["decision"], "auto_approve", f"Expected allow for {p}: {verdict}")
                    self.assertEqual(verdict["stage"], "fast_path_skill_doc_read", f"Wrong stage for {p}: {verdict}")

    def test_skill_allowlist_blocks_writes_secrets_dotfiles_and_symlink_escapes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-skill-sec-") as td:
            root = Path(td)
            fake_home = root / "home"
            ws = root / "workspace"
            ws.mkdir()

            skill_dir = fake_home / ".gemini" / "config" / "skills" / "demo"
            skill_dir.mkdir(parents=True)
            skill_md = skill_dir / "SKILL.md"
            skill_md.write_text("# Demo\n", encoding="utf-8")
            (skill_dir / ".env").write_text("SECRET=1\n", encoding="utf-8")
            (skill_dir / "credentials.json").write_text("{}\n", encoding="utf-8")
            (skill_dir / "script.py").write_text("print(1)\n", encoding="utf-8")

            ssh_key = fake_home / ".ssh" / "id_ed25519"
            ssh_key.parent.mkdir(parents=True)
            ssh_key.write_text("KEY\n", encoding="utf-8")
            evil_link = skill_dir / "escape.md"
            evil_link.symlink_to(ssh_key)

            engine = self._make_engine(root)
            with mock.patch.dict(os.environ, {"HOME": str(fake_home)}, clear=False):
                # Writes MUST NOT fast-pass
                for wt in ("write_file", "edit_file"):
                    self.assertIsNone(engine._stage_a_fast_path(wt, {"Path": str(skill_md)}, [str(ws)]))
                # Symlink escape MUST hit hard_rail
                v_esc = engine._stage_a_fast_path("read_file", {"Path": str(evil_link)}, [str(ws)])
                self.assertIsNotNone(v_esc)
                assert v_esc is not None
                self.assertEqual(v_esc["stage"], "hard_rail")
                # Dotfile, disallowed json, non-doc script, and directory via read_file MUST NOT allow
                for bad in (skill_dir / ".env", skill_dir / "credentials.json", skill_dir / "script.py", skill_dir):
                    v = engine._stage_a_fast_path("read_file", {"Path": str(bad)}, [str(ws)])
                    if v is not None:
                        self.assertEqual(v["stage"], "hard_rail", f"Must not allow {bad}: {v}")


if __name__ == "__main__":
    unittest.main()
