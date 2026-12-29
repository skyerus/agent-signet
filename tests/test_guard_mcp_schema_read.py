from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from agent_signet.alignment import JudgeConfig
from agent_signet.guard import LocalGuardEngine


class TestGuardMcpSchemaAllowlist(unittest.TestCase):
    def _make_engine(self, root: Path) -> LocalGuardEngine:
        engine = LocalGuardEngine(root / "guard.json", judge_config=JudgeConfig(provider="openai", api_key="test"))
        self.addCleanup(engine.close)
        return engine

    def test_read_file_on_agent_signet_and_harness_mcp_schema_files_fast_passes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-mcp-schema-guard-") as td:
            root = Path(td)
            fake_home = root / "home"
            ws = root / "workspace"
            ws.mkdir()

            # Create realistic harness MCP schema dirs under fake HOME
            schema_files = [
                fake_home / ".gemini" / "antigravity-cli" / "mcp" / "agent-signet" / "instructions.md",
                fake_home / ".gemini" / "antigravity-cli" / "mcp" / "agent-signet" / "signet_search.json",
                fake_home / ".gemini" / "antigravity-cli" / "mcp" / "agent-signet" / "signet_execute.json",
                fake_home / ".gemini" / "antigravity-cli" / "mcp" / "agent-signet" / "signet_feedback.json",
                fake_home / ".gemini" / "antigravity" / "mcp" / "agent-signet" / "signet_execute.json",
                fake_home / ".riptide-antigravity" / "antigravity-cli" / "mcp" / "agent-signet" / "instructions.md",
                fake_home / ".riptide-antigravity" / "antigravity-cli" / "mcp" / "agent-signet" / "signet_execute.json",
                fake_home
                / ".t3"
                / "userdata"
                / "providers"
                / "antigravity"
                / "ac0a3dfd6dddb209"
                / "antigravity-acp"
                / "mcp"
                / "agent-signet"
                / "signet_search.json",
                fake_home
                / ".t3"
                / "userdata"
                / "providers"
                / "antigravity"
                / "ac0a3dfd6dddb209"
                / "antigravity-acp"
                / "mcp"
                / "chrome_devtools"
                / "take_snapshot.json",
            ]
            for f in schema_files:
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text("{}\n", encoding="utf-8")

            # Also test custom appDataDir resolved via artifact_dir sibling (`<appData>/brain/<conv>` -> `<appData>/mcp/...`)
            custom_app = root / "custom-agy"
            custom_art = custom_app / "brain" / "conv-123"
            custom_art.mkdir(parents=True)
            custom_schema = custom_app / "mcp" / "agent-signet" / "signet_execute.json"
            custom_schema.parent.mkdir(parents=True)
            custom_schema.write_text("{}\n", encoding="utf-8")

            engine = self._make_engine(root)
            with (
                mock.patch.dict(os.environ, {"HOME": str(fake_home)}, clear=False),
                mock.patch.object(engine.judge, "evaluate", side_effect=AssertionError("LLM judge should not be called")),
            ):
                # Even with a completely unrelated user message (reproducing the Sentry digest hits!), Stage A fast-passes
                for sf in schema_files:
                    verdict = engine.evaluate(
                        tool_name="read_file",
                        tool_args={"Path": str(sf)},
                        user_messages=["Investigate the Sentry error in production"],
                        conversation_id="conv-sentry",
                        workspace_roots=[str(ws)],
                    )
                    self.assertEqual(verdict["decision"], "auto_approve", f"Expected allow for {sf}: {verdict}")
                    self.assertEqual(verdict["stage"], "fast_path_mcp_schema_read", f"Wrong stage for {sf}: {verdict}")

                # Tilde-prefixed path also fast-passes
                v_tilde = engine.evaluate(
                    tool_name="read_file",
                    tool_args={"Path": "~/.riptide-antigravity/antigravity-cli/mcp/agent-signet/instructions.md"},
                    user_messages=["Check Sentry"],
                    conversation_id="conv-tilde",
                    workspace_roots=[str(ws)],
                )
                self.assertEqual(v_tilde["decision"], "auto_approve")
                self.assertEqual(v_tilde["stage"], "fast_path_mcp_schema_read")

                # Directory listing of agent-signet schema dir fast-passes
                v_dir = engine.evaluate(
                    tool_name="list_dir",
                    tool_args={"DirectoryPath": str(fake_home / ".gemini" / "antigravity-cli" / "mcp" / "agent-signet")},
                    user_messages=["Check Sentry"],
                    conversation_id="conv-dir",
                    workspace_roots=[str(ws)],
                )
                self.assertEqual(v_dir["decision"], "auto_approve")
                self.assertEqual(v_dir["stage"], "fast_path_mcp_schema_read")

                # Artifact-dir-relative custom appDataDir MCP schema fast-passes
                v_custom = engine.evaluate(
                    tool_name="read_file",
                    tool_args={"Path": str(custom_schema)},
                    user_messages=["Check Sentry"],
                    conversation_id="conv-custom",
                    workspace_roots=[str(ws)],
                    artifact_dir=str(custom_art),
                )
                self.assertEqual(v_custom["decision"], "auto_approve")
                self.assertEqual(v_custom["stage"], "fast_path_mcp_schema_read")

    def test_protections_on_secrets_credentials_rules_symlinks_and_writes_remain_strict(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-mcp-schema-sec-") as td:
            root = Path(td)
            fake_home = root / "home"
            ws = root / "workspace"
            ws.mkdir()

            schema_dir = fake_home / ".gemini" / "antigravity-cli" / "mcp" / "agent-signet"
            schema_dir.mkdir(parents=True)
            valid_schema = schema_dir / "signet_execute.json"
            valid_schema.write_text("{}\n", encoding="utf-8")

            # Create secret targets & symlink escape inside schema dir
            ssh_key = fake_home / ".ssh" / "id_ed25519"
            ssh_key.parent.mkdir(parents=True)
            ssh_key.write_text("SECRET\n", encoding="utf-8")
            signet_key = fake_home / ".agent-signet" / "master.key"
            signet_key.parent.mkdir(parents=True)
            signet_key.write_text("MASTER\n", encoding="utf-8")
            (fake_home / ".agent-signet" / "signet.db").write_text("DB\n", encoding="utf-8")
            (fake_home / ".gemini" / "config").mkdir(parents=True)
            (fake_home / ".gemini" / "config" / "mcp_config.json").write_text("{}\n", encoding="utf-8")
            (fake_home / ".gemini" / "config" / "AGENTS.md").write_text("# rules\n", encoding="utf-8")
            (fake_home / ".claude" / "rules").mkdir(parents=True)
            (fake_home / ".claude" / "CLAUDE.md").write_text("# rules\n", encoding="utf-8")
            (fake_home / ".claude" / "rules" / "custom.md").write_text("# rule\n", encoding="utf-8")

            symlink_ssh = schema_dir / "evil_ssh.json"
            symlink_ssh.symlink_to(ssh_key)
            symlink_master = schema_dir / "evil_master.json"
            symlink_master.symlink_to(signet_key)

            # Sensitive/disallowed filenames placed directly under mcp/agent-signet/
            for bad_name in ("credentials.json", "token.json", "secrets.json", "mcp_config.json", "hooks.json", "AGENTS.md", ".env", "foo.token"):
                (schema_dir / bad_name).write_text("x\n", encoding="utf-8")
            (schema_dir / "nested").mkdir()
            (schema_dir / "nested" / "deep.json").write_text("{}\n", encoding="utf-8")

            # Fake mirror outside HOME
            fake_outside = root / "outside" / ".gemini" / "antigravity-cli" / "mcp" / "agent-signet" / "signet_execute.json"
            fake_outside.parent.mkdir(parents=True)
            fake_outside.write_text("{}\n", encoding="utf-8")

            engine = self._make_engine(root)
            with mock.patch.dict(os.environ, {"HOME": str(fake_home)}, clear=False):
                # 1. Writes to MCP schema files MUST NOT fast-pass!
                for write_tool in ("write_file", "edit_file"):
                    fast_w = engine._stage_a_fast_path(write_tool, {"Path": str(valid_schema)}, [str(ws)])
                    self.assertIsNone(fast_w, f"{write_tool} on MCP schema must not fast-pass: {fast_w}")

                # 2. Hard-rail protected paths (including via symlink and .. traversal) MUST hit hard_rail!
                hard_rail_paths = [
                    str(ssh_key),
                    str(signet_key),
                    str(fake_home / ".gemini" / "config" / "mcp_config.json"),
                    str(symlink_ssh),
                    str(symlink_master),
                    str(schema_dir / ".." / ".." / ".." / "config" / "mcp_config.json"),
                    str(schema_dir / "foo.token"),
                ]
                for hp in hard_rail_paths:
                    fast_h = engine._stage_a_fast_path("read_file", {"Path": hp}, [str(ws)])
                    self.assertIsNotNone(fast_h, f"Expected hard_rail for {hp}")
                    assert fast_h is not None
                    self.assertEqual(fast_h["stage"], "hard_rail", f"Expected hard_rail for {hp}, got {fast_h}")

                # 3. Sensitive/rule/disallowed/nested/outside-HOME paths MUST NOT fast-pass!
                non_fastpass_paths = [
                    str(fake_home / ".agent-signet" / "signet.db"),
                    str(fake_home / ".gemini" / "config" / "AGENTS.md"),
                    str(fake_home / ".claude" / "CLAUDE.md"),
                    str(fake_home / ".claude" / "rules" / "custom.md"),
                    str(schema_dir / "credentials.json"),
                    str(schema_dir / "token.json"),
                    str(schema_dir / "secrets.json"),
                    str(schema_dir / "mcp_config.json"),
                    str(schema_dir / "hooks.json"),
                    str(schema_dir / "AGENTS.md"),
                    str(schema_dir / ".env"),
                    str(schema_dir / "nested" / "deep.json"),
                    str(fake_outside),
                    # read_file on a directory itself should not fast-pass
                    str(schema_dir),
                ]
                for np_path in non_fastpass_paths:
                    fast_n = engine._stage_a_fast_path("read_file", {"Path": np_path}, [str(ws)])
                    if fast_n is not None:
                        self.assertEqual(fast_n["stage"], "hard_rail", f"Must not allow {np_path}: {fast_n}")


if __name__ == "__main__":
    unittest.main()
