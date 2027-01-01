"""Regression tests for blank-tab browser fast-pass and read-only .git/info/AGENTS.md fast-pass."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from agent_signet.alignment import AlignmentJudge, AlignmentVerdict, JudgeConfig
from agent_signet.browser import BrowserJudgeEngine, BrowserObservationStore
from agent_signet.guard import LocalGuardEngine


class _CountingJudge(AlignmentJudge):
    def __init__(self) -> None:
        super().__init__(JudgeConfig(provider="ollama", model="test-model"))
        self.calls: list[dict[str, object]] = []

    def evaluate(self, **kwargs):  # type: ignore[override]
        self.calls.append(kwargs)
        return AlignmentVerdict(
            decision="allow",
            confidence=0.95,
            plain_english_reason="stubbed judge allow",
            provider="stub",
        )


class BlankTabBrowserFastPathTests(unittest.TestCase):
    def test_new_page_blank_urls_fast_pass_and_real_urls_still_hit_judge(self) -> None:
        judge = _CountingJudge()
        engine = BrowserJudgeEngine(judge=judge, observations=BrowserObservationStore())

        for tool_name in ("mcp__chrome_devtools__new_page", "mcp__chrome_devtools_f62ba713__new_page"):
            for url in ("", "about:blank", "  ABOUT:BLANK ", "chrome://newtab", "chrome://newtab/"):
                res = engine.evaluate(
                    tool_name=tool_name,
                    tool_args={"url": url, "background": True} if url else {"background": True},
                    user_messages=["Check the page"],
                    scope_key="sess-blank-new",
                )
                self.assertEqual(res["decision"], "auto_approve", f"failed for {tool_name} url={url!r}")
                self.assertEqual(res["stage"], "browser_fast_path_readonly")
        self.assertEqual(len(judge.calls), 0)

        for real_url in (
            "https://example.com",
            "http://127.0.0.1:3000",
            "javascript:alert(1)",
            "data:text/html,<h1>hi</h1>",
            "file:///etc/passwd",
            "chrome://settings",
        ):
            before = len(judge.calls)
            res = engine.evaluate(
                tool_name="mcp__chrome_devtools__new_page",
                tool_args={"url": real_url, "background": True},
                user_messages=["Check the page"],
                scope_key="sess-blank-new",
            )
            self.assertEqual(res["stage"], "browser_judge:stub", f"real URL must hit judge: {real_url}")
            self.assertEqual(len(judge.calls), before + 1)

    def test_close_page_fast_passes_only_for_verified_blank_tabs(self) -> None:
        judge = _CountingJudge()
        store = BrowserObservationStore()
        store.record(
            "sess-close",
            pages={
                "1": {"url": "https://search.google.com/search-console", "selected": False},
                "2": {"url": "about:blank", "selected": True},
                "3": {"url": "chrome://newtab/", "selected": False},
                "4": {"url": "", "selected": False},
            },
        )
        engine = BrowserJudgeEngine(judge=judge, observations=store)

        # Verified blank tabs (pages 2 and 3) fast-pass without calling the LLM judge
        for tool_name, pid in (
            ("mcp__chrome_devtools__close_page", 2),
            ("mcp__chrome_devtools_f62ba713__close_page", 3),
        ):
            res = engine.evaluate(
                tool_name=tool_name,
                tool_args={"pageId": pid},
                user_messages=["Close temporary tab"],
                scope_key="sess-close",
            )
            self.assertEqual(res["decision"], "auto_approve")
            self.assertEqual(res["stage"], "browser_fast_path_readonly")
        self.assertEqual(len(judge.calls), 0)

        # Non-blank tab (page 1), empty-URL tab (page 4), unknown tab (page 99), and omitted pageId MUST hit judge
        for args in (
            {"pageId": 1},
            {"pageId": 4},
            {"pageId": 99},
            {},
        ):
            before = len(judge.calls)
            res = engine.evaluate(
                tool_name="mcp__chrome_devtools__close_page",
                tool_args=args,
                user_messages=["Close tab"],
                scope_key="sess-close",
            )
            self.assertEqual(res["stage"], "browser_judge:stub", f"close_page args={args!r} must hit judge")
            self.assertEqual(len(judge.calls), before + 1)


class GitInfoAgentsReadFastPathTests(unittest.TestCase):
    def test_read_only_git_info_agents_md_fast_passes_while_other_git_files_and_writes_stay_blocked(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-git-info-agents-") as td:
            fake_home = Path(td).resolve()
            workspace = fake_home / ".t3" / "scratch" / "session-1"
            workspace.mkdir(parents=True)
            repo = fake_home / "web" / "demo-repo"
            git_dir = repo / ".git"
            info_dir = git_dir / "info"
            hooks_dir = git_dir / "hooks"
            info_dir.mkdir(parents=True)
            hooks_dir.mkdir(parents=True)
            (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")

            info_agents = info_dir / "AGENTS.md"
            info_agents.write_text("# Private local guidance\n", encoding="utf-8")
            git_config = git_dir / "config"
            git_config.write_text("[core]\n\trepositoryformatversion = 0\n", encoding="utf-8")
            info_exclude = info_dir / "exclude"
            info_exclude.write_text("*.tmp\n", encoding="utf-8")
            info_backup = info_dir / "AGENTS.md.bak"
            info_backup.write_text("old\n", encoding="utf-8")
            hook_file = hooks_dir / "pre-commit"
            hook_file.write_text("#!/bin/sh\n", encoding="utf-8")

            # Nested fake .git/info/AGENTS.md inside repo must NOT match
            fake_nested = repo / "sub" / ".git" / "info" / "AGENTS.md"
            fake_nested.parent.mkdir(parents=True)
            fake_nested.write_text("fake\n", encoding="utf-8")

            # Symlink pointing from .git/info/AGENTS.md to a sensitive file must stay blocked
            ssh_dir = fake_home / ".ssh"
            ssh_dir.mkdir()
            secret_key = ssh_dir / "id_ed25519"
            secret_key.write_text("PRIVATE KEY\n", encoding="utf-8")
            symlink_repo = fake_home / "web" / "symlink-repo"
            (symlink_repo / ".git" / "info").mkdir(parents=True)
            symlink_agents = symlink_repo / ".git" / "info" / "AGENTS.md"
            os.symlink(secret_key, symlink_agents)

            engine = LocalGuardEngine(
                config_path=fake_home / ".agent-signet" / "guard.json",
                judge_config=JudgeConfig(provider="heuristic"),
            )
            with (
                patch("agent_signet.guard.Path.home", return_value=fake_home),
                patch("agent_signet.guard._HOME_RESOLVED", fake_home),
            ):
                # 1. Reading <repo>/.git/info/AGENTS.md fast-passes in Stage A
                r_ok = engine._stage_a_fast_path(
                    tool_name="read_file",
                    tool_args={"Path": str(info_agents)},
                    workspace_roots=[str(workspace)],
                )
                self.assertIsNotNone(r_ok)
                assert r_ok is not None
                self.assertEqual(r_ok["decision"], "auto_approve")
                self.assertEqual(r_ok["stage"], "fast_path_local_repo_read")

                # 2. Reading any other .git/* file stays outside fast-path (returns None -> Stage B)
                for blocked_path in (git_config, info_exclude, info_backup, hook_file, fake_nested):
                    r_blk = engine._stage_a_fast_path(
                        tool_name="read_file",
                        tool_args={"Path": str(blocked_path)},
                        workspace_roots=[str(workspace)],
                    )
                    self.assertIsNone(r_blk, f"{blocked_path} must NOT fast-pass")

                # 3. Symlink .git/info/AGENTS.md -> ~/.ssh/id_ed25519 hits hard_rail!
                r_sym = engine._stage_a_fast_path(
                    tool_name="read_file",
                    tool_args={"Path": str(symlink_agents)},
                    workspace_roots=[str(workspace)],
                )
                self.assertIsNotNone(r_sym)
                assert r_sym is not None
                self.assertEqual(r_sym["decision"], "ask")
                self.assertEqual(r_sym["stage"], "hard_rail")

                # 4. Writing/editing .git/info/AGENTS.md outside workspace NEVER fast-passes (must hit Stage B)!
                for write_tool in ("edit_file", "write_file"):
                    r_wr = engine._stage_a_fast_path(
                        tool_name=write_tool,
                        tool_args={"Path": str(info_agents)},
                        workspace_roots=[str(workspace)],
                    )
                    self.assertIsNone(r_wr, f"{write_tool} on .git/info/AGENTS.md must NOT fast-pass")


if __name__ == "__main__":
    unittest.main()
