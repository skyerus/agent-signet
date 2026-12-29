"""Repository-wide structural, security, and agent-guidance invariant tests.

Discovered automatically by CI (`PYTHONPATH=src python3 -m unittest discover -s tests -v`).
Covers:
  1. Positive invariants on the live repository (zero runtime deps, harness-agnostic layering,
     integration manifest schema + `hard_confirm` vs banned `hard_confirm_tools`, built-in
     stdio MCP server explicit boolean `readOnlyHint` + `inputSchema`, judge provider registry
     & signature consistency, adapter read-only browser/CUA subset parity, markdown links,
     symlinks, forbidden runtime files, and CLI doc references).
  2. Negative tests using `tempfile.TemporaryDirectory` proving every automated check in
     `scripts/check-agent-guidance.py` catches real violations rather than passing vacuously.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECKER_PATH = ROOT / "scripts" / "check-agent-guidance.py"


def _load_checker():
    spec = importlib.util.spec_from_file_location("check_agent_guidance", str(CHECKER_PATH))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


checker = _load_checker()


class TestRepoInvariants(unittest.TestCase):
    """Positive checks asserting the real Agent Signet repository obeys every automated invariant."""

    def test_zero_external_runtime_dependencies(self) -> None:
        self.assertEqual(checker.check_zero_runtime_deps(ROOT), [])

    def test_core_never_top_level_imports_adapters(self) -> None:
        self.assertEqual(checker.check_core_layering(ROOT), [])

    def test_builtin_integration_manifests_schema(self) -> None:
        self.assertEqual(checker.check_integration_manifests(ROOT), [])

    def test_builtin_mcp_servers_declare_explicit_readonly_hint(self) -> None:
        self.assertEqual(checker.check_builtin_mcp_server_annotations(ROOT), [])

    def test_judge_provider_registry_and_signatures_consistent(self) -> None:
        self.assertEqual(checker.check_judge_provider_consistency(ROOT), [])

    def test_adapter_readonly_sets_subset_of_core_browser_policy(self) -> None:
        self.assertEqual(checker.check_adapter_readonly_parity(ROOT), [])

    def test_markdown_relative_links_and_tracked_symlinks(self) -> None:
        self.assertEqual(checker.check_broken_symlinks(ROOT), [])
        self.assertEqual(checker.check_markdown_links(ROOT), [])

    def test_no_forbidden_runtime_or_secret_files_tracked(self) -> None:
        self.assertEqual(checker.check_forbidden_runtime_files(ROOT), [])

    def test_root_guidance_budget_and_claude_symlink(self) -> None:
        self.assertEqual(checker.check_root_guidance(ROOT), [])

    def test_skill_single_source_and_cli_doc_refs(self) -> None:
        self.assertEqual(checker.check_skill_single_source(ROOT), [])
        self.assertEqual(checker.check_doc_hygiene_and_cli_refs(ROOT, strict_docs=True), [])

    def test_checker_cli_passes_in_strict_mode(self) -> None:
        for cli_args in (["--json"], ["--strict-docs", "--json"]):
            proc = subprocess.run(
                [sys.executable, str(CHECKER_PATH), *cli_args],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"args={cli_args} stderr={proc.stderr}\nstdout={proc.stdout}")
            self.assertEqual(proc.stderr, "", f"Unexpected stderr warnings: {proc.stderr}")
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["total_errors"], 0)


class TestCheckerNegativeViolations(unittest.TestCase):
    """Negative tests proving each check in scripts/check-agent-guidance.py catches real violations."""

    def test_catches_third_party_and_unguarded_optional_imports(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "pyproject.toml").write_text(
                '[project]\nname = "demo"\nrequires-python = ">=3.10"\ndependencies = ["requests>=2.0"]\n',
                encoding="utf-8",
            )
            mod_dir = root / "src" / "agent_signet"
            mod_dir.mkdir(parents=True)
            (mod_dir / "bad_dep.py").write_text(
                "import requests\nfrom PIL import Image\n",
                encoding="utf-8",
            )
            errs = checker.check_zero_runtime_deps(root)
            joined = "\n".join(errs)
            self.assertIn("dependencies must be empty", joined)
            self.assertIn("requires-python must be >=3.11", joined)
            self.assertIn("forbidden third-party import 'requests'", joined)
            self.assertIn("optional import 'from PIL' must be wrapped in try/except", joined)

    def test_catches_core_to_adapter_layering_violations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod_dir = root / "src" / "agent_signet"
            mod_dir.mkdir(parents=True)
            (mod_dir / "bad_layer.py").write_text(
                "from adapters import pretool_hook\n\ndef f():\n    import adapters.posttool_hook\n",
                encoding="utf-8",
            )
            errs = checker.check_core_layering(root)
            joined = "\n".join(errs)
            self.assertIn("top-level import 'from adapters'", joined)
            self.assertIn("unallowlisted core->adapter import 'adapters.posttool_hook'", joined)

    def test_catches_manifest_hard_confirm_tools_and_missing_stdio_module(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            integ = root / "integrations"
            integ.mkdir()
            (integ / "bad-app.json").write_text(
                json.dumps(
                    {
                        "id": "wrong-id",
                        "display_name": "Bad App",
                        "description": "Broken test manifest",
                        "default_transport": {
                            "type": "stdio",
                            "command": "python3",
                            "args": ["-m", "agent_signet.servers.nonexistent_mcp"],
                        },
                        "hard_confirm_tools": ["delete_all"],
                    }
                ),
                encoding="utf-8",
            )
            errs = checker.check_integration_manifests(root)
            joined = "\n".join(errs)
            self.assertIn("filename stem 'bad-app' != manifest id 'wrong-id'", joined)
            self.assertIn("forbidden key 'hard_confirm_tools'", joined)
            self.assertIn("missing non-empty string field 'plain_english_guidance'", joined)
            self.assertIn("missing on disk", joined)

    def test_catches_missing_mcp_server_readonly_hint_and_bad_schema(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            srv_dir = root / "src" / "agent_signet" / "servers"
            srv_dir.mkdir(parents=True)
            (srv_dir / "broken_mcp.py").write_text(
                'TOOLS = [{"name": "do_thing", "description": "Missing annotations", "inputSchema": {"type": "string"}}]\n',
                encoding="utf-8",
            )
            errs = checker.check_builtin_mcp_server_annotations(root)
            joined = "\n".join(errs)
            self.assertIn("readOnlyHint", joined)
            self.assertIn("inputSchema", joined)

    def test_catches_judge_provider_drift_and_missing_call_params(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg = root / "src" / "agent_signet"
            pkg.mkdir(parents=True)
            (pkg / "__init__.py").write_text("", encoding="utf-8")
            (pkg / "alignment.py").write_text(
                """
import socket

SUPPORTED_PROVIDERS = [
    {"id": "heuristic", "label": "Heuristic", "kind": "offline", "suggested_models": [""]},
    {"id": "unwired", "label": "Unwired", "kind": "local", "suggested_models": ["m1"]},
]

def detect_available_providers(*, force=False):
    out = []
    if False:
        socket.create_connection(("127.0.0.1", 1234), timeout=0.1)
    for p in SUPPORTED_PROVIDERS:
        if p["id"] == "heuristic":
            out.append({**p, "available": True})
    return out

class AlignmentJudge:
    def evaluate(self, provider):
        if provider == "heuristic":
            return "ok"
        return "escalate"

    def complete_json(self, provider):
        if provider == "heuristic":
            raise RuntimeError("no")
        raise RuntimeError("missing")

    def _call_unwired(self, cfg, user_messages):
        return None
""",
                encoding="utf-8",
            )
            errs = checker.check_judge_provider_consistency(root)
            joined = "\n".join(errs)
            self.assertIn("detect_available_providers()", joined)
            self.assertIn("must stay offline", joined)
            self.assertIn("AlignmentJudge.evaluate()", joined)
            self.assertIn("AlignmentJudge.complete_json()", joined)
            self.assertIn("_call_unwired() missing 'grounding'", joined)
            self.assertIn("_call_unwired() missing 'trusted_user_rules'", joined)

    def test_catches_adapter_readonly_mutating_escalation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "src" / "agent_signet").mkdir(parents=True)
            (root / "adapters" / "hermes").mkdir(parents=True)
            (root / "src" / "agent_signet" / "browser.py").write_text(
                'READONLY_BROWSER_ACTIONS = frozenset({"take_snapshot", "cua_observe"})\n',
                encoding="utf-8",
            )
            (root / "adapters" / "pretool_hook.py").write_text(
                'READONLY_CHROME_ACTIONS = frozenset({"take_snapshot", "click_submit"})\n'
                'READONLY_CUA_ACTIONS = frozenset({"cua_observe", "type_password"})\n',
                encoding="utf-8",
            )
            (root / "adapters" / "hermes" / "__init__.py").write_text(
                '_READONLY_CUA_TOOLS = frozenset({"cua_observe", "run_script"})\n',
                encoding="utf-8",
            )
            errs = checker.check_adapter_readonly_parity(root)
            joined = "\n".join(errs)
            self.assertIn("click_submit", joined)
            self.assertIn("type_password", joined)
            self.assertIn("run_script", joined)

    def test_catches_broken_links_broken_symlinks_and_forbidden_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "README.md").write_text(
                "See [missing](docs/does-not-exist.md) and ![img](assets/missing.png)\n",
                encoding="utf-8",
            )
            os.symlink("does-not-exist.md", root / "CLAUDE.md")
            (root / ".env").write_text("DUMMY=placeholder\n", encoding="utf-8")
            (root / "vault.db").write_text("placeholder", encoding="utf-8")

            link_errs = checker.check_markdown_links(root)
            self.assertEqual(len(link_errs), 2)
            sym_errs = checker.check_broken_symlinks(root)
            self.assertTrue(any("Broken symlink" in e for e in sym_errs))
            forb_errs = checker.check_forbidden_runtime_files(root)
            self.assertTrue(any(".env" in e for e in forb_errs))
            self.assertTrue(any("vault.db" in e for e in forb_errs))

    def test_catches_root_guidance_budget_and_duplicate_claude_md(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Missing both AGENTS.md and CLAUDE.md fails under strict defaults
            missing_errs = checker.check_root_guidance(root, max_agents_bytes=2400)
            missing_joined = "\n".join(missing_errs)
            self.assertIn("Missing canonical root AGENTS.md", missing_joined)
            self.assertIn("Missing CLAUDE.md symlink", missing_joined)

            (root / "AGENTS.md").write_text("x" * 3000, encoding="utf-8")
            (root / "CLAUDE.md").write_text("duplicated instructions", encoding="utf-8")
            errs = checker.check_root_guidance(root, max_agents_bytes=2400)
            joined = "\n".join(errs)
            self.assertIn("exceeding budget of 2400 bytes", joined)
            self.assertIn("CLAUDE.md must be a symlink to AGENTS.md", joined)

            # With --skip-budget, budget error disappears but duplicate CLAUDE.md still fails
            errs_skip = checker.check_root_guidance(root, max_agents_bytes=2400, skip_budget=True)
            self.assertEqual(len(errs_skip), 1)
            self.assertIn("CLAUDE.md must be a symlink", errs_skip[0])

    def test_catches_skill_frontmatter_and_duplicate_claude_skill(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sdir = root / ".agents" / "skills" / "demo-skill"
            sdir.mkdir(parents=True)
            (sdir / "SKILL.md").write_text("---\nname: wrong-name\ndescription: \"\"\n---\nBody\n", encoding="utf-8")
            cdir = root / ".claude" / "skills" / "demo-skill"
            cdir.mkdir(parents=True)
            (cdir / "SKILL.md").write_text("copied", encoding="utf-8")

            errs = checker.check_skill_single_source(root)
            joined = "\n".join(errs)
            self.assertIn("frontmatter name 'wrong-name' != directory 'demo-skill'", joined)
            self.assertIn("missing non-empty frontmatter 'description'", joined)
            self.assertIn("duplicate skill copy forbidden", joined)

    def test_catches_strict_doc_stale_tokens_and_unknown_cli_subcommands(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg = root / "src" / "agent_signet"
            pkg.mkdir(parents=True)
            (pkg / "cli.py").write_text(
                """
import argparse
def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("serve")
""",
                encoding="utf-8",
            )
            (root / "CONTRIBUTING.md").write_text(
                "Use `hard_confirm_tools`, read `/Users/jdoe/secrets`, and run `agent-signet fake-cmd`.\n",
                encoding="utf-8",
            )
            deploy = root / "deploy"
            deploy.mkdir()
            (deploy / "unlisted.sh").write_text("#!/bin/sh\n", encoding="utf-8")
            (root / "README.md").write_text(
                "## Deployment templates (`deploy/`)\n\nNo entries yet.\n",
                encoding="utf-8",
            )
            errs = checker.check_doc_hygiene_and_cli_refs(root, strict_docs=True)
            joined = "\n".join(errs)
            self.assertIn("hard_confirm_tools", joined)
            self.assertIn("hardcoded personal home path '/Users/jdoe/'", joined)
            self.assertIn("unknown CLI subcommand 'agent-signet fake-cmd'", joined)
            self.assertIn("deploy/unlisted.sh", joined)


if __name__ == "__main__":
    unittest.main()
