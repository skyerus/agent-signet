from __future__ import annotations

import os
import stat
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEPLOY_SCRIPT = ROOT / "deploy" / "vps-deploy.sh"
SPLIT_OPS_SCRIPT = ROOT / "deploy" / "vps-split-ops.sh"


def _make_fake_release_tar(dest_tar: Path, marker: str) -> None:
    with tempfile.TemporaryDirectory(prefix="signet-rel-src-") as src:
        sroot = Path(src)
        (sroot / "src" / "agent_signet").mkdir(parents=True)
        (sroot / "adapters").mkdir(parents=True)
        (sroot / "deploy").mkdir(parents=True)
        (sroot / "src" / "agent_signet" / "__init__.py").write_text(f"VERSION = {marker!r}\n", encoding="utf-8")
        (sroot / "adapters" / "codemode_bridge.py").write_text("# bridge\n", encoding="utf-8")
        (sroot / "deploy" / "vps-deploy.sh").write_text(DEPLOY_SCRIPT.read_text("utf-8"), encoding="utf-8")
        with tarfile.open(dest_tar, "w") as tf:
            for item in sorted(sroot.rglob("*")):
                tf.add(item, arcname=item.relative_to(sroot))


def _populate_mcp_node(mcp_node_dir: Path, bins: tuple[str, ...] = ("mcp-server-supabase", "netlify-mcp", "porkbun-mcp")) -> None:
    bin_dir = mcp_node_dir / "node_modules" / ".bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    for b in bins:
        p = bin_dir / b
        p.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        p.chmod(p.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


class TestVpsDeployMcpNodeSafety(unittest.TestCase):
    def test_migrates_in_tree_mcp_node_and_preserves_across_repeated_tar_deploys(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-vps-deploy-") as td:
            root = Path(td)
            code_dir = root / "agent-signet"
            persist_dir = root / "agent-signet-mcp-node"
            (code_dir / "src" / "agent_signet").mkdir(parents=True)
            (code_dir / "src" / "agent_signet" / "__init__.py").write_text("VERSION = 'v0'\n", encoding="utf-8")
            _populate_mcp_node(code_dir / "mcp-node")

            tar_v1 = root / "v1.tar"
            tar_v2 = root / "v2.tar"
            _make_fake_release_tar(tar_v1, "v1")
            _make_fake_release_tar(tar_v2, "v2")

            # 1. First deploy via --tar-stdin migrates in-tree mcp-node -> persist_dir and symlinks it
            proc1 = subprocess.run(
                [
                    "bash",
                    str(DEPLOY_SCRIPT),
                    "--tar-stdin",
                    "--code-dir",
                    str(code_dir),
                    "--mcp-node-dir",
                    str(persist_dir),
                    "--no-restart",
                    "--no-chown",
                ],
                input=tar_v1.read_bytes(),
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc1.returncode, 0, proc1.stderr.decode("utf-8", errors="replace"))
            self.assertIn("VERSION = 'v1'", (code_dir / "src" / "agent_signet" / "__init__.py").read_text("utf-8"))
            self.assertTrue((code_dir / "mcp-node").is_symlink())
            self.assertEqual(os.readlink(code_dir / "mcp-node"), str(persist_dir))
            for b in ("mcp-server-supabase", "netlify-mcp", "porkbun-mcp"):
                self.assertTrue(os.access(code_dir / "mcp-node" / "node_modules" / ".bin" / b, os.X_OK), b)

            # 2. Second deploy via --tarball swaps code atomically while keeping mcp-node intact
            proc2 = subprocess.run(
                [
                    "bash",
                    str(DEPLOY_SCRIPT),
                    "--tarball",
                    str(tar_v2),
                    "--code-dir",
                    str(code_dir),
                    "--mcp-node-dir",
                    str(persist_dir),
                    "--no-restart",
                    "--no-chown",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc2.returncode, 0, proc2.stderr)
            self.assertIn("VERSION = 'v2'", (code_dir / "src" / "agent_signet" / "__init__.py").read_text("utf-8"))
            self.assertTrue((code_dir / "mcp-node").is_symlink())
            self.assertEqual(os.readlink(code_dir / "mcp-node"), str(persist_dir))
            for b in ("mcp-server-supabase", "netlify-mcp", "porkbun-mcp"):
                self.assertTrue(os.access(code_dir / "mcp-node" / "node_modules" / ".bin" / b, os.X_OK), b)

    def test_rescues_mcp_node_from_backup_when_missing(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-vps-rescue-") as td:
            root = Path(td)
            code_dir = root / "agent-signet"
            persist_dir = root / "agent-signet-mcp-node"
            bak_dir = root / "agent-signet.bak.1797115039"
            (code_dir / "src" / "agent_signet").mkdir(parents=True)
            _populate_mcp_node(bak_dir / "mcp-node")

            tar_v1 = root / "v1.tar"
            _make_fake_release_tar(tar_v1, "rescued")

            proc = subprocess.run(
                [
                    "bash",
                    str(DEPLOY_SCRIPT),
                    "--tarball",
                    str(tar_v1),
                    "--code-dir",
                    str(code_dir),
                    "--mcp-node-dir",
                    str(persist_dir),
                    "--no-restart",
                    "--no-chown",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Rescuing mcp-node from backup", proc.stdout)
            self.assertTrue((code_dir / "mcp-node").is_symlink())
            for b in ("mcp-server-supabase", "netlify-mcp", "porkbun-mcp"):
                self.assertTrue(os.access(code_dir / "mcp-node" / "node_modules" / ".bin" / b, os.X_OK), b)

    def test_aborts_before_swap_when_required_mcp_bin_missing(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-vps-abort-") as td:
            root = Path(td)
            code_dir = root / "agent-signet"
            persist_dir = root / "agent-signet-mcp-node"
            (code_dir / "src" / "agent_signet").mkdir(parents=True)
            (code_dir / "src" / "agent_signet" / "__init__.py").write_text("VERSION = 'keep-me'\n", encoding="utf-8")
            # Missing porkbun-mcp!
            _populate_mcp_node(persist_dir, bins=("mcp-server-supabase", "netlify-mcp"))

            tar_v1 = root / "v1.tar"
            _make_fake_release_tar(tar_v1, "should-not-swap")

            proc = subprocess.run(
                [
                    "bash",
                    str(DEPLOY_SCRIPT),
                    "--tarball",
                    str(tar_v1),
                    "--code-dir",
                    str(code_dir),
                    "--mcp-node-dir",
                    str(persist_dir),
                    "--no-restart",
                    "--no-chown",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("porkbun-mcp", proc.stderr)
            # Original live directory must remain untouched
            self.assertIn("VERSION = 'keep-me'", (code_dir / "src" / "agent_signet" / "__init__.py").read_text("utf-8"))

    def test_verify_only_migrates_without_swapping_and_split_ops_dry_run(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-vps-verify-") as td:
            root = Path(td)
            code_dir = root / "agent-signet"
            persist_dir = root / "agent-signet-mcp-node"
            (code_dir / "src" / "agent_signet").mkdir(parents=True)
            (code_dir / "src" / "agent_signet" / "__init__.py").write_text("VERSION = 'stay'\n", encoding="utf-8")
            _populate_mcp_node(code_dir / "mcp-node")

            proc = subprocess.run(
                [
                    "bash",
                    str(DEPLOY_SCRIPT),
                    "--verify-only",
                    "--code-dir",
                    str(code_dir),
                    "--mcp-node-dir",
                    str(persist_dir),
                    "--no-chown",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue((code_dir / "mcp-node").is_symlink())
            self.assertIn("VERSION = 'stay'", (code_dir / "src" / "agent_signet" / "__init__.py").read_text("utf-8"))

        dry = subprocess.run(
            ["bash", str(SPLIT_OPS_SCRIPT)],
            env={**os.environ, "DRY_RUN": "1"},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(dry.returncode, 0, dry.stderr)
        self.assertIn("SIGNET_MCP_NODE_DIR", SPLIT_OPS_SCRIPT.read_text("utf-8"))


if __name__ == "__main__":
    unittest.main()
