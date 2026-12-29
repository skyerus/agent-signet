"""Tests for Milestone 3: systemd host-key credentials, Hermes ledger push, and VPS two-user isolation script."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from agent_signet.alignment import JudgeConfig
from agent_signet.host_auth import has_host_key, host_headers
from agent_signet.server import SignetContext, create_server

ROOT = Path(__file__).resolve().parents[1]


class TestVpsIsolation(unittest.TestCase):
    def test_host_auth_reads_systemd_credentials_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            cred_dir = Path(tmp)
            key_hex = "ab" * 32
            (cred_dir / "signet-host-key-vps").write_text(key_hex + "\n", encoding="ascii")
            with patch.dict(
                os.environ,
                {
                    "SIGNET_HOST_KEY_FILE": "",
                    "SIGNET_HOST_KEY_CREDENTIAL": "signet-host-key-vps",
                    "CREDENTIALS_DIRECTORY": str(cred_dir),
                },
                clear=False,
            ):
                self.assertTrue(has_host_key())
                hdrs = host_headers("/v1/evaluate", b"{}")
                self.assertIn("X-Signet-Host", hdrs)

            # Path traversal in credential name is rejected
            with patch.dict(
                os.environ,
                {
                    "SIGNET_HOST_KEY_FILE": "",
                    "SIGNET_HOST_KEY_CREDENTIAL": "../escape",
                    "CREDENTIALS_DIRECTORY": str(cred_dir),
                },
                clear=False,
            ):
                with self.assertRaises(ValueError):
                    host_headers("/v1/evaluate", b"{}")

    def test_hermes_pre_llm_call_pushes_to_hub_ledger_with_systemd_credential(self):
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        import adapters.hermes as hermes_adapter

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ctx = SignetContext(root, judge_config=JudgeConfig(provider="heuristic"))
            self.addCleanup(ctx.close)
            _, token = ctx.store.create_agent("vps-hermes", "VPS Hermes", [])
            srv = create_server("127.0.0.1", 0, ctx)
            self.addCleanup(srv.server_close)
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            self.addCleanup(srv.shutdown)
            url = f"http://127.0.0.1:{srv.server_address[1]}"

            cred_dir = root / "creds"
            cred_dir.mkdir()
            (cred_dir / "signet-host-key-vps-hermes").write_text(
                ctx.store.host_key_for_agent("vps-hermes").hex() + "\n", encoding="ascii"
            )
            with patch.dict(
                os.environ,
                {
                    "SIGNET_URL": url,
                    "SIGNET_TOKEN": token,
                    "SIGNET_HOST_KEY_FILE": "",
                    "SIGNET_HOST_KEY_CREDENTIAL": "signet-host-key-vps-hermes",
                    "CREDENTIALS_DIRECTORY": str(cred_dir),
                    "SIGNET_QUIET": "1",
                },
                clear=False,
            ):
                hermes_adapter.pre_llm_call(
                    session_id="tg-chat-42",
                    user_message="Deploy the latest verified release.",
                )
            snap = ctx.ledger.get_session_context("vps-hermes", "tg-chat-42", require_open_turn=True)
            self.assertIsNotNone(snap)
            self.assertEqual(snap["user_messages"], ["Deploy the latest verified release."])

            # Multi-profile auto-resolution: HERMES_HOME=<root>/profiles/rack without explicit SIGNET_HOST_KEY_CREDENTIAL
            _, rack_tok = ctx.store.create_agent("vps-rack", "VPS Rack", [])
            (cred_dir / "signet-host-key-rack").write_text(
                ctx.store.host_key_for_agent("vps-rack").hex() + "\n", encoding="ascii"
            )
            rack_home = root / "profiles" / "rack"
            rack_home.mkdir(parents=True)
            with patch.dict(
                os.environ,
                {
                    "SIGNET_URL": url,
                    "SIGNET_TOKEN": rack_tok,
                    "SIGNET_HOST_KEY_FILE": "",
                    "SIGNET_HOST_KEY_CREDENTIAL": "",
                    "HERMES_HOME": str(rack_home),
                    "CREDENTIALS_DIRECTORY": str(cred_dir),
                    "SIGNET_QUIET": "1",
                },
                clear=False,
            ):
                hermes_adapter.pre_llm_call(session_id="rack-chat-1", user_message="Check Rack builds.")
            rack_snap = ctx.ledger.get_session_context("vps-rack", "rack-chat-1", require_open_turn=True)
            self.assertIsNotNone(rack_snap)
            self.assertEqual(rack_snap["user_messages"], ["Check Rack builds."])

    def test_vps_isolate_script_syntax_and_dry_run(self):
        script = ROOT / "deploy" / "vps-isolate.sh"
        subprocess.run(["bash", "-n", str(script)], check=True)
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "preview"
            res = subprocess.run(
                [
                    "bash",
                    str(script),
                    "--dry-run",
                    "--out-dir",
                    str(out_dir),
                    "--agents",
                    "hermes-main riptide-vps",
                    "--units",
                    "hermes-gateway.service riptide-acp-daemon.service",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("DRY RUN complete", res.stdout)
            wrapper = (out_dir / "bin" / "signet-exec-as-agent").read_text("utf-8")
            self.assertIn("agent-exec", wrapper)
            self.assertIn("bwrap", wrapper)
            sudoers = (out_dir / "sudoers.d" / "signet-agent-exec").read_text("utf-8")
            self.assertIn("env_reset, !setenv", sudoers)
            dropin = (out_dir / "systemd" / "hermes-gateway.service.signet-isolation.conf").read_text("utf-8")
            self.assertIn("User=signet-host", dropin)
            self.assertIn("NoNewPrivileges=yes", dropin)
            self.assertIn("LoadCredentialEncrypted=signet-host-key-hermes-main:", dropin)
            self.assertIn("LoadCredentialEncrypted=signet-host-key-riptide-vps:", dropin)

    def test_vps_split_ops_script_syntax_and_no_docker_escalation(self):
        script = ROOT / "deploy" / "vps-split-ops.sh"
        self.assertTrue(script.is_file())
        subprocess.run(["bash", "-n", str(script)], check=True)
        res = subprocess.run(
            ["bash", str(script)],
            env={**os.environ, "DRY_RUN": "1", "OPS_SSH_PUBKEY": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest ops@test"},
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("Provisioning 'ops' user", res.stdout)
        self.assertNotIn("usermod -aG docker", res.stdout)
        self.assertNotIn("agent-signet.service", script.read_text("utf-8").split("Cmnd_Alias OPS_APP_SYSTEMCTL")[1])


if __name__ == "__main__":
    unittest.main()
