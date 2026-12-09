"""Regression tests for cross-process SQLite cache invalidation in SignetStore."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from agent_signet.crypto import SecretBox, load_or_create_master_key
from agent_signet.storage import SignetStore


class TestCrossProcessCacheInvalidation(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="signet-cache-test-"))
        self.db_path = self.tmp / "signet.db"
        self.key_path = self.tmp / "master.key"
        self.box = SecretBox(load_or_create_master_key(self.key_path))
        self.daemon_store = SignetStore(self.db_path, self.box)
        self.cli_store = SignetStore(self.db_path, self.box)

    def tearDown(self) -> None:
        self.daemon_store.close()
        self.cli_store.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_cross_connection_rotate_token_invalidates_cached_token(self) -> None:
        _, tok1 = self.daemon_store.create_agent(
            agent_id="eric-win",
            name="Eric",
            grants=[{"integration": "google-workspace", "instance": "sable-house"}],
        )
        # Populate daemon_store._agent_auth_cache with tok1
        self.assertIsNotNone(self.daemon_store.authenticate_agent(tok1))

        # Rotate via a separate connection (simulating CLI `agent-signet rotate-token`)
        rotated = self.cli_store.rotate_agent_token("eric-win")
        self.assertIsNotNone(rotated)
        assert rotated is not None
        _, tok2 = rotated

        # Daemon store must immediately reject tok1 and accept tok2
        self.assertIsNone(self.daemon_store.authenticate_agent(tok1))
        authed = self.daemon_store.authenticate_agent(tok2)
        self.assertIsNotNone(authed)
        assert authed is not None
        self.assertEqual(authed["id"], "eric-win")

    def test_cross_connection_revoke_and_grants_invalidate_cached_token(self) -> None:
        _, tok = self.daemon_store.create_agent(
            agent_id="temp-agent",
            name="Temp",
            grants=[{"integration": "demo-mail", "instance": "default"}],
        )
        authed = self.daemon_store.authenticate_agent(tok)
        self.assertIsNotNone(authed)
        assert authed is not None
        self.assertEqual(len(authed["grants"]), 1)

        # Updating grants from another connection must invalidate cached grants
        self.cli_store.update_agent_grants("temp-agent", [])
        authed2 = self.daemon_store.authenticate_agent(tok)
        self.assertIsNotNone(authed2)
        assert authed2 is not None
        self.assertEqual(authed2["grants"], [])

        # Revoking from another connection must immediately reject cached token
        self.assertTrue(self.cli_store.revoke_agent("temp-agent"))
        self.assertIsNone(self.daemon_store.authenticate_agent(tok))

    def test_cross_connection_upstream_mutation_invalidates_upstream_cache(self) -> None:
        # Warm daemon_store._upstream_cache
        self.assertEqual(self.daemon_store.list_upstreams(), [])

        self.cli_store.upsert_upstream(
            integration_id="demo-mail",
            instance_id="default",
            transport="builtin_demo",
            config={},
        )
        upstreams = self.daemon_store.list_upstreams()
        self.assertEqual([u["id"] for u in upstreams], ["demo-mail/default"])

        self.assertTrue(self.cli_store.delete_upstream("demo-mail/default"))
        self.assertEqual(self.daemon_store.list_upstreams(), [])


if __name__ == "__main__":
    unittest.main()
