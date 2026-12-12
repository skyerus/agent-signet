"""Test-only isolated host setup for the existing approval flow tests."""

import os
from unittest.mock import patch
from urllib.parse import urlsplit

from agent_signet.host_auth import host_headers


def use_host(case, agent_id):
    path = case.ctx.data_dir / "test-host.key"
    path.write_text(case.ctx.store.host_key_for_agent(agent_id).hex(), encoding="ascii")
    env = patch.dict(os.environ, SIGNET_HOST_KEY_FILE=str(path), SIGNET_TEST_HOST="1")
    env.start()
    case.addCleanup(env.stop)


def evaluation_headers(url, data):
    path = urlsplit(url).path
    if os.environ.get("SIGNET_TEST_HOST") and path in ("/v1/evaluate", "/v1/browser/evaluate"):
        return host_headers(path, data)
    return {}
