"""Tests for bounded multi-upstream refresh, targeted signet_search refresh, and read-only T3 fast-paths."""

from __future__ import annotations

import http.server
import json
import os
import socketserver
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
ADAPTERS_DIR = REPO_ROOT / "adapters"
for p in (str(SRC_DIR), str(ADAPTERS_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from agent_signet.alignment import JudgeConfig
from agent_signet.crypto import SecretBox
from agent_signet.guard import LocalGuardEngine
from agent_signet.server import SignetContext, create_server
from agent_signet.storage import SignetStore
from agent_signet.upstreams import UpstreamManager
import codemode_bridge


class _SlowOrFastMCPHandler(http.server.BaseHTTPRequestHandler):
    delay_seconds: float = 0.0
    tools_payload: list[dict[str, Any]] = []
    request_count: int = 0

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:  # noqa: N802
        type(self).request_count += 1
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        req = json.loads(raw.decode("utf-8"))
        if self.delay_seconds > 0:
            time.sleep(self.delay_seconds)
        method = req.get("method")
        req_id = req.get("id")
        if method == "initialize":
            body = json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2025-06-18"}}).encode()
        elif method == "tools/list":
            body = json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"tools": self.tools_payload}}).encode()
        else:
            body = json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Mcp-Session-Id", "sess-test")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except BrokenPipeError:
            pass


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    request_queue_size = 64


def _start_mock_mcp(delay: float, tools: list[dict[str, Any]]) -> tuple[_ThreadingHTTPServer, str, type]:
    class Handler(_SlowOrFastMCPHandler):
        delay_seconds = delay
        tools_payload = list(tools)
        request_count = 0

    srv = _ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}/mcp", Handler


class GuardReadOnlyScheduledTasksTest(unittest.TestCase):
    def test_list_scheduled_tasks_fast_passes_while_mutations_go_to_stage_b(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "guard.json"
            ws = Path(td) / "ws"
            ws.mkdir()
            engine = LocalGuardEngine(config_path=cfg, judge_config=JudgeConfig(provider="heuristic"))
            try:
                ro = engine.evaluate(
                    tool_name="mcp_t3-code_tool_call",
                    tool_args={"name": "list_scheduled_tasks", "arguments": {}},
                    user_messages=["Check active tasks"],
                    conversation_id="conv-sched",
                    workspace_roots=[str(ws)],
                )
                self.assertEqual(ro["stage"], "fast_path_readonly_mcp")
                self.assertEqual(ro["decision"], "auto_approve")

                for mut_name in ("schedule_task", "delete_scheduled_task", "run_scheduled_task_now"):
                    mut = engine.evaluate(
                        tool_name="mcp_t3-code_tool_call",
                        tool_args={"name": mut_name, "arguments": {}},
                        user_messages=["Check active tasks"],
                        conversation_id="conv-sched",
                        workspace_roots=[str(ws)],
                    )
                    self.assertEqual(mut["stage"], "guard_judge:heuristic", mut_name)
            finally:
                engine.close()


class UpstreamListToolsTimeoutTest(unittest.TestCase):
    def test_http_list_tools_honors_timeout_override_without_retrying_timeouts(self) -> None:
        srv, url, handler_cls = _start_mock_mcp(
            delay=1.2,
            tools=[{"name": "slow_tool", "description": "Slow", "inputSchema": {"type": "object"}}],
        )
        try:
            with tempfile.TemporaryDirectory() as td:
                box = SecretBox(b"k" * 32)
                store = SignetStore(Path(td) / "signet.db", box)
                mgr = UpstreamManager(store, data_dir=Path(td), schema_cache_ttl_seconds=0.0, secret_box=box)
                try:
                    up = {
                        "id": "slow/default",
                        "integration_id": "slow",
                        "instance_id": "default",
                        "transport": "http",
                        "account_id": None,
                        "config": {"url": url, "timeout": 30},
                    }
                    t0 = time.monotonic()
                    with self.assertRaises(Exception):
                        mgr.list_tools(up, force=True, timeout_override=0.25)
                    elapsed = time.monotonic() - t0
                    self.assertLess(elapsed, 0.9, f"Expected single fast timeout, took {elapsed:.2f}s")
                    self.assertEqual(handler_cls.request_count, 1, "Should not retry after timeout during discovery")
                finally:
                    mgr.shutdown()
                    store.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_stdio_list_tools_honors_timeout_override_and_recovers_healthy_stdio(self) -> None:
        hang_script = (
            "import sys, time\n"
            "for line in sys.stdin:\n"
            "    time.sleep(10)\n"
        )
        fast_script = (
            "import sys, json\n"
            "for line in sys.stdin:\n"
            "    req = json.loads(line)\n"
            "    if req.get('method') == 'notifications/initialized':\n"
            "        continue\n"
            "    rid = req.get('id')\n"
            "    if req.get('method') == 'initialize':\n"
            "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','method':'notifications/log','params':{}}) + '\\n')\n"
            "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':rid,'result':{'protocolVersion':'2025-06-18'}}) + '\\n')\n"
            "        sys.stdout.flush()\n"
            "    elif req.get('method') == 'tools/list':\n"
            "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':rid,'result':{'tools':[{'name':'ping','description':'ok ✓','inputSchema':{'type':'object'}}]}}) + '\\n')\n"
            "        sys.stdout.flush()\n"
        )
        with tempfile.TemporaryDirectory() as td:
            box = SecretBox(b"k" * 32)
            store = SignetStore(Path(td) / "signet.db", box)
            mgr = UpstreamManager(store, data_dir=Path(td), schema_cache_ttl_seconds=0.0, secret_box=box)
            try:
                hang_up = {
                    "id": "hung/default",
                    "integration_id": "hung",
                    "instance_id": "default",
                    "transport": "stdio",
                    "account_id": None,
                    "config": {"command": sys.executable, "args": ["-u", "-c", hang_script]},
                }
                t0 = time.monotonic()
                with self.assertRaises(TimeoutError):
                    mgr.list_tools(hang_up, force=True, timeout_override=0.25)
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 1.2, f"Hung stdio should time out quickly, took {elapsed:.2f}s")
                self.assertNotIn("hung/default", mgr._stdio_procs)

                fast_up = {
                    "id": "fast/default",
                    "integration_id": "fast",
                    "instance_id": "default",
                    "transport": "stdio",
                    "account_id": None,
                    "config": {"command": sys.executable, "args": ["-u", "-c", fast_script]},
                }
                tools = mgr.list_tools(fast_up, force=True, timeout_override=5.0)
                self.assertEqual([t["name"] for t in tools], ["ping"])
                self.assertEqual(tools[0]["description"], "ok ✓")
            finally:
                mgr.shutdown()
                store.close()


class ServerMultiUpstreamRefreshPoolTest(unittest.TestCase):
    def test_tools_pool_parallelism_and_bounded_refresh_timeout(self) -> None:
        fast_srv, fast_url, _ = _start_mock_mcp(
            delay=0.02,
            tools=[{"name": "list_media", "description": "List IG media", "inputSchema": {"type": "object"}}],
        )
        slow_srv, slow_url, _ = _start_mock_mcp(
            delay=2.5,
            tools=[{"name": "never_returned", "description": "Hung", "inputSchema": {"type": "object"}}],
        )
        old_env = os.environ.get("SIGNET_TOOLS_LIST_REFRESH_TIMEOUT")
        os.environ["SIGNET_TOOLS_LIST_REFRESH_TIMEOUT"] = "0.75"
        try:
            with tempfile.TemporaryDirectory() as td:
                ctx = SignetContext(Path(td), REPO_ROOT / "integrations")
                try:
                    self.assertGreaterEqual(ctx._tools_pool._max_workers, 24)
                    # Register 12 fast upstreams + 1 hung upstream to confirm 1-wave parallelism + bounded timeout
                    for i in range(12):
                        ctx.store.upsert_upstream(
                            f"fast{i}",
                            "default",
                            "http",
                            {"url": fast_url, "timeout": 30},
                            account_id=None,
                        )
                    ctx.store.upsert_upstream(
                        "hung",
                        "default",
                        "http",
                        {"url": slow_url, "timeout": 30},
                        account_id=None,
                    )
                    _, agent_token = ctx.store.create_agent(
                        "bench-agent",
                        "Bench Agent",
                        grants=[{"integration": "*", "instance": "*", "access": "rw"}],
                    )
                    server = create_server("127.0.0.1", 0, ctx)
                    port = server.server_address[1]
                    th = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
                    th.start()
                    try:
                        import urllib.request

                        req = urllib.request.Request(
                            f"http://127.0.0.1:{port}/mcp",
                            data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"refresh": True}}).encode(),
                            headers={
                                "Content-Type": "application/json",
                                "Authorization": f"Bearer {agent_token}",
                            },
                            method="POST",
                        )
                        t0 = time.monotonic()
                        with urllib.request.urlopen(req, timeout=10) as resp:
                            payload = json.loads(resp.read().decode("utf-8"))
                        elapsed = time.monotonic() - t0
                        tools = payload["result"]["tools"]
                        names = {t["name"] for t in tools}
                        self.assertEqual(len(names), 12)
                        self.assertIn("fast0__default__list_media", names)
                        self.assertIn("fast11__default__list_media", names)
                        self.assertNotIn("hung__default__never_returned", names)
                        self.assertLess(elapsed, 1.8, f"Multi-upstream refresh should be bounded by 0.75s override, took {elapsed:.2f}s")
                    finally:
                        server.shutdown()
                        server.server_close()
                finally:
                    ctx.close()
        finally:
            if old_env is None:
                os.environ.pop("SIGNET_TOOLS_LIST_REFRESH_TIMEOUT", None)
            else:
                os.environ["SIGNET_TOOLS_LIST_REFRESH_TIMEOUT"] = old_env
            fast_srv.shutdown()
            fast_srv.server_close()
            slow_srv.shutdown()
            slow_srv.server_close()


class BridgeTargetedSearchRefreshTest(unittest.TestCase):
    def _make_bridge(self) -> codemode_bridge.CodeModeBridge:
        bridge = codemode_bridge.CodeModeBridge.__new__(codemode_bridge.CodeModeBridge)
        bridge.hub_url = "http://127.0.0.1:8787"
        bridge.token = "tok"
        bridge.hub_pool = None
        bridge._rpc_id = 0
        bridge._cached_tools = []
        bridge._cache_expires = 0.0
        bridge._upstream_cache = {}
        bridge._wire_index = {}
        bridge._last_fetch_from_cache = False
        bridge._toc_cache = None
        bridge._scope_metadata = {}
        bridge._cached_peers = []
        bridge._peers_cache_expires = 0.0
        bridge._telemetry_lock = threading.Lock()
        bridge._emit_telemetry = lambda *a, **kw: None  # type: ignore[method-assign]
        return bridge

    def test_unfiltered_refresh_for_integration_query_targets_only_that_integration_without_recall_loss(self) -> None:
        bridge = self._make_bridge()
        rpc_calls: list[dict[str, Any]] = []

        def fake_build_meta() -> list[dict[str, Any]]:
            bridge._scope_metadata = {
                "instagram/dev": "Instagram Dev",
                "instagram/stream-archives": "Stream Archives",
                "netlify/rack": "Netlify Rack",
                "youtube/innerscape": "YouTube Innerscape",
            }
            return []

        def fake_fetch_peers(force: bool = False) -> list[dict[str, Any]]:
            return []

        def fake_post(path: str, payload: dict[str, Any], timeout: int = 45) -> dict[str, Any]:
            params = dict(payload.get("params") or {})
            rpc_calls.append(params)
            if params.get("upstream") == "instagram" and params.get("refresh"):
                return {
                    "result": {
                        "tools": [
                            {
                                "name": "instagram__stream-archives__publish_reel",
                                "description": "Publish an Instagram Reel",
                                "inputSchema": {"type": "object", "properties": {"video_url": {"type": "string"}}},
                                "annotations": {"readOnlyHint": False},
                            },
                            {
                                "name": "instagram__dev__get_media",
                                "description": "Get Instagram media",
                                "inputSchema": {"type": "object", "properties": {"media_id": {"type": "string"}}},
                                "annotations": {"readOnlyHint": True},
                            },
                        ]
                    }
                }
            if not params.get("upstream") and not params.get("refresh"):
                # Fast Hub SQLite schema cache for unrelated integrations (including one mentioning instagram!)
                return {
                    "result": {
                        "tools": [
                            {
                                "name": "instagram__dev__get_media",
                                "description": "Get Instagram media (stale)",
                                "inputSchema": {"type": "object", "properties": {}},
                            },
                            {
                                "name": "netlify__rack__sync_instagram_embed",
                                "description": "Sync instagram embed preview",
                                "inputSchema": {"type": "object", "properties": {}},
                                "annotations": {"readOnlyHint": False},
                            },
                        ]
                    }
                }
            raise AssertionError(f"Unexpected full unfiltered refresh call: {params}")

        bridge.build_meta_tools = fake_build_meta  # type: ignore[method-assign]
        bridge.fetch_peers = fake_fetch_peers  # type: ignore[method-assign]
        bridge._post = fake_post  # type: ignore[method-assign]

        res = bridge.handle_search({"query": "instagram", "refresh": True})
        text = res["content"][0]["text"]
        self.assertIn("instagram/stream-archives:publish_reel", text)
        self.assertIn("netlify/rack:sync_instagram_embed", text)
        # Must NOT have issued an unfiltered refresh=True across all upstreams!
        self.assertEqual(rpc_calls, [{"upstream": "instagram", "refresh": True}, {}])

    def test_generic_or_multi_integration_refresh_still_refreshes_all_upstreams(self) -> None:
        bridge = self._make_bridge()
        rpc_calls: list[dict[str, Any]] = []

        def fake_build_meta() -> list[dict[str, Any]]:
            bridge._scope_metadata = {
                "instagram/dev": "Instagram Dev",
                "youtube/innerscape": "YouTube Innerscape",
            }
            return []

        bridge.build_meta_tools = fake_build_meta  # type: ignore[method-assign]
        bridge.fetch_peers = lambda force=False: []  # type: ignore[method-assign]

        def fake_post(path: str, payload: dict[str, Any], timeout: int = 45) -> dict[str, Any]:
            rpc_calls.append(dict(payload.get("params") or {}))
            return {"result": {"tools": []}}

        bridge._post = fake_post  # type: ignore[method-assign]

        bridge.handle_search({"query": "upload video", "refresh": True})
        bridge.handle_search({"query": "instagram youtube", "refresh": True})
        self.assertEqual(rpc_calls, [{"refresh": True}, {"refresh": True}])


if __name__ == "__main__":
    unittest.main()
