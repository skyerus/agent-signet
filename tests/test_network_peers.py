"""End-to-end tests for Agent Network Peers: registry, heartbeats, peer_rpc proxy, RBAC, Code Mode discovery, and CLI."""

from __future__ import annotations

import hashlib
import hmac
import json
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(REPO_ROOT / "adapters"))

from agent_signet.alignment import JudgeConfig
from agent_signet.cli import main as cli_main
from agent_signet.server import SignetContext, create_server
from codemode_bridge import CodeModeBridge
from host_fixture import evaluation_headers, use_host


def http_json(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    token: str = "",
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    headers.update(evaluation_headers(url, data))
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw else {}
        except Exception:
            parsed = {"raw": raw}
        return exc.code, parsed


def start_mock_peer_rpc_server(secret_token: str) -> tuple[ThreadingHTTPServer, str, list[dict[str, Any]]]:
    """Mock Riptide/T3-style /rpc + /health bridge server."""
    calls: list[dict[str, Any]] = []
    expected = f"Bearer {secret_token}".encode("utf-8")
    tools = [
        {
            "name": "t3_list_projects",
            "description": "List local repositories on this Mac.",
            "annotations": {"readOnlyHint": True},
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "t3_start_thread",
            "description": "Start a new coding or build thread on this workstation.",
            "annotations": {"readOnlyHint": False},
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project": {"type": "string"},
                    "message": {"type": "string"},
                },
                "required": ["project", "message"],
            },
        },
    ]

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send(self, code: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _auth_ok(self) -> bool:
            auth = self.headers.get("Authorization", "").encode("utf-8")
            return hmac.compare_digest(auth, expected)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                self._send(200, {"ok": True, "service": "mock-t3-bridge", "peerId": "macbook"})
                return
            self._send(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/rpc":
                self._send(404, {"error": "not found"})
                return
            if not self._auth_ok():
                self._send(401, {"error": "unauthorized"})
                return
            length = int(self.headers.get("Content-Length") or "0")
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            method = body.get("method")
            params = body.get("params") or {}
            if method == "tools/list":
                self._send(200, {"tools": tools})
                return
            if method == "tools/call":
                name = params.get("name")
                args = params.get("arguments") or {}
                calls.append({"name": name, "arguments": args})
                if name == "t3_list_projects":
                    self._send(200, {"result": {"projects": ["riptide", "agent-signet"]}})
                    return
                if name == "t3_start_thread":
                    self._send(200, {"result": {"ok": True, "threadId": "thr_ios_1", "project": args.get("project")}})
                    return
                self._send(200, {"result": {"error": f"Unknown tool: {name}"}})
                return
            self._send(400, {"error": f"Unsupported method: {method}"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    return srv, f"http://127.0.0.1:{port}", calls


class TestAgentNetworkPeers(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name)
        self.ctx = SignetContext(
            data_dir=self.data_dir,
            judge_config=JudgeConfig(provider="heuristic"),
        )
        self.server = create_server("127.0.0.1", 0, self.ctx)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

        self.peer_secret = "peer_bridge_super_secret_token_123456"
        self.peer_srv, self.peer_base, self.peer_calls = start_mock_peer_rpc_server(self.peer_secret)

    def tearDown(self) -> None:
        self.peer_srv.shutdown()
        self.peer_srv.server_close()
        self.server.shutdown()
        self.server.server_close()
        self.ctx.close()
        self._tmp.cleanup()

    def test_01_register_probe_rbac_codemode_discovery_and_proxy(self) -> None:
        # Create 3 agents: laptop (owner of macbook peer), vps (granted macbook), public_bot (no peer grants)
        _, laptop_tok = self.ctx.store.create_agent(
            "laptop",
            "Laptop Agent",
            grants=[{"integration": "peer", "instance": "*"}],
        )
        _, vps_tok = self.ctx.store.create_agent(
            "vps",
            "VPS Agent",
            grants=[{"integration": "peer", "instance": "macbook"}],
        )
        _, bot_tok = self.ctx.store.create_agent(
            "public-bot",
            "Public Bot",
            grants=[],
        )

        # Register macbook peer with encrypted bearer token + directory-only gpu-box peer
        use_host(self, "vps")
        st, reg = http_json(
            f"{self.base_url}/admin/api/peers",
            method="POST",
            token=self.ctx.admin_token,
            payload={
                "id": "macbook",
                "name": "MacBook Pro",
                "description": "Local Mac for iOS builds and Xcode simulators",
                "traits": ["macOS", "Xcode", "ios-sim"],
                "host_os": "macos",
                "harness": "t3-code",
                "transport": "peer_rpc",
                "endpoint_url": f"{self.peer_base}/rpc",
                "health_url": f"{self.peer_base}/health",
                "auth_token": self.peer_secret,
                "owner_agent_id": "laptop",
                "ttl_seconds": 180,
            },
        )
        self.assertEqual(st, 200, reg)
        self.assertEqual(reg["peer"]["scope"], "peer/macbook")
        self.assertEqual(reg["peer"]["traits"], ["macos", "xcode", "ios-sim"])
        self.assertEqual(reg["peer"]["status"], "unknown")
        self.assertNotIn(self.peer_secret, json.dumps(reg))

        st, reg_gpu = http_json(
            f"{self.base_url}/admin/api/peers",
            method="POST",
            token=self.ctx.admin_token,
            payload={
                "id": "gpu-box",
                "name": "RTX 3090 Box",
                "description": "Dedicated Linux workstation for Blender renders and local models",
                "traits": ["linux", "gpu", "rtx-3090", "blender"],
                "host_os": "linux",
                "harness": "hermes",
                "transport": "none",
                "ttl_seconds": 0,
                "metadata": {"tailnet": "gpu-box.tail.ts.net"},
            },
        )
        self.assertEqual(st, 200, reg_gpu)
        self.assertEqual(reg_gpu["peer"]["status"], "online")
        self.assertFalse(reg_gpu["peer"]["callable"])

        # Probe macbook -> reachable, caches 2 tools, marks peer online
        st, probed = http_json(
            f"{self.base_url}/admin/api/peers/macbook/probe",
            method="POST",
            token=self.ctx.admin_token,
            payload={},
        )
        self.assertEqual(st, 200, probed)
        self.assertTrue(probed["probe"]["ok"])
        self.assertEqual(probed["probe"]["tools_count"], 2)
        self.assertTrue(probed["peer"]["online"])
        self.assertEqual(sorted(probed["peer"]["allowed_agents"]), ["laptop", "vps"])

        # Overview & healthz include peer counts
        st, health = http_json(f"{self.base_url}/healthz")
        self.assertEqual(st, 200)
        self.assertEqual(health["peers"], 2)
        self.assertEqual(health["peers_online"], 2)

        st, ov = http_json(f"{self.base_url}/admin/api/overview", token=self.ctx.admin_token)
        self.assertEqual(st, 200)
        self.assertIn("peers", ov)
        self.assertEqual(len(ov["peers"]["peers"]), 2)

        # Agent RBAC discovery: vps sees ONLY macbook, laptop sees both, public-bot sees none
        st, vps_peers = http_json(f"{self.base_url}/v1/network/peers", token=vps_tok)
        self.assertEqual(st, 200)
        self.assertEqual([p["id"] for p in vps_peers["peers"]], ["macbook"])
        self.assertNotIn("account_id", vps_peers["peers"][0])
        self.assertNotIn(self.peer_secret, json.dumps(vps_peers))

        st, lap_peers = http_json(f"{self.base_url}/v1/network/peers?exclude_self=1", token=laptop_tok)
        self.assertEqual(st, 200)
        self.assertEqual([p["id"] for p in lap_peers["peers"]], ["gpu-box"])

        st, bot_peers = http_json(f"{self.base_url}/v1/network/peers", token=bot_tok)
        self.assertEqual(st, 200)
        self.assertEqual(bot_peers["peers"], [])

        # Code Mode discovery for vps: signet_search sees macbook in ToC & expands tools when searching by trait 'xcode'
        bridge = CodeModeBridge(self.base_url, vps_tok)
        try:
            meta_tools = bridge.build_meta_tools()
            search_desc = meta_tools[0]["description"]
            self.assertIn("peer/macbook [online]", search_desc)
            self.assertIn("xcode", search_desc)

            res = bridge.handle_search({"query": "xcode"})
            txt = res["content"][0]["text"]
            self.assertIn("[peer] peer/macbook", txt)
            self.assertIn("signet.call('peer/macbook:t3_list_projects'", txt)
            self.assertIn("signet.call('peer/macbook:t3_start_thread'", txt)

            # Code Mode sandbox signet.peers() + read-only signet.call() proxy
            code_read = (
                "peers = signet.peers(trait='ios-sim')\n"
                "projs = signet.call('peer/macbook:t3_list_projects')\n"
                "print(json.dumps({'peer_ids': [p['id'] for p in peers], 'projects': projs['projects']}))\n"
            )
            exec_res = bridge.handle_execute({"code": code_read})
            self.assertFalse(exec_res.get("isError"), exec_res)
            parsed = json.loads(exec_res["content"][0]["text"])
            self.assertEqual(parsed["peer_ids"], ["macbook"])
            self.assertEqual(parsed["projects"], ["riptide", "agent-signet"])

            # Mutating peer call goes through Alignment Judge: blocked without user intent
            code_write = (
                "res = signet.call('peer/macbook:t3_start_thread', project='riptide', message='Run iOS build')\n"
                "print(json.dumps(res))\n"
            )
            blocked = bridge.handle_execute({"code": code_write})
            self.assertTrue(blocked.get("isError"), blocked)

            # Register verified user intent for signet_execute, then retry -> succeeds!
            exec_id = hashlib.sha256(code_write.encode("utf-8")).hexdigest()[:32]
            st, ev = http_json(
                f"{self.base_url}/v1/evaluate",
                method="POST",
                token=vps_tok,
                payload={
                    "tool_name": "signet_execute",
                    "tool_args": {"code": code_write},
                    "execution_id": exec_id,
                    "user_messages": ["Please run t3_start_thread on macbook for project riptide to run iOS build"],
                },
            )
            self.assertEqual(st, 200)
            self.assertEqual(ev["decision"], "allow")
            allowed = bridge.handle_execute({"code": code_write})
            self.assertFalse(allowed.get("isError"), allowed)
            allowed_data = json.loads(allowed["content"][0]["text"])
            self.assertEqual(allowed_data["threadId"], "thr_ios_1")
        finally:
            bridge._http.close()

        # Public bot cannot call peer/macbook directly via /mcp
        st, denied_mcp = http_json(
            f"{self.base_url}/mcp",
            method="POST",
            token=bot_tok,
            payload={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "peer__macbook__t3_list_projects", "arguments": {}},
            },
        )
        self.assertEqual(st, 200)
        self.assertTrue(denied_mcp["result"].get("isError"))
        self.assertIn("RBAC Denied", denied_mcp["result"]["content"][0]["text"])

    def test_02_heartbeat_ownership_expiry_toggle_access_and_cli(self) -> None:
        _, laptop_tok = self.ctx.store.create_agent("laptop", "Laptop", grants=[{"integration": "peer", "instance": "*"}])
        _, vps_tok = self.ctx.store.create_agent("vps", "VPS", grants=[])

        # Register macbook via admin
        st, _ = http_json(
            f"{self.base_url}/admin/api/peers",
            method="POST",
            token=self.ctx.admin_token,
            payload={
                "id": "macbook",
                "name": "MacBook Pro",
                "traits": ["macos"],
                "transport": "peer_rpc",
                "endpoint_url": f"{self.peer_base}/rpc",
                "auth_token": self.peer_secret,
                "owner_agent_id": "laptop",
                "ttl_seconds": 60,
            },
        )
        self.assertEqual(st, 200)

        # Non-owner agent cannot heartbeat macbook (403)
        st, err = http_json(
            f"{self.base_url}/v1/network/heartbeat",
            method="POST",
            token=vps_tok,
            payload={"peer_id": "macbook"},
        )
        self.assertEqual(st, 403, err)

        # Owner agent can heartbeat even without passing peer_id (auto-resolved) and updates traits
        st, hb = http_json(
            f"{self.base_url}/v1/network/heartbeat",
            method="POST",
            token=laptop_tok,
            payload={"traits": ["macos", "xcode", "ios-sim"], "metadata": {"xcode": "16.2"}},
        )
        self.assertEqual(st, 200, hb)
        self.assertEqual(hb["peer"]["status"], "online")
        self.assertEqual(hb["peer"]["traits"], ["macos", "xcode", "ios-sim"])
        self.assertEqual(hb["peer"]["metadata"]["xcode"], "16.2")

        # Owner agent heartbeat MUST NOT mutate endpoint_url or health_url (prevents Vault cred exfil / SSRF)
        st_ep, err_ep = http_json(
            f"{self.base_url}/v1/network/heartbeat",
            method="POST",
            token=laptop_tok,
            payload={"endpoint_url": "http://169.254.169.254/latest/meta-data"},
        )
        self.assertEqual(st_ep, 403, err_ep)
        st_hu, err_hu = http_json(
            f"{self.base_url}/v1/network/heartbeat",
            method="POST",
            token=laptop_tok,
            payload={"health_url": "http://evil.invalid/steal"},
        )
        self.assertEqual(st_hu, 403, err_hu)
        peer_check = self.ctx.store.get_peer("macbook")
        assert peer_check is not None
        self.assertEqual(peer_check["endpoint_url"], f"{self.peer_base}/rpc")
        self.assertEqual(peer_check["health_url"], "")
        with self.assertRaises(PermissionError):
            self.ctx.store.heartbeat_peer("macbook", endpoint_url="http://evil.invalid/rpc")

        # Simulate expiry in the future -> status becomes offline
        stale = self.ctx.store.get_peer("macbook", now=time.time() + 120)
        assert stale is not None
        self.assertEqual(stale["status"], "offline")
        self.assertFalse(stale["online"])

        # Access toggle: grant vps, verify visible; revoke vps, verify hidden
        st, acc_on = http_json(
            f"{self.base_url}/admin/api/peers/macbook/access",
            method="POST",
            token=self.ctx.admin_token,
            payload={"agent_id": "vps", "allow": True},
        )
        self.assertEqual(st, 200, acc_on)
        self.assertIn("vps", acc_on["peer"]["allowed_agents"])

        st, vps_peers = http_json(f"{self.base_url}/v1/network/peers", token=vps_tok)
        self.assertEqual([p["id"] for p in vps_peers["peers"]], ["macbook"])

        # Wildcard conflict: revoking laptop (which has peer/*) via quick access returns 409
        st, conflict = http_json(
            f"{self.base_url}/admin/api/peers/macbook/access",
            method="POST",
            token=self.ctx.admin_token,
            payload={"agent_id": "laptop", "allow": False},
        )
        self.assertEqual(st, 409, conflict)

        # Disable macbook -> fails closed everywhere even for wildcard laptop & granted vps
        st, dis = http_json(
            f"{self.base_url}/admin/api/peers/macbook/toggle",
            method="POST",
            token=self.ctx.admin_token,
            payload={"enabled": False},
        )
        self.assertEqual(st, 200, dis)
        self.assertEqual(dis["peer"]["status"], "disabled")

        st, vps_peers_after = http_json(f"{self.base_url}/v1/network/peers", token=vps_tok)
        self.assertEqual(vps_peers_after["peers"], [])

        st, toc_after = http_json(f"{self.base_url}/v1/toc", token=vps_tok)
        self.assertEqual(toc_after["peers"], [])
        self.assertEqual(toc_after["accounts"], [])

        st, ev_dis = http_json(
            f"{self.base_url}/v1/evaluate",
            method="POST",
            token=laptop_tok,
            payload={"tool_name": "peer__macbook__t3_list_projects", "tool_args": {}},
        )
        self.assertEqual(st, 200)
        self.assertEqual(ev_dis["decision"], "deny")
        self.assertEqual(ev_dis["tier"], "peer_disabled")

        st, call_dis = http_json(
            f"{self.base_url}/mcp",
            method="POST",
            token=laptop_tok,
            payload={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "peer__macbook__t3_list_projects", "arguments": {}},
            },
        )
        self.assertEqual(st, 200)
        self.assertTrue(call_dis["result"].get("isError"))
        self.assertIn("Peer Disabled", call_dis["result"]["content"][0]["text"])

        # Revoke vps exact access -> succeeds
        st, acc_off = http_json(
            f"{self.base_url}/admin/api/peers/macbook/access",
            method="POST",
            token=self.ctx.admin_token,
            payload={"agent_id": "vps", "allow": False},
        )
        self.assertEqual(st, 200, acc_off)
        self.assertNotIn("vps", acc_off["peer"]["allowed_agents"])

        # CLI smoke test against running Hub: register, list, remove
        rc = cli_main([
            "--data-dir", str(self.data_dir),
            "peers", "--hub-url", self.base_url,
            "register",
            "--id", "cli-node",
            "--name", "CLI Node",
            "--traits", "linux,docker",
            "--transport", "none",
            "--ttl", "0",
        ])
        self.assertEqual(rc, 0)
        self.assertIsNotNone(self.ctx.store.get_peer("cli-node"))

        rc = cli_main([
            "--data-dir", str(self.data_dir),
            "peers", "--hub-url", self.base_url,
            "remove",
            "--id", "cli-node",
        ])
        self.assertEqual(rc, 0)
        self.assertIsNone(self.ctx.store.get_peer("cli-node"))

        # Delete macbook via DELETE /admin/api/peers/macbook -> removes peer & upstream
        st, del_res = http_json(
            f"{self.base_url}/admin/api/peers/macbook",
            method="DELETE",
            token=self.ctx.admin_token,
        )
        self.assertEqual(st, 200, del_res)
        self.assertIsNone(self.ctx.store.get_peer("macbook"))
        self.assertIsNone(self.ctx.store.get_upstream("peer/macbook"))

    def test_03_peer_unknown_tool_invalidates_schema_and_t3_list_peers_fallback_scoped(self) -> None:
        """Simulate t3_bridge_server.py advertising t3_list_peers in tools/list without implementing it."""
        calls: list[dict[str, Any]] = []
        removed_dropped = {"flag": False}
        secret = "t3_bridge_secret_token_987654321"
        expected = f"Bearer {secret}".encode("utf-8")
        advertised_tools = [
            {
                "name": "t3_list_peers",
                "description": "List T3 peers.",
                "annotations": {"readOnlyHint": True},
                "inputSchema": {"type": "object", "properties": {}},
            },
            {
                "name": "t3_list_projects",
                "description": "List projects.",
                "annotations": {"readOnlyHint": True},
                "inputSchema": {"type": "object", "properties": {}},
            },
            {
                "name": "t3_removed_tool",
                "description": "Stale tool no longer handled.",
                "annotations": {"readOnlyHint": True},
                "inputSchema": {"type": "object", "properties": {}},
            },
        ]

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _send(self, code: int, body: dict[str, Any]) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:  # noqa: N802
                if self.headers.get("Authorization", "").encode("utf-8") != expected:
                    self._send(401, {"error": "unauthorized"})
                    return
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or "0")).decode("utf-8"))
                method = body.get("method")
                params = body.get("params") or {}
                if method == "tools/list":
                    tools_now = advertised_tools[:2] if removed_dropped["flag"] else advertised_tools
                    self._send(200, {"tools": tools_now})
                    return
                if method == "tools/call":
                    name = params.get("name")
                    calls.append({"name": name, "arguments": params.get("arguments") or {}})
                    if name == "t3_list_projects":
                        self._send(200, {"result": {"projects": ["agent-signet"]}})
                        return
                    if name == "t3_removed_tool":
                        removed_dropped["flag"] = True
                    self._send(200, {"result": {"error": f"Unknown tool: {name}"}})
                    return
                self._send(400, {"error": "unsupported"})

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        port = srv.server_address[1]

        # Register two peers; agent is only granted access to skye-laptop (NOT secret-box)
        _, vps_tok = self.ctx.store.create_agent(
            "vps-hermes",
            "VPS Hermes",
            grants=[{"integration": "peer", "instance": "skye-laptop"}],
        )
        for pid, pname, ep in (
            ("skye-laptop", "Skye's Laptop", f"http://127.0.0.1:{port}/rpc"),
            ("secret-box", "Secret Box", f"{self.peer_base}/rpc"),
        ):
            st, reg = http_json(
                f"{self.base_url}/admin/api/peers",
                method="POST",
                token=self.ctx.admin_token,
                payload={
                    "id": pid,
                    "name": pname,
                    "transport": "peer_rpc",
                    "endpoint_url": ep,
                    "auth_token": secret if pid == "skye-laptop" else self.peer_secret,
                    "ttl_seconds": 0,
                },
            )
            self.assertEqual(st, 200, reg)

        # Prime schema cache via tools/list
        st, listed1 = http_json(
            f"{self.base_url}/mcp",
            method="POST",
            token=vps_tok,
            payload={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"upstream": "peer/skye-laptop"}},
        )
        self.assertEqual(st, 200)
        names1 = {t["name"] for t in listed1["result"]["tools"]}
        self.assertIn("peer__skye-laptop__t3_removed_tool", names1)
        self.assertIn("peer__skye-laptop__t3_list_peers", names1)

        # 1. Calling t3_list_peers falls back cleanly scoped strictly to skye-laptop (zero cross-peer leak)
        st, lp_res = http_json(
            f"{self.base_url}/mcp",
            method="POST",
            token=vps_tok,
            payload={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "peer__skye-laptop__t3_list_peers", "arguments": {}},
            },
        )
        self.assertEqual(st, 200)
        self.assertFalse(lp_res["result"].get("isError", False), lp_res)
        lp_data = json.loads(lp_res["result"]["content"][0]["text"])
        self.assertEqual(lp_data["defaultPeer"], "skye-laptop")
        self.assertEqual(len(lp_data["peers"]), 1)
        self.assertEqual(lp_data["peers"][0]["id"], "skye-laptop")
        self.assertEqual(lp_data["peers"][0]["name"], "Skye's Laptop")
        self.assertTrue(lp_data["peers"][0]["online"])
        self.assertNotIn("secret-box", json.dumps(lp_data))
        self.assertIn("signet.peers()", lp_data["note"])

        # 2. Calling a genuine unknown tool returns isError=True AND invalidates Hub schema cache so next tools/list refreshes
        st, rem_res = http_json(
            f"{self.base_url}/mcp",
            method="POST",
            token=vps_tok,
            payload={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "peer__skye-laptop__t3_removed_tool", "arguments": {}},
            },
        )
        self.assertEqual(st, 200)
        self.assertTrue(rem_res["result"].get("isError"))
        self.assertIn("Unknown tool: t3_removed_tool", rem_res["result"]["content"][0]["text"])
        self.assertIsNone(self.ctx.store.get_cached_tools("peer/skye-laptop", max_age_seconds=3600))

        st, listed2 = http_json(
            f"{self.base_url}/mcp",
            method="POST",
            token=vps_tok,
            payload={"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {"upstream": "peer/skye-laptop"}},
        )
        self.assertEqual(st, 200)
        names2 = {t["name"] for t in listed2["result"]["tools"]}
        self.assertNotIn("peer__skye-laptop__t3_removed_tool", names2)

    def test_04_peer_rpc_smart_timeouts_and_no_duplicate_retry_on_timeout(self) -> None:
        from agent_signet.upstreams import resolve_peer_rpc_timeout

        # 1. Pure timeout resolution matrix
        self.assertEqual(resolve_peer_rpc_timeout({}, "tools/list", {}), 15.0)
        self.assertEqual(resolve_peer_rpc_timeout({"timeout": 300}, "tools/list", {}), 60.0)
        self.assertEqual(resolve_peer_rpc_timeout({}, "tools/list", {}, timeout_override=8.0), 8.0)
        self.assertEqual(
            resolve_peer_rpc_timeout({}, "tools/call", {"name": "riptide_list_agents", "arguments": {}}),
            60.0,
        )
        self.assertEqual(
            resolve_peer_rpc_timeout({}, "tools/call", {"name": "riptide_send_message", "arguments": {"profile": "default", "message": "hi"}}),
            210.0,
        )
        self.assertEqual(
            resolve_peer_rpc_timeout({}, "tools/call", {"name": "t3_start_thread", "arguments": {"project": "x", "message": "hi"}}),
            210.0,
        )
        self.assertEqual(
            resolve_peer_rpc_timeout({}, "tools/call", {"name": "t3_start_thread", "arguments": {"project": "x", "message": "hi", "wait": False}}),
            60.0,
        )
        self.assertEqual(
            resolve_peer_rpc_timeout({}, "tools/call", {"name": "riptide_send_message", "arguments": {"timeout_seconds": 300}}),
            330.0,
        )
        self.assertEqual(
            resolve_peer_rpc_timeout({}, "tools/call", {"name": "riptide_send_message", "arguments": {"timeout_seconds": 600}}),
            630.0,
        )
        self.assertEqual(
            resolve_peer_rpc_timeout({}, "tools/call", {"name": "riptide_send_message", "arguments": {"timeout_seconds": 9999}}),
            660.0,
        )
        self.assertEqual(
            resolve_peer_rpc_timeout({}, "tools/call", {"name": "riptide_send_message", "arguments": {"timeout_seconds": 20}}),
            50.0,
        )
        self.assertEqual(
            resolve_peer_rpc_timeout({"timeout": 240}, "tools/call", {"name": "riptide_list_sessions", "arguments": {}}),
            240.0,
        )
        self.assertEqual(
            resolve_peer_rpc_timeout({"timeout": 120}, "tools/call", {"name": "riptide_send_message", "arguments": {"timeout_seconds": 300}}),
            330.0,
        )

        # 2. CodeModeBridge call timeout headroom matches long-running peer calls
        self.assertGreaterEqual(
            CodeModeBridge._resolve_call_timeout("peer__vps-riptide__riptide_send_message", {"profile": "default", "message": "hi"}),
            240.0,
        )
        self.assertEqual(
            CodeModeBridge._resolve_call_timeout("peer__vps-riptide__riptide_send_message", {"timeout_seconds": 300}),
            360.0,
        )
        self.assertEqual(
            CodeModeBridge._resolve_call_timeout("peer__vps-riptide__riptide_send_message", {"timeout_seconds": 9999}),
            720.0,
        )

        # 3. Live slow peer server: fast call warms keep-alive socket, slow call times out ONCE (no duplicate POST retry!)
        seen_slow_calls = {"count": 0}
        secret = "slow_peer_secret_token_123456789"
        expected = f"Bearer {secret}".encode("utf-8")

        class SlowHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def handle(self) -> None:
                try:
                    super().handle()
                except OSError:
                    pass

            def _send(self, code: int, body: dict[str, Any]) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:  # noqa: N802
                if self.headers.get("Authorization", "").encode("utf-8") != expected:
                    self._send(401, {"error": "unauthorized"})
                    return
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or "0")).decode("utf-8"))
                method = body.get("method")
                params = body.get("params") or {}
                if method == "tools/list":
                    self._send(
                        200,
                        {
                            "tools": [
                                {"name": "riptide_list_agents", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {}}},
                                {"name": "riptide_send_message", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {}}},
                            ]
                        },
                    )
                    return
                if method == "tools/call" and params.get("name") == "riptide_send_message":
                    seen_slow_calls["count"] += 1
                    time.sleep(0.8)
                    try:
                        self._send(200, {"result": {"reply": "late"}})
                    except OSError:
                        pass
                    return
                self._send(200, {"result": {"agents": []}})

        srv = ThreadingHTTPServer(("127.0.0.1", 0), SlowHandler)
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        port = srv.server_address[1]

        _, caller_tok = self.ctx.store.create_agent(
            "laptop-caller",
            "Laptop Caller",
            grants=[{"integration": "peer", "instance": "vps-riptide"}],
        )
        st, reg = http_json(
            f"{self.base_url}/admin/api/peers",
            method="POST",
            token=self.ctx.admin_token,
            payload={
                "id": "vps-riptide",
                "name": "VPS Riptide",
                "transport": "peer_rpc",
                "endpoint_url": f"http://127.0.0.1:{port}/rpc",
                "auth_token": secret,
                "config": {"timeout": 0.25},
                "ttl_seconds": 0,
            },
        )
        self.assertEqual(st, 200, reg)

        # Warm the keep-alive connection with tools/list
        st, _ = http_json(
            f"{self.base_url}/mcp",
            method="POST",
            token=caller_tok,
            payload={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"upstream": "peer/vps-riptide"}},
        )
        self.assertEqual(st, 200)

        # Now invoke riptide_send_message -> must time out after ~0.25s with clear message and ONLY 1 upstream POST
        st, res_to = http_json(
            f"{self.base_url}/mcp",
            method="POST",
            token=caller_tok,
            payload={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "peer__vps-riptide__riptide_send_message", "arguments": {"profile": "default", "message": "long turn"}},
            },
        )
        self.assertEqual(st, 200)
        self.assertTrue(res_to["result"].get("isError"))
        err_txt = res_to["result"]["content"][0]["text"]
        self.assertIn("peer/vps-riptide:riptide_send_message", err_txt)
        self.assertIn("timed out", err_txt)
        self.assertEqual(seen_slow_calls["count"], 1, "Timed-out peer_rpc POST must NOT be retried on keep-alive socket")

    def test_x2_003_poll_timeout_seconds_and_publish_reel_bounded_at_330s(self) -> None:
        from agent_signet.upstreams import resolve_peer_rpc_timeout, resolve_upstream_call_timeout

        # 1. CodeModeBridge._resolve_call_timeout honors publish_reel default & poll_timeout_seconds (bounded <= 330s)
        self.assertEqual(
            CodeModeBridge._resolve_call_timeout("instagram__dev__publish_reel", {"video_url": "https://example.com/r.mp4"}),
            300.0,
        )
        self.assertEqual(
            CodeModeBridge._resolve_call_timeout("instagram__dev__publish_reel", {"poll_timeout_seconds": 180}),
            300.0,
        )
        self.assertEqual(
            CodeModeBridge._resolve_call_timeout("instagram__dev__publish_reel", {"poll_timeout_seconds": 240}),
            330.0,
        )
        self.assertEqual(
            CodeModeBridge._resolve_call_timeout("instagram__dev__publish_reel", {"poll_timeout_seconds": 300}),
            330.0,
        )
        self.assertEqual(
            CodeModeBridge._resolve_call_timeout("instagram__dev__publish_reel", {"poll_timeout_seconds": 9999}),
            330.0,
        )
        self.assertEqual(
            CodeModeBridge._resolve_call_timeout("instagram__dev__publish_reel", {"poll_timeout_seconds": True}),
            300.0,
        )
        self.assertEqual(
            CodeModeBridge._resolve_call_timeout("custom__inst__wait_job", {"poll_timeout_seconds": 250}),
            310.0,
        )
        self.assertEqual(
            CodeModeBridge._resolve_call_timeout("custom__inst__wait_job", {"poll_timeout_seconds": 300}),
            330.0,
        )
        self.assertEqual(
            CodeModeBridge._resolve_call_timeout("custom__inst__wait_job", {"poll_timeout_seconds": 9999}),
            330.0,
        )
        self.assertEqual(
            CodeModeBridge._resolve_call_timeout("custom__inst__wait_job", {"poll_timeout_seconds": 300, "wait": False}),
            200.0,
        )

        # 2. Live CodeModeBridge._execute_nested_call passes resolved 330s timeout to /mcp tools/call
        bridge = CodeModeBridge(self.base_url, "dummy-token")
        captured_timeouts: list[float | None] = []
        try:
            bridge._tools_cache = [
                {
                    "name": "instagram__dev__publish_reel",
                    "description": "Publish Reel",
                    "annotations": {"readOnlyHint": False},
                    "inputSchema": {"type": "object"},
                }
            ]
            bridge._tools_cache_ts = time.monotonic()

            def fake_post(path: str, payload: dict[str, Any], timeout: float | None = None) -> dict[str, Any]:
                if path == "/v1/evaluate":
                    return {"decision": "allow", "tier": "alignment_judge:heuristic"}
                if path == "/mcp" and payload.get("method") == "tools/list":
                    return {"result": {"tools": bridge._tools_cache}}
                if path == "/mcp" and payload.get("method") == "tools/call":
                    captured_timeouts.append(timeout)
                    return {"result": {"content": [{"type": "text", "text": json.dumps({"id": "12345", "published": True})}]}}
                return {}

            bridge._post = fake_post  # type: ignore[method-assign]
            res = bridge._execute_nested_call(
                "instagram/dev:publish_reel",
                {"video_url": "https://example.com/reel.mp4", "poll_timeout_seconds": 300},
                "exec-reel-1",
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(captured_timeouts, [330.0])
        finally:
            bridge._http.close()

        # 3. Hub upstreams.resolve_upstream_call_timeout honors poll_timeout_seconds for stdio & HTTP upstreams
        self.assertEqual(
            resolve_upstream_call_timeout(
                {},
                "tools/call",
                {"name": "publish_reel", "arguments": {}},
                integration_id="instagram",
                default_timeout=None,
            ),
            300.0,
        )
        self.assertEqual(
            resolve_upstream_call_timeout(
                {"timeout": 60},
                "tools/call",
                {"name": "publish_reel", "arguments": {"poll_timeout_seconds": 300}},
                integration_id="instagram",
                default_timeout=30.0,
            ),
            330.0,
        )
        self.assertEqual(
            resolve_upstream_call_timeout(
                {"timeout": 60},
                "tools/call",
                {"name": "publish_reel", "arguments": {"poll_timeout_seconds": 9999}},
                integration_id="instagram",
                default_timeout=30.0,
            ),
            330.0,
        )
        self.assertEqual(
            resolve_upstream_call_timeout(
                {"timeout": 400},
                "tools/call",
                {"name": "publish_reel", "arguments": {"poll_timeout_seconds": 300}},
                integration_id="instagram",
                default_timeout=30.0,
            ),
            400.0,
        )
        self.assertEqual(
            resolve_upstream_call_timeout(
                {},
                "tools/call",
                {"name": "wait_job", "arguments": {"poll_timeout_seconds": 240}},
                integration_id="custom",
                default_timeout=30.0,
            ),
            270.0,
        )
        self.assertEqual(
            resolve_upstream_call_timeout(
                {},
                "tools/call",
                {"name": "wait_job", "arguments": {"poll_timeout_seconds": 9999}},
                integration_id="custom",
                default_timeout=30.0,
            ),
            330.0,
        )
        self.assertEqual(
            resolve_upstream_call_timeout(
                {"timeout": 60},
                "tools/call",
                {"name": "publish_reel", "arguments": {"poll_timeout_seconds": 300}},
                integration_id="instagram",
                default_timeout=30.0,
                timeout_override=8.0,
            ),
            8.0,
        )

        # 4. resolve_peer_rpc_timeout also honors poll_timeout_seconds bounded at 330s
        self.assertEqual(
            resolve_peer_rpc_timeout({}, "tools/call", {"name": "poll_job", "arguments": {"poll_timeout_seconds": 240}}),
            270.0,
        )
        self.assertEqual(
            resolve_peer_rpc_timeout({}, "tools/call", {"name": "poll_job", "arguments": {"poll_timeout_seconds": 9999}}),
            330.0,
        )


if __name__ == "__main__":
    unittest.main()
