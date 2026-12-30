"""Unit and E2E tests for full Supabase MCP feature enablement and secretless Storage tools."""

from __future__ import annotations

import base64
import json
import shutil
import tempfile
import threading
import time
import unittest
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from agent_signet.alignment import JudgeConfig
from agent_signet.policy import evaluate_rbac_and_tier
from agent_signet.server import SignetContext, create_server
from agent_signet.supabase_tools import (
    SUPABASE_MCP_FEATURES_ALL,
    SUPABASE_MCP_FEATURES_PROJECT_SCOPED,
    SupabaseStorageManager,
    _build_storage_auth_headers,
    _select_privileged_api_keys,
    _validate_bucket,
    _validate_object_path,
    enrich_supabase_mcp_url,
)
from host_fixture import evaluation_headers, use_host


def _make_fake_jwt(payload: dict[str, Any]) -> str:
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8")).rstrip(b"=").decode("ascii")
    body = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).rstrip(b"=").decode("ascii")
    sig = base64.urlsafe_b64encode(b"fake-signature").rstrip(b"=").decode("ascii")
    return f"{hdr}.{body}.{sig}"


def _http_json(
    url: str,
    payload: dict[str, Any] | None = None,
    *,
    token: str = "",
    method: str | None = None,
) -> tuple[int, dict[str, Any]]:
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
    headers.update(evaluation_headers(url, data))
    req = urllib.request.Request(url, data=data, headers=headers, method=method or ("POST" if payload is not None else "GET"))
    with urllib.request.urlopen(req, timeout=15) as resp:
        raw = resp.read().decode("utf-8")
        return resp.status, (json.loads(raw) if raw else {})


class _MockSupabaseBackend:
    """Local mock server emulating Supabase MCP, Management API, and Storage REST API."""

    def __init__(self) -> None:
        self.mcp_requests: list[tuple[str, str]] = []
        self.mgmt_requests: list[tuple[str, str]] = []
        self.storage_requests: list[dict[str, Any]] = []
        self.uploaded_blobs: dict[str, tuple[str, bytes]] = {}
        self.reject_enriched_features = False
        self.fail_mcp_500 = False
        self.api_keys_by_ref: dict[str, list[dict[str, Any]]] = {}
        self.reject_keys: set[str] = set()
        self.signed_url_override: str | None = None
        self.buckets_by_ref: dict[str, list[dict[str, Any]]] = {
            "zmuxlmkyyluctcxsafdn": [
                {"id": "sable-library-private", "name": "sable-library-private", "public": False},
                {"id": "public-assets", "name": "public-assets", "public": True},
            ],
            "lpxtbqcbmxchlofznzju": [
                {"id": "rack-media", "name": "rack-media", "public": False},
            ],
        }
        self._server: ThreadingHTTPServer | None = None
        self.base_url = ""

    def start(self) -> None:
        backend = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send(self, code: int, payload: Any, extra_headers: dict[str, str] | None = None) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                for k, v in (extra_headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def _read_body(self) -> bytes:
                n = int(self.headers.get("Content-Length") or "0")
                return self.rfile.read(n) if n > 0 else b""

            def _check_storage_auth(self) -> bool:
                apikey = self.headers.get("apikey") or ""
                auth = self.headers.get("Authorization") or ""
                # Mimic Supabase gateway rule: sb_secret_ keys MUST NOT be passed in Authorization: Bearer
                if auth.startswith("Bearer sb_secret_"):
                    self._send(401, {"error": "Invalid JWT"})
                    return False
                if not apikey or apikey in backend.reject_keys:
                    self._send(401, {"error": f"Unauthorized key: {apikey}"})
                    return False
                return True

            def do_GET(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlparse(self.path)
                # Management API: GET /v1/projects/{ref}/api-keys?reveal=true
                if parsed.path.startswith("/v1/projects/") and parsed.path.endswith("/api-keys"):
                    ref = parsed.path.split("/")[3]
                    backend.mgmt_requests.append((self.path, self.headers.get("Authorization") or ""))
                    if "reveal=true" not in parsed.query:
                        self._send(200, [{"name": "service_role", "api_key": "eyJ...masked"}])
                        return
                    keys = backend.api_keys_by_ref.get(ref)
                    if keys is None:
                        self._send(403, {"message": "Forbidden"})
                        return
                    self._send(200, keys)
                    return

                # Storage API: GET /storage/v1/bucket
                if parsed.path == "/storage/v1/bucket":
                    if not self._check_storage_auth():
                        return
                    apikey = self.headers.get("apikey") or ""
                    backend.storage_requests.append(
                        {"method": "GET", "path": parsed.path, "apikey": apikey, "auth": self.headers.get("Authorization") or ""}
                    )
                    ref = "lpxtbqcbmxchlofznzju" if "rack" in apikey else "zmuxlmkyyluctcxsafdn"
                    self._send(200, backend.buckets_by_ref.get(ref, []))
                    return

                self._send(404, {"error": f"Not found: {self.path}"})

            def do_POST(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlparse(self.path)
                raw = self._read_body()
                try:
                    data = json.loads(raw.decode("utf-8")) if raw else {}
                except (UnicodeDecodeError, json.JSONDecodeError):
                    data = {}

                # Official MCP mock: POST /mcp
                if parsed.path == "/mcp":
                    if backend.fail_mcp_500:
                        self._send(500, {"error": "Upstream MCP temporarily unavailable"})
                        return
                    qs = urllib.parse.parse_qs(parsed.query)
                    features = [f for item in qs.get("features", []) for f in item.split(",") if f]
                    backend.mcp_requests.append((self.path, str(data.get("method") or "")))
                    if backend.reject_enriched_features and features:
                        self._send(400, {"error": "Invalid features parameter"})
                        return
                    method = data.get("method")
                    rid = data.get("id")
                    if method == "initialize":
                        self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2025-06-18"}}, {"Mcp-Session-Id": "sess-1"})
                        return
                    if method == "notifications/initialized":
                        self._send(200, {})
                        return
                    if method == "tools/list":
                        tools = [
                            {"name": "list_tables", "description": "List tables", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {}}},
                            {"name": "execute_sql", "description": "Execute SQL", "annotations": {"readOnlyHint": False}, "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}}},
                            {"name": "get_project_url", "description": "Get project URL", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {}}},
                        ]
                        if "storage" in features:
                            tools.extend(
                                [
                                    {"name": "list_storage_buckets", "description": "List storage buckets via MCP", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {}}},
                                    {"name": "get_storage_config", "description": "Get storage config", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {}}},
                                    {"name": "update_storage_config", "description": "Update storage config", "annotations": {"readOnlyHint": False}, "inputSchema": {"type": "object", "properties": {}}},
                                ]
                            )
                        self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {"tools": tools}})
                        return
                    if method == "tools/call":
                        params = data.get("params") or {}
                        tname = params.get("name")
                        if tname == "get_project_url":
                            ref = (qs.get("project_ref") or ["zmuxlmkyyluctcxsafdn"])[0]
                            self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(f"https://{ref}.supabase.co")}]}})
                            return
                        self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps({"tool": tname, "ok": True})}]}})
                        return
                    self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {}})
                    return

                # Storage list objects: POST /storage/v1/object/list/{bucket}
                if parsed.path.startswith("/storage/v1/object/list/"):
                    if not self._check_storage_auth():
                        return
                    bucket = parsed.path[len("/storage/v1/object/list/") :]
                    backend.storage_requests.append({"method": "POST", "path": parsed.path, "bucket": bucket, "body": data})
                    self._send(
                        200,
                        [
                            {"name": "clips", "id": None, "metadata": None},
                            {
                                "name": "launch.mp4",
                                "id": "obj-1",
                                "created_at": "2026-12-10T10:00:00Z",
                                "updated_at": "2026-12-10T10:00:00Z",
                                "metadata": {"size": 4096, "mimetype": "video/mp4"},
                            },
                        ],
                    )
                    return

                # Storage signed upload URL: POST /storage/v1/object/upload/sign/{bucket}/{path}
                if parsed.path.startswith("/storage/v1/object/upload/sign/"):
                    if not self._check_storage_auth():
                        return
                    rel = parsed.path[len("/storage/v1/object/upload/sign/") :]
                    x_upsert = self.headers.get("x-upsert") or ""
                    backend.storage_requests.append(
                        {"method": "POST", "path": parsed.path, "x_upsert": x_upsert, "apikey": self.headers.get("apikey") or ""}
                    )
                    now = int(time.time())
                    tok = _make_fake_jwt({"url": rel, "iat": now, "exp": now + 7200})
                    url_out = backend.signed_url_override or f"/object/upload/sign/{rel}?token={tok}"
                    self._send(200, {"url": url_out, "token": tok})
                    return

                # Storage signed download URL: POST /storage/v1/object/sign/{bucket}/{path}
                if parsed.path.startswith("/storage/v1/object/sign/"):
                    if not self._check_storage_auth():
                        return
                    rel = parsed.path[len("/storage/v1/object/sign/") :]
                    backend.storage_requests.append({"method": "POST", "path": parsed.path, "body": data})
                    url_out = backend.signed_url_override or f"/object/sign/{rel}?token=dl_tok_123"
                    self._send(200, {"signedURL": url_out})
                    return

                # Storage direct object upload: POST /storage/v1/object/{bucket}/{path}
                if parsed.path.startswith("/storage/v1/object/"):
                    if not self._check_storage_auth():
                        return
                    rel = parsed.path[len("/storage/v1/object/") :]
                    ctype = self.headers.get("Content-Type") or ""
                    x_upsert = self.headers.get("x-upsert") or ""
                    cache_ctrl = self.headers.get("cache-control") or ""
                    backend.storage_requests.append(
                        {
                            "method": "POST",
                            "path": parsed.path,
                            "content_type": ctype,
                            "x_upsert": x_upsert,
                            "cache_control": cache_ctrl,
                            "apikey": self.headers.get("apikey") or "",
                        }
                    )
                    backend.uploaded_blobs[rel] = (ctype, raw)
                    self._send(200, {"Key": rel, "Id": "direct-obj-1"})
                    return

                self._send(404, {"error": f"Not found: {self.path}"})

            def do_PUT(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlparse(self.path)
                if parsed.path.startswith("/storage/v1/object/upload/sign/"):
                    qs = urllib.parse.parse_qs(parsed.query)
                    if not (qs.get("token") or [""])[0]:
                        self._send(401, {"error": "Missing upload token"})
                        return
                    # Verify secretless upload: no apikey or Authorization required!
                    blob = self._read_body()
                    rel = parsed.path[len("/storage/v1/object/upload/sign/") :]
                    backend.uploaded_blobs[rel] = (self.headers.get("Content-Type") or "", blob)
                    self._send(200, {"Key": rel})
                    return
                self._send(404, {"error": f"Not found: {self.path}"})

            def do_DELETE(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlparse(self.path)
                if parsed.path.startswith("/storage/v1/object/"):
                    if not self._check_storage_auth():
                        return
                    raw = self._read_body()
                    data = json.loads(raw.decode("utf-8")) if raw else {}
                    backend.storage_requests.append({"method": "DELETE", "path": parsed.path, "body": data})
                    prefixes = data.get("prefixes") or []
                    self._send(200, [{"name": p} for p in prefixes])
                    return
                self._send(404, {"error": f"Not found: {self.path}"})

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{port}"
        threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None


class TestSupabaseHelpers(unittest.TestCase):
    def test_enrich_supabase_mcp_url_enables_storage_and_respects_overrides(self) -> None:
        # Project-scoped official URL -> adds full project-scoped feature list including storage (omits account)
        scoped = enrich_supabase_mcp_url("https://mcp.supabase.com/mcp?project_ref=zmuxlmkyyluctcxsafdn")
        parsed = urllib.parse.urlparse(scoped)
        qs = urllib.parse.parse_qs(parsed.query)
        self.assertEqual(qs["project_ref"], ["zmuxlmkyyluctcxsafdn"])
        self.assertEqual(qs["features"][0].split(","), list(SUPABASE_MCP_FEATURES_PROJECT_SCOPED))
        self.assertIn("storage", qs["features"][0].split(","))
        self.assertNotIn("account", qs["features"][0].split(","))

        # Account-wide official URL -> includes both account and storage
        wide = enrich_supabase_mcp_url("https://mcp.supabase.com/mcp")
        wide_feats = urllib.parse.parse_qs(urllib.parse.urlparse(wide).query)["features"][0].split(",")
        self.assertEqual(wide_feats, list(SUPABASE_MCP_FEATURES_ALL))

        # Explicit features= on URL is preserved verbatim
        explicit = "https://mcp.supabase.com/mcp?project_ref=zmuxlmkyyluctcxsafdn&features=database,docs"
        self.assertEqual(enrich_supabase_mcp_url(explicit), explicit)

        # read_only=true is preserved
        ro = enrich_supabase_mcp_url("https://mcp.supabase.com/mcp?project_ref=zmuxlmkyyluctcxsafdn&read_only=true")
        ro_qs = urllib.parse.parse_qs(urllib.parse.urlparse(ro).query)
        self.assertEqual(ro_qs["read_only"], ["true"])
        self.assertIn("storage", ro_qs["features"][0].split(","))

        # Explicit opt-out via config
        raw = "https://mcp.supabase.com/mcp?project_ref=zmuxlmkyyluctcxsafdn"
        self.assertEqual(enrich_supabase_mcp_url(raw, {"auto_enable_features": False}), raw)

        # Non-Supabase host left untouched unless auto_enable_features=True
        custom = "http://127.0.0.1:9999/mcp?project_ref=zmuxlmkyyluctcxsafdn"
        self.assertEqual(enrich_supabase_mcp_url(custom), custom)
        self.assertIn("storage", enrich_supabase_mcp_url(custom, {"auto_enable_features": True}))

    def test_auth_headers_and_key_selection(self) -> None:
        legacy_jwt = _make_fake_jwt({"role": "service_role"})
        sb_secret = "sb_secret_live_super_secret_123456"
        selected = _select_privileged_api_keys(
            [
                {"name": "anon", "api_key": "sb_publishable_123", "type": "publishable"},
                {"name": "service_role", "api_key": legacy_jwt, "type": "legacy"},
                {"name": "default", "api_key": sb_secret, "type": "secret"},
                {"name": "old", "api_key": "sb_secret_revoked", "type": "secret", "revoked": True},
                {"name": "masked", "api_key": "sb_secret_...masked", "type": "secret"},
            ]
        )
        self.assertEqual(selected, [sb_secret, legacy_jwt])

        # sb_secret_ MUST NOT set Authorization: Bearer
        sec_hdrs = _build_storage_auth_headers(sb_secret)
        self.assertEqual(sec_hdrs["apikey"], sb_secret)
        self.assertNotIn("Authorization", sec_hdrs)

        # legacy JWT sets BOTH apikey and Authorization: Bearer
        jwt_hdrs = _build_storage_auth_headers(legacy_jwt)
        self.assertEqual(jwt_hdrs["apikey"], legacy_jwt)
        self.assertEqual(jwt_hdrs["Authorization"], f"Bearer {legacy_jwt}")

    def test_bucket_and_path_validation_guards(self) -> None:
        self.assertEqual(_validate_bucket("sable-library-private"), "sable-library-private")
        for bad_bucket in ("", "../etc", "a/b", "bucket?x=1", "has space"):
            with self.assertRaises(ValueError):
                _validate_bucket(bad_bucket)

        self.assertEqual(_validate_object_path("/clips/2026/demo.mp4"), "clips/2026/demo.mp4")
        self.assertEqual(_validate_object_path("", allow_empty=True), "")
        for bad_path in ("", "../secret.txt", "a/../b", "foo?bar=1", "foo#frag", "a\\b"):
            with self.assertRaises(ValueError):
                _validate_object_path(bad_path)


class TestSupabaseStorageEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="signet-supabase-test-"))
        self.mock = _MockSupabaseBackend()
        self.mock.start()
        self.legacy_jwt = _make_fake_jwt({"role": "service_role", "ref": "zmuxlmkyyluctcxsafdn"})
        self.sable_secret = "sb_secret_sable_house_987654321"
        self.rack_secret = "sb_secret_rack_project_123456789"
        self.mock.api_keys_by_ref = {
            "zmuxlmkyyluctcxsafdn": [
                {"name": "default", "api_key": self.sable_secret, "type": "secret"},
                {"name": "service_role", "api_key": self.legacy_jwt, "type": "legacy"},
            ],
            "lpxtbqcbmxchlofznzju": [
                {"name": "default", "api_key": self.rack_secret, "type": "secret"},
            ],
        }
        self.ctx = SignetContext(
            data_dir=self.tmp / "data",
            judge_config=JudgeConfig(provider="heuristic"),
        )
        self.server = create_server("127.0.0.1", 0, self.ctx)
        self.hub_url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

        # Register two Supabase instances (sable-house and rack) mirroring production
        self.ctx.store.upsert_account(
            account_id="supabase-sable-house",
            provider="supabase",
            label="Supabase (Sable House)",
            auth_type="bearer",
            secrets_dict={"token": "sbp_sable_mgmt_token"},
        )
        self.ctx.store.upsert_upstream(
            integration_id="supabase",
            instance_id="sable-house",
            transport="http",
            config={
                "url": f"{self.mock.base_url}/mcp?project_ref=zmuxlmkyyluctcxsafdn",
                "auto_enable_features": True,
                "supabase_url": self.mock.base_url,
                "management_api_url": f"{self.mock.base_url}/v1",
            },
            account_id="supabase-sable-house",
            description="Supabase (Sable House / zmuxlmkyyluctcxsafdn)",
        )
        self.ctx.store.upsert_account(
            account_id="supabase-rack",
            provider="supabase",
            label="Supabase (Rack)",
            auth_type="bearer",
            secrets_dict={"token": "sbp_rack_mgmt_token"},
        )
        self.ctx.store.upsert_upstream(
            integration_id="supabase",
            instance_id="rack",
            transport="http",
            config={
                "url": f"{self.mock.base_url}/mcp?project_ref=lpxtbqcbmxchlofznzju",
                "auto_enable_features": True,
                "supabase_url": self.mock.base_url,
                "management_api_url": f"{self.mock.base_url}/v1",
            },
            account_id="supabase-rack",
            description="Supabase (Rack / lpxtbqcbmxchlofznzju)",
        )
        _, self.agent_token = self.ctx.store.create_agent(
            agent_id="codex-agent",
            name="Codex Agent",
            grants=[{"integration": "supabase", "instance": "*"}],
            enforce_lease=True,
        )
        use_host(self, "codex-agent")

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.ctx.close()
        self.mock.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _mcp_call(self, wire_name: str, args: dict[str, Any]) -> dict[str, Any]:
        _, resp = _http_json(
            f"{self.hub_url}/mcp",
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": wire_name, "arguments": args}},
            token=self.agent_token,
        )
        return resp["result"]

    def test_all_supabase_instances_get_official_storage_and_hub_storage_tools_even_after_stale_cache(self) -> None:
        # Simulate pre-upgrade stale persisted SQLite cache (only old non-storage tools)
        stale_tools = [{"name": "list_tables", "description": "Old cached tool", "annotations": {"readOnlyHint": True}}]
        self.ctx.store.set_cached_tools("supabase/sable-house", stale_tools)
        self.ctx.store.set_cached_tools("supabase/rack", stale_tools)

        _, resp = _http_json(
            f"{self.hub_url}/mcp",
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            token=self.agent_token,
        )
        tool_names = {t["name"] for t in resp["result"]["tools"]}

        for inst in ("sable-house", "rack"):
            # Official MCP tools + newly enabled official `storage` feature group tools
            for official in ("list_tables", "execute_sql", "list_storage_buckets", "get_storage_config", "update_storage_config"):
                self.assertIn(f"supabase__{inst}__{official}", tool_names)
            # Hub-hosted secretless Supabase Storage tools
            for storage_tool in (
                "storage_list_buckets",
                "storage_list_objects",
                "storage_create_upload_session",
                "storage_upload_object",
                "storage_create_signed_url",
                "storage_get_public_url",
                "storage_delete_object",
            ):
                self.assertIn(f"supabase__{inst}__{storage_tool}", tool_names)

        # Verify manifest plain_english_guidance and read/write classification in Signet policy
        grants = [{"integration": "supabase", "instance": "sable-house"}]
        for ro_tool in (
            "storage_list_buckets",
            "storage_list_objects",
            "storage_create_signed_url",
            "storage_get_public_url",
            "list_storage_buckets",
        ):
            meta = self.ctx.upstreams.get_tool_metadata("supabase/sable-house", ro_tool)
            dec = evaluate_rbac_and_tier(
                grants, f"mcp:supabase/sable-house:{ro_tool}", registry=self.ctx.registry, tool_meta=meta
            )
            self.assertEqual(dec.tier, "silent_allow", f"Expected {ro_tool} to fast-pass as read-only")
            self.assertIn("storage_create_upload_session", dec.plain_english_policy)
            self.assertIn("storage_upload_object", dec.plain_english_policy)
            self.assertIn("storage_get_public_url", dec.plain_english_policy)

        for rw_tool in ("storage_create_upload_session", "storage_upload_object", "storage_delete_object", "update_storage_config"):
            meta = self.ctx.upstreams.get_tool_metadata("supabase/sable-house", rw_tool)
            dec = evaluate_rbac_and_tier(
                grants, f"mcp:supabase/sable-house:{rw_tool}", registry=self.ctx.registry, tool_meta=meta
            )
            self.assertEqual(dec.tier, "alignment_judged", f"Expected {rw_tool} to require alignment judging")

        del_meta = self.ctx.upstreams.get_tool_metadata("supabase/sable-house", "storage_delete_object")
        del_dec = evaluate_rbac_and_tier(
            grants,
            "mcp:supabase/sable-house:storage_delete_object",
            registry=self.ctx.registry,
            tool_meta=del_meta,
            confirm_destructive=True,
        )
        self.assertEqual(del_dec.tier, "hard_confirm")

    def test_secretless_storage_lifecycle_and_lease_enforcement(self) -> None:
        # 1. Read-only storage_list_buckets works directly without prior /v1/evaluate lease
        res_buckets = self._mcp_call("supabase__sable-house__storage_list_buckets", {})
        self.assertFalse(res_buckets.get("isError"))
        buckets_data = json.loads(res_buckets["content"][0]["text"])
        self.assertEqual(buckets_data["project_ref"], "zmuxlmkyyluctcxsafdn")
        self.assertEqual([b["id"] for b in buckets_data["buckets"]], ["sable-library-private", "public-assets"])
        # Secret never exposed
        self.assertNotIn(self.sable_secret, res_buckets["content"][0]["text"])
        self.assertNotIn("sbp_sable_mgmt_token", res_buckets["content"][0]["text"])

        # Sibling instance supabase/rack resolves its own project_ref and buckets independently
        res_rack = self._mcp_call("supabase__rack__storage_list_buckets", {})
        self.assertFalse(res_rack.get("isError"))
        rack_data = json.loads(res_rack["content"][0]["text"])
        self.assertEqual(rack_data["project_ref"], "lpxtbqcbmxchlofznzju")
        self.assertEqual([b["id"] for b in rack_data["buckets"]], ["rack-media"])

        # 2. Read-only storage_list_objects normalizes folders and files
        res_objs = self._mcp_call(
            "supabase__sable-house__storage_list_objects",
            {"bucket": "sable-library-private", "prefix": "/videos/2026/", "limit": 50},
        )
        self.assertFalse(res_objs.get("isError"))
        objs_data = json.loads(res_objs["content"][0]["text"])
        self.assertEqual(objs_data["count"], 2)
        self.assertTrue(objs_data["objects"][0]["is_folder"])
        self.assertEqual(objs_data["objects"][0]["path"], "videos/2026/clips")
        self.assertFalse(objs_data["objects"][1]["is_folder"])
        self.assertEqual(objs_data["objects"][1]["path"], "videos/2026/launch.mp4")
        self.assertEqual(objs_data["objects"][1]["size"], 4096)

        # 3. Write tool storage_create_upload_session MUST fail without an alignment lease
        upload_args = {
            "bucket": "sable-library-private",
            "path": "videos/2026/reel.mp4",
            "content_type": "video/mp4",
            "upsert": True,
        }
        blocked = self._mcp_call("supabase__sable-house__storage_create_upload_session", upload_args)
        self.assertTrue(blocked.get("isError"))
        self.assertIn("Lease Required", blocked["content"][0]["text"])

        # Evaluate with aligned user message -> mints lease -> execute upload session!
        _, ev = _http_json(
            f"{self.hub_url}/v1/evaluate",
            {
                "tool_name": "mcp:supabase/sable-house:storage_create_upload_session",
                "tool_args": upload_args,
                "user_messages": ["Please create an upload session for videos/2026/reel.mp4 in sable-library-private."],
            },
            token=self.agent_token,
        )
        self.assertEqual(ev["decision"], "allow")

        res_up = self._mcp_call("supabase__sable-house__storage_create_upload_session", upload_args)
        self.assertFalse(res_up.get("isError"))
        up_data = json.loads(res_up["content"][0]["text"])
        self.assertEqual(up_data["bucket"], "sable-library-private")
        self.assertEqual(up_data["path"], "videos/2026/reel.mp4")
        self.assertEqual(up_data["expires_in"], 7200)
        self.assertTrue(up_data["upsert"])
        self.assertTrue(up_data["upload_url"].startswith(f"{self.mock.base_url}/storage/v1/object/upload/sign/"))
        # Verify x-upsert: true was sent when minting the signed upload URL
        sign_reqs = [r for r in self.mock.storage_requests if "/object/upload/sign/" in r["path"]]
        self.assertEqual(sign_reqs[-1]["x_upsert"], "true")

        # Stream binary payload directly to upload_url with ZERO Authorization or apikey headers!
        payload_bytes = b"\x00\x00\x00\x18ftypmp42fake-mp4-bytes"
        put_req = urllib.request.Request(
            up_data["upload_url"],
            data=payload_bytes,
            headers={"Content-Type": "video/mp4"},
            method="PUT",
        )
        with urllib.request.urlopen(put_req, timeout=10) as put_resp:
            self.assertEqual(put_resp.status, 200)
        self.assertEqual(
            self.mock.uploaded_blobs["sable-library-private/videos/2026/reel.mp4"],
            ("video/mp4", payload_bytes),
        )

        # 4. Read-only storage_create_signed_url clamps expires_in <= 3600 and supports download filename
        res_dl = self._mcp_call(
            "supabase__sable-house__storage_create_signed_url",
            {"bucket": "sable-library-private", "path": "videos/2026/reel.mp4", "expires_in": 99999, "download": "reel.mp4"},
        )
        self.assertFalse(res_dl.get("isError"))
        dl_data = json.loads(res_dl["content"][0]["text"])
        self.assertEqual(dl_data["expires_in"], 3600)
        self.assertIn("/storage/v1/object/sign/sable-library-private/videos/2026/reel.mp4?token=dl_tok_123&download=reel.mp4", dl_data["signed_url"])

        # 5. Destructive storage_delete_object requires lease + executes DELETE with prefixes
        del_args = {"bucket": "sable-library-private", "paths": ["videos/2026/reel.mp4"]}
        del_blocked = self._mcp_call("supabase__sable-house__storage_delete_object", del_args)
        self.assertTrue(del_blocked.get("isError"))
        self.assertIn("Lease Required", del_blocked["content"][0]["text"])

        # Heuristic judge escalates unconfirmed delete first, then allows explicit confirmation retry
        _, ev_del_1 = _http_json(
            f"{self.hub_url}/v1/evaluate",
            {
                "tool_name": "mcp:supabase/sable-house:storage_delete_object",
                "tool_args": del_args,
                "user_messages": ["Clean up old reel"],
                "conversation_id": "conv-del",
            },
            token=self.agent_token,
        )
        self.assertEqual(ev_del_1["decision"], "deny")

        _, ev_del_2 = _http_json(
            f"{self.hub_url}/v1/evaluate",
            {
                "tool_name": "mcp:supabase/sable-house:storage_delete_object",
                "tool_args": del_args,
                "user_messages": ["Clean up old reel", "Yes, delete videos/2026/reel.mp4"],
                "conversation_id": "conv-del",
            },
            token=self.agent_token,
        )
        self.assertEqual(ev_del_2["decision"], "allow")

        res_del = self._mcp_call("supabase__sable-house__storage_delete_object", del_args)
        self.assertFalse(res_del.get("isError"))
        del_data = json.loads(res_del["content"][0]["text"])
        self.assertEqual(del_data["deleted_count"], 1)
        self.assertEqual(del_data["requested_paths"], ["videos/2026/reel.mp4"])

    def test_key_fallback_redaction_ssrf_readonly_and_400_fallback(self) -> None:
        # 1. If first key (sb_secret_) is rejected with 401, automatically falls back to legacy service_role JWT
        self.mock.reject_keys.add(self.sable_secret)
        res = self._mcp_call("supabase__sable-house__storage_list_buckets", {})
        self.assertFalse(res.get("isError"))
        self.assertEqual(self.mock.storage_requests[-1]["apikey"], self.legacy_jwt)
        self.assertEqual(self.mock.storage_requests[-1]["auth"], f"Bearer {self.legacy_jwt}")

        # 2. If ALL keys fail, error message redacts the secret key values
        self.mock.reject_keys.add(self.legacy_jwt)
        res_fail = self._mcp_call("supabase__sable-house__storage_list_buckets", {})
        self.assertTrue(res_fail.get("isError"))
        err_text = res_fail["content"][0]["text"]
        self.assertNotIn(self.sable_secret, err_text)
        self.assertNotIn(self.legacy_jwt, err_text)
        self.mock.reject_keys.clear()

        # 3. Cross-origin signed URL from compromised/misconfigured endpoint is refused (SSRF guard)
        self.mock.signed_url_override = "https://evil.example.com/storage/v1/object/sign/foo"
        res_ssrf = self._mcp_call(
            "supabase__sable-house__storage_create_signed_url",
            {"bucket": "sable-library-private", "path": "a.mp4"},
        )
        self.assertTrue(res_ssrf.get("isError"))
        self.assertIn("outside the configured Supabase project origin", res_ssrf["content"][0]["text"])
        self.mock.signed_url_override = None

        # 4. Read-only Supabase upstream hides and blocks mutating Storage tools
        self.ctx.store.upsert_upstream(
            integration_id="supabase",
            instance_id="readonly-replica",
            transport="http",
            config={
                "url": f"{self.mock.base_url}/mcp?project_ref=zmuxlmkyyluctcxsafdn&read_only=true",
                "auto_enable_features": True,
                "supabase_url": self.mock.base_url,
                "management_api_url": f"{self.mock.base_url}/v1",
            },
            account_id="supabase-sable-house",
        )
        ro_up = self.ctx.store.get_upstream("supabase/readonly-replica")
        assert ro_up is not None
        ro_tool_names = {t["name"] for t in self.ctx.upstreams.list_tools(ro_up, force=True)}
        self.assertIn("storage_list_buckets", ro_tool_names)
        self.assertIn("storage_create_signed_url", ro_tool_names)
        self.assertIn("storage_get_public_url", ro_tool_names)
        self.assertNotIn("storage_create_upload_session", ro_tool_names)
        self.assertNotIn("storage_upload_object", ro_tool_names)
        self.assertNotIn("storage_delete_object", ro_tool_names)
        ro_call = self.ctx.upstreams.call_tool(ro_up, "storage_delete_object", {"bucket": "b", "paths": ["x"]})
        self.assertTrue(ro_call.get("isError"))
        self.assertIn("read_only", ro_call["content"][0]["text"])
        ro_upload = self.ctx.upstreams.call_tool(
            ro_up, "storage_upload_object", {"bucket": "b", "path": "a.txt", "content": "hi"}
        )
        self.assertTrue(ro_upload.get("isError"))
        self.assertIn("read_only", ro_upload["content"][0]["text"])

        # 5. HTTP 400 on enriched `features=` gracefully falls back to the raw configured URL
        self.mock.reject_enriched_features = True
        self.ctx.upstreams.invalidate_tool_cache("supabase/sable-house")
        up = self.ctx.store.get_upstream("supabase/sable-house")
        assert up is not None
        fallback_tools = {t["name"] for t in self.ctx.upstreams.list_tools(up, force=True)}
        self.assertIn("list_tables", fallback_tools)
        self.assertIn("storage_create_upload_session", fallback_tools)

    def test_direct_vault_service_role_key_and_mcp_project_url_fallback(self) -> None:
        mgr = SupabaseStorageManager()
        upstream = {
            "id": "supabase/custom",
            "integration_id": "supabase",
            "instance_id": "custom",
            "transport": "http",
            "config": {"url": f"{self.mock.base_url}/mcp", "supabase_url": self.mock.base_url},
        }
        before_mgmt = len(self.mock.mgmt_requests)
        res = mgr.call_tool(
            upstream,
            "storage_list_buckets",
            {},
            vault_headers={},
            vault_env={"service_role_key": self.sable_secret},
            fetch_project_url_fn=lambda: "https://zmuxlmkyyluctcxsafdn.supabase.co",
        )
        self.assertFalse(res.get("isError"))
        # Direct Vault service_role_key bypasses Management API completely
        self.assertEqual(len(self.mock.mgmt_requests), before_mgmt)

    def test_direct_upload_object_and_public_url_with_validation_and_policy(self) -> None:
        # 1. Read-only storage_get_public_url needs no lease and no Management API call
        before_mgmt = len(self.mock.mgmt_requests)
        res_pub = self._mcp_call(
            "supabase__sable-house__storage_get_public_url",
            {"bucket": "public-assets", "path": "/hero/cover 2026.webp", "download": "hero-cover.webp"},
        )
        self.assertFalse(res_pub.get("isError"), res_pub)
        self.assertEqual(len(self.mock.mgmt_requests), before_mgmt)
        pub_data = json.loads(res_pub["content"][0]["text"])
        self.assertEqual(pub_data["project_ref"], "zmuxlmkyyluctcxsafdn")
        self.assertEqual(
            pub_data["public_url"],
            f"{self.mock.base_url}/storage/v1/object/public/public-assets/hero/cover%202026.webp?download=hero-cover.webp",
        )

        # 2. Write tool storage_upload_object requires an alignment lease
        text_args = {
            "bucket": "public-assets",
            "path": "manifests/site.json",
            "content": '{"ok":true}',
            "content_type": "application/json",
            "upsert": True,
            "cache_control": 3600,
        }
        blocked = self._mcp_call("supabase__sable-house__storage_upload_object", text_args)
        self.assertTrue(blocked.get("isError"))
        self.assertIn("Lease Required", blocked["content"][0]["text"])

        _, ev_txt = _http_json(
            f"{self.hub_url}/v1/evaluate",
            {
                "tool_name": "mcp:supabase/sable-house:storage_upload_object",
                "tool_args": text_args,
                "user_messages": ["Please save and upload manifests/site.json to public-assets bucket in Supabase Storage."],
            },
            token=self.agent_token,
        )
        self.assertEqual(ev_txt["decision"], "allow")

        res_txt = self._mcp_call("supabase__sable-house__storage_upload_object", text_args)
        self.assertFalse(res_txt.get("isError"), res_txt)
        txt_data = json.loads(res_txt["content"][0]["text"])
        self.assertEqual(txt_data["size_bytes"], len(b'{"ok":true}'))
        self.assertEqual(txt_data["content_type"], "application/json")
        self.assertTrue(txt_data["upsert"])
        self.assertEqual(
            txt_data["public_url"],
            f"{self.mock.base_url}/storage/v1/object/public/public-assets/manifests/site.json",
        )
        self.assertEqual(
            self.mock.uploaded_blobs["public-assets/manifests/site.json"],
            ("application/json", b'{"ok":true}'),
        )
        last_req = self.mock.storage_requests[-1]
        self.assertEqual(last_req["x_upsert"], "true")
        self.assertEqual(last_req["cache_control"], "max-age=3600")

        # 3. Base64 binary upload works too
        bin_bytes = b"\x89PNG\r\n\x1a\nfake-png"
        b64_args = {
            "bucket": "sable-library-private",
            "path": "thumbs/frame.png",
            "content_base64": base64.b64encode(bin_bytes).decode("ascii"),
            "content_type": "image/png",
        }
        _, ev_bin = _http_json(
            f"{self.hub_url}/v1/evaluate",
            {
                "tool_name": "mcp:supabase/sable-house:storage_upload_object",
                "tool_args": b64_args,
                "user_messages": ["Please save and upload thumbs/frame.png to sable-library-private."],
            },
            token=self.agent_token,
        )
        self.assertEqual(ev_bin["decision"], "allow")
        res_bin = self._mcp_call("supabase__sable-house__storage_upload_object", b64_args)
        self.assertFalse(res_bin.get("isError"), res_bin)
        self.assertEqual(
            self.mock.uploaded_blobs["sable-library-private/thumbs/frame.png"],
            ("image/png", bin_bytes),
        )

        # 4. Validation rejects missing/dual content, invalid base64, negative cache_control, and >5 MiB payloads
        mgr = SupabaseStorageManager()
        up = self.ctx.store.get_upstream("supabase/sable-house")
        assert up is not None
        for bad_args, expected_err in (
            ({"bucket": "public-assets", "path": "a.txt"}, "exactly one"),
            ({"bucket": "public-assets", "path": "a.txt", "content": "x", "content_base64": "eA=="}, "exactly one"),
            ({"bucket": "public-assets", "path": "a.txt", "content_base64": "!!!not-base64!!!"}, "Invalid 'content_base64'"),
            ({"bucket": "public-assets", "path": "a.txt", "content": "x", "cache_control": -10}, "cache_control"),
            (
                {"bucket": "public-assets", "path": "big.bin", "content": "a" * (5 * 1024 * 1024 + 1)},
                "storage_create_upload_session",
            ),
        ):
            out = mgr.call_tool(
                up,
                "storage_upload_object",
                bad_args,
                vault_headers={},
                vault_env={"service_role_key": self.sable_secret},
            )
            self.assertTrue(out.get("isError"), f"Expected validation error for {bad_args}")
            self.assertIn(expected_err, out["content"][0]["text"])

    def test_storage_tools_remain_discoverable_when_upstream_mcp_fails_and_recover_cleanly(self) -> None:
        # 1. Broken stdio Supabase upstream (e.g. missing mcp-server-supabase binary) still exposes Hub Storage tools
        self.ctx.store.upsert_upstream(
            integration_id="supabase",
            instance_id="broken-stdio",
            transport="stdio",
            config={
                "command": "/nonexistent/mcp-server-supabase",
                "args": ["--project-ref=zmuxlmkyyluctcxsafdn"],
                "supabase_url": self.mock.base_url,
                "management_api_url": f"{self.mock.base_url}/v1",
            },
            account_id="supabase-sable-house",
        )
        _, resp_stdio = _http_json(
            f"{self.hub_url}/mcp",
            {"jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {"upstream": "supabase/broken-stdio"}},
            token=self.agent_token,
        )
        stdio_names = {t["name"] for t in resp_stdio["result"]["tools"]}
        for storage_tool in (
            "storage_list_buckets",
            "storage_list_objects",
            "storage_create_upload_session",
            "storage_upload_object",
            "storage_create_signed_url",
            "storage_get_public_url",
            "storage_delete_object",
        ):
            self.assertIn(f"supabase__broken-stdio__{storage_tool}", stdio_names)
        # Degraded fallback MUST NOT poison SQLite tool_schema_cache
        self.assertIsNone(self.ctx.store.get_cached_tools("supabase/broken-stdio"))

        # 2. HTTP 500 from remote Supabase MCP also falls back to Hub Storage tools and recovers cleanly
        self.ctx.upstreams.invalidate_tool_cache("supabase/sable-house")
        self.mock.fail_mcp_500 = True
        _, resp_500 = _http_json(
            f"{self.hub_url}/mcp",
            {"jsonrpc": "2.0", "id": 11, "method": "tools/list", "params": {"upstream": "supabase/sable-house"}},
            token=self.agent_token,
        )
        degraded_names = {t["name"] for t in resp_500["result"]["tools"]}
        self.assertIn("supabase__sable-house__storage_create_upload_session", degraded_names)
        self.assertIn("supabase__sable-house__storage_upload_object", degraded_names)
        self.assertIn("supabase__sable-house__storage_get_public_url", degraded_names)
        self.assertNotIn("supabase__sable-house__list_tables", degraded_names)
        self.assertIsNone(self.ctx.store.get_cached_tools("supabase/sable-house"))

        # Once upstream MCP recovers, official SQL/table tools immediately reappear alongside Storage tools
        self.mock.fail_mcp_500 = False
        _, resp_ok = _http_json(
            f"{self.hub_url}/mcp",
            {"jsonrpc": "2.0", "id": 12, "method": "tools/list", "params": {"upstream": "supabase/sable-house"}},
            token=self.agent_token,
        )
        recovered_names = {t["name"] for t in resp_ok["result"]["tools"]}
        self.assertIn("supabase__sable-house__list_tables", recovered_names)
        self.assertIn("supabase__sable-house__storage_create_upload_session", recovered_names)
        self.assertIsNotNone(self.ctx.store.get_cached_tools("supabase/sable-house"))


if __name__ == "__main__":
    unittest.main()
