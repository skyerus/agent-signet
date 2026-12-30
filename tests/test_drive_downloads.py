"""Unit & E2E tests for secretless binary Google Drive download sessions."""

from __future__ import annotations

import io
import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from email.message import Message
from pathlib import Path
from typing import Any
from unittest.mock import patch

from agent_signet.alignment import JudgeConfig
from agent_signet.crypto import SecretBox
from agent_signet.drive_downloads import (
    DRIVE_DOWNLOAD_PATH_PREFIX,
    DRIVE_DOWNLOAD_TOOL_NAME,
    DriveDownloadAuthError,
    DriveDownloadManager,
    build_content_disposition,
    is_google_drive_upstream,
    sanitize_filename,
    validate_range_header,
)
from agent_signet.server import SignetContext, create_server


class _FakeHTTPResponse:
    """Minimal urllib response mock supporting context manager, headers, and chunked reads."""

    def __init__(self, body: bytes, *, status: int = 200, headers: dict[str, str] | None = None) -> None:
        self._buf = io.BytesIO(body)
        self.status = status
        msg = Message()
        for k, v in (headers or {}).items():
            msg[k] = v
        self.headers = msg

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def close(self) -> None:
        self._buf.close()

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()


def _http_json(
    url: str,
    body: dict[str, Any] | None = None,
    *,
    token: str = "",
    headers: dict[str, str] | None = None,
) -> tuple[int, Any]:
    req_headers = {"Accept": "application/json"}
    if token:
        req_headers["Authorization"] = f"Bearer {token}"
    if headers:
        req_headers.update(headers)
    data = None
    method = "GET"
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        req_headers["Content-Type"] = "application/json"
        method = "POST"
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except Exception:
            return exc.code, raw


class TestDriveDownloadUnit(unittest.TestCase):
    def setUp(self) -> None:
        self.box = SecretBox(b"0" * 32)
        self.mgr = DriveDownloadManager(self.box)
        self.upstream = {
            "id": "google-workspace/sable-house",
            "integration_id": "google-workspace",
            "instance_id": "sable-house",
            "account_id": "gw-sable",
            "config": {"args": ["-m", "agent_signet.servers.google_workspace_mcp"]},
        }

    def test_is_google_drive_upstream_product_scoping(self) -> None:
        self.assertTrue(is_google_drive_upstream(self.upstream))
        self.assertTrue(
            is_google_drive_upstream(
                {
                    "integration_id": "google-drive",
                    "config": {"args": ["-m", "agent_signet.servers.google_workspace_mcp", "--products", "drive"]},
                }
            )
        )
        self.assertFalse(
            is_google_drive_upstream(
                {
                    "integration_id": "google-workspace",
                    "config": {"args": ["-m", "agent_signet.servers.google_workspace_mcp", "--products", "calendar,tasks"]},
                }
            )
        )
        self.assertFalse(
            is_google_drive_upstream(
                {
                    "integration_id": "google-workspace",
                    "config": {"disable_download_tools": True},
                }
            )
        )
        self.assertFalse(is_google_drive_upstream({"integration_id": "supabase", "config": {}}))

    def test_input_validation_and_sanitization(self) -> None:
        self.assertEqual(sanitize_filename("../../evil\r\nvideo.mp4"), "_.._evil_video.mp4")
        cd = build_content_disposition("Sable - SYNE reel.mp4")
        self.assertIn('filename="Sable - SYNE reel.mp4"', cd)
        self.assertEqual(validate_range_header("bytes=0-1023"), "bytes=0-1023")
        self.assertIsNone(validate_range_header("bytes=0-10\r\nX-Injected: 1"))

        vault_headers = {"Authorization": "Bearer ya29.super_secret_oauth_token_123456"}

        # Path traversal file_id rejected before any HTTP call
        bad_id = self.mgr.create_download_session(
            self.upstream,
            {"file_id": "../../etc/passwd"},
            vault_headers=vault_headers,
            public_base_url="http://127.0.0.1:8787",
        )
        self.assertTrue(bad_id.get("isError"))
        self.assertIn("Invalid file_id", bad_id["content"][0]["text"])

        # Out-of-bounds TTL rejected
        bad_ttl = self.mgr.create_download_session(
            self.upstream,
            {"file_id": "1qz6BeFgDEouDWachRbDFGcF0eeY0flBM", "expires_in": 99999},
            vault_headers=vault_headers,
            public_base_url="http://127.0.0.1:8787",
        )
        self.assertTrue(bad_ttl.get("isError"))
        self.assertIn("expires_in", bad_ttl["content"][0]["text"])

        # Header injection in export_mime_type rejected
        bad_mime = self.mgr.create_download_session(
            self.upstream,
            {"file_id": "1qz6BeFgDEouDWachRbDFGcF0eeY0flBM", "export_mime_type": "application/pdf\r\nX-Bad: 1"},
            vault_headers=vault_headers,
            public_base_url="http://127.0.0.1:8787",
        )
        self.assertTrue(bad_mime.get("isError"))
        self.assertIn("export_mime_type", bad_mime["content"][0]["text"])

    def test_folder_and_workspace_doc_rules(self) -> None:
        vault_headers = {"Authorization": "Bearer ya29.super_secret_oauth_token_123456"}

        with patch.object(
            self.mgr,
            "_fetch_file_metadata",
            return_value={"id": "fld_1", "name": "Social Inbox", "mimeType": "application/vnd.google-apps.folder"},
        ):
            res = self.mgr.create_download_session(
                self.upstream,
                {"file_id": "fld_1"},
                vault_headers=vault_headers,
                public_base_url="http://127.0.0.1:8787",
            )
            self.assertTrue(res.get("isError"))
            self.assertIn("folder", res["content"][0]["text"].lower())

        with patch.object(
            self.mgr,
            "_fetch_file_metadata",
            return_value={"id": "doc_1", "name": "Brand Deck", "mimeType": "application/vnd.google-apps.document"},
        ):
            res_missing = self.mgr.create_download_session(
                self.upstream,
                {"file_id": "doc_1"},
                vault_headers=vault_headers,
                public_base_url="http://127.0.0.1:8787",
            )
            self.assertTrue(res_missing.get("isError"))
            self.assertIn("export_mime_type", res_missing["content"][0]["text"])

            res_ok = self.mgr.create_download_session(
                self.upstream,
                {"file_id": "doc_1", "export_mime_type": "application/pdf"},
                vault_headers=vault_headers,
                public_base_url="http://127.0.0.1:8787",
                now=1_700_000_000,
            )
            self.assertFalse(res_ok.get("isError"))
            data = json.loads(res_ok["content"][0]["text"])
            self.assertEqual(data["export_mime_type"], "application/pdf")
            self.assertEqual(data["mime_type"], "application/pdf")

    def test_token_tamper_and_expiry(self) -> None:
        vault_headers = {"Authorization": "Bearer ya29.super_secret_oauth_token_123456"}
        with patch.object(
            self.mgr,
            "_fetch_file_metadata",
            return_value={"id": "vid_1", "name": "reel.mp4", "mimeType": "video/mp4", "size": "1024"},
        ):
            res = self.mgr.create_download_session(
                self.upstream,
                {"file_id": "vid_1", "expires_in": 60},
                vault_headers=vault_headers,
                public_base_url="http://127.0.0.1:8787",
                agent_id="agent-1",
                now=1_700_000_000,
            )
        self.assertFalse(res.get("isError"))
        payload = json.loads(res["content"][0]["text"])
        self.assertNotIn("ya29.super_secret_oauth_token_123456", json.dumps(payload))
        url_token = payload["download_url"].split(DRIVE_DOWNLOAD_PATH_PREFIX, 1)[1]

        grant = self.mgr.verify_download_token(url_token, now=1_700_000_030)
        self.assertEqual(grant.file_id, "vid_1")
        self.assertEqual(grant.upstream_id, "google-workspace/sable-house")
        self.assertEqual(grant.account_id, "gw-sable")
        self.assertEqual(grant.agent_id, "agent-1")

        # Expired -> 401
        with self.assertRaises(DriveDownloadAuthError) as ctx_exp:
            self.mgr.verify_download_token(url_token, now=1_700_000_061)
        self.assertEqual(ctx_exp.exception.status, 401)

        # Tampered -> 403
        tampered = url_token[:-2] + ("AA" if not url_token.endswith("AA") else "BB")
        with self.assertRaises(DriveDownloadAuthError) as ctx_tamp:
            self.mgr.verify_download_token(tampered, now=1_700_000_030)
        self.assertEqual(ctx_tamp.exception.status, 403)

        # Different master key -> 403
        other_mgr = DriveDownloadManager(SecretBox(b"1" * 32))
        with self.assertRaises(DriveDownloadAuthError) as ctx_key:
            other_mgr.verify_download_token(url_token, now=1_700_000_030)
        self.assertEqual(ctx_key.exception.status, 403)


class TestDriveDownloadE2E(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self.tmp.name)
        os.environ["SIGNET_QUIET"] = "1"
        self.ctx = SignetContext(
            self.data_dir,
            judge_config=JudgeConfig(provider="heuristic"),
            lease_ttl_seconds=30.0,
        )
        self.server = create_server("127.0.0.1", 0, self.ctx)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()

        self.oauth_token = "ya29.secret_drive_oauth_token_never_leak_999"
        status, _ = _http_json(
            f"{self.base_url}/admin/api/accounts",
            {
                "id": "gw-sable",
                "provider": "google-workspace",
                "label": "Sable House Drive",
                "auth_type": "oauth2",
                "secrets": {"access_token": self.oauth_token, "scope": "https://www.googleapis.com/auth/drive"},
            },
            token=self.ctx.admin_token,
        )
        self.assertEqual(status, 200)

        status, _ = _http_json(
            f"{self.base_url}/admin/api/upstreams",
            {"integration_id": "google-workspace", "instance_id": "sable-house", "account_id": "gw-sable"},
            token=self.ctx.admin_token,
        )
        self.assertEqual(status, 200)

        _, self.agent_token = self.ctx.store.create_agent(
            agent_id="media-agent",
            name="Media Agent",
            grants=[{"integration": "google-workspace", "instance": "sable-house"}],
            enforce_lease=True,
        )

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.ctx.close()
        self.tmp.cleanup()

    def test_e2e_binary_streaming_range_export_and_revocation(self) -> None:
        binary_blob = (b"\x00\x00\x00\x18ftypmp42" + os.urandom(140_000))  # >2 stream chunks
        pdf_blob = b"%PDF-1.7\nfake exported pdf bytes\n%%EOF"
        seen_requests: list[tuple[str, dict[str, str]]] = []

        real_urlopen = urllib.request.urlopen

        def fake_urlopen(req: Any, timeout: float = 30.0) -> Any:
            url = req.full_url if isinstance(req, urllib.request.Request) else str(req)
            if url.startswith(self.base_url):
                return real_urlopen(req, timeout=timeout)
            hdrs = {k.lower(): v for k, v in req.header_items()}
            seen_requests.append((url, hdrs))
            if hdrs.get("authorization") != f"Bearer {self.oauth_token}":
                raise urllib.error.HTTPError(url, 401, "Unauthorized", Message(), io.BytesIO(b"bad token"))

            if "fields=id,name,mimeType,size" in url:
                if "/files/vid_syne" in url:
                    meta = {"id": "vid_syne", "name": "Sable - SYNE reel.mp4", "mimeType": "video/mp4", "size": str(len(binary_blob))}
                elif "/files/doc_brief" in url:
                    meta = {"id": "doc_brief", "name": "Studio Brief", "mimeType": "application/vnd.google-apps.document"}
                else:
                    raise urllib.error.HTTPError(url, 404, "Not Found", Message(), io.BytesIO(b"not found"))
                return _FakeHTTPResponse(json.dumps(meta).encode("utf-8"), headers={"Content-Type": "application/json"})

            if "/files/vid_syne?alt=media" in url:
                rng = hdrs.get("range", "")
                if rng == "bytes=0-15":
                    part = binary_blob[:16]
                    return _FakeHTTPResponse(
                        part,
                        status=206,
                        headers={
                            "Content-Type": "video/mp4",
                            "Content-Length": str(len(part)),
                            "Content-Range": f"bytes 0-15/{len(binary_blob)}",
                            "Accept-Ranges": "bytes",
                        },
                    )
                return _FakeHTTPResponse(
                    binary_blob,
                    status=200,
                    headers={
                        "Content-Type": "video/mp4",
                        "Content-Length": str(len(binary_blob)),
                        "Accept-Ranges": "bytes",
                    },
                )

            if "/files/doc_brief/export?mimeType=application%2Fpdf" in url:
                # Omit Content-Length to verify clean HTTP/1.1 Connection: close streaming
                return _FakeHTTPResponse(pdf_blob, status=200, headers={"Content-Type": "application/pdf"})

            raise AssertionError(f"Unexpected upstream URL: {url}")

        # 1. Seed stale SQLite cache without drive_create_download_session and ensure list_tools auto-refreshes it
        self.ctx.store.set_cached_tools(
            "google-workspace/sable-house",
            [{"name": "drive_list_files", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object"}}],
        )
        status, list_res = _http_json(
            f"{self.base_url}/mcp",
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            token=self.agent_token,
        )
        self.assertEqual(status, 200)
        tool_map = {t["name"]: t for t in list_res["result"]["tools"]}
        wire_name = f"google-workspace__sable-house__{DRIVE_DOWNLOAD_TOOL_NAME}"
        self.assertIn(wire_name, tool_map)
        self.assertTrue(tool_map[wire_name]["annotations"]["readOnlyHint"])

        # 2. Mint binary download session (readOnlyHint fast-passes without alignment lease!)
        with patch("urllib.request.urlopen", side_effect=fake_urlopen):
            status, call_res = _http_json(
                f"{self.base_url}/mcp",
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": wire_name, "arguments": {"file_id": "vid_syne", "expires_in": 120}},
                },
                token=self.agent_token,
            )
            self.assertEqual(status, 200)
            self.assertFalse(call_res["result"].get("isError"), call_res)
            session = json.loads(call_res["result"]["content"][0]["text"])
            self.assertTrue(session["download_url"].startswith(f"{self.base_url}{DRIVE_DOWNLOAD_PATH_PREFIX}"))
            self.assertEqual(session["size"], len(binary_blob))
            self.assertNotIn(self.oauth_token, json.dumps(session))

            # 3. Stream full binary file without any Authorization header
            with urllib.request.urlopen(session["download_url"], timeout=15) as dl_resp:
                self.assertEqual(dl_resp.status, 200)
                self.assertEqual(dl_resp.headers.get("Content-Type"), "video/mp4")
                self.assertEqual(dl_resp.headers.get("Cache-Control"), "no-store")
                self.assertEqual(dl_resp.headers.get("X-Content-Type-Options"), "nosniff")
                self.assertIn("Sable - SYNE reel.mp4", dl_resp.headers.get("Content-Disposition") or "")
                downloaded = dl_resp.read()
            self.assertEqual(downloaded, binary_blob)

            # 4. Range request returns 206 Partial Content
            range_req = urllib.request.Request(session["download_url"], headers={"Range": "bytes=0-15"})
            with urllib.request.urlopen(range_req, timeout=15) as part_resp:
                self.assertEqual(part_resp.status, 206)
                self.assertEqual(part_resp.headers.get("Content-Range"), f"bytes 0-15/{len(binary_blob)}")
                self.assertEqual(part_resp.read(), binary_blob[:16])

            # 5. Export native Google Doc to PDF (unknown Content-Length -> Connection: close)
            status, doc_call = _http_json(
                f"{self.base_url}/mcp",
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": wire_name,
                        "arguments": {"file_id": "doc_brief", "export_mime_type": "application/pdf"},
                    },
                },
                token=self.agent_token,
            )
            self.assertEqual(status, 200)
            doc_session = json.loads(doc_call["result"]["content"][0]["text"])
            with urllib.request.urlopen(doc_session["download_url"], timeout=15) as pdf_resp:
                self.assertEqual(pdf_resp.status, 200)
                self.assertEqual(pdf_resp.headers.get("Content-Type"), "application/pdf")
                self.assertEqual(pdf_resp.read(), pdf_blob)

            # 6. Invalid token returns 403
            bad_status, _ = _http_json(f"{self.base_url}{DRIVE_DOWNLOAD_PATH_PREFIX}gcm1.notavalidtoken1234567890")
            self.assertEqual(bad_status, 403)

            # 7. Revoking agent immediately invalidates existing un-expired download URL
            self.ctx.store.revoke_agent("media-agent")
            rev_status, rev_body = _http_json(session["download_url"])
            self.assertEqual(rev_status, 403)
            self.assertIn("revoked", json.dumps(rev_body).lower())

    def test_upstream_error_never_leaks_oauth_token(self) -> None:
        real_urlopen = urllib.request.urlopen

        def leaking_urlopen(req: Any, timeout: float = 30.0) -> Any:
            url = req.full_url if isinstance(req, urllib.request.Request) else str(req)
            if url.startswith(self.base_url):
                return real_urlopen(req, timeout=timeout)
            err_payload = f"upstream failure with Bearer {self.oauth_token}".encode("utf-8")
            raise urllib.error.HTTPError(url, 500, "Server Error", Message(), io.BytesIO(err_payload))

        wire_name = f"google-workspace__sable-house__{DRIVE_DOWNLOAD_TOOL_NAME}"
        with patch("urllib.request.urlopen", side_effect=leaking_urlopen):
            status, res = _http_json(
                f"{self.base_url}/mcp",
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {"name": wire_name, "arguments": {"file_id": "vid_1"}},
                },
                token=self.agent_token,
            )
        self.assertEqual(status, 200)
        self.assertTrue(res["result"].get("isError"))
        err_text = res["result"]["content"][0]["text"]
        self.assertNotIn(self.oauth_token, err_text)
        self.assertIn("[REDACTED]", err_text)


if __name__ == "__main__":
    unittest.main()
