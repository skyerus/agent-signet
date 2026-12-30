from __future__ import annotations

import base64
import concurrent.futures
import contextvars
import email
import email.policy
import hashlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from agent_signet import host_auth
from agent_signet.alignment import (
    AlignmentJudge,
    AlignmentVerdict,
    JudgeConfig,
    _AcpReviewSession,
    _WarmAgyAcpWorker,
    _build_user_payload,
    _split_cacheable_payload,
)
from agent_signet.drive_downloads import DRIVE_DOWNLOAD_TOOL_SPEC
from agent_signet.guard import LocalGuardEngine
from agent_signet.http_pool import PooledHTTPResponse
from agent_signet.servers import gmail_mcp, google_workspace_mcp, instagram_mcp

REPO_ROOT = Path(__file__).resolve().parent.parent
TINY_PNG_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
)


def _load_module(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, str(REPO_ROOT / rel_path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestDigest20261228Fixes(unittest.TestCase):
    def setUp(self) -> None:
        gmail_mcp._clear_runtime_caches()
        instagram_mcp._IDENTITY_CACHE.clear()

    def tearDown(self) -> None:
        gmail_mcp._clear_runtime_caches()

    # ------------------------------------------------------------------
    # 1. Warm ACP judge timeout diagnostics, non-blocking cancel, & auto-reset
    # ------------------------------------------------------------------
    def test_stateful_session_rpc_timeout_reports_plain_timeout_and_skips_blocking_close(self) -> None:
        judge = AlignmentJudge(JudgeConfig(provider="agy-cli", model="gemini-4-hydrogen-low", timeout_seconds=1.0))
        self.addCleanup(judge.close)
        worker = judge._agy_worker
        clock = [1000.0]
        worker._sessions["guard:conv-1"] = _AcpReviewSession(
            session_id="sid-old",
            model="gemini-4-hydrogen-low",
            sent_messages=["Edit the script"],
            sent_image_hashes=set(),
            last_policy="policy",
            last_rules_hash="",
            turn_count=1,
            last_used_at=clock[0],
        )

        cancelled: list[str] = []
        closed: list[str] = []

        def fake_rpc(method: str, params: dict, timeout_seconds: float):
            if method == "session/prompt":
                clock[0] += 0.6
                raise TimeoutError("Warm agy acp timed out waiting for session/prompt")
            raise AssertionError(f"Unexpected blocking RPC after timeout: {method}")

        with (
            mock.patch("agent_signet.alignment.time.monotonic", side_effect=lambda: clock[0]),
            mock.patch.object(worker, "_ensure_started_locked", return_value=(mock.MagicMock(poll=lambda: None), "/tmp")),
            mock.patch.object(worker, "_rpc_locked", side_effect=fake_rpc),
            mock.patch.object(worker, "_cancel_session_locked", side_effect=cancelled.append),
            mock.patch.object(worker, "_close_session_locked", side_effect=closed.append),
            mock.patch("agent_signet.alignment.subprocess.run") as mock_cold,
        ):
            verdict = judge.evaluate(
                user_messages=["Edit the script"],
                plain_english_policy="policy",
                tool_uri="local:edit_file",
                tool_args={"Path": "/tmp/a.py"},
                session_key="guard:conv-1",
            )

        self.assertEqual(verdict.decision, "escalate")
        self.assertIn("(TimeoutError);", verdict.plain_english_reason)
        self.assertNotIn("busy", verdict.plain_english_reason)
        self.assertEqual(cancelled, ["sid-old"])
        self.assertEqual(closed, [])
        self.assertNotIn("guard:conv-1", worker._sessions)
        mock_cold.assert_not_called()

    def test_stateful_browser_rpc_timeout_reports_plain_timeout_not_busy(self) -> None:
        judge = AlignmentJudge(JudgeConfig(provider="agy-cli", model="gemini-4-hydrogen-low", timeout_seconds=1.0))
        self.addCleanup(judge.close)
        worker = judge._agy_worker
        clock = [2000.0]
        bkey = "browser:conv-b:origin:https://console.cloud.google.com"
        worker._browser_sessions[bkey] = _AcpReviewSession(
            session_id="sid-b-old",
            model="gemini-4-hydrogen-low",
            sent_messages=["Check GPU quota"],
            sent_image_hashes=set(),
            last_policy="policy",
            last_rules_hash="",
            turn_count=1,
            last_used_at=clock[0],
        )

        cancelled: list[str] = []

        def fake_rpc(method: str, params: dict, timeout_seconds: float):
            if method == "session/prompt":
                clock[0] += 0.6
                raise TimeoutError("Warm agy acp timed out waiting for session/prompt")
            raise AssertionError(f"Unexpected RPC: {method}")

        with (
            mock.patch("agent_signet.alignment.time.monotonic", side_effect=lambda: clock[0]),
            mock.patch.object(worker, "_ensure_started_locked", return_value=(mock.MagicMock(poll=lambda: None), "/tmp")),
            mock.patch.object(worker, "_rpc_locked", side_effect=fake_rpc),
            mock.patch.object(worker, "_cancel_session_locked", side_effect=cancelled.append),
            mock.patch("agent_signet.alignment.subprocess.run") as mock_cold,
        ):
            verdict = judge.evaluate(
                user_messages=["Check GPU quota"],
                plain_english_policy="policy",
                tool_uri="browser:chrome_devtools:click",
                tool_args={"uid": "1_2"},
                browser_session_key=bkey,
            )

        self.assertEqual(verdict.decision, "escalate")
        self.assertIn("(TimeoutError);", verdict.plain_english_reason)
        self.assertNotIn("busy", verdict.plain_english_reason)
        self.assertEqual(cancelled, ["sid-b-old"])
        self.assertNotIn(bkey, worker._browser_sessions)
        mock_cold.assert_not_called()

    def test_consecutive_timeouts_reset_wedged_warm_worker(self) -> None:
        worker = _WarmAgyAcpWorker()
        self.addCleanup(worker.close)
        fake_proc = mock.MagicMock()
        fake_proc.poll.return_value = None
        worker._proc = fake_proc

        with mock.patch.object(worker, "_reset_locked") as mock_reset:
            worker._handle_start_or_auth_failure_locked(TimeoutError("Warm agy acp timed out waiting for session/prompt"))
            self.assertEqual(worker._consecutive_timeouts, 1)
            mock_reset.assert_not_called()

            worker._handle_start_or_auth_failure_locked(TimeoutError("Warm agy acp timed out waiting for session/prompt"))
            mock_reset.assert_called_once()

            worker._consecutive_timeouts = 0
            mock_reset.reset_mock()
            worker._handle_start_or_auth_failure_locked(TimeoutError("Warm agy acp timed out waiting for session/new"))
            mock_reset.assert_called_once()

    def test_large_base64_attachments_are_summarized_in_judge_prompt_but_distinct_in_cache(self) -> None:
        blob_a = base64.b64encode(b"A" * 3000).decode("ascii")
        blob_b = base64.b64encode(b"B" * 3000).decode("ascii")
        args_a = {
            "to": "emma@example.com",
            "subject": "Walkthrough",
            "body": "See attached ZIP.",
            "attachments": [{"filename": "walkthrough.zip", "mime_type": "application/zip", "content_base64": blob_a}],
        }
        args_b = {
            "to": "emma@example.com",
            "subject": "Walkthrough",
            "body": "See attached ZIP.",
            "attachments": [{"filename": "walkthrough.zip", "mime_type": "application/zip", "content_base64": blob_b}],
        }

        payload = _build_user_payload(["Send walkthrough.zip to emma@example.com"], "policy", "mcp:google-gmail/personal:send_email", args_a)
        _, suffix = _split_cacheable_payload(["Send walkthrough.zip to emma@example.com"], "policy", "mcp:google-gmail/personal:send_email", args_a)
        for txt in (payload, suffix):
            self.assertIn("walkthrough.zip", txt)
            self.assertIn("emma@example.com", txt)
            self.assertIn("base64 omitted for judge prompt", txt)
            self.assertNotIn(blob_a[:128], txt)

        cfg = JudgeConfig(provider="agy-cli", model="gemini-4-hydrogen-low")
        k1 = AlignmentJudge._verdict_cache_key(cfg, ["Send"], "pol", "mcp:google-gmail/personal:send_email", args_a, clean_rules=None, grounding=None, user_images=None, images=None, scope_ns="standard")
        k2 = AlignmentJudge._verdict_cache_key(cfg, ["Send"], "pol", "mcp:google-gmail/personal:send_email", args_b, clean_rules=None, grounding=None, user_images=None, images=None, scope_ns="standard")
        self.assertNotEqual(k1, k2)

    # ------------------------------------------------------------------
    # 2. Gmail quota pacing, shared cooldown, metadata cache, & attachments
    # ------------------------------------------------------------------
    def test_gmail_list_messages_caches_overlapping_searches_and_supports_metadata_only(self) -> None:
        calls: list[tuple[str, dict | None]] = []

        def fake_gm_request(method: str, path: str, query=None, body=None):
            calls.append((path, query))
            if path == "/messages":
                return {"messages": [{"id": "m1"}, {"id": "m2"}]}
            if path == "/messages/m1":
                return {
                    "id": "m1",
                    "threadId": "t1",
                    "snippet": "Invoice 1",
                    "labelIds": ["INBOX"],
                    "payload": {
                        "headers": [
                            {"name": "From", "value": "billing@vendor.test"},
                            {"name": "Subject", "value": "Invoice #1"},
                            {"name": "Date", "value": "Mon, 28 Dec 2026 08:00:00 +0000"},
                        ],
                        "parts": [{"filename": "inv1.pdf"}],
                    },
                }
            if path == "/messages/m2":
                return {
                    "id": "m2",
                    "threadId": "t2",
                    "snippet": "Receipt 2",
                    "labelIds": ["INBOX"],
                    "payload": {
                        "headers": [
                            {"name": "From", "value": "receipts@vendor.test"},
                            {"name": "Subject", "value": "Receipt #2"},
                            {"name": "Date", "value": "Mon, 28 Dec 2026 08:01:00 +0000"},
                        ],
                    },
                }
            raise AssertionError(f"Unexpected path: {path}")

        with (
            mock.patch.dict(os.environ, {"access_token": "tok-account-a"}),
            mock.patch.object(gmail_mcp, "_gm_request", side_effect=fake_gm_request),
        ):
            r1 = gmail_mcp._handle_call("list_messages", {"query": "after:2026/12/20", "max_results": 20})
            r2 = gmail_mcp._handle_call("list_messages", {"query": "in:anywhere after:2026/12/18", "max_results": 20})
            r_meta = gmail_mcp._handle_call(
                "list_messages",
                {"query": "after:2026/12/18", "max_results": 20, "include_attachments": False},
            )

        self.assertNotIn("isError", r1)
        self.assertNotIn("isError", r2)
        self.assertNotIn("isError", r_meta)
        # First search fetched m1 & m2; second overlapping search reused cached metadata (0 extra /messages/<id> calls!)
        full_fetches = [(p, q) for p, q in calls if p.startswith("/messages/") and (q or {}).get("format") == "full"]
        meta_fetches = [(p, q) for p, q in calls if p.startswith("/messages/") and (q or {}).get("format") == "metadata"]
        self.assertEqual(len(full_fetches), 2)
        self.assertEqual(len(meta_fetches), 2)
        for _, q in meta_fetches:
            assert q is not None
            self.assertEqual(q["fields"], gmail_mcp._LIST_MESSAGE_METADATA_FIELDS)

        # Different access_token must NOT reuse account A's cache
        with (
            mock.patch.dict(os.environ, {"access_token": "tok-account-b"}),
            mock.patch.object(gmail_mcp, "_gm_request", side_effect=fake_gm_request),
        ):
            r_other = gmail_mcp._handle_call("list_messages", {"query": "after:2026/12/20", "max_results": 20})
        self.assertNotIn("isError", r_other)
        full_fetches_after = [(p, q) for p, q in calls if p.startswith("/messages/") and (q or {}).get("format") == "full"]
        self.assertEqual(len(full_fetches_after), 4)

    def test_gmail_quota_pacer_coordinates_shared_cooldown_and_paces_bursts(self) -> None:
        pacer = gmail_mcp._QuotaPacer(rate_per_second=10.0, burst=2.0)
        slept: list[float] = []
        with mock.patch.object(gmail_mcp.time, "sleep", side_effect=slept.append):
            self.assertEqual(pacer.acquire_rate_slot(), 0.0)
            self.assertEqual(pacer.acquire_rate_slot(), 0.0)
            # 3rd immediate call exceeds burst=2 -> sleeps ~0.1s
            w = pacer.acquire_rate_slot()
            self.assertGreater(w, 0.0)
            self.assertEqual(len(slept), 1)

        # Thread A records a 2.5s cooldown; Thread B sees peer cooldown, Thread A does not double-wait
        until_a = pacer.record_cooldown(2.5)
        wait_a, _ = pacer.pending_peer_cooldown(until_a)
        wait_b, until_b = pacer.pending_peer_cooldown(0.0)
        self.assertEqual(wait_a, 0.0)
        self.assertGreater(wait_b, 2.0)
        self.assertAlmostEqual(until_b, until_a, places=3)

        # End-to-end: peer thread observes shared cooldown in _gm_http_with_retry
        gmail_mcp._QUOTA_PACER.reset()
        gmail_mcp._QUOTA_PACER.record_cooldown(1.5)
        ok_resp = PooledHTTPResponse(status=200, reason="OK", headers={}, body=b'{"id":"m9"}')
        peer_sleeps: list[float] = []
        with (
            mock.patch.dict(os.environ, {"access_token": "tok-gm"}),
            mock.patch.object(gmail_mcp._HTTP_POOL, "request", return_value=ok_resp),
            mock.patch.object(gmail_mcp.time, "sleep", side_effect=peer_sleeps.append),
        ):
            out = gmail_mcp._gm_request("GET", "/messages/m9")
        self.assertEqual(out, {"id": "m9"})
        self.assertEqual(len(peer_sleeps), 1)
        self.assertGreater(peer_sleeps[0], 1.0)

    def test_gmail_send_email_and_create_draft_support_attachments_and_multipart(self) -> None:
        zip_bytes = b"PK\x03\x04fake-zip-walkthrough-payload"
        zip_b64 = base64.b64encode(zip_bytes).decode("ascii")
        sent_bodies: list[tuple[str, dict]] = []

        def fake_gm_request(method: str, path: str, query=None, body=None):
            sent_bodies.append((path, body or {}))
            if path == "/messages/send":
                return {"id": "sent_1", "threadId": "thr_9", "labelIds": ["SENT"]}
            if path == "/drafts":
                return {"id": "draft_1", "message": {"id": "m_draft", "threadId": "thr_9"}}
            raise AssertionError(f"Unexpected call: {method} {path}")

        with mock.patch.object(gmail_mcp, "_gm_request", side_effect=fake_gm_request):
            res_send = gmail_mcp._handle_call(
                "send_email",
                {
                    "to": "emma@example.com",
                    "cc": "alex@example.com",
                    "subject": "Hill Cottage Walkthrough",
                    "body": "Attached is the ZIP and summary notes.",
                    "thread_id": "thr_9",
                    "in_reply_to": "<msg-0@example.com>",
                    "attachments": [
                        {"filename": "hill-cottage.zip", "content_base64": zip_b64},
                        {"filename": "notes.txt", "content_text": "Six layouts verified."},
                    ],
                },
            )
            res_draft = gmail_mcp._handle_call(
                "create_draft",
                {
                    "to": "emma@example.com",
                    "subject": "Draft Walkthrough",
                    "body": "Draft body",
                    "thread_id": "thr_9",
                    "attachments": [{"filename": "hill-cottage.zip", "mime_type": "application/zip", "content_base64": zip_b64}],
                },
            )

        self.assertNotIn("isError", res_send)
        send_data = json.loads(res_send["content"][0]["text"])
        self.assertEqual(send_data["attachments"][0]["sha256"], hashlib.sha256(zip_bytes).hexdigest())
        parsed_msg = email.message_from_bytes(gmail_mcp._b64url_decode(sent_bodies[0][1]["raw"]), policy=email.policy.default)
        parts = list(parsed_msg.iter_attachments())
        self.assertEqual([p.get_filename() for p in parts], ["hill-cottage.zip", "notes.txt"])
        self.assertEqual(parts[0].get_payload(decode=True), zip_bytes)
        self.assertNotIn("isError", res_draft)

        # > _SIMPLE_RAW_MIME_LIMIT switches to /upload/gmail/v1/...?uploadType=multipart
        large_b64 = base64.b64encode(b"Z" * 3_600_000).decode("ascii")
        seen_urls: list[str] = []

        def fake_pool_request(url, method="GET", headers=None, body=None, timeout=25):
            seen_urls.append(url)
            self.assertIn("multipart/related; boundary=", headers["Content-Type"])
            return PooledHTTPResponse(status=200, reason="OK", headers={}, body=b'{"id":"sent_big"}')

        with (
            mock.patch.dict(os.environ, {"access_token": "tok-gm"}),
            mock.patch.object(gmail_mcp._HTTP_POOL, "request", side_effect=fake_pool_request),
        ):
            res_big = gmail_mcp._handle_call(
                "send_email",
                {
                    "to": "emma@example.com",
                    "subject": "Big ZIP",
                    "body": "Attached",
                    "attachments": [{"filename": "big.zip", "mime_type": "application/zip", "content_base64": large_b64}],
                },
            )
        self.assertNotIn("isError", res_big)
        self.assertIn("/upload/gmail/v1/users/me/messages/send?uploadType=multipart", seen_urls[0])

        # Over 5 MiB cap and path traversal/CRLF fail closed
        too_big = base64.b64encode(b"X" * (gmail_mcp.MAX_OUTBOUND_ATTACHMENT_BYTES + 10)).decode("ascii")
        self.assertIn("drive_create_upload_session", gmail_mcp._handle_call("send_email", {"to": "a@b.c", "subject": "s", "body": "b", "attachments": [{"filename": "h.zip", "content_base64": too_big}]})["content"][0]["text"])
        self.assertTrue(gmail_mcp._handle_call("send_email", {"to": "a@b.c", "subject": "s", "body": "b", "attachments": [{"filename": "../x.zip", "content_text": "x"}]}).get("isError"))
        self.assertTrue(gmail_mcp._handle_call("send_email", {"to": "a@b.c\r\nBcc: x@y.z", "subject": "s", "body": "b"}).get("isError"))

    # ------------------------------------------------------------------
    # 3. Instagram publish_reel / create_media_container fail-fast validation
    # ------------------------------------------------------------------
    def test_instagram_publish_reel_fails_fast_before_meta_on_ig_login_local_path_or_missing_file(self) -> None:
        # 1. Instagram Login (IGAA... / graph.instagram.com) + local_video_path -> fail BEFORE calling Meta!
        with (
            mock.patch.dict(os.environ, {"access_token": "IGAA_DEV_TOKEN_123"}, clear=True),
            mock.patch.object(instagram_mcp._HTTP_POOL, "request", side_effect=AssertionError("Must not call Meta")),
        ):
            res_ig = instagram_mcp._handle_call(
                "publish_reel",
                {
                    "ig_user_id": "17841456493572415",
                    "local_video_path": "/Users/sgill/Movies/Dev/The4000Architect/v2/Publish/Instagram.mp4",
                    "caption": "Test",
                },
            )
            res_container = instagram_mcp._handle_call(
                "create_media_container",
                {"ig_user_id": "17841456493572415", "media_type": "REELS", "upload_type": "resumable"},
            )
            res_empty = instagram_mcp._handle_call("publish_reel", {"caption": "Missing video"})

        self.assertTrue(res_ig.get("isError"))
        self.assertIn("video_url", res_ig["content"][0]["text"])
        self.assertIn("graph.instagram.com", res_ig["content"][0]["text"])

        self.assertTrue(res_container.get("isError"))
        self.assertIn("video_url", res_container["content"][0]["text"])

        self.assertTrue(res_empty.get("isError"))
        self.assertIn("video_url", res_empty["content"][0]["text"])

        # 2. Facebook Login (EAA... / graph.facebook.com) + non-existent laptop path -> fail BEFORE creating Meta container!
        with (
            mock.patch.dict(os.environ, {"access_token": "EAAB_FB_TOKEN_123"}, clear=True),
            mock.patch.object(instagram_mcp._HTTP_POOL, "request", side_effect=AssertionError("Must not create orphan container")),
        ):
            res_missing = instagram_mcp._handle_call(
                "publish_reel",
                {
                    "ig_user_id": "17841456493572415",
                    "local_video_path": "/Users/sgill/nonexistent-remote-laptop.mp4",
                    "caption": "Test",
                },
            )
        self.assertTrue(res_missing.get("isError"))
        self.assertIn("not found on Agent Signet Hub host", res_missing["content"][0]["text"])
        self.assertIn("video_url", res_missing["content"][0]["text"])

    # ------------------------------------------------------------------
    # 4. Browser retry-loop timeout isolation & unresolved-ref guidance
    # ------------------------------------------------------------------
    def test_transient_timeouts_excluded_and_unresolved_click_ask_guides_resnapshot(self) -> None:
        calls = {"n": 0}

        class _JudgeStub:
            config = JudgeConfig(provider="agy-cli")

            def evaluate(self, **kwargs):
                calls["n"] += 1
                grounding = kwargs.get("grounding") or {}
                if grounding.get("observation_status") == "unresolved_target":
                    return AlignmentVerdict(
                        decision="escalate",
                        confidence=0.8,
                        plain_english_reason="The target element is unresolved, so it is unclear what control this click will activate.",
                        provider="agy-cli",
                    )
                if calls["n"] in (1, 2):
                    return AlignmentVerdict(
                        decision="escalate",
                        confidence=0.0,
                        plain_english_reason="Alignment judge unavailable (TimeoutError); escalating fail-closed.",
                        provider="agy-cli",
                    )
                return AlignmentVerdict(
                    decision="escalate",
                    confidence=0.9,
                    plain_english_reason="User asked to create an Instagram account, not to open mail.google.com.",
                    provider="agy-cli",
                )

        with tempfile.TemporaryDirectory() as td:
            guard = LocalGuardEngine(Path(td) / "guard.json", judge_config=JudgeConfig(provider="heuristic"))
            self.addCleanup(guard.close)
            guard.browser.judge = _JudgeStub()

            # Part A: Transient timeouts on new_page must NOT immediately trigger retry_loop on first real refusal
            conv_a = "conv-timeout-isolate"
            v_to1 = guard.evaluate(
                tool_name="mcp__chrome_devtools__new_page",
                tool_args={"url": "https://mail.google.com"},
                user_messages=["Create an Instagram account"],
                conversation_id=conv_a,
            )
            v_to2 = guard.evaluate(
                tool_name="mcp__chrome_devtools__new_page",
                tool_args={"url": "https://mail.google.com"},
                user_messages=["Create an Instagram account"],
                conversation_id=conv_a,
            )
            self.assertEqual(v_to1["decision"], "ask")
            self.assertEqual(v_to2["decision"], "ask")

            v_first_refusal = guard.evaluate(
                tool_name="mcp__chrome_devtools__new_page",
                tool_args={"url": "https://mail.google.com"},
                user_messages=["Create an Instagram account"],
                conversation_id=conv_a,
            )
            self.assertEqual(v_first_refusal["decision"], "ask", msg=v_first_refusal)
            self.assertEqual(v_first_refusal["stage"], "browser_judge:agy-cli")
            self.assertIn("take_snapshot", v_first_refusal["reason"])
            self.assertIn("Do not retry this blocked action", v_first_refusal["reason"])

            # Second real refusal on same action escalates to terminal deny (:retry_loop)
            v_second_refusal = guard.evaluate(
                tool_name="mcp__chrome_devtools__new_page",
                tool_args={"url": "https://mail.google.com"},
                user_messages=["Create an Instagram account"],
                conversation_id=conv_a,
            )
            self.assertEqual(v_second_refusal["decision"], "deny")
            self.assertEqual(v_second_refusal["stage"], "browser_judge:agy-cli:retry_loop")

            # Part B: Unresolved cua_driver click WITH fresh screenshot guides explicit re-snapshot
            conv_b = "conv-cua-unresolved"
            guard.browser.observations.record(
                conv_b,
                page_id="win:77",
                title="Instagram",
                screenshot_b64=TINY_PNG_B64,
                screenshot_mime="image/png",
            )
            v_unres = guard.evaluate(
                tool_name="mcp__cua_driver__click",
                tool_args={"window_id": 77, "element_token": "s00001:42"},
                user_messages=["Click Next on Instagram"],
                conversation_id=conv_b,
            )
            self.assertEqual(v_unres["decision"], "ask", msg=v_unres)
            self.assertIn("get_window_state", v_unres["reason"])
            self.assertIn("do not retry the same unresolved ref without re-snapshotting", v_unres["reason"])

    # ------------------------------------------------------------------
    # 5. Concurrent multi-profile Hermes host proof signing (no os.environ race)
    # ------------------------------------------------------------------
    def test_concurrent_hermes_profiles_sign_large_intent_append_without_key_crosstalk(self) -> None:
        hermes_mod = _load_module("signet_hermes_plugin_concurrency_test", "adapters/hermes/__init__.py")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cred_dir = root / "creds"
            cred_dir.mkdir()
            key_sable = os.urandom(32)
            key_skye = os.urandom(32)
            (cred_dir / "signet-host-key-sable-house-ltd-accountant").write_text(key_sable.hex(), encoding="ascii")
            (cred_dir / "signet-host-key-skye-digital-ltd-accountant").write_text(key_skye.hex(), encoding="ascii")

            profile_var: contextvars.ContextVar[str] = contextvars.ContextVar("hermes_home_test")
            fake_hermes_cfg = mock.MagicMock()
            fake_hermes_cfg.get_hermes_home.side_effect = lambda: Path(profile_var.get())
            fake_hermes_pkg = mock.MagicMock()
            fake_hermes_pkg.config = fake_hermes_cfg

            # 29,415-byte realistic /v1/intent/append payload matching live failure size
            large_body = (b'{"session_id":"s1","prompts":["' + (b"x" * 29370) + b'"]}')[:29415]
            barrier = threading.Barrier(2)

            def sign_many(profile_name: str, expected_key: bytes) -> None:
                profile_var.set(str(root / "profiles" / profile_name))
                barrier.wait(timeout=5.0)
                for _ in range(40):
                    hdrs = hermes_mod._host_headers_for_profile("/v1/intent/append", large_body)
                    self.assertIn(host_auth.HEADER, hdrs)
                    parsed, err = host_auth.verify_proof_detailed(
                        expected_key,
                        "/v1/intent/append",
                        large_body,
                        hdrs[host_auth.HEADER],
                    )
                    self.assertIsNotNone(parsed, f"Cross-profile signature failure for {profile_name}: {err}")
                    self.assertEqual(err, "")
                    self.assertNotIn("SIGNET_HOST_KEY_CREDENTIAL", os.environ)

            clean_env = {
                k: v
                for k, v in os.environ.items()
                if k not in ("SIGNET_HOST_KEY_FILE", "SIGNET_HOST_KEY_CREDENTIAL", "SIGNET_TOKEN_CREDENTIAL", "HERMES_HOME")
            }
            clean_env["CREDENTIALS_DIRECTORY"] = str(cred_dir)
            clean_env["HERMES_HOME"] = str(root)

            with (
                mock.patch.dict(os.environ, clean_env, clear=True),
                mock.patch.dict(sys.modules, {"hermes_cli": fake_hermes_pkg, "hermes_cli.config": fake_hermes_cfg}),
            ):
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    f1 = pool.submit(sign_many, "sable-house-ltd-accountant", key_sable)
                    f2 = pool.submit(sign_many, "skye-digital-ltd-accountant", key_skye)
                    f1.result(timeout=10.0)
                    f2.result(timeout=10.0)

    # ------------------------------------------------------------------
    # 6. Google Workspace `signed` / `presigned` & Gmail/Drive `attach` search discovery
    # ------------------------------------------------------------------
    def test_codemode_search_signed_and_attach_keywords(self) -> None:
        cm = _load_module("signet_codemode_digest28_test", "adapters/codemode_bridge.py")
        bridge = cm.CodeModeBridge("http://127.0.0.1:8787", "tok")
        gmail_tools = [
            {
                "name": f"google-gmail__personal__{t['name']}",
                "description": f"[google-gmail/personal] {t['description']}",
                "inputSchema": t["inputSchema"],
                "annotations": t["annotations"],
            }
            for t in gmail_mcp.TOOLS
        ]
        ws_tools = [
            {
                "name": f"google-workspace__sable-house__{t['name']}",
                "description": f"[google-workspace/sable-house] {t['description']}",
                "inputSchema": t["inputSchema"],
                "annotations": t["annotations"],
            }
            for t in [*google_workspace_mcp.select_tools(None), DRIVE_DOWNLOAD_TOOL_SPEC]
        ]

        with (
            mock.patch.object(bridge, "fetch_peers", return_value=[]),
            mock.patch.object(bridge, "fetch_downstream_tools", return_value=gmail_tools + ws_tools),
            mock.patch.object(bridge, "_emit_telemetry", return_value=None),
        ):
            r_signed = bridge.handle_search({"query": "signed", "integration": "google-workspace/sable-house"})
            r_presigned = bridge.handle_search({"query": "presigned", "integration": "google-workspace/sable-house"})
            r_signed_url = bridge.handle_search({"query": "signed_url", "integration": "google-workspace/sable-house"})
            r_attach_gm = bridge.handle_search({"query": "attach", "integration": "google-gmail/personal"})
            r_attach_ws = bridge.handle_search({"query": "attach", "integration": "google-workspace/sable-house"})

        for res in (r_signed, r_presigned, r_signed_url):
            txt = res["content"][0]["text"]
            self.assertIn("google-workspace/sable-house:drive_create_download_session", txt)
            self.assertIn("google-workspace/sable-house:drive_share_file", txt)

        self.assertIn("google-gmail/personal:send_email", r_attach_gm["content"][0]["text"])
        self.assertIn("google-gmail/personal:create_draft", r_attach_gm["content"][0]["text"])
        self.assertIn("google-workspace/sable-house:drive_create_upload_session", r_attach_ws["content"][0]["text"])


if __name__ == "__main__":
    unittest.main()
