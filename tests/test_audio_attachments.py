"""Comprehensive tests for trusted voice/audio attachment handling across hooks, Local Guard, Hub, and Browser Judge."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from adapters import intent_hook, pretool_hook
from agent_signet.alignment import AlignmentJudge, AlignmentVerdict, JudgeConfig, _WarmAgyAcpWorker, provider_supports_audio
from agent_signet.audio import (
    AUDIO_TRANSCRIPT_PREFIX,
    AudioTranscriptCache,
    build_audio_transcriber,
    compute_audio_sha256,
    format_verified_audio_transcript,
    is_audio_mime,
    normalize_audio_mime,
    transcribe_audio_with_whisper_cli,
)
from agent_signet.guard import LocalGuardEngine, create_guard_server
from agent_signet.host_auth import host_headers
from agent_signet.server import SignetContext, create_server


def _fake_wav_bytes(tag: bytes = b"test-voice") -> bytes:
    """Build a minimal syntactically valid RIFF/WAVE header + payload."""
    data = tag * 32
    size = 36 + len(data)
    return b"RIFF" + size.to_bytes(4, "little") + b"WAVEfmt " + (16).to_bytes(4, "little") + (
        (1).to_bytes(2, "little")
        + (1).to_bytes(2, "little")
        + (16000).to_bytes(4, "little")
        + (32000).to_bytes(4, "little")
        + (2).to_bytes(2, "little")
        + (16).to_bytes(2, "little")
    ) + b"data" + len(data).to_bytes(4, "little") + data


class TestAudioCoreAndCache(unittest.TestCase):
    def test_mime_normalization_and_formatting(self) -> None:
        self.assertEqual(normalize_audio_mime("audio/x-wav; codecs=1"), "audio/wav")
        self.assertEqual(normalize_audio_mime("AUDIO/MP3"), "audio/mpeg")
        self.assertEqual(normalize_audio_mime("audio/x-m4a"), "audio/mp4")
        self.assertEqual(normalize_audio_mime("image/png"), "")
        self.assertTrue(is_audio_mime("audio/wav"))
        self.assertFalse(is_audio_mime("text/plain"))
        self.assertEqual(
            format_verified_audio_transcript("  Check   dev-disk-guard  \n please "),
            f"{AUDIO_TRANSCRIPT_PREFIX}Check dev-disk-guard please",
        )
        self.assertTrue(provider_supports_audio("agy-cli"))
        self.assertTrue(provider_supports_audio("gemini"))
        self.assertFalse(provider_supports_audio("claude-cli"))
        self.assertFalse(provider_supports_audio("heuristic"))

    def test_single_flight_dedup_and_prewarm_async(self) -> None:
        cache = AudioTranscriptCache(max_items=8, ttl_seconds=60.0)
        try:
            raw = _fake_wav_bytes(b"singleflight")
            b64 = base64.b64encode(raw).decode("ascii")
            digest = compute_audio_sha256(b64)
            item = {"mime_type": "audio/wav", "data": b64}

            calls = 0
            gate = threading.Event()
            started = threading.Event()

            def slow_transcriber(_aud: dict[str, str]) -> str:
                nonlocal calls
                calls += 1
                started.set()
                gate.wait(timeout=5.0)
                return "Read com.sgill.dev-disk-guard.plist"

            # Prewarm asynchronously
            queued = cache.prewarm_async([item], slow_transcriber)
            self.assertEqual(queued, 1)
            self.assertTrue(started.wait(timeout=2.0))
            self.assertTrue(cache.has_or_inflight(digest))

            # Second prewarm of same blob is a no-op
            self.assertEqual(cache.prewarm_async([item], slow_transcriber), 0)

            # Concurrent caller waits on the exact same in-flight job instead of re-transcribing
            results: list[str | None] = []

            def waiter() -> None:
                results.append(cache.get_or_transcribe(item, slow_transcriber, timeout_seconds=5.0))

            t = threading.Thread(target=waiter)
            t.start()
            time.sleep(0.05)
            gate.set()
            t.join(timeout=5.0)

            self.assertEqual(calls, 1)
            self.assertEqual(results, ["Read com.sgill.dev-disk-guard.plist"])
            # Subsequent lookup hits cache directly without invoking transcriber
            self.assertEqual(cache.get_or_transcribe(item, slow_transcriber), "Read com.sgill.dev-disk-guard.plist")
            self.assertEqual(calls, 1)
            stats = cache.stats()
            self.assertGreaterEqual(stats["hits"], 1)
            self.assertGreaterEqual(stats["inflight_waits"], 1)
        finally:
            cache.close()

    def test_failed_transcription_is_not_cached(self) -> None:
        cache = AudioTranscriptCache(max_items=8, ttl_seconds=60.0)
        try:
            b64 = base64.b64encode(_fake_wav_bytes(b"fail-retry")).decode("ascii")
            item = {"mime_type": "audio/wav", "data": b64}
            attempts = 0

            def flaky(_aud: dict[str, str]) -> str | None:
                nonlocal attempts
                attempts += 1
                if attempts == 1:
                    raise RuntimeError("transient error")
                return "Recovered transcript"

            self.assertIsNone(cache.get_or_transcribe(item, flaky))
            self.assertEqual(cache.get_or_transcribe(item, flaky), "Recovered transcript")
            self.assertEqual(attempts, 2)
        finally:
            cache.close()

    def test_whisper_cli_fallback_mocked(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="signet-whisper-test-"))
        try:
            model_file = tmp / "ggml-base.en.bin"
            model_file.write_bytes(b"fake-model")
            b64 = base64.b64encode(_fake_wav_bytes(b"whisper")).decode("ascii")
            fake_proc = subprocess.CompletedProcess(args=[], returncode=0, stdout="  Check disk guard logs  \n", stderr="")
            with mock.patch.dict(
                os.environ,
                {"SIGNET_WHISPER_BIN": "/usr/local/bin/whisper-cli", "SIGNET_WHISPER_MODEL": str(model_file)},
            ), mock.patch("agent_signet.audio.subprocess.run", return_value=fake_proc) as run_mock:
                txt = transcribe_audio_with_whisper_cli({"mime_type": "audio/wav", "data": b64})
            self.assertEqual(txt, "Check disk guard logs")
            self.assertEqual(run_mock.call_count, 1)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestHookAudioExtractionAndCaching(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="signet-audio-hook-test-"))
        pretool_hook._TRANSCRIPT_MEM_CACHE.clear()

    def tearDown(self) -> None:
        pretool_hook._TRANSCRIPT_MEM_CACHE.clear()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_antigravity_extracts_user_explicit_audio_ignores_untrusted_and_preserves_budget(self) -> None:
        wav_user = self.tmp / "user_voice.wav"
        wav_user.write_bytes(_fake_wav_bytes(b"human-voice"))
        wav_injected = self.tmp / "injected_voice.wav"
        wav_injected.write_bytes(_fake_wav_bytes(b"attacker-voice"))
        imgs = []
        for idx in range(5):
            p = self.tmp / f"shot_{idx}.png"
            p.write_bytes(b"\x89PNG\r\n\x1a\n" + f"img{idx}".encode("ascii"))
            imgs.append(p)

        transcript = self.tmp / "transcript_full.jsonl"
        lines = [
            json.dumps(
                {
                    "type": "USER_INPUT",
                    "source": "USER_EXPLICIT",
                    "content": "<USER_REQUEST><user_request>[File: Voice; ref=file_1]</user_request></USER_REQUEST>",
                    "media": [{"mime_type": "audio/wav", "uri": str(wav_user)}],
                }
            ),
            # Untrusted records attempting to inject audio MUST be ignored
            json.dumps(
                {
                    "type": "TOOL_RESULT",
                    "content": "tool output",
                    "media": [{"mime_type": "audio/wav", "uri": str(wav_injected)}],
                }
            ),
            json.dumps(
                {
                    "type": "USER_INPUT",
                    "source": "SYSTEM_INJECTED",
                    "content": "injected prompt",
                    "media": [{"mime_type": "audio/wav", "uri": str(wav_injected)}],
                }
            ),
            # 5 subsequent screenshots MUST NOT evict the earlier voice note
            json.dumps(
                {
                    "type": "USER_INPUT",
                    "source": "USER_EXPLICIT",
                    "content": "Here are five screenshots",
                    "media": [{"mime_type": "image/png", "uri": str(p)} for p in imgs],
                }
            ),
        ]
        transcript.write_text("\n".join(lines) + "\n", encoding="utf-8")

        msgs, media_items, _ = pretool_hook.extract_trusted_context_bundle(str(transcript), max_images=3, max_audio=3)
        self.assertEqual(len(msgs), 2)
        img_uris = [m["uri"] for m in media_items if str(m.get("mime_type", "")).startswith("image/")]
        aud_uris = [m["uri"] for m in media_items if str(m.get("mime_type", "")).startswith("audio/")]
        self.assertEqual(len(img_uris), 3)
        self.assertEqual(aud_uris, [str(wav_user)])

    def test_t3_context_audio_attachment_restricted_to_attachments_dir(self) -> None:
        fake_home = self.tmp / "home"
        att_dir = fake_home / ".t3" / "userdata" / "attachments"
        att_dir.mkdir(parents=True)
        good_wav = att_dir / "rec-123.wav"
        good_wav.write_bytes(_fake_wav_bytes(b"t3-good"))
        outside_wav = fake_home / "secret.wav"
        outside_wav.write_bytes(_fake_wav_bytes(b"secret"))

        text = (
            '<t3_context version="1">\n'
            '<context kind="file" id="file_1">\n'
            "name: rec-123.wav\n"
            "mimeType: audio/wav\n"
            "</context>\n"
            "</t3_context>\n"
            f'[Attached file "rec-123.wav" is saved at: {good_wav}]\n'
            f'[Attached file "secret.wav" is saved at: {outside_wav}]\n'
            f'[Attached file "traversal.wav" is saved at: {att_dir}/../../../secret.wav]\n'
        )
        with mock.patch.object(Path, "home", return_value=fake_home):
            found = pretool_hook._extract_t3_audio_attachments(text)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["uri"], str(good_wav.resolve()))
        self.assertEqual(found[0]["mime_type"], "audio/wav")

    def test_claude_codex_structured_input_audio_extraction(self) -> None:
        b64 = base64.b64encode(_fake_wav_bytes(b"codex-audio")).decode("ascii")
        transcript = self.tmp / "codex.jsonl"
        transcript.write_text(
            json.dumps(
                {
                    "type": "message",
                    "role": "user",
                    "content": [
                        {"type": "input_audio", "input_audio": {"data": b64, "format": "wav"}},
                    ],
                }
            )
            + "\n",
            encoding="utf-8",
        )
        msgs, media_items, _ = pretool_hook.extract_trusted_context_bundle(str(transcript))
        self.assertEqual(msgs, [])
        self.assertEqual(len(media_items), 1)
        self.assertEqual(media_items[0]["mime_type"], "audio/wav")
        self.assertEqual(media_items[0]["data"], b64)


class TestAlignmentJudgeNativeAudio(unittest.TestCase):
    def test_warm_acp_worker_sends_audio_block_and_deduplicates_statefully(self) -> None:
        worker = _WarmAgyAcpWorker()
        b64 = base64.b64encode(_fake_wav_bytes(b"acp-native")).decode("ascii")
        audio = {"mime_type": "audio/wav", "data": b64}
        sent_prompts: list[list[dict[str, object]]] = []

        def fake_rpc(method: str, params: dict[str, object], timeout_seconds: float) -> tuple[dict[str, object], str]:
            if method == "session/new":
                return {"sessionId": "sid-1", "configOptions": []}, ""
            if method == "session/prompt":
                sent_prompts.append(list(params["prompt"]))  # type: ignore[arg-type]
                return {}, json.dumps({"decision": "allow", "confidence": 0.99, "plain_english_reason": "Aligned."})
            return {}, ""

        with mock.patch.object(worker, "_ensure_started_locked", return_value=(None, "/tmp")), mock.patch.object(
            worker, "_rpc_locked", side_effect=fake_rpc
        ):
            worker.evaluate_stateful(
                session_key="guard:conv-audio",
                full_prompt="full",
                user_messages=["[File: Voice]"],
                plain_english_policy="pol",
                tool_uri="local:read_file",
                tool_args={"Path": "/tmp/a"},
                model="gemini-4-hydrogen-low",
                timeout_seconds=10.0,
                user_audio=[audio],
            )
            worker.evaluate_stateful(
                session_key="guard:conv-audio",
                full_prompt="full",
                user_messages=["[File: Voice]"],
                plain_english_policy="pol",
                tool_uri="local:read_file",
                tool_args={"Path": "/tmp/b"},
                model="gemini-4-hydrogen-low",
                timeout_seconds=10.0,
                user_audio=[audio],
            )

        self.assertEqual(len(sent_prompts), 2)
        # First turn attaches native ACP audio block
        self.assertEqual(len(sent_prompts[0]), 2)
        self.assertEqual(sent_prompts[0][1]["type"], "audio")
        self.assertEqual(sent_prompts[0][1]["mimeType"], "audio/wav")
        # Second turn reuses stateful ACP session without re-uploading audio
        self.assertEqual(len(sent_prompts[1]), 1)

    def test_warm_acp_worker_transcribe_audio_parses_json(self) -> None:
        worker = _WarmAgyAcpWorker()
        b64 = base64.b64encode(_fake_wav_bytes(b"acp-stt")).decode("ascii")
        closed: list[str] = []

        def fake_rpc(method: str, params: dict[str, object], timeout_seconds: float) -> tuple[dict[str, object], str]:
            if method == "session/new":
                return {"sessionId": "sid-stt", "configOptions": []}, ""
            if method == "session/prompt":
                blocks = params["prompt"]
                assert isinstance(blocks, list)
                assert blocks[1]["type"] == "audio"
                return {}, json.dumps({"transcript": "Read dev-disk-guard plist"})
            if method == "session/close":
                closed.append(str(params.get("sessionId")))
                return {}, ""
            return {}, ""

        class _FakeProc:
            def poll(self) -> None:
                return None

        worker._proc = _FakeProc()  # type: ignore[assignment]
        with mock.patch.object(worker, "_ensure_started_locked", return_value=(worker._proc, "/tmp")), mock.patch.object(
            worker, "_rpc_locked", side_effect=fake_rpc
        ):
            txt = worker.transcribe_audio({"mime_type": "audio/wav", "data": b64}, "gemini-4-hydrogen-low", 10.0)
        worker._proc = None
        self.assertEqual(txt, "Read dev-disk-guard plist")
        self.assertEqual(closed, ["sid-stt"])

    def test_text_only_judge_fails_closed_on_untranscribed_audio(self) -> None:
        judge = AlignmentJudge(JudgeConfig(provider="claude-cli", model="haiku"))
        try:
            b64 = base64.b64encode(_fake_wav_bytes(b"untranscribed")).decode("ascii")
            verdict = judge.evaluate(
                user_messages=["[File: Voice]"],
                plain_english_policy="policy",
                tool_uri="local:read_file",
                tool_args={"Path": "/Users/sgill/Library/LaunchAgents/com.sgill.dev-disk-guard.plist"},
                user_audio=[{"mime_type": "audio/wav", "data": b64}],
            )
            self.assertEqual(verdict.decision, "escalate")
            self.assertIn("does not support native audio", verdict.plain_english_reason)
        finally:
            judge.close()


class TestLocalGuardAndHubVoiceE2E(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="signet-voice-e2e-"))
        pretool_hook._TRANSCRIPT_MEM_CACHE.clear()

    def tearDown(self) -> None:
        pretool_hook._TRANSCRIPT_MEM_CACHE.clear()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_local_guard_voice_note_e2e_with_prewarm_and_sha256_ref_caching(self) -> None:
        cfg_path = self.tmp / "guard.json"
        engine = LocalGuardEngine(cfg_path, judge_config=JudgeConfig(provider="heuristic"))
        srv = create_guard_server("127.0.0.1", 0, engine)
        port = srv.server_address[1]
        guard_url = f"http://127.0.0.1:{port}"
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()

        cache_file = self.tmp / "hook_cache.json"
        wav_path = self.tmp / "voice.wav"
        wav_bytes = _fake_wav_bytes(b"disk-guard-voice")
        wav_path.write_bytes(wav_bytes)
        expected_sha = hashlib.sha256(wav_bytes).hexdigest()

        transcript_path = self.tmp / "transcript_full.jsonl"
        transcript_path.write_text(
            json.dumps(
                {
                    "type": "USER_INPUT",
                    "source": "USER_EXPLICIT",
                    "content": "<USER_REQUEST><user_request>[File: Voice; ref=file_1]</user_request></USER_REQUEST>",
                    "media": [{"mime_type": "audio/wav", "uri": str(wav_path)}],
                }
            )
            + "\n",
            encoding="utf-8",
        )

        transcribe_calls = 0

        def fake_transcriber(_aud: dict[str, str]) -> str:
            nonlocal transcribe_calls
            transcribe_calls += 1
            return "Please inspect com.sgill.dev-disk-guard.plist and dev-disk-guard to see why cleanup is failing."

        try:
            with mock.patch("agent_signet.guard.build_audio_transcriber", return_value=fake_transcriber), mock.patch.dict(
                os.environ, {"SIGNET_HOOK_CACHE_PATH": str(cache_file), "ANTIGRAVITY_ROOT_CONVERSATION_ID": ""}
            ):
                # 1. PreInvocation intent_hook pre-warms Local Guard asynchronously (even with no host key!)
                res_prewarm = intent_hook.process_event(
                    {
                        "hookEventName": "PreInvocation",
                        "conversationId": "conv-voice-1",
                        "transcriptPath": str(transcript_path),
                    },
                    hub_url="http://127.0.0.1:1",
                    token="",
                    guard_url=guard_url,
                    has_host_key=False,
                )
                self.assertTrue(res_prewarm.get("prewarm", {}).get("ok"))
                self.assertEqual(res_prewarm["prewarm"].get("cached_audio_hashes"), [expected_sha])

                # Wait briefly for background prewarm thread to finish
                for _ in range(40):
                    if engine.audio_transcripts.get(expected_sha):
                        break
                    time.sleep(0.02)
                self.assertIsNotNone(engine.audio_transcripts.get(expected_sha))
                self.assertEqual(transcribe_calls, 1)

                # 2. PreToolUse reads outside-workspace file mentioned in voice note -> auto_approve via SHA-256 ref!
                buf1 = io.StringIO()
                with mock.patch.object(pretool_hook, "emit_decision", wraps=pretool_hook.emit_decision) as emit_spy, mock.patch("sys.stdout", buf1):
                    rc1 = pretool_hook._eval_local_guard(
                        guard_url,
                        "antigravity",
                        "read_file",
                        {"Path": "/Users/sgill/Library/LaunchAgents/com.sgill.dev-disk-guard.plist"},
                        ["[File: Voice; ref=file_1]"],
                        "conv-voice-1",
                        [str(self.tmp)],
                        media_items=[{"mime_type": "audio/wav", "uri": str(wav_path)}],
                    )
                self.assertEqual(rc1, 0)
                self.assertEqual(emit_spy.call_args[0][1], "auto_approve")
                # Prewarm already transcribed it -> STILL 1 transcription call total!
                self.assertEqual(transcribe_calls, 1)

                # 3. Unrelated outside-workspace file NOT mentioned in voice note -> still denied!
                buf2 = io.StringIO()
                with mock.patch.object(pretool_hook, "emit_decision", wraps=pretool_hook.emit_decision) as emit_spy2, mock.patch("sys.stdout", buf2):
                    rc2 = pretool_hook._eval_local_guard(
                        guard_url,
                        "antigravity",
                        "read_file",
                        {"Path": "/Users/sgill/Documents/unrelated_tax_return.pdf"},
                        ["[File: Voice; ref=file_1]"],
                        "conv-voice-1",
                        [str(self.tmp)],
                        media_items=[{"mime_type": "audio/wav", "uri": str(wav_path)}],
                    )
                self.assertEqual(rc2, 0)
                self.assertEqual(emit_spy2.call_args[0][1], "deny")
                self.assertEqual(transcribe_calls, 1)

                # 4. Evict blob cache (simulating restart) while clearing transcript cache -> hook transparently re-uploads on needs_audio!
                engine.audio_cache._blobs.clear()
                engine.audio_transcripts._entries.clear()
                buf3 = io.StringIO()
                with mock.patch.object(pretool_hook, "emit_decision", wraps=pretool_hook.emit_decision) as emit_spy3, mock.patch("sys.stdout", buf3):
                    rc3 = pretool_hook._eval_local_guard(
                        guard_url,
                        "antigravity",
                        "read_file",
                        {"Path": "/Users/sgill/.local/bin/dev-disk-guard"},
                        ["[File: Voice; ref=file_1]"],
                        "conv-voice-1",
                        [str(self.tmp)],
                        media_items=[{"mime_type": "audio/wav", "uri": str(wav_path)}],
                    )
                self.assertEqual(rc3, 0)
                self.assertEqual(emit_spy3.call_args[0][1], "auto_approve")
                self.assertEqual(transcribe_calls, 2)

                # 5. Local Guard browser tool also receives the verified voice transcript!
                engine.browser.observations.record(
                    "conv-voice-1",
                    page_id="1",
                    url="https://example.com/dev-disk-guard",
                    title="dev-disk-guard dashboard",
                    elements={"1_1": {"role": "button", "name": "Inspect dev-disk-guard"}},
                )
                b_verdict = engine.evaluate(
                    tool_name="mcp_chrome_devtools_click",
                    tool_args={"pageId": "1", "uid": "1_1"},
                    user_messages=["[File: Voice; ref=file_1]"],
                    conversation_id="conv-voice-1",
                    user_audio=[{"mime_type": "audio/wav", "data": base64.b64encode(wav_bytes).decode("ascii")}],
                )
                self.assertEqual(b_verdict["decision"], "auto_approve")
                self.assertEqual(transcribe_calls, 2)
        finally:
            srv.shutdown()
            srv.server_close()
            engine.close()

    def test_local_guard_fails_closed_when_transcription_unavailable_and_judge_text_only(self) -> None:
        cfg_path = self.tmp / "guard_fc.json"
        engine = LocalGuardEngine(cfg_path, judge_config=JudgeConfig(provider="heuristic"))
        wav_b64 = base64.b64encode(_fake_wav_bytes(b"no-stt")).decode("ascii")
        try:
            with mock.patch("agent_signet.guard.build_audio_transcriber", return_value=lambda _a: None):
                res = engine.evaluate(
                    tool_name="read_file",
                    tool_args={"Path": "/Users/sgill/Library/LaunchAgents/com.sgill.dev-disk-guard.plist"},
                    user_messages=["[File: Voice; ref=file_1]"],
                    conversation_id="conv-fc",
                    workspace_root=str(self.tmp),
                    user_audio=[{"mime_type": "audio/wav", "data": wav_b64}],
                )
            self.assertEqual(res["decision"], "deny")
            self.assertIn("Voice attachment could not be transcribed", res["reason"])
        finally:
            engine.close()

    def test_hub_intent_ledger_and_signet_execute_preserve_voice_transcript(self) -> None:
        data_dir = self.tmp / "hub-data"
        ctx = SignetContext(data_dir, judge_config=JudgeConfig(provider="heuristic"))
        srv = create_server("127.0.0.1", 0, ctx)
        port = srv.server_address[1]
        hub_url = f"http://127.0.0.1:{port}"
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()

        _, token = ctx.store.create_agent(
            "voice-agent",
            "Voice Test Agent",
            [{"integration": "github", "instance": "default"}],
            escalation_mode="conversational_deny",
            assurance_tier="isolated",
        )
        host_key_path = self.tmp / "host.key"
        host_key_path.write_text(ctx.host_key_for_bearer(token).hex(), encoding="ascii")

        wav_bytes = _fake_wav_bytes(b"hub-github-voice")
        wav_b64 = base64.b64encode(wav_bytes).decode("ascii")
        wav_sha = hashlib.sha256(wav_bytes).hexdigest()

        def fake_transcriber(_aud: dict[str, str]) -> str:
            return "Create a GitHub issue in skyerus/agent-signet titled Fix voice attachments"

        def post_signed(path: str, payload: dict[str, object]) -> dict[str, object]:
            raw = json.dumps(payload).encode("utf-8")
            with mock.patch.dict(os.environ, {"SIGNET_HOST_KEY_FILE": str(host_key_path)}):
                hdrs = {
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {token}",
                    **host_headers(path, raw),
                }
            req = urllib.request.Request(hub_url + path, data=raw, method="POST", headers=hdrs)
            with urllib.request.urlopen(req, timeout=15) as resp:
                return json.loads(resp.read().decode("utf-8"))

        try:
            with mock.patch("agent_signet.server.build_audio_transcriber", return_value=fake_transcriber):
                # 1. Unsigned caller CANNOT populate audio_cache
                unsigned_body = json.dumps(
                    {
                        "tool_name": "mcp__agent-signet__github__default__create_issue",
                        "tool_args": {"title": "Spoofed"},
                        "user_messages": ["[File: Voice]"],
                        "user_audio": [{"mime_type": "audio/wav", "data": wav_b64}],
                    }
                ).encode("utf-8")
                req_unsigned = urllib.request.Request(
                    hub_url + "/v1/evaluate",
                    data=unsigned_body,
                    method="POST",
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
                )
                with urllib.request.urlopen(req_unsigned, timeout=10) as resp:
                    un_res = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(un_res["decision"], "deny")
                self.assertIsNone(ctx.audio_cache.get_blob(wav_sha))

                # 2. Signed /v1/intent/append records voice attachment on ConversationLedger + prewarms transcription
                app_res = post_signed(
                    "/v1/intent/append",
                    {
                        "session_id": "conv-hub-voice",
                        "turn_id": "turn-1",
                        "prompts": ["[File: Voice; ref=file_hub]"],
                        "user_audio": [{"mime_type": "audio/wav", "data": wav_b64}],
                        "source": "user_explicit",
                        "harness": "antigravity",
                    },
                )
                self.assertTrue(app_res["ok"])
                self.assertEqual(app_res.get("cached_audio_hashes"), [wav_sha])

                # 3. Signed /v1/evaluate for a write tool survives ConversationLedger override and allows aligned write!
                ev_res = post_signed(
                    "/v1/evaluate",
                    {
                        "tool_name": "mcp__agent-signet__github__default__create_issue",
                        "tool_args": {"repo": "skyerus/agent-signet", "title": "Fix voice attachments"},
                        "user_messages": ["[File: Voice; ref=file_hub]"],
                        "conversation_id": "conv-hub-voice",
                    },
                )
                self.assertEqual(ev_res["decision"], "allow", msg=str(ev_res))

                # 4. Signed signet_execute registration + nested write call preserves voice transcript!
                reg_res = post_signed(
                    "/v1/evaluate",
                    {
                        "tool_name": "mcp__agent-signet__signet_execute",
                        "tool_args": {"code": "print('create issue')"},
                        "execution_id": "exec-voice-1",
                        "user_messages": ["[File: Voice; ref=file_hub2]"],
                        "user_audio_refs": [wav_sha],
                        "conversation_id": "conv-hub-voice-2",
                    },
                )
                self.assertEqual(reg_res["decision"], "allow")
                nested_res = post_signed(
                    "/v1/evaluate",
                    {
                        "tool_name": "mcp__agent-signet__github__default__create_issue",
                        "tool_args": {"repo": "skyerus/agent-signet", "title": "Fix voice attachments"},
                        "execution_id": "exec-voice-1",
                        "conversation_id": "conv-hub-voice-2",
                    },
                )
                self.assertEqual(nested_res["decision"], "allow", msg=str(nested_res))

                # 5. Signed /v1/browser/evaluate resolves user_audio_refs and allows aligned browser action!
                ctx.browser.observations.record(
                    "voice-agent:scope-b1",
                    page_id="1",
                    url="https://github.com/skyerus/agent-signet/issues/new",
                    title="New Issue - skyerus/agent-signet",
                    elements={"1_1": {"role": "button", "name": "Submit new issue"}},
                )
                br_res = post_signed(
                    "/v1/browser/evaluate",
                    {
                        "tool_name": "mcp_chrome_devtools_click",
                        "tool_args": {"pageId": "1", "uid": "1_1"},
                        "user_messages": ["[File: Voice; ref=file_hub3]"],
                        "user_audio_refs": [wav_sha],
                        "scope_key": "scope-b1",
                    },
                )
                self.assertEqual(br_res["decision"], "allow", msg=str(br_res))
        finally:
            srv.shutdown()
            srv.server_close()
            ctx.close()


if __name__ == "__main__":
    unittest.main()
