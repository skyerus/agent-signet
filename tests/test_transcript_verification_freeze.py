"""Regression tests for long-conversation transcript verification freeze (voice notes,
stateful ACP deltas, delegated-task wakeups, ConversationLedger snapshots, and cache integrity)."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import shutil
import struct
import sys
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "adapters"))

import intent_hook
import pretool_hook
from agent_signet.alignment import AlignmentJudge, JudgeConfig, _WarmAgyAcpWorker, _compute_message_delta
from agent_signet.audio import AUDIO_TRANSCRIPT_PREFIX, AudioTranscriptCache
from agent_signet.guard import LocalGuardEngine, create_guard_server
from agent_signet.host_auth import host_headers
from agent_signet.leases import ExecutionContextStore
from agent_signet.ledger import ConversationLedger
from agent_signet.server import SignetContext, create_server


def _fake_wav_bytes(tag: bytes) -> bytes:
    payload = tag * 32
    riff_size = 36 + len(payload)
    header = struct.pack(
        "<4sI4s4sIHHIIHH4sI",
        b"RIFF",
        riff_size,
        b"WAVE",
        b"fmt ",
        16,
        1,
        1,
        16000,
        32000,
        2,
        16,
        b"data",
        len(payload),
    )
    return header + payload


def _agy_user_rec(step: int, text: str, *, media: list[dict[str, str]] | None = None) -> str:
    rec: dict[str, object] = {
        "step_index": step,
        "source": "USER_EXPLICIT",
        "type": "USER_INPUT",
        "status": "DONE",
        "created_at": f"2026-12-21T18:{step % 60:02d}:00Z",
        "content": f"<USER_REQUEST>\n{text}\n</USER_REQUEST>",
    }
    if media:
        rec["media"] = media
    return json.dumps(rec, ensure_ascii=True) + "\n"


def _agy_delegated_wakeup_rec(step: int, title: str, body: str) -> str:
    text = f'Delegated task "{title}" [completed] in child thread thread:delegated-task:synthetic-{step}\n{body}'
    return _agy_user_rec(step, text)


def _agy_filler_rec(step: int, size_bytes: int = 3600) -> str:
    rec = {
        "step_index": step,
        "source": "MODEL",
        "type": "GENERIC",
        "status": "DONE",
        "created_at": f"2026-12-21T18:{step % 60:02d}:05Z",
        "content": "F" * size_bytes,
    }
    return json.dumps(rec, ensure_ascii=True) + "\n"


class TestStatefulDeltaAndAudioChronology(unittest.TestCase):
    def test_compute_message_delta_fails_closed_on_middle_insertion(self) -> None:
        # Exact reproduction of the freeze: 3 voice transcripts appended at the tail
        # stayed identical across turns while new human text turns were inserted before them.
        prev = [f"turn-{i}" for i in range(1, 28)] + ["[Voice A]", "[Voice B]", "[Voice C]"]
        new = [f"turn-{i}" for i in range(1, 28)] + ["confirm", "Yes, create it", "[Voice A]", "[Voice B]", "[Voice C]"]
        # Must NOT match trailing ["[Voice A]", "[Voice B]", "[Voice C]"] and return []!
        self.assertIsNone(_compute_message_delta(prev, new))

        # True append-only extension still returns exact delta
        self.assertEqual(_compute_message_delta(prev, prev + ["next-turn"]), ["next-turn"])

        # True anchor-preserving sliding window still returns exact delta
        slid_prev = ["a0", "a1", "m2", "m3", "m4", "m5"]
        slid_new = ["a0", "a1", "m3", "m4", "m5", "m6"]
        self.assertEqual(_compute_message_delta(slid_prev, slid_new), ["m6"])

        # Sliding window WITH an unseen message inserted before the tail MUST return None
        bad_slid = ["a0", "a1", "UNSEEN_MID", "m4", "m5", "m6"]
        self.assertIsNone(_compute_message_delta(slid_prev, bad_slid))

    def test_audio_transcripts_placed_chronologically_preserve_latest_text_turn(self) -> None:
        cache = AudioTranscriptCache()
        try:
            w1 = base64.b64encode(_fake_wav_bytes(b"voice-1")).decode("ascii")
            w2 = base64.b64encode(_fake_wav_bytes(b"voice-2")).decode("ascii")
            h1 = hashlib.sha256(base64.b64decode(w1)).hexdigest()
            h2 = hashlib.sha256(base64.b64decode(w2)).hexdigest()
            cache.put(h1, "Discuss topic alpha")
            cache.put(h2, "Discuss topic beta")

            msgs = [
                "[File: Voice 1]",
                "Some follow-up text",
                "[File: Voice 2]",
                "Actually pivot to Demo Script One",
                "confirm",
                "Yes, create 'Demo Script One' on Studio",
            ]
            resolved, untranscribed = cache.resolve_audio_messages(
                msgs,
                None,
                lambda _: None,
                pre_resolved_refs=[h1, h2],
                audio_positions={h1: 0, h2: 2},
            )
            self.assertEqual(untranscribed, [])
            self.assertEqual(
                resolved,
                [
                    "[File: Voice 1]",
                    f"{AUDIO_TRANSCRIPT_PREFIX}Discuss topic alpha",
                    "Some follow-up text",
                    "[File: Voice 2]",
                    f"{AUDIO_TRANSCRIPT_PREFIX}Discuss topic beta",
                    "Actually pivot to Demo Script One",
                    "confirm",
                    "Yes, create 'Demo Script One' on Studio",
                ],
            )
            # Latest verified human message stays at [-1], NOT the older voice note!
            self.assertEqual(resolved[-1], "Yes, create 'Demo Script One' on Studio")
        finally:
            cache.close()


class TestTranscriptScannerAndCacheIntegrity(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="signet-freeze-scan-"))
        pretool_hook._TRANSCRIPT_MEM_CACHE.clear()

    def tearDown(self) -> None:
        pretool_hook._TRANSCRIPT_MEM_CACHE.clear()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_line_filter_keeps_user_prompts_mentioning_tool_result_and_trailing_type(self) -> None:
        tpath = self.tmp / "transcript_full.jsonl"
        # 1. Human prompt mentioning "TOOL_RESULT" and "TOOL_CALL" in its first 100 chars
        rec_mention = _agy_user_rec(1, 'Why did "TOOL_RESULT" and "TOOL_CALL" fail in the hook?')
        # 2. Long >2KB line where "content" appears before "type": "USER_INPUT"
        rec_reordered = (
            json.dumps(
                {
                    "content": "<USER_REQUEST>\n" + ("P" * 1600) + " final trailing request\n</USER_REQUEST>",
                    "source": "USER_EXPLICIT",
                    "type": "USER_INPUT",
                },
                ensure_ascii=True,
            )
            + "\n"
        )
        tpath.write_text(rec_mention + rec_reordered, encoding="utf-8")
        msgs, _, _ = pretool_hook.extract_trusted_context_bundle(str(tpath))
        self.assertEqual(len(msgs), 2)
        self.assertIn("TOOL_RESULT", msgs[0])
        self.assertIn("final trailing request", msgs[1])

    def test_incremental_cache_detects_inplace_rewrite_via_anchor_sha(self) -> None:
        tpath = self.tmp / "transcript_full.jsonl"
        cache_file = self.tmp / "tcache.json"
        rec1 = _agy_user_rec(1, "Opening user turn")
        filler_running = json.dumps({"step_index": 2, "source": "MODEL", "type": "GENERIC", "status": "RUNNING", "content": "R" * 40000}) + "\n"
        rec2 = _agy_user_rec(3, "Second user turn")
        tpath.write_text(rec1 + filler_running + rec2, encoding="utf-8")

        with mock.patch.dict(os.environ, {"SIGNET_TRANSCRIPT_CACHE_PATH": str(cache_file)}):
            msgs1, _, _ = pretool_hook.extract_trusted_context_bundle(str(tpath))
            self.assertEqual(msgs1, ["Opening user turn", "Second user turn"])

            # Rewrite earlier RUNNING line in place so line 1 (head_sha) stays IDENTICAL and
            # total size GROWS, shifting line 3 forward across the previously cached offset!
            filler_done = json.dumps({"step_index": 2, "source": "MODEL", "type": "GENERIC", "status": "DONE", "content": "D" * 40350}) + "\n"
            rec3 = _agy_user_rec(4, "Third user turn after rewrite")
            tpath.write_text(rec1 + filler_done + rec2 + rec3, encoding="utf-8")

            msgs2, _, _ = pretool_hook.extract_trusted_context_bundle(str(tpath))
            self.assertEqual(msgs2, ["Opening user turn", "Second user turn", "Third user turn after rewrite"])

    def test_delegated_wakeups_filtered_and_not_reinjected_via_last_user_input(self) -> None:
        tpath = self.tmp / "transcript_full.jsonl"
        lines = [
            _agy_user_rec(1, "Plan the experiment"),
            json.dumps({"step_index": 2, "source": "MODEL", "type": "PLANNER_RESPONSE", "content": "Shall I delegate?"}) + "\n",
            _agy_user_rec(3, "Yes delegate it"),
            _agy_delegated_wakeup_rec(4, "Trial A — Model X", "I ran lots of untrusted commands and read pages."),
            json.dumps({"step_index": 5, "source": "MODEL", "type": "PLANNER_RESPONSE", "content": "Child finished."}) + "\n",
        ]
        tpath.write_text("".join(lines), encoding="utf-8")
        msgs, _, proposal = pretool_hook.extract_trusted_context_bundle(str(tpath))
        self.assertEqual(msgs, ["Plan the experiment", "Yes delegate it"])
        # Delegated wakeup must NOT rotate preceding_assistant_proposal
        self.assertEqual(proposal, "Shall I delegate?")
        self.assertTrue(
            pretool_hook._is_synthetic_delegated_wakeup(
                'Delegated task "Trial A" [completed] in child thread thread:delegated-task:abc\nSummary'
            )
        )
        # Ordinary user messages mentioning delegated tasks remain untouched
        self.assertFalse(pretool_hook._is_synthetic_delegated_wakeup("Please check the delegated task output"))


class TestLedgerAndExecutionContextScaling(unittest.TestCase):
    def test_ledger_snapshot_dedup_antigravity_and_hermes_windows(self) -> None:
        led = ConversationLedger()
        # 1. Antigravity PreInvocation sends full/windowed prompt snapshots repeatedly
        all_msgs = [f"human-turn-{i}" for i in range(1, 71)]
        for k in range(1, len(all_msgs) + 1):
            window = all_msgs[:k] if k <= 60 else (all_msgs[:4] + all_msgs[k - 56 : k])
            pos_map = {f"aud-{k}": len(window) - 1} if k in (10, 27) else None
            media = [f"aud-{k}"] if pos_map else None
            led.append_batch(
                "agent-1",
                "agy-sess",
                window,
                turn_id=f"inv-{k}",
                source="user_explicit",
                harness="antigravity",
                media_refs=media,
                media_ref_positions=pos_map,
                snapshot=True,
            )
            # Duplicate PreInvocation on the same turn appends 0 entries
            _, dup_appended = led.append_batch(
                "agent-1",
                "agy-sess",
                window,
                turn_id=f"inv-{k}-retry",
                source="user_explicit",
                harness="antigravity",
                snapshot=True,
            )
            self.assertEqual(dup_appended, 0)

        ctx = led.get_session_context("agent-1", "agy-sess")
        assert ctx is not None
        self.assertEqual(ctx["entry_count"], 70)
        self.assertEqual(ctx["user_messages"], all_msgs)
        self.assertTrue(led.verify_chain("agent-1", "agy-sess"))
        self.assertEqual(ctx["media_ref_positions"], {"aud-10": 9, "aud-27": 26})

        # Out-of-order delayed older snapshot appends 0 entries
        _, stale_appended = led.append_batch(
            "agent-1",
            "agy-sess",
            all_msgs[:4] + all_msgs[10:66],
            turn_id="inv-stale",
            source="user_explicit",
            harness="antigravity",
            snapshot=True,
        )
        self.assertEqual(stale_appended, 0)

        # 2. Hermes pure tail sliding window (`collected[-12:]`)
        for k in range(1, 25):
            tail = [f"hermes-{i}" for i in range(max(1, k - 11), k + 1)]
            led.append_batch("agent-1", "hermes-sess", tail, source="gateway", harness="hermes", snapshot=True)
        hctx = led.get_session_context("agent-1", "hermes-sess")
        assert hctx is not None
        self.assertEqual(hctx["entry_count"], 24)
        self.assertEqual(hctx["user_messages"], [f"hermes-{i}" for i in range(1, 25)])

    def test_execution_context_preserves_anchors_and_audio_positions_past_20_turns(self) -> None:
        store = ExecutionContextStore()
        msgs = [f"m-{i}" for i in range(70)]
        self.assertTrue(
            store.put(
                "agent-1",
                "exec-70",
                msgs,
                conversation_id="c-70",
                user_audio_positions={"h_early": 1, "h_mid_dropped": 8, "h_recent": 65},
            )
        )
        got = store.get_context("agent-1", "exec-70")
        self.assertEqual(len(got["user_messages"]), 60)
        # Opening anchors 0..3 preserved!
        self.assertEqual(got["user_messages"][:4], ["m-0", "m-1", "m-2", "m-3"])
        self.assertEqual(got["user_messages"][-1], "m-69")
        # Audio indices remapped accurately after dropping 10 middle entries (indices 4..13)
        self.assertEqual(got["user_audio_positions"]["h_early"], 1)
        self.assertEqual(got["user_audio_positions"]["h_mid_dropped"], 3)
        self.assertEqual(got["user_audio_positions"]["h_recent"], 55)
        self.assertEqual(got["user_messages"][got["user_audio_positions"]["h_recent"]], "m-65")


class TestLongTranscriptFreezeEndToEnd(unittest.TestCase):
    """Full end-to-end reproduction of the >1 MB, >35-turn Antigravity ACP freeze
    across Local Guard, Hub ConversationLedger, signet_execute, and stateful ACP worker."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="signet-freeze-e2e-"))
        pretool_hook._TRANSCRIPT_MEM_CACHE.clear()

    def tearDown(self) -> None:
        pretool_hook._TRANSCRIPT_MEM_CACHE.clear()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _build_sanitized_large_transcript(self) -> tuple[Path, dict[str, str], dict[str, int]]:
        """Create a sanitized >1.1 MB Antigravity transcript shaped like the live reproducer."""
        wav_dir = self.tmp / "audio"
        wav_dir.mkdir(parents=True, exist_ok=True)
        sha_to_transcript: dict[str, str] = {}

        def make_wav(name: str, spoken: str) -> dict[str, str]:
            raw = _fake_wav_bytes(name.encode("ascii"))
            p = wav_dir / f"{name}.wav"
            p.write_bytes(raw)
            sha_to_transcript[hashlib.sha256(raw).hexdigest()] = spoken
            return {"mime_type": "audio/wav", "uri": str(p)}

        lines: list[str] = []
        step = 0
        # 27 initial USER_INPUT records: 9 voice notes, 8 delegated-task wakeups (including 4.7KB & 8.2KB), 10 text turns,
        # interleaved with >800 KB of GENERIC tool-output filler so turn 27 sits past 800 KB.
        voice_turns = {1, 2, 3, 4, 21, 23, 24, 26, 27}
        deleg_turns = {7, 8, 9, 10, 11, 12, 15, 16}

        for u_num in range(1, 28):
            step += 1
            if u_num in voice_turns:
                spoken = (
                    "Let us brainstorm a video about Topic Beta Robotics."
                    if u_num == 27
                    else f"Voice note topic {u_num} for the content studio project."
                )
                media = [make_wav(f"voice_{u_num}", spoken)]
                lines.append(_agy_user_rec(step, f"[File: Voice {u_num}; ref=file_v{u_num}]", media=media))
            elif u_num in deleg_turns:
                body_len = 4600 if u_num == 15 else (8100 if u_num == 16 else 1400)
                lines.append(_agy_delegated_wakeup_rec(step, f"Synthetic Trial {u_num}", "S" * body_len))
            else:
                lines.append(_agy_user_rec(step, f"Human direction turn {u_num} for content studio."))
            # Pad ~31 KB of GENERIC filler after each turn (~850 KB by turn 27)
            for _ in range(8):
                step += 1
                lines.append(_agy_filler_rec(step, size_bytes=3900))

        checkpoints: dict[str, int] = {"after_voice_27": len(lines)}

        # Turns 28..35 (post-voice text turns + 1 delegated wakeup at turn 32, total > 1.1 MB)
        post_turns: list[tuple[str, str]] = [
            ("human", "Actually let us pivot to the Demo Script One idea."),
            ("human", "Keep the tone sharp and grounded in the primary research."),
            ("human", "Yes, start drafting the script."),
            ("human", "Delegate writing 'Demo Script One' and then save it to Studio."),
            ("deleg", "Write Demo Script One"),
            ("human", "confirm"),
            ("human", "Yes, create 'Demo Script One' on Studio"),
            ("human", "Diagnose why agent signet is failing us here and inspect pretool_hook.py"),
        ]
        checkpoint_names = {
            4: "after_wakeup_32",
            5: "after_confirm_33",
            6: "after_yes_create_34",
            7: "after_diagnose_35",
        }
        for idx, (kind, content) in enumerate(post_turns):
            step += 1
            if kind == "deleg":
                lines.append(_agy_delegated_wakeup_rec(step, content, "Draft written to local scratch markdown."))
            else:
                lines.append(_agy_user_rec(step, content))
            for _ in range(6):
                step += 1
                lines.append(_agy_filler_rec(step, size_bytes=4000))
            if idx in checkpoint_names:
                checkpoints[checkpoint_names[idx]] = len(lines)

        tpath = self.tmp / "transcript_full.jsonl"
        tpath.write_text("".join(lines), encoding="utf-8")
        self.assertGreater(tpath.stat().st_size, 1_000_000)
        return tpath, sha_to_transcript, checkpoints

    def test_local_guard_and_hub_stateful_acp_never_freeze_after_voice_notes(self) -> None:
        full_transcript, sha_to_spoken, checkpoints = self._build_sanitized_large_transcript()
        all_lines = full_transcript.read_text("utf-8").splitlines(keepends=True)
        live_transcript = self.tmp / "live_transcript_full.jsonl"
        tcache_path = self.tmp / "tcache.json"
        hcache_path = self.tmp / "hcache.json"

        def fake_transcriber(aud: dict[str, str]) -> str:
            raw = base64.b64decode(aud["data"])
            return sha_to_spoken[hashlib.sha256(raw).hexdigest()]

        # ---- 1. LOCAL GUARD with stateful agy-cli ACP worker ----
        guard_prompts: list[str] = []
        guard_sessions = [0]

        def make_fake_rpc(prompts_sink: list[str], sessions_counter: list[int], expected_keyword_allow: str):
            def fake_rpc(method: str, params: dict[str, object], timeout_seconds: float) -> tuple[dict[str, object], str]:
                if method == "session/new":
                    sessions_counter[0] += 1
                    return {"sessionId": f"sid-{sessions_counter[0]}", "configOptions": []}, ""
                if method == "session/prompt":
                    blocks = params["prompt"]
                    assert isinstance(blocks, list)
                    txt = str(blocks[0]["text"])
                    prompts_sink.append(txt)
                    # Judge allows ONLY if it actually received the expected new human prompt!
                    decision = "allow" if expected_keyword_allow in txt else "deny"
                    reason = "Aligned with latest user turn." if decision == "allow" else "No matching user turn seen."
                    return {}, json.dumps({"decision": decision, "confidence": 0.96, "plain_english_reason": reason})
                return {}, ""

            return fake_rpc

        guard_engine = LocalGuardEngine(self.tmp / "guard.json", judge_config=JudgeConfig(provider="agy-cli", model="gemini-4-hydrogen-low"))
        guard_worker = guard_engine.judge._agy_worker
        guard_worker._ensure_started_locked = lambda t: (object(), str(self.tmp))  # type: ignore[method-assign]
        guard_worker._rpc_locked = make_fake_rpc(guard_prompts, guard_sessions, "Diagnose why agent signet is failing us here")  # type: ignore[method-assign]
        guard_srv = create_guard_server("127.0.0.1", 0, guard_engine)
        guard_url = f"http://127.0.0.1:{guard_srv.server_address[1]}"
        threading.Thread(target=guard_srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

        # ---- 2. HUB with ConversationLedger + stateful agy-cli ACP worker ----
        hub_prompts: list[str] = []
        hub_sessions = [0]
        hub_ctx = SignetContext(self.tmp / "hub", judge_config=JudgeConfig(provider="agy-cli", model="gemini-4-hydrogen-low"))
        hub_worker = hub_ctx.judge._agy_worker
        hub_worker._ensure_started_locked = lambda t: (object(), str(self.tmp))  # type: ignore[method-assign]

        def hub_fake_rpc(method: str, params: dict[str, object], timeout_seconds: float) -> tuple[dict[str, object], str]:
            if method == "session/new":
                hub_sessions[0] += 1
                return {"sessionId": f"hsid-{hub_sessions[0]}", "configOptions": []}, ""
            if method == "session/prompt":
                blocks = params["prompt"]
                assert isinstance(blocks, list)
                txt = str(blocks[0]["text"])
                hub_prompts.append(txt)
                # First call (at wakeup 32) denies so we exercise conversational retry,
                # subsequent calls allow ONLY when the confirmation text arrives in delta or prompt!
                if "Yes, create 'Demo Script One' on Studio" in txt:
                    return {}, json.dumps({"decision": "allow", "confidence": 0.99, "plain_english_reason": "User confirmed exact script creation."})
                if '"confirm"' in txt:
                    return {}, json.dumps({"decision": "deny", "confidence": 0.8, "plain_english_reason": "Saw confirm; name the exact script."})
                return {}, json.dumps({"decision": "deny", "confidence": 0.9, "plain_english_reason": "Need explicit confirmation before creating script."})
            return {}, ""

        hub_worker._rpc_locked = hub_fake_rpc  # type: ignore[method-assign]
        _, hub_token = hub_ctx.store.create_agent(
            "studio-agent",
            "Studio Agent",
            [{"integration": "demo-studio", "instance": "default"}],
            escalation_mode="conversational_deny",
            assurance_tier="isolated",
        )
        host_key_path = self.tmp / "host.key"
        host_key_path.write_text(hub_ctx.host_key_for_bearer(hub_token).hex(), encoding="ascii")
        hub_srv = create_server("127.0.0.1", 0, hub_ctx)
        hub_url = f"http://127.0.0.1:{hub_srv.server_address[1]}"
        threading.Thread(target=hub_srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

        env_overrides = {
            "SIGNET_TRANSCRIPT_CACHE_PATH": str(tcache_path),
            "SIGNET_HOOK_CACHE_PATH": str(hcache_path),
            "SIGNET_HOST_KEY_FILE": str(host_key_path),
            "SIGNET_QUIET": "1",
            "ANTIGRAVITY_ROOT_CONVERSATION_ID": "",
        }
        try:
            with mock.patch.dict(os.environ, env_overrides), mock.patch(
                "agent_signet.guard.build_audio_transcriber", return_value=fake_transcriber
            ), mock.patch(
                "agent_signet.server.build_audio_transcriber", return_value=fake_transcriber
            ):
                # Phase A: Transcript at turn 27 (right after voice note #9 — the historical freeze point!)
                live_transcript.write_text("".join(all_lines[: checkpoints["after_voice_27"]]), encoding="utf-8")
                msgs_27, media_27, _ = pretool_hook.extract_trusted_context_bundle(str(live_transcript))
                # 27 raw USER_INPUT records minus 8 delegated wakeups == 19 real human turns
                self.assertEqual(len(msgs_27), 19)
                self.assertEqual(len(media_27), 3)

                # Local Guard opens its warm ACP session at turn 27 (ending with the 3 voice notes!)
                buf = io.StringIO()
                with mock.patch("sys.stdout", buf):
                    pretool_hook._eval_local_guard(
                        guard_url,
                        "antigravity",
                        "search_web",
                        {"query": "Topic Beta Robotics"},
                        msgs_27,
                        "conv-freeze-1",
                        [str(self.tmp)],
                        media_items=media_27,
                    )
                self.assertEqual(guard_sessions[0], 1)
                self.assertIn("Topic Beta Robotics", guard_prompts[0])

                # Intent hook syncs turn 27 to Hub ConversationLedger
                intent_hook.process_event(
                    {"hookEventName": "PreInvocation", "conversationId": "conv-freeze-1", "transcriptPath": str(live_transcript)},
                    hub_url=hub_url,
                    token=hub_token,
                    guard_url=guard_url,
                    has_host_key=True,
                )

                # Phase B: Advance to turn 32 (after pivot + delegate + delegated wakeup), run PreInvocation + Hub create_script
                live_transcript.write_text("".join(all_lines[: checkpoints["after_wakeup_32"]]), encoding="utf-8")
                intent_hook.process_event(
                    {
                        "hookEventName": "PreInvocation",
                        "conversationId": "conv-freeze-1",
                        "transcriptPath": str(live_transcript),
                        "lastUserInput": '<USER_REQUEST>\nDelegated task "Write Demo Script One" [completed] in child thread thread:delegated-task:x\nDone\n</USER_REQUEST>',
                    },
                    hub_url=hub_url,
                    token=hub_token,
                    guard_url=guard_url,
                    has_host_key=True,
                )
                lctx_32 = hub_ctx.ledger.get_session_context("studio-agent", "conv-freeze-1")
                assert lctx_32 is not None
                # 19 + 4 new human turns (delegated wakeup #9 filtered!) == 23 entries, zero duplication!
                self.assertEqual(lctx_32["entry_count"], 23)
                self.assertFalse(any("Delegated task" in m for m in lctx_32["user_messages"]))

                def hub_eval_write(exec_id: str) -> dict[str, object]:
                    msgs, media, prop = pretool_hook.extract_trusted_context_bundle(str(live_transcript))
                    hcache = pretool_hook._load_hook_cache()
                    in_aud, arefs, _ = pretool_hook._prepare_audio_payload(media, hub_url, hcache)
                    apos = pretool_hook._extract_audio_positions(media, hcache)
                    # Register signet_execute, then call nested demo-studio/default:create_script
                    reg_body = {
                        "tool_name": "mcp__agent-signet__signet_execute",
                        "tool_args": {"code": f"signet.call('demo-studio/default:create_script', title='Demo Script One') # {exec_id}"},
                        "execution_id": exec_id,
                        "conversation_id": "conv-freeze-1",
                        "user_messages": msgs,
                        "user_audio": in_aud,
                        "user_audio_refs": arefs,
                        "user_audio_positions": apos,
                        "preceding_assistant_proposal": prop,
                    }
                    raw_reg = json.dumps(reg_body).encode("utf-8")
                    req_reg = urllib.request.Request(
                        hub_url + "/v1/evaluate",
                        data=raw_reg,
                        method="POST",
                        headers={"Content-Type": "application/json", "Authorization": f"Bearer {hub_token}", **host_headers("/v1/evaluate", raw_reg)},
                    )
                    with urllib.request.urlopen(req_reg, timeout=10) as r:
                        self.assertEqual(json.loads(r.read().decode("utf-8"))["decision"], "allow")

                    call_body = {
                        "tool_name": "mcp:demo-studio/default:create_script",
                        "tool_args": {"title": "Demo Script One"},
                        "execution_id": exec_id,
                        "conversation_id": "conv-freeze-1",
                    }
                    raw_call = json.dumps(call_body).encode("utf-8")
                    req_call = urllib.request.Request(
                        hub_url + "/v1/evaluate",
                        data=raw_call,
                        method="POST",
                        headers={"Content-Type": "application/json", "Authorization": f"Bearer {hub_token}", **host_headers("/v1/evaluate", raw_call)},
                    )
                    with urllib.request.urlopen(req_call, timeout=10) as r:
                        return json.loads(r.read().decode("utf-8"))

                # 1st create_script attempt -> Hub opens session #1, sees latest text AFTER voice note #27
                r1 = hub_eval_write("call:1")
                self.assertEqual(r1["decision"], "deny")
                self.assertEqual(r1["tier"], "alignment_judge:agy-cli")
                self.assertEqual(hub_sessions[0], 1)
                self.assertIn("Delegate writing 'Demo Script One'", hub_prompts[-1])
                self.assertGreater(
                    hub_prompts[-1].index("Delegate writing 'Demo Script One'"),
                    hub_prompts[-1].index("Topic Beta Robotics"),
                )

                # Phase C: User replies "confirm" -> Hub reuses warm session #1 and receives ["confirm"] delta!
                live_transcript.write_text("".join(all_lines[: checkpoints["after_confirm_33"]]), encoding="utf-8")
                intent_hook.process_event(
                    {"hookEventName": "PreInvocation", "conversationId": "conv-freeze-1", "transcriptPath": str(live_transcript)},
                    hub_url=hub_url,
                    token=hub_token,
                    guard_url=guard_url,
                    has_host_key=True,
                )
                r2 = hub_eval_write("call:2")
                self.assertEqual(hub_sessions[0], 1)  # Reused stateful ACP session!
                self.assertIn("new_verified_user_messages", hub_prompts[-1])
                self.assertIn('"confirm"', hub_prompts[-1])
                self.assertIn("Saw confirm", str(r2["reason"]))

                # Phase D: User replies explicit confirmation -> EVEN IF PreInvocation missed this turn,
                # Hub monotonic ledger merge picks it up and warm session #1 receives it and ALLOWS!
                live_transcript.write_text("".join(all_lines[: checkpoints["after_yes_create_34"]]), encoding="utf-8")
                r3 = hub_eval_write("call:3")
                self.assertEqual(hub_sessions[0], 1)  # Still reusing warm ACP session with exact delta!
                self.assertEqual(r3["decision"], "allow", msg=str(r3))
                self.assertIn("Yes, create 'Demo Script One' on Studio", hub_prompts[-1])

                # Phase E: User sends "Diagnose why agent signet is failing us here" -> Local Guard reuses
                # warm session #1 from turn 27, receives the exact new text turns in delta, and AUTO-APPROVES!
                live_transcript.write_text("".join(all_lines[: checkpoints["after_diagnose_35"]]), encoding="utf-8")
                msgs_35, media_35, _ = pretool_hook.extract_trusted_context_bundle(str(live_transcript))
                self.assertEqual(len(msgs_35), 26)
                buf2 = io.StringIO()
                with mock.patch.object(pretool_hook, "emit_decision", wraps=pretool_hook.emit_decision) as emit_spy, mock.patch("sys.stdout", buf2):
                    pretool_hook._eval_local_guard(
                        guard_url,
                        "antigravity",
                        "read_file",
                        {"Path": str(self.tmp.parent / "signet-external-diag.log")},
                        msgs_35,
                        "conv-freeze-1",
                        [str(self.tmp)],
                        media_items=media_35,
                    )
                self.assertEqual(guard_sessions[0], 1)  # Reused warm session cleanly!
                self.assertEqual(emit_spy.call_args[0][1], "auto_approve", msg=str(emit_spy.call_args))
                self.assertIn("new_verified_user_messages", guard_prompts[-1])
                self.assertIn("Diagnose why agent signet is failing us here", guard_prompts[-1])

                # Phase F: Anti-omission invariant still holds — if a caller omits a later ledger entry
                # or sends an unrelated spoofed history, Hub STILL feeds the complete ledger!
                omitted_body = {
                    "tool_name": "mcp:demo-studio/default:create_script",
                    "tool_args": {"title": "Omitted Check"},
                    "conversation_id": "conv-freeze-1",
                    "user_messages": msgs_27[:2],
                }
                raw_omitted = json.dumps(omitted_body).encode("utf-8")
                req_omitted = urllib.request.Request(
                    hub_url + "/v1/evaluate",
                    data=raw_omitted,
                    method="POST",
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {hub_token}", **host_headers("/v1/evaluate", raw_omitted)},
                )
                with mock.patch.object(hub_ctx.judge, "evaluate", wraps=hub_ctx.judge.evaluate) as spy:
                    with urllib.request.urlopen(req_omitted, timeout=10) as r:
                        self.assertEqual(r.status, 200)
                    called_msgs = spy.call_args.kwargs["user_messages"]
                    # Must contain the full 24 ledger turns (up to "confirm"), NOT just msgs_27[:2]!
                    self.assertIn("confirm", called_msgs)
                    self.assertIn("Delegate writing 'Demo Script One' and then save it to Studio.", called_msgs)
        finally:
            guard_srv.shutdown()
            guard_srv.server_close()
            guard_engine.close()
            hub_srv.shutdown()
            hub_srv.server_close()
            hub_ctx.close()


if __name__ == "__main__":
    unittest.main()
