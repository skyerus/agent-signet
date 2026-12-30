from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from adapters import intent_hook
from agent_signet.alignment import AlignmentJudge, AlignmentVerdict, JudgeConfig, _WarmAgyAcpWorker
from agent_signet.guard import LocalGuardEngine, create_guard_server
from agent_signet.http_pool import HTTPConnectionPool
from agent_signet.server import SignetContext, create_server


def _fake_wav_bytes(tag: bytes = b"prewarm-dedup") -> bytes:
    data = tag * 32
    size = 36 + len(data)
    return (
        b"RIFF"
        + size.to_bytes(4, "little")
        + b"WAVEfmt "
        + (16).to_bytes(4, "little")
        + (1).to_bytes(2, "little")
        + (1).to_bytes(2, "little")
        + (16000).to_bytes(4, "little")
        + (32000).to_bytes(4, "little")
        + (2).to_bytes(2, "little")
        + (16).to_bytes(2, "little")
        + b"data"
        + len(data).to_bytes(4, "little")
        + data
    )


class TestSkillDocRootsExtended(unittest.TestCase):
    def _make_engine(self, root: Path) -> LocalGuardEngine:
        engine = LocalGuardEngine(root / "guard.json", judge_config=JudgeConfig(provider="openai", api_key="test"))
        self.addCleanup(engine.close)
        return engine

    def test_web_skills_and_repo_agents_skills_fast_pass_and_keep_security_rails(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-web-skills-") as td:
            root = Path(td)
            fake_home = root / "home"
            ws = root / "workspace"
            ws.mkdir()

            skye_skill = fake_home / "web" / "skills" / "skills" / "skye-design" / "SKILL.md"
            skye_inv = fake_home / "web" / "skills" / "skills" / "skye-design" / "dna" / "INVARIANTS.md"
            sable_skill = fake_home / "web" / "sable-house" / ".agents" / "skills" / "sable-design" / "SKILL.md"
            for p in (skye_skill, skye_inv, sable_skill):
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("# Doc\n", encoding="utf-8")

            # Sensitive / non-doc files inside ~/web/skills/skills MUST NOT fast-pass
            env_file = skye_skill.parent / ".env"
            env_file.write_text("SECRET=1\n", encoding="utf-8")
            script_file = skye_skill.parent / "run.py"
            script_file.write_text("print(1)\n", encoding="utf-8")
            other_repo_code = fake_home / "web" / "sable-house" / "src" / "app.ts"
            other_repo_code.parent.mkdir(parents=True, exist_ok=True)
            other_repo_code.write_text("export {};\n", encoding="utf-8")

            ssh_key = fake_home / ".ssh" / "id_ed25519"
            ssh_key.parent.mkdir(parents=True, exist_ok=True)
            ssh_key.write_text("KEY\n", encoding="utf-8")
            escape_link = skye_skill.parent / "escape.md"
            escape_link.symlink_to(ssh_key)

            engine = self._make_engine(root)
            with (
                mock.patch.dict(os.environ, {"HOME": str(fake_home)}, clear=False),
                mock.patch.object(engine.judge, "evaluate", side_effect=AssertionError("LLM judge should not be called")),
            ):
                for p in (skye_skill, skye_inv, sable_skill):
                    verdict = engine.evaluate(
                        tool_name="read_file",
                        tool_args={"Path": str(p)},
                        user_messages=["Create a profile bio"],
                        conversation_id="conv-web-skills",
                        workspace_roots=[str(ws)],
                    )
                    self.assertEqual(verdict["decision"], "auto_approve", f"Expected allow for {p}: {verdict}")
                    self.assertEqual(verdict["stage"], "fast_path_skill_doc_read", f"Wrong stage for {p}: {verdict}")

            with mock.patch.dict(os.environ, {"HOME": str(fake_home)}, clear=False):
                # Writes MUST NOT fast-pass
                self.assertIsNone(engine._stage_a_fast_path("edit_file", {"Path": str(skye_skill)}, [str(ws)]))
                # Symlink escape MUST hit hard_rail
                v_esc = engine._stage_a_fast_path("read_file", {"Path": str(escape_link)}, [str(ws)])
                self.assertIsNotNone(v_esc)
                assert v_esc is not None
                self.assertEqual(v_esc["stage"], "hard_rail")
                # Non-skill source code, scripts, and dotfiles MUST NOT fast-pass
                for blocked in (env_file, script_file, other_repo_code):
                    v = engine._stage_a_fast_path("read_file", {"Path": str(blocked)}, [str(ws)])
                    if v is not None:
                        self.assertEqual(v["stage"], "hard_rail", f"Must not allow {blocked}: {v}")


class TestPaginationCacheAndSingleflight(unittest.TestCase):
    def test_read_file_pagination_slices_hit_allow_cache_and_coalesce_in_flight(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-page-cache-") as td:
            root = Path(td)
            ws = root / "workspace"
            ws.mkdir()
            other_repo = root / "other-repo"
            other_repo.mkdir()
            target_file = other_repo / "module.py"
            target_file.write_text("line\n" * 1000, encoding="utf-8")

            engine = LocalGuardEngine(root / "guard.json", judge_config=JudgeConfig(provider="openai", api_key="test"))
            self.addCleanup(engine.close)

            calls = 0
            gate = threading.Event()
            entered = threading.Event()

            def fake_oai(*args, **kwargs):
                nonlocal calls
                calls += 1
                entered.set()
                gate.wait(timeout=5.0)
                return AlignmentVerdict(
                    decision="allow",
                    confidence=0.95,
                    plain_english_reason="Read-only source inspection aligned.",
                    provider="openai",
                    model="test",
                )

            results: list[dict] = []

            def run_read(start_line: int, end_line: int) -> None:
                results.append(
                    engine.evaluate(
                        tool_name="read_file",
                        tool_args={"Path": str(target_file), "StartLine": start_line, "EndLine": end_line},
                        user_messages=["Inspect module.py in other-repo"],
                        conversation_id="conv-sf",
                        workspace_roots=[str(ws)],
                    )
                )

            with mock.patch.object(engine.judge, "_call_openai_compat", side_effect=fake_oai):
                t1 = threading.Thread(target=run_read, args=(1, 400))
                t2 = threading.Thread(target=run_read, args=(401, 800))
                t1.start()
                self.assertTrue(entered.wait(timeout=2.0))
                t2.start()
                time.sleep(0.05)
                gate.set()
                t1.join(timeout=5.0)
                t2.join(timeout=5.0)

                # Both parallel slices coalesced into ONE judge call!
                self.assertEqual(calls, 1)
                self.assertEqual(len(results), 2)
                self.assertTrue(all(r["decision"] == "auto_approve" for r in results))

                # Third slice sequentially hits verdict cache directly (0 extra judge calls)
                r3 = engine.evaluate(
                    tool_name="read_file",
                    tool_args={"Path": str(target_file), "StartLine": 801, "EndLine": 1000, "ByteOffset": 0},
                    user_messages=["Inspect module.py in other-repo"],
                    conversation_id="conv-sf",
                    workspace_roots=[str(ws)],
                )
                self.assertEqual(r3["decision"], "auto_approve")
                self.assertEqual(calls, 1)
                self.assertGreaterEqual(engine.judge.cache_stats()["verdict_cache"]["hits"], 2)

                # New user turn invalidates cache cleanly
                r4 = engine.evaluate(
                    tool_name="read_file",
                    tool_args={"Path": str(target_file), "StartLine": 1, "EndLine": 200},
                    user_messages=["Inspect module.py in other-repo", "Stop reading that repo"],
                    conversation_id="conv-sf",
                    workspace_roots=[str(ws)],
                )
                self.assertEqual(r4["decision"], "auto_approve")
                self.assertEqual(calls, 2)

    def test_singleflight_never_shares_or_caches_deny_or_escalate(self) -> None:
        judge = AlignmentJudge(JudgeConfig(provider="openai", model="test", api_key="k", timeout_seconds=5.0))
        self.addCleanup(judge.close)
        calls = 0
        gate = threading.Event()
        entered = threading.Event()

        def fake_oai(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 1:
                entered.set()
                gate.wait(timeout=5.0)
            return AlignmentVerdict(
                decision="escalate",
                confidence=0.9,
                plain_english_reason="Needs confirmation",
                provider="openai",
                model="test",
            )

        out: list[AlignmentVerdict] = []

        def call_eval() -> None:
            out.append(
                judge.evaluate(
                    user_messages=["Check status"],
                    plain_english_policy="Policy",
                    tool_uri="local:read_file",
                    tool_args={"Path": "/tmp/a.txt"},
                    cache_tool_args={"Path": "/tmp/a.txt"},
                )
            )

        with mock.patch.object(judge, "_call_openai_compat", side_effect=fake_oai):
            t1 = threading.Thread(target=call_eval)
            t2 = threading.Thread(target=call_eval)
            t1.start()
            self.assertTrue(entered.wait(timeout=2.0))
            t2.start()
            time.sleep(0.05)
            gate.set()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)

        self.assertEqual(len(out), 2)
        self.assertTrue(all(v.decision == "escalate" for v in out))
        self.assertEqual(calls, 2)
        self.assertEqual(judge.cache_stats()["verdict_cache"]["hits"], 0)


class TestWarmAgyOverflowPool(unittest.TestCase):
    def test_overflow_worker_runs_concurrent_requests_in_parallel_and_reaps_when_idle(self) -> None:
        judge = AlignmentJudge(JudgeConfig(provider="agy-cli", model="gemini-4-hydrogen-low", timeout_seconds=5.0))
        self.addCleanup(judge.close)
        judge._agy_overflow_idle_ttl = 0.05

        class _AliveProc:
            def poll(self):
                return None

            def terminate(self):
                return None

            def wait(self, timeout=None):
                return 0

            stdin = stdout = stderr = None

        active = 0
        max_active = 0
        counter_lock = threading.Lock()
        both_in = threading.Barrier(2, timeout=3.0)

        def fake_stateful(self_w: _WarmAgyAcpWorker, **kwargs):
            nonlocal active, max_active
            with self_w._lock:
                self_w._proc = _AliveProc()  # type: ignore[assignment]
                with counter_lock:
                    active += 1
                    max_active = max(max_active, active)
                try:
                    both_in.wait()
                    self_w.usage_totals["calls"] += 1
                    return json.dumps({"decision": "allow", "confidence": 0.95, "plain_english_reason": "aligned"})
                finally:
                    with counter_lock:
                        active -= 1
                    self_w.last_used_at = time.monotonic()

        # Mark primary as already started so contention triggers lazy overflow worker
        judge._agy_worker._proc = _AliveProc()  # type: ignore[assignment]

        verdicts: list[AlignmentVerdict] = []

        def run_one(path: str, sid: str) -> None:
            verdicts.append(
                judge.evaluate(
                    user_messages=["Inspect repo files"],
                    plain_english_policy="Allow reads",
                    tool_uri="local:read_file",
                    tool_args={"Path": path},
                    session_key=sid,
                )
            )

        with (
            mock.patch.dict(os.environ, {"SIGNET_AGY_MAX_WORKERS": "2"}),
            mock.patch.object(_WarmAgyAcpWorker, "evaluate_stateful", new=fake_stateful),
        ):
            t1 = threading.Thread(target=run_one, args=("/repo/a.py", "guard:c1"))
            t2 = threading.Thread(target=run_one, args=("/repo/b.py", "guard:c2"))
            t1.start()
            time.sleep(0.03)
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)

            # Both calls ran concurrently across primary + overflow worker!
            self.assertEqual(max_active, 2)
            self.assertEqual(len(verdicts), 2)
            self.assertTrue(all(v.decision == "allow" for v in verdicts))
            stats_peak = judge.cache_stats()["acp_worker"]
            self.assertEqual(stats_peak["calls"], 2)
            self.assertEqual(stats_peak["overflow_workers_active"], 1)

            # Wait past idle TTL; next selection reaps overflow worker and retains retired usage totals
            time.sleep(0.08)
            selected = judge._select_agy_worker()
            self.assertIs(selected, judge._agy_worker)
            stats_after = judge.cache_stats()["acp_worker"]
            self.assertEqual(stats_after["overflow_workers_active"], 0)
            self.assertEqual(stats_after["calls"], 2)


class TestPrewarmAudioDeduplication(unittest.TestCase):
    def test_prewarm_skips_redundant_http_posts_within_ttl(self) -> None:
        with tempfile.TemporaryDirectory(prefix="signet-prewarm-dedup-") as td:
            root = Path(td)
            engine = LocalGuardEngine(root / "guard.json", judge_config=JudgeConfig(provider="heuristic"))
            srv = create_guard_server("127.0.0.1", 0, engine)
            port = srv.server_address[1]
            guard_url = f"http://127.0.0.1:{port}"
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            t.start()
            self.addCleanup(engine.close)
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)

            wav = root / "voice.wav"
            wav.write_bytes(_fake_wav_bytes())
            cache_file = root / "hook_cache.json"
            items = [{"mime_type": "audio/wav", "uri": str(wav)}]

            with (
                mock.patch("agent_signet.guard.build_audio_transcriber", return_value=lambda _a: "Check logs"),
                mock.patch.dict(os.environ, {"SIGNET_HOOK_CACHE_PATH": str(cache_file)}),
            ):
                # First call sends inline audio over HTTP and records prewarmed_at
                r1 = intent_hook._prewarm_local_guard_audio(guard_url, items)
                self.assertTrue(r1.get("ok"))
                self.assertNotIn("skipped", r1)

                # Immediate second PreInvocation skips HTTP completely (0 network calls)
                with mock.patch("urllib.request.urlopen", side_effect=AssertionError("Should skip redundant prewarm")):
                    r2 = intent_hook._prewarm_local_guard_audio(guard_url, items)
                self.assertTrue(r2.get("ok"))
                self.assertEqual(r2.get("skipped"), "already_prewarmed")


class TestHubKeepAliveErrorFraming(unittest.TestCase):
    def test_401_with_unread_post_body_closes_connection_cleanly(self) -> None:
        import http.client
        import urllib.error

        with tempfile.TemporaryDirectory(prefix="signet-keepalive-401-") as td:
            root = Path(td)
            ctx = SignetContext(data_dir=root / "hub")
            self.addCleanup(ctx.close)
            srv = create_server("127.0.0.1", 0, ctx)
            self.addCleanup(srv.server_close)
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            t.start()
            self.addCleanup(srv.shutdown)

            port = srv.server_address[1]
            body = json.dumps({"event_type": "search_miss", "tool_name": "signet_search", "query": "sig"}).encode("utf-8")

            # Raw HTTP/1.1 connection verifies server sends `Connection: close` when body wasn't consumed
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            self.addCleanup(conn.close)
            conn.request(
                "POST",
                "/v1/telemetry",
                body=body,
                headers={"Authorization": "Bearer invalid-token", "Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 401)
            self.assertEqual((resp.getheader("Connection") or "").lower(), "close")

            # Pooled client handles 401 and follow-up request cleanly without 400 desync
            pool = HTTPConnectionPool(max_per_host=2)
            self.addCleanup(pool.close_all)
            url = f"http://127.0.0.1:{port}"
            with self.assertRaises(urllib.error.HTTPError) as cm:
                pool.request(
                    f"{url}/v1/telemetry",
                    method="POST",
                    headers={"Authorization": "Bearer invalid-token", "Content-Type": "application/json"},
                    body=body,
                    timeout=5.0,
                )
            self.assertEqual(cm.exception.code, 401)
            r2 = pool.request(f"{url}/healthz", method="GET", timeout=5.0)
            self.assertEqual(r2.status, 200)


if __name__ == "__main__":
    unittest.main()
