from __future__ import annotations

import errno
import io
import json
import os
import threading
import time
import unittest
from unittest import mock

from agent_signet.alignment import (
    AlignmentJudge,
    JudgeConfig,
    _AgyWorkerBusyError,
    _WarmAgyAcpWorker,
    _format_judge_exception,
)
from agent_signet.cli import _raise_nofile_limit


class _DummyPipe:
    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


class _DummyProc:
    def __init__(self) -> None:
        self.stdin = _DummyPipe()
        self.stdout = _DummyPipe()
        self.stderr = _DummyPipe()
        self.terminated = False

    def poll(self) -> int | None:
        return 0 if self.terminated else None

    def terminate(self) -> None:
        self.terminated = True

    def wait(self, timeout: float | None = None) -> int:
        return 0

    def kill(self) -> None:
        self.terminated = True


class TestAcpResponseReader(unittest.TestCase):
    def setUp(self) -> None:
        self.worker = _WarmAgyAcpWorker()
        self.addCleanup(self.worker.close)
        self.attach_pipe()

    def attach_pipe(self) -> None:
        read_fd, write_fd = os.pipe()
        self.writer = os.fdopen(write_fd, "wb", buffering=0)
        self.addCleanup(self.writer.close)
        proc = _DummyProc()
        proc.stdin = io.StringIO()
        proc.stdout = os.fdopen(read_fd, "r", encoding="utf-8")
        self.worker._proc = proc

    @staticmethod
    def update(text: str, session: str = "current") -> bytes:
        update = {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": text}}
        msg = {"method": "session/update", "params": {"sessionId": session, "update": update}}
        return (json.dumps(msg, ensure_ascii=False) + "\n").encode()

    def result(self, offset: int = 1) -> bytes:
        return (json.dumps({"id": self.worker._rpc_id + offset, "result": {"stopReason": "end_turn"}}) + "\n").encode()

    def prompt(self, timeout: float = 0.5):
        with self.worker._lock:
            return self.worker._rpc_locked("session/prompt", {"sessionId": "current"}, timeout)

    def test_final_response_in_same_write_as_updates_needs_no_more_output(self) -> None:
        # The child stays alive and won't write again until it gets the next request.
        self.writer.write(self.update("de") + self.update("ny") + self.result())
        self.assertEqual(self.prompt(), ({"stopReason": "end_turn"}, "deny"))
        self.assertEqual(self.worker.usage_totals["calls"], 1)

    def test_trailing_frames_survive_and_late_updates_cannot_change_next_verdict(self) -> None:
        permission = b'{"method":"session/request_permission","id":100}\n'
        self.writer.write(self.result() + permission + self.update("allow", "old"))
        self.prompt()
        self.writer.write(self.update("deny") + self.result())
        self.assertEqual(self.prompt()[1], "deny")
        replies = [json.loads(line) for line in self.worker._proc.stdin.getvalue().splitlines()]
        self.assertIn({"id": 100, "jsonrpc": "2.0", "result": {"outcome": {"outcome": "cancelled"}}}, replies)

    def test_partial_frame_times_out_without_accepting_a_truncated_verdict(self) -> None:
        self.writer.write(self.update("allow") + self.result().rstrip())
        # Bound the test even if a blocking readline is reintroduced.
        watchdog = threading.Timer(1, self.writer.close)
        watchdog.start()
        try:
            with self.assertRaises(TimeoutError):
                self.prompt(0.05)
        finally:
            watchdog.cancel()
            watchdog.join()

    def test_multi_byte_character_split_across_reads(self) -> None:
        data = self.update("café")
        cut = data.index(b"\xc3") + 1
        self.writer.write(self.result() + data[:cut])
        self.prompt()
        self.writer.write(data[cut:] + self.result())
        self.assertEqual(self.prompt()[1], "café")

    def test_replacing_worker_discards_unconsumed_output(self) -> None:
        self.writer.write(self.result() + self.update("stale"))
        self.prompt()
        self.worker.close()
        self.attach_pipe()
        self.writer.write(self.update("fresh") + self.result())
        self.assertEqual(self.prompt()[1], "fresh")

    def test_truncated_response_fails_closed_on_eof(self) -> None:
        self.writer.write(self.update("allow") + self.result().rstrip())
        self.writer.close()
        with self.assertRaisesRegex(RuntimeError, "closed stdout"):
            self.prompt()


class TestAgyJudgeResilience(unittest.TestCase):
    def test_format_judge_exception_surfaces_oserror_errno_and_strerror(self) -> None:
        emfile = OSError(errno.EMFILE, "Too many open files")
        self.assertEqual(_format_judge_exception(emfile), "OSError[EMFILE]: Too many open files")

        enoent = FileNotFoundError(errno.ENOENT, "No such file or directory", "/secret/path/should-not-leak")
        formatted = _format_judge_exception(enoent)
        self.assertEqual(formatted, "FileNotFoundError[ENOENT]: No such file or directory")
        self.assertNotIn("/secret/path", formatted)

        self.assertEqual(_format_judge_exception(TimeoutError("rpc timed out")), "TimeoutError")
        self.assertEqual(_format_judge_exception(_AgyWorkerBusyError("busy")), "TimeoutError: busy")
        self.assertEqual(_format_judge_exception(RuntimeError("secret details")), "RuntimeError")

    def test_evaluate_reports_oserror_errno_and_skips_cold_fallback_on_emfile(self) -> None:
        judge = AlignmentJudge(JudgeConfig(provider="agy-cli", model="gemini-4-hydrogen-low", timeout_seconds=5.0))
        self.addCleanup(judge.close)
        emfile = OSError(errno.EMFILE, "Too many open files")
        with (
            mock.patch.object(judge._agy_worker, "evaluate_stateful", side_effect=emfile),
            mock.patch("agent_signet.alignment.subprocess.run") as mock_run,
        ):
            verdict = judge.evaluate(
                user_messages=["Read README.md"],
                plain_english_policy="Allow routine reads.",
                tool_uri="local:read_file",
                tool_args={"Path": "/repo/README.md"},
                session_key="guard:conv-emfile",
            )
        self.assertEqual(verdict.decision, "escalate")
        self.assertIn("OSError[EMFILE]: Too many open files", verdict.plain_english_reason)
        mock_run.assert_not_called()

    def test_warm_worker_lock_timeout_fails_fast_without_cold_cli_stampede(self) -> None:
        judge = AlignmentJudge(JudgeConfig(provider="agy-cli", model="gemini-4-hydrogen-low", timeout_seconds=0.05))
        self.addCleanup(judge.close)
        # Simulate another call holding the warm ACP worker lock across a burst
        judge._agy_worker._lock.acquire()
        try:
            t0 = time.monotonic()
            with mock.patch("agent_signet.alignment.subprocess.run") as mock_run:
                verdict = judge.evaluate(
                    user_messages=["Read README.md"],
                    plain_english_policy="Allow routine reads.",
                    tool_uri="local:read_file",
                    tool_args={"Path": "/repo/README.md"},
                    session_key="guard:conv-busy",
                )
            elapsed = time.monotonic() - t0
        finally:
            judge._agy_worker._lock.release()

        self.assertEqual(verdict.decision, "escalate")
        self.assertIn("TimeoutError: busy", verdict.plain_english_reason)
        self.assertLess(elapsed, 3.0)
        mock_run.assert_not_called()

    def test_ensure_started_closes_pipes_on_failed_launch_profile(self) -> None:
        worker = _WarmAgyAcpWorker()
        self.addCleanup(worker.close)
        spawned: list[_DummyProc] = []

        def fake_spawn(cmd, cwd, timeout_seconds):
            proc = _DummyProc()
            worker._proc = proc
            spawned.append(proc)
            raise TimeoutError("initialize timed out")

        with (
            mock.patch.object(worker, "_build_launch_profiles", return_value=[["agy", "p1"], ["agy", "p2"]]),
            mock.patch.object(worker, "_spawn_profile_locked", side_effect=fake_spawn),
        ):
            with worker._lock:
                with self.assertRaises(TimeoutError):
                    worker._ensure_started_locked(2.0)

        self.assertEqual(len(spawned), 2)
        for proc in spawned:
            self.assertTrue(proc.terminated)
            self.assertTrue(proc.stdin.closed)
            self.assertTrue(proc.stdout.closed)
            self.assertTrue(proc.stderr.closed)
        self.assertIsNone(worker._proc)

    def test_cold_cli_semaphore_prevents_unbounded_concurrent_spawns(self) -> None:
        judge = AlignmentJudge(JudgeConfig(provider="agy-cli", model="gemini-4-hydrogen-low", timeout_seconds=0.05))
        self.addCleanup(judge.close)
        # Exhaust both cold-CLI slots
        self.assertTrue(judge._cold_cli_sem.acquire(blocking=False))
        self.assertTrue(judge._cold_cli_sem.acquire(blocking=False))
        try:
            with (
                mock.patch.dict(os.environ, {"SIGNET_AGY_COLD_CLI": "1"}),
                mock.patch("agent_signet.alignment.subprocess.run") as mock_run,
            ):
                verdict = judge.evaluate(
                    user_messages=["Read README.md"],
                    plain_english_policy="Allow routine reads.",
                    tool_uri="local:read_file",
                    tool_args={"Path": "/repo/README.md"},
                )
        finally:
            judge._cold_cli_sem.release()
            judge._cold_cli_sem.release()

        self.assertEqual(verdict.decision, "escalate")
        self.assertIn("TimeoutError: busy", verdict.plain_english_reason)
        mock_run.assert_not_called()

    def test_raise_nofile_limit_is_safe_and_raises_low_soft_limit(self) -> None:
        import resource

        calls: list[tuple[int, tuple[int, int]]] = []
        with (
            mock.patch.object(resource, "getrlimit", return_value=(256, 10240)),
            mock.patch.object(resource, "setrlimit", side_effect=lambda lim, pair: calls.append((lim, pair))),
        ):
            _raise_nofile_limit(4096)
        self.assertEqual(calls, [(resource.RLIMIT_NOFILE, (4096, 10240))])

        # Never lowers an already-higher soft limit
        calls.clear()
        with (
            mock.patch.object(resource, "getrlimit", return_value=(8192, 10240)),
            mock.patch.object(resource, "setrlimit", side_effect=lambda lim, pair: calls.append((lim, pair))),
        ):
            _raise_nofile_limit(4096)
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
