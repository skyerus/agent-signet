from __future__ import annotations

import errno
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
        judge = AlignmentJudge(JudgeConfig(provider="agy-cli", model="gemini-4-hydrogen-low", timeout_seconds=1.0))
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
        judge = AlignmentJudge(JudgeConfig(provider="agy-cli", model="gemini-4-hydrogen-low", timeout_seconds=1.0))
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
