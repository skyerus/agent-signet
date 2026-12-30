from __future__ import annotations

import importlib.util
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


def _load_codemode_bridge():
    spec = importlib.util.spec_from_file_location("codemode_bridge_sandbox_test", ROOT / "adapters" / "codemode_bridge.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


codemode_bridge = _load_codemode_bridge()


class TestCodeModeSandboxBuiltinsAndStdlib(unittest.TestCase):
    def _run_code(self, code: str) -> dict:
        bridge = codemode_bridge.CodeModeBridge("http://127.0.0.1:8787", "test-token")
        with mock.patch.object(bridge, "_emit_telemetry"):
            try:
                return bridge.handle_execute({"code": code})
            finally:
                bridge.close()

    def test_next_iter_and_stopiteration_work_in_sandbox(self) -> None:
        code = (
            "rows = [{'id': 1, 'name': 'alpha'}, {'id': 2, 'name': 'beta'}]\n"
            "hit = next((r for r in rows if r['id'] == 2), None)\n"
            "miss = next((r for r in rows if r['id'] == 99), 'fallback')\n"
            "it = iter([10, 20])\n"
            "first = next(it)\n"
            "second = next(it)\n"
            "caught = False\n"
            "try:\n"
            "    next(it)\n"
            "except StopIteration:\n"
            "    caught = True\n"
            "assert hit == {'id': 2, 'name': 'beta'}\n"
            "assert miss == 'fallback'\n"
            "assert (first, second, caught) == (10, 20, True)\n"
            "print(hit['name'], miss, first, second, caught)\n"
        )
        out = self._run_code(code)
        self.assertFalse(out.get("isError"), out)
        self.assertIn("beta fallback 10 20 True", out["content"][0]["text"])

    def test_safe_time_subset_and_bounded_sleep_work(self) -> None:
        code = (
            "import time\n"
            "from time import monotonic, perf_counter, sleep, gmtime, strftime\n"
            "t0 = monotonic()\n"
            "now = time.time()\n"
            "p0 = perf_counter()\n"
            "sleep(0.01)\n"
            "time.sleep(0)\n"
            "dt = monotonic() - t0\n"
            "assert now > 1_000_000_000\n"
            "assert dt >= 0.0\n"
            "assert perf_counter() >= p0\n"
            "ts = strftime('%Y-%m-%d', gmtime(0))\n"
            "assert ts == '1970-01-01'\n"
            "print('ok', ts)\n"
        )
        out = self._run_code(code)
        self.assertFalse(out.get("isError"), out)
        self.assertIn("ok 1970-01-01", out["content"][0]["text"])

    def test_time_is_preimported_and_sandboxed_without_import(self) -> None:
        code = (
            "t0 = time.monotonic()\n"
            "now = time.time()\n"
            "time.sleep(0.01)\n"
            "assert now > 1_000_000_000\n"
            "assert time.monotonic() >= t0\n"
            "print('preimported-ok')\n"
        )
        out = self._run_code(code)
        self.assertFalse(out.get("isError"), out)
        self.assertIn("preimported-ok", out["content"][0]["text"])

        # Pre-imported `time` enforces the same safe-module & sleep caps
        out_bad_sleep = self._run_code("time.sleep(60)")
        self.assertTrue(out_bad_sleep.get("isError"), out_bad_sleep)
        out_bad_attr = self._run_code("time.tzset()")
        self.assertTrue(out_bad_attr.get("isError"), out_bad_attr)

    def test_safe_io_in_memory_buffers_work(self) -> None:
        code = (
            "import io\n"
            "from io import StringIO, BytesIO\n"
            "s = StringIO()\n"
            "s.write('hello ')\n"
            "s.write('signet')\n"
            "s.seek(0, io.SEEK_SET)\n"
            "text = s.read()\n"
            "b = BytesIO(b'abc')\n"
            "b.seek(0, io.SEEK_END)\n"
            "b.write(b'def')\n"
            "raw = b.getvalue()\n"
            "assert text == 'hello signet'\n"
            "assert raw == b'abcdef'\n"
            "pub = set(dir(io))\n"
            "assert 'StringIO' in pub and 'BytesIO' in pub\n"
            "assert 'open' not in pub and 'FileIO' not in pub and 'open_code' not in pub\n"
            "print(text, raw.decode('ascii'))\n"
        )
        out = self._run_code(code)
        self.assertFalse(out.get("isError"), out)
        self.assertIn("hello signet abcdef", out["content"][0]["text"])

    def test_time_sleep_enforces_per_call_total_and_value_bounds(self) -> None:
        t0 = time.monotonic()
        bad_sleeps = [
            "import time\ntime.sleep(60)",
            "from time import sleep\nsleep(5.1)",
            "import time\ntime.sleep(-1)",
            "import time\ntime.sleep(float('inf'))",
            "import time\ntime.sleep(float('nan'))",
            "import time\ntime.sleep(True)",
            "import time\ntime.sleep('1')",
        ]
        for snippet in bad_sleeps:
            out = self._run_code(snippet)
            self.assertTrue(out.get("isError"), f"Expected sleep block for {snippet!r}, got {out}")
        # All rejections must fail fast without sleeping
        self.assertLess(time.monotonic() - t0, 5.0)

        # Cumulative budget enforcement across multiple small sleeps
        with (
            mock.patch.object(codemode_bridge, "MAX_SANDBOX_SLEEP_SECONDS", 0.05),
            mock.patch.object(codemode_bridge, "MAX_SANDBOX_TOTAL_SLEEP_SECONDS", 0.05),
        ):
            out_cum = self._run_code(
                "import time\n"
                "time.sleep(0.02)\n"
                "time.sleep(0.02)\n"
                "time.sleep(0.02)\n"
            )
            self.assertTrue(out_cum.get("isError"), out_cum)
            self.assertIn("budget", out_cum["content"][0]["text"].lower())

    def test_unsafe_io_and_time_attributes_and_imports_fail_closed(self) -> None:
        blocked_snippets = [
            # Unsafe io attributes & imports
            "from io import open\nopen('/etc/passwd')",
            "from io import FileIO\nFileIO('/etc/passwd')",
            "from io import open_code\nopen_code('/etc/passwd')",
            "from io import TextIOWrapper",
            "from io import *",
            "import io\nio.open('/etc/passwd')",
            "import io\nio.FileIO('/etc/passwd')",
            "import io\nio.FileIO(0)",
            "import io\nio.open_code('/etc/passwd')",
            "import io.open",
            "from .io import StringIO",
            # Unsafe time attributes & imports
            "from time import tzset\ntzset()",
            "from time import clock_settime",
            "from time import *",
            "import time\ntime.tzset()",
            "import time\ntime.clock_settime(0, 0)",
            "import time\ntime.sleep.__globals__",
            "import time.sleep",
            # Existing sandbox security invariants remain strict
            "import os",
            "import pathlib",
            "from json import _default_decoder",
            "import io\nio.StringIO.__mro__",
            "import io\nio.StringIO().fileno()",
        ]
        for snippet in blocked_snippets:
            out = self._run_code(snippet)
            self.assertTrue(out.get("isError"), f"Expected fail-closed block for {snippet!r}, got {out}")

    def test_meta_tool_description_reflects_new_allowlist(self) -> None:
        bridge = codemode_bridge.CodeModeBridge("http://127.0.0.1:8787", "test-token")
        with mock.patch.object(bridge, "_get", return_value={"accounts": [], "peers": []}):
            tools = {t["name"]: t for t in bridge.build_meta_tools()}
        desc = tools["signet_execute"]["description"]
        code_desc = tools["signet_execute"]["inputSchema"]["properties"]["code"]["description"]
        self.assertIn("io", desc)
        self.assertIn("time", desc)
        self.assertIn("`time` pre-imported", desc)
        self.assertIn("next", desc)
        self.assertIn("StringIO", desc)
        self.assertIn("plain Python 3 source", desc)
        self.assertIn("```", desc)
        self.assertIn("Plain Python 3 source", code_desc)
        self.assertIn("```", code_desc)

    def test_line_1_syntax_errors_surface_clear_self_correcting_hints(self) -> None:
        cases = [
            ("```python\nprint(1)\n```", "markdown code fence"),
            ("curl -s https://example.com", "shell/CLI command"),
            ("python3 -c 'print(1)'", "shell/CLI command"),
            ("$ ls -la", "shell/CLI command"),
            (r"x = 1\nprint(x)", "literal '\\n'"),
            ("    print(1)", "leading quote or indentation"),
            ('"print(1)', "leading quote or indentation"),
        ]
        for bad_code, expected_phrase in cases:
            out = self._run_code(bad_code)
            self.assertTrue(out.get("isError"), f"Expected SyntaxError block for {bad_code!r}")
            txt = out["content"][0]["text"]
            self.assertIn("SyntaxError in code:", txt)
            self.assertIn(expected_phrase, txt, f"Missing targeted diagnosis for {bad_code!r}: {txt}")
            self.assertIn("Hint: pass plain Python 3 source directly", txt)

        # Later-line syntax error still reports normal SyntaxError without misleading line-1 markdown/shell hint
        out_line2 = self._run_code("x = 1\ny = [\n")
        self.assertTrue(out_line2.get("isError"))
        self.assertIn("SyntaxError in code:", out_line2["content"][0]["text"])
        self.assertNotIn("markdown code fence", out_line2["content"][0]["text"])

    def test_box_host_mcp_bridge_exposes_same_sandbox_builtins_and_stdlib(self) -> None:
        import json
        import socket
        import tempfile
        from agent_signet.box import HostMcpBridgeServer

        with tempfile.TemporaryDirectory(prefix="signet-box-sb-") as td:
            key_file = Path(td) / "host.key"
            key_file.write_text("00" * 32 + "\n", encoding="ascii")
            srv = HostMcpBridgeServer(
                hub_url="http://127.0.0.1:8787",
                token="test-token",
                host_key_file=str(key_file),
                session_id_fn=lambda: "sess-1",
                transport="tcp",
            )
            info = srv.start()
            self.addCleanup(srv.stop)
            with socket.create_connection((info["host"], info["port"]), timeout=5) as sock:
                r = sock.makefile("r", encoding="utf-8")
                w = sock.makefile("w", encoding="utf-8")
                w.write(json.dumps({"signet_box_hello": info["pipe_secret"]}) + "\n")
                w.write(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/call",
                            "params": {
                                "name": "signet_execute",
                                "arguments": {
                                    "code": (
                                        "import io, time\n"
                                        "val = next(iter([42, 99]))\n"
                                        "buf = io.StringIO()\n"
                                        "buf.write(f'val={val} t={time.monotonic() >= 0}')\n"
                                        "print(buf.getvalue())\n"
                                    )
                                },
                            },
                        }
                    )
                    + "\n"
                )
                w.flush()
                resp = json.loads(r.readline())
            self.assertFalse(resp["result"].get("isError"), resp)
            self.assertIn("val=42 t=True", resp["result"]["content"][0]["text"])

    def test_zero_dunder_sandbox_escapes_blocked_statically_and_at_runtime(self) -> None:
        import json
        import subprocess

        # 1. Legitimate usage of wrapped safe stdlib modules still works
        ok_out = self._run_code(
            "import collections, datetime, decimal, itertools, math, re, statistics\n"
            "c = collections.Counter(['a', 'b', 'a'])\n"
            "m = statistics.mean([2, 4, 6])\n"
            "d = decimal.Decimal('1.25') + decimal.Decimal('2.75')\n"
            "it = list(itertools.islice(range(10), 3))\n"
            "print(c['a'], m, d, it, int(math.sqrt(16)), len(re.findall(r'\\d+', 'a1b22')))\n"
        )
        self.assertFalse(ok_out.get("isError"), ok_out)
        self.assertIn("2 4 4.00 [0, 1, 2] 4 2", ok_out["content"][0]["text"])

        # 2. All 3 zero-dunder escape vectors (plus variants) MUST fail statically AND at runtime
        pocs = [
            "import statistics\nprint(statistics.sys)",
            "from statistics import sys\nprint(sys)",
            "import collections\nprint(collections._sys)",
            "from collections import _sys\nprint(_sys)",
            "g = (x for x in [1])\nprint(g.gi_frame.f_back.f_globals)",
            "g = (x for x in [1])\nprint(g.gi_code)",
            "async def f():\n    return 1\nc = f()\nprint(c.cr_frame)",
            "async def ag():\n    yield 1\na = ag()\nprint(a.ag_frame)",
            "try:\n    1 / 0\nexcept Exception as e:\n    print(e.tb_frame)",
            "import datetime\nprint(datetime.sys)",
            "import re\nprint(re.functools)",
        ]
        for poc in pocs:
            ast_err = codemode_bridge.validate_code_ast(poc)
            self.assertIsNotNone(ast_err, f"Expected AST validator to reject PoC: {poc!r}")
            out = self._run_code(poc)
            self.assertTrue(out.get("isError"), f"Expected bridge to reject PoC: {poc!r}")

        # 3. Runtime defense-in-depth inside CHILD_RUNNER_CODE even if validate_code_ast is bypassed
        runtime_pocs = [
            "import statistics\nprint(statistics.sys)",
            "import collections\nprint(collections._sys)",
            (
                "g = (x for x in [1])\n"
                "fr = g.gi_frame\n"
                "seen = []\n"
                "while fr is not None:\n"
                "    for k in ('builtins', 'sys', 'os', '_raw_io', '_raw_time'):\n"
                "        if k in fr.f_globals:\n"
                "            seen.append(k)\n"
                "    fr = fr.f_back\n"
                "assert not seen, f'leaked globals: {seen}'\n"
                "print('clean')\n"
            ),
        ]
        for idx, poc in enumerate(runtime_pocs):
            with subprocess.Popen(
                [sys.executable, "-I", "-c", codemode_bridge.CHILD_RUNNER_CODE],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            ) as proc:
                try:
                    assert proc.stdin and proc.stdout
                    proc.stdin.write(json.dumps({"code": poc}) + "\n")
                    proc.stdin.flush()
                    line = proc.stdout.readline()
                    resp = json.loads(line)
                finally:
                    proc.kill()
                    proc.wait(timeout=5)
            if idx < 2:
                self.assertFalse(resp.get("ok"), f"Expected runtime failure for {poc!r}, got {resp}")
            else:
                self.assertTrue(resp.get("ok"), f"Outer frames leaked privileged globals: {resp}")
                self.assertIn("clean", resp.get("stdout", ""))


if __name__ == "__main__":
    unittest.main()
