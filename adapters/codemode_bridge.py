#!/usr/bin/env python3
"""
Agent Signet — Zero-dependency Code Mode MCP Bridge (Cloudflare Code Mode pattern).

Instead of loading dozens of raw MCP tool schemas into every LLM turn, exposes just 2 tools:
  1. `signet_search(query, integration)` — dynamic table-of-contents + on-demand tool discovery
  2. `signet_execute(code)` — runs a short Python snippet in a restricted, secretless child
     process with a pre-injected `signet.call("<integration>/<instance>:<tool>", **kwargs)` client.

Security properties:
  - The Hub itself executes ZERO untrusted code.
  - The child Python runner has NO credentials in its env, NO filesystem/network/subprocess
    access (enforced via AST guard + restricted builtins).
  - Every nested write `signet.call(...)` inside the script calls Agent Signet's `/v1/evaluate`
    with `execution_id = sha256(code)[:32]` (hydrated from the PreToolUse hook's verified
    user messages) before `/mcp` will execute it.

Env:
  SIGNET_URL         Base URL of Agent Signet (default: http://127.0.0.1:8787)
  SIGNET_TOKEN       Per-agent scoped bearer token (or set SIGNET_TOKEN_FILE)
  SIGNET_TOKEN_FILE  Path to 0600 file containing the agent bearer token
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


SAFE_IMPORTS = frozenset(
    {"json", "math", "re", "datetime", "collections", "itertools", "statistics", "decimal", "functools", "operator", "string"}
)
FORBIDDEN_CALLS = frozenset({"open", "eval", "exec", "compile", "__import__", "input", "breakpoint", "globals", "locals", "vars", "dir", "getattr", "setattr", "delattr", "type"})
MAX_STDOUT_CHARS = 32_000
DEFAULT_EXEC_TIMEOUT = 60.0

# Child runner executed in a clean, secretless Python subprocess.
# Communicates tool calls with the parent bridge over stdin/stdout JSON frames;
# user `print()` output is captured into an internal buffer and returned at the end.
CHILD_RUNNER_CODE = r"""
import builtins, io, json, math, re, datetime, collections, itertools, statistics, decimal, sys, traceback

_SAFE_IMPORTS = {
    "json": json, "math": math, "re": re, "datetime": datetime,
    "collections": collections, "itertools": itertools,
    "statistics": statistics, "decimal": decimal,
}

def _safe_import(name, globals=None, locals=None, fromlist=(), level=0):
    root = name.split(".")[0]
    if root not in _SAFE_IMPORTS:
        raise ImportError(f"Import of '{name}' is blocked in Agent Signet Code Mode sandbox.")
    return _SAFE_IMPORTS[root]

class SignetBlockedError(RuntimeError):
    pass

class SignetClient:
    def call(self, tool_ref, **kwargs):
        req = {"rpc": "call", "tool": str(tool_ref), "args": kwargs}
        sys.__stdout__.write(json.dumps(req, ensure_ascii=True) + "\n")
        sys.__stdout__.flush()
        line = sys.__stdin__.readline()
        if not line:
            raise RuntimeError("Parent bridge closed pipe unexpectedly.")
        resp = json.loads(line)
        if not resp.get("ok"):
            raise SignetBlockedError(resp.get("error") or "Tool call blocked by Agent Signet.")
        return resp.get("data")

_out = io.StringIO()
def _safe_print(*args, sep=" ", end="\n", **kwargs):
    _out.write(sep.join(str(a) for a in args) + end)

_allowed_builtin_names = (
    "abs", "all", "any", "bool", "dict", "enumerate", "filter", "float", "frozenset",
    "int", "isinstance", "len", "list", "map", "max", "min", "pow", "range", "repr",
    "reversed", "round", "set", "slice", "sorted", "str", "sum", "tuple", "zip",
    "Exception", "ValueError", "KeyError", "TypeError", "RuntimeError", "IndexError",
)
_safe_builtins = {k: getattr(builtins, k) for k in _allowed_builtin_names}
_safe_builtins["print"] = _safe_print
_safe_builtins["__import__"] = _safe_import

_init = json.loads(sys.__stdin__.readline())
_code = _init["code"]

_env = {
    "__builtins__": _safe_builtins,
    "signet": SignetClient(),
    "SignetBlockedError": SignetBlockedError,
    "json": json,
    "math": math,
    "re": re,
    "datetime": datetime,
}

try:
    exec(compile(_code, "<signet_execute>", "exec"), _env, _env)
    sys.__stdout__.write(json.dumps({"rpc": "done", "ok": True, "stdout": _out.getvalue()}, ensure_ascii=True) + "\n")
    sys.__stdout__.flush()
except SignetBlockedError as exc:
    sys.__stdout__.write(json.dumps({"rpc": "done", "ok": False, "error": str(exc), "stdout": _out.getvalue()}, ensure_ascii=True) + "\n")
    sys.__stdout__.flush()
except Exception:
    sys.__stdout__.write(json.dumps({"rpc": "done", "ok": False, "error": traceback.format_exc(limit=6), "stdout": _out.getvalue()}, ensure_ascii=True) + "\n")
    sys.__stdout__.flush()
"""


def validate_code_ast(code: str) -> str | None:
    """Static AST guard rejecting unsafe imports, builtins, and dunder attribute escapes."""
    try:
        tree = ast.parse(code, mode="exec")
    except SyntaxError as exc:
        return f"SyntaxError in code: {exc}"

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root not in SAFE_IMPORTS:
                    return f"Blocked import '{alias.name}': only pure data stdlib modules ({', '.join(sorted(SAFE_IMPORTS))}) are allowed."
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".")[0]
            if root not in SAFE_IMPORTS:
                return f"Blocked import from '{node.module}': only pure data stdlib modules are allowed."
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in FORBIDDEN_CALLS:
                return f"Blocked call to '{node.func.id}()' in Code Mode sandbox."
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("__") and node.attr.endswith("__"):
                return f"Blocked dunder attribute access '{node.attr}' in Code Mode sandbox."
        elif isinstance(node, ast.Name):
            if node.id.startswith("__") and node.id.endswith("__"):
                return f"Blocked dunder name '{node.id}' in Code Mode sandbox."
    return None


def _load_config() -> tuple[str, str]:
    hub_url = (os.environ.get("SIGNET_URL") or os.environ.get("AGENT_HUB_URL") or "http://127.0.0.1:8787").rstrip("/")
    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    try:
        from agent_signet.token_store import resolve_agent_token

        token = resolve_agent_token()
    except Exception:
        token = (os.environ.get("SIGNET_TOKEN") or os.environ.get("AGENT_HUB_TOKEN") or "").strip()
        if not token:
            tok_file = (os.environ.get("SIGNET_TOKEN_FILE") or os.environ.get("AGENT_HUB_TOKEN_FILE") or "").strip()
            if tok_file and Path(tok_file).expanduser().is_file():
                token = Path(tok_file).expanduser().read_text("utf-8").strip()
    return hub_url, token


class CodeModeBridge:
    def __init__(self, hub_url: str, token: str) -> None:
        self.hub_url = hub_url
        self.token = token
        self._rpc_id = 1
        self._cache_expires = 0.0
        self._cached_tools: list[dict[str, Any]] = []

    def _post(self, path: str, payload: dict[str, Any], timeout: float = 200.0) -> dict[str, Any]:
        req = urllib.request.Request(
            f"{self.hub_url}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Accept": "application/json", "Authorization": f"Bearer {self.token}"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def fetch_downstream_tools(self, force: bool = False, upstream_filter: str = "") -> list[dict[str, Any]]:
        if upstream_filter:
            self._rpc_id += 1
            res = self._post(
                "/mcp",
                {"jsonrpc": "2.0", "id": self._rpc_id, "method": "tools/list", "params": {"upstream": upstream_filter}},
                timeout=45,
            )
            return list((res.get("result") or {}).get("tools") or [])
        now = time.monotonic()
        if not force and self._cached_tools and now < self._cache_expires:
            return self._cached_tools
        self._rpc_id += 1
        res = self._post("/mcp", {"jsonrpc": "2.0", "id": self._rpc_id, "method": "tools/list", "params": {}}, timeout=45)
        tools = list((res.get("result") or {}).get("tools") or [])
        self._cached_tools = tools
        self._cache_expires = now + 60.0
        return tools

    @staticmethod
    def _parse_wire(wire_name: str) -> tuple[str, str, str]:
        parts = wire_name.split("__")
        if len(parts) >= 3:
            return parts[0], parts[1], "__".join(parts[2:])
        if len(parts) == 2:
            return parts[0], "default", parts[1]
        return "", "default", wire_name

    def _resolve_tool(self, ref: str) -> tuple[str, dict[str, Any] | None]:
        """Resolve 'github/personal:get_me', 'mcp:github/personal:get_me', or 'github__personal__get_me' to wire name."""
        raw = ref.strip()
        if raw.startswith("mcp:"):
            raw = raw[4:]
        upstream_filter = ""
        if ":" in raw and "/" in raw:
            target, tool = raw.split(":", 1)
            integ, inst = target.split("/", 1)
            wire = f"{integ}__{inst}__{tool}"
            upstream_filter = f"{integ}/{inst}"
        else:
            wire = raw
            parts = wire.split("__")
            if len(parts) >= 3:
                upstream_filter = f"{parts[0]}/{parts[1]}"
        # Check already-cached tools first; otherwise fetch ONLY the targeted upstream so we never wake unrelated servers!
        for t in self._cached_tools:
            if t.get("name") == wire:
                return wire, t
        for t in self.fetch_downstream_tools(upstream_filter=upstream_filter):
            if t.get("name") == wire:
                return wire, t
        return wire, None

    def _get(self, path: str, timeout: float = 2.0) -> dict[str, Any]:
        req = urllib.request.Request(
            f"{self.hub_url}{path}",
            headers={"Accept": "application/json", "Authorization": f"Bearer {self.token}"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def build_meta_tools(self) -> list[dict[str, Any]]:
        """Build the 2 fixed Code Mode MCP tools using fast <5ms /v1/toc (never blocks tools/list on slow upstreams)."""
        toc_lines: list[str] = []
        try:
            toc_res = self._get("/v1/toc", timeout=1.5)
            for item in toc_res.get("accounts") or []:
                scope = str(item.get("scope") or "").strip()
                desc = str(item.get("description") or "").strip()
                if scope:
                    toc_lines.append(f"  - {scope}" + (f" ({desc})" if desc else ""))
        except Exception:
            # Fallback to cached or live downstream tools only if /v1/toc is unavailable on an older Hub
            try:
                counts: dict[str, int] = {}
                for t in self.fetch_downstream_tools():
                    integ, inst, _ = self._parse_wire(str(t.get("name") or ""))
                    key = f"{integ}/{inst}" if integ else "default"
                    counts[key] = counts.get(key, 0) + 1
                toc_lines = [f"  - {k} ({v} tools)" for k, v in sorted(counts.items())]
            except Exception:
                toc_lines = []

        toc = "\n".join(toc_lines) if toc_lines else "  (no integrations assigned yet)"

        return [
            {
                "name": "signet_search",
                "description": (
                    "Search and inspect exact tool names and parameter schemas across your connected Agent Signet accounts:\n"
                    f"{toc}\n"
                    "Call this before signet_execute to discover exact tool references and parameters."
                ),
                "annotations": {"readOnlyHint": True},
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "description": "Keyword filter (e.g. 'invoice', 'email', 'issue'). Leave empty to list all."},
                        "integration": {"type": "string", "description": "Optional filter by '<integration>/<instance>' (e.g. 'github/personal')."},
                        "limit": {"type": "integer", "description": "Max tools to return (default 20)."},
                    },
                },
            },
            {
                "name": "signet_execute",
                "description": (
                    "Execute a short Python snippet inside a secretless sandbox with a pre-injected `signet` client. "
                    "Call tools via `signet.call('<integration>/<instance>:<tool>', arg=val)` and `print(...)` only the concise result. "
                    "Every write/external call is checked by Agent Signet's Alignment Judge with concrete runtime arguments."
                ),
                "annotations": {"readOnlyHint": False},
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "code": {"type": "string", "description": "Python snippet using signet.call(...) and print(...)."},
                    },
                    "required": ["code"],
                },
            },
        ]

    def handle_search(self, args: dict[str, Any]) -> dict[str, Any]:
        query = str(args.get("query") or "").strip().lower()
        integ_filter = str(args.get("integration") or "").strip().lower()
        limit = max(1, min(int(args.get("limit") or 20), 60))

        tokens = [tok for tok in query.split() if tok]
        matches: list[str] = []

        for t in self.fetch_downstream_tools(upstream_filter=integ_filter):
            wire = str(t.get("name") or "")
            integ, inst, tool_name = self._parse_wire(wire)
            scope = f"{integ}/{inst}"
            if integ_filter and integ_filter not in scope.lower():
                continue
            desc = str(t.get("description") or "")
            haystack = f"{scope} {tool_name} {desc}".lower()
            if tokens and not any(tok in haystack for tok in tokens):
                continue

            schema = t.get("inputSchema") if isinstance(t.get("inputSchema"), dict) else {}
            props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
            required = set(schema.get("required") or [])
            params = ", ".join(f"{k}{'' if k in required else '?'}" for k in list(props.keys())[:8])
            ann = t.get("annotations") if isinstance(t.get("annotations"), dict) else {}
            ro_label = "read-only" if ann.get("readOnlyHint") is True else "write/judged"
            clean_desc = desc.split("] ", 1)[-1][:120]
            matches.append(f"signet.call('{scope}:{tool_name}', {params}) [{ro_label}] — {clean_desc}")
            if len(matches) >= limit:
                break

        text = "\n".join(matches) if matches else "No matching tools found for your query."
        return {"content": [{"type": "text", "text": text}]}

    def handle_execute(self, args: dict[str, Any]) -> dict[str, Any]:
        code = str(args.get("code") or "")
        if not code.strip():
            return {"isError": True, "content": [{"type": "text", "text": "No code provided to signet_execute."}]}

        ast_err = validate_code_ast(code)
        if ast_err:
            return {"isError": True, "content": [{"type": "text", "text": f"[Code Mode Sandbox Blocked] {ast_err}"}]}

        exec_id = hashlib.sha256(code.encode("utf-8")).hexdigest()[:32]
        # Minimal secretless environment for the child runner
        child_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONNOUSERSITE": "1"}
        if sys.platform == "win32":
            for k in ("SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "PATHEXT"):
                if os.environ.get(k):
                    child_env[k] = os.environ[k]
        proc = subprocess.Popen(
            [sys.executable, "-I", "-c", CHILD_RUNNER_CODE],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=child_env,
            bufsize=1,
        )
        assert proc.stdin is not None and proc.stdout is not None
        deadline = time.monotonic() + DEFAULT_EXEC_TIMEOUT

        try:
            proc.stdin.write(json.dumps({"code": code}) + "\n")
            proc.stdin.flush()

            while True:
                if time.monotonic() > deadline:
                    proc.kill()
                    return {"isError": True, "content": [{"type": "text", "text": "Code Mode execution timed out."}]}
                line = proc.stdout.readline()
                if not line:
                    err = proc.stderr.read() if proc.stderr else ""
                    return {"isError": True, "content": [{"type": "text", "text": f"Sandbox exited unexpectedly: {err[:400]}"}]}
                msg = json.loads(line)
                rpc = msg.get("rpc")

                if rpc == "call":
                    tool_ref = str(msg.get("tool") or "")
                    call_args = msg.get("args") if isinstance(msg.get("args"), dict) else {}
                    reply = self._execute_nested_call(tool_ref, call_args, exec_id)
                    proc.stdin.write(json.dumps(reply, ensure_ascii=True) + "\n")
                    proc.stdin.flush()
                elif rpc == "done":
                    stdout = str(msg.get("stdout") or "")
                    if len(stdout) > MAX_STDOUT_CHARS:
                        stdout = stdout[:MAX_STDOUT_CHARS] + "\n... [truncated to 32KB]"
                    if msg.get("ok"):
                        return {"content": [{"type": "text", "text": stdout or "(no output)"}]}
                    err_text = str(msg.get("error") or "Execution failed")
                    combined = f"{stdout}\nError: {err_text}".strip() if stdout else err_text
                    return {"isError": True, "content": [{"type": "text", "text": combined}]}
        finally:
            try:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
            for s in (proc.stdin, proc.stdout, proc.stderr):
                try:
                    if s is not None:
                        s.close()
                except Exception:
                    pass

    def _execute_nested_call(self, tool_ref: str, call_args: dict[str, Any], exec_id: str) -> dict[str, Any]:
        wire, meta = self._resolve_tool(tool_ref)
        ann = meta.get("annotations") if isinstance(meta, dict) and isinstance(meta.get("annotations"), dict) else {}
        is_readonly = ann.get("readOnlyHint") is True

        # Every non-read call MUST pass Agent Signet's Alignment Judge (/v1/evaluate) with concrete args!
        if not is_readonly:
            try:
                eval_payload: dict[str, Any] = {
                    "tool_name": wire,
                    "tool_args": call_args,
                    "execution_id": exec_id,
                }
                esc_mode = (os.environ.get("SIGNET_ESCALATION_MODE") or "").strip()
                if esc_mode:
                    eval_payload["escalation_mode"] = esc_mode
                verdict = self._post("/v1/evaluate", eval_payload)
            except Exception as exc:
                return {"ok": False, "error": f"Agent Signet evaluation failed: {exc}"}
            if verdict.get("decision") != "allow":
                reason = verdict.get("reason") or f"Decision: {verdict.get('decision')}"
                return {"ok": False, "error": f"[{verdict.get('decision', 'denied')}] {reason}"}

        # Call Hub /mcp (which enforces RBAC + consumes the 30s lease for writes + injects Vault creds)
        self._rpc_id += 1
        try:
            res = self._post(
                "/mcp",
                {"jsonrpc": "2.0", "id": self._rpc_id, "method": "tools/call", "params": {"name": wire, "arguments": call_args}},
            )
        except Exception as exc:
            return {"ok": False, "error": f"Agent Signet MCP call failed: {exc}"}

        result = res.get("result") or {}
        if result.get("isError"):
            content = result.get("content") or []
            msg = content[0].get("text") if content and isinstance(content[0], dict) else str(result)
            return {"ok": False, "error": msg}

        content = result.get("content") or []
        if content and isinstance(content[0], dict) and content[0].get("type") == "text":
            raw_text = str(content[0].get("text") or "")
            try:
                return {"ok": True, "data": json.loads(raw_text)}
            except Exception:
                return {"ok": True, "data": raw_text}
        return {"ok": True, "data": result}

    def serve_stdio(self) -> int:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except Exception:
                continue
            rpc_id = req.get("id")
            method = str(req.get("method") or "")
            params = req.get("params") if isinstance(req.get("params"), dict) else {}

            if "id" not in req or rpc_id is None or method.startswith("notifications/"):
                continue
            if method == "initialize":
                resp = {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "protocolVersion": str(params.get("protocolVersion") or "2025-06-18"),
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "agent-signet-codemode", "version": "0.1.0"},
                    },
                }
            elif method == "ping":
                resp = {"jsonrpc": "2.0", "id": rpc_id, "result": {}}
            elif method == "tools/list":
                resp = {"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": self.build_meta_tools()}}
            elif method == "tools/call":
                name = str(params.get("name") or "")
                cargs = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
                if name == "signet_search":
                    result = self.handle_search(cargs)
                elif name == "signet_execute":
                    result = self.handle_execute(cargs)
                else:
                    result = {"isError": True, "content": [{"type": "text", "text": f"Unknown Code Mode tool: {name}"}]}
                resp = {"jsonrpc": "2.0", "id": rpc_id, "result": result}
            else:
                resp = {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}

            sys.stdout.write(json.dumps(resp, ensure_ascii=True) + "\n")
            sys.stdout.flush()
        return 0


def main() -> int:
    hub_url, token = _load_config()
    if not token:
        print("SIGNET_TOKEN, SIGNET_TOKEN_KEYCHAIN, or SIGNET_TOKEN_FILE is required", file=sys.stderr)
        return 1
    return CodeModeBridge(hub_url, token).serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
