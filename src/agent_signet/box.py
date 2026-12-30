"""Host Prompt Proxy, Host MCP Bridge, and Isolated Container Runner (`signet-box`).

Architecture:
  Client (T3 Code / IDE / `codex --remote` / ACP CLI)
     │  JSON-RPC over stdio (`session/prompt`, `turn/start`, `turn/steer`)
     ▼
  [HOST — Trusted Boundary]
     ├── HostPromptProxy      -> signs & appends exact human prompts to Hub `/v1/intent/append`
     │                           BEFORE forwarding across the container boundary; closes turns
     │                           on completion so stale turns cannot be piggybacked.
     └── HostMcpBridgeServer  -> runs `CodeModeBridge` on the HOST (holds Signet bearer token
                                 & host signing key), exposes a per-container Unix socket or
                                 authenticated loopback TCP bridge into the container, and binds
                                 every `signet_execute` strictly to `box:<active_session_id>`.
  ═══════════════════════════ Container / VM Wall ═══════════════════════════
  [ISOLATED DEV BOX — 100% dangerous mode, ZERO Signet secrets]
     ├── Unmodified `agy acp` or `codex app-server`
     └── `adapters/box_mcp_shim.py` (dumb stdio-to-socket forwarder)
"""

from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import urllib.request
from pathlib import Path
from typing import Any, Callable

from .host_auth import host_headers
from .http_pool import HTTPConnectionPool


def _unwrap_user_envelope(text: str) -> str:
    cleaned = text.strip()
    inner = re.search(r"<user_request>\s*(.*?)\s*</user_request>", cleaned, flags=re.DOTALL)
    if inner:
        return inner.group(1).strip()
    outer = re.search(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", cleaned, flags=re.DOTALL)
    if outer:
        return outer.group(1).strip()
    return cleaned


def _extract_acp_prompt_text(prompt_blocks: Any) -> str:
    if isinstance(prompt_blocks, str):
        return _unwrap_user_envelope(prompt_blocks)
    if not isinstance(prompt_blocks, list):
        return ""
    parts: list[str] = []
    for item in prompt_blocks:
        if isinstance(item, str) and item.strip():
            parts.append(item.strip())
        elif isinstance(item, dict):
            btype = str(item.get("type") or "").lower()
            if btype in ("text", "input_text", ""):
                txt = str(item.get("text") or "").strip()
                if txt:
                    parts.append(txt)
    return _unwrap_user_envelope("\n".join(parts))


def _extract_codex_input_text(input_items: Any) -> str:
    if isinstance(input_items, str):
        return _unwrap_user_envelope(input_items)
    if not isinstance(input_items, list):
        return ""
    parts: list[str] = []
    for item in input_items:
        if isinstance(item, str) and item.strip():
            parts.append(item.strip())
        elif isinstance(item, dict):
            itype = str(item.get("type") or "").lower()
            if itype in ("text", "input_text", ""):
                txt = str(item.get("text") or "").strip()
                if txt:
                    parts.append(txt)
    return _unwrap_user_envelope("\n".join(parts))


class HubIntentClient:
    """Signs and pushes prompt lifecycle events from the host boundary to the Hub."""

    def __init__(self, hub_url: str, token: str, host_key_file: str) -> None:
        self.hub_url = hub_url.rstrip("/")
        self.token = token
        self.host_key_file = host_key_file

    def _post_signed(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        data = json.dumps(payload, ensure_ascii=True).encode("utf-8")
        proof = host_headers(path, data, env={"SIGNET_HOST_KEY_FILE": self.host_key_file})
        req = urllib.request.Request(
            self.hub_url + path,
            data=data,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.token}",
                **proof,
            },
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def append_prompt(self, session_id: str, text: str, *, turn_id: str = "", harness: str = "", source: str = "human_proxy") -> dict[str, Any]:
        return self._post_signed(
            "/v1/intent/append",
            {
                "session_id": session_id,
                "turn_id": turn_id,
                "text": text,
                "source": source,
                "harness": harness,
            },
        )

    def close_turn(self, session_id: str, *, turn_id: str = "") -> dict[str, Any]:
        return self._post_signed(
            "/v1/intent/close-turn",
            {
                "session_id": session_id,
                "turn_id": turn_id,
            },
        )


class HostPromptProxy:
    """
    Protocol-aware bidirectional JSON-RPC proxy running on the HOST.

    Intercepts every human prompt (`session/prompt` for Antigravity ACP; `turn/start` and
    `turn/steer` for Codex app-server) BEFORE forwarding across the container boundary,
    records it in the Hub's append-only ledger, and tracks active session/turn state for
    the paired HostMcpBridgeServer.
    """

    def __init__(self, harness: str, intent_client: HubIntentClient, *, default_session_id: str = "") -> None:
        self.harness = harness.strip().lower()
        self.intent_client = intent_client
        self._lock = threading.Lock()
        self._active_session_id: str = default_session_id.strip()
        self._pending_acp_prompts: dict[Any, str] = {}
        self._active_acp_prompt_counts: dict[str, int] = {}
        self._pending_session_create_ids: set[Any] = set()
        self._pending_codex_turn_starts: dict[Any, str] = {}

    @property
    def active_session_id(self) -> str:
        with self._lock:
            return self._active_session_id

    def set_active_session_id(self, session_id: str) -> None:
        sid = session_id.strip()
        if sid:
            with self._lock:
                self._active_session_id = sid

    def intercept_client_message(self, msg: dict[str, Any]) -> None:
        """Process a client -> harness JSON-RPC message BEFORE sending into the container."""
        method = str(msg.get("method") or "")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        rpc_id = msg.get("id")

        if self.harness == "antigravity":
            if method in ("session/new", "session/load", "session/fork") and rpc_id is not None:
                with self._lock:
                    self._pending_session_create_ids.add(rpc_id)
                if params.get("sessionId"):
                    self.set_active_session_id(str(params["sessionId"]))
                return

            if method == "session/prompt":
                sid = str(params.get("sessionId") or self.active_session_id).strip()
                text = _extract_acp_prompt_text(params.get("prompt"))
                if sid:
                    self.set_active_session_id(sid)
                    with self._lock:
                        if rpc_id is not None:
                            self._pending_acp_prompts[rpc_id] = sid
                        self._active_acp_prompt_counts[sid] = self._active_acp_prompt_counts.get(sid, 0) + 1
                    if text:
                        self.intent_client.append_prompt(
                            sid,
                            text,
                            turn_id=f"acp-{rpc_id}" if rpc_id is not None else "",
                            harness="antigravity",
                            source="acp",
                        )
                return

        elif self.harness == "codex":
            if method in ("thread/start", "thread/resume", "thread/fork") and rpc_id is not None:
                with self._lock:
                    self._pending_session_create_ids.add(rpc_id)
                if params.get("threadId"):
                    self.set_active_session_id(str(params["threadId"]))
                return

            if method in ("turn/start", "turn/steer"):
                tid = str(params.get("threadId") or self.active_session_id).strip()
                turn_id = str(params.get("expectedTurnId") or params.get("clientUserMessageId") or "").strip()
                text = _extract_codex_input_text(params.get("input"))
                if tid:
                    self.set_active_session_id(tid)
                    if method == "turn/start" and rpc_id is not None:
                        with self._lock:
                            self._pending_codex_turn_starts[rpc_id] = tid
                    if text:
                        self.intent_client.append_prompt(
                            tid,
                            text,
                            turn_id=turn_id,
                            harness="codex",
                            source="appserver",
                        )
                return

    def intercept_server_message(self, msg: dict[str, Any]) -> None:
        """Observe a harness -> client JSON-RPC response/notification to track session IDs and close completed turns."""
        rpc_id = msg.get("id")
        method = str(msg.get("method") or "")
        result = msg.get("result") if isinstance(msg.get("result"), dict) else {}
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        if rpc_id is not None:
            with self._lock:
                is_create = rpc_id in self._pending_session_create_ids
                if is_create:
                    self._pending_session_create_ids.discard(rpc_id)
            if is_create:
                if self.harness == "antigravity" and result.get("sessionId"):
                    self.set_active_session_id(str(result["sessionId"]))
                elif self.harness == "codex":
                    thread = result.get("thread") if isinstance(result.get("thread"), dict) else {}
                    tid = str(result.get("threadId") or thread.get("id") or "").strip()
                    if tid:
                        self.set_active_session_id(tid)

            if self.harness == "antigravity":
                with self._lock:
                    sid = self._pending_acp_prompts.pop(rpc_id, "")
                    should_close = False
                    if sid:
                        rem = max(0, self._active_acp_prompt_counts.get(sid, 1) - 1)
                        self._active_acp_prompt_counts[sid] = rem
                        should_close = rem == 0
                if sid and should_close:
                    try:
                        self.intent_client.close_turn(sid)
                    except Exception:
                        pass
            elif self.harness == "codex":
                with self._lock:
                    self._pending_codex_turn_starts.pop(rpc_id, None)

        if self.harness == "codex" and method == "turn/completed":
            tid = str(params.get("threadId") or self.active_session_id).strip()
            turn_obj = params.get("turn") if isinstance(params.get("turn"), dict) else {}
            turn_id = str(params.get("turnId") or turn_obj.get("id") or "").strip()
            if tid:
                try:
                    self.intent_client.close_turn(tid, turn_id=turn_id)
                except Exception:
                    pass


class _BoxBridgeHttpClient:
    """Thread-isolated Hub HTTP client for HostMcpBridgeServer (zero process-global os.environ mutation)."""

    def __init__(
        self,
        hub_url: str,
        token: str,
        *,
        host_key_file: str,
        box_session_id: str = "",
    ) -> None:
        self._hub_url = hub_url.rstrip("/")
        self._token = token
        self._host_key_file = host_key_file
        self._box_session_id = box_session_id.strip()
        self._pool = HTTPConnectionPool(max_per_host=4, idle_ttl_seconds=45.0)

    def set_box_session_id(self, session_id: str) -> None:
        self._box_session_id = session_id.strip()

    def close(self) -> None:
        self._pool.close_all()

    def request_json(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        timeout: float = 200.0,
    ) -> dict[str, Any]:
        effective_payload = payload
        if path == "/v1/evaluate" and isinstance(payload, dict) and self._box_session_id:
            effective_payload = dict(payload)
            effective_payload["execution_id"] = f"box:{self._box_session_id}"
            effective_payload.pop("conversation_id", None)
        body = json.dumps(effective_payload).encode("utf-8") if effective_payload is not None else None
        headers: dict[str, str] = {
            "Accept": "application/json",
            "Authorization": f"Bearer {self._token}",
            "Connection": "keep-alive",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
            if path == "/v1/evaluate":
                env_map = {"SIGNET_HOST_KEY_FILE": self._host_key_file} if self._host_key_file else {}
                headers.update(host_headers(path, body, env=env_map))
        resp = self._pool.request(
            f"{self._hub_url}{path}",
            method=method,
            headers=headers,
            body=body,
            timeout=timeout,
            raise_for_status=False,
        )
        if resp.status >= 400:
            detail = resp.body.decode("utf-8", errors="replace")[:300]
            raise RuntimeError(f"HTTP {resp.status}: {detail}")
        return json.loads(resp.body.decode("utf-8")) if resp.body else {}


class HostMcpBridgeServer:
    """
    Host-side MCP server that accepts connections from the zero-secret `box_mcp_shim.py`
    inside a container and executes `CodeModeBridge` strictly on the HOST.

    Every `signet_execute` call is bound to `box:<session_id_fn()>` using the HOST's
    `SIGNET_HOST_KEY_FILE` and agent bearer token; container-supplied `_signet_ticket`,
    `_meta`, or `user_messages` are completely ignored.
    """

    def __init__(
        self,
        *,
        hub_url: str,
        token: str,
        host_key_file: str,
        session_id_fn: Callable[[], str],
        transport: str = "tcp",
        unix_socket_path: str = "",
        tcp_bind_host: str = "127.0.0.1",
        tcp_port: int = 0,
    ) -> None:
        self.hub_url = hub_url.rstrip("/")
        self.token = token
        self.host_key_file = host_key_file
        self._session_id_fn = session_id_fn
        self.transport = transport
        self.unix_socket_path = unix_socket_path
        self.tcp_bind_host = tcp_bind_host
        self.tcp_port = tcp_port
        self.pipe_secret = secrets.token_hex(32)
        self._sock: socket.socket | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> dict[str, Any]:
        if self.transport == "unix":
            if not self.unix_socket_path:
                raise ValueError("unix_socket_path is required for unix transport")
            p = Path(self.unix_socket_path)
            if p.exists():
                p.unlink()
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.bind(str(p))
            os.chmod(p, 0o600)
            sock.listen(16)
            sock.settimeout(0.25)
            self._sock = sock
            info: dict[str, Any] = {"transport": "unix", "unix_socket_path": str(p)}
        else:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self.tcp_bind_host, self.tcp_port))
            sock.listen(16)
            sock.settimeout(0.25)
            self._sock = sock
            self.tcp_port = sock.getsockname()[1]
            info = {"transport": "tcp", "host": self.tcp_bind_host, "port": self.tcp_port, "pipe_secret": self.pipe_secret}

        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()
        return info

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        if self.transport == "unix" and self.unix_socket_path:
            try:
                Path(self.unix_socket_path).unlink(missing_ok=True)
            except OSError:
                pass

    def _accept_loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(conn,), daemon=True).start()

    def _handle_client(self, conn: socket.socket) -> None:
        # Import CodeModeBridge lazily from adapters/
        repo_root = str(Path(__file__).resolve().parents[2])
        if repo_root not in sys.path:
            sys.path.insert(0, repo_root)
        from adapters.codemode_bridge import CodeModeBridge

        conn.settimeout(None)
        reader = conn.makefile("r", encoding="utf-8", errors="replace")
        writer = conn.makefile("w", encoding="utf-8", errors="replace")
        bridge = None
        try:
            if self.transport == "tcp":
                first_line = reader.readline()
                if not first_line:
                    return
                try:
                    hello = json.loads(first_line)
                except Exception:
                    return
                supplied = str(hello.get("signet_box_hello") or "") if isinstance(hello, dict) else ""
                if not supplied or not hmac.compare_digest(supplied, self.pipe_secret):
                    return

            bridge = CodeModeBridge(self.hub_url, self.token)
            bridge._http.close()
            box_http = _BoxBridgeHttpClient(
                self.hub_url,
                self.token,
                host_key_file=self.host_key_file,
            )
            bridge._http = box_http
            for raw_line in reader:
                line = raw_line.strip()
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
                    resp: dict[str, Any] = {
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": {
                            "protocolVersion": str(params.get("protocolVersion") or "2025-06-18"),
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "agent-signet-box-host-bridge", "version": "0.1.0"},
                        },
                    }
                elif method == "ping":
                    resp = {"jsonrpc": "2.0", "id": rpc_id, "result": {}}
                elif method == "tools/list":
                    resp = {"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": bridge.build_meta_tools()}}
                elif method == "tools/call":
                    name = str(params.get("name") or "")
                    cargs = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
                    if name == "signet_search":
                        result = bridge.handle_search(cargs)
                    elif name == "signet_feedback":
                        result = bridge.handle_feedback(cargs)
                    elif name == "signet_execute":
                        sid = self._session_id_fn()
                        if not sid:
                            result = {
                                "isError": True,
                                "content": [{"type": "text", "text": "No active host-authenticated session bound to this container."}],
                            }
                        else:
                            # Strip any untrusted container-supplied ticket/meta; bind strictly to host ledger session
                            # via the thread-isolated `_BoxBridgeHttpClient` (zero process-global os.environ mutation).
                            clean_args: dict[str, Any] = {"code": str(cargs.get("code") or "")}
                            if isinstance(cargs.get("intent"), str) and cargs["intent"].strip():
                                clean_args["intent"] = cargs["intent"].strip()[:400]
                            box_http.set_box_session_id(sid)
                            try:
                                result = bridge.handle_execute(clean_args, meta=None)
                            finally:
                                box_http.set_box_session_id("")
                    else:
                        result = {"isError": True, "content": [{"type": "text", "text": f"Unknown Code Mode tool: {name}"}]}
                    resp = {"jsonrpc": "2.0", "id": rpc_id, "result": result}
                else:
                    resp = {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}

                writer.write(json.dumps(resp, ensure_ascii=True) + "\n")
                writer.flush()
        finally:
            if bridge is not None:
                try:
                    bridge.close()
                except Exception:
                    try:
                        bridge._http.close()
                    except Exception:
                        pass
            try:
                reader.close()
                writer.close()
                conn.close()
            except OSError:
                pass


def is_version_probe(raw_args: list[str] | None) -> bool:
    """Return True when a caller (such as T3 Code) invokes the wrapper purely to probe harness version."""
    args = [a for a in (raw_args or []) if a != "--"]
    if not args:
        return False
    return len(args) == 1 and args[0] in ("--version", "-V", "-v", "version")


def normalize_box_harness_args(harness: str, raw_args: list[str] | None) -> list[str]:
    """
    Normalize caller arguments so `signet-box` acts as a drop-in binary for `agy` or `codex`
    (for example when configured as a T3 Code provider binary).

    - Strips a leading `--` separator if present.
    - Strips a leading `acp` (Antigravity) or `app-server` (Codex) subcommand because
      `build_docker_command` supplies the container entrypoint subcommand.
    - Filters host-specific `--gemini-dir` and `--log-file` paths on Antigravity so host paths
      do not break inside the Linux container (container state always lives at `/root/.gemini`).
    """
    args = list(raw_args or [])
    if args and args[0] == "--":
        args = args[1:]
    h = harness.strip().lower()
    if h == "antigravity":
        if args and args[0] == "acp":
            args = args[1:]
        cleaned: list[str] = []
        skip_next = False
        for arg in args:
            if skip_next:
                skip_next = False
                continue
            if arg in ("--gemini-dir", "--log-file"):
                skip_next = True
                continue
            if arg.startswith("--gemini-dir=") or arg.startswith("--log-file="):
                continue
            cleaned.append(arg)
        return cleaned
    if h == "codex":
        if args and args[0] == "app-server":
            args = args[1:]
        return args
    return args


def build_docker_command(
    *,
    image: str,
    harness: str,
    workspace: Path,
    state_dir: Path,
    mcp_host: str,
    mcp_port: int,
    pipe_secret: str,
    extra_args: list[str] | None = None,
) -> list[str]:
    """Build the `docker run` command launching an isolated dangerous-mode harness container."""
    ws = str(workspace.resolve())
    st = str(state_dir.resolve())
    h = harness.strip().lower()
    norm_args = normalize_box_harness_args(h, extra_args)
    if h == "antigravity":
        inner_cmd = ["agy", "acp", "--dangerously-skip-permissions", *norm_args]
        state_mount = "/root/.gemini"
    elif h == "codex":
        inner_cmd = [
            "codex",
            "app-server",
            "-c",
            'sandbox_mode="danger-full-access"',
            "-c",
            'approval_policy="never"',
            *norm_args,
        ]
        state_mount = "/root/.codex"
    else:
        raise ValueError(f"Unsupported box harness '{harness}'; expected 'antigravity' or 'codex'.")

    cmd = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--init",
        "--add-host=host.docker.internal:host-gateway",
        "-v",
        f"{ws}:{ws}",
        "-w",
        ws,
        "-v",
        f"{st}:{state_mount}",
        "-e",
        f"SIGNET_BOX_MCP_HOST={mcp_host}",
        "-e",
        f"SIGNET_BOX_MCP_PORT={mcp_port}",
        "-e",
        f"SIGNET_BOX_PIPE_SECRET={pipe_secret}",
        image,
        *inner_cmd,
    ]
    return cmd


def run_proxy_loop(
    child_cmd: list[str],
    *,
    proxy: HostPromptProxy,
    env: dict[str, str] | None = None,
    cwd: str | None = None,
) -> int:
    """Spawn the child harness process (or `docker run`) and proxy JSON-RPC stdin/stdout through HostPromptProxy."""
    proc = subprocess.Popen(
        child_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        cwd=cwd,
        bufsize=1,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def _pump_child_to_client() -> None:
        try:
            for line in proc.stdout:
                stripped = line.strip()
                if stripped:
                    try:
                        msg = json.loads(stripped)
                        if isinstance(msg, dict):
                            proxy.intercept_server_message(msg)
                    except Exception:
                        pass
                sys.stdout.write(line)
                sys.stdout.flush()
        except OSError:
            pass

    t_out = threading.Thread(target=_pump_child_to_client, daemon=True)
    t_out.start()

    try:
        for line in sys.stdin:
            stripped = line.strip()
            if stripped:
                try:
                    msg = json.loads(stripped)
                    if isinstance(msg, dict):
                        proxy.intercept_client_message(msg)
                except Exception:
                    pass
            proc.stdin.write(line)
            proc.stdin.flush()
    except (BrokenPipeError, OSError):
        pass
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
        t_out.join(timeout=3.0)
        try:
            return proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.terminate()
            return proc.wait(timeout=3.0)


def prepare_container_mcp_config(state_dir: Path, harness: str) -> None:
    """Write the zero-secret `box_mcp_shim.py` MCP config inside the container's state directory."""
    h = harness.strip().lower()
    if h == "antigravity":
        cfg_dir = state_dir / "config"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        mcp_path = cfg_dir / "mcp_config.json"
        cfg = json.loads(mcp_path.read_text("utf-8")) if mcp_path.is_file() else {}
        servers = dict(cfg.get("mcpServers") or {})
        servers["agent-signet"] = {
            "command": "python3",
            "args": ["/opt/agent-signet/adapters/box_mcp_shim.py"],
            "tools": {
                "signet_execute": {"eager": True},
                "signet_search": {"eager": True},
            },
        }
        cfg["mcpServers"] = servers
        mcp_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    elif h == "codex":
        state_dir.mkdir(parents=True, exist_ok=True)
        cfg_path = state_dir / "config.toml"
        existing = cfg_path.read_text("utf-8") if cfg_path.is_file() else ""
        if "[mcp_servers.agent-signet]" not in existing:
            block = (
                "\n[mcp_servers.agent-signet]\n"
                'command = "python3"\n'
                'args = ["/opt/agent-signet/adapters/box_mcp_shim.py"]\n'
            )
            cfg_path.write_text(existing.rstrip() + "\n" + block, encoding="utf-8")
