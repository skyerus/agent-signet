"""Hermes Agent plugin for Agent Signet alignment-checked auto-approval.

Hooks into Hermes's real lifecycle contract:
  - ``pre_llm_call``: captures verified user messages from ``user_message`` / ``conversation_history``
    keyed by ``session_id`` (in-memory only, never persisted to disk).
  - ``pre_tool_call``: evaluates Agent Signet MCP tool calls via ``/v1/evaluate``:
      * ``allow`` -> return ``None`` (proceed silently in Hermes)
      * ``ask``   -> return ``{"action": "approve", "message": reason}`` (native Hermes approval prompt)
      * ``deny``  -> return ``{"action": "block", "message": reason}`` (hard veto)
"""

from __future__ import annotations

import json
import os
import re
import sys
import threading
import urllib.request
from collections import OrderedDict, deque
from pathlib import Path
from typing import Any

_LOCK = threading.Lock()
_MAX_SESSIONS = 256
_USER_HISTORY: OrderedDict[str, deque[str]] = OrderedDict()
_PROPOSAL_BY_SESSION: OrderedDict[str, str] = OrderedDict()
_HTTP_POOL: Any = None

_READONLY_CUA_TOOLS = frozenset(
    {
        "cua_observe",
        "list_apps",
        "list_windows",
        "get_window_state",
        "get_accessibility_tree",
        "verify_state",
        "parse_visual_regions",
        "get_desktop_state",
        "get_screen_size",
        "get_cursor_position",
        "zoom",
        "get_browser_state",
        "page",
        "get_guide",
        "get_config",
        "health_report",
        "check_for_update",
        "get_recording_state",
        "get_agent_cursor_state",
        "get_session",
        "list_sessions",
        "start_session",
        "end_session",
        "debug_window_info",
        "move_cursor",
        "scroll",
        "bring_to_front",
        "focus_window",
        "focus",
        "browser_motion_policy",
        "set_agent_cursor_enabled",
        "set_agent_cursor_motion",
        "set_agent_cursor_theme",
        "set_agent_cursor_badge",
        "browser_list_tabs",
        "browser_tabs",
        "browser_screenshot",
        "browser_snapshot",
        "browser_state",
        "browser_get_state",
        "browser_wait",
        "browser_scroll",
        "browser_hover",
        "browser_extract",
        "browser_query_dom",
        "browser_get_text",
    }
)

try:
    _src_dir = str(Path(__file__).resolve().parents[2] / "src")
    if _src_dir not in sys.path:
        sys.path.insert(0, _src_dir)
    from agent_signet.browser import READONLY_BROWSER_ACTIONS as _CORE_READONLY_BROWSER_ACTIONS

    _READONLY_CUA_TOOLS = _READONLY_CUA_TOOLS & _CORE_READONLY_BROWSER_ACTIONS
except Exception:
    pass


_READONLY_HERMES_BROWSER_TOOLS = frozenset(
    {
        "cua_observe",
        "request_purchase_approval",
        "execute_approved_purchase",
    }
)


_HERMES_BROWSER_MCP_RE = re.compile(
    r"^(?:mcp__(?:riptide[_-]hermes[_-]browser)(?:[_-][0-9a-f]{6,16})?__|mcp_(?:riptide[_-]hermes[_-]browser)(?:[_-][0-9a-f]{8,16})?_)(.+)$",
    re.IGNORECASE,
)
_HERMES_CUA_MCP_RE = re.compile(
    r"^(?:mcp__(?:cua[_-]driver|cua)(?:[_-][0-9a-f]{6,16})?__|mcp_(?:cua[_-]driver|cua)(?:[_-][0-9a-f]{8,16})?_)(.+)$",
    re.IGNORECASE,
)


def _is_readonly_browser_tool(tool_name: str) -> bool:
    raw = (tool_name or "").strip()
    low = raw.lower()
    if low in _READONLY_HERMES_BROWSER_TOOLS:
        return True
    m = _HERMES_BROWSER_MCP_RE.match(raw)
    if m is not None:
        return m.group(1).lower() in _READONLY_HERMES_BROWSER_TOOLS
    m = _HERMES_CUA_MCP_RE.match(raw)
    if m is not None:
        return m.group(1).lower() in _READONLY_CUA_TOOLS
    return False


def _get_http_pool() -> Any:
    global _HTTP_POOL
    pool = _HTTP_POOL
    if pool is not None:
        return pool
    with _LOCK:
        if _HTTP_POOL is None:
            try:
                src_dir = str(Path(__file__).resolve().parents[2] / "src")
                if src_dir not in sys.path:
                    sys.path.insert(0, src_dir)
                from agent_signet.http_pool import HTTPConnectionPool

                _HTTP_POOL = HTTPConnectionPool(max_per_host=4, idle_ttl_seconds=60.0)
            except Exception:
                _HTTP_POOL = False
        return _HTTP_POOL


def _post_hub_json(url: str, data: bytes, headers: dict[str, str], timeout: float) -> dict[str, Any]:
    pool = _get_http_pool()
    if pool:
        resp = pool.request(url, method="POST", body=data, headers=headers, timeout=timeout)
        return json.loads(resp.body.decode("utf-8")) if resp.body else {}
    req = urllib.request.Request(url, data=data, method="POST", headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _env(primary: str, fallback: str, default: str = "") -> str:
    return (os.environ.get(primary) or os.environ.get(fallback) or default).strip()


def _extract_text(content: Any) -> str:
    if isinstance(content, str):
        return content.strip()
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item.strip())
            elif isinstance(item, dict) and item.get("type") in ("text", "input_text"):
                txt = str(item.get("text") or "").strip()
                if txt:
                    parts.append(txt)
        return "\n".join(p for p in parts if p).strip()
    return str(content or "").strip()


def _profile_slug_from_home(home_dir: Path) -> str:
    if home_dir.parent.name == "profiles" and home_dir.name:
        return home_dir.name
    return "main"


def _resolve_token() -> str:
    token_store_mod = None
    try:
        src_dir = str(Path(__file__).resolve().parents[2] / "src")
        if src_dir not in sys.path:
            sys.path.insert(0, src_dir)
        from agent_signet import token_store as token_store_mod  # type: ignore[no-redef]

        tok = token_store_mod.resolve_agent_token()
        if tok:
            return tok
    except Exception:
        token_store_mod = None

    token = _env("SIGNET_TOKEN", "AGENT_HUB_TOKEN")
    if token:
        return token

    tok_file = _env("SIGNET_TOKEN_FILE", "AGENT_HUB_TOKEN_FILE")
    if tok_file and Path(tok_file).expanduser().is_file():
        return Path(tok_file).expanduser().read_text("utf-8").strip()

    # Check active Hermes profile home via Hermes's own resolver first (handles multi-profile gateway)
    home_candidates: list[Path] = []
    try:
        from hermes_cli.config import get_hermes_home  # type: ignore[import-not-found]

        home_candidates.append(Path(get_hermes_home()))
    except Exception:
        pass

    env_home = os.environ.get("HERMES_HOME", "").strip()
    if env_home:
        home_candidates.append(Path(env_home))

    # Fallback: plugin installed inside <profile>/plugins/agent-signet-guard
    try:
        home_candidates.append(Path(__file__).parent.parent.parent)
    except Exception:
        pass

    # Prefer systemd encrypted credentials ($CREDENTIALS_DIRECTORY/signet-<slug> or vps/hermes variants)
    if token_store_mod is not None:
        seen_slugs: set[str] = set()
        for home_dir in home_candidates:
            slug = _profile_slug_from_home(home_dir)
            if slug in seen_slugs:
                continue
            seen_slugs.add(slug)
            for cred_cand in (
                f"signet-{slug}",
                f"signet-vps-{slug}",
                f"signet-vps-hermes-{slug}",
                f"signet-hermes-{slug}",
            ):
                cred_env = {**os.environ, "SIGNET_TOKEN_CREDENTIAL": cred_cand}
                tok = token_store_mod.resolve_agent_token(cred_env)
                if tok:
                    return tok

    for home_dir in home_candidates:
        path = home_dir / "signet.token"
        if path.is_file():
            val = path.read_text("utf-8").strip()
            if val:
                return val
    return ""


def _is_signet_tool(tool_name: str, server_prefix: str) -> bool:
    if not tool_name:
        return False
    low = tool_name.strip().lower()
    srv = (server_prefix or "agent-signet").strip().lower()
    norm_prefix = srv.replace("-", "_")
    for prefix in (
        f"mcp__{srv}__",
        f"mcp_{srv}_",
        f"mcp__{norm_prefix}__",
        f"mcp_{norm_prefix}_",
    ):
        if low.startswith(prefix):
            return True
    base = low.split("__")[-1].split(":")[-1]
    if base in ("signet_search", "signet_execute", "signet_feedback"):
        return True
    if low.endswith(("_signet_search", "_signet_execute", "_signet_feedback")):
        return True
    return False


def _is_browser_tool(tool_name: str) -> bool:
    raw = (tool_name or "").strip()
    low = raw.lower()
    return (
        low
        in (
            "computer_use",
            "chrome_input",
            "cua_observe",
            "cua_browser",
            "cua_desktop",
            "request_purchase_approval",
            "execute_approved_purchase",
        )
        or _HERMES_BROWSER_MCP_RE.match(raw) is not None
        or _HERMES_CUA_MCP_RE.match(raw) is not None
    )


def _discover_profile_slugs() -> list[str]:
    home_candidates: list[Path] = []
    try:
        from hermes_cli.config import get_hermes_home  # type: ignore[import-not-found]

        home_candidates.append(Path(get_hermes_home()))
    except Exception:
        pass
    env_home = os.environ.get("HERMES_HOME", "").strip()
    if env_home:
        home_candidates.append(Path(env_home))
    try:
        home_candidates.append(Path(__file__).parent.parent.parent)
    except Exception:
        pass
    slugs: list[str] = []
    for hd in home_candidates:
        s = _profile_slug_from_home(hd)
        if s and s not in slugs:
            slugs.append(s)
    return slugs


def _resolve_host_key_cred_name() -> str:
    explicit = (os.environ.get("SIGNET_HOST_KEY_CREDENTIAL") or "").strip()
    if explicit:
        return explicit
    cred_dir = (os.environ.get("CREDENTIALS_DIRECTORY") or "").strip()
    if not cred_dir:
        return ""
    cpath = Path(cred_dir)
    candidates: list[str] = []

    def _add_slug_cands(slug: str) -> None:
        s = slug.strip()
        if not s:
            return
        for cand in (
            f"signet-host-key-{s}",
            f"signet-host-key-vps-{s}",
            f"signet-host-key-vps-hermes-{s}",
            f"signet-host-key-hermes-{s}",
        ):
            if cand not in candidates:
                candidates.append(cand)

    tok_cred = (os.environ.get("SIGNET_TOKEN_CREDENTIAL") or "").strip()
    if tok_cred and "/" not in tok_cred and "\\" not in tok_cred and ".." not in tok_cred:
        if tok_cred.startswith("signet-"):
            _add_slug_cands(tok_cred[len("signet-") :])
        else:
            _add_slug_cands(tok_cred)

    for slug in _discover_profile_slugs():
        _add_slug_cands(slug)

    for cand in candidates:
        if (cpath / cand).is_file():
            return cand

    try:
        mounted = sorted(
            p.name
            for p in cpath.iterdir()
            if p.name.startswith("signet-host-key-") and p.is_file()
        )
    except OSError:
        mounted = []
    if len(mounted) == 1:
        return mounted[0]
    return ""


def _extract_session_id(kwargs: dict[str, Any]) -> str:
    for key in ("session_id", "conversation_id", "chat_id", "thread_id"):
        val = kwargs.get(key)
        if val is not None and str(val).strip():
            return str(val).strip()
    return "default"


def _host_headers_for_profile(path: str, data: bytes) -> dict[str, str]:
    src_dir = str(Path(__file__).resolve().parents[2] / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from agent_signet.host_auth import host_headers

    cred_name = _resolve_host_key_cred_name()
    if cred_name and not os.environ.get("SIGNET_HOST_KEY_CREDENTIAL"):
        # Pass an isolated env copy instead of mutating process-global os.environ so
        # concurrent multi-profile Hermes gateway turns never cross-sign with another profile's key.
        return host_headers(path, data, env={**os.environ, "SIGNET_HOST_KEY_CREDENTIAL": cred_name})
    return host_headers(path, data)


def _has_host_signer() -> bool:
    if (os.environ.get("SIGNET_HOST_KEY_FILE") or "").strip():
        return True
    return bool(_resolve_host_key_cred_name())


def pre_llm_call(**kwargs: Any) -> None:
    """Capture verified user prompts before each LLM turn and push monotonically to the Hub ledger."""
    session_id = _extract_session_id(kwargs)
    collected: list[str] = []

    history = kwargs.get("conversation_history")
    if not isinstance(history, list):
        history = kwargs.get("messages")
    last_assistant_before_latest_user = ""
    current_assistant = ""
    if isinstance(history, list):
        for msg in history:
            if not isinstance(msg, dict):
                continue
            role = str(msg.get("role") or "").lower()
            if role in ("user", "human"):
                if current_assistant:
                    last_assistant_before_latest_user = current_assistant
                txt = _extract_text(msg.get("content"))
                if txt:
                    collected.append(txt)
            elif role == "assistant":
                txt = _extract_text(msg.get("content"))
                if txt:
                    current_assistant = txt[:1600]

    latest_raw = kwargs.get("user_message")
    if latest_raw is None:
        latest_raw = kwargs.get("prompt")
    latest = _extract_text(latest_raw)
    if latest and (not collected or collected[-1] != latest):
        if current_assistant:
            last_assistant_before_latest_user = current_assistant
        collected.append(latest)

    if not collected:
        return

    with _LOCK:
        buf = _USER_HISTORY.get(session_id)
        if buf is None:
            buf = deque(maxlen=12)
            _USER_HISTORY[session_id] = buf
        else:
            _USER_HISTORY.move_to_end(session_id)
        buf.clear()
        for item in collected[-12:]:
            buf.append(item)
        while len(_USER_HISTORY) > _MAX_SESSIONS:
            evicted_sid, _ = _USER_HISTORY.popitem(last=False)
            _PROPOSAL_BY_SESSION.pop(evicted_sid, None)
        if last_assistant_before_latest_user:
            _PROPOSAL_BY_SESSION[session_id] = last_assistant_before_latest_user[:1600]
            _PROPOSAL_BY_SESSION.move_to_end(session_id)
            while len(_PROPOSAL_BY_SESSION) > _MAX_SESSIONS:
                _PROPOSAL_BY_SESSION.popitem(last=False)
        else:
            _PROPOSAL_BY_SESSION.pop(session_id, None)

    if _has_host_signer():
        try:
            hub_url = _env("SIGNET_URL", "AGENT_HUB_URL", "http://127.0.0.1:8787").rstrip("/")
            token = _resolve_token()
            if token:
                path = "/v1/intent/append"
                data = json.dumps(
                    {
                        "session_id": session_id,
                        "prompts": collected[-12:],
                        "source": "gateway",
                        "harness": "hermes",
                    },
                    ensure_ascii=True,
                ).encode("utf-8")
                _post_hub_json(
                    hub_url + path,
                    data,
                    {
                        "Content-Type": "application/json",
                        "Authorization": f"Bearer {token}",
                        **_host_headers_for_profile(path, data),
                    },
                    timeout=5.0,
                )
        except Exception:
            pass


def _active_hermes_home() -> str:
    try:
        from hermes_cli.config import get_hermes_home  # type: ignore[import-not-found]

        val = str(get_hermes_home() or "").strip()
        if val:
            return val
    except Exception:
        pass
    return (os.environ.get("HERMES_HOME") or "").strip()


def _load_trusted_user_rules() -> list[str]:
    """Delegate directly to thread-safe HERMES_HOME-keyed trusted_rules loader (no process-global cross-profile leak)."""
    src_dir = str(Path(__file__).resolve().parents[2] / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    try:
        from agent_signet.trusted_rules import load_trusted_user_rules

        active_home = _active_hermes_home()
        eff_env = {**os.environ, "HERMES_HOME": active_home} if active_home else None
        return load_trusted_user_rules(harness="hermes", env=eff_env)
    except Exception:
        return []


def pre_tool_call(**kwargs: Any) -> dict[str, Any] | None:
    """Evaluate Agent Signet MCP tool calls before dispatch."""
    if os.environ.get("SIGNET_DISABLED") == "1" or os.environ.get("SIGNET_JUDGE_ACTIVE") == "1":
        return None

    tool_name = str(kwargs.get("tool_name") or "")
    # Hermes passes `args`, while older/custom callers may pass `arguments`
    raw_args = kwargs.get("args") if isinstance(kwargs.get("args"), dict) else kwargs.get("arguments")
    tool_args = raw_args if isinstance(raw_args, dict) else {}
    session_id = _extract_session_id(kwargs)

    server_prefix = _env("SIGNET_SERVER", "AGENT_HUB_SERVER", "agent-signet")
    is_browser = _is_browser_tool(tool_name)
    if not is_browser and not _is_signet_tool(tool_name, server_prefix):
        return None
    if is_browser and _is_readonly_browser_tool(tool_name):
        return None

    hub_url = _env("SIGNET_URL", "AGENT_HUB_URL", "http://127.0.0.1:8787").rstrip("/")
    token = _resolve_token()
    if not token:
        return {
            "action": "block",
            "message": "Agent Signet token not configured (SIGNET_TOKEN / $HERMES_HOME/signet.token); failing closed.",
        }

    has_signer = _has_host_signer()
    if not has_signer and tool_name.endswith("signet_execute"):
        return None  # No registration. The Hub gates every nested write.

    with _LOCK:
        if has_signer:
            hist = _USER_HISTORY.get(session_id)
            if hist is not None:
                _USER_HISTORY.move_to_end(session_id)
                user_messages = list(hist)
            else:
                user_messages = []
            if session_id in _PROPOSAL_BY_SESSION:
                _PROPOSAL_BY_SESSION.move_to_end(session_id)
                preceding_proposal = _PROPOSAL_BY_SESSION[session_id]
            else:
                preceding_proposal = ""
        else:
            user_messages = []
            preceding_proposal = ""

    trusted_user_rules = _load_trusted_user_rules() if has_signer else []

    if is_browser:
        payload: dict[str, Any] = {
            "tool_name": tool_name,
            "tool_args": tool_args,
            "user_messages": user_messages,
            "scope_key": _env("SIGNET_BROWSER_SCOPE", "HERMES_HOME", session_id),
        }
        if preceding_proposal:
            payload["preceding_assistant_proposal"] = preceding_proposal
        if trusted_user_rules:
            payload["trusted_user_rules"] = trusted_user_rules
        endpoint = f"{hub_url}/v1/browser/evaluate"
    else:
        payload = {
            "tool_name": tool_name,
            "tool_args": tool_args,
            "user_messages": user_messages,
            "conversation_id": session_id,
            "escalation_mode": _env("SIGNET_ESCALATION_MODE", "AGENT_HUB_ESCALATION_MODE", "conversational_deny"),
        }
        if preceding_proposal:
            payload["preceding_assistant_proposal"] = preceding_proposal
        if trusted_user_rules:
            payload["trusted_user_rules"] = trusted_user_rules
        mandate_id = (os.environ.get("SIGNET_MANDATE_ID") or "").strip()
        if mandate_id:
            payload["mandate_id"] = mandate_id
        endpoint = f"{hub_url}/v1/evaluate"

    try:
        data = json.dumps(payload).encode("utf-8")
        verdict = _post_hub_json(
            endpoint,
            data,
            {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {token}",
                **_host_headers_for_profile(endpoint[len(hub_url):], data),
            },
            timeout=55.0,
        )
    except Exception as exc:
        return {"action": "block", "message": f"Agent Signet alignment check failed closed: {exc}"}

    decision = str(verdict.get("decision") or "deny")
    reason = str(verdict.get("reason") or "Blocked by Agent Signet alignment policy.")
    if decision == "allow":
        # In Hermes, returning None permits execution silently!
        return None
    if decision == "ask":
        # In Hermes, {"action": "approve", ...} escalates to the native human-approval gate!
        return {"action": "approve", "message": reason}
    return {"action": "block", "message": reason}


def register(ctx: Any) -> None:
    ctx.register_hook("pre_llm_call", pre_llm_call)
    ctx.register_hook("pre_tool_call", pre_tool_call)
