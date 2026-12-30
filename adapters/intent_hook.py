#!/usr/bin/env python3
"""
Agent Signet — Zero-dependency Ingress Prompt Hook for Codex (`UserPromptSubmit`, `Stop`)
and Antigravity (`PreInvocation`, `Stop`).

Pushes verified human prompts and mid-turn steering messages directly into the Hub's
append-only SHA-256-chained Conversation Ledger (`/v1/intent/append`) as soon as they
enter the harness, and closes turns on `Stop` (`/v1/intent/close-turn`).

Security properties:
  - Requires `SIGNET_HOST_KEY_FILE` (fails safe as no-op when unconfigured).
  - Never appends prompts from subagent conversations (`conversationId != rootConversationId`
    or Codex `subAgent` / `exec` sessions); instead links child sessions to their root human
    session via `/v1/intent/link-subagent`.
  - Always emits strict schema-valid JSON (`{}` for Antigravity/Codex observer events).
"""

from __future__ import annotations

import os
import sys
import time


def _ensure_lazy(*names: str) -> None:
    g = globals()
    for name in names:
        if name in g:
            continue
        if name == "urllib":
            import urllib.error
            import urllib.request

            g["urllib"] = sys.modules["urllib"]
        else:
            import importlib

            g[name] = importlib.import_module(name)


def __getattr__(name: str) -> Any:
    if name in ("json", "urllib"):
        _ensure_lazy(name)
        return globals()[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _ensure_src_path() -> None:
    src_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)


def _env(primary: str, fallback: str = "", default: str = "") -> str:
    return (os.environ.get(primary) or (os.environ.get(fallback) if fallback else "") or default).strip()


def _resolve_hub_token() -> str:
    _ensure_src_path()
    try:
        from agent_signet.token_store import resolve_agent_token

        tok = resolve_agent_token()
        if tok:
            return tok
    except Exception:
        pass
    token = _env("SIGNET_TOKEN", "AGENT_HUB_TOKEN")
    if not token:
        tok_file = _env("SIGNET_TOKEN_FILE", "AGENT_HUB_TOKEN_FILE")
        if tok_file:
            expanded = os.path.expanduser(tok_file)
            if os.path.isfile(expanded):
                with open(expanded, "r", encoding="utf-8") as fh:
                    token = fh.read().strip()
    return token


def _post_signed(hub_url: str, path: str, token: str, payload: dict[str, Any]) -> dict[str, Any]:
    _ensure_lazy("json", "urllib")
    import urllib.request

    _ensure_src_path()
    from agent_signet.host_auth import host_headers

    data = json.dumps(payload, ensure_ascii=True).encode("utf-8")
    timeout = 35 if len(data) > 256_000 else 10
    url = hub_url.rstrip("/") + path

    def _send_once() -> dict[str, Any]:
        req = urllib.request.Request(
            url,
            data=data,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {token}",
                **host_headers(path, data),
            },
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    res = _send_once()
    if (
        isinstance(res, dict)
        and res.get("decision") == "deny"
        and res.get("tier") == "unverified_intent"
    ):
        reason_low = str(res.get("reason") or "").lower()
        # Retry once with a freshly minted timestamp+nonce ONLY for explicit
        # transient skew/timeout rejections (never retry permanent invalid_signature
        # or reused_nonce, and never reuse the previous proof header).
        if "expired_or_skew" in reason_low or "body_read_timeout" in reason_low:
            res = _send_once()
    return res


def _extract_envelope(text: str) -> str:
    from adapters.pretool_hook import _extract_user_envelope  # type: ignore

    return _extract_user_envelope(text)


def _read_codex_session_source(transcript_path: str, session_id: str) -> tuple[str, str]:
    """Return `(thread_source, source)` from line 1 of a Codex rollout file."""
    if not transcript_path:
        return "", ""
    expanded = os.path.expanduser(transcript_path)
    if not os.path.isfile(expanded):
        return "", ""
    _ensure_lazy("json")
    try:
        with open(expanded, "r", encoding="utf-8", errors="replace") as f:
            first = json.loads(f.readline())
        if first.get("type") != "session_meta":
            return "", ""
        meta = first.get("payload") or {}
        if session_id and meta.get("id") != session_id:
            return "", ""
        raw_src = meta.get("source")
        if isinstance(raw_src, dict):
            if "subAgent" in raw_src or "subagent" in raw_src:
                src = "subagent"
            elif "custom" in raw_src:
                src = str(raw_src.get("custom") or "").strip().lower()
            else:
                src = "subagent"
        else:
            src = str(raw_src or "").strip().lower()
        return str(meta.get("thread_source") or "").strip().lower(), src
    except Exception:
        return "", ""


def _read_antigravity_user_context(transcript_path: str) -> tuple[list[str], list[dict[str, Any]]]:
    if not transcript_path:
        return [], []
    expanded = os.path.expanduser(transcript_path)
    if os.path.basename(expanded) == "transcript.jsonl":
        full_sibling = os.path.join(os.path.dirname(expanded), "transcript_full.jsonl")
        if os.path.isfile(full_sibling):
            expanded = full_sibling
    if not os.path.isfile(expanded):
        return [], []
    root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if root_dir not in sys.path:
        sys.path.insert(0, root_dir)
    from adapters.pretool_hook import extract_trusted_context_bundle

    msgs, media_items, _ = extract_trusted_context_bundle(
        expanded, max_messages=60, anchor_first=4, max_images=0, max_audio=3
    )
    return msgs, media_items


def _read_antigravity_user_messages(transcript_path: str) -> list[str]:
    msgs, _ = _read_antigravity_user_context(transcript_path)
    return msgs


def _prewarm_local_guard_audio(guard_url: str, audio_items: list[dict[str, Any]]) -> dict[str, Any]:
    """Send trusted audio blobs/refs to Local Guard `/v1/guard/prewarm-audio` (non-blocking 202)."""
    target = guard_url.rstrip("/")
    if not target or not audio_items:
        return {}
    root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if root_dir not in sys.path:
        sys.path.insert(0, root_dir)
    from adapters.pretool_hook import (
        _load_hook_cache,
        _prepare_audio_payload,
        _record_server_cached_media,
        _save_hook_cache,
    )

    cache = _load_hook_cache()
    inline_aud, aud_refs, cache_dirty = _prepare_audio_payload(audio_items, target, cache)
    if not inline_aud and not aud_refs:
        if cache_dirty:
            _save_hook_cache(cache)
        return {}

    # Skip redundant blocking HTTP POSTs on repeated PreInvocation turns when every audio blob
    # is already cached on this guard instance within the last 120s.
    if not inline_aud and aud_refs:
        srv_info = (cache.get("servers") or {}).get(target)
        if isinstance(srv_info, dict) and str(srv_info.get("instance_id") or "").strip():
            last_prewarm = float(srv_info.get("prewarmed_at") or 0.0)
            if (time.time() - last_prewarm) < 120.0:
                if cache_dirty:
                    _save_hook_cache(cache)
                return {"ok": True, "skipped": "already_prewarmed", "cached_audio_hashes": aud_refs}

    def _send(auds: list[dict[str, str]], arefs: list[str]) -> dict[str, Any]:
        _ensure_lazy("json", "urllib")
        import urllib.request

        body: dict[str, Any] = {}
        if auds:
            body["user_audio"] = auds
        if arefs:
            body["user_audio_refs"] = arefs
        req = urllib.request.Request(
            f"{target}/v1/guard/prewarm-audio",
            data=json.dumps(body, ensure_ascii=True).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=2.5) as resp:
            return json.loads(resp.read().decode("utf-8"))

    try:
        res = _send(inline_aud, aud_refs)
        missing = res.get("missing_audio")
        if isinstance(missing, list) and missing:
            retry_aud, retry_refs, retry_dirty = _prepare_audio_payload(
                audio_items, target, cache, force_hashes={str(h).lower() for h in missing}
            )
            cache_dirty = cache_dirty or retry_dirty
            res = _send(retry_aud, retry_refs)
        if _record_server_cached_media(target, res, cache):
            cache_dirty = True
        srv_info = (cache.get("servers") or {}).get(target)
        if isinstance(res, dict) and res.get("ok") and isinstance(srv_info, dict):
            srv_info["prewarmed_at"] = time.time()
            cache_dirty = True
    except Exception:
        res = {}
    if cache_dirty:
        _save_hook_cache(cache)
    return res


def process_event(
    payload: dict[str, Any],
    *,
    hub_url: str,
    token: str,
    guard_url: str = "",
    has_host_key: bool = True,
) -> dict[str, Any]:
    """Handle one Codex or Antigravity lifecycle event. Returns status dict."""
    event = str(payload.get("hookEventName") or payload.get("hook_event_name") or payload.get("event") or "").strip()
    harness = _env("SIGNET_HARNESS", "AGENT_HUB_HARNESS").lower()
    if not harness:
        harness = "antigravity" if ("hookEventName" in payload or "conversationId" in payload) else "codex"

    session_id = str(payload.get("conversationId") or payload.get("conversation_id") or payload.get("session_id") or "").strip()
    turn_id = str(payload.get("turn_id") or payload.get("turnId") or "").strip()
    transcript_path = str(payload.get("transcriptPath") or payload.get("transcript_path") or "").strip()
    effective_guard_url = (guard_url or _env("SIGNET_GUARD_URL")).rstrip("/")

    if not session_id:
        return {"skipped": "missing_session_id"}

    if event in ("Stop", "TurnEnd", "turn_end"):
        if not has_host_key or not token:
            return {"skipped": "no_hub_signer"}
        return _post_signed(hub_url, "/v1/intent/close-turn", token, {"session_id": session_id, "turn_id": turn_id})

    root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if root_dir not in sys.path:
        sys.path.insert(0, root_dir)
    from adapters.pretool_hook import (
        _extract_audio_positions,
        _extract_structured_content_media,
        _extract_t3_audio_attachments,
        _extract_user_envelope,
        _is_audio_mime,
        _is_synthetic_delegated_wakeup,
        _is_t3_agent_sender_message,
        _load_hook_cache,
        _prepare_audio_payload,
        _record_server_cached_media,
        _save_hook_cache,
    )

    def _post_intent_append_with_audio_retry(
        base_body: dict[str, Any],
        audio_items: list[dict[str, Any]],
        *,
        include_positions: bool = True,
    ) -> dict[str, Any]:
        hub_target = hub_url.rstrip("/")
        hub_cache = _load_hook_cache() if audio_items else {}
        hub_cache_dirty = False
        inline_aud: list[dict[str, str]] = []
        aud_refs: list[str] = []
        aud_positions: dict[str, int] = {}
        if audio_items:
            inline_aud, aud_refs, hub_cache_dirty = _prepare_audio_payload(audio_items, hub_target, hub_cache)
            if include_positions:
                aud_positions = _extract_audio_positions(audio_items, hub_cache)

        def _build_body(auds: list[dict[str, str]], arefs: list[str]) -> dict[str, Any]:
            req_body = dict(base_body)
            if auds:
                req_body["user_audio"] = auds
            if arefs:
                req_body["user_audio_refs"] = arefs
            if include_positions and aud_positions and (auds or arefs):
                req_body["user_audio_positions"] = aud_positions
            return req_body

        res = _post_signed(hub_url, "/v1/intent/append", token, _build_body(inline_aud, aud_refs))
        missing = res.get("missing_audio") if isinstance(res, dict) else None
        if audio_items and isinstance(missing, list) and missing:
            retry_aud, retry_refs, retry_dirty = _prepare_audio_payload(
                audio_items,
                hub_target,
                hub_cache,
                force_hashes={str(h).strip().lower() for h in missing if str(h or "").strip()},
            )
            hub_cache_dirty = hub_cache_dirty or retry_dirty
            res = _post_signed(hub_url, "/v1/intent/append", token, _build_body(retry_aud, retry_refs))
        if audio_items and isinstance(res, dict) and _record_server_cached_media(hub_target, res, hub_cache):
            hub_cache_dirty = True
        if hub_cache_dirty:
            _save_hook_cache(hub_cache)
        return res

    # Antigravity PreInvocation
    if harness == "antigravity" or event == "PreInvocation":
        root_id = str(
            payload.get("rootConversationId")
            or payload.get("parentConversationId")
            or os.environ.get("ANTIGRAVITY_ROOT_CONVERSATION_ID")
            or ""
        ).strip()
        if root_id and root_id != session_id:
            if not has_host_key or not token:
                return {"skipped": "subagent_no_hub_signer"}
            return _post_signed(
                hub_url,
                "/v1/intent/link-subagent",
                token,
                {"session_id": session_id, "root_session_id": root_id, "harness": "antigravity"},
            )

        msgs, media_items = _read_antigravity_user_context(transcript_path)
        raw_last = str(payload.get("lastUserInput") or "").strip()
        cleaned_last = _extract_user_envelope(raw_last) if raw_last else ""
        is_t3_agent_turn = _is_t3_agent_sender_message(cleaned_last)

        if is_t3_agent_turn or (not msgs and not media_items):
            _ensure_src_path()
            from agent_signet.t3_lineage import resolve_t3_delegated_parent

            delegated_parent = resolve_t3_delegated_parent(driver="antigravity", native_session_id=session_id)
            if delegated_parent is not None:
                if (
                    delegated_parent.root_driver == "antigravity"
                    and delegated_parent.root_native_id != session_id
                    and has_host_key
                    and token
                ):
                    return _post_signed(
                        hub_url,
                        "/v1/intent/link-subagent",
                        token,
                        {
                            "session_id": session_id,
                            "root_session_id": delegated_parent.root_native_id,
                            "harness": "antigravity",
                        },
                    )
                return {"skipped": "t3_delegated_subagent", "root_driver": delegated_parent.root_driver}

        if cleaned_last and not _is_synthetic_delegated_wakeup(cleaned_last) and not is_t3_agent_turn:
            if not msgs or msgs[-1] != cleaned_last:
                msgs.append(cleaned_last)
            if not any(_is_audio_mime(m.get("mime_type") or m.get("mimeType") or "") for m in media_items):
                last_idx = len(msgs) - 1
                media_items.extend({**ta, "message_index": last_idx} for ta in _extract_t3_audio_attachments(cleaned_last))

        audio_items = [m for m in media_items if isinstance(m, dict) and _is_audio_mime(m.get("mime_type") or m.get("mimeType") or "")]
        prewarm_res: dict[str, Any] = {}
        if audio_items and effective_guard_url:
            prewarm_res = _prewarm_local_guard_audio(effective_guard_url, audio_items)

        if not has_host_key or not token:
            return {"prewarm": prewarm_res} if prewarm_res else {"skipped": "no_hub_signer"}
        if not msgs and not audio_items:
            return {"skipped": "no_user_messages"}

        # Append monotonically; Hub deduplicates identical trailing entries on repeated invocations.
        inv_num = payload.get("invocationNum")
        effective_turn = turn_id or f"inv-{max(len(msgs), 1)}"
        base_body: dict[str, Any] = {
            "session_id": session_id,
            "turn_id": effective_turn,
            "prompts": msgs,
            "source": "user_explicit",
            "harness": "antigravity",
            "invocation_num": inv_num,
        }
        return _post_intent_append_with_audio_retry(base_body, audio_items, include_positions=True)

    # Codex UserPromptSubmit
    if event == "UserPromptSubmit" or harness == "codex":
        thread_source, sess_source = _read_codex_session_source(transcript_path, session_id)
        allow_exec = os.environ.get("SIGNET_ALLOW_CODEX_EXEC", "").strip() == "1"
        if thread_source and thread_source != "user":
            return {"rejected": f"non_user_thread_source:{thread_source}"}
        if sess_source.startswith("subagent") or (sess_source == "exec" and not allow_exec):
            return {"rejected": f"non_human_source:{sess_source}"}

        raw_prompt = str(payload.get("prompt") or payload.get("user_prompt") or payload.get("input") or "").strip()
        if _is_t3_agent_sender_message(_extract_user_envelope(raw_prompt)):
            return {"rejected": "t3_delegated_agent_prompt"}
        audio_items: list[dict[str, Any]] = []
        for field_name in ("media", "attachments", "content"):
            raw_field = payload.get(field_name)
            if isinstance(raw_field, list):
                _, c_auds = _extract_structured_content_media(raw_field)
                for aud in c_auds:
                    audio_items.append({**aud, "message_index": 0})
                for m in raw_field:
                    if isinstance(m, dict) and _is_audio_mime(m.get("mime_type") or m.get("mimeType") or ""):
                        if m.get("data") or m.get("uri") or m.get("path"):
                            audio_items.append({**m, "message_index": 0})
        if not audio_items and raw_prompt:
            audio_items = [{**ta, "message_index": 0} for ta in _extract_t3_audio_attachments(raw_prompt)]
        prewarm_res = _prewarm_local_guard_audio(effective_guard_url, audio_items) if (audio_items and effective_guard_url) else {}

        if not has_host_key or not token:
            return {"prewarm": prewarm_res} if prewarm_res else {"skipped": "no_hub_signer"}
        if not raw_prompt and not audio_items:
            return {"skipped": "empty_prompt"}

        base_body = {
            "session_id": session_id,
            "turn_id": turn_id,
            "text": raw_prompt,
            "source": sess_source or "cli",
            "harness": "codex",
        }
        return _post_intent_append_with_audio_retry(base_body, audio_items, include_positions=True)

    return {"skipped": f"unhandled_event:{event}"}


def _apply_cli_overrides(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    if not args:
        return
    flag_map = {
        "--hub-url": "SIGNET_URL",
        "--guard-url": "SIGNET_GUARD_URL",
        "--keychain": "SIGNET_TOKEN_KEYCHAIN",
        "--token-file": "SIGNET_TOKEN_FILE",
        "--host-key-file": "SIGNET_HOST_KEY_FILE",
    }
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in flag_map and i + 1 < len(args):
            if args[i + 1]:
                os.environ[flag_map[tok]] = args[i + 1]
            i += 2
            continue
        if "=" in tok:
            k, v = tok.split("=", 1)
            if k in flag_map and v:
                os.environ[flag_map[k]] = v
        i += 1


def main(argv: list[str] | None = None) -> int:
    _apply_cli_overrides(argv)
    if os.environ.get("SIGNET_DISABLED") == "1" or os.environ.get("SIGNET_JUDGE_ACTIVE") == "1":
        print("{}")
        return 0
    guard_url = _env("SIGNET_GUARD_URL")
    has_signer_hint = bool(
        (os.environ.get("SIGNET_HOST_KEY_FILE") or "").strip()
        or (os.environ.get("CREDENTIALS_DIRECTORY") or "").strip()
    )
    if not has_signer_hint and not guard_url:
        print("{}")
        return 0
    if has_signer_hint:
        _ensure_src_path()
        from agent_signet.host_auth import has_host_key as _has_host_key

        has_host_key = _has_host_key()
    else:
        has_host_key = False
    if not has_host_key and not guard_url:
        print("{}")
        return 0

    _ensure_lazy("json")
    raw = sys.stdin.read().strip()
    if not raw:
        print("{}")
        return 0
    try:
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            print("{}")
            return 0
    except Exception:
        print("{}")
        return 0

    # Fast skip unhandled events BEFORE resolving OS Keychain token (avoids spawning /usr/bin/security)
    ev_name = str(payload.get("hook_event_name") or payload.get("event") or payload.get("hookEventName") or "").strip()
    if ev_name and ev_name not in ("PreInvocation", "UserPromptSubmit", "Stop", "PostInvocation", "TurnEnd", "turn_end"):
        print("{}")
        return 0

    token = _resolve_hub_token() if has_host_key else ""
    if not token and not guard_url:
        print("{}")
        return 0
    hub_url = _env("SIGNET_URL", "AGENT_HUB_URL", "http://127.0.0.1:8787")
    try:
        process_event(payload, hub_url=hub_url, token=token, guard_url=guard_url, has_host_key=has_host_key)
    except Exception:
        # Observer hooks must never crash or corrupt the harness turn; Hub enforces fail-closed at write time.
        pass
    print("{}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
