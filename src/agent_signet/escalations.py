"""Async human escalation coordinator (long-poll hold + webhook notifications)."""

from __future__ import annotations

import json
import os
import threading
import urllib.request
from typing import Any

from .storage import SignetStore


class EscalationManager:
    """Holds flagged /v1/evaluate calls until a human taps Approve/Deny in Web UI, CLI, or API."""

    def __init__(self, store: SignetStore, webhook_url: str | None = None) -> None:
        self._store = store
        self._webhook_url = (webhook_url or os.environ.get("SIGNET_ESCALATION_WEBHOOK", "")).strip()
        self._lock = threading.Lock()
        self._waiters: dict[str, threading.Event] = {}

    def create_and_wait(
        self,
        agent_id: str,
        tool_uri: str,
        tool_args: dict[str, Any],
        user_summary: str,
        judge_reason: str,
        timeout_seconds: float = 180.0,
    ) -> dict[str, Any]:
        esc = self._store.create_escalation(
            agent_id=agent_id,
            tool_uri=tool_uri,
            tool_args=tool_args,
            user_summary=user_summary,
            judge_reason=judge_reason,
        )
        esc_id = esc["id"]
        evt = threading.Event()
        with self._lock:
            self._waiters[esc_id] = evt

        try:
            # Re-check store AFTER registering the waiter so any resolution committed
            # between create_escalation() and waiter registration never loses a wakeup.
            current = self._store.get_escalation(esc_id)
            if current and current["status"] != "pending":
                return current

            self._notify_webhook(esc)
            evt.wait(timeout=timeout_seconds)
            latest = self._store.get_escalation(esc_id)
            if latest and latest["status"] == "pending":
                expired = self._store.resolve_escalation(esc_id, "expired", "Timed out waiting for human approval.")
                if expired is not None:
                    latest = expired
                else:
                    latest = self._store.get_escalation(esc_id) or latest
            return latest or esc
        finally:
            with self._lock:
                self._waiters.pop(esc_id, None)

    def resolve(self, esc_id: str, approve: bool, note: str = "") -> dict[str, Any] | None:
        status = "approved" if approve else "denied"
        resolved = self._store.resolve_escalation(esc_id, status, note)
        with self._lock:
            evt = self._waiters.get(esc_id)
            if evt is not None:
                evt.set()
        return resolved

    def _notify_webhook(self, esc: dict[str, Any]) -> None:
        if not self._webhook_url:
            return
        payload = {
            "event": "agent_signet.escalation",
            "escalation_id": esc["id"],
            "agent_id": esc["agent_id"],
            "tool_uri": esc["tool_uri"],
            "tool_args": esc["tool_args"],
            "judge_reason": esc["judge_reason"],
            "text": (
                f"[Agent Signet] Approval needed for {esc['agent_id']} -> {esc['tool_uri']}: "
                f"{esc['judge_reason']} (id={esc['id']})"
            ),
        }

        def _send() -> None:
            try:
                req = urllib.request.Request(
                    self._webhook_url,
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5):
                    pass
            except Exception:
                pass

        threading.Thread(target=_send, daemon=True).start()
