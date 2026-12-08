"""SQLite persistence for accounts (encrypted), upstreams, agents, escalations, settings, and audit logs."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from .crypto import SecretBox, generate_agent_token, hash_token
from .policy import make_upstream_id, split_upstream_id


SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    label TEXT NOT NULL,
    auth_type TEXT NOT NULL, -- "oauth2" | "bearer" | "api_key" | "env"
    encrypted_secrets TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS upstreams (
    id TEXT PRIMARY KEY, -- canonical "<integration>/<instance>", e.g. "google-gmail/personal"
    integration_id TEXT NOT NULL,
    instance_id TEXT NOT NULL,
    transport TEXT NOT NULL, -- "stdio" | "http" | "builtin_demo"
    config_json TEXT NOT NULL,
    account_id TEXT,
    description TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    FOREIGN KEY (account_id) REFERENCES accounts(id)
);

CREATE TABLE IF NOT EXISTS agents (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    token_hash TEXT NOT NULL UNIQUE,
    grants_json TEXT NOT NULL DEFAULT '[]',
    escalation_mode TEXT NOT NULL DEFAULT 'conversational_deny', -- "conversational_deny" | "harness_ask" | "hub_hold"
    enforce_lease INTEGER NOT NULL DEFAULT 1,
    active INTEGER NOT NULL DEFAULT 1,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS escalations (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    tool_uri TEXT NOT NULL,
    tool_args_json TEXT NOT NULL,
    user_summary TEXT NOT NULL DEFAULT '',
    judge_reason TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    resolution_note TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    resolved_at REAL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    agent_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    tool_uri TEXT NOT NULL,
    decision TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    tier TEXT NOT NULL DEFAULT '',
    latency_ms INTEGER NOT NULL DEFAULT 0,
    args_preview TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS tool_schema_cache (
    upstream_id TEXT PRIMARY KEY,
    tools_json TEXT NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS purchase_mandates (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    mandate_sha256 TEXT NOT NULL,
    mandate_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending', -- "pending" | "approved" | "declined" | "expired" | "consumed"
    grounded_url TEXT NOT NULL DEFAULT '',
    grounded_origin TEXT NOT NULL DEFAULT '',
    capture_sha256 TEXT NOT NULL,
    action_tool TEXT NOT NULL,
    action_args_json TEXT NOT NULL,
    auth_method TEXT NOT NULL DEFAULT '',
    device_id TEXT NOT NULL DEFAULT '',
    approver_key_sha256 TEXT NOT NULL DEFAULT '',
    signature_b64 TEXT NOT NULL DEFAULT '',
    public_key_b64 TEXT NOT NULL DEFAULT '',
    resolution_note TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    viewed_at REAL,
    review_ttl_seconds INTEGER NOT NULL DEFAULT 90,
    resolved_at REAL,
    consumed_at REAL
);

CREATE INDEX IF NOT EXISTS idx_audit_log_ts ON audit_log(ts DESC);
CREATE INDEX IF NOT EXISTS idx_escalations_status_created ON escalations(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_purchase_mandates_status_created ON purchase_mandates(status, created_at DESC);
"""


class SignetStore:
    """Thread-safe SQLite store with encrypted secret vault and runtime settings."""

    def __init__(self, db_path: Path, secret_box: SecretBox) -> None:
        self._db_path = db_path
        self._box = secret_box
        self._lock = threading.Lock()
        self._agent_auth_cache: dict[str, dict[str, Any]] = {}
        self._upstream_cache: dict[str, dict[str, Any]] | None = None
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA busy_timeout=5000")
            self._conn.execute("PRAGMA temp_store=MEMORY")
            self._conn.executescript(SCHEMA)
            self._migrate_purchase_mandates_locked()
            self._conn.commit()
        try:
            db_path.chmod(0o600)
        except OSError:
            pass

    def _migrate_purchase_mandates_locked(self) -> None:
        cols = {row["name"] for row in self._conn.execute("PRAGMA table_info(purchase_mandates)").fetchall()}
        if "viewed_at" not in cols:
            self._conn.execute("ALTER TABLE purchase_mandates ADD COLUMN viewed_at REAL")
        if "review_ttl_seconds" not in cols:
            self._conn.execute("ALTER TABLE purchase_mandates ADD COLUMN review_ttl_seconds INTEGER NOT NULL DEFAULT 90")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # --- Settings (runtime judge config, etc.) ---

    def set_setting(self, key: str, value: Any) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO settings (key, value_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at
                """,
                (key, json.dumps(value), time.time()),
            )
            self._conn.commit()

    def get_setting(self, key: str, default: Any = None) -> Any:
        with self._lock:
            row = self._conn.execute("SELECT value_json FROM settings WHERE key = ?", (key,)).fetchone()
        if row is None:
            return default
        return json.loads(row["value_json"])

    # --- Accounts (Encrypted Vault) ---

    def upsert_account(
        self,
        account_id: str,
        provider: str,
        label: str,
        auth_type: str,
        secrets_dict: dict[str, Any],
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = time.time()
        enc = self._box.encrypt_json(secrets_dict)
        meta_json = json.dumps(metadata or {})
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO accounts (id, provider, label, auth_type, encrypted_secrets, metadata_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    provider=excluded.provider,
                    label=excluded.label,
                    auth_type=excluded.auth_type,
                    encrypted_secrets=excluded.encrypted_secrets,
                    metadata_json=excluded.metadata_json,
                    updated_at=excluded.updated_at
                """,
                (account_id, provider, label, auth_type, enc, meta_json, now, now),
            )
            self._conn.commit()
        return self.get_account(account_id, include_secrets=False)  # type: ignore

    def get_account(self, account_id: str, include_secrets: bool = False) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
        if row is None:
            return None
        res = {
            "id": row["id"],
            "provider": row["provider"],
            "label": row["label"],
            "auth_type": row["auth_type"],
            "metadata": json.loads(row["metadata_json"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
        if include_secrets:
            res["secrets"] = self._box.decrypt_json(row["encrypted_secrets"])
        return res

    def list_accounts(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, provider, label, auth_type, metadata_json, created_at, updated_at FROM accounts ORDER BY id"
            ).fetchall()
        return [
            {
                "id": r["id"],
                "provider": r["provider"],
                "label": r["label"],
                "auth_type": r["auth_type"],
                "metadata": json.loads(r["metadata_json"]),
                "created_at": r["created_at"],
                "updated_at": r["updated_at"],
            }
            for r in rows
        ]

    # --- Upstreams (integration/instance) ---

    def upsert_upstream(
        self,
        integration_id: str,
        instance_id: str = "default",
        transport: str = "http",
        config: dict[str, Any] | None = None,
        account_id: str | None = None,
        description: str = "",
    ) -> dict[str, Any]:
        if "/" in integration_id and instance_id == "default":
            integration_id, instance_id = split_upstream_id(integration_id)
        uid = make_upstream_id(integration_id, instance_id)
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO upstreams (id, integration_id, instance_id, transport, config_json, account_id, description, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    integration_id=excluded.integration_id,
                    instance_id=excluded.instance_id,
                    transport=excluded.transport,
                    config_json=excluded.config_json,
                    account_id=excluded.account_id,
                    description=excluded.description,
                    updated_at=excluded.updated_at
                """,
                (uid, integration_id, instance_id, transport, json.dumps(config or {}), account_id, description, now, now),
            )
            self._conn.execute("DELETE FROM tool_schema_cache WHERE upstream_id = ?", (uid,))
            self._conn.commit()
            self._upstream_cache = None
        return self.get_upstream(uid)  # type: ignore

    def _load_upstreams_locked(self) -> dict[str, dict[str, Any]]:
        if self._upstream_cache is None:
            rows = self._conn.execute("SELECT * FROM upstreams ORDER BY id").fetchall()
            self._upstream_cache = {r["id"]: self._row_to_upstream(r) for r in rows}
        return self._upstream_cache

    def get_upstream(self, upstream_id: str) -> dict[str, Any] | None:
        if "/" not in upstream_id:
            upstream_id = make_upstream_id(upstream_id, "default")
        with self._lock:
            cached = self._load_upstreams_locked().get(upstream_id)
        return dict(cached) if cached is not None else None

    def list_upstreams(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(v) for v in self._load_upstreams_locked().values()]

    # --- Persistent Downstream Tool Schema Cache ---

    def get_cached_tools(self, upstream_id: str, max_age_seconds: float = 3600.0) -> list[dict[str, Any]] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT tools_json, updated_at FROM tool_schema_cache WHERE upstream_id = ?",
                (upstream_id,),
            ).fetchone()
        if row is None:
            return None
        if max_age_seconds > 0 and (time.time() - float(row["updated_at"])) > max_age_seconds:
            return None
        try:
            parsed = json.loads(row["tools_json"])
            return parsed if isinstance(parsed, list) else None
        except Exception:
            return None

    def set_cached_tools(self, upstream_id: str, tools: list[dict[str, Any]]) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO tool_schema_cache (upstream_id, tools_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(upstream_id) DO UPDATE SET
                    tools_json=excluded.tools_json,
                    updated_at=excluded.updated_at
                """,
                (upstream_id, json.dumps(tools, ensure_ascii=True), time.time()),
            )
            self._conn.commit()

    def invalidate_cached_tools(self, upstream_id: str | None = None) -> None:
        with self._lock:
            if upstream_id:
                self._conn.execute("DELETE FROM tool_schema_cache WHERE upstream_id = ?", (upstream_id,))
            else:
                self._conn.execute("DELETE FROM tool_schema_cache")
            self._conn.commit()

    @staticmethod
    def _row_to_upstream(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "integration_id": row["integration_id"],
            "instance_id": row["instance_id"],
            "transport": row["transport"],
            "config": json.loads(row["config_json"]),
            "account_id": row["account_id"],
            "description": row["description"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    # --- Agents & Grants ---

    def create_agent(
        self,
        agent_id: str,
        name: str,
        grants: list[dict[str, Any]],
        description: str = "",
        escalation_mode: str = "conversational_deny",
        enforce_lease: bool = True,
        explicit_token: str | None = None,
    ) -> tuple[dict[str, Any], str]:
        now = time.time()
        token = explicit_token or generate_agent_token()
        t_hash = hash_token(token)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO agents (id, name, description, token_hash, grants_json, escalation_mode, enforce_lease, active, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name=excluded.name,
                    description=excluded.description,
                    token_hash=excluded.token_hash,
                    grants_json=excluded.grants_json,
                    escalation_mode=excluded.escalation_mode,
                    enforce_lease=excluded.enforce_lease,
                    active=1,
                    updated_at=excluded.updated_at
                """,
                (agent_id, name, description, t_hash, json.dumps(grants), escalation_mode, int(enforce_lease), now, now),
            )
            self._conn.commit()
            self._agent_auth_cache.clear()
        return self.get_agent(agent_id), token  # type: ignore

    def update_agent_grants(self, agent_id: str, grants: list[dict[str, Any]]) -> dict[str, Any] | None:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE agents SET grants_json = ?, updated_at = ? WHERE id = ?",
                (json.dumps(grants), time.time(), agent_id),
            )
            self._conn.commit()
            self._agent_auth_cache.clear()
            if cur.rowcount == 0:
                return None
        return self.get_agent(agent_id)

    def revoke_agent(self, agent_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("UPDATE agents SET active = 0, updated_at = ? WHERE id = ?", (time.time(), agent_id))
            self._conn.commit()
            self._agent_auth_cache.clear()
            return cur.rowcount > 0

    def rotate_agent_token(self, agent_id: str, explicit_token: str | None = None) -> tuple[dict[str, Any], str] | None:
        token = explicit_token or generate_agent_token()
        t_hash = hash_token(token)
        with self._lock:
            cur = self._conn.execute(
                "UPDATE agents SET token_hash = ?, active = 1, updated_at = ? WHERE id = ?",
                (t_hash, time.time(), agent_id),
            )
            self._conn.commit()
            self._agent_auth_cache.clear()
            if cur.rowcount == 0:
                return None
        agent = self.get_agent(agent_id)
        if agent is None:
            return None
        return agent, token

    def get_agent(self, agent_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM agents WHERE id = ?", (agent_id,)).fetchone()
        return self._row_to_agent(row) if row else None

    def authenticate_agent(self, raw_token: str) -> dict[str, Any] | None:
        if not raw_token:
            return None
        t_hash = hash_token(raw_token)
        with self._lock:
            cached = self._agent_auth_cache.get(t_hash)
            if cached is not None:
                return dict(cached)
            row = self._conn.execute("SELECT * FROM agents WHERE token_hash = ? AND active = 1", (t_hash,)).fetchone()
            if row is None:
                return None
            agent = self._row_to_agent(row)
            self._agent_auth_cache[t_hash] = agent
            return dict(agent)

    def list_agents(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM agents ORDER BY id").fetchall()
        return [self._row_to_agent(r) for r in rows]

    @staticmethod
    def _row_to_agent(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "name": row["name"],
            "description": row["description"],
            "grants": json.loads(row["grants_json"]),
            "escalation_mode": row["escalation_mode"],
            "enforce_lease": bool(row["enforce_lease"]),
            "active": bool(row["active"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    # --- Escalations ---

    def create_escalation(
        self,
        agent_id: str,
        tool_uri: str,
        tool_args: dict[str, Any],
        user_summary: str,
        judge_reason: str,
    ) -> dict[str, Any]:
        esc_id = "esc_" + uuid.uuid4().hex[:12]
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO escalations (id, agent_id, tool_uri, tool_args_json, user_summary, judge_reason, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)
                """,
                (esc_id, agent_id, tool_uri, json.dumps(tool_args), user_summary, judge_reason, now),
            )
            self._conn.commit()
        return self.get_escalation(esc_id)  # type: ignore

    def get_escalation(self, esc_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM escalations WHERE id = ?", (esc_id,)).fetchone()
        return self._row_to_escalation(row) if row else None

    def resolve_escalation(self, esc_id: str, status: str, note: str = "") -> dict[str, Any] | None:
        if status not in ("approved", "denied", "expired"):
            raise ValueError(f"Invalid resolution status: {status}")
        now = time.time()
        with self._lock:
            cur = self._conn.execute(
                "UPDATE escalations SET status = ?, resolution_note = ?, resolved_at = ? WHERE id = ? AND status = 'pending'",
                (status, note, now, esc_id),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return None
        return self.get_escalation(esc_id)

    def list_escalations(self, status: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            if status:
                rows = self._conn.execute(
                    "SELECT * FROM escalations WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM escalations ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [self._row_to_escalation(r) for r in rows]

    @staticmethod
    def _row_to_escalation(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "agent_id": row["agent_id"],
            "tool_uri": row["tool_uri"],
            "tool_args": json.loads(row["tool_args_json"]),
            "user_summary": row["user_summary"],
            "judge_reason": row["judge_reason"],
            "status": row["status"],
            "resolution_note": row["resolution_note"],
            "created_at": row["created_at"],
            "resolved_at": row["resolved_at"],
        }

    # --- Audit Log ---

    def record_audit(
        self,
        agent_id: str,
        event_type: str,
        tool_uri: str,
        decision: str,
        reason: str = "",
        tier: str = "",
        latency_ms: int = 0,
        tool_args: dict[str, Any] | None = None,
    ) -> None:
        preview = ""
        if tool_args is not None:
            raw = json.dumps(tool_args, ensure_ascii=True)
            preview = raw[:240] + ("..." if len(raw) > 240 else "")
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO audit_log (ts, agent_id, event_type, tool_uri, decision, reason, tier, latency_ms, args_preview)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (time.time(), agent_id, event_type, tool_uri, decision, reason, tier, latency_ms, preview),
            )
            self._conn.commit()

    def list_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    # --- Purchase Cart Mandates ---

    def create_purchase_mandate(self, mandate: dict[str, Any], mandate_sha256: str) -> dict[str, Any]:
        mandate_id = str(mandate["mandate_id"])
        action = mandate["action"]
        review_ttl = int(mandate.get("review_ttl_seconds") or 90)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO purchase_mandates (
                    id, agent_id, mandate_sha256, mandate_json, status,
                    grounded_url, grounded_origin, capture_sha256,
                    action_tool, action_args_json, created_at, expires_at, review_ttl_seconds
                )
                VALUES (?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    mandate_id,
                    str(mandate["agent_id"]),
                    mandate_sha256,
                    json.dumps(mandate, sort_keys=True, separators=(",", ":"), ensure_ascii=True),
                    str(mandate.get("grounded_url") or ""),
                    str(mandate.get("grounded_origin") or ""),
                    str(mandate["capture_sha256"]),
                    str(action["tool_name"]),
                    json.dumps(action["tool_args"], sort_keys=True, separators=(",", ":"), ensure_ascii=True),
                    float(mandate["created_at"]),
                    float(mandate["expires_at"]),
                    review_ttl,
                ),
            )
            self._conn.commit()
        return self.get_purchase_mandate(mandate_id)  # type: ignore[return-value]

    def mark_purchase_mandate_viewed(self, mandate_id: str) -> dict[str, Any] | None:
        now = time.time()
        with self._lock:
            row = self._conn.execute(
                "SELECT expires_at, viewed_at, review_ttl_seconds, status FROM purchase_mandates WHERE id = ?",
                (mandate_id,),
            ).fetchone()
            if row is None or row["status"] != "pending":
                return self.get_purchase_mandate(mandate_id)
            if row["viewed_at"] is None:
                review_ttl = int(row["review_ttl_seconds"] or 90)
                new_expires = min(float(row["expires_at"]), now + review_ttl)
                self._conn.execute(
                    """
                    UPDATE purchase_mandates
                    SET viewed_at = ?, expires_at = ?
                    WHERE id = ? AND status = 'pending' AND viewed_at IS NULL
                    """,
                    (now, new_expires, mandate_id),
                )
                self._conn.commit()
        return self.get_purchase_mandate(mandate_id)

    def get_purchase_mandate(self, mandate_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM purchase_mandates WHERE id = ?", (mandate_id,)).fetchone()
        return self._row_to_purchase_mandate(row) if row else None

    def resolve_purchase_mandate(
        self,
        mandate_id: str,
        *,
        status: str,
        auth_method: str = "",
        device_id: str = "",
        approver_key_sha256: str = "",
        signature_b64: str = "",
        public_key_b64: str = "",
        note: str = "",
        execution_ttl_seconds: float | None = None,
    ) -> dict[str, Any] | None:
        now = time.time()
        with self._lock:
            if status == "approved" and execution_ttl_seconds is not None and execution_ttl_seconds > 0:
                min_expires = now + float(execution_ttl_seconds)
                cur = self._conn.execute(
                    """
                    UPDATE purchase_mandates
                    SET status = ?, auth_method = ?, device_id = ?, approver_key_sha256 = ?,
                        signature_b64 = ?, public_key_b64 = ?, resolution_note = ?, resolved_at = ?,
                        expires_at = CASE WHEN expires_at < ? THEN ? ELSE expires_at END
                    WHERE id = ? AND status = 'pending'
                    """,
                    (
                        status,
                        auth_method,
                        device_id,
                        approver_key_sha256,
                        signature_b64,
                        public_key_b64,
                        note,
                        now,
                        min_expires,
                        min_expires,
                        mandate_id,
                    ),
                )
            else:
                cur = self._conn.execute(
                    """
                    UPDATE purchase_mandates
                    SET status = ?, auth_method = ?, device_id = ?, approver_key_sha256 = ?,
                        signature_b64 = ?, public_key_b64 = ?, resolution_note = ?, resolved_at = ?
                    WHERE id = ? AND status = 'pending'
                    """,
                    (
                        status,
                        auth_method,
                        device_id,
                        approver_key_sha256,
                        signature_b64,
                        public_key_b64,
                        note,
                        now,
                        mandate_id,
                    ),
                )
            self._conn.commit()
            if cur.rowcount == 0:
                return None
        return self.get_purchase_mandate(mandate_id)

    def expire_purchase_mandate(self, mandate_id: str) -> dict[str, Any] | None:
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE purchase_mandates
                SET status = 'expired', resolution_note = 'Mandate expired before approval.', resolved_at = ?
                WHERE id = ? AND status = 'pending'
                """,
                (time.time(), mandate_id),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return None
        return self.get_purchase_mandate(mandate_id)

    def consume_purchase_mandate(self, mandate_id: str) -> dict[str, Any] | None:
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE purchase_mandates
                SET status = 'consumed', consumed_at = ?
                WHERE id = ? AND status = 'approved'
                """,
                (time.time(), mandate_id),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return None
        return self.get_purchase_mandate(mandate_id)

    def list_purchase_mandates(self, status: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            if status:
                rows = self._conn.execute(
                    "SELECT * FROM purchase_mandates WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM purchase_mandates ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [self._row_to_purchase_mandate(r) for r in rows]

    @staticmethod
    def _row_to_purchase_mandate(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "agent_id": row["agent_id"],
            "mandate_sha256": row["mandate_sha256"],
            "mandate": json.loads(row["mandate_json"]),
            "status": row["status"],
            "grounded_url": row["grounded_url"],
            "grounded_origin": row["grounded_origin"],
            "capture_sha256": row["capture_sha256"],
            "action_tool": row["action_tool"],
            "action_args": json.loads(row["action_args_json"]),
            "auth_method": row["auth_method"],
            "device_id": row["device_id"],
            "approver_key_sha256": row["approver_key_sha256"],
            "signature_b64": row["signature_b64"],
            "public_key_b64": row["public_key_b64"],
            "resolution_note": row["resolution_note"],
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
            "viewed_at": row["viewed_at"],
            "review_ttl_seconds": row["review_ttl_seconds"],
            "resolved_at": row["resolved_at"],
            "consumed_at": row["consumed_at"],
        }
