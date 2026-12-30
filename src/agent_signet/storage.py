"""SQLite persistence for accounts (encrypted), upstreams, agents, escalations, settings, and audit logs."""

from __future__ import annotations

import json
import re
import secrets
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from .crypto import SecretBox, generate_agent_token, hash_token
from .policy import make_upstream_id, split_upstream_id, validate_grants

PEER_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
VALID_PEER_TRANSPORTS = frozenset({"none", "http", "peer_rpc", "stdio"})
_MISSING_SETTING = object()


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
    assurance_tier TEXT NOT NULL DEFAULT 'isolated', -- "unverified" | "standard" | "isolated"
    enforce_lease INTEGER NOT NULL DEFAULT 1,
    active INTEGER NOT NULL DEFAULT 1,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS touchid_keys (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    pubkey_hex TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS owner_touchid_keys (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL DEFAULT '',
    pubkey_hex TEXT NOT NULL,
    credential_id TEXT NOT NULL DEFAULT '',
    key_type TEXT NOT NULL DEFAULT 'touchid_cli',
    active INTEGER NOT NULL DEFAULT 1,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS cron_mandates (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    instruction TEXT NOT NULL,
    allowed_tools_json TEXT NOT NULL,
    max_writes_per_run INTEGER NOT NULL DEFAULT 25,
    expires_at INTEGER,
    enabled INTEGER NOT NULL DEFAULT 1,
    seal_sig_hex TEXT NOT NULL DEFAULT '',
    seal_nonce TEXT NOT NULL DEFAULT '',
    seal_key_id TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    UNIQUE(agent_id, job_id)
);

CREATE INDEX IF NOT EXISTS idx_cron_mandates_agent ON cron_mandates(agent_id);

CREATE TABLE IF NOT EXISTS host_nonces (
    nonce TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS host_key_claims (
    code_hash TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    expires_at REAL NOT NULL,
    created_at REAL NOT NULL,
    consumed_at REAL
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

CREATE TABLE IF NOT EXISTS peers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    traits_json TEXT NOT NULL DEFAULT '[]',
    host_os TEXT NOT NULL DEFAULT '',
    harness TEXT NOT NULL DEFAULT '',
    transport TEXT NOT NULL DEFAULT 'none', -- "none" | "http" | "peer_rpc" | "stdio"
    endpoint_url TEXT NOT NULL DEFAULT '',
    health_url TEXT NOT NULL DEFAULT '',
    account_id TEXT,
    config_json TEXT NOT NULL DEFAULT '{}',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    owner_agent_id TEXT NOT NULL DEFAULT '',
    ttl_seconds INTEGER NOT NULL DEFAULT 180,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_seen_at REAL,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS mcp_feedback (
    id TEXT PRIMARY KEY,
    ts REAL NOT NULL,
    agent_id TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'other',
    integration TEXT NOT NULL DEFAULT '',
    tool TEXT NOT NULL DEFAULT '',
    intent TEXT NOT NULL DEFAULT '',
    issue TEXT NOT NULL,
    suggestion TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open', -- "open" | "resolved" | "dismissed"
    resolution_note TEXT NOT NULL DEFAULT '',
    resolved_at REAL
);

CREATE TABLE IF NOT EXISTS mcp_telemetry (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    agent_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    tool_name TEXT NOT NULL DEFAULT '',
    integration TEXT NOT NULL DEFAULT '',
    query TEXT NOT NULL DEFAULT '',
    intent TEXT NOT NULL DEFAULT '',
    result_count INTEGER NOT NULL DEFAULT 0,
    error_text TEXT NOT NULL DEFAULT '',
    latency_ms INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_audit_log_ts ON audit_log(ts DESC);
CREATE INDEX IF NOT EXISTS idx_escalations_status_created ON escalations(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_purchase_mandates_status_created ON purchase_mandates(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_peers_enabled_last_seen ON peers(enabled, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_host_nonces_expires ON host_nonces(expires_at);
CREATE INDEX IF NOT EXISTS idx_mcp_feedback_status_ts ON mcp_feedback(status, ts DESC);
CREATE INDEX IF NOT EXISTS idx_mcp_telemetry_ts ON mcp_telemetry(ts DESC);
CREATE INDEX IF NOT EXISTS idx_mcp_telemetry_type_ts ON mcp_telemetry(event_type, ts DESC);
"""


class SignetStore:
    """Thread-safe SQLite store with encrypted secret vault and runtime settings."""

    def __init__(self, db_path: Path, secret_box: SecretBox) -> None:
        self._db_path = db_path
        self._box = secret_box
        self._lock = threading.Lock()
        self._agent_auth_cache: dict[str, dict[str, Any]] = {}
        self._agent_grants_canon_cache: dict[str, str] = {}
        self._upstream_cache: dict[str, dict[str, Any]] | None = None
        self._settings_cache: dict[str, Any] = {}
        self._owner_keys_active_cache: list[dict[str, Any]] | None = None
        self._account_cache: dict[str, dict[str, Any]] = {}
        self._recent_nonces: dict[str, int] = {}
        self._nonce_ops_since_prune: int = 0
        self._last_nonce_prune: float = 0.0
        self._db_data_version: int | None = None
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA busy_timeout=5000")
            self._conn.execute("PRAGMA temp_store=MEMORY")
            self._conn.execute("PRAGMA cache_size=-16000")
            self._conn.execute("PRAGMA mmap_size=67108864")
            self._conn.executescript(SCHEMA)
            self._migrate_purchase_mandates_locked()
            self._migrate_agents_locked()
            self._conn.commit()
            ver_row = self._conn.execute("PRAGMA data_version").fetchone()
            self._db_data_version = int(ver_row[0]) if ver_row else None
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

    def _migrate_agents_locked(self) -> None:
        cols = {row["name"] for row in self._conn.execute("PRAGMA table_info(agents)").fetchall()}
        if "assurance_tier" not in cols:
            self._conn.execute("ALTER TABLE agents ADD COLUMN assurance_tier TEXT NOT NULL DEFAULT 'isolated'")
        if "policy_sig_hex" not in cols:
            self._conn.execute("ALTER TABLE agents ADD COLUMN policy_sig_hex TEXT NOT NULL DEFAULT ''")
        if "policy_sig_nonce" not in cols:
            self._conn.execute("ALTER TABLE agents ADD COLUMN policy_sig_nonce TEXT NOT NULL DEFAULT ''")
        if "policy_sig_key_id" not in cols:
            self._conn.execute("ALTER TABLE agents ADD COLUMN policy_sig_key_id TEXT NOT NULL DEFAULT ''")
        # Migrate legacy tier names to the canonical unverified / standard / isolated ladder
        self._conn.execute("UPDATE agents SET assurance_tier = 'standard' WHERE assurance_tier = 'sandboxed_workstation'")
        self._conn.execute("UPDATE agents SET assurance_tier = 'isolated' WHERE assurance_tier = 'isolated_host'")
        own_cols = {row["name"] for row in self._conn.execute("PRAGMA table_info(owner_touchid_keys)").fetchall()}
        if "credential_id" not in own_cols:
            self._conn.execute("ALTER TABLE owner_touchid_keys ADD COLUMN credential_id TEXT NOT NULL DEFAULT ''")
        if "key_type" not in own_cols:
            self._conn.execute("ALTER TABLE owner_touchid_keys ADD COLUMN key_type TEXT NOT NULL DEFAULT 'touchid_cli'")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # --- Settings (runtime judge config, etc.) ---

    def set_setting(self, key: str, value: Any) -> None:
        encoded = json.dumps(value)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO settings (key, value_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at
                """,
                (key, encoded, time.time()),
            )
            self._conn.commit()
            self._settings_cache[key] = json.loads(encoded)

    def get_setting(self, key: str, default: Any = None) -> Any:
        with self._lock:
            self._refresh_caches_if_db_changed_locked()
            if key in self._settings_cache:
                val = self._settings_cache[key]
                return default if val is _MISSING_SETTING else val
            row = self._conn.execute("SELECT value_json FROM settings WHERE key = ?", (key,)).fetchone()
            if row is None:
                self._settings_cache[key] = _MISSING_SETTING
                return default
            parsed = json.loads(row["value_json"])
            self._settings_cache[key] = parsed
            return parsed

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
            self._account_cache.pop(account_id, None)
        return self.get_account(account_id, include_secrets=False)  # type: ignore

    def get_account(self, account_id: str, include_secrets: bool = False) -> dict[str, Any] | None:
        with self._lock:
            self._refresh_caches_if_db_changed_locked()
            cached = self._account_cache.get(account_id)
            if cached is not None:
                if not include_secrets:
                    return {k: (dict(v) if k == "metadata" else v) for k, v in cached.items() if k != "secrets"}
                if "secrets" in cached:
                    out = {k: (dict(v) if k in ("metadata", "secrets") else v) for k, v in cached.items()}
                    return out
            row = self._conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
        if row is None:
            return None
        res: dict[str, Any] = {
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
        with self._lock:
            prev = self._account_cache.get(account_id)
            if prev is not None and "secrets" in prev and "secrets" not in res:
                stored = dict(res)
                stored["secrets"] = prev["secrets"]
            else:
                stored = {k: (dict(v) if k in ("metadata", "secrets") else v) for k, v in res.items()}
            self._account_cache[account_id] = stored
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

    def delete_account(self, account_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM accounts WHERE id = ?", (account_id,))
            self._conn.commit()
            self._account_cache.pop(account_id, None)
            return cur.rowcount > 0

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

    def _refresh_caches_if_db_changed_locked(self) -> None:
        """Invalidate in-memory caches when another connection/process commits to SQLite."""
        row = self._conn.execute("PRAGMA data_version").fetchone()
        version = int(row[0]) if row else None
        if version != self._db_data_version:
            self._agent_auth_cache.clear()
            self._agent_grants_canon_cache.clear()
            self._upstream_cache = None
            self._settings_cache.clear()
            self._owner_keys_active_cache = None
            self._account_cache.clear()
            self._db_data_version = version

    def _load_upstreams_locked(self) -> dict[str, dict[str, Any]]:
        self._refresh_caches_if_db_changed_locked()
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

    def delete_upstream(self, upstream_id: str) -> bool:
        if "/" not in upstream_id:
            upstream_id = make_upstream_id(upstream_id, "default")
        with self._lock:
            cur = self._conn.execute("DELETE FROM upstreams WHERE id = ?", (upstream_id,))
            self._conn.execute("DELETE FROM tool_schema_cache WHERE upstream_id = ?", (upstream_id,))
            self._conn.commit()
            self._upstream_cache = None
            return cur.rowcount > 0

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

    def get_all_cached_tool_names(self, prefix: str = "") -> dict[str, list[str]]:
        """Batch-load cached tool names in a single SQL query (eliminates N+1 peer/overview queries)."""
        with self._lock:
            if prefix:
                rows = self._conn.execute(
                    "SELECT upstream_id, tools_json FROM tool_schema_cache WHERE upstream_id LIKE ?",
                    (prefix + "%",),
                ).fetchall()
            else:
                rows = self._conn.execute("SELECT upstream_id, tools_json FROM tool_schema_cache").fetchall()
        out: dict[str, list[str]] = {}
        for r in rows:
            try:
                parsed = json.loads(r["tools_json"])
                if isinstance(parsed, list):
                    out[str(r["upstream_id"])] = [
                        str(t.get("name") or "") for t in parsed if isinstance(t, dict) and t.get("name")
                    ]
            except Exception:
                continue
        return out

    def get_health_counts(self) -> dict[str, int]:
        """Fast SQL COUNT(*) summary for /healthz without hydrating full tables or parsing JSON."""
        now = time.time()
        with self._lock:
            row = self._conn.execute(
                """
                SELECT
                    (SELECT COUNT(*) FROM accounts) AS accounts,
                    (SELECT COUNT(*) FROM upstreams) AS upstreams,
                    (SELECT COUNT(*) FROM agents) AS agents,
                    (SELECT COUNT(*) FROM peers) AS peers,
                    (SELECT COUNT(*) FROM peers WHERE enabled = 1 AND (ttl_seconds <= 0 OR (last_seen_at IS NOT NULL AND (? - last_seen_at) <= ttl_seconds))) AS peers_online,
                    (SELECT COUNT(*) FROM escalations WHERE status = 'pending') AS pending_escalations
                """,
                (now,),
            ).fetchone()
        return {
            "accounts": int(row["accounts"]),
            "upstreams": int(row["upstreams"]),
            "agents": int(row["agents"]),
            "peers": int(row["peers"]),
            "peers_online": int(row["peers_online"]),
            "pending_escalations": int(row["pending_escalations"]),
        }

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

    VALID_ASSURANCE_TIERS = ("unverified", "standard", "isolated")
    ASSURANCE_TIER_ALIASES = {
        "sandboxed_workstation": "standard",
        "isolated_host": "isolated",
    }

    @classmethod
    def normalize_assurance_tier(cls, assurance_tier: str | None, *, default: str = "isolated") -> str:
        raw = str(assurance_tier or "").strip().lower()
        if not raw:
            return default
        tier = cls.ASSURANCE_TIER_ALIASES.get(raw, raw)
        if tier not in cls.VALID_ASSURANCE_TIERS:
            raise ValueError(
                f"Invalid assurance_tier '{assurance_tier}'; expected one of {', '.join(cls.VALID_ASSURANCE_TIERS)}"
            )
        return tier

    def create_agent(
        self,
        agent_id: str,
        name: str,
        grants: list[dict[str, Any]],
        description: str = "",
        escalation_mode: str = "conversational_deny",
        enforce_lease: bool = True,
        explicit_token: str | None = None,
        assurance_tier: str = "isolated",
    ) -> tuple[dict[str, Any], str]:
        tier = self.normalize_assurance_tier(assurance_tier, default="isolated")
        validate_grants(grants)
        now = time.time()
        token = explicit_token or generate_agent_token()
        t_hash = hash_token(token)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO agents (id, name, description, token_hash, grants_json, escalation_mode, assurance_tier, enforce_lease, active, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name=excluded.name,
                    description=excluded.description,
                    token_hash=excluded.token_hash,
                    grants_json=excluded.grants_json,
                    escalation_mode=excluded.escalation_mode,
                    assurance_tier=excluded.assurance_tier,
                    enforce_lease=excluded.enforce_lease,
                    active=1,
                    updated_at=excluded.updated_at
                """,
                (agent_id, name, description, t_hash, json.dumps(grants), escalation_mode, tier, int(enforce_lease), now, now),
            )
            self._conn.commit()
            self._agent_auth_cache.clear()
        return self.get_agent(agent_id), token  # type: ignore

    def update_agent_assurance_tier(self, agent_id: str, assurance_tier: str) -> dict[str, Any] | None:
        raw = str(assurance_tier or "").strip().lower()
        if not raw:
            raise ValueError(f"Invalid assurance_tier '{assurance_tier}'; expected one of {', '.join(self.VALID_ASSURANCE_TIERS)}")
        tier = self.normalize_assurance_tier(raw)
        with self._lock:
            cur = self._conn.execute(
                "UPDATE agents SET assurance_tier = ?, updated_at = ? WHERE id = ?",
                (tier, time.time(), agent_id),
            )
            self._conn.commit()
            self._agent_auth_cache.clear()
            if cur.rowcount == 0:
                return None
        return self.get_agent(agent_id)

    def register_touchid_key(self, agent_id: str, pubkey_hex: str, label: str = "") -> dict[str, Any]:
        clean_hex = pubkey_hex.strip().lower()
        if len(clean_hex) != 130 or not clean_hex.startswith("04"):
            raise ValueError("pubkey_hex must be an uncompressed 65-byte P-256 public key (130 hex chars starting with 04).")
        bytes.fromhex(clean_hex)
        key_id = "tid_" + uuid.uuid4().hex[:12]
        now = time.time()
        with self._lock:
            if self._conn.execute("SELECT 1 FROM agents WHERE id = ? AND active = 1", (agent_id,)).fetchone() is None:
                raise ValueError("Unknown or inactive agent")
            self._conn.execute(
                "INSERT INTO touchid_keys (id, agent_id, label, pubkey_hex, active, created_at) VALUES (?, ?, ?, ?, 1, ?)",
                (key_id, agent_id, label.strip(), clean_hex, now),
            )
            self._conn.commit()
        return {"id": key_id, "agent_id": agent_id, "label": label.strip(), "pubkey_hex": clean_hex, "active": True, "created_at": now}

    def list_touchid_keys(self, agent_id: str = "", *, active_only: bool = True) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if agent_id:
            clauses.append("agent_id = ?")
            params.append(agent_id)
        if active_only:
            clauses.append("active = 1")
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._lock:
            rows = self._conn.execute(f"SELECT * FROM touchid_keys {where} ORDER BY created_at DESC", params).fetchall()
        return [
            {
                "id": r["id"],
                "agent_id": r["agent_id"],
                "label": r["label"],
                "pubkey_hex": r["pubkey_hex"],
                "active": bool(r["active"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def revoke_touchid_key(self, key_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("UPDATE touchid_keys SET active = 0 WHERE id = ?", (key_id,))
            self._conn.commit()
            return cur.rowcount > 0

    def register_owner_touchid_key(
        self,
        pubkey_hex: str,
        label: str = "",
        *,
        credential_id: str = "",
        key_type: str = "touchid_cli",
    ) -> dict[str, Any]:
        clean_hex = pubkey_hex.strip().lower()
        if len(clean_hex) != 130 or not clean_hex.startswith("04"):
            raise ValueError("pubkey_hex must be an uncompressed 65-byte P-256 public key (130 hex chars starting with 04).")
        bytes.fromhex(clean_hex)
        key_id = "own_" + uuid.uuid4().hex[:12]
        now = time.time()
        clean_cred = (credential_id or "").strip()
        clean_type = (key_type or "touchid_cli").strip() or "touchid_cli"
        with self._lock:
            self._conn.execute(
                "INSERT INTO owner_touchid_keys (id, label, pubkey_hex, credential_id, key_type, active, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)",
                (key_id, label.strip(), clean_hex, clean_cred, clean_type, now),
            )
            self._conn.commit()
            self._owner_keys_active_cache = None
        return {
            "id": key_id,
            "label": label.strip(),
            "pubkey_hex": clean_hex,
            "credential_id": clean_cred,
            "key_type": clean_type,
            "active": True,
            "created_at": now,
        }

    def list_owner_touchid_keys(self, *, active_only: bool = True) -> list[dict[str, Any]]:
        if active_only:
            with self._lock:
                self._refresh_caches_if_db_changed_locked()
                if self._owner_keys_active_cache is not None:
                    return [dict(k) for k in self._owner_keys_active_cache]
                rows = self._conn.execute("SELECT * FROM owner_touchid_keys WHERE active = 1 ORDER BY created_at DESC").fetchall()
                out = self._rows_to_owner_keys(rows)
                self._owner_keys_active_cache = out
                return [dict(k) for k in out]
        with self._lock:
            rows = self._conn.execute("SELECT * FROM owner_touchid_keys ORDER BY created_at DESC").fetchall()
        return self._rows_to_owner_keys(rows)

    @staticmethod
    def _rows_to_owner_keys(rows: list[sqlite3.Row]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for r in rows:
            rkeys = r.keys()
            out.append(
                {
                    "id": r["id"],
                    "label": r["label"],
                    "pubkey_hex": r["pubkey_hex"],
                    "credential_id": r["credential_id"] if "credential_id" in rkeys and r["credential_id"] else "",
                    "key_type": r["key_type"] if "key_type" in rkeys and r["key_type"] else "touchid_cli",
                    "active": bool(r["active"]),
                    "created_at": r["created_at"],
                }
            )
        return out

    def revoke_owner_touchid_key(self, key_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("UPDATE owner_touchid_keys SET active = 0 WHERE id = ?", (key_id,))
            self._conn.commit()
            self._owner_keys_active_cache = None
            return cur.rowcount > 0

    def seal_agent_policy(self, agent_id: str, sig_hex: str, nonce: str, key_id: str) -> dict[str, Any] | None:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE agents SET policy_sig_hex = ?, policy_sig_nonce = ?, policy_sig_key_id = ?, updated_at = ? WHERE id = ?",
                (sig_hex.strip().lower(), nonce.strip(), key_id.strip(), time.time(), agent_id),
            )
            self._conn.commit()
            self._agent_auth_cache.clear()
            if cur.rowcount == 0:
                return None
        return self.get_agent(agent_id)

    # --- Owner-Sealed Standing Cron Mandates ---

    @staticmethod
    def normalize_cron_allowed_tools(raw_tools: Any) -> list[str]:
        if isinstance(raw_tools, str):
            parts = [p.strip() for p in re.split(r"[\n,]+", raw_tools) if p.strip()]
        elif isinstance(raw_tools, (list, tuple)):
            parts = [str(p or "").strip() for p in raw_tools if str(p or "").strip()]
        else:
            parts = []
        cleaned = sorted(set(parts))
        if not cleaned:
            raise ValueError("allowed_tools must include at least one concrete tool or integration pattern.")
        for pat in cleaned:
            low = pat.lower()
            stripped = low[4:] if low.startswith("mcp:") else low
            if stripped in ("*", "*:*", "*/*", "*/*:*") or stripped.startswith("*/") or stripped.startswith("*:"):
                raise ValueError(f"Overly broad wildcard pattern rejected in cron mandate allowed_tools: {pat!r}")
        return cleaned

    def _cron_mandate_from_row(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "agent_id": row["agent_id"],
            "job_id": row["job_id"],
            "name": row["name"] or "",
            "instruction": row["instruction"],
            "allowed_tools": json.loads(row["allowed_tools_json"] or "[]"),
            "max_writes_per_run": int(row["max_writes_per_run"]),
            "expires_at": int(row["expires_at"]) if row["expires_at"] is not None else None,
            "enabled": bool(row["enabled"]),
            "seal_sig_hex": row["seal_sig_hex"] or "",
            "seal_nonce": row["seal_nonce"] or "",
            "seal_key_id": row["seal_key_id"] or "",
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def upsert_cron_mandate(
        self,
        agent_id: str,
        job_id: str,
        *,
        name: str = "",
        instruction: str,
        allowed_tools: list[str] | str,
        max_writes_per_run: int = 25,
        expires_at: int | None = None,
        enabled: bool = True,
        seal_sig_hex: str = "",
        seal_nonce: str = "",
        seal_key_id: str = "",
    ) -> dict[str, Any]:
        aid = str(agent_id or "").strip()
        jid = str(job_id or "").strip()
        instr = str(instruction or "").strip()
        if not aid:
            raise ValueError("agent_id is required.")
        if not jid or len(jid) > 128:
            raise ValueError("job_id is required (max 128 chars).")
        if not instr or len(instr) > 4000:
            raise ValueError("instruction is required (max 4000 chars).")
        tools = self.normalize_cron_allowed_tools(allowed_tools)
        cap = int(max_writes_per_run)
        if cap < 1 or cap > 500:
            raise ValueError("max_writes_per_run must be between 1 and 500.")
        exp_val = int(expires_at) if expires_at is not None and int(expires_at) > 0 else None
        now = time.time()
        with self._lock:
            if self._conn.execute("SELECT 1 FROM agents WHERE id = ?", (aid,)).fetchone() is None:
                raise ValueError(f"Unknown agent: {aid}")
            existing = self._conn.execute(
                "SELECT id FROM cron_mandates WHERE agent_id = ? AND job_id = ?",
                (aid, jid),
            ).fetchone()
            mandate_id = existing["id"] if existing is not None else ("cmnd_" + secrets.token_hex(6))
            if existing is not None:
                self._conn.execute(
                    """
                    UPDATE cron_mandates
                    SET name = ?, instruction = ?, allowed_tools_json = ?, max_writes_per_run = ?,
                        expires_at = ?, enabled = ?, seal_sig_hex = ?, seal_nonce = ?, seal_key_id = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        str(name or "").strip()[:160],
                        instr,
                        json.dumps(tools),
                        cap,
                        exp_val,
                        1 if enabled else 0,
                        seal_sig_hex.strip().lower(),
                        seal_nonce.strip(),
                        seal_key_id.strip(),
                        now,
                        mandate_id,
                    ),
                )
            else:
                self._conn.execute(
                    """
                    INSERT INTO cron_mandates (
                        id, agent_id, job_id, name, instruction, allowed_tools_json,
                        max_writes_per_run, expires_at, enabled, seal_sig_hex, seal_nonce,
                        seal_key_id, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        mandate_id,
                        aid,
                        jid,
                        str(name or "").strip()[:160],
                        instr,
                        json.dumps(tools),
                        cap,
                        exp_val,
                        1 if enabled else 0,
                        seal_sig_hex.strip().lower(),
                        seal_nonce.strip(),
                        seal_key_id.strip(),
                        now,
                        now,
                    ),
                )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM cron_mandates WHERE id = ?", (mandate_id,)).fetchone()
            assert row is not None
            return self._cron_mandate_from_row(row)

    def get_cron_mandate(self, mandate_id_or_job_id: str, *, agent_id: str | None = None) -> dict[str, Any] | None:
        key = str(mandate_id_or_job_id or "").strip()
        if not key:
            return None
        with self._lock:
            row = self._conn.execute("SELECT * FROM cron_mandates WHERE id = ?", (key,)).fetchone()
            if row is None and agent_id:
                row = self._conn.execute(
                    "SELECT * FROM cron_mandates WHERE agent_id = ? AND job_id = ?",
                    (str(agent_id).strip(), key),
                ).fetchone()
            if row is None:
                return None
            if agent_id and row["agent_id"] != str(agent_id).strip():
                return None
            return self._cron_mandate_from_row(row)

    def list_cron_mandates(self, *, agent_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if agent_id:
                rows = self._conn.execute(
                    "SELECT * FROM cron_mandates WHERE agent_id = ? ORDER BY updated_at DESC",
                    (str(agent_id).strip(),),
                ).fetchall()
            else:
                rows = self._conn.execute("SELECT * FROM cron_mandates ORDER BY agent_id, updated_at DESC").fetchall()
            return [self._cron_mandate_from_row(r) for r in rows]

    def delete_cron_mandate(self, mandate_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM cron_mandates WHERE id = ?", (str(mandate_id or "").strip(),))
            self._conn.commit()
            return cur.rowcount > 0

    def create_host_key_claim(self, agent_id: str, ttl_seconds: int = 900) -> dict[str, Any]:
        """Mint a single-use, time-bounded pairing code allowing an authenticated agent to claim its host signing key."""
        ttl = int(ttl_seconds)
        if ttl < 60 or ttl > 604800:
            raise ValueError("ttl_seconds must be between 60 (1 minute) and 604800 (7 days).")
        now = time.time()
        expires_at = now + ttl
        code = "sgp_" + secrets.token_hex(16)
        c_hash = hash_token(code)
        with self._lock:
            if self._conn.execute("SELECT 1 FROM agents WHERE id = ? AND active = 1", (agent_id,)).fetchone() is None:
                raise ValueError("Unknown or inactive agent")
            self._conn.execute("DELETE FROM host_key_claims WHERE expires_at < ?", (now - 3600,))
            self._conn.execute(
                "INSERT INTO host_key_claims (code_hash, agent_id, expires_at, created_at, consumed_at) VALUES (?, ?, ?, ?, NULL)",
                (c_hash, agent_id, expires_at, now),
            )
            self._conn.commit()
        return {
            "agent_id": agent_id,
            "code": code,
            "expires_at": expires_at,
            "ttl_seconds": ttl,
        }

    def consume_host_key_claim(self, agent_id: str, code: str) -> bytes | None:
        """Atomically consume a valid single-use pairing code for `agent_id` and return its host signing key."""
        clean = (code or "").strip()
        if not clean:
            return None
        c_hash = hash_token(clean)
        now = time.time()
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE host_key_claims
                SET consumed_at = ?
                WHERE code_hash = ? AND agent_id = ? AND consumed_at IS NULL AND expires_at > ?
                """,
                (now, c_hash, agent_id, now),
            )
            self._conn.commit()
            if cur.rowcount != 1:
                return None
        return self.host_key_for_agent(agent_id)

    def update_agent_grants(self, agent_id: str, grants: list[dict[str, Any]]) -> dict[str, Any] | None:
        validate_grants(grants)
        with self._lock:
            cur = self._conn.execute(
                "UPDATE agents SET grants_json = ?, updated_at = ? WHERE id = ?",
                (json.dumps(grants), time.time(), agent_id),
            )
            self._conn.commit()
            self._agent_auth_cache.clear()
            self._agent_grants_canon_cache.pop(agent_id, None)
            if cur.rowcount == 0:
                return None
        return self.get_agent(agent_id)

    def bulk_update_agent_grants(
        self,
        updates: list[tuple[str, list[dict[str, Any]]]],
        *,
        policy_sig_hex: str = "",
        policy_sig_nonce: str = "",
        policy_sig_key_id: str = "",
    ) -> list[dict[str, Any]]:
        """Atomically update grants (and optional owner batch seal) across multiple agents."""
        if not updates:
            return []
        for _, grants in updates:
            validate_grants(grants)
        now = time.time()
        seal = bool(policy_sig_hex.strip() and policy_sig_nonce.strip() and policy_sig_key_id.strip())
        sig_clean = policy_sig_hex.strip().lower()
        nonce_clean = policy_sig_nonce.strip()
        key_clean = policy_sig_key_id.strip()
        updated_ids: list[str] = []
        with self._lock:
            try:
                for agent_id, grants in updates:
                    if seal:
                        cur = self._conn.execute(
                            """
                            UPDATE agents
                            SET grants_json = ?, policy_sig_hex = ?, policy_sig_nonce = ?, policy_sig_key_id = ?, updated_at = ?
                            WHERE id = ?
                            """,
                            (json.dumps(grants), sig_clean, nonce_clean, key_clean, now, agent_id),
                        )
                    else:
                        cur = self._conn.execute(
                            "UPDATE agents SET grants_json = ?, updated_at = ? WHERE id = ?",
                            (json.dumps(grants), now, agent_id),
                        )
                    if cur.rowcount == 0:
                        raise KeyError(f"Agent not found: {agent_id}")
                    updated_ids.append(agent_id)
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
            self._agent_auth_cache.clear()
            for agent_id in updated_ids:
                self._agent_grants_canon_cache.pop(agent_id, None)
            rows = [
                self._conn.execute("SELECT * FROM agents WHERE id = ?", (aid,)).fetchone()
                for aid in updated_ids
            ]
        return [self._row_to_agent(r) for r in rows if r is not None]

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

    def host_key_for_agent(self, agent_id: str) -> bytes:
        """Local operator provisioning only. Never expose this through agent APIs."""
        with self._lock:
            row = self._conn.execute(
                "SELECT token_hash FROM agents WHERE id = ? AND active = 1", (agent_id,)
            ).fetchone()
        if row is None:
            raise ValueError("Unknown or inactive agent")
        return self._box.host_key(row["token_hash"])

    def claim_host_nonce(self, nonce: str, expires_at: int) -> bool:
        # Persist the short replay window across restarts and concurrent handlers.
        now = int(time.time())
        if expires_at < now:
            return False
        with self._lock:
            # Fast-reject in-memory replay before touching SQLite
            prev_exp = self._recent_nonces.get(nonce)
            if prev_exp is not None and prev_exp >= now:
                return False
            self._nonce_ops_since_prune += 1
            mono_now = time.monotonic()
            should_prune = self._nonce_ops_since_prune >= 256 or (mono_now - self._last_nonce_prune) >= 5.0
            with self._conn:
                if should_prune:
                    self._conn.execute("DELETE FROM host_nonces WHERE expires_at < ?", (now,))
                    self._nonce_ops_since_prune = 0
                    self._last_nonce_prune = mono_now
                    if len(self._recent_nonces) > 256:
                        self._recent_nonces = {k: v for k, v in self._recent_nonces.items() if v >= now}
                cur = self._conn.execute("INSERT OR IGNORE INTO host_nonces VALUES (?, ?)", (nonce, expires_at))
                ok = cur.rowcount == 1
            if ok:
                self._recent_nonces[nonce] = expires_at
            return ok

    def cached_agent_grants_canon(self, agent: dict[str, Any]) -> str:
        """Return canonical JSON for agent grants, cached per data_version + agent_id."""
        aid = str(agent["id"])
        with self._lock:
            self._refresh_caches_if_db_changed_locked()
            cached = self._agent_grants_canon_cache.get(aid)
            if cached is not None:
                return cached
        canon = json.dumps(agent.get("grants") or [], sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        with self._lock:
            self._agent_grants_canon_cache[aid] = canon
        return canon

    def authenticate_agent(self, raw_token: str) -> dict[str, Any] | None:
        if not raw_token:
            return None
        t_hash = hash_token(raw_token)
        with self._lock:
            self._refresh_caches_if_db_changed_locked()
            cached = self._agent_auth_cache.get(t_hash)
            if cached is not None:
                return dict(cached)
            row = self._conn.execute("SELECT * FROM agents WHERE token_hash = ? AND active = 1", (t_hash,)).fetchone()
            if row is None:
                return None
            agent = self._row_to_agent(row)
            self._agent_auth_cache[t_hash] = agent
            self._agent_grants_canon_cache[agent["id"]] = json.dumps(
                agent.get("grants") or [], sort_keys=True, separators=(",", ":"), ensure_ascii=True
            )
            return dict(agent)

    def list_agents(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM agents ORDER BY id").fetchall()
        return [self._row_to_agent(r) for r in rows]

    @staticmethod
    def _row_to_agent(row: sqlite3.Row) -> dict[str, Any]:
        keys = row.keys()
        return {
            "id": row["id"],
            "name": row["name"],
            "description": row["description"],
            "grants": json.loads(row["grants_json"]),
            "escalation_mode": row["escalation_mode"],
            "assurance_tier": SignetStore.normalize_assurance_tier(row["assurance_tier"] if "assurance_tier" in keys else None),
            "policy_sig_hex": row["policy_sig_hex"] if "policy_sig_hex" in keys and row["policy_sig_hex"] else "",
            "policy_sig_nonce": row["policy_sig_nonce"] if "policy_sig_nonce" in keys and row["policy_sig_nonce"] else "",
            "policy_sig_key_id": row["policy_sig_key_id"] if "policy_sig_key_id" in keys and row["policy_sig_key_id"] else "",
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

    def _get_purchase_mandate_unlocked(self, mandate_id: str) -> dict[str, Any] | None:
        row = self._conn.execute("SELECT * FROM purchase_mandates WHERE id = ?", (mandate_id,)).fetchone()
        return self._row_to_purchase_mandate(row) if row else None

    def mark_purchase_mandate_viewed(self, mandate_id: str) -> dict[str, Any] | None:
        now = time.time()
        with self._lock:
            row = self._conn.execute(
                "SELECT expires_at, viewed_at, review_ttl_seconds, status FROM purchase_mandates WHERE id = ?",
                (mandate_id,),
            ).fetchone()
            if row is None or row["status"] != "pending":
                return self._get_purchase_mandate_unlocked(mandate_id)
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
            return self._get_purchase_mandate_unlocked(mandate_id)

    def get_purchase_mandate(self, mandate_id: str) -> dict[str, Any] | None:
        with self._lock:
            return self._get_purchase_mandate_unlocked(mandate_id)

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

    # --- Agent Network Peers ---

    @staticmethod
    def _normalize_traits(traits: list[str] | str | None) -> list[str]:
        if traits is None:
            return []
        if isinstance(traits, str):
            raw = [part.strip() for part in traits.split(",")]
        else:
            raw = [str(part).strip() for part in traits]
        cleaned: list[str] = []
        seen: set[str] = set()
        for item in raw:
            norm = item.lower()
            if norm and norm not in seen:
                seen.add(norm)
                cleaned.append(norm)
        return cleaned

    @staticmethod
    def _peer_upstream_description(name: str, traits: list[str], description: str) -> str:
        parts: list[str] = []
        if name:
            parts.append(name)
        if traits:
            parts.append("[" + ", ".join(traits) + "]")
        head = " ".join(parts).strip()
        if head and description:
            return f"{head} — {description}"
        return head or description

    @staticmethod
    def _row_to_peer(row: sqlite3.Row, *, now: float | None = None) -> dict[str, Any]:
        ts = time.time() if now is None else now
        enabled = bool(row["enabled"])
        ttl = int(row["ttl_seconds"] or 0)
        last_seen = row["last_seen_at"]
        age: int | None = None
        if last_seen is not None:
            age = max(0, int(ts - float(last_seen)))
        if not enabled:
            status = "disabled"
        elif ttl <= 0:
            status = "online"
        elif last_seen is None:
            status = "unknown"
        elif (ts - float(last_seen)) <= ttl:
            status = "online"
        else:
            status = "offline"

        transport = str(row["transport"] or "none")
        traits = json.loads(row["traits_json"] or "[]")
        return {
            "id": row["id"],
            "scope": f"peer/{row['id']}",
            "name": row["name"],
            "description": row["description"],
            "traits": traits,
            "host_os": row["host_os"],
            "harness": row["harness"],
            "transport": transport,
            "endpoint_url": row["endpoint_url"],
            "health_url": row["health_url"],
            "account_id": row["account_id"],
            "config": json.loads(row["config_json"] or "{}"),
            "metadata": json.loads(row["metadata_json"] or "{}"),
            "owner_agent_id": row["owner_agent_id"],
            "ttl_seconds": ttl,
            "enabled": enabled,
            "status": status,
            "online": status == "online",
            "callable": transport in ("http", "peer_rpc", "stdio") and enabled,
            "last_seen_at": last_seen,
            "last_seen_seconds_ago": age,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _sync_peer_upstream(self, peer: dict[str, Any]) -> None:
        peer_id = str(peer["id"])
        uid = make_upstream_id("peer", peer_id)
        transport = str(peer.get("transport") or "none")
        if transport in ("http", "peer_rpc", "stdio"):
            cfg = dict(peer.get("config") or {})
            if transport in ("http", "peer_rpc") and peer.get("endpoint_url"):
                cfg["url"] = str(peer["endpoint_url"])
            desc = self._peer_upstream_description(
                str(peer.get("name") or peer_id),
                list(peer.get("traits") or []),
                str(peer.get("description") or ""),
            )
            self.upsert_upstream(
                integration_id="peer",
                instance_id=peer_id,
                transport=transport,
                config=cfg,
                account_id=peer.get("account_id"),
                description=desc,
            )
        else:
            self.delete_upstream(uid)

    def upsert_peer(
        self,
        *,
        peer_id: str,
        name: str = "",
        description: str = "",
        traits: list[str] | str | None = None,
        host_os: str = "",
        harness: str = "",
        transport: str = "none",
        endpoint_url: str = "",
        health_url: str = "",
        account_id: str | None = None,
        config: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        owner_agent_id: str = "",
        ttl_seconds: int = 180,
        enabled: bool = True,
        mark_seen: bool = False,
        now: float | None = None,
    ) -> dict[str, Any]:
        pid = str(peer_id or "").strip().lower()
        if not PEER_ID_PATTERN.match(pid):
            raise ValueError("Peer 'id' must match ^[a-z0-9][a-z0-9-]{0,62}$ (lowercase alphanumeric + hyphens).")
        t_norm = str(transport or "none").strip().lower()
        if t_norm not in VALID_PEER_TRANSPORTS:
            raise ValueError(f"Unsupported peer transport '{t_norm}'. Expected one of: {', '.join(sorted(VALID_PEER_TRANSPORTS))}.")
        ep = str(endpoint_url or "").strip()
        hurl = str(health_url or "").strip()
        if t_norm in ("http", "peer_rpc"):
            if not ep:
                raise ValueError(f"endpoint_url is required when transport='{t_norm}'.")
            if not (ep.startswith("http://") or ep.startswith("https://")):
                raise ValueError("endpoint_url must start with http:// or https://.")
        if hurl and not (hurl.startswith("http://") or hurl.startswith("https://")):
            raise ValueError("health_url must start with http:// or https://.")
        cfg = dict(config or {})
        if t_norm == "stdio" and not str(cfg.get("command") or "").strip():
            raise ValueError("config.command is required when transport='stdio'.")

        ts = time.time() if now is None else float(now)
        norm_traits = self._normalize_traits(traits)
        disp_name = str(name or pid).strip()
        ttl = max(0, int(ttl_seconds))

        with self._lock:
            existing = self._conn.execute("SELECT last_seen_at, created_at FROM peers WHERE id = ?", (pid,)).fetchone()
            last_seen = ts if mark_seen else (existing["last_seen_at"] if existing is not None else None)
            created_at = float(existing["created_at"]) if existing is not None else ts
            self._conn.execute(
                """
                INSERT INTO peers (
                    id, name, description, traits_json, host_os, harness, transport,
                    endpoint_url, health_url, account_id, config_json, metadata_json,
                    owner_agent_id, ttl_seconds, enabled, last_seen_at, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name=excluded.name,
                    description=excluded.description,
                    traits_json=excluded.traits_json,
                    host_os=excluded.host_os,
                    harness=excluded.harness,
                    transport=excluded.transport,
                    endpoint_url=excluded.endpoint_url,
                    health_url=excluded.health_url,
                    account_id=excluded.account_id,
                    config_json=excluded.config_json,
                    metadata_json=excluded.metadata_json,
                    owner_agent_id=excluded.owner_agent_id,
                    ttl_seconds=excluded.ttl_seconds,
                    enabled=excluded.enabled,
                    last_seen_at=excluded.last_seen_at,
                    updated_at=excluded.updated_at
                """,
                (
                    pid,
                    disp_name,
                    str(description or "").strip(),
                    json.dumps(norm_traits, ensure_ascii=True),
                    str(host_os or "").strip().lower(),
                    str(harness or "").strip().lower(),
                    t_norm,
                    ep,
                    hurl,
                    account_id,
                    json.dumps(cfg, ensure_ascii=True),
                    json.dumps(dict(metadata or {}), ensure_ascii=True),
                    str(owner_agent_id or "").strip(),
                    ttl,
                    int(bool(enabled)),
                    last_seen,
                    created_at,
                    ts,
                ),
            )
            self._conn.commit()
        peer = self.get_peer(pid, now=ts)
        assert peer is not None
        self._sync_peer_upstream(peer)
        return peer

    def get_peer(self, peer_id: str, *, now: float | None = None) -> dict[str, Any] | None:
        pid = str(peer_id or "").strip().lower()
        with self._lock:
            row = self._conn.execute("SELECT * FROM peers WHERE id = ?", (pid,)).fetchone()
        return self._row_to_peer(row, now=now) if row else None

    def list_peers(self, *, now: float | None = None, enabled_only: bool = False) -> list[dict[str, Any]]:
        with self._lock:
            if enabled_only:
                rows = self._conn.execute("SELECT * FROM peers WHERE enabled = 1 ORDER BY id").fetchall()
            else:
                rows = self._conn.execute("SELECT * FROM peers ORDER BY id").fetchall()
        ts = time.time() if now is None else now
        return [self._row_to_peer(r, now=ts) for r in rows]

    def heartbeat_peer(
        self,
        peer_id: str,
        *,
        traits: list[str] | str | None = None,
        metadata: dict[str, Any] | None = None,
        description: str | None = None,
        endpoint_url: str | None = None,
        health_url: str | None = None,
        allow_url_update: bool = False,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        pid = str(peer_id or "").strip().lower()
        if (endpoint_url is not None or health_url is not None) and not allow_url_update:
            raise PermissionError("Peer heartbeat cannot modify endpoint_url or health_url without admin authorization.")
        ts = time.time() if now is None else float(now)
        need_upstream_sync = False
        with self._lock:
            row = self._conn.execute("SELECT * FROM peers WHERE id = ?", (pid,)).fetchone()
            if row is None:
                return None
            new_traits_json = row["traits_json"]
            if traits is not None:
                new_traits_json = json.dumps(self._normalize_traits(traits), ensure_ascii=True)
                need_upstream_sync = True
            new_meta_json = row["metadata_json"]
            if isinstance(metadata, dict):
                merged = json.loads(row["metadata_json"] or "{}")
                merged.update(metadata)
                new_meta_json = json.dumps(merged, ensure_ascii=True)
            new_desc = row["description"]
            if description is not None:
                new_desc = str(description).strip()
                need_upstream_sync = True
            new_ep = row["endpoint_url"]
            if endpoint_url is not None:
                ep = str(endpoint_url).strip()
                if ep and not (ep.startswith("http://") or ep.startswith("https://")):
                    raise ValueError("endpoint_url must start with http:// or https://.")
                new_ep = ep
                need_upstream_sync = True
            new_hurl = row["health_url"]
            if health_url is not None:
                hurl = str(health_url).strip()
                if hurl and not (hurl.startswith("http://") or hurl.startswith("https://")):
                    raise ValueError("health_url must start with http:// or https://.")
                new_hurl = hurl
            self._conn.execute(
                """
                UPDATE peers
                SET traits_json = ?, metadata_json = ?, description = ?, endpoint_url = ?, health_url = ?,
                    last_seen_at = ?, updated_at = ?
                WHERE id = ?
                """,
                (new_traits_json, new_meta_json, new_desc, new_ep, new_hurl, ts, ts, pid),
            )
            self._conn.commit()
        peer = self.get_peer(pid, now=ts)
        if peer is not None and need_upstream_sync:
            self._sync_peer_upstream(peer)
        return peer

    def set_peer_enabled(self, peer_id: str, enabled: bool) -> dict[str, Any] | None:
        pid = str(peer_id or "").strip().lower()
        with self._lock:
            cur = self._conn.execute(
                "UPDATE peers SET enabled = ?, updated_at = ? WHERE id = ?",
                (int(bool(enabled)), time.time(), pid),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return None
        return self.get_peer(pid)

    def delete_peer(self, peer_id: str) -> bool:
        pid = str(peer_id or "").strip().lower()
        with self._lock:
            cur = self._conn.execute("DELETE FROM peers WHERE id = ?", (pid,))
            self._conn.commit()
            deleted = cur.rowcount > 0
        if deleted:
            self.delete_upstream(make_upstream_id("peer", pid))
        return deleted

    # --- MCP Feedback & Diagnostic Telemetry ---

    def record_feedback(
        self,
        *,
        agent_id: str,
        issue: str,
        category: str = "other",
        integration: str = "",
        tool: str = "",
        intent: str = "",
        suggestion: str = "",
        max_rows: int = 2000,
    ) -> dict[str, Any]:
        from .feedback import normalize_feedback_category, sanitize_text

        clean_issue = sanitize_text(issue, 1000)
        if not clean_issue:
            raise ValueError("issue is required")
        fid = f"fb_{secrets.token_hex(6)}"
        now = time.time()
        row = {
            "id": fid,
            "ts": now,
            "agent_id": sanitize_text(agent_id, 120) or "unknown",
            "category": normalize_feedback_category(category),
            "integration": sanitize_text(integration, 120),
            "tool": sanitize_text(tool, 160),
            "intent": sanitize_text(intent, 400),
            "issue": clean_issue,
            "suggestion": sanitize_text(suggestion, 800),
            "status": "open",
            "resolution_note": "",
            "resolved_at": None,
        }
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO mcp_feedback (
                    id, ts, agent_id, category, integration, tool, intent, issue, suggestion, status, resolution_note, resolved_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', '', NULL)
                """,
                (
                    row["id"],
                    row["ts"],
                    row["agent_id"],
                    row["category"],
                    row["integration"],
                    row["tool"],
                    row["intent"],
                    row["issue"],
                    row["suggestion"],
                ),
            )
            self._conn.execute(
                """
                DELETE FROM mcp_feedback
                WHERE id NOT IN (SELECT id FROM mcp_feedback ORDER BY ts DESC LIMIT ?)
                """,
                (max(100, int(max_rows)),),
            )
            self._conn.commit()
        return row

    def list_feedback(
        self,
        *,
        status: str | None = None,
        limit: int = 100,
        since_ts: float | None = None,
    ) -> list[dict[str, Any]]:
        lim = max(1, min(int(limit or 100), 500))
        clauses: list[str] = []
        params: list[Any] = []
        if status and status != "all":
            clauses.append("status = ?")
            params.append(status)
        if since_ts is not None:
            clauses.append("ts >= ?")
            params.append(float(since_ts))
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(lim)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM mcp_feedback {where} ORDER BY ts DESC LIMIT ?",
                tuple(params),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_feedback(self, feedback_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM mcp_feedback WHERE id = ?", (str(feedback_id or ""),)).fetchone()
        return dict(row) if row is not None else None

    def count_open_feedback(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS n FROM mcp_feedback WHERE status = 'open'").fetchone()
        return int(row["n"]) if row is not None else 0

    def resolve_feedback(
        self,
        feedback_id: str,
        *,
        status: str = "resolved",
        resolution_note: str = "",
    ) -> dict[str, Any] | None:
        from .feedback import normalize_feedback_status, sanitize_text

        new_status = normalize_feedback_status(status)
        note = sanitize_text(resolution_note, 500)
        resolved_at = None if new_status == "open" else time.time()
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE mcp_feedback
                SET status = ?, resolution_note = ?, resolved_at = ?
                WHERE id = ?
                """,
                (new_status, note, resolved_at, str(feedback_id or "")),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return None
            row = self._conn.execute("SELECT * FROM mcp_feedback WHERE id = ?", (str(feedback_id or ""),)).fetchone()
        return dict(row) if row is not None else None

    def record_telemetry(
        self,
        *,
        agent_id: str,
        event_type: str,
        tool_name: str = "",
        integration: str = "",
        query: str = "",
        intent: str = "",
        result_count: int = 0,
        error_text: str = "",
        latency_ms: int = 0,
        max_rows: int = 5000,
    ) -> dict[str, Any]:
        from .feedback import normalize_telemetry_event, sanitize_text

        now = time.time()
        etype = normalize_telemetry_event(event_type)
        aid = sanitize_text(agent_id, 120) or "unknown"
        tname = sanitize_text(tool_name, 160)
        integ = sanitize_text(integration, 120)
        q = sanitize_text(query, 240)
        it = sanitize_text(intent, 400)
        err = sanitize_text(error_text, 600)
        rc = max(0, int(result_count or 0))
        lat = max(0, int(latency_ms or 0))
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO mcp_telemetry (
                    ts, agent_id, event_type, tool_name, integration, query, intent, result_count, error_text, latency_ms
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (now, aid, etype, tname, integ, q, it, rc, err, lat),
            )
            row_id = int(cur.lastrowid or 0)
            if row_id and (row_id % 100 == 0):
                self._conn.execute(
                    """
                    DELETE FROM mcp_telemetry
                    WHERE id NOT IN (SELECT id FROM mcp_telemetry ORDER BY id DESC LIMIT ?)
                    """,
                    (max(500, int(max_rows)),),
                )
            self._conn.commit()
        return {
            "id": row_id,
            "ts": now,
            "agent_id": aid,
            "event_type": etype,
            "tool_name": tname,
            "integration": integ,
            "query": q,
            "intent": it,
            "result_count": rc,
            "error_text": err,
            "latency_ms": lat,
        }

    def list_telemetry(
        self,
        *,
        event_type: str | None = None,
        limit: int = 200,
        since_ts: float | None = None,
    ) -> list[dict[str, Any]]:
        lim = max(1, min(int(limit or 200), 1000))
        clauses: list[str] = []
        params: list[Any] = []
        if event_type and event_type != "all":
            clauses.append("event_type = ?")
            params.append(event_type)
        if since_ts is not None:
            clauses.append("ts >= ?")
            params.append(float(since_ts))
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(lim)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM mcp_telemetry {where} ORDER BY id DESC LIMIT ?",
                tuple(params),
            ).fetchall()
        return [dict(r) for r in rows]
