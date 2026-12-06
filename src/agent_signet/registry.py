"""
Extensible Integration Ontology Registry.

Hierarchy:
  protocol (mcp)
    └── integration manifest (e.g. google-gmail, github, slack, or user-defined my-crm)
          └── account / instance (e.g. personal, work, default)
                └── tool (e.g. send_email, create_pull_request)

Built-in defaults load from `<repo>/integrations/*.json`.
User-defined integrations load from `<data_dir>/integrations/*.json` (and optional
SIGNET_INTEGRATIONS_DIR), overriding or extending defaults without needing upstream changes.
"""

from __future__ import annotations

import json
import os
import re
import threading
from pathlib import Path
from typing import Any

ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")


def builtin_integrations_dir() -> Path:
    return Path(__file__).resolve().parents[2] / "integrations"


class IntegrationRegistry:
    """Loads built-in and user-local declarative integration manifests (mtime-cached)."""

    def __init__(self, data_dir: Path, extra_dirs: list[Path] | None = None) -> None:
        self._data_dir = data_dir
        self._user_dir = data_dir / "integrations"
        self._extra_dirs = list(extra_dirs or [])
        env_dir = os.environ.get("SIGNET_INTEGRATIONS_DIR", "").strip()
        if env_dir:
            self._extra_dirs.append(Path(env_dir).expanduser())
        self._lock = threading.Lock()
        self._cache_sig: tuple[tuple[str, int], ...] | None = None
        self._cache_by_id: dict[str, dict[str, Any]] = {}

    @property
    def user_dir(self) -> Path:
        return self._user_dir

    def _search_dirs(self) -> list[tuple[str, Path]]:
        dirs: list[tuple[str, Path]] = [("builtin", builtin_integrations_dir())]
        for d in self._extra_dirs:
            dirs.append(("custom", d))
        dirs.append(("user", self._user_dir))
        return dirs

    def _dir_signature(self) -> tuple[tuple[str, int], ...]:
        sig: list[tuple[str, int]] = []
        for _, directory in self._search_dirs():
            try:
                st = directory.stat()
                sig.append((str(directory), st.st_mtime_ns))
            except OSError:
                sig.append((str(directory), -1))
        return tuple(sig)

    def _load_index(self) -> dict[str, dict[str, Any]]:
        sig = self._dir_signature()
        with self._lock:
            if self._cache_sig == sig:
                return self._cache_by_id
            merged: dict[str, dict[str, Any]] = {}
            for source, directory in self._search_dirs():
                if not directory.is_dir():
                    continue
                for path in sorted(directory.glob("*.json")):
                    try:
                        data = json.loads(path.read_text("utf-8"))
                        if not isinstance(data, dict) or not data.get("id"):
                            continue
                        data = dict(data)
                        data["source"] = source
                        data["protocol"] = str(data.get("protocol") or "mcp")
                        merged[str(data["id"])] = data
                    except Exception:
                        continue
            self._cache_sig = sig
            self._cache_by_id = merged
            return merged

    def list_all(self) -> list[dict[str, Any]]:
        idx = self._load_index()
        return [idx[k] for k in sorted(idx.keys())]

    def get(self, integration_id: str) -> dict[str, Any] | None:
        return self._load_index().get(integration_id)

    def save_user_manifest(self, manifest: dict[str, Any]) -> dict[str, Any]:
        """Validate and persist a custom integration manifest in the user's local integrations dir."""
        iid = str(manifest.get("id") or "").strip().lower()
        if not ID_PATTERN.match(iid):
            raise ValueError("Integration 'id' must match ^[a-z0-9][a-z0-9-]{0,62}$ (lowercase alphanumeric + hyphens).")
        cleaned = {
            "id": iid,
            "display_name": str(manifest.get("display_name") or iid),
            "protocol": str(manifest.get("protocol") or "mcp"),
            "category": str(manifest.get("category") or "custom"),
            "description": str(manifest.get("description") or ""),
            "auth": dict(manifest.get("auth") or {"type": "none"}),
            "default_transport": dict(manifest.get("default_transport") or {"type": "http"}),
            "plain_english_guidance": str(manifest.get("plain_english_guidance") or ""),
        }
        if manifest.get("hard_confirm"):
            cleaned["hard_confirm"] = list(manifest["hard_confirm"])
        self._user_dir.mkdir(parents=True, exist_ok=True)
        out_path = self._user_dir / f"{iid}.json"
        out_path.write_text(json.dumps(cleaned, indent=2) + "\n", encoding="utf-8")
        cleaned["source"] = "user"
        with self._lock:
            self._cache_sig = None
        return cleaned
