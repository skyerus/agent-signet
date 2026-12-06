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
from pathlib import Path
from typing import Any

ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")


def builtin_integrations_dir() -> Path:
    return Path(__file__).resolve().parents[2] / "integrations"


class IntegrationRegistry:
    """Loads built-in and user-local declarative integration manifests."""

    def __init__(self, data_dir: Path, extra_dirs: list[Path] | None = None) -> None:
        self._data_dir = data_dir
        self._user_dir = data_dir / "integrations"
        self._extra_dirs = list(extra_dirs or [])
        env_dir = os.environ.get("SIGNET_INTEGRATIONS_DIR", "").strip()
        if env_dir:
            self._extra_dirs.append(Path(env_dir).expanduser())

    @property
    def user_dir(self) -> Path:
        return self._user_dir

    def _search_dirs(self) -> list[tuple[str, Path]]:
        dirs: list[tuple[str, Path]] = [("builtin", builtin_integrations_dir())]
        for d in self._extra_dirs:
            dirs.append(("custom", d))
        dirs.append(("user", self._user_dir))
        return dirs

    def list_all(self) -> list[dict[str, Any]]:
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
        return [merged[k] for k in sorted(merged.keys())]

    def get(self, integration_id: str) -> dict[str, Any] | None:
        for item in self.list_all():
            if item["id"] == integration_id:
                return item
        return None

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
        return cleaned
