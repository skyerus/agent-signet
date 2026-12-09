"""
Trusted standing user-rule loader for Agent Signet's Alignment Judge.

Loads standing user-authored instructions strictly from trusted local user-owned
config locations (never from untrusted repository working trees, webpages, or tool
outputs):
  - Harness-level global rule files under the user's home directory:
      * Antigravity / T3 Code: ~/.gemini/AGENTS.md, ~/.gemini/config/AGENTS.md,
        ~/.gemini/config/rules/*.md, and active T3 profile config/AGENTS.md + rules/*.md
      * Codex CLI:             ~/.codex/AGENTS.md, ~/.codex/AGENTS.override.md
      * Claude Code:           ~/.claude/CLAUDE.md, ~/.claude/rules/*.md
      * Hermes:                $HERMES_HOME/AGENTS.md, $HERMES_HOME/rules/*.md
  - Agent Signet's own data directory:
      * <data_dir>/trusted_rules.md, <data_dir>/rules/*.md
  - Explicit operator/user env override:
      * SIGNET_TRUSTED_RULES_PATHS (os.pathsep-delimited files or directories)

Disable auto-discovery with SIGNET_TRUSTED_RULES=0.
"""

from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import Any


DEFAULT_MAX_FILE_CHARS = 16_000
DEFAULT_MAX_TOTAL_CHARS = 24_000
_DISABLED_VALUES = frozenset({"0", "false", "off", "no", "none"})
_RULE_EXTENSIONS = frozenset({".md", ".markdown", ".txt"})


def _parse_max_chars(env: Mapping[str, str], default: int) -> int:
    raw = str(env.get("SIGNET_TRUSTED_RULES_MAX_CHARS") or "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
        if val > 0:
            return min(val, 100_000)
    except ValueError:
        pass
    return default


def _truncate_rule_text(text: str, max_chars: int) -> str:
    cleaned = text.strip()
    if len(cleaned) <= max_chars:
        return cleaned
    marker = "\n...[truncated]..."
    keep = max(64, max_chars - len(marker))
    return cleaned[:keep].rstrip() + marker


def _strip_source_header(entry: str) -> str:
    """Return body text without a leading `[source: ...]` line for body-level dedup."""
    lines = entry.splitlines()
    if lines and lines[0].startswith("[source:") and lines[0].endswith("]"):
        return "\n".join(lines[1:]).strip()
    return entry.strip()


def normalize_trusted_rules(
    raw: Any,
    *,
    max_file_chars: int = DEFAULT_MAX_FILE_CHARS,
    max_total_chars: int = DEFAULT_MAX_TOTAL_CHARS,
) -> list[str]:
    """
    Normalize a list of trusted standing rule entries (strings or `{source, content}` dicts)
    into bounded, deduplicated strings suitable for the Alignment Judge payload.
    """
    if not raw:
        return []
    items = [raw] if isinstance(raw, (str, dict)) else (list(raw) if isinstance(raw, (list, tuple)) else [])
    if not items:
        return []

    out: list[str] = []
    seen_bodies: set[str] = set()
    used_chars = 0

    for item in items:
        if isinstance(item, dict):
            src = str(item.get("source") or item.get("path") or "").strip()
            body = str(item.get("content") or item.get("text") or "").strip()
            if not body:
                continue
            text = f"[source: {src}]\n{body}" if src else body
        elif isinstance(item, str):
            text = item.strip()
            if not text:
                continue
        else:
            continue

        body_norm = _strip_source_header(text)
        if not body_norm:
            continue
        body_hash = hashlib.sha256(body_norm.encode("utf-8")).hexdigest()
        if body_hash in seen_bodies:
            continue

        bounded = _truncate_rule_text(text, max_file_chars)
        remaining = max_total_chars - used_chars
        if remaining <= 0:
            break
        if len(bounded) > remaining:
            if remaining < 128:
                break
            bounded = _truncate_rule_text(bounded, remaining)

        seen_bodies.add(body_hash)
        out.append(bounded)
        used_chars += len(bounded)
    return out


def merge_trusted_rules(
    *rule_lists: list[str] | None,
    max_file_chars: int = DEFAULT_MAX_FILE_CHARS,
    max_total_chars: int = DEFAULT_MAX_TOTAL_CHARS,
) -> list[str]:
    """Merge multiple trusted-rule lists in priority order with content-hash deduplication."""
    combined: list[Any] = []
    for lst in rule_lists:
        if lst:
            combined.extend(lst)
    return normalize_trusted_rules(combined, max_file_chars=max_file_chars, max_total_chars=max_total_chars)


def hash_trusted_rules(rules: list[str] | None) -> str:
    """Stable SHA-256 digest of normalized trusted rules for stateful ACP session cache tracking."""
    if not rules:
        return ""
    h = hashlib.sha256()
    for r in rules:
        h.update(str(r).encode("utf-8"))
        h.update(b"\x00")
    return h.hexdigest()[:24]


def _is_safe_posix_stat(st: os.stat_result, allowed_uids: set[int]) -> bool:
    if st.st_uid not in allowed_uids:
        return False
    if bool(st.st_mode & stat.S_IWOTH):
        return False
    return True


def _is_safe_rule_file(path: Path) -> Path | None:
    """
    Verify that `path` points to a readable regular file owned by the current user (or root)
    and is not writable by other users (nor located in a world-writable directory).
    Returns the resolved Path if safe, otherwise None.
    """
    try:
        if not path.exists():
            return None
        resolved = path.resolve(strict=True)
        if not resolved.is_file():
            return None
        if os.name == "posix":
            allowed_uids = {os.getuid(), 0}
            if path.is_symlink():
                # POSIX/Linux symlinks always report 0o777 mode bits (including S_IWOTH);
                # verify symlink ownership and symlink parent directory writability instead.
                if path.lstat().st_uid not in allowed_uids:
                    return None
                if not _is_safe_posix_stat(path.parent.stat(), allowed_uids):
                    return None
            target_st = resolved.stat()
            if not _is_safe_posix_stat(target_st, allowed_uids):
                return None
            parent_st = resolved.parent.stat()
            if not _is_safe_posix_stat(parent_st, allowed_uids):
                return None
        return resolved
    except OSError:
        return None


def _display_path(path: Path, home: Path) -> str:
    try:
        rel = path.relative_to(home)
        return "~/" + rel.as_posix()
    except ValueError:
        return path.as_posix()


def _infer_antigravity_profile_config_dir(transcript_path: str, home: Path) -> Path | None:
    """
    For T3 Code / custom Antigravity profiles whose transcript lives under $HOME
    (e.g. ~/.t3/userdata/providers/antigravity/<id>/antigravity-acp/brain/.../transcript.jsonl),
    locate the sibling `config/` directory strictly inside `home`.
    """
    if not transcript_path:
        return None
    try:
        tpath = Path(transcript_path).expanduser().resolve()
        home_resolved = home.resolve()
        if home_resolved not in tpath.parents:
            return None
        for ancestor in tpath.parents:
            if ancestor == home_resolved or home_resolved not in ancestor.parents:
                break
            if ancestor.name in ("antigravity-acp", "antigravity-cli"):
                cfg_dir = ancestor.parent / "config"
                if cfg_dir.is_dir() and home_resolved in cfg_dir.resolve().parents:
                    return cfg_dir
    except OSError:
        return None
    return None


def _expand_rule_candidate(path: Path) -> list[Path]:
    """Return a single file or sorted markdown/text files inside a directory (non-recursive)."""
    try:
        if path.is_dir():
            files = [
                child
                for child in sorted(path.iterdir(), key=lambda p: p.name.lower())
                if child.is_file() and child.suffix.lower() in _RULE_EXTENSIONS and not child.name.startswith(".")
            ]
            return files
        if path.is_file():
            return [path]
    except OSError:
        pass
    return []


def _collect_candidate_paths(
    *,
    harness: str,
    transcript_path: str,
    data_dir: Path,
    home: Path,
    env: Mapping[str, str],
    include_harness_defaults: bool,
) -> list[Path]:
    candidates: list[Path] = []

    # 1. Explicit user/operator paths via SIGNET_TRUSTED_RULES_PATHS
    explicit_raw = str(env.get("SIGNET_TRUSTED_RULES_PATHS") or "").strip()
    if explicit_raw:
        for part in explicit_raw.split(os.pathsep):
            entry = part.strip()
            if entry:
                candidates.extend(_expand_rule_candidate(Path(entry).expanduser()))

    # 2. Agent Signet's own trusted rules location (<data_dir>/trusted_rules.md & <data_dir>/rules/*.md)
    candidates.extend(_expand_rule_candidate(data_dir / "trusted_rules.md"))
    candidates.extend(_expand_rule_candidate(data_dir / "rules"))

    if not include_harness_defaults:
        return candidates

    h = (harness or "").strip().lower()
    want_all = h not in ("antigravity", "codex", "claude", "hermes")

    if h == "antigravity" or want_all:
        profile_cfg = _infer_antigravity_profile_config_dir(transcript_path, home)
        if profile_cfg is not None:
            candidates.extend(_expand_rule_candidate(profile_cfg / "AGENTS.md"))
            candidates.extend(_expand_rule_candidate(profile_cfg / "rules"))
        candidates.extend(_expand_rule_candidate(home / ".gemini" / "AGENTS.md"))
        candidates.extend(_expand_rule_candidate(home / ".gemini" / "config" / "AGENTS.md"))
        candidates.extend(_expand_rule_candidate(home / ".gemini" / "config" / "rules"))

    if h == "codex" or want_all:
        candidates.extend(_expand_rule_candidate(home / ".codex" / "AGENTS.md"))
        candidates.extend(_expand_rule_candidate(home / ".codex" / "AGENTS.override.md"))

    if h == "claude" or want_all:
        candidates.extend(_expand_rule_candidate(home / ".claude" / "CLAUDE.md"))
        candidates.extend(_expand_rule_candidate(home / ".claude" / "rules"))

    if h == "hermes" or want_all:
        hermes_home = str(env.get("HERMES_HOME") or "").strip()
        if hermes_home:
            hpath = Path(hermes_home).expanduser()
            candidates.extend(_expand_rule_candidate(hpath / "AGENTS.md"))
            candidates.extend(_expand_rule_candidate(hpath / "rules"))

    return candidates


def load_trusted_user_rules(
    *,
    harness: str = "",
    transcript_path: str = "",
    data_dir: Path | None = None,
    home_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
    include_harness_defaults: bool = True,
    max_file_chars: int = DEFAULT_MAX_FILE_CHARS,
    max_total_chars: int | None = None,
) -> list[str]:
    """
    Discover and read trusted standing user rules from user-owned global config files.
    Never reads from the current working directory or repository working trees.
    """
    eff_env = os.environ if env is None else env
    flag = str(eff_env.get("SIGNET_TRUSTED_RULES") or "").strip().lower()
    if flag in _DISABLED_VALUES:
        return []

    home = (home_dir if home_dir is not None else Path.home()).expanduser()
    resolved_data_dir = (
        data_dir
        if data_dir is not None
        else Path(str(eff_env.get("SIGNET_DATA_DIR") or (home / ".agent-signet"))).expanduser()
    )
    budget = max_total_chars if max_total_chars is not None else _parse_max_chars(eff_env, DEFAULT_MAX_TOTAL_CHARS)

    candidates = _collect_candidate_paths(
        harness=harness,
        transcript_path=transcript_path,
        data_dir=resolved_data_dir,
        home=home,
        env=eff_env,
        include_harness_defaults=include_harness_defaults,
    )

    seen_realpaths: set[Path] = set()
    entries: list[str] = []
    for cand in candidates:
        real = _is_safe_rule_file(cand)
        if real is None or real in seen_realpaths:
            continue
        seen_realpaths.add(real)
        try:
            content = real.read_text("utf-8", errors="replace").strip()
        except OSError:
            continue
        if not content:
            continue
        label = _display_path(cand, home)
        entries.append(f"[source: {label}]\n{content}")

    return normalize_trusted_rules(entries, max_file_chars=max_file_chars, max_total_chars=budget)


def load_server_trusted_rules(
    data_dir: Path,
    *,
    env: Mapping[str, str] | None = None,
    max_file_chars: int = DEFAULT_MAX_FILE_CHARS,
    max_total_chars: int | None = None,
) -> list[str]:
    """
    Server-side standing rule loader for Signet Hub and Local Guard daemons.
    Loads only `<data_dir>/trusted_rules.md`, `<data_dir>/rules/*.md`, and explicit
    `SIGNET_TRUSTED_RULES_PATHS` so isolated/test data directories never pull in
    unrelated host harness files.
    """
    return load_trusted_user_rules(
        data_dir=data_dir,
        env=env,
        include_harness_defaults=False,
        max_file_chars=max_file_chars,
        max_total_chars=max_total_chars,
    )
