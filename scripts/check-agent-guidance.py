#!/usr/bin/env python3
"""
Automated structural, documentation, and domain-invariant checker for Agent Signet.

100% Python 3.11+ standard library only (zero third-party runtime dependencies).
Every check function accepts `repo_root: Path` and returns `list[str]` of error
messages (empty list == pass), so both CLI runs and negative unit tests in
`tests/test_repo_invariants.py` exercise the exact same validation logic.
"""

from __future__ import annotations

import argparse
import ast
import importlib.util
import inspect
import json
import os
import re
import subprocess
import sys
import tomllib
import urllib.parse
from pathlib import Path
from typing import Any

# Default root AGENTS.md byte budget (tightened/enforced after Step 3/4 pruning).
DEFAULT_MAX_AGENTS_BYTES = 2400

# Explicit allowlist of strictly optional third-party imports permitted inside try/except.
ALLOWED_OPTIONAL_THIRD_PARTY = frozenset({"PIL", "cryptography", "hermes_cli"})

# Explicit allowlist for lazy runtime cross-layer imports from src/agent_signet -> adapters.
ALLOWED_LAZY_CORE_ADAPTER_IMPORTS: dict[str, set[str]] = {
    "src/agent_signet/box.py": {"adapters.codemode_bridge"},
}

# Explicit allowlist for the 5 legacy manifests using `policy` instead of `plain_english_guidance`
# and omitting `default_transport`. All new manifests MUST use the full schema.
LEGACY_POLICY_ONLY_MANIFESTS = frozenset(
    {
        "google-analytics",
        "google-search-console",
        "netlify",
        "porkbun",
        "sentry",
    }
)

VALID_TRANSPORT_TYPES = frozenset({"http", "stdio", "builtin_demo", "peer_rpc"})

# Baseline CUA read-only browser_* parity gap in adapters/hermes/__init__.py.
# Tighten to empty set once Hermes CUA browser_* actions are synced with pretool_hook.py.
KNOWN_HERMES_CUA_PARITY_GAPS = frozenset(
    {
        "browser_extract",
        "browser_get_state",
        "browser_get_text",
        "browser_hover",
        "browser_list_tabs",
        "browser_query_dom",
        "browser_screenshot",
        "browser_scroll",
        "browser_snapshot",
        "browser_state",
        "browser_tabs",
        "browser_wait",
    }
)

MANIFEST_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
SKILL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")

FORBIDDEN_EXACT_NAMES = frozenset(
    {
        ".env",
        "admin.token",
        "signet.token",
        "vault.db",
        "signet.db",
        ".ds_store",
    }
)
FORBIDDEN_SUFFIXES = (".key", ".pem", ".p12", ".pfx", ".sqlite", ".sqlite3", ".token")
ALLOWED_ENV_TEMPLATES = frozenset({".env.example", ".env.sample", ".env.template"})

_MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\n]+)\)")
_HTML_ASSET_RE = re.compile(r"""(?:src|srcset|href)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_CLI_INVOCATION_RE = re.compile(
    r"""(?<![A-Za-z0-9_./-])(?:agent-signet|python3?\s+-m\s+agent_signet)(?:\s+--data-dir\s+\S+)?\s+([a-z][a-z0-9-]*)(?:\s+([a-z][a-z0-9-]*))?"""
)
_PERSONAL_PATH_RE = re.compile(
    r"""(?<![A-Za-z0-9_])(?:/Users/|/home/|C:\\Users\\)([A-Za-z0-9._-]+)(?:/|\\)"""
)
_GENERIC_HOME_USERS = frozenset({"user", "your-user", "username", "example", "alice", "bob", "runner", "ubuntu"})
_FORBIDDEN_DETECT_NETWORK_ROOTS = frozenset({"socket", "urllib", "http"})


def _list_repo_files(repo_root: Path) -> list[Path]:
    """Return tracked files via `git ls-files` when inside a git checkout, else walk files."""
    if (repo_root / ".git").exists():
        try:
            proc = subprocess.run(
                ["git", "-C", str(repo_root), "ls-files", "-z"],
                capture_output=True,
                check=True,
            )
            rel_paths = [p for p in proc.stdout.decode("utf-8", errors="replace").split("\0") if p]
            return [repo_root / rp for rp in rel_paths]
        except Exception:
            pass

    out: list[Path] = []
    skip_dirs = {".git", "__pycache__", ".venv", "venv", "node_modules", ".pytest_cache"}
    for dirpath, dirnames, filenames in os.walk(repo_root, followlinks=False):
        dirnames[:] = [d for d in sorted(dirnames) if d not in skip_dirs]
        dp = Path(dirpath)
        for d in list(dirnames):
            cand = dp / d
            if cand.is_symlink():
                out.append(cand)
                dirnames.remove(d)
        for fn in sorted(filenames):
            out.append(dp / fn)
    return out


def _strip_markdown_code(text: str) -> str:
    """Remove fenced code blocks and inline code spans to avoid false-positive link matches."""
    lines: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in text.splitlines():
        stripped = line.lstrip()
        m = re.match(r"^(`{3,}|~{3,})", stripped)
        if m:
            tok = m.group(1)
            if not in_fence:
                in_fence = True
                fence_char = tok[0]
                fence_len = len(tok)
                continue
            if tok[0] == fence_char and len(tok) >= fence_len and stripped[len(tok) :].strip() == "":
                in_fence = False
                continue
        if not in_fence:
            lines.append(re.sub(r"`[^`\n]+`", "", line))
    return "\n".join(lines)


def _guidance_markdown_files(repo_root: Path) -> list[Path]:
    candidates: list[Path] = []
    for name in ("AGENTS.md", "CONTRIBUTING.md", "README.md"):
        p = repo_root / name
        if p.exists() and not p.is_symlink():
            candidates.append(p)
    for subdir in ("docs", "skills", ".agents/skills"):
        d = repo_root / subdir
        if d.is_dir():
            for md in sorted(d.rglob("*.md")):
                if not md.is_symlink():
                    candidates.append(md)
    seen: set[Path] = set()
    unique: list[Path] = []
    for p in candidates:
        resolved = p.resolve()
        if resolved not in seen:
            seen.add(resolved)
            unique.append(p)
    return unique


def check_broken_symlinks(repo_root: Path) -> list[str]:
    """Fail on any broken symlink or symlink escaping the repository root."""
    errors: list[str] = []
    root_resolved = repo_root.resolve()
    paths = list(_list_repo_files(repo_root))
    # Also explicitly inspect CLAUDE.md and .claude/skills/* even if untracked in temp repos
    for extra in (repo_root / "CLAUDE.md",):
        if os.path.lexists(extra) and extra not in paths:
            paths.append(extra)
    claude_skills = repo_root / ".claude" / "skills"
    if claude_skills.is_dir():
        for child in sorted(claude_skills.iterdir()):
            if child not in paths:
                paths.append(child)

    seen: set[Path] = set()
    for path in paths:
        if path in seen:
            continue
        seen.add(path)
        if not path.is_symlink():
            continue
        rel = path.relative_to(repo_root)
        target = os.readlink(path)
        if not path.exists():
            errors.append(f"Broken symlink: {rel} -> {target}")
            continue
        try:
            resolved = path.resolve(strict=True)
            resolved.relative_to(root_resolved)
        except ValueError:
            errors.append(f"Symlink escapes repository root: {rel} -> {target}")
        except OSError as exc:
            errors.append(f"Unresolvable symlink {rel} -> {target}: {exc}")
    return errors


def check_forbidden_runtime_files(repo_root: Path) -> list[str]:
    """Fail if secrets, runtime tokens, SQLite DBs, or private clone-local AGENTS.md are tracked."""
    errors: list[str] = []
    for path in _list_repo_files(repo_root):
        try:
            rel = path.relative_to(repo_root).as_posix()
        except ValueError:
            continue
        name_low = path.name.lower()
        if rel == "info/AGENTS.md" or rel.endswith("/.git/info/AGENTS.md"):
            errors.append(f"Private clone-local guidance must never be tracked: {rel}")
            continue
        if name_low in ALLOWED_ENV_TEMPLATES:
            continue
        if name_low in FORBIDDEN_EXACT_NAMES or name_low.startswith(".env."):
            errors.append(f"Forbidden runtime/secret file tracked in repo: {rel}")
            continue
        if any(name_low.endswith(suf) for suf in FORBIDDEN_SUFFIXES):
            errors.append(f"Forbidden secret/database artifact tracked in repo: {rel}")
    return errors


def check_root_guidance(
    repo_root: Path,
    *,
    max_agents_bytes: int = DEFAULT_MAX_AGENTS_BYTES,
    skip_budget: bool = False,
    require_agents_md: bool = True,
    require_claude_symlink: bool = True,
) -> list[str]:
    """Verify root AGENTS.md byte budget and CLAUDE.md single-source symlink hygiene."""
    errors: list[str] = []
    agents_md = repo_root / "AGENTS.md"
    claude_md = repo_root / "CLAUDE.md"

    agents_present = os.path.lexists(agents_md)
    if not agents_present:
        if require_agents_md:
            errors.append("Missing canonical root AGENTS.md.")
    else:
        if agents_md.is_symlink():
            errors.append("AGENTS.md must be a canonical regular file, not a symlink.")
        elif not agents_md.is_file():
            errors.append("AGENTS.md exists but is not a regular file.")
        else:
            raw = agents_md.read_bytes()
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                errors.append(f"AGENTS.md is not valid UTF-8: {exc}")
                text = ""
            if not text.strip():
                errors.append("AGENTS.md must not be empty.")
            if not skip_budget and len(raw) > max_agents_bytes:
                errors.append(
                    f"AGENTS.md is {len(raw)} bytes, exceeding budget of {max_agents_bytes} bytes "
                    "(pass --skip-budget only for verbose benchmark arms)."
                )

    if os.path.lexists(claude_md):
        if not claude_md.is_symlink():
            errors.append("CLAUDE.md must be a symlink to AGENTS.md (no duplicated root instructions).")
        else:
            target = os.readlink(claude_md)
            if not claude_md.exists():
                errors.append(f"CLAUDE.md is a broken symlink -> {target}")
            elif target != "AGENTS.md" or not agents_md.exists() or claude_md.resolve() != agents_md.resolve():
                errors.append(
                    f"CLAUDE.md symlink must point directly to AGENTS.md (got -> {target})."
                )
    elif require_claude_symlink:
        errors.append("Missing CLAUDE.md symlink pointing to AGENTS.md.")
    return errors


def _parse_yaml_frontmatter(text: str) -> tuple[dict[str, str] | None, str | None]:
    """Stdlib-only parser for YAML frontmatter (`name` and `description`) in SKILL.md."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return None, "missing opening '---' YAML frontmatter delimiter"
    end_idx = -1
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end_idx = i
            break
    if end_idx == -1:
        return None, "missing closing '---' YAML frontmatter delimiter"

    fm_lines = lines[1:end_idx]
    fields: dict[str, str] = {}
    i = 0
    while i < len(fm_lines):
        raw = fm_lines[i]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        if raw[0].isspace():
            i += 1
            continue
        if ":" not in raw:
            return None, f"malformed YAML frontmatter line: {raw!r}"
        key, val = raw.split(":", 1)
        key = key.strip()
        val = val.strip()
        if val in (">", "|", ">-", "|-"):
            block_parts: list[str] = []
            i += 1
            while i < len(fm_lines) and (not fm_lines[i].strip() or fm_lines[i][0].isspace()):
                if fm_lines[i].strip():
                    block_parts.append(fm_lines[i].strip())
                i += 1
            fields[key] = " ".join(block_parts).strip()
            continue
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        fields[key] = val.strip()
        i += 1
    return fields, None


def check_skill_single_source(repo_root: Path) -> list[str]:
    """Validate .agents/skills/<name>/SKILL.md frontmatter and .claude/skills/<name> symlinks."""
    errors: list[str] = []
    agents_skills = repo_root / ".agents" / "skills"
    claude_skills = repo_root / ".claude" / "skills"

    canonical_skills: dict[str, Path] = {}
    if agents_skills.exists():
        if not agents_skills.is_dir():
            errors.append(".agents/skills must be a directory.")
        else:
            for entry in sorted(agents_skills.iterdir()):
                if entry.name.startswith("."):
                    continue
                if entry.is_symlink():
                    errors.append(f".agents/skills/{entry.name} must be canonical directory, not a symlink.")
                    continue
                if not entry.is_dir():
                    continue
                skill_name = entry.name
                canonical_skills[skill_name] = entry.resolve()
                if not SKILL_NAME_RE.match(skill_name):
                    errors.append(f"Skill directory name '{skill_name}' must match {SKILL_NAME_RE.pattern}.")
                skill_md = entry / "SKILL.md"
                if not os.path.lexists(skill_md):
                    errors.append(f"Missing canonical SKILL.md in .agents/skills/{skill_name}/.")
                    continue
                if skill_md.is_symlink():
                    errors.append(f".agents/skills/{skill_name}/SKILL.md must be a regular file, not a symlink.")
                    continue
                text = skill_md.read_text("utf-8", errors="replace")
                fm, fm_err = _parse_yaml_frontmatter(text)
                if fm_err or fm is None:
                    errors.append(f".agents/skills/{skill_name}/SKILL.md: {fm_err}.")
                    continue
                fm_name = fm.get("name", "")
                fm_desc = fm.get("description", "")
                if not fm_name:
                    errors.append(f".agents/skills/{skill_name}/SKILL.md missing frontmatter 'name'.")
                elif fm_name != skill_name:
                    errors.append(
                        f".agents/skills/{skill_name}/SKILL.md frontmatter name '{fm_name}' != directory '{skill_name}'."
                    )
                if not fm_desc:
                    errors.append(f".agents/skills/{skill_name}/SKILL.md missing non-empty frontmatter 'description'.")

    if claude_skills.exists():
        if not claude_skills.is_dir():
            errors.append(".claude/skills must be a directory.")
        else:
            for entry in sorted(claude_skills.iterdir()):
                if entry.name.startswith("."):
                    continue
                rel = entry.relative_to(repo_root)
                if not entry.is_symlink():
                    errors.append(
                        f"{rel} must be a symlink to .agents/skills/{entry.name} (duplicate skill copy forbidden)."
                    )
                    continue
                if not entry.exists():
                    errors.append(f"{rel} is a broken symlink -> {os.readlink(entry)}")
                    continue
                resolved = entry.resolve()
                expected = canonical_skills.get(entry.name)
                if expected is None or resolved != expected:
                    errors.append(
                        f"{rel} symlink must target .agents/skills/{entry.name} (resolved to {resolved})."
                    )
    return errors


def _normalize_md_target(raw: str) -> str:
    target = raw.strip()
    if target.startswith("<") and ">" in target:
        target = target[1 : target.index(">")].strip()
    else:
        # Strip optional markdown link title: path "title"
        target = target.split()[0].strip() if target.split() else ""
    return target


def _is_external_or_anchor(target: str) -> bool:
    if not target or target.startswith("#"):
        return True
    low = target.lower()
    return low.startswith(("http://", "https://", "mailto:", "tel:", "data:", "javascript:"))


def check_markdown_links(repo_root: Path) -> list[str]:
    """Verify every relative markdown link and HTML asset reference resolves inside repo_root."""
    errors: list[str] = []
    root_resolved = repo_root.resolve()
    for md_path in _guidance_markdown_files(repo_root):
        rel_md = md_path.relative_to(repo_root)
        stripped = _strip_markdown_code(md_path.read_text("utf-8", errors="replace"))
        raw_targets: list[str] = []
        for m in _MD_LINK_RE.finditer(stripped):
            raw_targets.append(_normalize_md_target(m.group(1)))
        for m in _HTML_ASSET_RE.finditer(stripped):
            # srcset may have comma-separated entries with descriptors
            for part in m.group(1).split(","):
                tok = part.strip().split()[0] if part.strip() else ""
                if tok:
                    raw_targets.append(tok)

        for target in raw_targets:
            if _is_external_or_anchor(target):
                continue
            path_part = target.split("#", 1)[0].split("?", 1)[0]
            if not path_part:
                continue
            decoded = urllib.parse.unquote(path_part)
            if decoded.startswith("/"):
                resolved_cand = (repo_root / decoded.lstrip("/")).resolve()
            else:
                resolved_cand = (md_path.parent / decoded).resolve()
            try:
                resolved_cand.relative_to(root_resolved)
            except ValueError:
                errors.append(f"{rel_md}: relative link escapes repo root: {target!r}")
                continue
            if not resolved_cand.exists():
                errors.append(f"{rel_md}: broken relative link/asset: {target!r}")
    return errors


def _extract_cli_subcommands(cli_path: Path) -> tuple[set[str], dict[str, set[str]]]:
    """AST-parse cli.py `add_parser(...)` calls into (top_level_cmds, nested_cmds_by_parent)."""
    tree = ast.parse(cli_path.read_text("utf-8"), filename=str(cli_path))
    var_to_parent: dict[str, str] = {}
    subparser_var_to_cmd: dict[str, str] = {}
    top_cmds: set[str] = set()
    nested: dict[str, set[str]] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            lhs = node.targets[0].id
            call = node.value
            if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute):
                attr = call.func.attr
                if attr == "add_parser" and call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
                    cmd_name = call.args[0].value
                    recv = call.func.value.id if isinstance(call.func.value, ast.Name) else ""
                    if recv in subparser_var_to_cmd:
                        nested.setdefault(subparser_var_to_cmd[recv], set()).add(cmd_name)
                    else:
                        top_cmds.add(cmd_name)
                        var_to_parent[lhs] = cmd_name
                elif attr == "add_subparsers" and isinstance(call.func.value, ast.Name):
                    parent_var = call.func.value.id
                    if parent_var in var_to_parent:
                        subparser_var_to_cmd[lhs] = var_to_parent[parent_var]
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            call = node.value
            if (
                isinstance(call.func, ast.Attribute)
                and call.func.attr == "add_parser"
                and call.args
                and isinstance(call.args[0], ast.Constant)
                and isinstance(call.args[0].value, str)
                and isinstance(call.func.value, ast.Name)
            ):
                cmd_name = call.args[0].value
                recv = call.func.value.id
                if recv in subparser_var_to_cmd:
                    nested.setdefault(subparser_var_to_cmd[recv], set()).add(cmd_name)
                else:
                    top_cmds.add(cmd_name)
    return top_cmds, nested


def _extract_code_segments(text: str) -> list[str]:
    """Extract fenced code block lines and inline code spans from markdown text."""
    segments: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in text.splitlines():
        stripped = line.lstrip()
        m = re.match(r"^(`{3,}|~{3,})", stripped)
        if m:
            tok = m.group(1)
            if not in_fence:
                in_fence = True
                fence_char = tok[0]
                fence_len = len(tok)
                continue
            if tok[0] == fence_char and len(tok) >= fence_len and stripped[len(tok) :].strip() == "":
                in_fence = False
                continue
        if in_fence:
            # Strip shell comments inside fenced blocks
            code_line = stripped.split("#", 1)[0].strip()
            if code_line:
                segments.append(code_line)
        else:
            for inline in re.findall(r"`([^`\n]+)`", line):
                segments.append(inline.strip())
    return segments


def check_doc_hygiene_and_cli_refs(repo_root: Path, *, strict_docs: bool = True) -> list[str]:
    """Validate documented CLI subcommands, deploy/ table completeness, and strict-doc bans."""
    errors: list[str] = []
    cli_path = repo_root / "src" / "agent_signet" / "cli.py"
    top_cmds: set[str] = set()
    nested_cmds: dict[str, set[str]] = {}
    if cli_path.is_file():
        top_cmds, nested_cmds = _extract_cli_subcommands(cli_path)

    for md_path in _guidance_markdown_files(repo_root):
        rel_md = md_path.relative_to(repo_root)
        text = md_path.read_text("utf-8", errors="replace")

        if strict_docs and "hard_confirm_tools" in text:
            errors.append(
                f"{rel_md}: mentions forbidden stale key 'hard_confirm_tools' (must be 'hard_confirm')."
            )

        if strict_docs:
            for m in _PERSONAL_PATH_RE.finditer(text):
                uname = m.group(1).lower()
                if uname not in _GENERIC_HOME_USERS:
                    errors.append(
                        f"{rel_md}: contains hardcoded personal home path '{m.group(0)}' (use ~ or a generic placeholder)."
                    )

        if top_cmds:
            for seg in _extract_code_segments(text):
                for m in _CLI_INVOCATION_RE.finditer(seg):
                    cmd = m.group(1)
                    sub = m.group(2)
                    if cmd not in top_cmds:
                        errors.append(f"{rel_md}: references unknown CLI subcommand 'agent-signet {cmd}'.")
                    elif sub and cmd in nested_cmds and sub not in nested_cmds[cmd]:
                        errors.append(
                            f"{rel_md}: references unknown CLI nested subcommand 'agent-signet {cmd} {sub}'."
                        )

    readme = repo_root / "README.md"
    deploy_dir = repo_root / "deploy"
    if readme.is_file() and deploy_dir.is_dir():
        readme_text = readme.read_text("utf-8", errors="replace")
        # Enforce deploy/ completeness whenever README documents a deployment templates table
        if "Deployment templates" in readme_text:
            for item in sorted(deploy_dir.rglob("*")):
                if (
                    not item.is_file()
                    or item.name.startswith(".")
                    or "__pycache__" in item.parts
                    or item.suffix in (".pyc", ".pyo")
                ):
                    continue
                rel_deploy = item.relative_to(repo_root).as_posix()
                if rel_deploy not in readme_text:
                    errors.append(f"README.md: missing link/reference to deployment template '{rel_deploy}'.")
    return errors


def _parse_min_python_version(spec: str) -> tuple[int, int] | None:
    m = re.search(r">=\s*(\d+)\.(\d+)", spec or "")
    if not m:
        return None
    return int(m.group(1)), int(m.group(2))


_PY_AST_CACHE: dict[tuple[str, int, int], ast.AST] = {}


def _parse_py_cached(py: Path, rel: str) -> ast.AST:
    st = py.stat()
    key = (str(py.resolve()), st.st_mtime_ns, st.st_size)
    cached = _PY_AST_CACHE.get(key)
    if cached is not None:
        return cached
    tree = ast.parse(py.read_text("utf-8"), filename=rel)
    if len(_PY_AST_CACHE) > 256:
        _PY_AST_CACHE.clear()
    _PY_AST_CACHE[key] = tree
    return tree


def check_zero_runtime_deps(repo_root: Path) -> list[str]:
    """Enforce zero runtime dependencies in pyproject.toml and stdlib-only imports in src/ & adapters/."""
    errors: list[str] = []
    pyproject = repo_root / "pyproject.toml"
    if pyproject.is_file():
        try:
            data = tomllib.loads(pyproject.read_text("utf-8"))
        except Exception as exc:
            errors.append(f"pyproject.toml failed to parse: {exc}")
            data = {}
        proj = data.get("project") if isinstance(data, dict) else {}
        if isinstance(proj, dict):
            deps = proj.get("dependencies")
            if deps not in ([], None):
                errors.append(f"pyproject.toml project.dependencies must be empty [], got: {deps!r}")
            req_py = str(proj.get("requires-python") or "")
            ver = _parse_min_python_version(req_py)
            if ver is None or ver < (3, 11):
                errors.append(f"pyproject.toml requires-python must be >=3.11, got: {req_py!r}")

    stdlib = set(sys.stdlib_module_names) | {"__future__"}
    local_pkgs = {"agent_signet", "adapters"}

    scan_roots = [repo_root / "src" / "agent_signet", repo_root / "adapters", repo_root / "scripts"]
    for scan_root in scan_roots:
        if not scan_root.is_dir():
            continue
        for py in sorted(scan_root.rglob("*.py")):
            rel = py.relative_to(repo_root).as_posix()
            try:
                tree = _parse_py_cached(py, rel)
            except SyntaxError as exc:
                errors.append(f"{rel}: syntax error: {exc}")
                continue

            def _walk(node: ast.AST, in_try: bool) -> None:
                if isinstance(node, ast.Try):
                    for stmt in node.body:
                        _walk(stmt, True)
                    for handler in node.handlers:
                        for stmt in handler.body:
                            _walk(stmt, in_try)
                    for stmt in node.orelse + node.finalbody:
                        _walk(stmt, in_try)
                    return

                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        if top in stdlib or top in local_pkgs:
                            continue
                        if top in ALLOWED_OPTIONAL_THIRD_PARTY:
                            if not in_try:
                                errors.append(
                                    f"{rel}:{node.lineno}: optional import '{alias.name}' must be wrapped in try/except."
                                )
                        else:
                            errors.append(
                                f"{rel}:{node.lineno}: forbidden third-party import '{alias.name}' (core/adapters must stay zero-dependency)."
                            )
                elif isinstance(node, ast.ImportFrom):
                    if node.level == 0 and node.module:
                        top = node.module.split(".", 1)[0]
                        if top not in stdlib and top not in local_pkgs:
                            if top in ALLOWED_OPTIONAL_THIRD_PARTY:
                                if not in_try:
                                    errors.append(
                                        f"{rel}:{node.lineno}: optional import 'from {node.module}' must be wrapped in try/except."
                                    )
                            else:
                                errors.append(
                                    f"{rel}:{node.lineno}: forbidden third-party import 'from {node.module}' (core/adapters must stay zero-dependency)."
                                )

                for child in ast.iter_child_nodes(node):
                    _walk(child, in_try)

            _walk(tree, False)
    return errors


def check_core_layering(repo_root: Path) -> list[str]:
    """Enforce harness-agnostic layering: src/agent_signet/ must not top-level import adapters/."""
    errors: list[str] = []
    core_dir = repo_root / "src" / "agent_signet"
    if not core_dir.is_dir():
        return errors

    for py in sorted(core_dir.rglob("*.py")):
        rel = py.relative_to(repo_root).as_posix()
        try:
            tree = _parse_py_cached(py, rel)
        except SyntaxError as exc:
            errors.append(f"{rel}: syntax error: {exc}")
            continue
        allowed_lazy = ALLOWED_LAZY_CORE_ADAPTER_IMPORTS.get(rel, set())

        def _walk(node: ast.AST, in_func: bool) -> None:
            next_in_func = in_func or isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    if top == "adapters":
                        if not in_func:
                            errors.append(
                                f"{rel}:{node.lineno}: core module must not top-level import '{alias.name}'."
                            )
                        elif alias.name not in allowed_lazy:
                            errors.append(
                                f"{rel}:{node.lineno}: unallowlisted core->adapter import '{alias.name}'."
                            )
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module and node.module.split(".", 1)[0] == "adapters":
                    if not in_func:
                        errors.append(
                            f"{rel}:{node.lineno}: core module must not top-level import 'from {node.module}'."
                        )
                    elif node.module not in allowed_lazy:
                        errors.append(
                            f"{rel}:{node.lineno}: unallowlisted core->adapter import 'from {node.module}'."
                        )
            for child in ast.iter_child_nodes(node):
                _walk(child, next_in_func)

        _walk(tree, False)
    return errors


def check_integration_manifests(repo_root: Path) -> list[str]:
    """Validate every integrations/*.json manifest schema, transport, and hard_confirm key hygiene."""
    errors: list[str] = []
    integ_dir = repo_root / "integrations"
    if not integ_dir.is_dir():
        return errors

    manifests = sorted(integ_dir.glob("*.json"))
    if not manifests:
        errors.append("integrations/ directory contains no JSON manifests.")
        return errors

    for path in manifests:
        rel = path.relative_to(repo_root).as_posix()
        try:
            data = json.loads(path.read_text("utf-8"))
        except Exception as exc:
            errors.append(f"{rel}: invalid JSON: {exc}")
            continue
        if not isinstance(data, dict):
            errors.append(f"{rel}: manifest root must be a JSON object.")
            continue

        mid = data.get("id")
        if not isinstance(mid, str) or not MANIFEST_ID_RE.match(mid):
            errors.append(f"{rel}: 'id' must match {MANIFEST_ID_RE.pattern}, got {mid!r}.")
        elif mid != path.stem:
            errors.append(f"{rel}: filename stem '{path.stem}' != manifest id '{mid}'.")

        for req_str in ("display_name", "description"):
            val = data.get(req_str)
            if not isinstance(val, str) or not val.strip():
                errors.append(f"{rel}: missing non-empty string field '{req_str}'.")

        if "hard_confirm_tools" in data:
            errors.append(
                f"{rel}: forbidden key 'hard_confirm_tools' (silently ignored by policy.py/registry.py; use 'hard_confirm')."
            )

        if "hard_confirm" in data:
            hc = data["hard_confirm"]
            if not isinstance(hc, list) or not all(isinstance(x, str) and x.strip() for x in hc):
                errors.append(f"{rel}: 'hard_confirm' must be a list of non-empty strings.")

        is_legacy = path.stem in LEGACY_POLICY_ONLY_MANIFESTS
        guidance = data.get("plain_english_guidance")
        legacy_policy = data.get("policy")
        if is_legacy:
            if not ((isinstance(guidance, str) and guidance.strip()) or (isinstance(legacy_policy, str) and legacy_policy.strip())):
                errors.append(f"{rel}: legacy manifest must have non-empty 'plain_english_guidance' or 'policy'.")
        else:
            if not isinstance(guidance, str) or not guidance.strip():
                errors.append(f"{rel}: missing non-empty string field 'plain_english_guidance'.")

        dt = data.get("default_transport")
        if dt is None:
            if not is_legacy:
                errors.append(f"{rel}: missing 'default_transport' object.")
        else:
            if not isinstance(dt, dict):
                errors.append(f"{rel}: 'default_transport' must be an object, not {type(dt).__name__}.")
            else:
                ttype = dt.get("type")
                if ttype not in VALID_TRANSPORT_TYPES:
                    errors.append(
                        f"{rel}: default_transport.type must be one of {sorted(VALID_TRANSPORT_TYPES)}, got {ttype!r}."
                    )
                elif ttype == "stdio":
                    cmd = dt.get("command")
                    args = dt.get("args")
                    if not isinstance(cmd, str) or not cmd.strip():
                        errors.append(f"{rel}: stdio default_transport requires non-empty string 'command'.")
                    if not isinstance(args, list) or not all(isinstance(a, str) and a.strip() for a in args):
                        errors.append(f"{rel}: stdio default_transport requires list[str] 'args'.")
                    else:
                        for i, arg in enumerate(args):
                            if arg == "-m" and i + 1 < len(args):
                                mod_target = args[i + 1]
                                if mod_target.startswith("agent_signet.servers."):
                                    mod_leaf = mod_target.rsplit(".", 1)[-1]
                                    server_file = repo_root / "src" / "agent_signet" / "servers" / f"{mod_leaf}.py"
                                    if not server_file.is_file():
                                        errors.append(
                                            f"{rel}: stdio target '{mod_target}' missing on disk ({server_file.relative_to(repo_root)})."
                                        )
                elif ttype == "http" and "url" in dt:
                    url = dt.get("url")
                    if not isinstance(url, str) or not url.startswith(("https://", "http://")):
                        errors.append(f"{rel}: http default_transport.url must start with http:// or https://.")
    return errors


def _load_module_from_file(mod_name: str, file_path: Path, src_dir: Path) -> Any:
    added_path = False
    src_str = str(src_dir)
    if src_dir.is_dir() and src_str not in sys.path:
        sys.path.insert(0, src_str)
        added_path = True
    try:
        spec = importlib.util.spec_from_file_location(mod_name, str(file_path))
        if spec is None or spec.loader is None:
            raise ImportError(f"Could not load spec for {file_path}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        if added_path and src_str in sys.path:
            sys.path.remove(src_str)


def check_builtin_mcp_server_annotations(repo_root: Path) -> list[str]:
    """Verify every built-in stdio MCP server declares explicit bool readOnlyHint & dict inputSchema."""
    errors: list[str] = []
    servers_dir = repo_root / "src" / "agent_signet" / "servers"
    if not servers_dir.is_dir():
        return errors

    server_files = sorted(servers_dir.glob("*_mcp.py"))
    src_dir = repo_root / "src"
    for idx, srv_path in enumerate(server_files):
        rel = srv_path.relative_to(repo_root).as_posix()
        try:
            mod = _load_module_from_file(f"_signet_check_srv_{idx}_{srv_path.stem}", srv_path, src_dir)
        except Exception as exc:
            errors.append(f"{rel}: failed to import server module: {exc}")
            continue

        if hasattr(mod, "select_tools") and callable(mod.select_tools):
            try:
                tools = mod.select_tools(None)
            except Exception as exc:
                errors.append(f"{rel}: select_tools(None) raised: {exc}")
                continue
        elif hasattr(mod, "TOOLS"):
            tools = mod.TOOLS
        else:
            errors.append(f"{rel}: must expose TOOLS or select_tools(None).")
            continue

        if not isinstance(tools, list) or not tools:
            errors.append(f"{rel}: declared tools must be a non-empty list.")
            continue

        seen_names: set[str] = set()
        for t_idx, tool in enumerate(tools):
            if not isinstance(tool, dict):
                errors.append(f"{rel}: tool[{t_idx}] must be a dict.")
                continue
            tname = tool.get("name")
            if not isinstance(tname, str) or not tname.strip():
                errors.append(f"{rel}: tool[{t_idx}] missing non-empty string 'name'.")
                tlabel = f"tool[{t_idx}]"
            else:
                tlabel = tname
                if tname in seen_names:
                    errors.append(f"{rel}: duplicate tool name '{tname}'.")
                seen_names.add(tname)

            desc = tool.get("description")
            if not isinstance(desc, str) or not desc.strip():
                errors.append(f"{rel}:{tlabel}: missing non-empty string 'description'.")

            schema = tool.get("inputSchema")
            if not isinstance(schema, dict) or schema.get("type") != "object":
                errors.append(f"{rel}:{tlabel}: 'inputSchema' must be a dict with type == 'object'.")

            ann = tool.get("annotations")
            if not isinstance(ann, dict) or "readOnlyHint" not in ann or not isinstance(ann["readOnlyHint"], bool):
                errors.append(
                    f"{rel}:{tlabel}: missing explicit boolean annotations.readOnlyHint (prevents fallback to verb heuristics)."
                )
            if isinstance(ann, dict) and "destructiveHint" in ann and not isinstance(ann["destructiveHint"], bool):
                errors.append(f"{rel}:{tlabel}: annotations.destructiveHint must be a boolean when present.")
    return errors


def _extract_string_literals_from_expr(expr: ast.AST, module_consts: dict[str, set[str]]) -> set[str]:
    out: set[str] = set()
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        out.add(expr.value)
    elif isinstance(expr, (ast.Tuple, ast.List, ast.Set)):
        for elt in expr.elts:
            out.update(_extract_string_literals_from_expr(elt, module_consts))
    elif isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id in ("frozenset", "set", "tuple", "list"):
        for arg in expr.args:
            out.update(_extract_string_literals_from_expr(arg, module_consts))
    elif isinstance(expr, ast.Name) and expr.id in module_consts:
        out.update(module_consts[expr.id])
    elif isinstance(expr, ast.Dict):
        for k in expr.keys:
            if isinstance(k, ast.Constant) and isinstance(k.value, str):
                out.add(k.value)
    return out


def _collect_dispatched_strings(fn_node: ast.FunctionDef, module_consts: dict[str, set[str]]) -> set[str]:
    handled: set[str] = set()
    for node in ast.walk(fn_node):
        if isinstance(node, ast.Compare):
            for comp in node.comparators:
                handled.update(_extract_string_literals_from_expr(comp, module_consts))
        elif isinstance(node, ast.Dict):
            for k in node.keys:
                if isinstance(k, ast.Constant) and isinstance(k.value, str):
                    handled.add(k.value)
    return handled


def check_judge_provider_consistency(repo_root: Path) -> list[str]:
    """Verify SUPPORTED_PROVIDERS stays synchronized with detect_available_providers, evaluate, complete_json, and _call_*."""
    errors: list[str] = []
    align_path = repo_root / "src" / "agent_signet" / "alignment.py"
    if not align_path.is_file():
        return errors

    rel = align_path.relative_to(repo_root).as_posix()
    source = align_path.read_text("utf-8")
    try:
        tree = ast.parse(source, filename=rel)
    except SyntaxError as exc:
        return [f"{rel}: syntax error: {exc}"]

    # Collect module-level string collections in case evaluate/complete_json dispatch via constants
    module_consts: dict[str, set[str]] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            vals = _extract_string_literals_from_expr(stmt.value, module_consts)
            if vals:
                module_consts[stmt.targets[0].id] = vals
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            vals = _extract_string_literals_from_expr(stmt.value, module_consts)
            if vals:
                module_consts[stmt.target.id] = vals

    # Load module runtime objects safely via package import when possible, else file loader
    src_dir = repo_root / "src"
    try:
        # Check if repo_root matches the already-loaded agent_signet package; otherwise load isolated module
        existing = sys.modules.get("agent_signet.alignment")
        if existing is not None and Path(getattr(existing, "__file__", "")).resolve() == align_path.resolve():
            mod = existing
        else:
            # Need package context for relative imports (.audio, .http_pool, .trusted_rules)
            saved_path = list(sys.path)
            saved_mods = {k: v for k, v in sys.modules.items() if k == "agent_signet" or k.startswith("agent_signet.")}
            try:
                for k in list(saved_mods):
                    sys.modules.pop(k, None)
                sys.path.insert(0, str(src_dir))
                mod = importlib.import_module("agent_signet.alignment")
            finally:
                for k in [m for m in sys.modules if m == "agent_signet" or m.startswith("agent_signet.")]:
                    sys.modules.pop(k, None)
                sys.modules.update(saved_mods)
                sys.path[:] = saved_path
    except Exception as exc:
        return [f"{rel}: failed to import alignment module: {exc}"]

    supported = getattr(mod, "SUPPORTED_PROVIDERS", None)
    if not isinstance(supported, list) or not supported:
        return [f"{rel}: SUPPORTED_PROVIDERS must be a non-empty list."]

    provider_ids: list[str] = []
    for idx, entry in enumerate(supported):
        if not isinstance(entry, dict):
            errors.append(f"{rel}: SUPPORTED_PROVIDERS[{idx}] must be a dict.")
            continue
        pid = entry.get("id")
        if not isinstance(pid, str) or not pid.strip():
            errors.append(f"{rel}: SUPPORTED_PROVIDERS[{idx}] missing non-empty 'id'.")
            continue
        if pid in provider_ids:
            errors.append(f"{rel}: duplicate provider id '{pid}' in SUPPORTED_PROVIDERS.")
        provider_ids.append(pid)
        for req_field in ("label", "kind"):
            if not isinstance(entry.get(req_field), str) or not str(entry.get(req_field)).strip():
                errors.append(f"{rel}: SUPPORTED_PROVIDERS['{pid}'] missing non-empty '{req_field}'.")
        if not isinstance(entry.get("suggested_models"), list):
            errors.append(f"{rel}: SUPPORTED_PROVIDERS['{pid}'] missing list 'suggested_models'.")

    id_set = set(provider_ids)

    # Check detect_available_providers()
    detect_fn = getattr(mod, "detect_available_providers", None)
    if not callable(detect_fn):
        errors.append(f"{rel}: missing detect_available_providers().")
    else:
        try:
            detected = detect_fn(force=True)
            detected_ids = {str(d.get("id") or "") for d in detected if isinstance(d, dict)}
            if detected_ids != id_set:
                errors.append(
                    f"{rel}: detect_available_providers() ids {sorted(detected_ids)} != SUPPORTED_PROVIDERS {sorted(id_set)}."
                )
        except Exception as exc:
            errors.append(f"{rel}: detect_available_providers(force=True) raised: {exc}")

    # AST check detect_available_providers(), AlignmentJudge.evaluate(), AlignmentJudge.complete_json()
    detect_ast: ast.FunctionDef | None = None
    judge_cls_ast: ast.ClassDef | None = None
    for stmt in tree.body:
        if isinstance(stmt, ast.FunctionDef) and stmt.name == "detect_available_providers":
            detect_ast = stmt
        elif isinstance(stmt, ast.ClassDef) and stmt.name == "AlignmentJudge":
            judge_cls_ast = stmt

    if detect_ast is not None:
        detect_handled = _collect_dispatched_strings(detect_ast, module_consts)
        missing_detect = sorted(id_set - detect_handled)
        if missing_detect:
            errors.append(
                f"{rel}: detect_available_providers() missing explicit availability handling for: {missing_detect}."
            )
        # Keep detect_available_providers() strictly offline / zero-network-I/O
        for node in ast.walk(detect_ast):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".", 1)[0] in _FORBIDDEN_DETECT_NETWORK_ROOTS:
                        errors.append(
                            f"{rel}: detect_available_providers() must stay offline (forbidden network import '{alias.name}')."
                        )
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module.split(".", 1)[0] in _FORBIDDEN_DETECT_NETWORK_ROOTS:
                    errors.append(
                        f"{rel}: detect_available_providers() must stay offline (forbidden network import 'from {node.module}')."
                    )
            elif isinstance(node, ast.Call):
                func = node.func
                root_name = ""
                if isinstance(func, ast.Attribute):
                    cur: ast.AST = func.value
                    while isinstance(cur, ast.Attribute):
                        cur = cur.value
                    if isinstance(cur, ast.Name):
                        root_name = cur.id
                if root_name in _FORBIDDEN_DETECT_NETWORK_ROOTS:
                    errors.append(
                        f"{rel}: detect_available_providers() must stay offline (forbidden network call via '{root_name}')."
                    )

    if judge_cls_ast is None:
        errors.append(f"{rel}: missing AlignmentJudge class.")
    else:
        methods = {
            item.name: item
            for item in judge_cls_ast.body
            if isinstance(item, ast.FunctionDef)
        }
        eval_fn = methods.get("evaluate")
        if eval_fn is None:
            errors.append(f"{rel}: AlignmentJudge missing evaluate().")
        else:
            eval_handled = _collect_dispatched_strings(eval_fn, module_consts)
            missing_eval = sorted(id_set - eval_handled)
            if missing_eval:
                errors.append(f"{rel}: AlignmentJudge.evaluate() missing dispatch branch for: {missing_eval}.")

        complete_fn = methods.get("complete_json")
        if complete_fn is None:
            errors.append(f"{rel}: AlignmentJudge missing complete_json().")
        else:
            complete_handled = _collect_dispatched_strings(complete_fn, module_consts)
            missing_complete = sorted((id_set - {"heuristic"}) - complete_handled)
            if missing_complete:
                errors.append(
                    f"{rel}: AlignmentJudge.complete_json() missing dispatch branch for: {missing_complete}."
                )

    judge_cls = getattr(mod, "AlignmentJudge", None)
    if judge_cls is not None:
        for name, fn in inspect.getmembers(judge_cls, predicate=inspect.isfunction):
            if not name.startswith("_call_"):
                continue
            params = inspect.signature(fn).parameters
            for req_kw in ("grounding", "trusted_user_rules"):
                if req_kw not in params:
                    errors.append(f"{rel}: AlignmentJudge.{name}() missing '{req_kw}' parameter.")
    return errors


def _extract_named_string_set(py_path: Path, var_name: str) -> set[str] | None:
    tree = ast.parse(py_path.read_text("utf-8"), filename=str(py_path))
    for stmt in tree.body:
        target_name = ""
        value_node: ast.AST | None = None
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            target_name = stmt.targets[0].id
            value_node = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            target_name = stmt.target.id
            value_node = stmt.value
        if target_name == var_name and value_node is not None:
            return _extract_string_literals_from_expr(value_node, {})
    return None


def check_adapter_readonly_parity(repo_root: Path) -> list[str]:
    """Ensure adapter read-only browser/CUA allowlists stay subsets of core browser.READONLY_BROWSER_ACTIONS."""
    errors: list[str] = []
    browser_py = repo_root / "src" / "agent_signet" / "browser.py"
    if not browser_py.is_file():
        return errors

    core_readonly = _extract_named_string_set(browser_py, "READONLY_BROWSER_ACTIONS")
    if not core_readonly:
        return ["src/agent_signet/browser.py: could not extract non-empty READONLY_BROWSER_ACTIONS."]

    pretool_py = repo_root / "adapters" / "pretool_hook.py"
    cua_actions: set[str] | None = None
    if pretool_py.is_file():
        chrome_actions = _extract_named_string_set(pretool_py, "READONLY_CHROME_ACTIONS")
        cua_actions = _extract_named_string_set(pretool_py, "READONLY_CUA_ACTIONS")
        if chrome_actions is None:
            errors.append("adapters/pretool_hook.py: missing READONLY_CHROME_ACTIONS.")
        else:
            extra = sorted(chrome_actions - core_readonly)
            if extra:
                errors.append(
                    f"adapters/pretool_hook.py: READONLY_CHROME_ACTIONS contains actions not in browser.READONLY_BROWSER_ACTIONS: {extra}"
                )
        if cua_actions is None:
            errors.append("adapters/pretool_hook.py: missing READONLY_CUA_ACTIONS.")
        else:
            extra = sorted(cua_actions - core_readonly)
            if extra:
                errors.append(
                    f"adapters/pretool_hook.py: READONLY_CUA_ACTIONS contains actions not in browser.READONLY_BROWSER_ACTIONS: {extra}"
                )

    hermes_py = repo_root / "adapters" / "hermes" / "__init__.py"
    if hermes_py.is_file():
        hermes_cua = _extract_named_string_set(hermes_py, "_READONLY_CUA_TOOLS")
        if hermes_cua is None:
            errors.append("adapters/hermes/__init__.py: missing _READONLY_CUA_TOOLS.")
        else:
            extra = sorted(hermes_cua - core_readonly)
            if extra:
                errors.append(
                    f"adapters/hermes/__init__.py: _READONLY_CUA_TOOLS contains actions not in browser.READONLY_BROWSER_ACTIONS: {extra}"
                )
            if cua_actions is not None:
                extra_vs_pretool = sorted(hermes_cua - cua_actions)
                if extra_vs_pretool:
                    errors.append(
                        f"adapters/hermes/__init__.py: _READONLY_CUA_TOOLS contains actions missing from pretool_hook.READONLY_CUA_ACTIONS: {extra_vs_pretool}"
                    )
                new_gaps = sorted((cua_actions - hermes_cua) - KNOWN_HERMES_CUA_PARITY_GAPS)
                if new_gaps:
                    errors.append(
                        f"adapters/hermes/__init__.py: _READONLY_CUA_TOOLS drifted further behind pretool_hook.READONLY_CUA_ACTIONS (new missing actions: {new_gaps})."
                    )
    return errors


def run_all_checks(
    repo_root: Path,
    *,
    max_agents_bytes: int = DEFAULT_MAX_AGENTS_BYTES,
    skip_budget: bool = False,
    strict_docs: bool = True,
    require_agents_md: bool = True,
    require_claude_symlink: bool = True,
) -> dict[str, list[str]]:
    """Run all automated guidance and domain-invariant checks and return {check_name: errors}."""
    effective_require_agents = require_agents_md or strict_docs
    effective_require_claude = require_claude_symlink or strict_docs
    return {
        "check_broken_symlinks": check_broken_symlinks(repo_root),
        "check_forbidden_runtime_files": check_forbidden_runtime_files(repo_root),
        "check_root_guidance": check_root_guidance(
            repo_root,
            max_agents_bytes=max_agents_bytes,
            skip_budget=skip_budget,
            require_agents_md=effective_require_agents,
            require_claude_symlink=effective_require_claude,
        ),
        "check_skill_single_source": check_skill_single_source(repo_root),
        "check_markdown_links": check_markdown_links(repo_root),
        "check_doc_hygiene_and_cli_refs": check_doc_hygiene_and_cli_refs(
            repo_root, strict_docs=strict_docs
        ),
        "check_zero_runtime_deps": check_zero_runtime_deps(repo_root),
        "check_core_layering": check_core_layering(repo_root),
        "check_integration_manifests": check_integration_manifests(repo_root),
        "check_builtin_mcp_server_annotations": check_builtin_mcp_server_annotations(repo_root),
        "check_judge_provider_consistency": check_judge_provider_consistency(repo_root),
        "check_adapter_readonly_parity": check_adapter_readonly_parity(repo_root),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate Agent Signet guidance hygiene, links, manifests, zero-dep imports, and architecture invariants."
    )
    parser.add_argument(
        "--repo-root",
        default=str(Path(__file__).resolve().parents[1]),
        help="Path to repository root (default: parent of scripts/).",
    )
    parser.add_argument(
        "--max-agents-bytes",
        type=int,
        default=DEFAULT_MAX_AGENTS_BYTES,
        help=f"Maximum byte size for root AGENTS.md (default: {DEFAULT_MAX_AGENTS_BYTES}).",
    )
    parser.add_argument(
        "--skip-budget",
        action="store_true",
        help="Skip AGENTS.md byte-budget enforcement (for verbose benchmark arm comparisons).",
    )
    parser.add_argument(
        "--require-agents-md",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Require canonical root AGENTS.md (default: enabled).",
    )
    parser.add_argument(
        "--require-claude-symlink",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Require CLAUDE.md symlink pointing directly to AGENTS.md (default: enabled).",
    )
    parser.add_argument(
        "--strict-docs",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Enforce strict guidance rules (AGENTS.md budget, CLAUDE.md symlink, no hard_confirm_tools or personal home paths in markdown, deploy/ docs; default: enabled).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON summary.",
    )
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve()
    results = run_all_checks(
        repo_root,
        max_agents_bytes=args.max_agents_bytes,
        skip_budget=args.skip_budget,
        strict_docs=args.strict_docs,
        require_agents_md=args.require_agents_md,
        require_claude_symlink=args.require_claude_symlink,
    )
    total_errors = sum(len(errs) for errs in results.values())

    if args.json:
        print(
            json.dumps(
                {
                    "ok": total_errors == 0,
                    "repo_root": str(repo_root),
                    "total_errors": total_errors,
                    "checks": results,
                },
                indent=2,
            )
        )
    else:
        for name, errs in results.items():
            status = "PASS" if not errs else f"FAIL ({len(errs)})"
            print(f"[{status}] {name}")
            for err in errs:
                print(f"  - {err}")
        if total_errors == 0:
            print(f"All {len(results)} agent-guidance & repo invariant checks passed.")
        else:
            print(f"FAILED: {total_errors} violation(s) found across {len(results)} checks.", file=sys.stderr)

    return 0 if total_errors == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
