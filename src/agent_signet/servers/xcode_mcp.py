#!/usr/bin/env python3
"""
Agent Signet — Zero-dependency Seatbelt-wrapped native Xcode & iOS Simulator MCP server.

Lets isolated/containerized agents run bare-metal macOS `xcodebuild` and `xcrun simctl`
(plus Simulator screenshots) with ~0% compile overhead while trapping any repo-controlled
Xcode Build Phase script or Swift Package Plugin inside macOS Seatbelt so it can NEVER
read `~/.ssh`, Keychain, `~/.codex`, `~/.gemini`, `~/.t3`, `~/.agent-signet`, or talk to
loopback services (`127.0.0.1`).
"""

from __future__ import annotations

import base64
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from agent_signet.servers._stdio_common import scrub_secrets, serve_mcp_stdio, validate_header_value

_SIMULATOR_UDID_RE = re.compile(
    r"^(?:[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}|[0-9A-Fa-f]{8}-[0-9A-Fa-f]{16}|[0-9A-Fa-f]{40})$"
)

SENSITIVE_HOME_SUBPATHS = (
    ".ssh",
    ".aws",
    ".gnupg",
    ".codex",
    ".gemini",
    ".t3",
    ".agent-signet",
    ".claude",
    ".hermes",
    "Library/Keychains",
)

SENSITIVE_ABS_PATHS = (
    "/var/run/agent-signet",
    "/var/db/agent-signet",
    "/etc/credstore.encrypted",
)

SCRUB_ENV_PREFIXES = (
    "SIGNET_",
    "AGENT_HUB_",
    "ANTIGRAVITY_",
    "T3_",
    "OPENAI_",
    "ANTHROPIC_",
    "GEMINI_",
    "CODEX_",
)


def _escape_sbpl(path: str) -> str:
    return path.replace("\\", "\\\\").replace('"', '\\"')


def build_xcode_seatbelt_profile(
    home_dir: Path | None = None,
    *,
    extra_deny_paths: list[str] | None = None,
    block_loopback: bool = True,
) -> str:
    """Generate a macOS Seatbelt (SBPL) profile for bare-metal Xcode/Simulator builds."""
    home = (home_dir or Path.home()).expanduser().resolve()
    lines = [
        "(version 1)",
        "(allow default)",
    ]
    deny_paths: list[str] = []
    for rel in SENSITIVE_HOME_SUBPATHS:
        p = str((home / rel).resolve())
        deny_paths.append(p)
        raw_p = str(home / rel)
        if raw_p != p:
            deny_paths.append(raw_p)
    for abs_p in SENSITIVE_ABS_PATHS:
        deny_paths.append(abs_p)
    for extra in extra_deny_paths or []:
        if extra.strip():
            ep = str(Path(extra).expanduser().resolve())
            deny_paths.append(ep)

    seen: set[str] = set()
    for p in deny_paths:
        if p in seen:
            continue
        seen.add(p)
        lines.append(f'(deny file-read* file-write* (subpath "{_escape_sbpl(p)}"))')

    if block_loopback:
        lines.append('(deny network-outbound (remote tcp "localhost:*"))')
    return "\n".join(lines) + "\n"


def _scrubbed_env() -> dict[str, str]:
    return {
        k: v
        for k, v in os.environ.items()
        if not any(k.startswith(pref) for pref in SCRUB_ENV_PREFIXES)
    }


def _validate_workspace_path(raw_path: str) -> Path:
    if not raw_path or not raw_path.strip():
        raise ValueError("path is required.")
    resolved = Path(raw_path).expanduser().resolve(strict=True)
    allowed_raw = (os.environ.get("SIGNET_XCODE_ALLOWED_ROOTS") or "").strip()
    if allowed_raw:
        roots = [Path(r.strip()).expanduser().resolve() for r in allowed_raw.split(os.pathsep) if r.strip()]
        if not any(resolved == r or r in resolved.parents for r in roots):
            raise PermissionError(f"Path '{resolved}' is outside SIGNET_XCODE_ALLOWED_ROOTS.")
    return resolved


def _validate_udid(raw_udid: Any, *, allow_booted: bool = False, label: str = "udid") -> str:
    s = validate_header_value(raw_udid, label)
    if s.startswith("-"):
        raise ValueError(f"Invalid {label}: leading '-' flags are not allowed.")
    if allow_booted and s == "booted":
        return "booted"
    if not _SIMULATOR_UDID_RE.fullmatch(s):
        allowed_desc = "a simulator/device UDID or 'booted'" if allow_booted else "a simulator/device UDID"
        raise ValueError(f"Invalid {label} {s!r}: expected {allowed_desc}.")
    return s


def _validate_project_subpath(
    proj_dir: Path,
    raw_subpath: Any,
    *,
    label: str,
    expected_suffix: str,
) -> str:
    s = validate_header_value(raw_subpath, label)
    if s.startswith("-"):
        raise ValueError(f"Invalid {label}: leading '-' flags are not allowed.")
    p = Path(s)
    if ".." in p.parts:
        raise ValueError(f"Invalid {label}: path traversal ('..') is not allowed.")
    candidate = (proj_dir / p).resolve(strict=False)
    proj_resolved = proj_dir.resolve()
    if candidate != proj_resolved and proj_resolved not in candidate.parents:
        raise PermissionError(f"Invalid {label}: '{s}' escapes project_dir '{proj_resolved}'.")
    if candidate.suffix.lower() != expected_suffix:
        raise ValueError(f"Invalid {label}: expected a '{expected_suffix}' bundle inside project_dir.")
    return str(candidate)


def _validate_cli_arg(raw: Any, label: str) -> str:
    s = validate_header_value(raw, label)
    if s.startswith("-"):
        raise ValueError(f"Invalid {label}: leading '-' flags are not allowed.")
    return s


def run_in_seatbelt(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    timeout: float = 600.0,
    extra_deny_paths: list[str] | None = None,
) -> subprocess.CompletedProcess[str]:
    if sys.platform != "darwin" or not shutil.which("sandbox-exec"):
        raise RuntimeError("Seatbelt Xcode runner requires macOS with sandbox-exec.")
    profile = build_xcode_seatbelt_profile(extra_deny_paths=extra_deny_paths)
    with tempfile.NamedTemporaryFile("w", suffix=".sb", delete=False, encoding="utf-8") as tf:
        tf.write(profile)
        sb_path = tf.name
    try:
        return subprocess.run(
            ["sandbox-exec", "-f", sb_path, *cmd],
            cwd=str(cwd) if cwd else None,
            env=_scrubbed_env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    finally:
        try:
            os.unlink(sb_path)
        except OSError:
            pass


def _wrap_single_simulator(udid: str, inner_cmd: list[str]) -> list[str]:
    helper = Path.home() / ".local" / "bin" / "single-simulator"
    if udid and helper.is_file() and os.access(helper, os.X_OK):
        return [str(helper), "run", udid, "--", *inner_cmd]
    return inner_cmd


TOOLS: list[dict[str, Any]] = [
    {
        "name": "xcode_version",
        "description": "Report installed Xcode and SDK versions (runs inside macOS Seatbelt).",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "sim_list_devices",
        "description": "List available or booted iOS Simulator devices via xcrun simctl (runs inside macOS Seatbelt).",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "booted_only": {"type": "boolean", "description": "Return only currently booted devices (default false)."},
            },
        },
    },
    {
        "name": "xcode_build",
        "description": "Run native bare-metal `xcodebuild` inside a macOS Seatbelt profile that blocks host credentials and loopback.",
        "annotations": {"readOnlyHint": False, "destructiveHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_dir": {"type": "string", "description": "Absolute path to the Xcode project/workspace directory."},
                "workspace": {"type": "string", "description": "Optional .xcworkspace filename/path."},
                "project": {"type": "string", "description": "Optional .xcodeproj filename/path."},
                "scheme": {"type": "string", "description": "Xcode scheme name."},
                "destination": {"type": "string", "description": "Optional xcodebuild -destination value."},
                "configuration": {"type": "string", "description": "Optional build configuration (Debug/Release)."},
                "action": {"type": "string", "description": "Build action: build | build-for-testing | test (default build)."},
                "simulator_udid": {"type": "string", "description": "Optional simulator UDID for single-simulator lease + destination."},
            },
            "required": ["project_dir", "scheme"],
        },
    },
    {
        "name": "sim_screenshot",
        "description": "Capture a PNG screenshot of a booted iOS Simulator inside macOS Seatbelt and return it as base64 image content.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "udid": {"type": "string", "description": "Simulator UDID or 'booted' (default 'booted')."},
            },
        },
    },
]


def _handle_tool_call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    try:
        if name == "xcode_version":
            r = run_in_seatbelt(["xcodebuild", "-version"], timeout=30)
            return {
                "isError": r.returncode != 0,
                "content": [{"type": "text", "text": (r.stdout + "\n" + r.stderr).strip()}],
            }

        if name == "sim_list_devices":
            cmd = ["xcrun", "simctl", "list", "devices"]
            if args.get("booted_only"):
                cmd.append("booted")
            cmd.append("--json")
            r = run_in_seatbelt(cmd, timeout=30)
            return {
                "isError": r.returncode != 0,
                "content": [{"type": "text", "text": (r.stdout or r.stderr).strip()}],
            }

        if name == "xcode_build":
            proj_dir = _validate_workspace_path(str(args.get("project_dir") or ""))
            scheme = _validate_cli_arg(args.get("scheme"), "scheme")
            action = str(args.get("action") or "build").strip()
            if action not in ("build", "build-for-testing", "test"):
                raise ValueError(f"Unsupported action '{action}'; expected build, build-for-testing, or test.")
            cmd = ["xcodebuild"]
            if args.get("workspace"):
                ws_path = _validate_project_subpath(
                    proj_dir, args["workspace"], label="workspace", expected_suffix=".xcworkspace"
                )
                cmd.extend(["-workspace", ws_path])
            elif args.get("project"):
                proj_path = _validate_project_subpath(
                    proj_dir, args["project"], label="project", expected_suffix=".xcodeproj"
                )
                cmd.extend(["-project", proj_path])
            cmd.extend(["-scheme", scheme])
            if args.get("configuration"):
                cmd.extend(["-configuration", _validate_cli_arg(args["configuration"], "configuration")])
            raw_udid = str(args.get("simulator_udid") or "").strip()
            udid = _validate_udid(raw_udid, allow_booted=False, label="simulator_udid") if raw_udid else ""
            raw_dest = str(args.get("destination") or "").strip()
            if raw_dest:
                dest = _validate_cli_arg(raw_dest, "destination")
            elif udid:
                dest = f"platform=iOS Simulator,id={udid}"
            else:
                dest = ""
            if dest:
                cmd.extend(["-destination", dest])
            if action == "test":
                cmd.extend(["-parallel-testing-enabled", "NO", "-disable-concurrent-destination-testing"])
            cmd.append(action)
            if udid:
                cmd = _wrap_single_simulator(udid, cmd)
            r = run_in_seatbelt(cmd, cwd=proj_dir, timeout=600)
            combined = scrub_secrets((r.stdout + "\n" + r.stderr).strip())
            if len(combined) > 32_000:
                combined = combined[-32_000:]
            return {
                "isError": r.returncode != 0,
                "content": [{"type": "text", "text": f"exit_code={r.returncode}\n{combined}"}],
            }

        if name == "sim_screenshot":
            udid = _validate_udid(args.get("udid") or "booted", allow_booted=True, label="udid")
            with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tf:
                out_path = tf.name
            try:
                cmd = ["xcrun", "simctl", "io", udid, "screenshot", out_path]
                if udid and udid != "booted":
                    cmd = _wrap_single_simulator(udid, cmd)
                r = run_in_seatbelt(cmd, timeout=30)
                if r.returncode != 0:
                    return {
                        "isError": True,
                        "content": [{"type": "text", "text": scrub_secrets((r.stderr or r.stdout).strip())}],
                    }
                raw = Path(out_path).read_bytes()
                return {
                    "content": [
                        {"type": "image", "mimeType": "image/png", "data": base64.b64encode(raw).decode("ascii")}
                    ]
                }
            finally:
                try:
                    os.unlink(out_path)
                except OSError:
                    pass

        return {"isError": True, "content": [{"type": "text", "text": f"Unknown tool: {name}"}]}
    except Exception as exc:
        return {"isError": True, "content": [{"type": "text", "text": scrub_secrets(f"{type(exc).__name__}: {exc}")}]}


def serve_stdio() -> int:
    return serve_mcp_stdio(
        server_name="agent-signet-xcode-local",
        server_version="0.1.0",
        tools=TOOLS,
        call_handler=_handle_tool_call,
    )


if __name__ == "__main__":
    raise SystemExit(serve_stdio())
