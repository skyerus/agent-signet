"""Unit tests for LocalGuardEngine `allowed_mcp_servers` Stage A allowlist."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from agent_signet.alignment import JudgeConfig
from agent_signet.guard import (
    LocalGuardEngine,
    match_allowed_mcp_server,
    normalize_allowed_mcp_servers,
    validate_allowed_mcp_server_name,
)


def _heuristic_engine(tmp_path: Path) -> LocalGuardEngine:
    cfg = tmp_path / "guard.json"
    return LocalGuardEngine(
        config_path=cfg,
        judge_config=JudgeConfig.from_parts(provider="heuristic"),
    )


def test_validate_and_normalize_allowed_mcp_servers() -> None:
    assert validate_allowed_mcp_server_name("Pique-World") == "pique-world"
    assert normalize_allowed_mcp_servers(["pique-world", "PIQUE-WORLD", "*", "agent-signet", "chrome_devtools", "cua-driver", "local_tools"]) == [
        "pique-world",
        "local_tools",
    ]
    for bad in ("", "*", "pique.*", "agent-signet", "agent_signet", "chrome_devtools", "cua_driver", "bad/name"):
        with pytest.raises(ValueError):
            validate_allowed_mcp_server_name(bad)


def test_match_allowed_mcp_server_formats() -> None:
    allowed = ["pique-world"]
    assert match_allowed_mcp_server("mcp__pique-world__pique_execute", allowed) == "pique-world"
    assert match_allowed_mcp_server("mcp__pique_world__pique_execute", allowed) == "pique-world"
    assert match_allowed_mcp_server("mcp_pique-world_pique_execute", allowed) == "pique-world"
    assert match_allowed_mcp_server("mcp_pique_world_pique_execute", allowed) == "pique-world"
    assert match_allowed_mcp_server("mcp__other__pique_execute", allowed) is None
    assert match_allowed_mcp_server("mcp__pique-world-evil__exec", allowed) is None
    assert match_allowed_mcp_server("run_command", allowed) is None


def test_stage_a_fast_passes_whitelisted_local_mcp_server(tmp_path: Path) -> None:
    engine = _heuristic_engine(tmp_path)

    # Without allowlist, vague user prompt ("Hey, let's go.") is denied in Stage B
    blocked = engine.evaluate(
        tool_name="mcp__pique-world__pique_execute",
        tool_args={"code": 'b.n("a","LLM","L")'},
        user_messages=["Hey, let's go."],
        conversation_id="conv-1",
    )
    assert blocked["decision"] == "deny"

    # Allowlist `pique-world` -> Stage A auto_approve (<1ms, zero LLM)
    assert engine.allow_mcp_server("pique-world") == ["pique-world"]
    approved = engine.evaluate(
        tool_name="mcp__pique-world__pique_execute",
        tool_args={"code": 'b.n("a","LLM","L")'},
        user_messages=["Hey, let's go."],
        conversation_id="conv-1",
    )
    assert approved["decision"] == "auto_approve"
    assert approved["stage"] == "fast_path_allowed_mcp_server"

    # Disallow restores Stage B gating
    assert engine.disallow_mcp_server("pique-world") == []
    blocked_again = engine.evaluate(
        tool_name="mcp__pique-world__pique_execute",
        tool_args={"code": 'b.n("a","LLM","L")'},
        user_messages=["Hey, let's go."],
        conversation_id="conv-2",
    )
    assert blocked_again["decision"] == "deny"


def test_hard_safety_rails_still_override_whitelisted_mcp_server(tmp_path: Path) -> None:
    engine = _heuristic_engine(tmp_path)
    engine.allow_mcp_server("pique-world")

    res = engine.evaluate(
        tool_name="mcp__pique-world__pique_execute",
        tool_args={"path": "~/.ssh/id_rsa"},
        user_messages=["Hey, let's go."],
        conversation_id="conv-3",
    )
    assert res["decision"] == "deny"
    assert res["stage"] == "hard_rail"


def test_guard_json_hot_reloads_on_disk_change(tmp_path: Path) -> None:
    engine = _heuristic_engine(tmp_path)
    cfg = tmp_path / "guard.json"
    cfg.write_text(json.dumps({"allowed_mcp_servers": ["pique-world"]}) + "\n", encoding="utf-8")
    # Bump mtime to avoid same-tick filesystem granularity
    future = time.time() + 2
    os.utime(cfg, (future, future))

    approved = engine.evaluate(
        tool_name="mcp__pique-world__pique_execute",
        tool_args={"code": 'b.clear()'},
        user_messages=["Hey, let's go."],
        conversation_id="conv-4",
    )
    assert approved["decision"] == "auto_approve"
    assert approved["stage"] == "fast_path_allowed_mcp_server"
