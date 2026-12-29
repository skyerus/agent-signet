"""Run from an independently installed, immutable copy with python3 -I -B."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

FROZEN = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(FROZEN / "src"))

from agent_signet.alignment import AlignmentJudge, JudgeConfig
from agent_signet.release import POLICY, check_files, deploy, materialize, select, tree
from agent_signet.release_intent import MAX_REQUEST


def judge(config: Path) -> dict:
    settings = json.loads(config.read_text())
    if not settings["model"] or not settings["provider"] or settings["provider"] == "heuristic":
        raise ValueError("Missing model judge")
    # Same provider adapter as the Hub, fresh process and a separate protected config.
    engine = AlignmentJudge(JudgeConfig.from_env(persisted=settings))
    try:
        data = json.load(sys.stdin)
        verdict = engine.evaluate(
            data["messages"], POLICY, "release:skyerus/agent-signet:deploy_production",
            data["target"], grounding={"untrusted_diff": data["diff"]},
        )
        return {"decision": verdict.decision, "provider": verdict.provider, "model": verdict.model}
    finally:
        engine.close()


def main() -> dict:
    parser = argparse.ArgumentParser()
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("judge").add_argument("config", type=Path)
    bootstrap = modes.add_parser("bootstrap")
    bootstrap.add_argument("root", type=Path)
    bootstrap.add_argument("base")
    modes.add_parser("apply").add_argument("root", type=Path)
    args = parser.parse_args()
    if os.geteuid() == 0:
        raise PermissionError("Use a dedicated unprivileged release account.")
    if args.mode == "judge":
        return judge(args.config)
    root = args.root.resolve(strict=True)
    if args.mode == "bootstrap":
        # Operator-only. Cannot replace an existing installation or restart a service.
        index = tree(root / "mirror.git", args.base)
        releases = root / "releases"
        if os.path.lexists(root / "current"):
            raise ValueError("Existing installation")
        releases.mkdir(mode=0o755)
        releases.chmod(0o755)
        materialize(root / "mirror.git", releases / args.base, index)
        check_files(releases / args.base, index)
        select(root, args.base)
        return {"status": "prepared", "commit": args.base}
    return deploy(root, sys.stdin.buffer.read(MAX_REQUEST + 1))


if __name__ == "__main__":
    os.umask(0o077)
    try:
        print(json.dumps(main()))
    except Exception as exc:
        print(json.dumps({"status": "unconfirmed", "error": type(exc).__name__}))
        sys.exit(1)
