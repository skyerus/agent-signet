"""A deployment is a distinct authority. A Hub or agent credential cannot sign it."""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path

from .codex_intent import active_call
from .host_auth import sign_proof, verify_proof

SCOPE = "/release/v1/skyerus/agent-signet/production"
REVISION = re.compile(r"[0-9a-f]{40}")
MAX_REQUEST = 110_000
TOOL = "deploy_signet"
NAMES = ("mcp__signet_release__deploy_signet", "mcp__signet-release__deploy_signet")


def private_key(path: Path) -> bytes:
    with path.open("rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("The release key must be private to its owner.")
        key = bytes.fromhex(stream.read(128).strip().decode("ascii"))
    if len(key) != 32:
        raise ValueError("Invalid release key.")
    return key


def validate_pair(args: dict) -> None:
    if (
        not isinstance(args, dict)
        or args.keys() != {"base", "commit"}
        or not all(isinstance(v, str) and REVISION.fullmatch(v) for v in args.values())
        or args["base"] == args["commit"]
    ):
        raise ValueError("Provide only the two distinct full commit IDs.")


def request(meta: dict, args: dict, key_path: Path) -> bytes:
    validate_pair(args)
    messages = active_call(meta, NAMES, args)
    if not messages:
        raise ValueError("No active user turn on the protected host.")
    body = json.dumps({
        **args, "messages": messages, "session": meta["threadId"],
        "turn": meta["x-codex-turn-metadata"]["turn_id"],
    }, ensure_ascii=False, separators=(",", ":")).encode()
    proof = sign_proof(private_key(key_path), SCOPE, body)
    return proof.encode("ascii") + b"\n" + body + b"\n"


def authenticate(packet: bytes, key: bytes) -> dict:
    if len(packet) > MAX_REQUEST or len(key) != 32:
        raise ValueError("Invalid release envelope.")
    proof, body, tail = packet.split(b"\n")
    if tail or not verify_proof(key, SCOPE, body, proof.decode("ascii")):
        raise ValueError("Invalid or expired release proof.")
    data = json.loads(body)
    if data.keys() != {"base", "commit", "session", "turn", "messages"}:
        raise ValueError("Invalid release fields.")
    validate_pair({k: data[k] for k in ("base", "commit")})
    if not all(isinstance(v, str) and 0 < len(v.strip()) <= 160 for v in (data["session"], data["turn"])):
        raise ValueError("Missing release turn.")
    messages = data["messages"]
    # Never let the generic judge's head/tail window omit a condition on a deployment.
    if not (isinstance(messages, list) and 1 <= len(messages) <= 12
            and all(isinstance(m, str) and m.strip() and len(m) <= 2400 for m in messages)
            and sum(map(len, messages)) <= 16000):
        raise ValueError("Cannot evaluate the full user instructions.")
    return data
