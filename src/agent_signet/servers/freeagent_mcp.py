#!/usr/bin/env python3
"""
Lightweight FreeAgent API v2 stdio MCP server hosted inside Agent Signet.

Receives `access_token` (and optional `company_name`) strictly from Agent Signet's encrypted
Vault via process env (auto-refreshed and respawned on token rotation by UpstreamManager).
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

BASE = "https://api.freeagent.com/v2"

TOOLS: list[dict[str, Any]] = [
    {"name": "get_company", "description": "Get FreeAgent company details and current user permission level.", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {}}},
    {"name": "list_invoices", "description": "List FreeAgent invoices (optional view: recent_open_or_overdue, open_or_overdue, draft, scheduled_to_email, thank_you_emails, reminder_emails, last_12_months).", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {"view": {"type": "string"}, "per_page": {"type": "integer"}, "page": {"type": "integer"}}}},
    {"name": "list_contacts", "description": "List FreeAgent contacts (clients/suppliers).", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {"view": {"type": "string"}, "per_page": {"type": "integer"}}}},
    {"name": "list_bank_accounts", "description": "List FreeAgent bank accounts.", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {"view": {"type": "string"}}}},
    {"name": "list_bank_feeds", "description": "List FreeAgent bank feeds and their states.", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {}}},
    {"name": "list_bank_transactions", "description": "List bank transactions for a bank_account URL (optional from_date, to_date, view: unexplained/explained).", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {"bank_account": {"type": "string"}, "from_date": {"type": "string"}, "to_date": {"type": "string"}, "view": {"type": "string"}, "per_page": {"type": "integer"}}, "required": ["bank_account"]}},
    {"name": "list_bills", "description": "List FreeAgent bills (supplier invoices).", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {"view": {"type": "string"}, "from_date": {"type": "string"}, "to_date": {"type": "string"}, "per_page": {"type": "integer"}}}},
    {"name": "list_expenses", "description": "List FreeAgent expenses.", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {"from_date": {"type": "string"}, "to_date": {"type": "string"}, "per_page": {"type": "integer"}}}},
    {"name": "get_profit_and_loss", "description": "Get Profit & Loss summary (optional from_date, to_date YYYY-MM-DD).", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {"from_date": {"type": "string"}, "to_date": {"type": "string"}}}},
    {"name": "get_balance_sheet", "description": "Get Balance Sheet as of optional as_at_date (YYYY-MM-DD).", "annotations": {"readOnlyHint": True}, "inputSchema": {"type": "object", "properties": {"as_at_date": {"type": "string"}}}},
    {"name": "api_mutate", "description": "Perform a write/mutating FreeAgent v2 API request (POST, PUT, DELETE) on a path (e.g. /invoices, /expenses, /bank_transaction_explanations).", "annotations": {"readOnlyHint": False}, "inputSchema": {"type": "object", "properties": {"method": {"type": "string", "enum": ["POST", "PUT", "DELETE"]}, "path": {"type": "string"}, "body": {"type": "object"}}, "required": ["method", "path"]}},
]


def _fa_request(method: str, path: str, query: dict[str, Any] | None = None, body: dict[str, Any] | None = None) -> Any:
    token = os.environ.get("access_token", "").strip()
    if not token:
        raise RuntimeError("Missing FreeAgent access_token in Hub Vault environment.")
    url = BASE + (path if path.startswith("/") else "/" + path)
    if query:
        clean_q = {k: str(v) for k, v in query.items() if v is not None and str(v) != ""}
        if clean_q:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(clean_q)
    headers = {"Accept": "application/json", "Authorization": f"Bearer {token}", "User-Agent": "Agent-Signet-FreeAgent-MCP/0.1"}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=25) as resp:
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw.strip() else {"status": resp.status}


def _handle_call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    try:
        if name == "get_company":
            data = {"company": _fa_request("GET", "/company").get("company"), "user": _fa_request("GET", "/users/me").get("user")}
        elif name == "list_invoices":
            data = _fa_request("GET", "/invoices", {"view": args.get("view"), "per_page": args.get("per_page", 50), "page": args.get("page")})
        elif name == "list_contacts":
            data = _fa_request("GET", "/contacts", {"view": args.get("view"), "per_page": args.get("per_page", 50)})
        elif name == "list_bank_accounts":
            data = _fa_request("GET", "/bank_accounts", {"view": args.get("view")})
        elif name == "list_bank_feeds":
            data = _fa_request("GET", "/bank_feeds")
        elif name == "list_bank_transactions":
            data = _fa_request("GET", "/bank_transactions", {
                "bank_account": args["bank_account"],
                "from_date": args.get("from_date"),
                "to_date": args.get("to_date"),
                "view": args.get("view"),
                "per_page": args.get("per_page", 50),
            })
        elif name == "list_bills":
            data = _fa_request("GET", "/bills", {"view": args.get("view"), "from_date": args.get("from_date"), "to_date": args.get("to_date"), "per_page": args.get("per_page", 50)})
        elif name == "list_expenses":
            data = _fa_request("GET", "/expenses", {"from_date": args.get("from_date"), "to_date": args.get("to_date"), "per_page": args.get("per_page", 50)})
        elif name == "get_profit_and_loss":
            data = _fa_request("GET", "/accounting/profit_and_loss/summary", {"from_date": args.get("from_date"), "to_date": args.get("to_date")})
        elif name == "get_balance_sheet":
            data = _fa_request("GET", "/accounting/balance_sheet", {"as_at_date": args.get("as_at_date")})
        elif name == "api_mutate":
            method = str(args["method"]).upper()
            if method not in ("POST", "PUT", "DELETE"):
                raise ValueError("method must be POST, PUT, or DELETE")
            data = _fa_request(method, str(args["path"]), body=args.get("body"))
        else:
            return {"isError": True, "content": [{"type": "text", "text": f"Unknown FreeAgent tool: {name}"}]}
        return {"content": [{"type": "text", "text": json.dumps(data, ensure_ascii=True)}]}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:400]
        return {"isError": True, "content": [{"type": "text", "text": f"FreeAgent HTTP {exc.code}: {detail}"}]}
    except Exception as exc:
        return {"isError": True, "content": [{"type": "text", "text": f"FreeAgent error: {exc}"}]}


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        rid, method, params = req.get("id"), req.get("method"), req.get("params") or {}
        if "id" not in req or rid is None or str(method or "").startswith("notifications/"):
            continue
        if method == "initialize":
            res: Any = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "signet-freeagent", "version": "0.1.0"}}
        elif method == "tools/list":
            res = {"tools": TOOLS}
        elif method == "tools/call":
            res = _handle_call(str(params.get("name") or ""), params.get("arguments") or {})
        else:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Method not found: {method}"}}) + "\n")
            sys.stdout.flush()
            continue
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
