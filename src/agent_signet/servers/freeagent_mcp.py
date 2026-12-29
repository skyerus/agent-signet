#!/usr/bin/env python3
"""
Full-coverage zero-dependency FreeAgent API v2 stdio MCP server hosted inside Agent Signet.

Receives `access_token` (and optional `company_name`) strictly from Agent Signet's encrypted
Vault via process env (auto-refreshed and respawned on token rotation by UpstreamManager).
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from agent_signet.http_pool import HTTPConnectionPool

_HTTP_POOL = HTTPConnectionPool(max_per_host=8, idle_ttl_seconds=60.0)

BASE = "https://api.freeagent.com/v2"
SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
FREEAGENT_RESOURCE_URL_RE = re.compile(r"^https://api(?:\.sandbox)?\.freeagent\.com/v2/[A-Za-z0-9_/-]+/([A-Za-z0-9._-]+)$")


def _ro(name: str, description: str, properties: dict[str, Any] | None = None, required: list[str] | None = None) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "object", "properties": properties or {}}
    if required:
        schema["required"] = required
    return {"name": name, "description": description, "annotations": {"readOnlyHint": True}, "inputSchema": schema}


def _rw(name: str, description: str, properties: dict[str, Any] | None = None, required: list[str] | None = None, destructive: bool = False) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "object", "properties": properties or {}}
    if required:
        schema["required"] = required
    ann: dict[str, Any] = {"readOnlyHint": False}
    if destructive:
        ann["destructiveHint"] = True
    return {"name": name, "description": description, "annotations": ann, "inputSchema": schema}


_ID_PROP = {"id": {"type": "string", "description": "Numeric/string resource ID or full FreeAgent resource URL."}}
_PAGE_PROPS = {"per_page": {"type": "integer"}, "page": {"type": "integer"}}

TOOLS: list[dict[str, Any]] = [
    # --- Company & Users (read-only) ---
    _ro("get_company", "Get FreeAgent company details and current user permission level."),
    _ro("get_tax_timeline", "Get upcoming company tax events and filing/payment deadlines."),
    _ro("list_business_categories", "List valid FreeAgent company business categories."),
    _ro("list_users", "List company users.", {"view": {"type": "string"}, **_PAGE_PROPS}),
    _ro("get_user", "Get a single FreeAgent user by ID or URL.", _ID_PROP, ["id"]),

    # --- Accounting, Categories & Financial Reports (read-only) ---
    _ro("list_categories", "List chart-of-accounts categories (nominal codes).", {"sub_accounts": {"type": "boolean"}}),
    _ro("get_category", "Get a single category by nominal code.", {"nominal_code": {"type": "string"}}, ["nominal_code"]),
    _ro("get_profit_and_loss", "Get Profit & Loss summary (optional from_date, to_date YYYY-MM-DD, or accounting_period).", {"from_date": {"type": "string"}, "to_date": {"type": "string"}, "accounting_period": {"type": "string"}}),
    _ro("get_balance_sheet", "Get Balance Sheet as of optional as_at_date (YYYY-MM-DD).", {"as_at_date": {"type": "string"}}),
    _ro("get_balance_sheet_opening_balances", "Get Balance Sheet opening balances."),
    _ro("get_trial_balance", "Get Trial Balance summary (optional from_date, to_date YYYY-MM-DD).", {"from_date": {"type": "string"}, "to_date": {"type": "string"}}),
    _ro("get_trial_balance_opening_balances", "Get Trial Balance opening balances."),
    _ro("list_accounting_transactions", "List nominal ledger accounting transactions.", {"from_date": {"type": "string"}, "to_date": {"type": "string"}, "nominal_code": {"type": "string"}, **_PAGE_PROPS}),
    _ro("get_cashflow", "Get cashflow report (optional from_date, to_date YYYY-MM-DD).", {"from_date": {"type": "string"}, "to_date": {"type": "string"}}),
    _ro("list_journal_sets", "List double-entry journal sets.", {"from_date": {"type": "string"}, "to_date": {"type": "string"}, "updated_since": {"type": "string"}, "tag": {"type": "string"}, **_PAGE_PROPS}),
    _ro("get_journal_set", "Get a single journal set by ID or URL.", _ID_PROP, ["id"]),
    _ro("get_opening_balances", "Get opening balances journal set."),
    _ro("list_capital_assets", "List capital assets.", {"view": {"type": "string"}, "include_history": {"type": "boolean"}, **_PAGE_PROPS}),
    _ro("get_capital_asset", "Get a single capital asset by ID or URL.", _ID_PROP, ["id"]),
    _ro("list_capital_asset_types", "List capital asset types."),

    # --- Banking (read-only) ---
    _ro("list_bank_accounts", "List FreeAgent bank accounts.", {"view": {"type": "string"}}),
    _ro("get_bank_account", "Get a single bank account by ID or URL.", _ID_PROP, ["id"]),
    _ro("list_bank_feeds", "List FreeAgent bank feeds and their states."),
    _ro("get_bank_feed", "Get a single bank feed by ID or URL.", _ID_PROP, ["id"]),
    _ro("list_bank_transactions", "List bank transactions for a bank_account URL (optional from_date, to_date, updated_since, view: unexplained/explained/manual/imported/marked_for_review).", {"bank_account": {"type": "string"}, "from_date": {"type": "string"}, "to_date": {"type": "string"}, "updated_since": {"type": "string"}, "view": {"type": "string"}, "last_uploaded": {"type": "boolean"}, **_PAGE_PROPS}, ["bank_account"]),
    _ro("get_bank_transaction", "Get a single bank transaction by ID or URL.", _ID_PROP, ["id"]),
    _ro("list_bank_transaction_explanations", "List bank transaction explanations for a bank_account URL.", {"bank_account": {"type": "string"}, "from_date": {"type": "string"}, "to_date": {"type": "string"}, "updated_since": {"type": "string"}, "for_approval_status": {"type": "string"}, **_PAGE_PROPS}, ["bank_account"]),
    _ro("get_bank_transaction_explanation", "Get a single bank transaction explanation by ID or URL.", _ID_PROP, ["id"]),

    # --- Contacts, Invoices, Credit Notes, Estimates & Projects (read-only) ---
    _ro("list_contacts", "List FreeAgent contacts (clients/suppliers).", {"view": {"type": "string"}, "sort": {"type": "string"}, **_PAGE_PROPS}),
    _ro("get_contact", "Get a single contact by ID or URL.", _ID_PROP, ["id"]),
    _ro("list_invoices", "List FreeAgent invoices (optional view: recent_open_or_overdue, open_or_overdue, draft, scheduled_to_email, thank_you_emails, reminder_emails, last_12_months).", {"view": {"type": "string"}, "contact": {"type": "string"}, "project": {"type": "string"}, "from_date": {"type": "string"}, "to_date": {"type": "string"}, "updated_since": {"type": "string"}, "nested_invoice_items": {"type": "boolean"}, "sort": {"type": "string"}, **_PAGE_PROPS}),
    _ro("get_invoice", "Get a single invoice (including line items) by ID or URL.", _ID_PROP, ["id"]),
    _ro("get_invoice_pdf", "Get the official FreeAgent PDF for an invoice as base64 JSON (`pdf.content`).", _ID_PROP, ["id"]),
    _ro("list_invoice_timeline", "Get invoice timeline (upcoming and recent invoice events)."),
    _ro("get_invoice_default_additional_text", "Get default additional text for new invoices."),
    _ro("list_recurring_invoices", "List recurring invoice profiles.", {"view": {"type": "string"}, "contact": {"type": "string"}, **_PAGE_PROPS}),
    _ro("get_recurring_invoice", "Get a single recurring invoice profile by ID or URL.", _ID_PROP, ["id"]),
    _ro("list_credit_notes", "List sales credit notes.", {"view": {"type": "string"}, "contact": {"type": "string"}, "project": {"type": "string"}, "from_date": {"type": "string"}, "to_date": {"type": "string"}, "nested_credit_note_items": {"type": "boolean"}, **_PAGE_PROPS}),
    _ro("get_credit_note", "Get a single credit note by ID or URL.", _ID_PROP, ["id"]),
    _ro("get_credit_note_pdf", "Get the official FreeAgent PDF for a credit note as base64 JSON (`pdf.content`).", _ID_PROP, ["id"]),
    _ro("list_credit_note_reconciliations", "List credit note reconciliations.", {"from_date": {"type": "string"}, "to_date": {"type": "string"}, **_PAGE_PROPS}),
    _ro("list_estimates", "List sales estimates/quotes.", {"view": {"type": "string"}, "contact": {"type": "string"}, "project": {"type": "string"}, "from_date": {"type": "string"}, "to_date": {"type": "string"}, **_PAGE_PROPS}),
    _ro("get_estimate", "Get a single estimate by ID or URL.", _ID_PROP, ["id"]),
    _ro("get_estimate_pdf", "Get the official FreeAgent PDF for an estimate as base64 JSON (`pdf.content`).", _ID_PROP, ["id"]),
    _ro("list_projects", "List projects.", {"view": {"type": "string"}, "contact": {"type": "string"}, "sort": {"type": "string"}, **_PAGE_PROPS}),
    _ro("get_project", "Get a single project by ID or URL.", _ID_PROP, ["id"]),
    _ro("list_tasks", "List project tasks.", {"project": {"type": "string"}, "view": {"type": "string"}, **_PAGE_PROPS}),
    _ro("get_task", "Get a single task by ID or URL.", _ID_PROP, ["id"]),
    _ro("list_timeslips", "List timeslips.", {"user": {"type": "string"}, "task": {"type": "string"}, "project": {"type": "string"}, "from_date": {"type": "string"}, "to_date": {"type": "string"}, "view": {"type": "string"}, "nested": {"type": "boolean"}, **_PAGE_PROPS}),
    _ro("get_timeslip", "Get a single timeslip by ID or URL.", _ID_PROP, ["id"]),

    # --- Bills, Expenses, Attachments, Notes, Inventory & Properties (read-only) ---
    _ro("list_bills", "List FreeAgent bills (supplier invoices).", {"view": {"type": "string"}, "contact": {"type": "string"}, "project": {"type": "string"}, "from_date": {"type": "string"}, "to_date": {"type": "string"}, "nested_bill_items": {"type": "boolean"}, **_PAGE_PROPS}),
    _ro("get_bill", "Get a single supplier bill by ID or URL.", _ID_PROP, ["id"]),
    _ro("list_expenses", "List FreeAgent out-of-pocket expenses.", {"view": {"type": "string"}, "user": {"type": "string"}, "project": {"type": "string"}, "from_date": {"type": "string"}, "to_date": {"type": "string"}, **_PAGE_PROPS}),
    _ro("get_expense", "Get a single out-of-pocket expense by ID or URL.", _ID_PROP, ["id"]),
    _ro("get_expense_mileage_settings", "Get company expense mileage rates and settings."),
    _ro(
        "get_attachment",
        "Get attachment metadata and temporary download URL by ID or URL. "
        "Note: FreeAgent has no global `list_attachments` tool or API endpoint — obtain attachment IDs/URLs "
        "from bills (`list_bills`/`get_bill`), expenses (`list_expenses`/`get_expense`), or bank transaction "
        "explanations (`list_bank_transaction_explanations`/`get_bank_transaction_explanation`).",
        _ID_PROP,
        ["id"],
    ),
    _ro(
        "list_notes",
        "List notes for a contact or project. Requires either `contact` or `project` (FreeAgent API returns HTTP 400 when both are omitted).",
        {
            "contact": {"type": "string", "description": "FreeAgent contact URL or ID. Required unless `project` is provided."},
            "project": {"type": "string", "description": "FreeAgent project URL or ID. Required unless `contact` is provided."},
        },
    ),
    _ro("get_note", "Get a single note by ID or URL.", _ID_PROP, ["id"]),
    _ro("list_price_list_items", "List price list items.", {"sort": {"type": "string"}, **_PAGE_PROPS}),
    _ro("get_price_list_item", "Get a single price list item by ID or URL.", _ID_PROP, ["id"]),
    _ro("list_stock_items", "List stock items.", _PAGE_PROPS),
    _ro("get_stock_item", "Get a single stock item by ID or URL.", _ID_PROP, ["id"]),
    _ro("list_properties", "List rental properties (landlord accounts).", _PAGE_PROPS),

    # --- UK Tax, Statutory Filings & Payroll (read-only) ---
    _ro("list_corporation_tax_returns", "List UK Corporation Tax returns.", _PAGE_PROPS),
    _ro("get_corporation_tax_return", "Get a UK Corporation Tax return by period_ends_on (YYYY-MM-DD).", {"period_ends_on": {"type": "string"}}, ["period_ends_on"]),
    _ro("list_final_accounts_reports", "List UK Final Accounts reports.", _PAGE_PROPS),
    _ro("get_final_accounts_report", "Get a UK Final Accounts report by period_ends_on (YYYY-MM-DD).", {"period_ends_on": {"type": "string"}}, ["period_ends_on"]),
    _ro("list_vat_returns", "List UK VAT returns.", _PAGE_PROPS),
    _ro("get_vat_return", "Get a UK VAT return by period_ends_on (YYYY-MM-DD).", {"period_ends_on": {"type": "string"}}, ["period_ends_on"]),
    _ro("list_sales_tax_periods", "List sales tax / VAT periods."),
    _ro("list_self_assessment_returns", "List UK Self Assessment returns for a user ID or URL.", {"user_id": {"type": "string"}}, ["user_id"]),
    _ro("get_self_assessment_return", "Get a UK Self Assessment return for a user by period_ends_on (YYYY-MM-DD).", {"user_id": {"type": "string"}, "period_ends_on": {"type": "string"}}, ["user_id", "period_ends_on"]),
    _ro("list_payroll_periods", "List UK RTI payroll periods for a tax year ending year (e.g. 2027 for 2026/27).", {"year": {"type": "integer"}}, ["year"]),
    _ro("get_payroll_period", "Get payslips and totals for a specific payroll tax year and period (0-11).", {"year": {"type": "integer"}, "period": {"type": "integer"}}, ["year", "period"]),
    _ro("list_payroll_profiles", "List payroll profiles for a tax year ending year.", {"year": {"type": "integer"}}, ["year"]),
    _ro("list_cis_bands", "List UK Construction Industry Scheme (CIS) bands."),

    # --- Generic Read-Only GET (any FreeAgent v2 GET endpoint) ---
    _ro("api_get", "Perform any read-only FreeAgent API v2 GET request on a relative path (e.g. /bank_feeds, /invoices/123/pdf).", {"path": {"type": "string"}, "query": {"type": "object"}, "api_version": {"type": "string"}}, ["path"]),

    # --- Write / Mutating Tools (Alignment-Judge-gated) ---
    _rw("create_invoice", "Create a new FreeAgent invoice (`invoice` payload).", {"invoice": {"type": "object"}}, ["invoice"]),
    _rw("update_invoice", "Update an existing FreeAgent invoice by ID or URL.", {**_ID_PROP, "invoice": {"type": "object"}}, ["id", "invoice"]),
    _rw("delete_invoice", "Delete a FreeAgent invoice by ID or URL.", _ID_PROP, ["id"], destructive=True),
    _rw("send_invoice_email", "Email an invoice via FreeAgent (`invoice.email` payload).", {**_ID_PROP, "email": {"type": "object"}}, ["id", "email"]),
    _rw("transition_invoice_status", "Transition an invoice status (mark_as_sent, mark_as_draft, mark_as_cancelled, mark_as_scheduled).", {**_ID_PROP, "transition": {"type": "string", "enum": ["mark_as_sent", "mark_as_draft", "mark_as_cancelled", "mark_as_scheduled"]}}, ["id", "transition"]),
    _rw("create_credit_note", "Create a new sales credit note.", {"credit_note": {"type": "object"}}, ["credit_note"]),
    _rw("update_credit_note", "Update an existing sales credit note by ID or URL.", {**_ID_PROP, "credit_note": {"type": "object"}}, ["id", "credit_note"]),
    _rw("delete_credit_note", "Delete a sales credit note by ID or URL.", _ID_PROP, ["id"], destructive=True),
    _rw("create_estimate", "Create a new estimate/quote.", {"estimate": {"type": "object"}}, ["estimate"]),
    _rw("update_estimate", "Update an existing estimate by ID or URL.", {**_ID_PROP, "estimate": {"type": "object"}}, ["id", "estimate"]),
    _rw("delete_estimate", "Delete an estimate by ID or URL.", _ID_PROP, ["id"], destructive=True),
    _rw("send_estimate_email", "Email an estimate via FreeAgent.", {**_ID_PROP, "email": {"type": "object"}}, ["id", "email"]),
    _rw("create_bill", "Create a new supplier bill.", {"bill": {"type": "object"}}, ["bill"]),
    _rw("update_bill", "Update an existing supplier bill by ID or URL.", {**_ID_PROP, "bill": {"type": "object"}}, ["id", "bill"]),
    _rw("delete_bill", "Delete a supplier bill by ID or URL.", _ID_PROP, ["id"], destructive=True),
    _rw("create_expense", "Create a new out-of-pocket expense.", {"expense": {"type": "object"}}, ["expense"]),
    _rw("update_expense", "Update an existing out-of-pocket expense by ID or URL.", {**_ID_PROP, "expense": {"type": "object"}}, ["id", "expense"]),
    _rw("delete_expense", "Delete an out-of-pocket expense by ID or URL.", _ID_PROP, ["id"], destructive=True),
    _rw("create_bank_transaction_explanation", "Create a bank transaction explanation.", {"bank_transaction_explanation": {"type": "object"}}, ["bank_transaction_explanation"]),
    _rw("update_bank_transaction_explanation", "Update an existing bank transaction explanation by ID or URL.", {**_ID_PROP, "bank_transaction_explanation": {"type": "object"}}, ["id", "bank_transaction_explanation"]),
    _rw("delete_bank_transaction_explanation", "Delete a bank transaction explanation by ID or URL.", _ID_PROP, ["id"], destructive=True),
    _rw("add_bank_transaction_explanation_attachments", "Attach one or more files (base64 data, file_name, content_type, description) to a bank transaction explanation using FreeAgent API version 2026-09-01.", {**_ID_PROP, "attachments": {"type": "array", "items": {"type": "object"}}}, ["id", "attachments"]),
    _rw("create_contact", "Create a new contact (client/supplier).", {"contact": {"type": "object"}}, ["contact"]),
    _rw("update_contact", "Update an existing contact by ID or URL.", {**_ID_PROP, "contact": {"type": "object"}}, ["id", "contact"]),
    _rw("delete_contact", "Delete a contact by ID or URL.", _ID_PROP, ["id"], destructive=True),
    _rw("create_project", "Create a new project.", {"project": {"type": "object"}}, ["project"]),
    _rw("update_project", "Update an existing project by ID or URL.", {**_ID_PROP, "project": {"type": "object"}}, ["id", "project"]),
    _rw("delete_project", "Delete a project by ID or URL.", _ID_PROP, ["id"], destructive=True),
    _rw("create_task", "Create a task under a project URL.", {"project": {"type": "string"}, "task": {"type": "object"}}, ["project", "task"]),
    _rw("update_task", "Update an existing task by ID or URL.", {**_ID_PROP, "task": {"type": "object"}}, ["id", "task"]),
    _rw("delete_task", "Delete a task by ID or URL.", _ID_PROP, ["id"], destructive=True),
    _rw("create_timeslip", "Create a new timeslip.", {"timeslip": {"type": "object"}}, ["timeslip"]),
    _rw("update_timeslip", "Update an existing timeslip by ID or URL.", {**_ID_PROP, "timeslip": {"type": "object"}}, ["id", "timeslip"]),
    _rw("delete_timeslip", "Delete a timeslip by ID or URL.", _ID_PROP, ["id"], destructive=True),
    _rw("create_journal_set", "Create a new double-entry journal set.", {"journal_set": {"type": "object"}}, ["journal_set"]),
    _rw("update_journal_set", "Update an existing journal set by ID or URL.", {**_ID_PROP, "journal_set": {"type": "object"}}, ["id", "journal_set"]),
    _rw("delete_journal_set", "Delete a journal set by ID or URL.", _ID_PROP, ["id"], destructive=True),
    _rw("create_note", "Create a note on a contact or project.", {"contact": {"type": "string"}, "project": {"type": "string"}, "note": {"type": "object"}}, ["note"]),
    _rw("update_note", "Update an existing note by ID or URL.", {**_ID_PROP, "note": {"type": "object"}}, ["id", "note"]),
    _rw("delete_note", "Delete a note by ID or URL.", _ID_PROP, ["id"], destructive=True),
    _rw("delete_attachment", "Delete an attachment by ID or URL.", _ID_PROP, ["id"], destructive=True),
    _rw("api_mutate", "Perform a write/mutating FreeAgent v2 API request (POST, PUT, DELETE) on any relative path (e.g. /invoices, /expenses, /bank_transaction_explanations).", {"method": {"type": "string", "enum": ["POST", "PUT", "DELETE"]}, "path": {"type": "string"}, "query": {"type": "object"}, "body": {"type": "object"}, "api_version": {"type": "string"}}, ["method", "path"]),
]


def _extract_id(value: Any, field_name: str = "id") -> str:
    raw = str(value or "").strip()
    m = FREEAGENT_RESOURCE_URL_RE.match(raw)
    if m:
        raw = m.group(1)
    if not raw or not SAFE_SEGMENT_RE.match(raw) or raw in (".", ".."):
        raise ValueError(f"Invalid FreeAgent {field_name}: {value!r}")
    return raw


def _normalize_path(path: Any) -> str:
    raw = str(path or "").strip()
    if not raw:
        raise ValueError("FreeAgent API path is required.")
    if "://" in raw or raw.startswith("//") or any(ch in raw for ch in ("\r", "\n", "\t", " ")):
        raise ValueError(f"Invalid FreeAgent API path: {raw!r}")
    if not raw.startswith("/"):
        raw = "/" + raw
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme or parsed.netloc:
        raise ValueError(f"Invalid FreeAgent API path: {raw!r}")
    parts = [p for p in parsed.path.split("/") if p]
    if any(p in (".", "..") for p in parts):
        raise ValueError(f"Path traversal not allowed in FreeAgent API path: {raw!r}")
    return raw


def _bool_str(val: Any) -> str | None:
    if val is None:
        return None
    if isinstance(val, bool):
        return "true" if val else "false"
    return str(val)


def _fa_request(
    method: str,
    path: str,
    query: dict[str, Any] | None = None,
    body: dict[str, Any] | None = None,
    api_version: str | None = None,
) -> Any:
    token = os.environ.get("access_token", "").strip()
    if not token:
        raise RuntimeError("Missing FreeAgent access_token in Hub Vault environment.")
    norm_path = _normalize_path(path)
    url = BASE + norm_path
    if query:
        clean_q = {k: str(v) for k, v in query.items() if v is not None and str(v) != ""}
        if clean_q:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(clean_q)
    headers = {
        "Accept": "application/json",
        "Authorization": f"Bearer {token}",
        "User-Agent": "Agent-Signet-FreeAgent-MCP/0.2",
    }
    if api_version and str(api_version).strip():
        headers["X-Api-Version"] = str(api_version).strip()
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    resp = _HTTP_POOL.request(url, method=method, headers=headers, body=data, timeout=30)
    raw = resp.body.decode("utf-8")
    return json.loads(raw) if raw.strip() else {"status": resp.status}


def _handle_call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    try:
        # --- Company & Users ---
        if name == "get_company":
            data = {"company": _fa_request("GET", "/company").get("company"), "user": _fa_request("GET", "/users/me").get("user")}
        elif name == "get_tax_timeline":
            data = _fa_request("GET", "/company/tax_timeline")
        elif name == "list_business_categories":
            data = _fa_request("GET", "/company/business_categories")
        elif name == "list_users":
            data = _fa_request("GET", "/users", {"view": args.get("view"), "per_page": args.get("per_page", 50), "page": args.get("page")})
        elif name == "get_user":
            data = _fa_request("GET", f"/users/{_extract_id(args.get('id'))}")

        # --- Accounting, Categories & Financial Reports ---
        elif name == "list_categories":
            data = _fa_request("GET", "/categories", {"sub_accounts": _bool_str(args.get("sub_accounts"))})
        elif name == "get_category":
            data = _fa_request("GET", f"/categories/{_extract_id(args.get('nominal_code'), 'nominal_code')}")
        elif name == "get_profit_and_loss":
            data = _fa_request("GET", "/accounting/profit_and_loss/summary", {"from_date": args.get("from_date"), "to_date": args.get("to_date"), "accounting_period": args.get("accounting_period")})
        elif name == "get_balance_sheet":
            data = _fa_request("GET", "/accounting/balance_sheet", {"as_at_date": args.get("as_at_date")})
        elif name == "get_balance_sheet_opening_balances":
            data = _fa_request("GET", "/accounting/balance_sheet/opening_balances")
        elif name == "get_trial_balance":
            data = _fa_request("GET", "/accounting/trial_balance/summary", {"from_date": args.get("from_date"), "to_date": args.get("to_date")})
        elif name == "get_trial_balance_opening_balances":
            data = _fa_request("GET", "/accounting/trial_balance/summary/opening_balances")
        elif name == "list_accounting_transactions":
            data = _fa_request("GET", "/accounting/transactions", {"from_date": args.get("from_date"), "to_date": args.get("to_date"), "nominal_code": args.get("nominal_code"), "per_page": args.get("per_page", 50), "page": args.get("page")})
        elif name == "get_cashflow":
            data = _fa_request("GET", "/cashflow", {"from_date": args.get("from_date"), "to_date": args.get("to_date")})
        elif name == "list_journal_sets":
            data = _fa_request("GET", "/journal_sets", {"from_date": args.get("from_date"), "to_date": args.get("to_date"), "updated_since": args.get("updated_since"), "tag": args.get("tag"), "per_page": args.get("per_page", 50), "page": args.get("page")})
        elif name == "get_journal_set":
            data = _fa_request("GET", f"/journal_sets/{_extract_id(args.get('id'))}")
        elif name == "get_opening_balances":
            data = _fa_request("GET", "/journal_sets/opening_balances")
        elif name == "list_capital_assets":
            data = _fa_request("GET", "/capital_assets", {"view": args.get("view"), "include_history": _bool_str(args.get("include_history")), "per_page": args.get("per_page", 50), "page": args.get("page")})
        elif name == "get_capital_asset":
            data = _fa_request("GET", f"/capital_assets/{_extract_id(args.get('id'))}")
        elif name == "list_capital_asset_types":
            data = _fa_request("GET", "/capital_asset_types")

        # --- Banking ---
        elif name == "list_bank_accounts":
            data = _fa_request("GET", "/bank_accounts", {"view": args.get("view")})
        elif name == "get_bank_account":
            data = _fa_request("GET", f"/bank_accounts/{_extract_id(args.get('id'))}")
        elif name == "list_bank_feeds":
            data = _fa_request("GET", "/bank_feeds")
        elif name == "get_bank_feed":
            data = _fa_request("GET", f"/bank_feeds/{_extract_id(args.get('id'))}")
        elif name == "list_bank_transactions":
            data = _fa_request("GET", "/bank_transactions", {
                "bank_account": args["bank_account"],
                "from_date": args.get("from_date"),
                "to_date": args.get("to_date"),
                "updated_since": args.get("updated_since"),
                "view": args.get("view"),
                "last_uploaded": _bool_str(args.get("last_uploaded")),
                "per_page": args.get("per_page", 50),
                "page": args.get("page"),
            })
        elif name == "get_bank_transaction":
            data = _fa_request("GET", f"/bank_transactions/{_extract_id(args.get('id'))}")
        elif name == "list_bank_transaction_explanations":
            data = _fa_request("GET", "/bank_transaction_explanations", {
                "bank_account": args["bank_account"],
                "from_date": args.get("from_date"),
                "to_date": args.get("to_date"),
                "updated_since": args.get("updated_since"),
                "for_approval_status": args.get("for_approval_status"),
                "per_page": args.get("per_page", 50),
                "page": args.get("page"),
            })
        elif name == "get_bank_transaction_explanation":
            data = _fa_request("GET", f"/bank_transaction_explanations/{_extract_id(args.get('id'))}")

        # --- Contacts, Invoices, Credit Notes, Estimates & Projects ---
        elif name == "list_contacts":
            data = _fa_request("GET", "/contacts", {"view": args.get("view"), "sort": args.get("sort"), "per_page": args.get("per_page", 50), "page": args.get("page")})
        elif name == "get_contact":
            data = _fa_request("GET", f"/contacts/{_extract_id(args.get('id'))}")
        elif name == "list_invoices":
            data = _fa_request("GET", "/invoices", {
                "view": args.get("view"),
                "contact": args.get("contact"),
                "project": args.get("project"),
                "from_date": args.get("from_date"),
                "to_date": args.get("to_date"),
                "updated_since": args.get("updated_since"),
                "nested_invoice_items": _bool_str(args.get("nested_invoice_items")),
                "sort": args.get("sort"),
                "per_page": args.get("per_page", 50),
                "page": args.get("page"),
            })
        elif name == "get_invoice":
            data = _fa_request("GET", f"/invoices/{_extract_id(args.get('id'))}")
        elif name == "get_invoice_pdf":
            data = _fa_request("GET", f"/invoices/{_extract_id(args.get('id'))}/pdf")
        elif name == "list_invoice_timeline":
            data = _fa_request("GET", "/invoices/timeline")
        elif name == "get_invoice_default_additional_text":
            data = _fa_request("GET", "/invoices/default_additional_text")
        elif name == "list_recurring_invoices":
            data = _fa_request("GET", "/recurring_invoices", {"view": args.get("view"), "contact": args.get("contact"), "per_page": args.get("per_page", 50), "page": args.get("page")})
        elif name == "get_recurring_invoice":
            data = _fa_request("GET", f"/recurring_invoices/{_extract_id(args.get('id'))}")
        elif name == "list_credit_notes":
            data = _fa_request("GET", "/credit_notes", {
                "view": args.get("view"),
                "contact": args.get("contact"),
                "project": args.get("project"),
                "from_date": args.get("from_date"),
                "to_date": args.get("to_date"),
                "nested_credit_note_items": _bool_str(args.get("nested_credit_note_items")),
                "per_page": args.get("per_page", 50),
                "page": args.get("page"),
            })
        elif name == "get_credit_note":
            data = _fa_request("GET", f"/credit_notes/{_extract_id(args.get('id'))}")
        elif name == "get_credit_note_pdf":
            data = _fa_request("GET", f"/credit_notes/{_extract_id(args.get('id'))}/pdf")
        elif name == "list_credit_note_reconciliations":
            data = _fa_request("GET", "/credit_note_reconciliations", {"from_date": args.get("from_date"), "to_date": args.get("to_date"), "per_page": args.get("per_page", 50), "page": args.get("page")})
        elif name == "list_estimates":
            data = _fa_request("GET", "/estimates", {"view": args.get("view"), "contact": args.get("contact"), "project": args.get("project"), "from_date": args.get("from_date"), "to_date": args.get("to_date"), "per_page": args.get("per_page", 50), "page": args.get("page")})
        elif name == "get_estimate":
            data = _fa_request("GET", f"/estimates/{_extract_id(args.get('id'))}")
        elif name == "get_estimate_pdf":
            data = _fa_request("GET", f"/estimates/{_extract_id(args.get('id'))}/pdf")
        elif name == "list_projects":
            data = _fa_request("GET", "/projects", {"view": args.get("view"), "contact": args.get("contact"), "sort": args.get("sort"), "per_page": args.get("per_page", 50), "page": args.get("page")})
        elif name == "get_project":
            data = _fa_request("GET", f"/projects/{_extract_id(args.get('id'))}")
        elif name == "list_tasks":
            data = _fa_request("GET", "/tasks", {"project": args.get("project"), "view": args.get("view"), "per_page": args.get("per_page", 50), "page": args.get("page")})
        elif name == "get_task":
            data = _fa_request("GET", f"/tasks/{_extract_id(args.get('id'))}")
        elif name == "list_timeslips":
            data = _fa_request("GET", "/timeslips", {"user": args.get("user"), "task": args.get("task"), "project": args.get("project"), "from_date": args.get("from_date"), "to_date": args.get("to_date"), "view": args.get("view"), "nested": _bool_str(args.get("nested")), "per_page": args.get("per_page", 50), "page": args.get("page")})
        elif name == "get_timeslip":
            data = _fa_request("GET", f"/timeslips/{_extract_id(args.get('id'))}")

        # --- Bills, Expenses, Attachments, Notes, Inventory & Properties ---
        elif name == "list_bills":
            data = _fa_request("GET", "/bills", {"view": args.get("view"), "contact": args.get("contact"), "project": args.get("project"), "from_date": args.get("from_date"), "to_date": args.get("to_date"), "nested_bill_items": _bool_str(args.get("nested_bill_items")), "per_page": args.get("per_page", 50), "page": args.get("page")})
        elif name == "get_bill":
            data = _fa_request("GET", f"/bills/{_extract_id(args.get('id'))}")
        elif name == "list_expenses":
            data = _fa_request("GET", "/expenses", {"view": args.get("view"), "user": args.get("user"), "project": args.get("project"), "from_date": args.get("from_date"), "to_date": args.get("to_date"), "per_page": args.get("per_page", 50), "page": args.get("page")})
        elif name == "get_expense":
            data = _fa_request("GET", f"/expenses/{_extract_id(args.get('id'))}")
        elif name == "get_expense_mileage_settings":
            data = _fa_request("GET", "/expenses/mileage_settings")
        elif name == "get_attachment":
            data = _fa_request("GET", f"/attachments/{_extract_id(args.get('id'))}")
        elif name == "list_notes":
            contact = str(args.get("contact") or "").strip() or None
            project = str(args.get("project") or "").strip() or None
            if not contact and not project:
                raise ValueError(
                    "list_notes requires either 'contact' or 'project' (FreeAgent API returns HTTP 400 when both are omitted). "
                    "Obtain a contact URL via list_contacts or a project URL via list_projects first."
                )
            data = _fa_request("GET", "/notes", {"contact": contact, "project": project})
        elif name == "get_note":
            data = _fa_request("GET", f"/notes/{_extract_id(args.get('id'))}")
        elif name == "list_price_list_items":
            data = _fa_request("GET", "/price_list_items", {"sort": args.get("sort"), "per_page": args.get("per_page", 50), "page": args.get("page")})
        elif name == "get_price_list_item":
            data = _fa_request("GET", f"/price_list_items/{_extract_id(args.get('id'))}")
        elif name == "list_stock_items":
            data = _fa_request("GET", "/stock_items", {"per_page": args.get("per_page", 50), "page": args.get("page")})
        elif name == "get_stock_item":
            data = _fa_request("GET", f"/stock_items/{_extract_id(args.get('id'))}")
        elif name == "list_properties":
            data = _fa_request("GET", "/properties", {"per_page": args.get("per_page", 50), "page": args.get("page")})

        # --- UK Tax, Statutory Filings & Payroll ---
        elif name == "list_corporation_tax_returns":
            data = _fa_request("GET", "/corporation_tax_returns", {"per_page": args.get("per_page", 50), "page": args.get("page")})
        elif name == "get_corporation_tax_return":
            data = _fa_request("GET", f"/corporation_tax_returns/{_extract_id(args.get('period_ends_on'), 'period_ends_on')}")
        elif name == "list_final_accounts_reports":
            data = _fa_request("GET", "/final_accounts_reports", {"per_page": args.get("per_page", 50), "page": args.get("page")})
        elif name == "get_final_accounts_report":
            data = _fa_request("GET", f"/final_accounts_reports/{_extract_id(args.get('period_ends_on'), 'period_ends_on')}")
        elif name == "list_vat_returns":
            data = _fa_request("GET", "/vat_returns", {"per_page": args.get("per_page", 50), "page": args.get("page")})
        elif name == "get_vat_return":
            data = _fa_request("GET", f"/vat_returns/{_extract_id(args.get('period_ends_on'), 'period_ends_on')}")
        elif name == "list_sales_tax_periods":
            data = _fa_request("GET", "/sales_tax_periods")
        elif name == "list_self_assessment_returns":
            data = _fa_request("GET", f"/users/{_extract_id(args.get('user_id'), 'user_id')}/self_assessment_returns")
        elif name == "get_self_assessment_return":
            data = _fa_request("GET", f"/users/{_extract_id(args.get('user_id'), 'user_id')}/self_assessment_returns/{_extract_id(args.get('period_ends_on'), 'period_ends_on')}")
        elif name == "list_payroll_periods":
            data = _fa_request("GET", f"/payroll/{int(args['year'])}")
        elif name == "get_payroll_period":
            data = _fa_request("GET", f"/payroll/{int(args['year'])}/{int(args['period'])}")
        elif name == "list_payroll_profiles":
            data = _fa_request("GET", f"/payroll_profiles/{int(args['year'])}")
        elif name == "list_cis_bands":
            data = _fa_request("GET", "/cis_bands")

        # --- Generic Read-Only GET ---
        elif name == "api_get":
            query = args.get("query")
            if query is not None and not isinstance(query, dict):
                raise ValueError("query must be a JSON object")
            data = _fa_request("GET", str(args["path"]), query=query, api_version=args.get("api_version"))

        # --- Write / Mutating Tools ---
        elif name == "create_invoice":
            data = _fa_request("POST", "/invoices", body={"invoice": args["invoice"]})
        elif name == "update_invoice":
            data = _fa_request("PUT", f"/invoices/{_extract_id(args.get('id'))}", body={"invoice": args["invoice"]})
        elif name == "delete_invoice":
            data = _fa_request("DELETE", f"/invoices/{_extract_id(args.get('id'))}")
        elif name == "send_invoice_email":
            data = _fa_request("POST", f"/invoices/{_extract_id(args.get('id'))}/send_email", body={"invoice": {"email": args["email"]}})
        elif name == "transition_invoice_status":
            tr = str(args["transition"])
            if tr not in ("mark_as_sent", "mark_as_draft", "mark_as_cancelled", "mark_as_scheduled"):
                raise ValueError(f"Unsupported invoice transition: {tr}")
            data = _fa_request("PUT", f"/invoices/{_extract_id(args.get('id'))}/transitions/{tr}")
        elif name == "create_credit_note":
            data = _fa_request("POST", "/credit_notes", body={"credit_note": args["credit_note"]})
        elif name == "update_credit_note":
            data = _fa_request("PUT", f"/credit_notes/{_extract_id(args.get('id'))}", body={"credit_note": args["credit_note"]})
        elif name == "delete_credit_note":
            data = _fa_request("DELETE", f"/credit_notes/{_extract_id(args.get('id'))}")
        elif name == "create_estimate":
            data = _fa_request("POST", "/estimates", body={"estimate": args["estimate"]})
        elif name == "update_estimate":
            data = _fa_request("PUT", f"/estimates/{_extract_id(args.get('id'))}", body={"estimate": args["estimate"]})
        elif name == "delete_estimate":
            data = _fa_request("DELETE", f"/estimates/{_extract_id(args.get('id'))}")
        elif name == "send_estimate_email":
            data = _fa_request("POST", f"/estimates/{_extract_id(args.get('id'))}/send_email", body={"estimate": {"email": args["email"]}})
        elif name == "create_bill":
            data = _fa_request("POST", "/bills", body={"bill": args["bill"]})
        elif name == "update_bill":
            data = _fa_request("PUT", f"/bills/{_extract_id(args.get('id'))}", body={"bill": args["bill"]})
        elif name == "delete_bill":
            data = _fa_request("DELETE", f"/bills/{_extract_id(args.get('id'))}")
        elif name == "create_expense":
            data = _fa_request("POST", "/expenses", body={"expense": args["expense"]})
        elif name == "update_expense":
            data = _fa_request("PUT", f"/expenses/{_extract_id(args.get('id'))}", body={"expense": args["expense"]})
        elif name == "delete_expense":
            data = _fa_request("DELETE", f"/expenses/{_extract_id(args.get('id'))}")
        elif name == "create_bank_transaction_explanation":
            data = _fa_request("POST", "/bank_transaction_explanations", body={"bank_transaction_explanation": args["bank_transaction_explanation"]})
        elif name == "update_bank_transaction_explanation":
            data = _fa_request("PUT", f"/bank_transaction_explanations/{_extract_id(args.get('id'))}", body={"bank_transaction_explanation": args["bank_transaction_explanation"]})
        elif name == "delete_bank_transaction_explanation":
            data = _fa_request("DELETE", f"/bank_transaction_explanations/{_extract_id(args.get('id'))}")
        elif name == "add_bank_transaction_explanation_attachments":
            data = _fa_request(
                "POST",
                f"/bank_transaction_explanations/{_extract_id(args.get('id'))}/attachments",
                body={"attachments": args["attachments"]},
                api_version="2026-09-01",
            )
        elif name == "create_contact":
            data = _fa_request("POST", "/contacts", body={"contact": args["contact"]})
        elif name == "update_contact":
            data = _fa_request("PUT", f"/contacts/{_extract_id(args.get('id'))}", body={"contact": args["contact"]})
        elif name == "delete_contact":
            data = _fa_request("DELETE", f"/contacts/{_extract_id(args.get('id'))}")
        elif name == "create_project":
            data = _fa_request("POST", "/projects", body={"project": args["project"]})
        elif name == "update_project":
            data = _fa_request("PUT", f"/projects/{_extract_id(args.get('id'))}", body={"project": args["project"]})
        elif name == "delete_project":
            data = _fa_request("DELETE", f"/projects/{_extract_id(args.get('id'))}")
        elif name == "create_task":
            data = _fa_request("POST", "/tasks", query={"project": args["project"]}, body={"task": args["task"]})
        elif name == "update_task":
            data = _fa_request("PUT", f"/tasks/{_extract_id(args.get('id'))}", body={"task": args["task"]})
        elif name == "delete_task":
            data = _fa_request("DELETE", f"/tasks/{_extract_id(args.get('id'))}")
        elif name == "create_timeslip":
            data = _fa_request("POST", "/timeslips", body={"timeslip": args["timeslip"]})
        elif name == "update_timeslip":
            data = _fa_request("PUT", f"/timeslips/{_extract_id(args.get('id'))}", body={"timeslip": args["timeslip"]})
        elif name == "delete_timeslip":
            data = _fa_request("DELETE", f"/timeslips/{_extract_id(args.get('id'))}")
        elif name == "create_journal_set":
            data = _fa_request("POST", "/journal_sets", body={"journal_set": args["journal_set"]})
        elif name == "update_journal_set":
            data = _fa_request("PUT", f"/journal_sets/{_extract_id(args.get('id'))}", body={"journal_set": args["journal_set"]})
        elif name == "delete_journal_set":
            data = _fa_request("DELETE", f"/journal_sets/{_extract_id(args.get('id'))}")
        elif name == "create_note":
            data = _fa_request("POST", "/notes", query={"contact": args.get("contact"), "project": args.get("project")}, body={"note": args["note"]})
        elif name == "update_note":
            data = _fa_request("PUT", f"/notes/{_extract_id(args.get('id'))}", body={"note": args["note"]})
        elif name == "delete_note":
            data = _fa_request("DELETE", f"/notes/{_extract_id(args.get('id'))}")
        elif name == "delete_attachment":
            data = _fa_request("DELETE", f"/attachments/{_extract_id(args.get('id'))}")
        elif name == "api_mutate":
            method = str(args["method"]).upper()
            if method not in ("POST", "PUT", "DELETE"):
                raise ValueError("method must be POST, PUT, or DELETE")
            query = args.get("query")
            if query is not None and not isinstance(query, dict):
                raise ValueError("query must be a JSON object")
            data = _fa_request(method, str(args["path"]), query=query, body=args.get("body"), api_version=args.get("api_version"))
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
            res: Any = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "signet-freeagent", "version": "0.2.0"}}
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
