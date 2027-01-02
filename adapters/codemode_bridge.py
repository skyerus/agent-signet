#!/usr/bin/env python3
"""
Agent Signet — Zero-dependency Code Mode MCP Bridge (Cloudflare Code Mode pattern).

Instead of loading dozens of raw MCP tool schemas into every LLM turn, exposes 3 tools:
  1. `signet_search(query, integration)` — dynamic table-of-contents + on-demand tool discovery
  2. `signet_execute(code)` — runs a short Python snippet in a restricted, secretless child
     process with a pre-injected `signet.call("<integration>/<instance>:<tool>", **kwargs)` client.
  3. `signet_feedback(...)` — records local-only MCP friction/feedback for the Patterns digest
     (strictly isolated from the Alignment Judge).

Security properties:
  - The Hub itself executes ZERO untrusted code.
  - The child Python runner has NO credentials in its env, NO filesystem/network/subprocess
    access (enforced via AST guard + restricted builtins).
  - Every nested write `signet.call(...)` inside the script calls Agent Signet's `/v1/evaluate`
    with a host-signed execution context before `/mcp` will execute it.

Env:
  SIGNET_URL         Base URL of Agent Signet (default: http://127.0.0.1:8787)
  SIGNET_TOKEN       Per-agent scoped bearer token (or set SIGNET_TOKEN_FILE)
  SIGNET_TOKEN_FILE  Path to 0600 file containing the agent bearer token
"""

from __future__ import annotations

import ast
import atexit
from collections import deque
import difflib
import hashlib
import http.client
import json
import os
import queue
import re
import secrets
import select
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
from pathlib import Path
from typing import Any, Callable


SAFE_IMPORTS = frozenset(
    {
        "base64",
        "collections",
        "datetime",
        "decimal",
        "functools",
        "hashlib",
        "io",
        "itertools",
        "json",
        "math",
        "operator",
        "re",
        "statistics",
        "string",
        "time",
    }
)
RESTRICTED_IMPORT_ATTRS: dict[str, frozenset[str]] = {
    "base64": frozenset(
        {
            "b64encode",
            "b64decode",
            "standard_b64encode",
            "standard_b64decode",
            "urlsafe_b64encode",
            "urlsafe_b64decode",
            "b32encode",
            "b32decode",
            "b32hexencode",
            "b32hexdecode",
            "b16encode",
            "b16decode",
            "a85encode",
            "a85decode",
            "b85encode",
            "b85decode",
            "encodebytes",
            "decodebytes",
        }
    ),
    "collections": frozenset(
        {
            "ChainMap",
            "Counter",
            "OrderedDict",
            "UserDict",
            "UserList",
            "UserString",
            "defaultdict",
            "deque",
            "namedtuple",
        }
    ),
    "datetime": frozenset(
        {
            "MAXYEAR",
            "MINYEAR",
            "UTC",
            "date",
            "datetime",
            "time",
            "timedelta",
            "timezone",
            "tzinfo",
        }
    ),
    "decimal": frozenset(
        {
            "BasicContext",
            "Clamped",
            "Context",
            "Decimal",
            "DecimalException",
            "DefaultContext",
            "DivisionByZero",
            "ExtendedContext",
            "Inexact",
            "InvalidOperation",
            "Overflow",
            "ROUND_05UP",
            "ROUND_CEILING",
            "ROUND_DOWN",
            "ROUND_FLOOR",
            "ROUND_HALF_DOWN",
            "ROUND_HALF_EVEN",
            "ROUND_HALF_UP",
            "ROUND_UP",
            "Rounded",
            "Subnormal",
            "Underflow",
            "getcontext",
            "localcontext",
            "setcontext",
        }
    ),
    "functools": frozenset({"reduce", "partial", "cmp_to_key", "lru_cache"}),
    "hashlib": frozenset(
        {
            "md5",
            "sha1",
            "sha224",
            "sha256",
            "sha384",
            "sha512",
            "blake2b",
            "blake2s",
            "sha3_224",
            "sha3_256",
            "sha3_384",
            "sha3_512",
            "shake_128",
            "shake_256",
            "new",
            "pbkdf2_hmac",
            "scrypt",
            "algorithms_available",
            "algorithms_guaranteed",
        }
    ),
    "io": frozenset({"StringIO", "BytesIO", "SEEK_SET", "SEEK_CUR", "SEEK_END", "UnsupportedOperation"}),
    "itertools": frozenset(
        {
            "accumulate",
            "batched",
            "chain",
            "combinations",
            "combinations_with_replacement",
            "compress",
            "count",
            "cycle",
            "dropwhile",
            "filterfalse",
            "groupby",
            "islice",
            "pairwise",
            "permutations",
            "product",
            "repeat",
            "starmap",
            "takewhile",
            "tee",
            "zip_longest",
        }
    ),
    "json": frozenset({"JSONDecodeError", "JSONDecoder", "JSONEncoder", "dump", "dumps", "load", "loads"}),
    "math": frozenset(
        {
            "acos", "acosh", "asin", "asinh", "atan", "atan2", "atanh", "cbrt", "ceil", "comb",
            "copysign", "cos", "cosh", "degrees", "dist", "e", "erf", "erfc", "exp", "exp2",
            "expm1", "fabs", "factorial", "floor", "fmod", "frexp", "fsum", "gamma", "gcd",
            "hypot", "inf", "isclose", "isfinite", "isinf", "isnan", "isqrt", "lcm", "ldexp",
            "lgamma", "log", "log10", "log1p", "log2", "modf", "nan", "nextafter", "perm", "pi",
            "pow", "prod", "radians", "remainder", "sin", "sinh", "sqrt", "sumprod", "tan",
            "tanh", "tau", "trunc", "ulp",
        }
    ),
    "operator": frozenset(
        {
            "add",
            "sub",
            "mul",
            "truediv",
            "floordiv",
            "mod",
            "pow",
            "neg",
            "pos",
            "abs",
            "eq",
            "ne",
            "lt",
            "le",
            "gt",
            "ge",
            "not_",
            "truth",
            "is_",
            "is_not",
            "and_",
            "or_",
            "xor",
            "inv",
            "lshift",
            "rshift",
            "concat",
            "contains",
            "getitem",
            "itemgetter",
            "index",
            "countOf",
            "indexOf",
        }
    ),
    "re": frozenset(
        {
            "A", "ASCII", "DOTALL", "I", "IGNORECASE", "L", "LOCALE", "M", "MULTILINE",
            "Match", "NOFLAG", "Pattern", "RegexFlag", "S", "U", "UNICODE", "VERBOSE", "X",
            "compile", "error", "escape", "findall", "finditer", "fullmatch", "match",
            "purge", "search", "split", "sub", "subn",
        }
    ),
    "statistics": frozenset(
        {
            "NormalDist",
            "StatisticsError",
            "correlation",
            "covariance",
            "fmean",
            "geometric_mean",
            "harmonic_mean",
            "kde",
            "kde_random",
            "linear_regression",
            "mean",
            "median",
            "median_grouped",
            "median_high",
            "median_low",
            "mode",
            "multimode",
            "pstdev",
            "pvariance",
            "quantiles",
            "stdev",
            "variance",
        }
    ),
    "string": frozenset(
        {
            "ascii_letters",
            "ascii_lowercase",
            "ascii_uppercase",
            "digits",
            "hexdigits",
            "octdigits",
            "punctuation",
            "whitespace",
            "printable",
            "capwords",
        }
    ),
    "time": frozenset(
        {
            "time",
            "time_ns",
            "monotonic",
            "monotonic_ns",
            "perf_counter",
            "perf_counter_ns",
            "sleep",
            "gmtime",
            "localtime",
            "mktime",
            "strftime",
            "strptime",
            "asctime",
            "ctime",
            "struct_time",
        }
    ),
}
SAFE_DUNDER_ATTRS = frozenset({"__name__"})
SAFE_DUNDER_NAMES = frozenset({"__name__"})
SAFE_HASATTR_DUNDERS = frozenset(
    {
        "__name__",
        "__len__",
        "__iter__",
        "__next__",
        "__getitem__",
        "__contains__",
        "__call__",
        "__bool__",
        "__int__",
        "__float__",
        "__index__",
        "__hash__",
        "__str__",
        "__repr__",
        "__bytes__",
        "__eq__",
        "__ne__",
        "__lt__",
        "__le__",
        "__gt__",
        "__ge__",
        "__reversed__",
    }
)
FORBIDDEN_ATTRS = frozenset(
    {
        "gi_frame",
        "gi_code",
        "gi_yieldfrom",
        "gi_running",
        "gi_suspended",
        "cr_frame",
        "cr_code",
        "cr_await",
        "cr_origin",
        "cr_running",
        "cr_suspended",
        "ag_frame",
        "ag_code",
        "ag_await",
        "ag_running",
        "ag_suspended",
        "f_back",
        "f_globals",
        "f_locals",
        "f_builtins",
        "f_code",
        "f_trace",
        "f_lasti",
        "tb_frame",
        "tb_next",
        "tb_lineno",
        "tb_lasti",
        "co_consts",
        "co_names",
        "co_varnames",
        "co_freevars",
        "co_cellvars",
        "co_code",
        "co_filename",
        "func_globals",
        "func_code",
        "func_closure",
        "func_defaults",
        "im_func",
        "im_self",
        "im_class",
        "cell_contents",
        "_sys",
        "sys",
        "os",
        "builtins",
        "subprocess",
        "importlib",
    }
)
FORBIDDEN_CALLS = frozenset(
    {
        "open",
        "eval",
        "exec",
        "compile",
        "__import__",
        "input",
        "breakpoint",
        "globals",
        "locals",
        "vars",
        "getattr",
        "setattr",
        "delattr",
    }
)
SEARCH_PURE_WILDCARDS = frozenset({"*", "**", ".*", ".+", "*/*", "*:*", "?"})
SEARCH_WILDCARD_QUERIES = SEARCH_PURE_WILDCARDS | frozenset({"all"})
SEARCH_INTEGRATION_ALIASES: dict[str, str] = {
    "ig": "instagram",
    "insta": "instagram",
    "yt": "youtube",
    "gh": "github",
    "sb": "supabase",
    "gmail": "google-gmail",
    "gdrive": "google-drive",
    "gcal": "google-calendar",
    "gsc": "google-search-console",
    "ga4": "google-analytics",
}
SEARCH_TOKEN_SYNONYMS: dict[str, tuple[str, ...]] = {
    "search": ("query", "find", "list", "filter", "lookup"),
    "find": ("search", "query", "list", "lookup"),
    "query": ("search", "find", "list", "sql"),
    "email": ("mail", "gmail", "message", "messages", "inbox"),
    "emails": ("email", "mail", "gmail", "message", "messages", "inbox"),
    "mail": ("email", "gmail", "message", "messages", "inbox"),
    "message": ("messages", "email", "mail", "gmail"),
    "messages": ("message", "email", "mail", "gmail"),
    "instagram": ("insta",),
    "insta": ("instagram",),
    "ig": ("instagram",),
    "dm": ("direct message", "conversation", "conversations", "private_reply", "messages"),
    "dms": ("direct message", "conversation", "conversations", "private_reply", "messages"),
    "reel": ("reels", "instagram"),
    "reels": ("reel", "instagram"),
    "story": ("stories",),
    "stories": ("story",),
    "storage": ("bucket", "buckets", "object", "objects", "upload", "blob"),
    "bucket": ("buckets", "storage"),
    "buckets": ("bucket", "storage"),
    "object": ("objects", "storage"),
    "objects": ("object", "storage"),
    "upload": ("uploads", "put", "storage_create_upload_session", "storage_upload_object"),
    "uploads": ("upload", "put"),
    "url": ("urls", "signed_url", "public_url", "upload_url", "link"),
    "urls": ("url", "signed_url", "public_url", "upload_url", "link"),
    "repo": ("repository", "repositories", "search_repositories", "get_file_contents"),
    "repos": ("repositories", "repository", "search_repositories"),
    "repository": ("repositories", "search_repositories", "repo"),
    "repositories": ("repository", "search_repositories", "repo"),
    "site": ("sites", "project", "projects", "get-project", "get-projects", "netlify-project-services-reader"),
    "sites": ("site", "projects", "project", "get-projects", "get-project", "netlify-project-services-reader"),
    "caption": ("captions", "subtitle", "subtitles", "srt", "vtt", "list_captions", "create_caption_upload_session"),
    "captions": ("caption", "subtitle", "subtitles", "srt", "vtt", "list_captions", "create_caption_upload_session"),
    "subtitle": ("subtitles", "caption", "captions", "srt", "vtt", "list_captions", "create_caption_upload_session"),
    "subtitles": ("subtitle", "caption", "captions", "srt", "vtt", "list_captions", "create_caption_upload_session"),
    "srt": ("caption", "captions", "subtitle", "subtitles", "create_caption_upload_session"),
    "vtt": ("caption", "captions", "subtitle", "subtitles", "create_caption_upload_session"),
    "aab": ("bundle", "bundles", "upload_bundle", "create_bundle_upload_session", "commit_bundle_edit"),
    "bundle": ("aab", "bundles", "upload_bundle", "create_bundle_upload_session", "commit_bundle_edit"),
    "attach": ("attachment", "attachments", "upload", "file", "list_attachments", "get_attachment", "send_email", "create_draft", "drive_create_upload_session"),
    "attachment": ("attach", "attachments", "upload", "file", "list_attachments", "get_attachment", "send_email", "create_draft", "drive_create_upload_session"),
    "attachments": ("attach", "attachment", "upload", "file", "list_attachments", "get_attachment", "send_email", "create_draft", "drive_create_upload_session"),
    "zip": ("archive", "upload", "attachment", "attachments", "drive_create_upload_session", "send_email", "create_draft"),
    "signed": ("presigned", "signed_url", "download_url", "share_url", "drive_create_download_session", "drive_share_file", "storage_create_signed_url"),
    "presigned": ("signed", "signed_url", "download_url", "share_url", "drive_create_download_session", "drive_share_file", "storage_create_signed_url"),
}
# Ranked replacement tool-name aliases when an upstream MCP omits a commonly guessed tool name
# (e.g. GitHub Copilot MCP exposes `search_repositories` + `get_file_contents` instead of `get_repository`,
#  and Netlify MCP exposes `netlify-project-services-reader` (`get-projects`) instead of `list_sites`).
SEARCH_TOOL_ALIASES: dict[str, tuple[str, ...]] = {
    "get_repository": (
        "search_repositories",
        "get_file_contents",
        "list_branches",
        "list_commits",
        "list_releases",
        "get_latest_release",
        "list_tags",
        "list_repository_collaborators",
    ),
    "get_repo": (
        "search_repositories",
        "get_file_contents",
        "list_branches",
        "list_commits",
        "list_releases",
        "get_latest_release",
        "list_tags",
        "list_repository_collaborators",
    ),
    "repo_info": (
        "search_repositories",
        "get_file_contents",
        "list_branches",
        "list_commits",
        "list_releases",
    ),
    "list_repositories": ("search_repositories",),
    "list_repos": ("search_repositories",),
    "list_sites": ("netlify-project-services-reader", "netlify-deploy-services-reader"),
    "get_sites": ("netlify-project-services-reader",),
    "get_site": ("netlify-project-services-reader", "netlify-deploy-services-reader"),
    "list_projects": ("netlify-project-services-reader",),
    "deploy_site": ("netlify-deploy-services-updater",),
    "get_message": ("read_message",),
    "get_email": ("read_message",),
    "read_email": ("read_message",),
    "describe_table": ("list_tables",),
    "show_tables": ("list_tables",),
    "inspect_schema": ("list_tables",),
    "table_schema": ("list_tables",),
    "upload_caption": ("create_caption_upload_session", "list_captions"),
    "upload_captions": ("create_caption_upload_session", "list_captions"),
    "upload_subtitles": ("create_caption_upload_session", "list_captions"),
    "add_captions": ("create_caption_upload_session", "list_captions"),
    "add_subtitles": ("create_caption_upload_session", "list_captions"),
    "send_attachment": ("send_email", "create_draft", "drive_create_upload_session"),
    "attach_file": ("send_email", "create_draft", "drive_create_upload_session"),
    "signed_url": ("storage_create_signed_url", "drive_create_download_session", "drive_share_file"),
    "create_signed_url": ("storage_create_signed_url", "drive_create_download_session", "drive_share_file"),
    "presigned_url": ("storage_create_signed_url", "drive_create_download_session", "drive_share_file"),
}


def _enrich_upstream_error(integration: str, tool_name: str, message: str) -> str:
    """Append concise recovery hints for known opaque remote MCP errors without altering the raw error."""
    integ = (integration or "").strip().lower()
    tool = (tool_name or "").strip().lower()
    low = (message or "").lower()
    hint = ""
    if integ == "google-colab":
        if "precondition check failed" in low:
            hint = (
                "Hint: Google Colab rejected runtime provisioning due to an account/GPU precondition "
                "(active runtime concurrency limit, GPU quota/tier eligibility, region capacity, or a reused requestId). "
                "Do NOT blind-retry the same create_runtime call: call list_runtimes() to release unused runtimes, "
                "call list_runtime_specs() to check available accelerators, or switch accelerator (e.g. L4/T4) with a fresh requestId."
            )
        elif "requested entity was not found" in low or "not found" in low:
            hint = (
                "Hint: runtime or session may have been terminated or reclaimed — call "
                "list_runtimes to inspect active runtimes before retrying."
            )
        elif "invalid argument" in low:
            hint = (
                "Hint: verify the resource name format (expected 'runtimes/<id>' or "
                "'runtimes/<id>/sessions/<id>', never empty or 'undefined')."
            )
    elif integ == "supabase" and tool == "execute_sql":
        if "42p01" in low or "42703" in low or ("relation" in low and "does not exist" in low) or ("column" in low and "does not exist" in low):
            hint = "Hint: call list_tables(verbose=True) first to inspect exact schema, table, and column names."
    if hint and hint not in message:
        return f"{message}\n[{hint}]"
    return message
MAX_STDOUT_CHARS = 32_000
MAX_SANDBOX_SLEEP_SECONDS = 5.0
MAX_SANDBOX_TOTAL_SLEEP_SECONDS = 15.0
DEFAULT_EXEC_TIMEOUT = float(os.environ.get("SIGNET_EXEC_TIMEOUT") or 60.0)
DEFAULT_UPSTREAM_TIMEOUT = float(os.environ.get("SIGNET_UPSTREAM_TIMEOUT") or 200.0)
DEFAULT_TOUCHID_TIMEOUT = 180.0
MIN_TOUCHID_TIMEOUT = 10.0
MAX_TOUCHID_TIMEOUT = 600.0
LONG_RUNNING_PEER_TOOLS = frozenset({"riptide_send_message", "t3_start_thread", "t3_send_message"})
LONG_RUNNING_PEER_BRIDGE_TIMEOUT = 240.0
MAX_POLL_CALL_TIMEOUT = 330.0
LONG_RUNNING_UPSTREAM_POLL_DEFAULTS: dict[tuple[str, str], tuple[float, float]] = {
    ("instagram", "publish_reel"): (180.0, 120.0),
}
MAX_CALL_TIMEOUT = 720.0


def _get_touchid_timeout(default: float = DEFAULT_TOUCHID_TIMEOUT) -> float:
    raw = (os.environ.get("SIGNET_TOUCHID_TIMEOUT") or "").strip()
    if raw:
        try:
            val = float(raw)
        except ValueError:
            val = float(default)
    else:
        val = float(default)
    return max(MIN_TOUCHID_TIMEOUT, min(val, MAX_TOUCHID_TIMEOUT))

# Child runner executed in a clean, secretless Python subprocess.
# Communicates tool calls with the parent bridge over stdin/stdout JSON frames;
# user `print()` output is captured into an internal buffer and returned at the end.
CHILD_RUNNER_CODE = r"""
import base64 as _raw_base64, builtins, collections as _raw_collections, datetime as _raw_datetime, decimal as _raw_decimal, functools as _raw_functools, hashlib as _raw_hashlib, io as _raw_io, itertools as _raw_itertools, json as _raw_json, math as _raw_math, operator as _raw_operator, re as _raw_re, statistics as _raw_statistics, string as _raw_string, sys, time as _raw_time, traceback, types

def _make_safe_module(name, source, attr_names):
    mod = types.ModuleType(name)
    for attr in attr_names:
        if str(attr).startswith("_"):
            continue
        if hasattr(source, attr):
            val = getattr(source, attr)
            if not isinstance(val, types.ModuleType):
                setattr(mod, attr, val)
    return mod

base64 = _make_safe_module(
    "base64",
    _raw_base64,
    (
        "b64encode", "b64decode", "standard_b64encode", "standard_b64decode",
        "urlsafe_b64encode", "urlsafe_b64decode", "b32encode", "b32decode",
        "b32hexencode", "b32hexdecode", "b16encode", "b16decode",
        "a85encode", "a85decode", "b85encode", "b85decode",
        "encodebytes", "decodebytes",
    ),
)
collections = _make_safe_module(
    "collections",
    _raw_collections,
    (
        "ChainMap", "Counter", "OrderedDict", "UserDict", "UserList",
        "UserString", "defaultdict", "deque", "namedtuple",
    ),
)
datetime = _make_safe_module(
    "datetime",
    _raw_datetime,
    ("MAXYEAR", "MINYEAR", "UTC", "date", "datetime", "time", "timedelta", "timezone", "tzinfo"),
)
decimal = _make_safe_module(
    "decimal",
    _raw_decimal,
    (
        "BasicContext", "Clamped", "Context", "Decimal", "DecimalException",
        "DefaultContext", "DivisionByZero", "ExtendedContext", "Inexact",
        "InvalidOperation", "Overflow", "ROUND_05UP", "ROUND_CEILING",
        "ROUND_DOWN", "ROUND_FLOOR", "ROUND_HALF_DOWN", "ROUND_HALF_EVEN",
        "ROUND_HALF_UP", "ROUND_UP", "Rounded", "Subnormal", "Underflow",
        "getcontext", "localcontext", "setcontext",
    ),
)
hashlib = _make_safe_module(
    "hashlib",
    _raw_hashlib,
    (
        "md5", "sha1", "sha224", "sha256", "sha384", "sha512",
        "blake2b", "blake2s", "sha3_224", "sha3_256", "sha3_384", "sha3_512",
        "shake_128", "shake_256", "new", "pbkdf2_hmac", "scrypt",
        "algorithms_available", "algorithms_guaranteed",
    ),
)
functools = _make_safe_module(
    "functools",
    _raw_functools,
    ("reduce", "partial", "cmp_to_key", "lru_cache"),
)
io = _make_safe_module(
    "io",
    _raw_io,
    ("StringIO", "BytesIO", "SEEK_SET", "SEEK_CUR", "SEEK_END", "UnsupportedOperation"),
)
itertools = _make_safe_module(
    "itertools",
    _raw_itertools,
    (
        "accumulate", "batched", "chain", "combinations", "combinations_with_replacement",
        "compress", "count", "cycle", "dropwhile", "filterfalse", "groupby", "islice",
        "pairwise", "permutations", "product", "repeat", "starmap", "takewhile",
        "tee", "zip_longest",
    ),
)
json = _make_safe_module(
    "json",
    _raw_json,
    ("JSONDecodeError", "JSONDecoder", "JSONEncoder", "dump", "dumps", "load", "loads"),
)
math = _make_safe_module(
    "math",
    _raw_math,
    (
        "acos", "acosh", "asin", "asinh", "atan", "atan2", "atanh", "cbrt", "ceil", "comb",
        "copysign", "cos", "cosh", "degrees", "dist", "e", "erf", "erfc", "exp", "exp2",
        "expm1", "fabs", "factorial", "floor", "fmod", "frexp", "fsum", "gamma", "gcd",
        "hypot", "inf", "isclose", "isfinite", "isinf", "isnan", "isqrt", "lcm", "ldexp",
        "lgamma", "log", "log10", "log1p", "log2", "modf", "nan", "nextafter", "perm", "pi",
        "pow", "prod", "radians", "remainder", "sin", "sinh", "sqrt", "sumprod", "tan",
        "tanh", "tau", "trunc", "ulp",
    ),
)
operator = _make_safe_module(
    "operator",
    _raw_operator,
    (
        "add", "sub", "mul", "truediv", "floordiv", "mod", "pow", "neg", "pos", "abs",
        "eq", "ne", "lt", "le", "gt", "ge", "not_", "truth", "is_", "is_not",
        "and_", "or_", "xor", "inv", "lshift", "rshift", "concat", "contains",
        "getitem", "itemgetter", "index", "countOf", "indexOf",
    ),
)
re = _make_safe_module(
    "re",
    _raw_re,
    (
        "A", "ASCII", "DOTALL", "I", "IGNORECASE", "L", "LOCALE", "M", "MULTILINE",
        "Match", "NOFLAG", "Pattern", "RegexFlag", "S", "U", "UNICODE", "VERBOSE", "X",
        "compile", "error", "escape", "findall", "finditer", "fullmatch", "match",
        "purge", "search", "split", "sub", "subn",
    ),
)
statistics = _make_safe_module(
    "statistics",
    _raw_statistics,
    (
        "NormalDist", "StatisticsError", "correlation", "covariance", "fmean",
        "geometric_mean", "harmonic_mean", "kde", "kde_random", "linear_regression",
        "mean", "median", "median_grouped", "median_high", "median_low", "mode",
        "multimode", "pstdev", "pvariance", "quantiles", "stdev", "variance",
    ),
)
string = _make_safe_module(
    "string",
    _raw_string,
    (
        "ascii_letters", "ascii_lowercase", "ascii_uppercase", "digits",
        "hexdigits", "octdigits", "punctuation", "whitespace", "printable", "capwords",
    ),
)

_sleep_state = {"max_call": 5.0, "max_total": 15.0, "used": 0.0}
_real_sleep = _raw_time.sleep
_real_float = builtins.float
_real_type = builtins.type
_real_dir = builtins.dir
_real_hasattr = builtins.hasattr
_real_compile = builtins.compile
_real_exec = builtins.exec
_stdout_write = sys.__stdout__.write
_stdout_flush = sys.__stdout__.flush
_stdin_readline = sys.__stdin__.readline
_json_dumps = _raw_json.dumps
_json_loads = _raw_json.loads
_format_exc = traceback.format_exc
_isnan = _raw_math.isnan
_isinf = _raw_math.isinf

def _safe_sleep(seconds):
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)):
        raise TypeError("time.sleep() argument must be a real number.")
    secs = _real_float(seconds)
    if _isnan(secs) or _isinf(secs) or secs < 0.0:
        raise ValueError("time.sleep() length must be a finite non-negative number.")
    max_call = _sleep_state["max_call"]
    max_total = _sleep_state["max_total"]
    if secs > max_call:
        raise ValueError(
            f"time.sleep({secs:g}) exceeds Agent Signet Code Mode sandbox limit ({max_call:g}s per call, {max_total:g}s total)."
        )
    if (_sleep_state["used"] + secs) > (max_total + 1e-9):
        raise ValueError(
            f"Cumulative time.sleep() exceeds Agent Signet Code Mode sandbox budget ({max_total:g}s total)."
        )
    _sleep_state["used"] += secs
    if secs > 0.0:
        _real_sleep(secs)

time = _make_safe_module(
    "time",
    _raw_time,
    (
        "time", "time_ns", "monotonic", "monotonic_ns", "perf_counter", "perf_counter_ns",
        "gmtime", "localtime", "mktime", "strftime", "strptime", "asctime", "ctime", "struct_time",
    ),
)
time.sleep = _safe_sleep

_SAFE_IMPORTS = {
    "base64": base64,
    "collections": collections,
    "datetime": datetime,
    "decimal": decimal,
    "functools": functools,
    "hashlib": hashlib,
    "io": io,
    "itertools": itertools,
    "json": json,
    "math": math,
    "operator": operator,
    "re": re,
    "statistics": statistics,
    "string": string,
    "time": time,
}

def _safe_import(name, globals=None, locals=None, fromlist=(), level=0):
    if level != 0 or name not in _SAFE_IMPORTS:
        raise ImportError(f"Import of '{name}' is blocked in Agent Signet Code Mode sandbox.")
    mod = _SAFE_IMPORTS[name]
    for attr in fromlist or ():
        if attr == "*" or str(attr).startswith("_") or not hasattr(mod, attr):
            raise ImportError(f"Import of '{attr}' from '{name}' is blocked in Agent Signet Code Mode sandbox.")
    return mod

def _safe_type(*args):
    if len(args) != 1:
        raise TypeError("type() in Agent Signet Code Mode sandbox only supports the read-only 1-argument form type(obj).")
    return _real_type(args[0])

_FORBIDDEN_ATTRS = frozenset({
    "gi_frame", "gi_code", "gi_yieldfrom", "gi_running", "gi_suspended",
    "cr_frame", "cr_code", "cr_await", "cr_origin", "cr_running", "cr_suspended",
    "ag_frame", "ag_code", "ag_await", "ag_running", "ag_suspended",
    "f_back", "f_globals", "f_locals", "f_builtins", "f_code", "f_trace", "f_lasti",
    "tb_frame", "tb_next", "tb_lineno", "tb_lasti",
    "co_consts", "co_names", "co_varnames", "co_freevars", "co_cellvars", "co_code", "co_filename",
    "func_globals", "func_code", "func_closure", "func_defaults",
    "im_func", "im_self", "im_class", "cell_contents",
    "_sys", "sys", "os", "builtins", "subprocess", "importlib",
})
_SAFE_HASATTR_DUNDERS = frozenset({
    "__name__", "__len__", "__iter__", "__next__", "__getitem__", "__contains__",
    "__call__", "__bool__", "__int__", "__float__", "__index__", "__hash__",
    "__str__", "__repr__", "__bytes__", "__eq__", "__ne__", "__lt__", "__le__",
    "__gt__", "__ge__", "__reversed__",
})

def _safe_dir(*args):
    if len(args) != 1:
        raise TypeError("dir() in Agent Signet Code Mode sandbox only supports the 1-argument form dir(obj).")
    return [name for name in _real_dir(args[0]) if not name.startswith("_")]

def _safe_hasattr(*args):
    if len(args) != 2:
        raise TypeError("hasattr() in Agent Signet Code Mode sandbox requires exactly 2 arguments: hasattr(obj, name).")
    obj, name = args
    if not isinstance(name, str):
        raise TypeError(f"hasattr(): attribute name must be string, not '{_real_type(name).__name__}'.")
    if name in _FORBIDDEN_ATTRS:
        raise ValueError(f"Blocked hasattr() lookup for restricted attribute '{name}' in Agent Signet Code Mode sandbox.")
    if name.startswith("_") and name not in _SAFE_HASATTR_DUNDERS:
        raise ValueError(f"Blocked hasattr() lookup for private/dunder attribute '{name}' in Agent Signet Code Mode sandbox.")
    return bool(_real_hasattr(obj, name))

class SignetBlockedError(RuntimeError):
    pass

class SignetClient:
    def call(self, tool_ref, **kwargs):
        req = {"rpc": "call", "tool": str(tool_ref), "args": kwargs}
        _stdout_write(_json_dumps(req, ensure_ascii=True) + "\n")
        _stdout_flush()
        line = _stdin_readline()
        if not line:
            raise RuntimeError("Parent bridge closed pipe unexpectedly.")
        resp = _json_loads(line)
        if not resp.get("ok"):
            raise SignetBlockedError(resp.get("error") or "Tool call blocked by Agent Signet.")
        return resp.get("data")

    def cron_mandates(self):
        req = {"rpc": "cron_mandates"}
        _stdout_write(_json_dumps(req, ensure_ascii=True) + "\n")
        _stdout_flush()
        line = _stdin_readline()
        if not line:
            raise RuntimeError("Parent bridge closed pipe unexpectedly.")
        resp = _json_loads(line)
        if not resp.get("ok"):
            raise SignetBlockedError(resp.get("error") or "Cron mandate lookup failed.")
        return resp.get("data")

    def peers(self, trait="", query="", online_only=False, exclude_self=False):
        req = {
            "rpc": "peers",
            "trait": str(trait or ""),
            "query": str(query or ""),
            "online_only": bool(online_only),
            "exclude_self": bool(exclude_self),
        }
        _stdout_write(_json_dumps(req, ensure_ascii=True) + "\n")
        _stdout_flush()
        line = _stdin_readline()
        if not line:
            raise RuntimeError("Parent bridge closed pipe unexpectedly.")
        resp = _json_loads(line)
        if not resp.get("ok"):
            raise SignetBlockedError(resp.get("error") or "Peer lookup failed.")
        return resp.get("data")

_out = _raw_io.StringIO()
def _safe_print(*args, sep=" ", end="\n", **kwargs):
    _out.write(sep.join(str(a) for a in args) + end)

_allowed_builtin_names = (
    "abs", "all", "any", "bin", "bool", "bytearray", "bytes", "callable", "chr", "dict", "divmod",
    "enumerate", "filter", "float", "frozenset", "hash", "hex", "int", "isinstance", "iter",
    "len", "list", "map", "max", "min", "next", "oct", "ord", "pow", "range", "repr",
    "reversed", "round", "set", "slice", "sorted", "str", "sum", "tuple", "zip",
    "Exception", "StopIteration", "AssertionError", "ValueError", "KeyError", "TypeError", "RuntimeError", "IndexError",
)
_safe_builtins = {k: getattr(builtins, k) for k in _allowed_builtin_names}
_safe_builtins["print"] = _safe_print
_safe_builtins["type"] = _safe_type
_safe_builtins["dir"] = _safe_dir
_safe_builtins["hasattr"] = _safe_hasattr
_safe_builtins["__import__"] = _safe_import

_init = _json_loads(_stdin_readline())
_code = _init["code"]
_sleep_state["max_call"] = max(0.0, _real_float(_init.get("max_sleep_seconds", 5.0)))
_sleep_state["max_total"] = max(0.0, _real_float(_init.get("max_total_sleep_seconds", 15.0)))

_env = {
    "__builtins__": _safe_builtins,
    "__name__": "__main__",
    "signet": SignetClient(),
    "SignetBlockedError": SignetBlockedError,
    "base64": base64,
    "hashlib": hashlib,
    "json": json,
    "math": math,
    "re": re,
    "datetime": datetime,
    "time": time,
}

def _run_sandbox(code_obj, env_dict, exec_fn, out_buf, write_fn, flush_fn, dumps_fn, fmt_exc_fn, blocked_cls):
    try:
        exec_fn(code_obj, env_dict, env_dict)
        write_fn(dumps_fn({"rpc": "done", "ok": True, "stdout": out_buf.getvalue()}, ensure_ascii=True) + "\n")
        flush_fn()
    except blocked_cls as exc:
        write_fn(dumps_fn({"rpc": "done", "ok": False, "error": str(exc), "stdout": out_buf.getvalue()}, ensure_ascii=True) + "\n")
        flush_fn()
    except Exception:
        write_fn(dumps_fn({"rpc": "done", "ok": False, "error": fmt_exc_fn(limit=-6), "stdout": out_buf.getvalue()}, ensure_ascii=True) + "\n")
        flush_fn()

_compiled = _real_compile(_code, "<signet_execute>", "exec")
_runner = _run_sandbox
_runner_args = (_compiled, _env, _real_exec, _out, _stdout_write, _stdout_flush, _json_dumps, _format_exc, SignetBlockedError)

# Scrub raw privileged module/builtin bindings from outer module globals before executing user code.
for _k in (
    "_raw_base64", "_raw_collections", "_raw_datetime", "_raw_decimal",
    "_raw_functools", "_raw_hashlib", "_raw_io", "_raw_itertools",
    "_raw_json", "_raw_math", "_raw_operator", "_raw_re",
    "_raw_statistics", "_raw_string", "_raw_time",
    "builtins", "sys", "traceback", "types",
    "_make_safe_module", "_real_compile", "_real_exec", "_compiled",
    "_code", "_init", "_run_sandbox",
):
    globals().pop(_k, None)
del _k

_runner(*_runner_args)
"""

_SANDBOX_FRAME_RE = re.compile(r'^  File "<signet_execute>", line (\d+), in .+$')
_RUNNER_FRAME_RE = re.compile(r'^  File "<string>", line \d+, in .+$')
_MAX_TRACEBACK_SNIPPET_CHARS = 240


def _format_traceback_snippet(
    text: str,
    max_len: int = _MAX_TRACEBACK_SNIPPET_CHARS,
    *,
    collapse_whitespace: bool = False,
) -> str:
    cleaned = " ".join(text.strip().split()) if collapse_whitespace else text.strip()
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max_len - 15].rstrip() + "... [truncated]"


def _extract_assertion_expression(code: str, lineno: int, code_lines: list[str]) -> str:
    """Return the failing `assert` test expression covering `lineno`, or empty string if not an `assert`."""
    try:
        tree = ast.parse(code, mode="exec")
    except SyntaxError:
        return ""
    matches: list[tuple[int, ast.Assert]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert):
            start = getattr(node, "lineno", 0) or 0
            end = getattr(node, "end_lineno", start) or start
            if start <= lineno <= end:
                matches.append((end - start, node))
    if not matches:
        return ""
    min_span = min(span for span, _ in matches)
    narrowest = [node for span, node in matches if span == min_span]
    if len(narrowest) == 1:
        target = narrowest[0]
        seg = ast.get_source_segment(code, target.test)
        if seg:
            return _format_traceback_snippet(seg, collapse_whitespace=True)
        try:
            return _format_traceback_snippet(ast.unparse(target.test), collapse_whitespace=True)
        except Exception:
            pass
    if 1 <= lineno <= len(code_lines):
        return _format_traceback_snippet(code_lines[lineno - 1])
    return ""


def _enrich_sandbox_traceback(code: str, err_text: str) -> str:
    """Attach failing `<signet_execute>` source lines and bare `AssertionError` expression context."""
    if not code or not err_text or '  File "<signet_execute>", line ' not in err_text:
        return err_text

    code_lines = code.splitlines()
    tb_lines = err_text.splitlines()
    out_lines: list[str] = []
    section_last_lineno: int | None = None
    expecting_exc_line = False
    i = 0
    n = len(tb_lines)
    while i < n:
        line = tb_lines[i]
        if _RUNNER_FRAME_RE.match(line):
            i += 1
            while i < n and tb_lines[i].startswith("    "):
                i += 1
            continue
        m = _SANDBOX_FRAME_RE.match(line)
        if m:
            lineno = int(m.group(1))
            section_last_lineno = lineno
            expecting_exc_line = True
            out_lines.append(line)
            has_src = (i + 1 < n) and tb_lines[i + 1].startswith("    ")
            if not has_src and 1 <= lineno <= len(code_lines):
                src_line = code_lines[lineno - 1].strip()
                if src_line:
                    out_lines.append(f"    {_format_traceback_snippet(src_line)}")
            i += 1
            continue
        if line.startswith("    ") and expecting_exc_line:
            out_lines.append(line)
            i += 1
            continue
        if expecting_exc_line and line == "AssertionError" and section_last_lineno is not None:
            expr = _extract_assertion_expression(code, section_last_lineno, code_lines)
            out_lines.append(f"AssertionError: {expr}" if expr else line)
            section_last_lineno = None
            expecting_exc_line = False
            i += 1
            continue
        if line.strip() == "Traceback (most recent call last):":
            section_last_lineno = None
            expecting_exc_line = False
        elif line.strip():
            expecting_exc_line = False
        out_lines.append(line)
        i += 1

    return "\n".join(out_lines)


def _format_syntax_error_hint(code: str, exc: SyntaxError) -> str:
    """Return a clear, self-correcting SyntaxError message (with targeted hints for line-1 formatting errors)."""
    base = f"SyntaxError in code: {exc}"
    lines = code.splitlines()
    first_nonempty_lineno = next((idx + 1 for idx, ln in enumerate(lines) if ln.strip()), 1)
    is_line1_err = exc.lineno is None or exc.lineno <= first_nonempty_lineno
    if not is_line1_err:
        return base

    stripped = code.lstrip()
    reasons: list[str] = []
    if stripped.startswith("```"):
        reasons.append("Detected markdown code fence (```) on line 1 — strip markdown fences and pass raw Python 3 source only.")
    elif (
        stripped.startswith("$ ")
        or any(
            stripped.startswith(cmd)
            for cmd in (
                "curl ",
                "wget ",
                "bash ",
                "sh ",
                "zsh ",
                "python ",
                "python3 ",
                "gh ",
                "git ",
                "ssh ",
                "scp ",
                "npm ",
                "npx ",
                "node ",
                "jq ",
            )
        )
    ):
        reasons.append("Detected shell/CLI command syntax on line 1 — signet_execute runs Python 3 only (use signet.call(...) instead of shell commands).")
    elif "line continuation character" in str(exc).lower() or ("\\n" in code and "\n" not in code):
        reasons.append("Detected literal '\\n' escape sequence — pass real newline characters in `code`, not a JSON-escaped string.")
    elif isinstance(exc, IndentationError) or stripped.startswith(('"', "'")):
        reasons.append("Detected unexpected leading quote or indentation on line 1 — pass plain, unquoted, unindented Python 3 source starting at column 0.")

    hint = (
        "Hint: pass plain Python 3 source directly in `code` "
        "(no ``` markdown fences, no shell commands, no wrapping quotes, and real newlines), "
        "e.g. `res = signet.call('integration/instance:tool', ...); print(res)`."
    )
    if reasons:
        return f"{base}. {' '.join(reasons)} {hint}"
    return f"{base}. {hint}"


def validate_code_ast(code: str) -> str | None:
    """Static AST guard rejecting unsafe imports, builtins, and dunder/frame/private attribute escapes."""
    try:
        tree = ast.parse(code, mode="exec")
    except SyntaxError as exc:
        return _format_syntax_error_hint(code, exc)

    imported_mod_aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in SAFE_IMPORTS:
                    imported_mod_aliases[alias.asname or alias.name] = alias.name

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name not in SAFE_IMPORTS:
                    return f"Blocked import '{alias.name}': only pure data stdlib modules ({', '.join(sorted(SAFE_IMPORTS))}) are allowed."
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                return "Blocked relative import in Code Mode sandbox."
            mod_name = node.module or ""
            if mod_name not in SAFE_IMPORTS:
                return f"Blocked import from '{node.module}': only pure data stdlib modules are allowed."
            allowed_attrs = RESTRICTED_IMPORT_ATTRS.get(mod_name)
            for alias in node.names:
                if alias.name == "*":
                    return f"Blocked wildcard import from '{mod_name}' in Code Mode sandbox."
                if alias.name.startswith("_"):
                    return f"Blocked private import '{alias.name}' from '{mod_name}' in Code Mode sandbox."
                if allowed_attrs is not None and alias.name not in allowed_attrs:
                    return f"Blocked import '{alias.name}' from '{mod_name}' in Code Mode sandbox."
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in FORBIDDEN_CALLS:
                return f"Blocked call to '{node.func.id}()' in Code Mode sandbox."
            if node.func.id == "type" and (len(node.args) != 1 or node.keywords):
                return "Blocked call to 'type()' with != 1 argument in Code Mode sandbox (only read-only type(obj) is allowed)."
            if node.func.id == "dir" and (len(node.args) != 1 or node.keywords):
                return "Blocked call to 'dir()' with != 1 argument in Code Mode sandbox (only read-only dir(obj) is allowed)."
            if node.func.id == "hasattr":
                if len(node.args) != 2 or node.keywords:
                    return "Blocked call to 'hasattr()' with != 2 positional arguments in Code Mode sandbox (only hasattr(obj, name) is allowed)."
                if isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
                    attr_name = node.args[1].value
                    if attr_name in FORBIDDEN_ATTRS:
                        return f"Blocked hasattr() for restricted attribute '{attr_name}' in Code Mode sandbox."
                    if attr_name.startswith("_") and attr_name not in SAFE_HASATTR_DUNDERS:
                        return f"Blocked hasattr() for private/dunder attribute '{attr_name}' in Code Mode sandbox."
        elif isinstance(node, ast.Attribute):
            if node.attr in FORBIDDEN_ATTRS:
                return f"Blocked restricted attribute access '{node.attr}' in Code Mode sandbox."
            if node.attr.startswith("__") and node.attr.endswith("__"):
                if not (node.attr in SAFE_DUNDER_ATTRS and isinstance(node.ctx, ast.Load)):
                    return f"Blocked dunder attribute access '{node.attr}' in Code Mode sandbox."
            elif node.attr.startswith("_"):
                return f"Blocked private attribute access '{node.attr}' in Code Mode sandbox."
            if isinstance(node.value, ast.Name):
                mod_name = imported_mod_aliases.get(node.value.id)
                if mod_name is not None:
                    allowed_attrs = RESTRICTED_IMPORT_ATTRS.get(mod_name)
                    if allowed_attrs is not None and node.attr not in allowed_attrs:
                        return f"Blocked attribute '{node.attr}' on module '{mod_name}' in Code Mode sandbox."
        elif isinstance(node, ast.Name):
            if node.id.startswith("__") and node.id.endswith("__"):
                if not (node.id in SAFE_DUNDER_NAMES and isinstance(node.ctx, ast.Load)):
                    return f"Blocked dunder name '{node.id}' in Code Mode sandbox."
    return None


def _load_config() -> tuple[str, str]:
    hub_url = (os.environ.get("SIGNET_URL") or os.environ.get("AGENT_HUB_URL") or "http://127.0.0.1:8787").rstrip("/")
    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    try:
        from agent_signet.token_store import resolve_agent_token

        token = resolve_agent_token()
    except Exception:
        token = (os.environ.get("SIGNET_TOKEN") or os.environ.get("AGENT_HUB_TOKEN") or "").strip()
        if not token:
            tok_file = (os.environ.get("SIGNET_TOKEN_FILE") or os.environ.get("AGENT_HUB_TOKEN_FILE") or "").strip()
            if tok_file and Path(tok_file).expanduser().is_file():
                token = Path(tok_file).expanduser().read_text("utf-8").strip()
    return hub_url, token


class _KeepAliveClient:
    """Zero-dependency HTTP/1.1 keep-alive client avoiding per-request TCP/SSH tunnel handshakes."""

    def __init__(self, base_url: str, token: str) -> None:
        parsed = urllib.parse.urlparse(base_url)
        self._scheme = parsed.scheme or "http"
        self._host = parsed.hostname or "127.0.0.1"
        self._port = parsed.port or (443 if self._scheme == "https" else 80)
        self._base_path = parsed.path.rstrip("/")
        self._token = token
        self._conn: http.client.HTTPConnection | None = None

    def _connect(self, timeout: float) -> http.client.HTTPConnection:
        if self._conn is not None:
            self._conn.timeout = timeout
            if self._conn.sock is not None:
                try:
                    self._conn.sock.settimeout(timeout)
                    self._conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
            return self._conn
        if self._scheme == "https":
            self._conn = http.client.HTTPSConnection(self._host, self._port, timeout=timeout)
        else:
            self._conn = http.client.HTTPConnection(self._host, self._port, timeout=timeout)
        return self._conn

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    def request_json(
        self, method: str, path: str, payload: dict[str, Any] | None = None, timeout: float = 200.0
    ) -> dict[str, Any]:
        full_path = f"{self._base_path}{path}"
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {
            "Accept": "application/json",
            "Authorization": f"Bearer {self._token}",
            "Connection": "keep-alive",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
            if path == "/v1/evaluate":
                src_dir = str(Path(__file__).resolve().parents[1] / "src")
                if src_dir not in sys.path:
                    sys.path.insert(0, src_dir)
                from agent_signet.host_auth import has_host_key, host_headers

                if has_host_key():
                    headers.update(host_headers(path, body))

        last_exc: Exception | None = None
        for attempt in range(2):
            conn = self._connect(timeout)
            try:
                if conn.sock is None:
                    conn.connect()
                    try:
                        conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    except OSError:
                        pass
                conn.request(method, full_path, body=body, headers=headers)
                resp = conn.getresponse()
                raw = resp.read()
                if resp.will_close:
                    self.close()
                if resp.status >= 400:
                    detail = raw.decode("utf-8", errors="replace")[:300]
                    raise RuntimeError(f"HTTP {resp.status}: {detail}")
                return json.loads(raw.decode("utf-8")) if raw else {}
            except TimeoutError:
                self.close()
                raise
            except (http.client.HTTPException, BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError) as exc:
                self.close()
                last_exc = exc
                if attempt == 0:
                    continue
                raise
        raise last_exc or RuntimeError("HTTP request failed")


class CodeModeBridge:
    def __init__(self, hub_url: str, token: str) -> None:
        self.hub_url = hub_url
        self.token = token
        self._http = _KeepAliveClient(hub_url, token)
        self._rpc_id = 1
        self._cache_expires = 0.0
        self._cached_tools: list[dict[str, Any]] = []
        self._upstream_cache: dict[str, tuple[float, list[dict[str, Any]]]] = {}
        self._wire_index: dict[str, tuple[float, dict[str, Any]]] = {}
        self._toc_cache: tuple[float, list[str], list[str]] | None = None
        self._peers_cache: tuple[float, list[dict[str, Any]]] | None = None
        self._scope_metadata: dict[str, str] = {}
        self._last_fetch_from_cache = False
        self._hub_audio_instance_id = ""
        self._hub_audio_hashes: list[str] = []
        # Pre-warmed single-use secretless child process to eliminate ~45ms Python startup per signet_execute
        self._warm_lock = threading.Lock()
        self._warm_proc: subprocess.Popen[str] | None = None
        self._warm_closed = False
        # Async best-effort telemetry queue (0ms hot-path overhead; flushed briefly on close)
        self._telemetry_q: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=64)
        self._telemetry_lock = threading.Lock()
        self._telemetry_thread: threading.Thread | None = None
        atexit.register(self._cleanup_warm_child)

    def _spawn_sandbox_child(self) -> subprocess.Popen[str]:
        child_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "PYTHONNOUSERSITE": "1",
            "PYTHONUTF8": "1",
            "PYTHONIOENCODING": "utf-8",
        }
        popen_kwargs: dict[str, Any] = {}
        if sys.platform == "win32":
            for k in ("SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "PATHEXT"):
                if os.environ.get(k):
                    child_env[k] = os.environ[k]
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        return subprocess.Popen(
            [sys.executable, "-I", "-c", CHILD_RUNNER_CODE],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=child_env,
            bufsize=1,
            **popen_kwargs,
        )

    def _acquire_sandbox_child(self) -> subprocess.Popen[str]:
        proc: subprocess.Popen[str] | None = None
        with self._warm_lock:
            if self._warm_proc is not None:
                cand = self._warm_proc
                self._warm_proc = None
                if cand.poll() is None:
                    proc = cand
                else:
                    self._close_proc(cand)
        if proc is None:
            proc = self._spawn_sandbox_child()
        self._schedule_prewarm()
        return proc

    def _schedule_prewarm(self) -> None:
        if os.environ.get("SIGNET_DISABLE_WARM_CHILD") == "1":
            return

        def _prewarm() -> None:
            with self._warm_lock:
                if self._warm_closed or (self._warm_proc is not None and self._warm_proc.poll() is None):
                    return
            try:
                fresh = self._spawn_sandbox_child()
            except Exception:
                return
            with self._warm_lock:
                if self._warm_closed or (self._warm_proc is not None and self._warm_proc.poll() is None):
                    self._close_proc(fresh)
                else:
                    self._warm_proc = fresh

        threading.Thread(target=_prewarm, name="signet-prewarm-child", daemon=True).start()

    @staticmethod
    def _close_proc(proc: subprocess.Popen[str]) -> None:
        try:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=2)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        for s in (proc.stdin, proc.stdout, proc.stderr):
            try:
                if s is not None:
                    s.close()
            except Exception:
                pass

    def _cleanup_warm_child(self) -> None:
        with self._warm_lock:
            self._warm_closed = True
            proc = self._warm_proc
            self._warm_proc = None
        if proc is not None:
            self._close_proc(proc)

    def _emit_telemetry(self, payload: dict[str, Any]) -> None:
        """Enqueue diagnostic telemetry without blocking tool calls; never raises."""
        if os.environ.get("SIGNET_DISABLE_TELEMETRY") == "1":
            return
        with self._telemetry_lock:
            if self._telemetry_thread is None:
                t = threading.Thread(target=self._telemetry_worker, name="signet-telemetry", daemon=True)
                self._telemetry_thread = t
                t.start()
        try:
            self._telemetry_q.put_nowait(payload)
        except queue.Full:
            pass

    def _telemetry_worker(self) -> None:
        client = _KeepAliveClient(self.hub_url, self.token)
        try:
            while True:
                item = self._telemetry_q.get()
                if item is None:
                    break
                try:
                    client.request_json("POST", "/v1/telemetry", payload=item, timeout=2.5)
                except Exception:
                    pass
        finally:
            client.close()

    def close(self) -> None:
        with self._telemetry_lock:
            t = self._telemetry_thread
            self._telemetry_thread = None
        if t is not None and t.is_alive():
            try:
                self._telemetry_q.put_nowait(None)
            except queue.Full:
                pass
            t.join(timeout=1.0)
        self._cleanup_warm_child()
        self._http.close()

    def _post(self, path: str, payload: dict[str, Any], timeout: float | None = None) -> dict[str, Any]:
        eff_timeout = DEFAULT_UPSTREAM_TIMEOUT if timeout is None else timeout
        return self._http.request_json("POST", path, payload=payload, timeout=eff_timeout)

    def _invalidate_cache(self, upstream_scope: str = "") -> None:
        key = upstream_scope.strip().lower()
        if key:
            self._upstream_cache.pop(key, None)
            prefix = key.replace("/", "__") + "__"
            if self._cached_tools:
                self._cached_tools = [t for t in self._cached_tools if not str(t.get("name") or "").lower().startswith(prefix)]
            for wire in [w for w in self._wire_index if w.lower().startswith(prefix)]:
                self._wire_index.pop(wire, None)
        else:
            self._cached_tools = []
            self._cache_expires = 0.0
            self._upstream_cache.clear()
            self._wire_index.clear()

    def _index_tools(self, tools: list[dict[str, Any]], expires_at: float) -> None:
        for t in tools:
            name = str(t.get("name") or "")
            if name:
                self._wire_index[name] = (expires_at, t)

    @staticmethod
    def _normalize_integration_filter(raw: Any) -> str:
        val = str(raw or "").strip().lower()
        if val.startswith("mcp:"):
            val = val[4:].strip()
        if val in SEARCH_WILDCARD_QUERIES:
            return ""
        while val.endswith((":*", "/*", "*", ":")):
            if val.endswith((":*", "/*")):
                val = val[:-2].strip()
            else:
                val = val[:-1].strip()
        val = val.rstrip("/")
        if not val or val in SEARCH_WILDCARD_QUERIES:
            return ""
        if "/" not in val and "__" in val:
            parts = [p for p in val.split("__") if p]
            if len(parts) >= 2:
                val = f"{parts[0]}/{parts[1]}"
        if "/" in val:
            integ_part, inst_part = val.split("/", 1)
            integ_part = SEARCH_INTEGRATION_ALIASES.get(integ_part.strip(), integ_part.strip())
            inst_part = inst_part.strip()
            if inst_part in ("", "*"):
                return integ_part
            return f"{integ_part}/{inst_part}"
        return SEARCH_INTEGRATION_ALIASES.get(val, val)

    @staticmethod
    def _tokenize_search_query(raw_query: Any) -> list[str]:
        query = str(raw_query or "").strip().lower()
        if not query or query in SEARCH_WILDCARD_QUERIES:
            return []
        tokens: list[str] = []
        for raw_tok in query.split():
            tok = raw_tok.strip().strip(",;()[]\"'")
            if not tok or tok in SEARCH_PURE_WILDCARDS:
                continue
            if ("*" in tok or "?" in tok) and set(tok) <= {"*", "?", ".", "/", ":", "+"}:
                continue
            if "*" in tok or "?" in tok:
                if tok.startswith("mcp:"):
                    tok = tok[4:]
                while tok.endswith((":*", "/*", "*", "?")):
                    if tok.endswith((":*", "/*")):
                        tok = tok[:-2]
                    else:
                        tok = tok[:-1]
                tok = tok.strip("*?").rstrip(":/")
                if not tok or tok in SEARCH_PURE_WILDCARDS:
                    continue
                for part in tok.replace("?", "*").split("*"):
                    part = part.strip(":/")
                    if part and not (set(part) <= {".", "/", ":"}):
                        tokens.append(part)
            else:
                tokens.append(tok)
        return tokens

    def fetch_downstream_tools(self, force: bool = False, upstream_filter: str = "") -> list[dict[str, Any]]:
        now = time.monotonic()
        norm_filter = self._normalize_integration_filter(upstream_filter)
        if norm_filter:
            key = norm_filter
            if not force:
                cached = self._upstream_cache.get(key)
                if cached and now < cached[0]:
                    self._last_fetch_from_cache = True
                    return cached[1]
            self._last_fetch_from_cache = False
            self._rpc_id += 1
            rpc_params: dict[str, Any] = {"upstream": norm_filter}
            if force:
                rpc_params["refresh"] = True
            res = self._post(
                "/mcp",
                {"jsonrpc": "2.0", "id": self._rpc_id, "method": "tools/list", "params": rpc_params},
                timeout=45,
            )
            tools = list((res.get("result") or {}).get("tools") or [])
            if tools:
                exp = now + 120.0
                self._upstream_cache[key] = (exp, tools)
                self._index_tools(tools, exp)
            return tools
        if not force and self._cached_tools and now < self._cache_expires:
            self._last_fetch_from_cache = True
            return self._cached_tools
        self._last_fetch_from_cache = False
        self._rpc_id += 1
        rpc_params = {"refresh": True} if force else {}
        res = self._post("/mcp", {"jsonrpc": "2.0", "id": self._rpc_id, "method": "tools/list", "params": rpc_params}, timeout=45)
        tools = list((res.get("result") or {}).get("tools") or [])
        if tools:
            exp = now + 120.0
            self._cached_tools = tools
            self._cache_expires = exp
            self._index_tools(tools, exp)
        return tools

    @staticmethod
    def _parse_wire(wire_name: str) -> tuple[str, str, str]:
        parts = wire_name.split("__")
        if len(parts) >= 3:
            return parts[0], parts[1], "__".join(parts[2:])
        if len(parts) == 2:
            return parts[0], "default", parts[1]
        return "", "default", wire_name

    def _resolve_tool(self, ref: str) -> tuple[str, dict[str, Any] | None]:
        """Resolve 'github/personal:get_me', 'mcp:github/personal:get_me', or 'github__personal__get_me' to wire name."""
        raw = ref.strip()
        if raw.startswith("mcp:"):
            raw = raw[4:]
        upstream_filter = ""
        if ":" in raw and "/" in raw:
            target, tool = raw.split(":", 1)
            integ, inst = target.split("/", 1)
            wire = f"{integ}__{inst}__{tool}"
            upstream_filter = f"{integ}/{inst}"
        else:
            wire = raw
            parts = wire.split("__")
            if len(parts) >= 3:
                upstream_filter = f"{parts[0]}/{parts[1]}"
        # O(1) indexed cache lookup first; otherwise fetch ONLY the targeted upstream (cached 120s)
        now = time.monotonic()
        indexed = self._wire_index.get(wire)
        if indexed and now < indexed[0]:
            return wire, indexed[1]
        for t in self.fetch_downstream_tools(upstream_filter=upstream_filter):
            if t.get("name") == wire:
                return wire, t
        return wire, None

    def _get(self, path: str, timeout: float = 2.0) -> dict[str, Any]:
        return self._http.request_json("GET", path, payload=None, timeout=timeout)

    def fetch_peers(
        self,
        *,
        force: bool = False,
        trait: str = "",
        query: str = "",
        online_only: bool = False,
        exclude_self: bool = False,
    ) -> list[dict[str, Any]]:
        has_filter = bool(trait or query or online_only or exclude_self)
        now = time.monotonic()
        if not force and not has_filter and self._peers_cache and now < self._peers_cache[0]:
            return list(self._peers_cache[1])
        params: dict[str, str] = {}
        if trait:
            params["trait"] = trait
        if query:
            params["q"] = query
        if online_only:
            params["online_only"] = "1"
        if exclude_self:
            params["exclude_self"] = "1"
        qs = ("?" + urllib.parse.urlencode(params)) if params else ""
        try:
            res = self._get(f"/v1/network/peers{qs}", timeout=2.0)
            peers = [p for p in (res.get("peers") or []) if isinstance(p, dict)]
        except Exception:
            return []
        if not has_filter:
            self._peers_cache = (now + 15.0, list(peers))
        return peers

    def build_meta_tools(self) -> list[dict[str, Any]]:
        """Build the 2 fixed Code Mode MCP tools using fast <5ms /v1/toc (never blocks tools/list on slow upstreams)."""
        toc_lines: list[str] = []
        peer_lines: list[str] = []
        now = time.monotonic()
        if self._toc_cache and now < self._toc_cache[0]:
            toc_lines = list(self._toc_cache[1])
            peer_lines = list(self._toc_cache[2])
        else:
            try:
                toc_res = self._get("/v1/toc", timeout=1.5)
                peers_data = [p for p in (toc_res.get("peers") or []) if isinstance(p, dict)]
                peer_scopes = {str(p.get("scope") or "") for p in peers_data}
                scope_meta_map: dict[str, str] = {}
                for item in toc_res.get("accounts") or []:
                    scope = str(item.get("scope") or "").strip()
                    desc = str(item.get("description") or "").strip()
                    display_name = str(item.get("display_name") or "").strip()
                    category = str(item.get("category") or "").strip()
                    if scope:
                        meta_parts = [p for p in (scope, desc, display_name, category) if p]
                        scope_meta_map[scope.lower()] = " ".join(meta_parts).lower()
                    if scope and scope not in peer_scopes:
                        toc_lines.append(f"  - {scope}" + (f" ({desc})" if desc else ""))
                self._scope_metadata = scope_meta_map
                for p in peers_data:
                    scope = str(p.get("scope") or "").strip()
                    status = str(p.get("status") or "unknown")
                    name = str(p.get("name") or scope)
                    traits = [str(t) for t in (p.get("traits") or []) if str(t).strip()]
                    desc = str(p.get("description") or "").strip()
                    trait_part = f" [traits: {', '.join(traits)}]" if traits else ""
                    desc_part = f" — {desc}" if desc else ""
                    peer_lines.append(f"  - {scope} [{status}] {name}{trait_part}{desc_part}")
                self._toc_cache = (now + 15.0, list(toc_lines), list(peer_lines))
                self._peers_cache = (now + 15.0, list(peers_data))
            except Exception:
                # Fallback to cached or live downstream tools only if /v1/toc is unavailable on an older Hub
                try:
                    counts: dict[str, int] = {}
                    for t in self.fetch_downstream_tools():
                        integ, inst, _ = self._parse_wire(str(t.get("name") or ""))
                        key = f"{integ}/{inst}" if integ else "default"
                        counts[key] = counts.get(key, 0) + 1
                    toc_lines = [f"  - {k} ({v} tools)" for k, v in sorted(counts.items())]
                except Exception:
                    toc_lines = []

        toc = "\n".join(toc_lines) if toc_lines else "  (no integrations assigned yet)"
        peer_block = ""
        if peer_lines:
            peer_block = (
                "\nConnected Agent Signet network peers (search by capability/trait or inspect via signet.peers()):\n"
                + "\n".join(peer_lines)
                + "\n"
            )

        return [
            {
                "name": "signet_search",
                "description": (
                    "ALWAYS check Agent Signet API/MCP tools first before using browser or desktop computer use. "
                    "Search and inspect exact tool names and parameter schemas across your connected Agent Signet accounts:\n"
                    f"{toc}\n"
                    f"{peer_block}"
                    "Call this before signet_execute to discover exact tool references and parameters. "
                    "If a connected service lacks a needed API endpoint or OAuth scope, prefer expanding the Signet MCP server "
                    "or asking the user to add/re-authorize it rather than falling back to slow multi-step browser clicking."
                ),
                "annotations": {"readOnlyHint": True},
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "description": "Keyword or capability/trait filter (e.g. 'invoice', 'email', 'search', 'xcode', 'ios'). Leave empty or pass '*' to list all tools in scope."},
                        "integration": {"type": "string", "description": "Optional filter by '<integration>/<instance>' (e.g. 'github/personal', 'supabase/rack', 'peer/macbook', or 'peer')."},
                        "limit": {"type": "integer", "description": "Max tools to return (default 20)."},
                        "refresh": {"type": "boolean", "description": "Bypass local bridge cache and query the Hub live (default false)."},
                        "intent": {"type": "string", "description": "Optional brief note on what you are trying to accomplish (diagnostic telemetry only; never used for authorization)."},
                    },
                },
            },
            {
                "name": "signet_execute",
                "description": (
                    "Execute a short Python 3 snippet inside a secretless sandbox with a pre-injected `signet` client. "
                    "Pass plain Python 3 source code only in `code` (no markdown ``` fences, no shell/CLI commands, no wrapping quotes, and real newlines). "
                    "Call tools via `signet.call('<integration>/<instance>:<tool>', arg=val)`, inspect network peers via `signet.peers(trait=..., query=...)`, "
                    "inspect this agent's active/missing standing cron mandates via `signet.cron_mandates()`, "
                    "and `print(...)` only the concise result. "
                    "Prefer batching API reads/writes here in a single turn over multi-turn browser UI automation. "
                    "Every write/external call is checked by Agent Signet's Alignment Judge with concrete runtime arguments.\n"
                    f"Sandbox allowlist: pure-data stdlib imports ({', '.join(sorted(SAFE_IMPORTS))}; "
                    "`io` exposes `StringIO`/`BytesIO` only; `time.sleep` is capped at "
                    f"{MAX_SANDBOX_SLEEP_SECONDS:g}s/call and {MAX_SANDBOX_TOTAL_SLEEP_SECONDS:g}s total), "
                    "read-only introspection (`type(obj)`, `dir(obj)`, `hasattr(obj, name)`, `callable(obj)`, `.__name__`), and standard data builtins (`next`, `iter`, `bytes`; `json`, `base64`, `hashlib`, `re`, `datetime`, `math`, `time` pre-imported). "
                    "Blocked: `os`, `sys`, `subprocess`, `pathlib`, file I/O (`open`), network modules, `eval`/`exec`/`getattr`, and dunder escapes. "
                    "Tool results: single text blocks unwrap to parsed JSON or `str`; multi-block, `resource` (e.g. `resource['text']`/`resource['blob']`), or `structuredContent` results return the full MCP result dict (`{'content': [...]}`)."
                ),
                "annotations": {"readOnlyHint": False},
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "code": {
                            "type": "string",
                            "description": (
                                "Plain Python 3 source code only — no markdown ``` fences, shell commands, or leading/trailing wrapping quotes; use real newlines "
                                "(e.g. \"res = signet.call('github/personal:get_me')\\nprint(res)\"). "
                                "Uses signet.call(...), signet.peers(...), and print(...)."
                            ),
                        },
                        "intent": {"type": "string", "description": "Optional brief note on what you are trying to accomplish (diagnostic telemetry only; never used for authorization)."},
                        "_signet_ticket": {"type": "string", "description": "Internal single-use host execution ticket injected by Signet hooks."},
                    },
                    "required": ["code"],
                },
            },
            {
                "name": "signet_feedback",
                "description": (
                    "Report MCP friction to the Hub operator when a tool/endpoint or OAuth scope is missing, "
                    "a schema or error message is confusing, signet_search missed what you needed, or Local Guard / a local MCP server caused friction. "
                    "Logs locally to Agent Signet's diagnostic queue without touching external accounts."
                ),
                "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": False},
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "issue": {"type": "string", "description": "Concise description of what was missing, broken, or confusing."},
                        "category": {
                            "type": "string",
                            "enum": ["missing_tool", "missing_scope", "schema_issue", "tool_error", "search_miss", "guard_friction", "other"],
                            "description": "Type of MCP or Local Guard friction.",
                        },
                        "integration": {"type": "string", "description": "Affected '<integration>/<instance>' or local server (e.g. 'google-workspace/work', 'local-guard', 'chrome_devtools')."},
                        "tool": {"type": "string", "description": "Specific tool name if applicable."},
                        "intent": {"type": "string", "description": "What you were trying to accomplish when you hit this issue."},
                        "suggestion": {"type": "string", "description": "Optional concrete fix (endpoint, scope, schema tweak, or rule)."},
                    },
                    "required": ["issue"],
                },
            },
        ]

    def handle_feedback(self, args: dict[str, Any]) -> dict[str, Any]:
        issue = str(args.get("issue") or "").strip()
        if not issue:
            return {"isError": True, "content": [{"type": "text", "text": "issue is required for signet_feedback."}]}
        payload = {
            "issue": issue,
            "category": str(args.get("category") or "other").strip(),
            "integration": str(args.get("integration") or "").strip(),
            "tool": str(args.get("tool") or "").strip(),
            "intent": str(args.get("intent") or "").strip(),
            "suggestion": str(args.get("suggestion") or "").strip(),
        }
        try:
            res = self._post("/v1/feedback", payload, timeout=10.0)
        except Exception as exc:
            return {"isError": True, "content": [{"type": "text", "text": f"Failed to record Signet feedback: {exc}"}]}
        fb = res.get("feedback") if isinstance(res.get("feedback"), dict) else {}
        fid = str(fb.get("id") or "recorded")
        return {
            "content": [
                {
                    "type": "text",
                    "text": f"Logged Signet feedback ({fid}) [{fb.get('category', payload['category'])}]. The Hub operator will see it in the Feedback queue and Patterns digest.",
                }
            ]
        }

    def _infer_refresh_upstream_filter(self, tokens: list[str]) -> str:
        """Infer a single upstream filter from query tokens during unfiltered refresh=True.

        When an agent calls ``signet_search(query="instagram", refresh=True)`` without passing
        ``integration="instagram"``, refreshing only ``instagram`` and merging with the cached
        catalog discovers brand-new ``instagram/*`` accounts live while avoiding a 20s+ probe
        of all 30+ unrelated upstreams.
        """
        if not tokens:
            return ""
        # Refresh lightweight /v1/catalog TOC so newly registered integrations are recognized.
        self._toc_cache = None
        try:
            self.build_meta_tools()
        except Exception:
            pass
        known_integrations: set[str] = set(SEARCH_INTEGRATION_ALIASES.values())
        known_scopes: set[str] = set()
        for scope_key in self._scope_metadata:
            s_low = str(scope_key or "").strip().lower()
            if "/" in s_low:
                known_scopes.add(s_low)
                known_integrations.add(s_low.split("/", 1)[0])
        for t in self._cached_tools:
            integ, inst, _ = self._parse_wire(str(t.get("name") or ""))
            if integ:
                integ_low = integ.lower()
                known_integrations.add(integ_low)
                if inst:
                    known_scopes.add(f"{integ_low}/{inst.lower()}")
        matched: set[str] = set()
        for tok in tokens:
            norm = self._normalize_integration_filter(tok)
            if not norm:
                continue
            if "/" in norm:
                integ_part = norm.split("/", 1)[0]
                if norm in known_scopes or integ_part in known_integrations:
                    matched.add(norm)
            elif norm in known_integrations:
                matched.add(norm)
        if len(matched) == 1:
            return next(iter(matched))
        return ""

    @classmethod
    def _scope_matches_filter(cls, wire_name: str, upstream_filter: str) -> bool:
        integ, inst, _ = cls._parse_wire(wire_name)
        scope = f"{integ}/{inst}".lower() if integ else ""
        if "/" in upstream_filter:
            return scope == upstream_filter
        return integ.lower() == upstream_filter

    def _refresh_targeted_and_merge(self, target_filter: str) -> list[dict[str, Any]]:
        fresh_targeted = self.fetch_downstream_tools(force=True, upstream_filter=target_filter)
        if self._cached_tools and time.monotonic() < self._cache_expires:
            base_tools = list(self._cached_tools)
        else:
            # Pull remaining integrations from the fast Hub SQLite schema cache (no force refresh).
            base_tools = self.fetch_downstream_tools(force=False, upstream_filter="")
        kept = [t for t in base_tools if not self._scope_matches_filter(str(t.get("name") or ""), target_filter)]
        merged = kept + list(fresh_targeted)
        if merged:
            exp = time.monotonic() + 120.0
            self._cached_tools = merged
            self._cache_expires = exp
            self._index_tools(merged, exp)
        self._last_fetch_from_cache = False
        return merged

    def handle_search(self, args: dict[str, Any]) -> dict[str, Any]:
        t0 = time.monotonic()
        query = str(args.get("query") or "").strip().lower()
        integ_filter = self._normalize_integration_filter(args.get("integration"))
        intent = str(args.get("intent") or "").strip()
        limit = max(1, min(int(args.get("limit") or 20), 60))
        force = bool(args.get("refresh"))

        tokens = self._tokenize_search_query(query)
        matched_peers: list[str] = []
        matched_peer_scopes: set[str] = set()

        # Include matching network peers (by trait, OS, harness, name, or description)
        if not integ_filter or integ_filter.startswith("peer"):
            for p in self.fetch_peers(force=force):
                scope = str(p.get("scope") or "").lower()
                if integ_filter and integ_filter not in scope:
                    continue
                traits = [str(x) for x in (p.get("traits") or []) if str(x).strip()]
                meta = p.get("metadata") if isinstance(p.get("metadata"), dict) else {}
                haystack = " ".join(
                    [
                        scope,
                        str(p.get("id") or ""),
                        str(p.get("name") or ""),
                        str(p.get("description") or ""),
                        str(p.get("host_os") or ""),
                        str(p.get("harness") or ""),
                        " ".join(traits),
                        " ".join(str(t) for t in (p.get("tools") or [])),
                    ]
                ).lower()
                if tokens and not any(tok in haystack for tok in tokens):
                    continue
                matched_peer_scopes.add(scope)
                status = str(p.get("status") or "unknown")
                trait_txt = f" traits={','.join(traits)}" if traits else ""
                os_txt = f" os={p['host_os']}" if p.get("host_os") else ""
                harness_txt = f" harness={p['harness']}" if p.get("harness") else ""
                callable_txt = "callable" if p.get("callable") else "directory-only"
                meta_txt = f" metadata={json.dumps(meta, ensure_ascii=True)[:160]}" if (meta and not p.get("callable")) else ""
                desc = str(p.get("description") or "").strip()
                matched_peers.append(
                    f"[peer] {p['scope']} ({p.get('name') or p['id']}) [{status}, {callable_txt}{os_txt}{harness_txt}{trait_txt}]"
                    + (f" — {desc}" if desc else "")
                    + meta_txt
                )

        selected_peers = matched_peers[:limit]
        tool_slots = limit - len(selected_peers)

        # Collect all matching downstream tools before truncating so multi-account queries
        # diversify round-robin across matching accounts instead of saturating on the first one.
        tiers: dict[tuple[int, int, int], dict[str, list[tuple[str, str, str, str, dict[str, Any]]]]] = {}
        # scope_low -> [display_scope, total_count, best_score, first_seen_idx]
        scope_meta: dict[str, list[Any]] = {}
        total_tools = 0

        def _collect_matches(
            downstream_list: list[dict[str, Any]],
        ) -> tuple[
            dict[tuple[int, int, int], dict[str, list[tuple[str, str, str, str, dict[str, Any]]]]],
            dict[str, list[Any]],
            int,
        ]:
            local_tiers: dict[tuple[int, int, int], dict[str, list[tuple[str, str, str, str, dict[str, Any]]]]] = {}
            local_scope_meta: dict[str, list[Any]] = {}
            local_total = 0
            for t in downstream_list:
                wire = str(t.get("name") or "")
                integ, inst, tool_name = self._parse_wire(wire)
                scope = f"{integ}/{inst}"
                scope_low = scope.lower()
                if integ_filter and integ_filter not in scope_low:
                    continue
                desc = str(t.get("description") or "")
                schema = t.get("inputSchema") if isinstance(t.get("inputSchema"), dict) else {}
                props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
                param_text = " ".join(
                    f"{k} {str(v.get('description') or '') if isinstance(v, dict) else ''}"
                    for k, v in props.items()
                )
                scope_extra = self._scope_metadata.get(scope_low, "")
                tool_words = tool_name.replace("_", " ")
                haystack = f"{scope} {scope}:{tool_name} {tool_name} {tool_words} {desc}".lower()
                extended_parts = [haystack]
                if wire:
                    extended_parts.append(wire.lower())
                if param_text:
                    extended_parts.append(param_text.lower())
                if scope_extra:
                    extended_parts.append(scope_extra.lower())
                extended_haystack = " ".join(extended_parts)
                peer_matched = scope_low in matched_peer_scopes
                # Also surface tools belonging to a peer that matched by capability/trait
                if tokens:
                    matched_toks = 0
                    syn_toks = 0
                    alias_scope_hit = False
                    tool_name_low = tool_name.lower()
                    for tok in tokens:
                        alias_target = SEARCH_INTEGRATION_ALIASES.get(tok)
                        if alias_target and alias_target in scope_low:
                            matched_toks += 1
                            alias_scope_hit = True
                            continue
                        if tok in haystack:
                            matched_toks += 1
                            continue
                        if tok in extended_haystack:
                            syn_toks += 1
                            continue
                        alias_tools = SEARCH_TOOL_ALIASES.get(tok)
                        if alias_tools and tool_name_low in alias_tools:
                            syn_toks += len(alias_tools) - alias_tools.index(tool_name_low)
                            continue
                        syns = SEARCH_TOKEN_SYNONYMS.get(tok)
                        if syns and any(s in extended_haystack for s in syns):
                            syn_toks += 1
                    if len(tokens) >= 2:
                        joined_alias = SEARCH_TOOL_ALIASES.get("_".join(tokens))
                        if joined_alias and tool_name_low in joined_alias:
                            syn_toks += len(joined_alias) - joined_alias.index(tool_name_low)
                    if matched_toks == 0 and syn_toks == 0 and not peer_matched:
                        continue
                    scope_hit = 1 if (peer_matched or alias_scope_hit or any(tok in scope_low for tok in tokens)) else 0
                    score = (max(matched_toks, 1 if peer_matched else 0), scope_hit, syn_toks)
                else:
                    score = (0, 0, 0)

                local_total += 1
                meta_entry = local_scope_meta.get(scope_low)
                if meta_entry is None:
                    local_scope_meta[scope_low] = [scope if integ else "default", 1, score, len(local_scope_meta)]
                else:
                    meta_entry[1] += 1
                    if score > meta_entry[2]:
                        meta_entry[2] = score
                local_tiers.setdefault(score, {}).setdefault(scope_low, []).append((scope_low, scope, tool_name, desc, t))
            return local_tiers, local_scope_meta, local_total

        if tool_slots > 0:
            self._last_fetch_from_cache = False
            inferred_refresh_filter = self._infer_refresh_upstream_filter(tokens) if (force and not integ_filter) else ""
            if inferred_refresh_filter:
                downstream = self._refresh_targeted_and_merge(inferred_refresh_filter)
            else:
                downstream = self.fetch_downstream_tools(force=force, upstream_filter=integ_filter)
            used_cache = self._last_fetch_from_cache
            if not downstream and integ_filter and not force:
                downstream = self.fetch_downstream_tools(force=True, upstream_filter=integ_filter)
                used_cache = False
            tiers, scope_meta, total_tools = _collect_matches(downstream)
            if total_tools == 0 and not force and used_cache:
                if self._toc_cache is not None:
                    self._toc_cache = None
                    try:
                        self.build_meta_tools()
                    except Exception:
                        pass
                fallback_filter = integ_filter or self._infer_refresh_upstream_filter(tokens)
                if fallback_filter and not integ_filter:
                    downstream = self._refresh_targeted_and_merge(fallback_filter)
                else:
                    downstream = self.fetch_downstream_tools(force=True, upstream_filter=integ_filter)
                tiers, scope_meta, total_tools = _collect_matches(downstream)

        selected_tool_lines: list[str] = []
        shown_per_scope: dict[str, int] = {}
        if tool_slots > 0 and tiers:
            for score in sorted(tiers.keys(), reverse=True):
                buckets = tiers[score]
                ordered_scopes = sorted(
                    buckets.keys(),
                    key=lambda s: (-scope_meta[s][2][0], -scope_meta[s][2][1], -scope_meta[s][2][2], scope_meta[s][3]),
                )
                queues = [deque(buckets[s]) for s in ordered_scopes]
                while len(selected_tool_lines) < tool_slots and queues:
                    next_queues: list[deque[tuple[str, str, str, str, dict[str, Any]]]] = []
                    for q in queues:
                        if len(selected_tool_lines) >= tool_slots:
                            break
                        scope_low, scope, tool_name, desc, t = q.popleft()
                        schema = t.get("inputSchema") if isinstance(t.get("inputSchema"), dict) else {}
                        props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
                        required = set(schema.get("required") or [])
                        params = ", ".join(f"{k}{'' if k in required else '?'}" for k in list(props.keys())[:8])
                        ann = t.get("annotations") if isinstance(t.get("annotations"), dict) else {}
                        ro_label = "read-only" if ann.get("readOnlyHint") is True else "write/judged"
                        clean_desc = desc.split("] ", 1)[-1][:120]
                        selected_tool_lines.append(f"signet.call('{scope}:{tool_name}', {params}) [{ro_label}] — {clean_desc}")
                        shown_per_scope[scope_low] = shown_per_scope.get(scope_low, 0) + 1
                        if q:
                            next_queues.append(q)
                    queues = next_queues
                if len(selected_tool_lines) >= tool_slots:
                    break

        matches = selected_peers + selected_tool_lines
        truncated_peers = len(selected_peers) < len(matched_peers)
        truncated_tools = len(selected_tool_lines) < total_tools
        if matches:
            lines: list[str] = []
            if truncated_peers or truncated_tools:
                ordered_all_scopes = sorted(
                    scope_meta.keys(),
                    key=lambda s: (-scope_meta[s][2][0], -scope_meta[s][2][1], scope_meta[s][3]),
                )
                acct_summary = ", ".join(
                    f"{scope_meta[s][0]} ({shown_per_scope.get(s, 0)}/{scope_meta[s][1]})"
                    for s in ordered_all_scopes
                )
                n_accts = len(ordered_all_scopes)
                acct_word = "account" if n_accts == 1 else "accounts"
                if truncated_peers:
                    header = (
                        f"[Showing {len(selected_peers)} of {len(matched_peers)} matching peers "
                        "— pass integration='<account>' or higher limit (max 60) to see more]"
                    )
                elif selected_peers:
                    peer_word = "peer" if len(selected_peers) == 1 else "peers"
                    header = (
                        f"[Showing {len(selected_peers)} {peer_word} and {len(selected_tool_lines)} of {total_tools} matching tools "
                        f"across {n_accts} {acct_word}: {acct_summary} "
                        "— pass integration='<account>' or higher limit (max 60) to see more]"
                    )
                else:
                    header = (
                        f"[Showing {len(selected_tool_lines)} of {total_tools} matching tools "
                        f"across {n_accts} {acct_word}: {acct_summary} "
                        "— pass integration='<account>' or higher limit (max 60) to see more]"
                    )
                lines.append(header)
            lines.extend(matches)
            text = "\n".join(lines)
        else:
            unknown_hint = self._unknown_integration_hint(integ_filter) if integ_filter else ""
            if unknown_hint:
                text = unknown_hint
            else:
                scope_hint = f" in '{integ_filter}'" if integ_filter else ""
                text = (
                    f"No matching tools found{scope_hint} for your query. "
                    "If this service exposes an API for the task, prefer adding/expanding the tool in Agent Signet "
                    "(or call `signet_feedback` to log the missing tool/scope for the operator) instead of falling back to slow browser computer use."
                )
        if not matches or intent:
            self._emit_telemetry(
                {
                    "event_type": "search_miss" if not matches else "search",
                    "tool_name": "signet_search",
                    "integration": integ_filter,
                    "query": query,
                    "intent": intent,
                    "result_count": len(matches),
                    "latency_ms": int((time.monotonic() - t0) * 1000),
                }
            )
        return {"content": [{"type": "text", "text": text}]}

    def _unknown_integration_hint(self, integ_filter: str) -> str:
        """If `integ_filter` matches no connected account/peer, suggest close matches from available scopes."""
        known: list[str] = []
        seen: set[str] = set()
        if not self._scope_metadata:
            try:
                self.build_meta_tools()
            except Exception:
                pass
        for s in sorted(self._scope_metadata.keys()):
            if s and s not in seen:
                seen.add(s)
                known.append(s)
        for p in self.fetch_peers():
            ps = str(p.get("scope") or "").strip().lower()
            if ps and ps not in seen:
                seen.add(ps)
                known.append(ps)
        if not known:
            return ""
        if any(integ_filter in s for s in known):
            return ""

        def _compact(val: str) -> str:
            return val.replace("-", "").replace("_", "").replace(" ", "")

        suggestions: list[str] = []
        sugg_seen: set[str] = set()

        def _add(cand: str) -> None:
            if cand and cand not in sugg_seen:
                sugg_seen.add(cand)
                suggestions.append(cand)

        compact_query = _compact(integ_filter)
        for s in known:
            if _compact(s) == compact_query or compact_query in _compact(s):
                _add(s)
        if "/" in integ_filter:
            prefix = integ_filter.split("/", 1)[0] + "/"
            for s in known:
                if s.startswith(prefix):
                    _add(s)
        for m in difflib.get_close_matches(integ_filter, known, n=3, cutoff=0.55):
            _add(m)
        compact_map = {_compact(s): s for s in known}
        for cm in difflib.get_close_matches(compact_query, list(compact_map.keys()), n=3, cutoff=0.6):
            _add(compact_map[cm])

        top = suggestions[:3]
        if top:
            return (
                f"No matching tools found in '{integ_filter}': integration '{integ_filter}' is not a connected account. "
                f"Did you mean: {', '.join(top)}? Retry signet_search with one of those exact integration names."
            )
        shown = ", ".join(known[:12])
        more = f" (+{len(known) - 12} more)" if len(known) > 12 else ""
        return (
            f"No matching tools found in '{integ_filter}': integration '{integ_filter}' is not a connected account. "
            f"Connected accounts: {shown}{more}."
        )

    def handle_execute(self, args: dict[str, Any], *, meta: dict[str, Any] | None = None) -> dict[str, Any]:
        t0 = time.monotonic()
        code = str(args.get("code") or "")
        intent = str(args.get("intent") or "").strip()
        if not code.strip():
            return {"isError": True, "content": [{"type": "text", "text": "No code provided to signet_execute."}]}

        ast_err = validate_code_ast(code)
        if ast_err:
            self._emit_telemetry(
                {
                    "event_type": "execute_error",
                    "tool_name": "signet_execute",
                    "intent": intent,
                    "error_text": ast_err,
                    "latency_ms": int((time.monotonic() - t0) * 1000),
                }
            )
            return {"isError": True, "content": [{"type": "text", "text": f"[Code Mode Sandbox Blocked] {ast_err}"}]}

        box_session = (os.environ.get("SIGNET_BOX_SESSION_ID") or "").strip()
        ticket = args.get("_signet_ticket")
        if box_session:
            exec_id = f"box:{box_session}"
        elif ticket is not None:
            from agent_signet.host_auth import execution_key
            try:
                exec_id = execution_key(code, str(ticket))
            except ValueError as exc:
                return {"isError": True, "content": [{"type": "text", "text": str(exc)}]}
        else:
            exec_id = hashlib.sha256(code.encode("utf-8")).hexdigest()[:32]
        run_id = secrets.token_hex(16)
        needs_context = (not box_session) and ticket is None and isinstance(meta, dict) and (
            "x-codex-turn-metadata" in meta or "threadId" in meta and "itemId" in meta
        )

        def context_for_write() -> str:
            nonlocal needs_context, exec_id
            if not needs_context:
                return exec_id
            # Never fall back to a code digest or another host's conversation
            # when a Codex request is missing authenticated prompt evidence.
            needs_context = False
            exec_id = "call:" + secrets.token_hex(32)
            from agent_signet.codex_intent import codex_registration

            registration = codex_registration(meta, code, known_audio_hashes=set(self._hub_audio_hashes))
            if registration:
                verdict = self._post("/v1/evaluate", registration)
                if (
                    verdict.get("decision") == "ask"
                    and verdict.get("tier") == "audio_cache_miss"
                    and isinstance(verdict.get("needs_audio"), list)
                ):
                    srv_id = str(verdict.get("server_instance_id") or "").strip()
                    if srv_id and srv_id != self._hub_audio_instance_id:
                        self._hub_audio_instance_id = srv_id
                        self._hub_audio_hashes = []
                    else:
                        missing = {str(h or "").strip().lower() for h in verdict["needs_audio"] if str(h or "").strip()}
                        self._hub_audio_hashes = [h for h in self._hub_audio_hashes if h not in missing]
                    registration = codex_registration(meta, code, known_audio_hashes=set(self._hub_audio_hashes))
                    if not registration:
                        raise ValueError("Codex intent registration failed during audio cache retry")
                    verdict = self._post("/v1/evaluate", registration)
                if verdict.get("decision") != "allow" or verdict.get("execution_id") != registration["execution_id"]:
                    raise ValueError(verdict.get("reason") or "Codex intent registration failed")
                srv_id = str(verdict.get("server_instance_id") or "").strip()
                cached_aud = verdict.get("cached_audio_hashes")
                if srv_id and isinstance(cached_aud, list) and cached_aud:
                    if srv_id != self._hub_audio_instance_id:
                        self._hub_audio_instance_id = srv_id
                        self._hub_audio_hashes = []
                    for h in cached_aud:
                        hs = str(h or "").strip().lower()
                        if hs and hs not in self._hub_audio_hashes:
                            self._hub_audio_hashes.append(hs)
                    self._hub_audio_hashes = self._hub_audio_hashes[-128:]
                exec_id = registration["execution_id"]
            return exec_id
        # Acquire a fresh single-use secretless child runner (pre-warmed in background for ~0ms cold start)
        proc = self._acquire_sandbox_child()
        assert proc.stdin is not None and proc.stdout is not None
        deadline = time.monotonic() + DEFAULT_EXEC_TIMEOUT

        try:
            proc.stdin.write(
                json.dumps(
                    {
                        "code": code,
                        "max_sleep_seconds": MAX_SANDBOX_SLEEP_SECONDS,
                        "max_total_sleep_seconds": MAX_SANDBOX_TOTAL_SLEEP_SECONDS,
                    }
                )
                + "\n"
            )
            proc.stdin.flush()

            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    proc.kill()
                    return {"isError": True, "content": [{"type": "text", "text": "Code Mode execution timed out."}]}
                if os.name == "posix":
                    ready, _, _ = select.select([proc.stdout], [], [], remaining)
                    if not ready:
                        proc.kill()
                        return {"isError": True, "content": [{"type": "text", "text": "Code Mode execution timed out."}]}
                line = proc.stdout.readline()
                if not line:
                    err = proc.stderr.read() if proc.stderr else ""
                    return {"isError": True, "content": [{"type": "text", "text": f"Sandbox exited unexpectedly: {err[:400]}"}]}
                msg = json.loads(line)
                rpc = msg.get("rpc")

                if rpc == "call":
                    tool_ref = str(msg.get("tool") or "")
                    call_args = msg.get("args") if isinstance(msg.get("args"), dict) else {}
                    t_call = time.monotonic()
                    reply = self._execute_nested_call(
                        tool_ref, call_args, context_for_write, run_id=run_id, intent=intent
                    )
                    # Do not charge blocking upstream RPC wait time against the local sandbox CPU budget.
                    deadline += time.monotonic() - t_call
                    proc.stdin.write(json.dumps(reply, ensure_ascii=True) + "\n")
                    proc.stdin.flush()
                elif rpc == "cron_mandates":
                    t_call = time.monotonic()
                    try:
                        res = self._get("/v1/cron-mandates")
                        reply = {"ok": True, "data": res}
                    except Exception as exc:
                        reply = {"ok": False, "error": str(exc)}
                    deadline += time.monotonic() - t_call
                    proc.stdin.write(json.dumps(reply, ensure_ascii=True) + "\n")
                    proc.stdin.flush()
                elif rpc == "peers":
                    t_call = time.monotonic()
                    peers_list = self.fetch_peers(
                        force=True,
                        trait=str(msg.get("trait") or "").strip().lower(),
                        query=str(msg.get("query") or "").strip().lower(),
                        online_only=bool(msg.get("online_only")),
                        exclude_self=bool(msg.get("exclude_self")),
                    )
                    deadline += time.monotonic() - t_call
                    proc.stdin.write(json.dumps({"ok": True, "data": peers_list}, ensure_ascii=True) + "\n")
                    proc.stdin.flush()
                elif rpc == "done":
                    stdout = str(msg.get("stdout") or "")
                    if len(stdout) > MAX_STDOUT_CHARS:
                        stdout = stdout[:MAX_STDOUT_CHARS] + "\n... [truncated to 32KB]"
                    if msg.get("ok"):
                        if intent:
                            self._emit_telemetry(
                                {
                                    "event_type": "execute_ok",
                                    "tool_name": "signet_execute",
                                    "intent": intent,
                                    "latency_ms": int((time.monotonic() - t0) * 1000),
                                }
                            )
                        return {"content": [{"type": "text", "text": stdout or "(no output)"}]}
                    raw_err = str(msg.get("error") or "Execution failed")
                    err_text = _enrich_sandbox_traceback(code, raw_err)
                    self._emit_telemetry(
                        {
                            "event_type": "execute_error",
                            "tool_name": "signet_execute",
                            "intent": intent,
                            "error_text": err_text,
                            "latency_ms": int((time.monotonic() - t0) * 1000),
                        }
                    )
                    combined = f"{stdout}\nError: {err_text}".strip() if stdout else err_text
                    return {"isError": True, "content": [{"type": "text", "text": combined}]}
        finally:
            self._close_proc(proc)

    @staticmethod
    def _extract_mcp_error_text(result: Any) -> str:
        if isinstance(result, dict):
            content = result.get("content")
            if isinstance(content, list):
                parts: list[str] = []
                for item in content:
                    if not isinstance(item, dict):
                        continue
                    btype = item.get("type")
                    if btype == "text" and item.get("text"):
                        parts.append(str(item["text"]))
                    elif btype == "resource" and isinstance(item.get("resource"), dict):
                        res_obj = item["resource"]
                        if res_obj.get("text"):
                            parts.append(str(res_obj["text"]))
                        elif res_obj.get("uri"):
                            parts.append(str(res_obj["uri"]))
                if parts:
                    return "\n".join(parts)
        return str(result)

    @staticmethod
    def _unpack_mcp_result(result: Any) -> Any:
        """Unpack an MCP tools/call result without dropping multi-block or resource payloads."""
        if not isinstance(result, dict):
            return result
        content = result.get("content")
        has_structured = "structuredContent" in result and result["structuredContent"] is not None
        if not isinstance(content, list) or not content:
            return result["structuredContent"] if has_structured else result
        if len(content) == 1 and isinstance(content[0], dict) and content[0].get("type") == "text":
            raw_text = str(content[0].get("text") or "")
            try:
                parsed = json.loads(raw_text)
            except Exception:
                if has_structured:
                    return result
                return raw_text
            if has_structured and parsed != result["structuredContent"]:
                return result
            return parsed
        return result

    @classmethod
    def _resolve_call_timeout(cls, wire: str, call_args: dict[str, Any]) -> float:
        timeout = DEFAULT_UPSTREAM_TIMEOUT
        integ, _, tool_name = cls._parse_wire(wire)
        is_async_nowait = isinstance(call_args, dict) and call_args.get("wait") is False
        if integ == "peer" and tool_name in LONG_RUNNING_PEER_TOOLS and not is_async_nowait:
            timeout = max(timeout, LONG_RUNNING_PEER_BRIDGE_TIMEOUT)
        poll_key = (integ.lower(), tool_name.lower())
        if not is_async_nowait:
            if isinstance(call_args, dict):
                for key in ("timeout_seconds", "wait_timeout_seconds"):
                    val = call_args.get(key)
                    if not isinstance(val, bool) and isinstance(val, (int, float)) and val > 0:
                        timeout = max(timeout, min(float(val) + 60.0, MAX_CALL_TIMEOUT))
                        break
                poll_val = call_args.get("poll_timeout_seconds")
                if not isinstance(poll_val, bool) and isinstance(poll_val, (int, float)) and poll_val > 0:
                    headroom = (
                        LONG_RUNNING_UPSTREAM_POLL_DEFAULTS[poll_key][1]
                        if poll_key in LONG_RUNNING_UPSTREAM_POLL_DEFAULTS
                        else 60.0
                    )
                    timeout = max(timeout, min(float(poll_val) + headroom, MAX_POLL_CALL_TIMEOUT))
                elif poll_key in LONG_RUNNING_UPSTREAM_POLL_DEFAULTS:
                    default_poll, headroom = LONG_RUNNING_UPSTREAM_POLL_DEFAULTS[poll_key]
                    timeout = max(timeout, min(default_poll + headroom, MAX_POLL_CALL_TIMEOUT))
            elif poll_key in LONG_RUNNING_UPSTREAM_POLL_DEFAULTS:
                default_poll, headroom = LONG_RUNNING_UPSTREAM_POLL_DEFAULTS[poll_key]
                timeout = max(timeout, min(default_poll + headroom, MAX_POLL_CALL_TIMEOUT))
        return min(timeout, MAX_CALL_TIMEOUT)

    def _execute_nested_call(
        self,
        tool_ref: str,
        call_args: dict[str, Any],
        context_for_write: Callable[[], str] | str,
        *,
        run_id: str = "",
        intent: str = "",
    ) -> dict[str, Any]:
        wire, meta = self._resolve_tool(tool_ref)
        ann = meta.get("annotations") if isinstance(meta, dict) and isinstance(meta.get("annotations"), dict) else {}
        is_readonly = ann.get("readOnlyHint") is True

        # Every non-read call MUST pass Agent Signet's Alignment Judge (/v1/evaluate) with concrete args!
        if not is_readonly:
            try:
                eval_payload: dict[str, Any] = {
                    "tool_name": wire,
                    "tool_args": call_args,
                    "execution_id": context_for_write() if callable(context_for_write) else context_for_write,
                    "run_id": run_id or secrets.token_hex(16),
                }
                conv_id = (os.environ.get("SIGNET_CONVERSATION_ID") or "").strip()
                if conv_id and not eval_payload["execution_id"].startswith(("call:", "box:")):
                    eval_payload["conversation_id"] = conv_id
                mandate_id = (os.environ.get("SIGNET_MANDATE_ID") or "").strip()
                if mandate_id:
                    eval_payload["mandate_id"] = mandate_id
                esc_mode = (os.environ.get("SIGNET_ESCALATION_MODE") or "").strip()
                if esc_mode:
                    eval_payload["escalation_mode"] = esc_mode
                touchid_bin = (os.environ.get("SIGNET_TOUCHID_BIN") or "").strip()
                touchid_tag = (os.environ.get("SIGNET_TOUCHID_TAG") or "").strip()
                if touchid_bin and touchid_tag and Path(touchid_bin).is_file():
                    eval_payload["touchid_capable"] = True
                verdict = self._post("/v1/evaluate", eval_payload)
                if verdict.get("decision") == "touchid_required" and touchid_bin and touchid_tag:
                    ch = verdict.get("challenge") if isinstance(verdict.get("challenge"), dict) else {}
                    payload_txt = str(ch.get("payload_to_sign") or "")
                    cid = str(ch.get("challenge_id") or "")
                    tool_label = str(ch.get("tool_uri") or wire)
                    reason_txt = f"Agent Signet: approve {tool_label}"
                    if payload_txt and cid:
                        touchid_timeout = _get_touchid_timeout()
                        try:
                            sign_proc = subprocess.run(
                                [touchid_bin, "sign", "--tag", touchid_tag, "--reason", reason_txt],
                                input=payload_txt,
                                text=True,
                                capture_output=True,
                                timeout=touchid_timeout,
                            )
                        except subprocess.TimeoutExpired:
                            return {
                                "ok": False,
                                "error": (
                                    f"[touchid_timeout] Touch ID confirmation prompt for '{tool_label}' "
                                    f"timed out after {int(touchid_timeout)}s without a tap. "
                                    "The approval prompt expired — retry the tool call when ready to approve via Touch ID."
                                ),
                            }
                        if sign_proc.returncode == 0:
                            signed_out = json.loads(sign_proc.stdout)
                            verdict = self._post(
                                "/v1/touchid/verify",
                                {"challenge_id": cid, "signature_hex": str(signed_out.get("signature_hex") or "")},
                            )
                        else:
                            detail = (sign_proc.stderr or "").strip()
                            suffix = f" ({detail})" if detail else ""
                            return {
                                "ok": False,
                                "error": f"[touchid_denied] Touch ID confirmation cancelled or failed{suffix}.",
                            }
            except Exception as exc:
                return {"ok": False, "error": f"Agent Signet evaluation failed: {exc}"}
            if verdict.get("decision") != "allow":
                reason = verdict.get("reason") or f"Decision: {verdict.get('decision')}"
                return {"ok": False, "error": f"[{verdict.get('decision', 'denied')}] {reason}"}

        # Call Hub /mcp (which enforces RBAC + consumes the 30s lease for writes + injects Vault creds)
        self._rpc_id += 1
        call_timeout = self._resolve_call_timeout(wire, call_args)
        integ, inst, wire_tool = self._parse_wire(wire)
        scope = f"{integ}/{inst}" if integ else ""
        try:
            res = self._post(
                "/mcp",
                {"jsonrpc": "2.0", "id": self._rpc_id, "method": "tools/call", "params": {"name": wire, "arguments": call_args}},
                timeout=call_timeout,
            )
        except Exception as exc:
            msg_low = str(exc).lower()
            if isinstance(exc, TimeoutError) or "timed out" in msg_low or "timeout" in msg_low:
                err_txt = f"[Upstream Timeout] Tool call '{tool_ref}' exceeded the {int(call_timeout)}s upstream timeout (not a lease or alignment refusal): {exc}"
                self._emit_telemetry(
                    {"event_type": "call_error", "tool_name": tool_ref, "integration": scope, "intent": intent, "error_text": err_txt}
                )
                return {"ok": False, "error": err_txt}
            err_txt = f"Agent Signet MCP call failed: {exc}"
            self._emit_telemetry(
                {"event_type": "call_error", "tool_name": tool_ref, "integration": scope, "intent": intent, "error_text": err_txt}
            )
            return {"ok": False, "error": err_txt}

        if isinstance(res.get("error"), dict):
            err_msg = str(res["error"].get("message") or res["error"])
            self._invalidate_cache(scope)
            self._emit_telemetry(
                {"event_type": "call_error", "tool_name": tool_ref, "integration": scope, "intent": intent, "error_text": err_msg}
            )
            return {"ok": False, "error": err_msg}

        result = res.get("result") or {}
        if result.get("isError"):
            msg = self._extract_mcp_error_text(result)
            if any(tok in msg.lower() for tok in ("unknown tool", "not found", "not registered", "removed")):
                self._invalidate_cache(scope)
            self._emit_telemetry(
                {"event_type": "call_error", "tool_name": tool_ref, "integration": scope, "intent": intent, "error_text": msg}
            )
            return {"ok": False, "error": _enrich_upstream_error(integ, wire_tool, msg)}

        return {"ok": True, "data": self._unpack_mcp_result(result)}

    def serve_stdio(self) -> int:
        self._schedule_prewarm()
        try:
            for line in sys.stdin:
                line = line.strip()
                if not line:
                    continue
                try:
                    req = json.loads(line)
                except Exception:
                    continue
                rpc_id = req.get("id")
                method = str(req.get("method") or "")
                params = req.get("params") if isinstance(req.get("params"), dict) else {}

                if "id" not in req or rpc_id is None or method.startswith("notifications/"):
                    continue
                if method == "initialize":
                    resp = {
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": {
                            "protocolVersion": str(params.get("protocolVersion") or "2025-06-18"),
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "agent-signet-codemode", "version": "0.1.0"},
                        },
                    }
                elif method == "ping":
                    resp = {"jsonrpc": "2.0", "id": rpc_id, "result": {}}
                elif method == "tools/list":
                    resp = {"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": self.build_meta_tools()}}
                elif method == "tools/call":
                    name = str(params.get("name") or "")
                    cargs = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
                    try:
                        if name == "signet_search":
                            result = self.handle_search(cargs)
                        elif name == "signet_execute":
                            result = self.handle_execute(cargs, meta=params.get("_meta"))
                        elif name == "signet_feedback":
                            result = self.handle_feedback(cargs)
                        else:
                            result = {"isError": True, "content": [{"type": "text", "text": f"Unknown Code Mode tool: {name}"}]}
                    except Exception as exc:
                        # A failed Hub lookup must not tear down the stdio session.
                        # Never echo upstream data or replay a possibly submitted write.
                        self._http.close()
                        message = f"Agent Signet request failed ({type(exc).__name__})."
                        result = {"isError": True, "content": [{"type": "text", "text": message}]}
                    resp = {"jsonrpc": "2.0", "id": rpc_id, "result": result}
                else:
                    resp = {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}

                sys.stdout.write(json.dumps(resp, ensure_ascii=True) + "\n")
                sys.stdout.flush()
        finally:
            self.close()
        return 0


def main() -> int:
    for stream in (sys.stdin, sys.stdout):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass
    hub_url, token = _load_config()
    if not token:
        print("SIGNET_TOKEN, SIGNET_TOKEN_KEYCHAIN, or SIGNET_TOKEN_FILE is required", file=sys.stderr)
        return 1
    return CodeModeBridge(hub_url, token).serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
