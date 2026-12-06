"""Zero-dependency OS-native credential storage for Agent Signet bearer tokens.

Backends:
  - macOS:   Keychain via `/usr/bin/security` (tokens passed over stdin via `-i` + `-X <hex>`,
             so secrets never appear in process argv).
  - Windows: DPAPI (`CryptProtectData` / `CryptUnprotectData` via stdlib `ctypes.windll.crypt32`),
             storing opaque user-bound encrypted blobs under `~/.agent-signet/tokens/<account>.dpapi`.
  - Linux:   `secret-tool` (libsecret / GNOME Keyring / KWallet) when available on an active D-Bus session.

Also provides `resolve_agent_token()` so bridges, hooks, and plugins can transparently resolve tokens from:
  1. `SIGNET_TOKEN` / `AGENT_HUB_TOKEN` env var
  2. `SIGNET_TOKEN_KEYCHAIN` / `SIGNET_KEYCHAIN_ACCOUNT` env var
  3. `SIGNET_TOKEN_FILE` / `AGENT_HUB_TOKEN_FILE` env var (supporting both `keychain:<account>` URIs and file paths)
  4. Optional fallback to OS credential store `"default"` account
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Mapping

DEFAULT_SERVICE = "agent-signet"
DEFAULT_ACCOUNT = "default"
_SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9._:@/-]{1,128}$")
_SAFE_CRED_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_URI_PREFIXES = ("keychain:", "dpapi:", "keyring:", "systemd:")


def _systemd_credstore_dir() -> Path:
    return Path(os.environ.get("SIGNET_SYSTEMD_CREDSTORE_DIR", "/etc/credstore.encrypted"))


def _normalize_systemd_cred_name(account: str) -> str:
    acct = _validate_ident(account, "account")
    safe = re.sub(r"[^A-Za-z0-9._-]", "-", acct)
    if not _SAFE_CRED_NAME_RE.fullmatch(safe):
        raise TokenStoreError(f"Invalid systemd credential name: {account!r}")
    return safe


def _read_systemd_credential_dir(name: str, env: Mapping[str, str]) -> str | None:
    cred_dir_raw = (env.get("CREDENTIALS_DIRECTORY") or "").strip()
    if not cred_dir_raw:
        return None
    cred_dir = Path(cred_dir_raw)
    if not cred_dir.is_dir():
        return None
    try:
        base = _normalize_systemd_cred_name(name)
    except TokenStoreError:
        return None
    candidates = [base] if base.startswith("signet-") else [base, f"signet-{base}"]
    for cand in candidates:
        p = cred_dir / cand
        if p.is_file():
            try:
                val = p.read_text("utf-8").strip()
                if val:
                    return val
            except Exception:
                continue
    return None


def _systemd_creds_store(account: str, token: str, service: str) -> None:
    cred_name = _normalize_systemd_cred_name(account)
    cred_bin = shutil.which("systemd-creds")
    if not cred_bin:
        raise TokenStoreError("systemd-creds binary not found on PATH")
    if not Path("/var/lib/systemd/credential.secret").exists():
        subprocess.run([cred_bin, "setup"], text=True, capture_output=True, timeout=15)
    store_dir = _systemd_credstore_dir()
    store_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(store_dir, 0o700)
    except Exception:
        pass
    out_path = store_dir / f"{cred_name}.cred"
    proc = subprocess.run(
        [cred_bin, "encrypt", "--with-key=host", f"--name={cred_name}", "-", str(out_path)],
        input=token,
        text=True,
        capture_output=True,
        timeout=15,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise TokenStoreError(f"systemd-creds encrypt failed (exit {proc.returncode}): {err}")
    try:
        os.chmod(out_path, 0o400)
    except Exception:
        pass


def _systemd_creds_load(account: str, service: str, env: Mapping[str, str] | None = None) -> str | None:
    src = env if env is not None else os.environ
    in_mem = _read_systemd_credential_dir(account, src)
    if in_mem:
        return in_mem
    cred_bin = shutil.which("systemd-creds")
    if not cred_bin:
        return None
    try:
        base = _normalize_systemd_cred_name(account)
    except TokenStoreError:
        return None
    store_dir = _systemd_credstore_dir()
    candidates = [base] if base.startswith("signet-") else [base, f"signet-{base}"]
    for cand in candidates:
        cred_path = store_dir / f"{cand}.cred"
        try:
            if not cred_path.is_file():
                continue
        except PermissionError:
            continue
        proc = subprocess.run(
            [cred_bin, "decrypt", f"--name={cand}", str(cred_path), "-"],
            text=True,
            capture_output=True,
            timeout=15,
        )
        if proc.returncode == 0:
            val = proc.stdout.strip()
            if val:
                return val
    return None


def _systemd_creds_delete(account: str, service: str) -> bool:
    try:
        base = _normalize_systemd_cred_name(account)
    except TokenStoreError:
        return False
    store_dir = _systemd_credstore_dir()
    removed = False
    for cand in ([base] if base.startswith("signet-") else [base, f"signet-{base}"]):
        p = store_dir / f"{cand}.cred"
        try:
            if p.is_file():
                p.unlink()
                removed = True
        except PermissionError:
            continue
    return removed


class TokenStoreError(RuntimeError):
    """Raised when an OS credential store operation fails."""


def _validate_ident(value: str, label: str) -> str:
    clean = (value or "").strip()
    if not clean or not _SAFE_IDENT_RE.fullmatch(clean):
        raise TokenStoreError(f"Invalid {label}: must match [A-Za-z0-9._:@/-]{{1,128}}")
    return clean


def detect_backend(platform: str | None = None) -> str:
    """Return the active OS credential store backend identifier."""
    plat = (platform or sys.platform).lower()
    if plat == "darwin":
        return "macos-keychain" if Path("/usr/bin/security").is_file() else "none"
    if plat in ("win32", "cygwin"):
        return "windows-dpapi" if hasattr(ctypes, "windll") else "none"
    if plat.startswith("linux"):
        if shutil.which("secret-tool") and os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
            return "linux-secret-tool"
        if os.environ.get("CREDENTIALS_DIRECTORY"):
            return "linux-systemd-creds"
        if shutil.which("systemd-creds") and (not hasattr(os, "geteuid") or os.geteuid() == 0):
            return "linux-systemd-creds"
        return "none"
    return "none"


# --- macOS Keychain ---


def _macos_store(account: str, token: str, service: str) -> None:
    acct = _validate_ident(account, "account")
    svc = _validate_ident(service, "service")
    hex_secret = token.encode("utf-8").hex()
    cmd = f"add-generic-password -U -s {svc} -a {acct} -X {hex_secret}\n"
    proc = subprocess.run(
        ["/usr/bin/security", "-i"],
        input=cmd,
        text=True,
        capture_output=True,
        timeout=15,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise TokenStoreError(f"macOS Keychain store failed (exit {proc.returncode}): {err}")


def _macos_load(account: str, service: str) -> str | None:
    acct = _validate_ident(account, "account")
    svc = _validate_ident(service, "service")
    proc = subprocess.run(
        ["/usr/bin/security", "find-generic-password", "-s", svc, "-a", acct, "-w"],
        text=True,
        capture_output=True,
        timeout=15,
    )
    if proc.returncode != 0:
        return None
    raw = proc.stdout.strip()
    if not raw:
        return None
    # macOS `security -w` prints raw UTF-8 for printable secrets, or hex if non-ASCII/special bytes were stored
    if re.fullmatch(r"[0-9a-fA-F]+", raw) and len(raw) % 2 == 0:
        try:
            decoded = bytes.fromhex(raw).decode("utf-8")
            if decoded.startswith("signet_") or any(ch in decoded for ch in (" ", "\n", ":", "/")):
                return decoded.strip()
        except Exception:
            pass
    return raw


def _macos_delete(account: str, service: str) -> bool:
    acct = _validate_ident(account, "account")
    svc = _validate_ident(service, "service")
    proc = subprocess.run(
        ["/usr/bin/security", "delete-generic-password", "-s", svc, "-a", acct],
        text=True,
        capture_output=True,
        timeout=15,
    )
    return proc.returncode == 0


# --- Windows DPAPI ---


def _dpapi_blob_path(account: str, service: str, base_dir: Path | None = None) -> Path:
    acct = _validate_ident(account, "account")
    svc = _validate_ident(service, "service")
    root = base_dir or (Path.home() / ".agent-signet" / "tokens")
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", f"{svc}__{acct}")
    digest = hashlib.sha256(f"{svc}:{acct}".encode("utf-8")).hexdigest()[:10]
    return root / f"{safe_name}_{digest}.dpapi"


def _dpapi_protect(plaintext: bytes) -> bytes:
    if not hasattr(ctypes, "windll"):
        raise TokenStoreError("Windows DPAPI is only available on Windows")

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    buf = ctypes.create_string_buffer(plaintext, len(plaintext))
    in_blob = DATA_BLOB(len(plaintext), buf)
    out_blob = DATA_BLOB()
    # CRYPTPROTECT_UI_FORBIDDEN = 0x01
    if not crypt32.CryptProtectData(ctypes.byref(in_blob), "agent-signet", None, None, None, 0x01, ctypes.byref(out_blob)):
        raise TokenStoreError("Windows CryptProtectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(ciphertext: bytes) -> bytes:
    if not hasattr(ctypes, "windll"):
        raise TokenStoreError("Windows DPAPI is only available on Windows")

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    buf = ctypes.create_string_buffer(ciphertext, len(ciphertext))
    in_blob = DATA_BLOB(len(ciphertext), buf)
    out_blob = DATA_BLOB()
    if not crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, None, None, None, 0x01, ctypes.byref(out_blob)):
        raise TokenStoreError("Windows CryptUnprotectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _windows_store(account: str, token: str, service: str, base_dir: Path | None = None) -> None:
    blob = _dpapi_protect(token.encode("utf-8"))
    path = _dpapi_blob_path(account, service, base_dir=base_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(blob)


def _windows_load(account: str, service: str, base_dir: Path | None = None) -> str | None:
    path = _dpapi_blob_path(account, service, base_dir=base_dir)
    if not path.is_file():
        return None
    try:
        return _dpapi_unprotect(path.read_bytes()).decode("utf-8").strip()
    except Exception:
        return None


def _windows_delete(account: str, service: str, base_dir: Path | None = None) -> bool:
    path = _dpapi_blob_path(account, service, base_dir=base_dir)
    if path.is_file():
        path.unlink()
        return True
    return False


# --- Linux libsecret (`secret-tool`) ---


def _linux_store(account: str, token: str, service: str) -> None:
    acct = _validate_ident(account, "account")
    svc = _validate_ident(service, "service")
    proc = subprocess.run(
        ["secret-tool", "store", f"--label=Agent Signet ({acct})", "service", svc, "account", acct],
        input=token,
        text=True,
        capture_output=True,
        timeout=15,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise TokenStoreError(f"Linux secret-tool store failed (exit {proc.returncode}): {err}")


def _linux_load(account: str, service: str) -> str | None:
    acct = _validate_ident(account, "account")
    svc = _validate_ident(service, "service")
    proc = subprocess.run(
        ["secret-tool", "lookup", "service", svc, "account", acct],
        text=True,
        capture_output=True,
        timeout=15,
    )
    if proc.returncode != 0:
        return None
    val = proc.stdout.strip()
    return val or None


def _linux_delete(account: str, service: str) -> bool:
    acct = _validate_ident(account, "account")
    svc = _validate_ident(service, "service")
    proc = subprocess.run(
        ["secret-tool", "clear", "service", svc, "account", acct],
        text=True,
        capture_output=True,
        timeout=15,
    )
    return proc.returncode == 0


# --- Public API ---


def store_token(account: str, token: str, service: str = DEFAULT_SERVICE) -> str:
    """Persist an agent bearer token in the OS credential store. Returns backend name."""
    clean_tok = (token or "").strip()
    if not clean_tok:
        raise TokenStoreError("Cannot store an empty token")
    backend = detect_backend()
    if backend == "macos-keychain":
        _macos_store(account, clean_tok, service)
        return backend
    if backend == "windows-dpapi":
        _windows_store(account, clean_tok, service)
        return backend
    if backend == "linux-secret-tool":
        _linux_store(account, clean_tok, service)
        return backend
    if backend == "linux-systemd-creds":
        _systemd_creds_store(account, clean_tok, service)
        return backend
    raise TokenStoreError(
        f"No OS credential store backend available on {sys.platform}. "
        "Use systemd-creds, libsecret (`secret-tool`), or a mode-0600 SIGNET_TOKEN_FILE."
    )


def load_token(account: str = DEFAULT_ACCOUNT, service: str = DEFAULT_SERVICE) -> str | None:
    """Load an agent bearer token from the OS credential store, or None if unavailable/missing."""
    backend = detect_backend()
    try:
        if backend == "macos-keychain":
            return _macos_load(account, service)
        if backend == "windows-dpapi":
            return _windows_load(account, service)
        if backend == "linux-secret-tool":
            return _linux_load(account, service)
        if backend == "linux-systemd-creds":
            return _systemd_creds_load(account, service)
    except Exception:
        return None
    return None


def delete_token(account: str = DEFAULT_ACCOUNT, service: str = DEFAULT_SERVICE) -> bool:
    """Delete an agent bearer token from the OS credential store."""
    backend = detect_backend()
    if backend == "macos-keychain":
        return _macos_delete(account, service)
    if backend == "windows-dpapi":
        return _windows_delete(account, service)
    if backend == "linux-secret-tool":
        return _linux_delete(account, service)
    if backend == "linux-systemd-creds":
        return _systemd_creds_delete(account, service)
    return False


def parse_keychain_uri(value: str) -> str | None:
    """If `value` is `keychain:<account>` (or `dpapi:`/`keyring:`), return `<account>`, else None."""
    raw = (value or "").strip()
    low = raw.lower()
    for prefix in _URI_PREFIXES:
        if low.startswith(prefix):
            acct = raw[len(prefix) :].strip()
            return acct or DEFAULT_ACCOUNT
    return None


def resolve_agent_token(
    env: Mapping[str, str] | None = None,
    *,
    service: str = DEFAULT_SERVICE,
    allow_default_keychain: bool = False,
) -> str:
    """Resolve the agent bearer token from env, OS credential store, or token file."""
    src = env if env is not None else os.environ

    direct = (src.get("SIGNET_TOKEN") or src.get("AGENT_HUB_TOKEN") or "").strip()
    if direct:
        return direct

    kc_account = (
        src.get("SIGNET_TOKEN_CREDENTIAL")
        or src.get("SIGNET_TOKEN_KEYCHAIN")
        or src.get("SIGNET_KEYCHAIN_ACCOUNT")
        or ""
    ).strip()
    if kc_account:
        in_mem = _read_systemd_credential_dir(kc_account, src)
        if in_mem:
            return in_mem
        tok = load_token(kc_account, service=service)
        if tok:
            return tok

    tok_file = (src.get("SIGNET_TOKEN_FILE") or src.get("AGENT_HUB_TOKEN_FILE") or "").strip()
    if tok_file:
        uri_acct = parse_keychain_uri(tok_file)
        if uri_acct is not None:
            in_mem = _read_systemd_credential_dir(uri_acct, src)
            if in_mem:
                return in_mem
            tok = load_token(uri_acct, service=service)
            if tok:
                return tok
            return ""
        try:
            return Path(tok_file).expanduser().read_text("utf-8").strip()
        except Exception:
            return ""

    if allow_default_keychain:
        tok = load_token(DEFAULT_ACCOUNT, service=service)
        if tok:
            return tok

    return ""
