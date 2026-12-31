"""AP2-style cryptographic Cart Mandates for exact-order human purchase approval."""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import re
import secrets
import threading
import time
from collections import OrderedDict
from typing import Any
from urllib.parse import urlparse

from .crypto import canonical_json

MANDATE_VERSION = "ap2.cart_mandate.v1"
SIGNING_DOMAIN = "agent-signet.purchase.v1"
MANDATE_ID_RE = re.compile(r"^pm_[A-Za-z0-9_-]{8,64}$")
CURRENCY_RE = re.compile(r"^[A-Z]{3}$")
CAPTURE_SHA_RE = re.compile(r"^[0-9a-f]{16,64}$")
VISUAL_DRIFT_CHANNEL_TOLERANCE = 8
VISUAL_DRIFT_MAX_GLOBAL_RATIO = 0.03
VISUAL_DRIFT_MAX_TARGET_RATIO = 0.005
VISUAL_DRIFT_TARGET_HALF_W = 90
VISUAL_DRIFT_TARGET_HALF_H = 60
ALLOWED_ACTION_TOOLS = frozenset(
    {
        "cua_browser",
        "cua_desktop",
        "chrome_input",
        "computer_use",
    }
)


def signing_message(mandate_id: str, mandate_sha256: str) -> bytes:
    """Domain-separated byte string signed by the user's device key (e.g. iOS Secure Enclave)."""
    return f"{SIGNING_DOMAIN}\n{mandate_sha256}\n{mandate_id}".encode("utf-8")


def verification_code(mandate_sha256: str) -> str:
    """Short human-readable code derived from the canonical mandate digest (e.g. A3F9-1C04)."""
    clean = mandate_sha256.upper()
    return f"{clean[:4]}-{clean[4:8]}"


def _extract_click_coordinates(action_args: dict[str, Any]) -> tuple[float, float] | None:
    if not isinstance(action_args, dict):
        return None
    x = action_args.get("x")
    y = action_args.get("y")
    if isinstance(x, (int, float)) and not isinstance(x, bool) and isinstance(y, (int, float)) and not isinstance(y, bool):
        return float(x), float(y)
    coord = action_args.get("coordinate")
    if isinstance(coord, (list, tuple)) and len(coord) == 2:
        cx, cy = coord
        if isinstance(cx, (int, float)) and not isinstance(cx, bool) and isinstance(cy, (int, float)) and not isinstance(cy, bool):
            return float(cx), float(cy)
    return None


def _verify_visual_checkout_match(
    *,
    approved_b64: str,
    live_b64: str,
    grounded_origin: str,
    live_url: str,
    action_args: dict[str, Any],
) -> tuple[bool, str, dict[str, Any]]:
    """Fail-closed visual similarity check when exact capture_sha256 differs due to minor animations."""
    if grounded_origin:
        live_origin = extract_origin(live_url)
        if not live_origin:
            return False, "Live checkout origin is missing or non-HTTP(S); re-approval is required.", {}
        if live_origin != grounded_origin:
            return False, "Live checkout origin changed since approval; re-approval is required.", {}

    try:
        from PIL import Image, ImageChops
    except ImportError:
        return False, "Live checkout screenshot changed since approval; re-approval is required.", {}

    try:
        approved_raw = base64.b64decode(approved_b64, validate=True)
        live_raw = base64.b64decode(live_b64, validate=True)
        with Image.open(io.BytesIO(approved_raw)) as img_a, Image.open(io.BytesIO(live_raw)) as img_b:
            approved_img = img_a.convert("RGB")
            live_img = img_b.convert("RGB")
    except Exception:
        return False, "Live checkout screenshot changed since approval; re-approval is required.", {}

    if approved_img.size != live_img.size:
        return False, "Live checkout viewport size changed since approval; re-approval is required.", {}

    w, h = approved_img.size
    total_pixels = w * h
    if total_pixels <= 0:
        return False, "Live checkout screenshot changed since approval; re-approval is required.", {}

    diff = ImageChops.difference(approved_img, live_img)
    r_ch, g_ch, b_ch = diff.split()
    max_diff = ImageChops.lighter(ImageChops.lighter(r_ch, g_ch), b_ch)
    mask = max_diff.point(lambda v: 255 if v > VISUAL_DRIFT_CHANNEL_TOLERANCE else 0)
    changed_pixels = int(mask.histogram()[255])
    global_ratio = changed_pixels / total_pixels

    metrics: dict[str, Any] = {
        "global_drift_ratio": round(global_ratio, 6),
        "changed_pixels": changed_pixels,
        "total_pixels": total_pixels,
    }
    if global_ratio > VISUAL_DRIFT_MAX_GLOBAL_RATIO:
        return (
            False,
            f"Live checkout screenshot changed since approval ({global_ratio * 100:.2f}% pixels drifted); re-approval is required.",
            metrics,
        )

    coords = _extract_click_coordinates(action_args)
    if coords is not None:
        cx, cy = coords
        x1 = max(0, int(round(cx)) - VISUAL_DRIFT_TARGET_HALF_W)
        y1 = max(0, int(round(cy)) - VISUAL_DRIFT_TARGET_HALF_H)
        x2 = min(w, int(round(cx)) + VISUAL_DRIFT_TARGET_HALF_W)
        y2 = min(h, int(round(cy)) + VISUAL_DRIFT_TARGET_HALF_H)
        if x2 > x1 and y2 > y1:
            target_area = (x2 - x1) * (y2 - y1)
            target_changed = int(mask.crop((x1, y1, x2, y2)).histogram()[255])
            target_ratio = target_changed / target_area
            metrics["target_drift_ratio"] = round(target_ratio, 6)
            if target_ratio > VISUAL_DRIFT_MAX_TARGET_RATIO:
                return (
                    False,
                    "Signed checkout button region changed since approval; re-approval is required.",
                    metrics,
                )

    return True, "Visual checkout match verified.", metrics


def extract_origin(url: str) -> str:
    """Extract scheme://host[:port] from an HTTP(S) URL, or empty string if unavailable."""
    raw = (url or "").strip()
    if not raw:
        return ""
    parsed = urlparse(raw)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return ""
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def _clean_text(value: Any, *, field: str, max_len: int, required: bool = False) -> str:
    if value is None:
        if required:
            raise ValueError(f"Missing required field '{field}'")
        return ""
    if not isinstance(value, str):
        raise ValueError(f"Field '{field}' must be a string")
    text = value.strip()
    if required and not text:
        raise ValueError(f"Field '{field}' cannot be empty")
    if len(text) > max_len:
        raise ValueError(f"Field '{field}' exceeds {max_len} characters")
    return text


_ACTION_TOOL_PREFIX_RE = re.compile(
    r"^mcp_(?:riptide[_-]hermes[_-]browser|cua[_-]driver|cua)(?:[_-][0-9a-f]{8,16})?_(.+)$",
    re.IGNORECASE,
)


def _normalize_action_tool(tool_name: str) -> str:
    clean = _clean_text(tool_name, field="action_tool", max_len=128, required=True)
    base = clean.split("__")[-1]
    m = _ACTION_TOOL_PREFIX_RE.match(base)
    if m is not None:
        base = m.group(1)
    if base not in ALLOWED_ACTION_TOOLS:
        raise ValueError(f"Unsupported checkout action tool '{clean}'")
    return base


def _clean_action_args(raw_args: Any) -> dict[str, Any]:
    if not isinstance(raw_args, dict) or not raw_args:
        raise ValueError("Field 'action_args' must be a non-empty object")
    cleaned = {k: v for k, v in raw_args.items() if k != "toolSummary"}
    if not cleaned:
        raise ValueError("Field 'action_args' cannot be empty")
    # Ensure JSON-serializable deterministic payload
    canonical_json(cleaned)
    return cleaned


def _normalize_items(raw_items: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_items, list) or not (1 <= len(raw_items) <= 20):
        raise ValueError("Field 'items' must be a list of 1 to 20 line items")
    items: list[dict[str, Any]] = []
    for idx, entry in enumerate(raw_items):
        if not isinstance(entry, dict):
            raise ValueError(f"Item {idx} must be an object")
        title = _clean_text(entry.get("title"), field=f"items[{idx}].title", max_len=200, required=True)
        qty = entry.get("quantity", 1)
        if type(qty) is not int or not (1 <= qty <= 999):
            raise ValueError(f"items[{idx}].quantity must be an integer between 1 and 999")
        item: dict[str, Any] = {"title": title, "quantity": qty}
        unit_price = _clean_text(entry.get("unit_price"), field=f"items[{idx}].unit_price", max_len=40)
        if unit_price:
            item["unit_price"] = unit_price
        variant = _clean_text(entry.get("variant"), field=f"items[{idx}].variant", max_len=120)
        if variant:
            item["variant"] = variant
        items.append(item)
    return items


def build_cart_mandate(
    *,
    agent_id: str,
    merchant: str,
    items: list[dict[str, Any]],
    total_minor: int,
    currency: str,
    total_display: str,
    capture_sha256: str,
    action_tool: str,
    action_args: dict[str, Any],
    grounded_url: str = "",
    shipping_address: str = "",
    payment_method: str = "",
    ttl_seconds: int = 90,
    review_ttl_seconds: int | None = None,
    await_ttl_seconds: int = 1800,
) -> tuple[dict[str, Any], str]:
    """Validate and construct a canonical AP2-style Cart Mandate plus its SHA-256 digest."""
    clean_merchant = _clean_text(merchant, field="merchant", max_len=120, required=True)
    clean_items = _normalize_items(items)
    if type(total_minor) is not int or not (1 <= total_minor <= 100_000_000):
        raise ValueError("Field 'total_minor' must be a positive integer in minor currency units")
    clean_currency = _clean_text(currency, field="currency", max_len=3, required=True).upper()
    if not CURRENCY_RE.fullmatch(clean_currency):
        raise ValueError("Field 'currency' must be a 3-letter ISO 4217 code (e.g. GBP, USD, EUR)")
    clean_total_display = _clean_text(total_display, field="total_display", max_len=40, required=True)
    clean_capture = _clean_text(capture_sha256, field="capture_sha256", max_len=64, required=True).lower()
    if not CAPTURE_SHA_RE.fullmatch(clean_capture):
        raise ValueError("Field 'capture_sha256' must be a valid trusted capture digest")
    clean_tool = _normalize_action_tool(action_tool)
    clean_args = _clean_action_args(action_args)
    clean_shipping = _clean_text(shipping_address, field="shipping_address", max_len=240)
    clean_payment = _clean_text(payment_method, field="payment_method", max_len=120)
    clean_url = _clean_text(grounded_url, field="grounded_url", max_len=1024)
    clean_origin = extract_origin(clean_url)

    try:
        review_ttl = int(review_ttl_seconds if review_ttl_seconds is not None else ttl_seconds)
    except (TypeError, ValueError):
        review_ttl = 90
    review_ttl = max(30, min(300, review_ttl))

    try:
        await_ttl = int(await_ttl_seconds)
    except (TypeError, ValueError):
        await_ttl = 1800
    await_ttl = max(review_ttl, min(3600, await_ttl))

    now = int(time.time())
    mandate_id = "pm_" + secrets.token_urlsafe(16)
    mandate: dict[str, Any] = {
        "version": MANDATE_VERSION,
        "mandate_id": mandate_id,
        "agent_id": agent_id,
        "merchant": clean_merchant,
        "grounded_url": clean_url,
        "grounded_origin": clean_origin,
        "items": clean_items,
        "total_minor": total_minor,
        "currency": clean_currency,
        "total_display": clean_total_display,
        "shipping_address": clean_shipping,
        "payment_method": clean_payment,
        "capture_sha256": clean_capture,
        "action": {
            "tool_name": clean_tool,
            "tool_args": clean_args,
        },
        "nonce": secrets.token_hex(16),
        "created_at": now,
        "review_ttl_seconds": review_ttl,
        "expires_at": now + await_ttl,
    }
    digest = hashlib.sha256(canonical_json(mandate).encode("utf-8")).hexdigest()
    return mandate, digest


# Standard ASN.1 DER SubjectPublicKeyInfo header for uncompressed NIST P-256 (secp256r1 / prime256v1)
# SEQUENCE (89) { SEQUENCE (19) { OID 1.2.840.10045.2.1, OID 1.2.840.10045.3.1.7 }, BIT STRING (66, 0 unused) }
_P256_SPKI_DER_PREFIX = bytes.fromhex(
    "3059301306072a8648ce3d020106082a8648ce3d030107034200"
)


def _encode_der_int(val: int) -> bytes:
    if val <= 0:
        raise ValueError("ECDSA signature integer must be positive")
    raw = val.to_bytes((val.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return bytes([0x02, len(raw)]) + raw


def _encode_der_ecdsa_sig(r: int, s: int) -> bytes:
    body = _encode_der_int(r) + _encode_der_int(s)
    return bytes([0x30, len(body)]) + body


def _extract_p256_x963_point(raw_pub: bytes) -> bytes:
    if len(raw_pub) == 65 and raw_pub[0] == 0x04:
        return raw_pub
    if len(raw_pub) == len(_P256_SPKI_DER_PREFIX) + 65 and raw_pub.startswith(_P256_SPKI_DER_PREFIX):
        point = raw_pub[len(_P256_SPKI_DER_PREFIX) :]
        if point[0] == 0x04:
            return point
    raise ValueError("Public key must be an uncompressed ECDSA P-256 (SECP256R1) X9.63 or SPKI DER key")


def verify_p256_signature(message: bytes, signature_b64: str, public_key_b64: str) -> str:
    """
    Verify an ECDSA P-256 SHA-256 signature over `message` (zero-dependency pure-Python fallback).

    Accepts:
      - Public key: raw 65-byte uncompressed X9.63 point (iOS SecKey/CryptoKit native) OR X.509 SPKI DER.
      - Signature: ASN.1 DER (iOS SecKeyCreateSignature X962SHA256) OR raw 64-byte IEEE P1363 (r || s).

    Returns SHA-256 hex fingerprint of the decoded public key bytes.
    """
    from .touchid import _parse_pubkey_point, verify_p256_ecdsa_sha256

    if not isinstance(signature_b64, str) or not signature_b64.strip():
        raise ValueError("Missing signature_b64")
    if not isinstance(public_key_b64, str) or not public_key_b64.strip():
        raise ValueError("Missing public_key_b64")

    try:
        raw_sig = base64.b64decode(signature_b64.strip(), validate=True)
        raw_pub = base64.b64decode(public_key_b64.strip(), validate=True)
    except Exception as exc:
        raise ValueError(f"Invalid base64 encoding: {exc}") from exc

    x963_pub = _extract_p256_x963_point(raw_pub)
    pubkey_hex = x963_pub.hex()
    if _parse_pubkey_point(pubkey_hex) is None:
        raise ValueError("Invalid X9.63 P-256 public key point")

    if len(raw_sig) == 64:
        r = int.from_bytes(raw_sig[:32], "big")
        s = int.from_bytes(raw_sig[32:], "big")
        der_sig = _encode_der_ecdsa_sig(r, s)
    else:
        der_sig = raw_sig

    if not verify_p256_ecdsa_sha256(pubkey_hex, message, der_sig.hex()):
        raise ValueError("Purchase approval signature verification failed")

    return hashlib.sha256(raw_pub).hexdigest()


class PurchaseScreenshotStore:
    """Short-lived in-memory cache of trusted checkout screenshots attached to pending mandates."""

    def __init__(self, max_items: int = 32, ttl_seconds: float = 3600.0) -> None:
        self._max_items = max_items
        self._ttl = ttl_seconds
        self._lock = threading.Lock()
        self._items: OrderedDict[str, tuple[float, dict[str, str]]] = OrderedDict()

    def _prune_locked(self, now: float) -> None:
        dead = [k for k, (exp, _) in self._items.items() if exp <= now]
        for k in dead:
            self._items.pop(k, None)

    def put(self, mandate_id: str, screenshot_b64: str, screenshot_mime: str) -> None:
        if not screenshot_b64:
            return
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            self._items[mandate_id] = (
                now + self._ttl,
                {"screenshot_b64": screenshot_b64, "screenshot_mime": screenshot_mime or "image/png"},
            )
            self._items.move_to_end(mandate_id)
            while len(self._items) > self._max_items:
                self._items.popitem(last=False)

    def get(self, mandate_id: str) -> dict[str, str] | None:
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            entry = self._items.get(mandate_id)
            if entry is None:
                return None
            exp, data = entry
            if exp <= now:
                self._items.pop(mandate_id, None)
                return None
            self._items.move_to_end(mandate_id)
            return dict(data)

    def delete(self, mandate_id: str) -> None:
        with self._lock:
            self._items.pop(mandate_id, None)


class PurchaseMandateManager:
    """Coordinates exact-order Cart Mandates between trusted browser captures, user approvals, and single-use leases."""

    def __init__(self, store: Any, leases: Any) -> None:
        self._store = store
        self._leases = leases
        self._screenshots = PurchaseScreenshotStore()

    def create(
        self,
        *,
        agent_id: str,
        merchant: str,
        items: list[dict[str, Any]],
        total_minor: int,
        currency: str,
        total_display: str,
        capture_sha256: str,
        action_tool: str,
        action_args: dict[str, Any],
        observation: Any,
        shipping_address: str = "",
        payment_method: str = "",
        ttl_seconds: int = 90,
        review_ttl_seconds: int | None = None,
        await_ttl_seconds: int = 1800,
    ) -> dict[str, Any]:
        if observation is None or not getattr(observation, "screenshot_sha256", ""):
            raise ValueError("No trusted browser checkout screenshot cached for this capture_sha256")
        if not hmac.compare_digest(str(observation.screenshot_sha256).lower(), str(capture_sha256).strip().lower()):
            raise ValueError("capture_sha256 does not match the trusted browser observation")

        mandate, digest = build_cart_mandate(
            agent_id=agent_id,
            merchant=merchant,
            items=items,
            total_minor=total_minor,
            currency=currency,
            total_display=total_display,
            capture_sha256=observation.screenshot_sha256,
            action_tool=action_tool,
            action_args=action_args,
            grounded_url=str(getattr(observation, "url", "") or ""),
            shipping_address=shipping_address,
            payment_method=payment_method,
            ttl_seconds=ttl_seconds,
            review_ttl_seconds=review_ttl_seconds,
            await_ttl_seconds=await_ttl_seconds,
        )
        record = self._store.create_purchase_mandate(mandate, digest)
        self._screenshots.put(
            mandate["mandate_id"],
            str(getattr(observation, "screenshot_b64", "") or ""),
            str(getattr(observation, "screenshot_mime", "") or "image/png"),
        )
        self._store.record_audit(
            agent_id,
            "purchase_mandate_created",
            f"purchase:{mandate['merchant']}",
            "escalate",
            f"Created Cart Mandate {mandate['mandate_id']} ({verification_code(digest)}) for {mandate['total_display']}",
            "purchase_mandate",
            0,
            {"mandate_id": mandate["mandate_id"], "mandate_sha256": digest, "total": mandate["total_display"]},
        )
        return self._format_public(record, include_screenshot=False)

    def get(
        self,
        mandate_id: str,
        *,
        include_screenshot: bool = False,
        mark_viewed: bool = False,
    ) -> dict[str, Any] | None:
        if not MANDATE_ID_RE.fullmatch(mandate_id or ""):
            return None
        record = self._store.get_purchase_mandate(mandate_id)
        if record is None:
            return None
        if record["status"] == "pending" and time.time() > float(record["expires_at"]):
            record = self._store.expire_purchase_mandate(mandate_id) or record
        elif mark_viewed and record["status"] == "pending" and record.get("viewed_at") is None:
            record = self._store.mark_purchase_mandate_viewed(mandate_id) or record
        return self._format_public(record, include_screenshot=include_screenshot)

    def approve(
        self,
        mandate_id: str,
        *,
        mandate_sha256: str,
        device_id: str = "",
        auth_method: str = "face_id_secure_enclave",
        signature_b64: str = "",
        public_key_b64: str = "",
        note: str = "",
    ) -> dict[str, Any]:
        if not MANDATE_ID_RE.fullmatch(mandate_id or ""):
            raise ValueError("Invalid mandate_id")
        record = self._store.get_purchase_mandate(mandate_id)
        if record is None:
            raise LookupError("Purchase mandate not found")
        if record["status"] != "pending":
            raise ValueError(f"Purchase mandate is already {record['status']}")
        if time.time() > float(record["expires_at"]):
            self._store.expire_purchase_mandate(mandate_id)
            raise ValueError("Purchase mandate has expired")
        if not hmac.compare_digest(str(mandate_sha256 or "").strip().lower(), str(record["mandate_sha256"]).lower()):
            raise ValueError("mandate_sha256 mismatch — approval does not match this exact order")

        clean_auth = _clean_text(auth_method, field="auth_method", max_len=64, required=True)
        clean_device = _clean_text(device_id, field="device_id", max_len=128)
        approver_key_sha256 = ""

        requires_crypto = clean_auth != "web_admin" or bool(signature_b64 or public_key_b64)
        if requires_crypto:
            msg = signing_message(mandate_id, record["mandate_sha256"])
            approver_key_sha256 = verify_p256_signature(msg, signature_b64, public_key_b64)

        updated = self._store.resolve_purchase_mandate(
            mandate_id,
            status="approved",
            auth_method=clean_auth,
            device_id=clean_device,
            approver_key_sha256=approver_key_sha256,
            signature_b64=signature_b64.strip(),
            public_key_b64=public_key_b64.strip(),
            note=note[:240],
            execution_ttl_seconds=120.0,
        )
        if updated is None:
            raise ValueError("Purchase mandate is no longer pending")

        # Mint a single-use browser lease bound strictly to the exact approved action & checkout capture.
        action_tool = updated["action_tool"]
        action_args = updated["action_args"]
        capture_sha256 = updated["capture_sha256"]
        lease_ttl = max(30.0, min(120.0, float(updated["expires_at"]) - time.time()))
        self._leases.mint(
            updated["agent_id"],
            f"browser:{action_tool}",
            {"tool_args": action_args, "capture_sha256": capture_sha256},
            "human_approved_purchase",
            f"User approved Cart Mandate {mandate_id} ({verification_code(updated['mandate_sha256'])})",
            ttl_seconds=lease_ttl,
        )
        self._store.record_audit(
            updated["agent_id"],
            "purchase_mandate_approved",
            f"purchase:{updated['mandate']['merchant']}",
            "allow",
            f"Approved {updated['mandate']['total_display']} via {clean_auth} (key={approver_key_sha256[:12] or 'admin'})",
            "human_approved_purchase",
            0,
            {
                "mandate_id": mandate_id,
                "mandate_sha256": updated["mandate_sha256"],
                "device_id": clean_device,
                "approver_key_sha256": approver_key_sha256,
            },
        )
        return self._format_public(updated, include_screenshot=False)

    def decline(self, mandate_id: str, *, note: str = "") -> dict[str, Any]:
        if not MANDATE_ID_RE.fullmatch(mandate_id or ""):
            raise ValueError("Invalid mandate_id")
        record = self._store.get_purchase_mandate(mandate_id)
        if record is None:
            raise LookupError("Purchase mandate not found")
        if record["status"] != "pending":
            raise ValueError(f"Purchase mandate is already {record['status']}")
        updated = self._store.resolve_purchase_mandate(
            mandate_id,
            status="declined",
            note=(note or "Declined by user")[:240],
        )
        if updated is None:
            raise ValueError("Purchase mandate is no longer pending")
        self._screenshots.delete(mandate_id)
        self._store.record_audit(
            updated["agent_id"],
            "purchase_mandate_declined",
            f"purchase:{updated['mandate']['merchant']}",
            "deny",
            f"Declined Cart Mandate {mandate_id}",
            "human_declined_purchase",
            0,
            {"mandate_id": mandate_id, "mandate_sha256": updated["mandate_sha256"]},
        )
        return self._format_public(updated, include_screenshot=False)

    def consume(
        self,
        mandate_id: str,
        *,
        agent_id: str,
        capture_sha256: str,
        action_tool: str = "",
        action_args: dict[str, Any] | None = None,
        live_observation: Any = None,
    ) -> tuple[bool, str, dict[str, Any] | None]:
        if not MANDATE_ID_RE.fullmatch(mandate_id or ""):
            return False, "Invalid mandate_id.", None
        record = self._store.get_purchase_mandate(mandate_id)
        if record is None:
            return False, "Purchase mandate not found.", None
        if record["agent_id"] != agent_id:
            return False, "Purchase mandate belongs to a different agent.", None
        if record["status"] != "approved":
            return False, f"Purchase mandate is '{record['status']}', not approved.", None
        if time.time() > float(record["expires_at"]):
            return False, "Approved purchase mandate has expired.", None

        grounded_origin = str(record["mandate"].get("grounded_origin") or "")
        if grounded_origin and live_observation is not None:
            live_url = str(getattr(live_observation, "url", "") or "")
            live_origin = extract_origin(live_url)
            if not live_origin:
                return False, "Live checkout origin is missing or non-HTTP(S); re-approval is required.", None
            if live_origin != grounded_origin:
                return False, "Live checkout origin changed since approval; re-approval is required.", None

        match_mode = "exact"
        visual_metrics: dict[str, Any] = {}
        clean_live_sha = str(capture_sha256 or "").strip().lower()
        if not hmac.compare_digest(str(record["capture_sha256"]).lower(), clean_live_sha):
            approved_shot = self._screenshots.get(mandate_id)
            live_obs_sha = str(getattr(live_observation, "screenshot_sha256", "") or "").strip().lower()
            live_obs_b64 = str(getattr(live_observation, "screenshot_b64", "") or "")
            if (
                approved_shot is None
                or not approved_shot.get("screenshot_b64")
                or live_observation is None
                or not live_obs_b64
                or not clean_live_sha
                or not hmac.compare_digest(live_obs_sha, clean_live_sha)
            ):
                return False, "Live checkout screenshot changed since approval; re-approval is required.", None
            vis_ok, vis_reason, visual_metrics = _verify_visual_checkout_match(
                approved_b64=str(approved_shot["screenshot_b64"]),
                live_b64=live_obs_b64,
                grounded_origin=str(record["mandate"].get("grounded_origin") or ""),
                live_url=str(getattr(live_observation, "url", "") or ""),
                action_args=record["action_args"],
            )
            if not vis_ok:
                return False, vis_reason, None
            match_mode = "visual_near_match"

        if action_tool or action_args:
            try:
                norm_tool = _normalize_action_tool(action_tool)
                clean_args = _clean_action_args(action_args)
            except ValueError as exc:
                return False, str(exc), None

            if norm_tool != record["action_tool"] or canonical_json(clean_args) != canonical_json(record["action_args"]):
                return False, "Checkout action no longer matches the approved Cart Mandate.", None
        else:
            norm_tool = record["action_tool"]
            clean_args = record["action_args"]

        consumed = self._store.consume_purchase_mandate(mandate_id)
        if consumed is None:
            return False, "Purchase mandate was already consumed.", None

        # Also consume the paired browser lease so it cannot be replayed separately.
        self._leases.consume(
            agent_id,
            f"browser:{norm_tool}",
            {"tool_args": clean_args, "capture_sha256": record["capture_sha256"]},
        )
        self._screenshots.delete(mandate_id)
        audit_meta: dict[str, Any] = {
            "mandate_id": mandate_id,
            "mandate_sha256": consumed["mandate_sha256"],
            "match_mode": match_mode,
        }
        if visual_metrics:
            audit_meta["visual_drift"] = visual_metrics
        self._store.record_audit(
            agent_id,
            "purchase_mandate_consumed",
            f"purchase:{consumed['mandate']['merchant']}",
            "allow",
            f"Consumed approved Cart Mandate {mandate_id} ({verification_code(consumed['mandate_sha256'])})",
            "human_approved_purchase",
            0,
            audit_meta,
        )
        return True, "Approved purchase mandate verified and consumed.", self._format_public(consumed, include_screenshot=False)

    def _format_public(self, record: dict[str, Any], *, include_screenshot: bool) -> dict[str, Any]:
        mandate = record["mandate"]
        out: dict[str, Any] = {
            "mandate_id": record["id"],
            "mandate_sha256": record["mandate_sha256"],
            "verification_code": verification_code(record["mandate_sha256"]),
            "status": record["status"],
            "agent_id": record["agent_id"],
            "merchant": mandate["merchant"],
            "grounded_url": mandate["grounded_url"],
            "grounded_origin": mandate["grounded_origin"],
            "items": mandate["items"],
            "total_minor": mandate["total_minor"],
            "currency": mandate["currency"],
            "total_display": mandate["total_display"],
            "shipping_address": mandate["shipping_address"],
            "payment_method": mandate["payment_method"],
            "capture_sha256": mandate["capture_sha256"],
            "action": mandate["action"],
            "created_at": record["created_at"],
            "viewed_at": record.get("viewed_at"),
            "review_ttl_seconds": record.get("review_ttl_seconds", 90),
            "expires_at": record["expires_at"],
            "resolved_at": record["resolved_at"],
            "consumed_at": record["consumed_at"],
            "auth_method": record["auth_method"],
            "device_id": record["device_id"],
            "approver_key_sha256": record["approver_key_sha256"],
            "resolution_note": record["resolution_note"],
            "mandate": mandate,
        }
        if include_screenshot:
            shot = self._screenshots.get(record["id"])
            if shot:
                out["screenshot_b64"] = shot["screenshot_b64"]
                out["screenshot_mime"] = shot["screenshot_mime"]
        return out
