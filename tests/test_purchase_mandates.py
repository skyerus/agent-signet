"""End-to-end tests for AP2-style Purchase Cart Mandates and P-256 cryptographic approval."""

from __future__ import annotations

import base64
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

try:
    from PIL import Image, ImageDraw

    _HAS_PIL = True
except ImportError:
    Image = ImageDraw = None  # type: ignore[assignment]
    _HAS_PIL = False

_HAS_OPENSSL = shutil.which("openssl") is not None

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from agent_signet import touchid as signet_touchid
from agent_signet.alignment import JudgeConfig
from agent_signet.purchases import signing_message, verify_p256_signature
from agent_signet.server import SignetContext, create_server


def _openssl_p256_keypair(tmpdir: Path, name: str = "buyer") -> tuple[Path, bytes, bytes]:
    """Generate a NIST P-256 keypair via openssl CLI -> (priv_pem_path, x963_65_bytes, spki_der_bytes)."""
    priv = tmpdir / f"{name}_priv.pem"
    pub_der = tmpdir / f"{name}_pub.der"
    subprocess.run(
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["openssl", "pkey", "-in", str(priv), "-pubout", "-outform", "DER", "-out", str(pub_der)],
        check=True,
        capture_output=True,
    )
    spki = pub_der.read_bytes()
    idx = spki.rfind(b"\x03\x42\x00\x04")
    assert idx != -1
    x963 = spki[idx + 3 : idx + 3 + 65]
    assert len(x963) == 65 and x963[0] == 0x04
    return priv, x963, spki


def _openssl_sign_der(priv_pem: Path, message: bytes) -> bytes:
    return subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", str(priv_pem)],
        input=message,
        check=True,
        capture_output=True,
    ).stdout


def _der_to_p1363(der_sig: bytes) -> bytes:
    parsed = signet_touchid._parse_der_ecdsa_sig(der_sig)
    assert parsed is not None
    r, s = parsed
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _http_json(url: str, token: str, payload: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
        method="POST" if payload is not None else "GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except Exception:
            return exc.code, {"raw": raw}


class TestPurchaseMandates(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        os.environ["SIGNET_QUIET"] = "1"
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.ctx = SignetContext(
            data_dir=Path(cls.tmpdir.name),
            judge_config=JudgeConfig(provider="mock"),
            lease_ttl_seconds=30.0,
        )
        cls.server = create_server("127.0.0.1", 0, cls.ctx)
        cls.port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        cls.thread.start()

        _, created = _http_json(
            f"{cls.base}/admin/api/agents",
            cls.ctx.admin_token,
            {"id": "shopper", "name": "Shopper Agent", "grants": []},
        )
        cls.agent_token = created["token"]

        _, other = _http_json(
            f"{cls.base}/admin/api/agents",
            cls.ctx.admin_token,
            {"id": "other-agent", "name": "Other Agent", "grants": []},
        )
        cls.other_token = other["token"]

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.ctx.close()
        cls.tmpdir.cleanup()

    def _observe_checkout(self, url: str = "https://www.amazon.co.uk/gp/buy/spc/handlers/display.html") -> str:
        png_bytes = b"\x89PNG\r\n\x1a\nfake-checkout-screenshot-" + os.urandom(8)
        status, resp = _http_json(
            f"{self.base}/v1/browser/observe",
            self.agent_token,
            {
                "scope_key": "/root/.hermes",
                "page_id": "tab:1",
                "url": url,
                "title": "Place your order - Amazon UK",
                "screenshot_b64": base64.b64encode(png_bytes).decode("ascii"),
                "screenshot_mime": "image/png",
                "width": 1280,
                "height": 800,
            },
        )
        self.assertEqual(status, 200, resp)
        return resp["capture_sha256"]

    def _create_mandate(self, capture_sha256: str, **overrides) -> tuple[int, dict]:
        payload = {
            "scope_key": "/root/.hermes",
            "merchant": "Amazon UK",
            "items": [{"title": "AeroPress Coffee Maker", "quantity": 1, "unit_price": "£34.99"}],
            "total_minor": 3499,
            "currency": "GBP",
            "total_display": "£34.99",
            "shipping_address": "10 Downing Street, London",
            "payment_method": "Visa •••• 4242",
            "capture_sha256": capture_sha256,
            "action_tool": "cua_browser",
            "action_args": {"action": "click", "ref": "btn-place-order", "toolSummary": "Place order"},
            **overrides,
        }
        return _http_json(f"{self.base}/v1/purchases/mandates", self.agent_token, payload)

    def test_rejects_unobserved_capture_sha(self) -> None:
        status, resp = self._create_mandate("0" * 32)
        self.assertEqual(status, 400)
        self.assertIn("capture_sha256", resp["error"])

    @unittest.skipUnless(_HAS_OPENSSL, "openssl CLI required to generate P-256 test signatures")
    def test_full_x963_der_secure_enclave_flow_and_fail_closed_consume(self) -> None:
        capture_sha = self._observe_checkout()
        status, resp = self._create_mandate(capture_sha)
        self.assertEqual(status, 200, resp)
        mandate = resp["mandate"]
        mandate_id = mandate["mandate_id"]
        mandate_sha = mandate["mandate_sha256"]
        self.assertEqual(mandate["grounded_origin"], "https://www.amazon.co.uk")
        self.assertEqual(mandate["status"], "pending")
        self.assertEqual(mandate["action"]["tool_name"], "cua_browser")
        self.assertNotIn("toolSummary", mandate["action"]["tool_args"])

        # Admin read returns trusted screenshot
        st_read, read_resp = _http_json(
            f"{self.base}/admin/api/purchases/mandates/{mandate_id}?include_screenshot=1",
            self.ctx.admin_token,
        )
        self.assertEqual(st_read, 200, read_resp)
        self.assertTrue(read_resp["mandate"]["screenshot_b64"])
        self.assertEqual(read_resp["mandate"]["screenshot_mime"], "image/png")

        # Cannot consume before approval
        st_pre, pre_resp = _http_json(
            f"{self.base}/v1/purchases/mandates/{mandate_id}/consume",
            self.agent_token,
            {
                "capture_sha256": capture_sha,
                "action_tool": "cua_browser",
                "action_args": {"action": "click", "ref": "btn-place-order"},
            },
        )
        self.assertEqual(st_pre, 200)
        self.assertFalse(pre_resp["ok"])

        # Sign using iOS Secure Enclave format: raw 65-byte X9.63 public key + ASN.1 DER ECDSA signature
        priv, pub_x963, _ = _openssl_p256_keypair(Path(self.tmpdir.name), f"se_{mandate_id[:8]}")
        self.assertEqual(len(pub_x963), 65)
        msg = signing_message(mandate_id, mandate_sha)
        der_sig = _openssl_sign_der(priv, msg)

        # Forged signature fails
        bad_sig = bytearray(der_sig)
        bad_sig[-1] ^= 0xFF
        st_bad, _ = _http_json(
            f"{self.base}/admin/api/purchases/mandates/{mandate_id}/approve",
            self.ctx.admin_token,
            {
                "mandate_sha256": mandate_sha,
                "device_id": "iphone-test",
                "auth_method": "face_id_secure_enclave",
                "signature_b64": base64.b64encode(bytes(bad_sig)).decode("ascii"),
                "public_key_b64": base64.b64encode(pub_x963).decode("ascii"),
            },
        )
        self.assertEqual(st_bad, 400)

        # Wrong mandate digest fails
        st_wrong_hash, _ = _http_json(
            f"{self.base}/admin/api/purchases/mandates/{mandate_id}/approve",
            self.ctx.admin_token,
            {
                "mandate_sha256": "f" * 64,
                "device_id": "iphone-test",
                "auth_method": "face_id_secure_enclave",
                "signature_b64": base64.b64encode(der_sig).decode("ascii"),
                "public_key_b64": base64.b64encode(pub_x963).decode("ascii"),
            },
        )
        self.assertEqual(st_wrong_hash, 400)

        # Valid approval succeeds
        st_ok, ok_resp = _http_json(
            f"{self.base}/admin/api/purchases/mandates/{mandate_id}/approve",
            self.ctx.admin_token,
            {
                "mandate_sha256": mandate_sha,
                "device_id": "iphone-test",
                "auth_method": "face_id_secure_enclave",
                "signature_b64": base64.b64encode(der_sig).decode("ascii"),
                "public_key_b64": base64.b64encode(pub_x963).decode("ascii"),
            },
        )
        self.assertEqual(st_ok, 200, ok_resp)
        self.assertEqual(ok_resp["mandate"]["status"], "approved")
        self.assertTrue(ok_resp["mandate"]["approver_key_sha256"])

        # Other agent cannot consume it
        _, other_consume = _http_json(
            f"{self.base}/v1/purchases/mandates/{mandate_id}/consume",
            self.other_token,
            {
                "capture_sha256": capture_sha,
                "action_tool": "cua_browser",
                "action_args": {"action": "click", "ref": "btn-place-order"},
            },
        )
        self.assertFalse(other_consume["ok"])

        # Drifted screenshot fails closed
        _, drift_consume = _http_json(
            f"{self.base}/v1/purchases/mandates/{mandate_id}/consume",
            self.agent_token,
            {
                "capture_sha256": "a" * 32,
                "action_tool": "cua_browser",
                "action_args": {"action": "click", "ref": "btn-place-order"},
            },
        )
        self.assertFalse(drift_consume["ok"])

        # Drifted click target fails closed
        _, arg_drift = _http_json(
            f"{self.base}/v1/purchases/mandates/{mandate_id}/consume",
            self.agent_token,
            {
                "capture_sha256": capture_sha,
                "action_tool": "cua_browser",
                "action_args": {"action": "click", "ref": "btn-different"},
            },
        )
        self.assertFalse(arg_drift["ok"])

        # Exact match consumes cleanly once
        _, consume_ok = _http_json(
            f"{self.base}/v1/purchases/mandates/{mandate_id}/consume",
            self.agent_token,
            {
                "capture_sha256": capture_sha,
                "action_tool": "cua_browser",
                "action_args": {"action": "click", "ref": "btn-place-order"},
            },
        )
        self.assertTrue(consume_ok["ok"], consume_ok)
        self.assertEqual(consume_ok["mandate"]["status"], "consumed")

        # Replay consumption fails closed
        _, replay = _http_json(
            f"{self.base}/v1/purchases/mandates/{mandate_id}/consume",
            self.agent_token,
            {
                "capture_sha256": capture_sha,
                "action_tool": "cua_browser",
                "action_args": {"action": "click", "ref": "btn-place-order"},
            },
        )
        self.assertFalse(replay["ok"])

    @unittest.skipUnless(_HAS_OPENSSL, "openssl CLI required to generate P-256 test signatures")
    def test_spki_and_raw_p1363_signature_verification(self) -> None:
        priv, pub_x963, pub_spki = _openssl_p256_keypair(Path(self.tmpdir.name), "spki_p1363")
        msg = signing_message("pm_test12345678", "ab" * 32)
        der_sig = _openssl_sign_der(priv, msg)
        raw_sig = _der_to_p1363(der_sig)
        # Verify both default path AND forced zero-dep pure-Python fallback path
        for force_pure_python in (False, True):
            with mock.patch.object(signet_touchid, "_HAS_CRYPTOGRAPHY_P256", not force_pure_python and signet_touchid._HAS_CRYPTOGRAPHY_P256):
                key_fp = verify_p256_signature(
                    msg,
                    base64.b64encode(raw_sig).decode("ascii"),
                    base64.b64encode(pub_spki).decode("ascii"),
                )
                self.assertEqual(len(key_fp), 64)
                x963_fp = verify_p256_signature(
                    msg,
                    base64.b64encode(der_sig).decode("ascii"),
                    base64.b64encode(pub_x963).decode("ascii"),
                )
                self.assertEqual(len(x963_fp), 64)

    def test_decline_mandate(self) -> None:
        capture_sha = self._observe_checkout("https://www.johnlewis.com/checkout")
        st, resp = self._create_mandate(capture_sha, merchant="John Lewis")
        self.assertEqual(st, 200, resp)
        mid = resp["mandate"]["mandate_id"]
        st_dec, dec_resp = _http_json(
            f"{self.base}/admin/api/purchases/mandates/{mid}/decline",
            self.ctx.admin_token,
            {"note": "Changed my mind"},
        )
        self.assertEqual(st_dec, 200, dec_resp)
        self.assertEqual(dec_resp["mandate"]["status"], "declined")

    @unittest.skipUnless(_HAS_OPENSSL, "openssl CLI required to generate P-256 test signatures")
    def test_review_countdown_starts_on_first_view_without_mutating_digest(self) -> None:
        capture_sha = self._observe_checkout("https://uk.missoma.com/checkout")
        st, resp = self._create_mandate(
            capture_sha,
            merchant="Missoma UK",
            review_ttl_seconds=90,
            await_ttl_seconds=1800,
        )
        self.assertEqual(st, 200, resp)
        m = resp["mandate"]
        mid = m["mandate_id"]
        orig_sha = m["mandate_sha256"]
        self.assertIsNone(m["viewed_at"])
        self.assertGreater(m["expires_at"] - m["created_at"], 1700)

        # First view starts the 90s countdown and keeps mandate_sha256 identical
        st_v1, v1 = _http_json(
            f"{self.base}/admin/api/purchases/mandates/{mid}?include_screenshot=1&mark_viewed=1",
            self.ctx.admin_token,
        )
        self.assertEqual(st_v1, 200, v1)
        m1 = v1["mandate"]
        self.assertEqual(m1["mandate_sha256"], orig_sha)
        self.assertIsNotNone(m1["viewed_at"])
        self.assertLessEqual(m1["expires_at"] - m1["viewed_at"], 91.0)
        self.assertGreaterEqual(m1["expires_at"] - m1["viewed_at"], 88.0)

        # Subsequent view is idempotent (cannot extend expires_at)
        st_v2, v2 = _http_json(
            f"{self.base}/admin/api/purchases/mandates/{mid}?include_screenshot=1&mark_viewed=1",
            self.ctx.admin_token,
        )
        self.assertEqual(st_v2, 200, v2)
        self.assertEqual(v2["mandate"]["expires_at"], m1["expires_at"])
        self.assertEqual(v2["mandate"]["viewed_at"], m1["viewed_at"])

        # Approve grants a >=120s execution window and consume without action args returns signed action
        priv, pub_x963, _ = _openssl_p256_keypair(Path(self.tmpdir.name), f"rev_{mid[:8]}")
        der_sig = _openssl_sign_der(priv, signing_message(mid, orig_sha))
        st_app, app_resp = _http_json(
            f"{self.base}/admin/api/purchases/mandates/{mid}/approve",
            self.ctx.admin_token,
            {
                "mandate_sha256": orig_sha,
                "device_id": "iphone-test",
                "auth_method": "face_id_secure_enclave",
                "signature_b64": base64.b64encode(der_sig).decode("ascii"),
                "public_key_b64": base64.b64encode(pub_x963).decode("ascii"),
            },
        )
        self.assertEqual(st_app, 200, app_resp)
        self.assertGreaterEqual(app_resp["mandate"]["expires_at"] - app_resp["mandate"]["resolved_at"], 118.0)

        st_con, con_resp = _http_json(
            f"{self.base}/v1/purchases/mandates/{mid}/consume",
            self.agent_token,
            {"capture_sha256": capture_sha},
        )
        self.assertEqual(st_con, 200, con_resp)
        self.assertTrue(con_resp["ok"], con_resp)
        self.assertEqual(con_resp["mandate"]["action"]["tool_name"], "cua_browser")
        self.assertEqual(con_resp["mandate"]["action"]["tool_args"]["ref"], "btn-place-order")

    @staticmethod
    def _make_png(
        size: tuple[int, int] = (400, 300),
        rects: list[tuple[tuple[int, int, int, int], tuple[int, int, int]]] | None = None,
    ) -> bytes:
        img = Image.new("RGB", size, (255, 255, 255))
        draw = ImageDraw.Draw(img)
        # Base checkout layout: dark button at (240..360, 220..260)
        draw.rectangle((240, 220, 360, 260), fill=(20, 20, 20))
        for box, color in (rects or []):
            draw.rectangle(box, fill=color)
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        return buf.getvalue()

    def _observe_png(self, png_bytes: bytes, url: str = "https://uk.missoma.com/checkout") -> str:
        status, resp = _http_json(
            f"{self.base}/v1/browser/observe",
            self.agent_token,
            {
                "scope_key": "/root/.hermes",
                "page_id": "win:1",
                "url": url,
                "title": "Checkout - Missoma UK",
                "screenshot_b64": base64.b64encode(png_bytes).decode("ascii"),
                "screenshot_mime": "image/png",
                "width": 400,
                "height": 300,
            },
        )
        self.assertEqual(status, 200, resp)
        return resp["capture_sha256"]

    def _approve_mandate(self, mandate_id: str, mandate_sha: str) -> None:
        priv, pub_x963, _ = _openssl_p256_keypair(Path(self.tmpdir.name), f"app_{mandate_id[:8]}")
        der_sig = _openssl_sign_der(priv, signing_message(mandate_id, mandate_sha))
        st_app, app_resp = _http_json(
            f"{self.base}/admin/api/purchases/mandates/{mandate_id}/approve",
            self.ctx.admin_token,
            {
                "mandate_sha256": mandate_sha,
                "device_id": "iphone-test",
                "auth_method": "face_id_secure_enclave",
                "signature_b64": base64.b64encode(der_sig).decode("ascii"),
                "public_key_b64": base64.b64encode(pub_x963).decode("ascii"),
            },
        )
        self.assertEqual(st_app, 200, app_resp)

    @unittest.skipUnless(_HAS_OPENSSL and _HAS_PIL, "openssl and Pillow required")
    def test_visual_drift_allows_minor_banner_animation_and_blocks_real_drift(self) -> None:
        base_png = self._make_png()
        sha_base = self._observe_png(base_png)
        st, resp = self._create_mandate(
            sha_base,
            merchant="Missoma UK",
            action_tool="cua_desktop",
            action_args={"action": "click", "x": 300, "y": 240, "delivery_mode": "foreground"},
        )
        self.assertEqual(st, 200, resp)
        mid = resp["mandate"]["mandate_id"]
        msha = resp["mandate"]["mandate_sha256"]
        self._approve_mandate(mid, msha)

        # 1. Origin change fails closed even with tiny pixel diff
        banner_png = self._make_png(rects=[((10, 5, 110, 15), (180, 30, 30))])  # ~0.83% pixels
        sha_wrong_origin = self._observe_png(banner_png, url="https://evil.example.com/checkout")
        _, r_origin = _http_json(
            f"{self.base}/v1/purchases/mandates/{mid}/consume",
            self.agent_token,
            {"capture_sha256": sha_wrong_origin},
        )
        self.assertFalse(r_origin["ok"])
        self.assertIn("origin", r_origin["reason"].lower())

        # 2. Viewport size change fails closed
        resized_png = self._make_png(size=(420, 300))
        sha_resized = self._observe_png(resized_png)
        _, r_size = _http_json(
            f"{self.base}/v1/purchases/mandates/{mid}/consume",
            self.agent_token,
            {"capture_sha256": sha_resized},
        )
        self.assertFalse(r_size["ok"])
        self.assertIn("viewport", r_size["reason"].lower())

        # 3. Large page change (>3%) fails closed
        large_drift_png = self._make_png(rects=[((0, 0, 200, 100), (0, 0, 255))])  # ~16.7%
        sha_large = self._observe_png(large_drift_png)
        _, r_large = _http_json(
            f"{self.base}/v1/purchases/mandates/{mid}/consume",
            self.agent_token,
            {"capture_sha256": sha_large},
        )
        self.assertFalse(r_large["ok"])

        # 4. Small localized change right on the click target button (<0.5% globally) fails closed
        target_tamper_png = self._make_png(rects=[((280, 230, 320, 250), (220, 0, 0))])  # ~0.67% globally, >3% in target box
        sha_target = self._observe_png(target_tamper_png)
        _, r_target = _http_json(
            f"{self.base}/v1/purchases/mandates/{mid}/consume",
            self.agent_token,
            {"capture_sha256": sha_target},
        )
        self.assertFalse(r_target["ok"])
        self.assertIn("button region", r_target["reason"].lower())

        # 5. Benign top promo banner rotation (~0.83% globally, 0% in click target box) succeeds and consumes once
        sha_banner = self._observe_png(banner_png)
        _, r_ok = _http_json(
            f"{self.base}/v1/purchases/mandates/{mid}/consume",
            self.agent_token,
            {"capture_sha256": sha_banner},
        )
        self.assertTrue(r_ok["ok"], r_ok)
        self.assertEqual(r_ok["mandate"]["status"], "consumed")


if __name__ == "__main__":
    unittest.main()
