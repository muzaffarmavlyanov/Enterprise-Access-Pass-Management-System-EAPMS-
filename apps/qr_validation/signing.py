"""HMAC-SHA256 opaque QR token signing and verification with key rotation."""
import base64
import hashlib
import hmac
import json
import time
from typing import Any

from django.conf import settings


class QRSigningError(Exception):
    """Raised when a QR token is malformed or fails signature verification."""

    def __init__(self, reason_code: str, message: str):
        super().__init__(message)
        self.reason_code = reason_code


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


def hash_value(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def extract_token_from_scan(raw_input: str) -> str:
    """Accept either a raw opaque token or a full verification URL https://.../verify/<token>/."""
    cleaned = (raw_input or "").strip()
    if "/verify/" in cleaned:
        cleaned = cleaned.split("/verify/", 1)[1].strip("/")
        if "?" in cleaned:
            cleaned = cleaned.split("?", 1)[0].strip("/")
    return cleaned


def sign_qr_payload(*, token_id: str, mode: str, nonce: str | None = None, ttl_seconds: int | None = None) -> tuple[str, str]:
    """Sign an opaque QR payload containing zero PII using the active HMAC key."""
    key_ring: dict[str, str] = settings.QR_SIGNING_KEYS
    active_kid: str = settings.QR_ACTIVE_KEY_ID
    secret = key_ring[active_kid].encode("utf-8")

    now = int(time.time())
    payload: dict[str, Any] = {
        "v": 1,
        "kid": active_kid,
        "tid": str(token_id),
        "mode": mode,
        "iat": now,
    }
    if ttl_seconds is not None:
        payload["exp"] = now + int(ttl_seconds)
    if nonce is not None:
        payload["nonce"] = nonce

    payload_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    payload_b64 = _b64url_encode(payload_bytes)
    sig = hmac.new(secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
    sig_b64 = _b64url_encode(sig)
    return f"{payload_b64}.{sig_b64}", active_kid


def verify_qr_signature(raw_input: str) -> dict[str, Any]:
    """Verify opaque token format, key ID, HMAC signature, and exp timestamp with clock skew leeway."""
    token = extract_token_from_scan(raw_input)
    if not token or "." not in token:
        raise QRSigningError("MALFORMED_TOKEN", "Invalid QR token structure.")

    parts = token.split(".")
    if len(parts) != 2:
        raise QRSigningError("MALFORMED_TOKEN", "Invalid QR token segment count.")

    payload_b64, sig_b64 = parts
    try:
        payload_bytes = _b64url_decode(payload_b64)
        payload = json.loads(payload_bytes.decode("utf-8"))
        provided_sig = _b64url_decode(sig_b64)
    except Exception as exc:
        raise QRSigningError("MALFORMED_TOKEN", "Unable to decode QR token payload.") from exc

    if not isinstance(payload, dict) or "kid" not in payload or "tid" not in payload:
        raise QRSigningError("MALFORMED_TOKEN", "Missing required token claims.")

    key_ring: dict[str, str] = settings.QR_SIGNING_KEYS
    kid = str(payload["kid"])
    if kid not in key_ring:
        raise QRSigningError("INVALID_SIGNATURE", "Unknown signing key ID.")

    expected_sig = hmac.new(
        key_ring[kid].encode("utf-8"),
        payload_b64.encode("ascii"),
        hashlib.sha256,
    ).digest()

    if not hmac.compare_digest(expected_sig, provided_sig):
        raise QRSigningError("INVALID_SIGNATURE", "Cryptographic signature verification failed.")

    if "exp" in payload:
        skew = int(getattr(settings, "QR_CLOCK_SKEW_SECONDS", 10))
        if int(time.time()) > int(payload["exp"]) + skew:
            raise QRSigningError("TOKEN_EXPIRED", "Dynamic QR token has expired.")

    return payload


def build_verification_url(signed_token: str) -> str:
    base = getattr(settings, "EAPMS_PUBLIC_BASE_URL", "https://access.company.local").rstrip("/")
    return f"{base}/verify/{signed_token}/"
