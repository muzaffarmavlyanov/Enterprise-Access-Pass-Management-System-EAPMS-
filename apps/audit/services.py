"""Audit logging service with automatic masking of secrets, passwords, and QR tokens."""
from typing import Any

from config.middleware import get_current_correlation_id

from apps.audit.models import AuditLog

SENSITIVE_KEYS = frozenset(
    {
        "password",
        "password1",
        "password2",
        "new_password",
        "old_password",
        "token",
        "qr_token",
        "raw_token",
        "signed_token",
        "secret",
        "api_key",
        "webhook_secret",
        "authorization",
        "nonce",
    }
)


def mask_sensitive_data(data: Any) -> Any:
    """Recursively redact sensitive keys so passwords and raw tokens never hit audit logs."""
    if isinstance(data, dict):
        masked = {}
        for k, v in data.items():
            key_lower = str(k).lower()
            if key_lower in SENSITIVE_KEYS or any(
                frag in key_lower for frag in ("password", "secret", "token", "api_key", "private_key")
            ):
                masked[k] = "***REDACTED***"
            else:
                masked[k] = mask_sensitive_data(v)
        return masked
    if isinstance(data, list):
        return [mask_sensitive_data(item) for item in data]
    return data


def _extract_ip(request) -> str | None:
    if request is None:
        return None
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR")


def log_audit_event(
    *,
    actor=None,
    service_account: str = "",
    action: str,
    object_type: str,
    object_id: str,
    old_values: dict | None = None,
    new_values: dict | None = None,
    result: str = AuditLog.Result.SUCCESS,
    description: str = "",
    request=None,
    correlation_id: str | None = None,
) -> AuditLog:
    """Create an immutable AuditLog entry with masked values and correlation ID."""
    resolved_actor = actor if getattr(actor, "is_authenticated", False) else None
    corr_id = correlation_id or getattr(request, "correlation_id", None) or get_current_correlation_id()
    ua = request.META.get("HTTP_USER_AGENT", "")[:512] if request is not None else ""

    return AuditLog.objects.create(
        actor=resolved_actor,
        service_account=service_account[:100],
        action=action[:64],
        object_type=object_type[:64],
        object_id=str(object_id)[:128],
        ip_address=_extract_ip(request),
        user_agent=ua,
        old_values=mask_sensitive_data(old_values or {}),
        new_values=mask_sensitive_data(new_values or {}),
        result=result,
        description=description,
        correlation_id=corr_id[:64],
    )
