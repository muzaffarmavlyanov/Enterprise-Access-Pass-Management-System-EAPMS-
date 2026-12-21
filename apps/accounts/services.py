"""Authentication rate-limiting and maker-checker services."""
from django.conf import settings
from django.core.cache import cache

from apps.accounts.models import CriticalActionApproval, User


def _rate_key(scope: str, identifier: str) -> str:
    return f"eapms:rl:{scope}:{identifier}"


def is_rate_limited(scope: str, identifier: str) -> bool:
    max_attempts = getattr(settings, "LOGIN_RATE_LIMIT_MAX_ATTEMPTS", 5)
    attempts = cache.get(_rate_key(scope, identifier), 0)
    return int(attempts) >= int(max_attempts)


def record_failed_attempt(scope: str, identifier: str) -> int:
    window = getattr(settings, "LOGIN_RATE_LIMIT_WINDOW_SECONDS", 300)
    key = _rate_key(scope, identifier)
    attempts = int(cache.get(key, 0)) + 1
    cache.set(key, attempts, timeout=window)
    return attempts


def clear_failed_attempts(scope: str, identifier: str) -> None:
    cache.delete(_rate_key(scope, identifier))


def request_critical_action(
    *,
    requested_by: User,
    action_type: str,
    target_object_type: str,
    target_object_id: str,
    reason: str,
    payload: dict | None = None,
) -> CriticalActionApproval:
    approval = CriticalActionApproval.objects.create(
        requested_by=requested_by,
        action_type=action_type,
        target_object_type=target_object_type,
        target_object_id=str(target_object_id),
        reason=reason,
        payload=payload or {},
    )
    from apps.audit.services import log_audit_event

    log_audit_event(
        actor=requested_by,
        action="CRITICAL_ACTION_REQUESTED",
        object_type=target_object_type,
        object_id=str(target_object_id),
        new_values={"approval_id": str(approval.id), "action_type": action_type},
        result="SUCCESS",
        description=reason,
    )
    return approval
