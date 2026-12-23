"""Authentication rate-limiting, trusted-proxy IP resolution, and maker-checker services."""
import ipaddress

from django.conf import settings
from django.core.cache import cache

from apps.accounts.models import CriticalActionApproval, User


def _parse_trusted_networks() -> list[ipaddress._BaseNetwork]:
    raw_nets = getattr(settings, "TRUSTED_PROXY_NETWORKS", ["127.0.0.1/32", "::1/128"])
    networks = []
    for entry in raw_nets:
        try:
            networks.append(ipaddress.ip_network(str(entry).strip(), strict=False))
        except ValueError:
            continue
    return networks


def _ip_in_networks(ip_str: str, networks: list[ipaddress._BaseNetwork]) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return any(addr in net for net in networks)


def get_client_ip(request) -> str:
    """Resolve client IP, trusting X-Forwarded-For only when REMOTE_ADDR is a trusted proxy."""
    if request is None:
        return "unknown"
    remote_addr = (request.META.get("REMOTE_ADDR") or "").strip()
    if not remote_addr:
        return "unknown"

    networks = _parse_trusted_networks()
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "")
    if forwarded and _ip_in_networks(remote_addr, networks):
        parts = [p.strip() for p in forwarded.split(",") if p.strip()]
        for candidate in reversed(parts):
            try:
                ipaddress.ip_address(candidate)
            except ValueError:
                continue
            if not _ip_in_networks(candidate, networks):
                return candidate
        if parts:
            return parts[0]
    return remote_addr


def _rate_key(scope: str, identifier: str) -> str:
    return f"eapms:rl:{scope}:{identifier}"


def is_rate_limited(scope: str, identifier: str) -> bool:
    max_attempts = getattr(settings, "LOGIN_RATE_LIMIT_MAX_ATTEMPTS", 5)
    attempts = cache.get(_rate_key(scope, identifier), 0)
    return int(attempts) >= int(max_attempts)


def record_failed_attempt(scope: str, identifier: str) -> int:
    window = getattr(settings, "LOGIN_RATE_LIMIT_WINDOW_SECONDS", 300)
    key = _rate_key(scope, identifier)
    if cache.add(key, 1, timeout=window):
        return 1
    try:
        return int(cache.incr(key))
    except ValueError:
        cache.set(key, 1, timeout=window)
        return 1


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
