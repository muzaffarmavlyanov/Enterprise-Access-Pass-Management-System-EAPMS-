"""Notification creation service with idempotent deduplication."""
from django.db import IntegrityError

from apps.accounts.models import User
from apps.notifications.models import Notification


def notify_user(
    *,
    recipient: User,
    title: str,
    message: str,
    level: str = Notification.Level.INFO,
    dedup_key: str = "",
) -> tuple[Notification | None, bool]:
    """Create a notification, skipping duplicates when dedup_key is provided."""
    if dedup_key:
        existing = Notification.objects.filter(recipient=recipient, dedup_key=dedup_key).first()
        if existing:
            return existing, False
    try:
        notif = Notification.objects.create(
            recipient=recipient,
            title=title[:200],
            message=message,
            level=level,
            dedup_key=dedup_key[:128],
        )
        return notif, True
    except IntegrityError:
        existing = Notification.objects.filter(recipient=recipient, dedup_key=dedup_key).first()
        return existing, False


def notify_roles(*, roles: list[str], title: str, message: str, level: str = Notification.Level.WARNING, dedup_key: str = "") -> int:
    """Broadcast a deduplicated notification to all active users in the given roles."""
    created_count = 0
    for user in User.objects.filter(role__in=roles, is_active=True):
        _notif, created = notify_user(
            recipient=user,
            title=title,
            message=message,
            level=level,
            dedup_key=dedup_key,
        )
        if created:
            created_count += 1
    return created_count
