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
    """Broadcast a deduplicated notification to all active users in the given roles using bulk creation."""
    recipient_ids = list(User.objects.filter(role__in=roles, is_active=True).values_list("pk", flat=True))
    if not recipient_ids:
        return 0

    clean_dedup = dedup_key[:128]
    if clean_dedup:
        existing_ids = set(
            Notification.objects.filter(recipient_id__in=recipient_ids, dedup_key=clean_dedup).values_list(
                "recipient_id", flat=True
            )
        )
        recipient_ids = [uid for uid in recipient_ids if uid not in existing_ids]
        if not recipient_ids:
            return 0

    to_create = [
        Notification(
            recipient_id=uid,
            title=title[:200],
            message=message,
            level=level,
            dedup_key=clean_dedup,
        )
        for uid in recipient_ids
    ]
    Notification.objects.bulk_create(to_create, ignore_conflicts=True)
    return len(to_create)
