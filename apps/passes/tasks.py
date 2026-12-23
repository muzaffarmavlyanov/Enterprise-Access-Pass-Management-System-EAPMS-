"""Celery background tasks for pass expiry, notifications, media integrity, and temp cleanup."""
from datetime import timedelta
from pathlib import Path

from celery import shared_task
from django.conf import settings
from django.db import transaction
from django.utils import timezone

from apps.accounts.models import UserRole
from apps.audit.services import log_audit_event
from apps.notifications.models import Notification
from apps.notifications.services import notify_roles
from apps.passes.models import Pass
from apps.passes.services import _enqueue_acs_revocation
from apps.qr_validation.models import DynamicQRNonce


@shared_task(name="apps.passes.tasks.expire_outdated_passes")
def expire_outdated_passes() -> int:
    """Mark active passes whose valid_until has elapsed as EXPIRED and enqueue ACS revocations."""
    now = timezone.now()
    expired_count = 0
    with transaction.atomic():
        outdated = list(
            Pass.objects.select_for_update(skip_locked=True).filter(
                status=Pass.Status.ACTIVE,
                valid_until__isnull=False,
                valid_until__lte=now,
            )
        )
        for access_pass in outdated:
            access_pass.status = Pass.Status.EXPIRED
            access_pass.updated_at = now
            access_pass.save(update_fields=["status", "updated_at"])
            _enqueue_acs_revocation(access_pass)
            expired_count += 1

    if expired_count:
        log_audit_event(
            service_account="celery:expire_outdated_passes",
            action="PASSES_AUTO_EXPIRED",
            object_type="Pass",
            object_id="BATCH",
            new_values={"expired_count": expired_count},
            result="SUCCESS",
        )
    return expired_count


@shared_task(name="apps.passes.tasks.notify_expiring_passes")
def notify_expiring_passes(days_ahead: int = 3) -> int:
    """Send deduplicated notifications for passes expiring within days_ahead."""
    now = timezone.now()
    cutoff = now + timedelta(days=days_ahead)
    expiring = Pass.objects.select_related("employee", "visitor").filter(
        status=Pass.Status.ACTIVE,
        valid_until__isnull=False,
        valid_until__gt=now,
        valid_until__lte=cutoff,
    )
    total_notifs = 0
    for p in expiring:
        dedup_key = f"pass-expiring:{p.public_id}:{p.valid_until.date().isoformat()}"
        total_notifs += notify_roles(
            roles=[UserRole.SECURITY_ADMIN, UserRole.HR_MANAGER, UserRole.RECEPTION],
            title=f"Истекает срок пропуска {p.pass_number}",
            message=f"Пропуск {p.public_id} ({p.holder_name}) истекает {p.valid_until.strftime('%d.%m.%Y %H:%M')}.",
            level=Notification.Level.WARNING,
            dedup_key=dedup_key,
        )
    return total_notifs


@shared_task(name="apps.passes.tasks.cleanup_expired_nonces_and_temp_files")
def cleanup_expired_nonces_and_temp_files(retention_hours: int = 24) -> dict:
    """Purge old expired DynamicQRNonce rows and stale temporary files."""
    cutoff = timezone.now() - timedelta(hours=retention_hours)
    deleted_nonces, _ = DynamicQRNonce.objects.filter(expires_at__lt=cutoff).delete()

    tmp_dir = Path(settings.MEDIA_ROOT) / "tmp"
    removed_files = 0
    if tmp_dir.is_dir():
        for f in tmp_dir.iterdir():
            if f.is_file():
                f.unlink(missing_ok=True)
                removed_files += 1
    return {"deleted_nonces": deleted_nonces, "removed_temp_files": removed_files}


@shared_task(name="apps.passes.tasks.verify_media_integrity")
def verify_media_integrity() -> dict:
    """Check that generated PDFs referenced by active passes exist on disk."""
    missing = []
    for p in Pass.objects.exclude(pdf_relative_path="").only("public_id", "pdf_relative_path"):
        target = Path(settings.MEDIA_ROOT) / p.pdf_relative_path
        if not target.is_file():
            missing.append(p.public_id)
    return {"checked": True, "missing_pdfs": missing}
