"""Celery tasks for ACS outbox retry processing and periodic integration synchronization."""
import logging

from celery import shared_task
from django.db import transaction
from django.utils import timezone

from apps.integrations.models import Integration, IntegrationCommand
from apps.integrations.services import process_outbox_command, run_health_check, run_sync_job

logger = logging.getLogger(__name__)


@shared_task(name="apps.integrations.tasks.process_pending_acs_commands")
def process_pending_acs_commands(batch_size: int = 50) -> int:
    """Claim and process due PENDING/RETRYING ACS outbox commands safely with skip_locked."""
    now = timezone.now()
    processed = 0
    with transaction.atomic():
        commands = list(
            IntegrationCommand.objects.select_for_update(skip_locked=True)
            .select_related("integration")
            .filter(
                status__in=[IntegrationCommand.Status.PENDING, IntegrationCommand.Status.RETRYING],
                next_retry_at__lte=now,
            )
            .order_by("created_at")[:batch_size]
        )
        for cmd in commands:
            process_outbox_command(cmd)
            processed += 1
    return processed


@shared_task(name="apps.integrations.tasks.sync_active_integrations")
def sync_active_integrations() -> int:
    """Run health checks and event sync for all active ACS integrations with per-integration fault isolation."""
    count = 0
    for integ in Integration.objects.filter(is_active=True, integration_type=Integration.IntegrationType.ACS):
        try:
            run_health_check(integ)
            run_sync_job(integ)
            count += 1
        except Exception:
            logger.exception("Failed to synchronize integration '%s' (adapter='%s')", integ.code, integ.adapter_name)
    return count
