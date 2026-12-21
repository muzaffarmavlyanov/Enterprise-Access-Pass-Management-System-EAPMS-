"""Celery tasks for ACS outbox retry processing and periodic integration synchronization."""
from celery import shared_task
from django.utils import timezone

from apps.integrations.models import Integration, IntegrationCommand
from apps.integrations.services import process_outbox_command, run_health_check, run_sync_job


@shared_task(name="apps.integrations.tasks.process_pending_acs_commands")
def process_pending_acs_commands(batch_size: int = 50) -> int:
    """Process due PENDING/RETRYING ACS outbox commands."""
    now = timezone.now()
    commands = IntegrationCommand.objects.select_related("integration").filter(
        status__in=[IntegrationCommand.Status.PENDING, IntegrationCommand.Status.RETRYING],
        next_retry_at__lte=now,
    )[:batch_size]
    processed = 0
    for cmd in commands:
        process_outbox_command(cmd)
        processed += 1
    return processed


@shared_task(name="apps.integrations.tasks.sync_active_integrations")
def sync_active_integrations() -> int:
    """Run health checks and event sync for all active ACS integrations."""
    count = 0
    for integ in Integration.objects.filter(is_active=True, integration_type=Integration.IntegrationType.ACS):
        run_health_check(integ)
        run_sync_job(integ)
        count += 1
    return count
