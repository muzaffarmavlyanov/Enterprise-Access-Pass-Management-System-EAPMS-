"""Outbox command dispatch, exponential backoff retry/DLQ, webhook HMAC verification, and VMS linking."""
import hashlib
import hmac
import time
from datetime import timedelta

from django.conf import settings
from django.utils import timezone

from apps.access_control.models import AccessPoint
from apps.access_events.models import AccessEvent
from apps.access_events.services import record_access_event
from apps.audit.services import log_audit_event
from apps.integrations.adapters import AccessControlAdapter, VMSAdapter, get_adapter
from apps.integrations.models import Integration, IntegrationCommand, SyncJob, WebhookInbox
from apps.passes.models import Pass


def enqueue_revoke_credential_for_pass(access_pass: Pass) -> list[IntegrationCommand]:
    """Enqueue REVOKE_CREDENTIAL commands for all active ACS integrations."""
    commands = []
    for integ in Integration.objects.filter(integration_type=Integration.IntegrationType.ACS, is_active=True):
        cmd = IntegrationCommand.objects.create(
            integration=integ,
            command_type=IntegrationCommand.CommandType.REVOKE_CREDENTIAL,
            payload={"pass_public_id": access_pass.public_id},
            status=IntegrationCommand.Status.PENDING,
        )
        commands.append(cmd)
    return commands


def run_health_check(integration: Integration, actor=None, request=None) -> dict:
    adapter = get_adapter(integration)
    now = timezone.now()
    try:
        res = adapter.health_check()
        integration.health_status = res.get("status", Integration.HealthStatus.HEALTHY)
        integration.last_error = ""
    except Exception as exc:
        res = {"status": Integration.HealthStatus.UNAVAILABLE, "error": str(exc), "is_mock": integration.is_mock}
        integration.health_status = Integration.HealthStatus.UNAVAILABLE
        integration.last_error = str(exc)

    integration.last_health_check_at = now
    integration.save(update_fields=["health_status", "last_health_check_at", "last_error"])

    log_audit_event(
        actor=actor,
        action="INTEGRATION_HEALTH_CHECK",
        object_type="Integration",
        object_id=integration.code,
        new_values={"status": integration.health_status, "is_mock": integration.is_mock},
        result="SUCCESS" if integration.health_status == Integration.HealthStatus.HEALTHY else "FAILURE",
        request=request,
    )
    return res


def process_outbox_command(command: IntegrationCommand) -> IntegrationCommand:
    """Execute one outbox command with exponential backoff and DLQ transition."""
    try:
        adapter = get_adapter(command.integration)
    except ValueError as exc:
        command.status = IntegrationCommand.Status.DEAD_LETTER
        command.last_error = str(exc)
        command.save(update_fields=["status", "last_error", "updated_at"])
        return command

    if not isinstance(adapter, AccessControlAdapter):
        command.status = IntegrationCommand.Status.DEAD_LETTER
        command.last_error = "Integration adapter does not support ACS commands."
        command.save(update_fields=["status", "last_error", "updated_at"])
        return command

    try:
        if command.command_type == IntegrationCommand.CommandType.REVOKE_CREDENTIAL:
            resp = adapter.revoke_credential(command.payload["pass_public_id"])
        elif command.command_type == IntegrationCommand.CommandType.GRANT_ACCESS:
            resp = adapter.grant_access(command.payload["access_point_id"], command.payload["credential"])
        elif command.command_type == IntegrationCommand.CommandType.DENY_ACCESS:
            resp = adapter.deny_access(command.payload["access_point_id"], command.payload.get("reason", "DENIED"))
        else:
            resp = {"confirmed": True}

        command.response_payload = resp
        command.last_error = ""
        if resp.get("confirmed", False):
            command.status = IntegrationCommand.Status.COMMAND_CONFIRMED
        else:
            command.status = IntegrationCommand.Status.COMMAND_SENT
        command.save(update_fields=["status", "response_payload", "last_error", "updated_at"])

        log_audit_event(
            service_account=f"integration:{command.integration.code}",
            action=f"ACS_COMMAND_{command.command_type}",
            object_type="IntegrationCommand",
            object_id=str(command.id),
            new_values={"status": command.status, "is_mock": command.integration.is_mock},
            result="SUCCESS",
        )
    except Exception as exc:
        command.retry_count += 1
        command.last_error = str(exc)
        if command.retry_count >= command.max_retries:
            command.status = IntegrationCommand.Status.DEAD_LETTER
        else:
            backoff_seconds = min(3600, 15 * (2 ** (command.retry_count - 1)))
            command.status = IntegrationCommand.Status.RETRYING
            command.next_retry_at = timezone.now() + timedelta(seconds=backoff_seconds)
        command.save(update_fields=["status", "retry_count", "next_retry_at", "last_error", "updated_at"])

        log_audit_event(
            service_account=f"integration:{command.integration.code}",
            action=f"ACS_COMMAND_{command.command_type}_FAILED",
            object_type="IntegrationCommand",
            object_id=str(command.id),
            new_values={"status": command.status, "retry_count": command.retry_count},
            result="FAILURE",
            description=str(exc),
        )
    return command


def verify_webhook_signature(*, integration: Integration, raw_body: bytes, signature_header: str, timestamp_header: str) -> tuple[bool, str]:
    """Verify HMAC-SHA256 webhook signature and timestamp replay window."""
    if not integration.webhook_secret:
        return False, "WEBHOOK_SECRET_NOT_CONFIGURED"
    if not signature_header or not timestamp_header:
        return False, "MISSING_AUTH_HEADERS"

    try:
        req_ts = int(timestamp_header)
    except ValueError:
        return False, "INVALID_TIMESTAMP"

    replay_window = int(getattr(settings, "WEBHOOK_REPLAY_WINDOW_SECONDS", 300))
    if abs(int(time.time()) - req_ts) > replay_window:
        return False, "TIMESTAMP_OUT_OF_WINDOW"

    signed_payload = f"{req_ts}.".encode("ascii") + raw_body
    expected_sig = hmac.new(
        integration.webhook_secret.encode("utf-8"),
        signed_payload,
        hashlib.sha256,
    ).hexdigest()

    provided = signature_header.removeprefix("sha256=").strip()
    if not hmac.compare_digest(expected_sig, provided):
        return False, "INVALID_SIGNATURE"

    return True, "OK"


def ingest_external_event(*, integration: Integration, event_data: dict, request=None) -> tuple[AccessEvent | None, bool, str]:
    """Idempotently ingest an authenticated external ACS event."""
    external_id = str(event_data.get("external_event_id", "")).strip()
    if not external_id:
        return None, False, "MISSING_EXTERNAL_EVENT_ID"

    point_code = event_data.get("access_point_code") or event_data.get("external_point_id")
    access_point = (
        AccessPoint.objects.filter(code=point_code).first()
        or AccessPoint.objects.filter(external_point_id=point_code).first()
    )
    if access_point is None:
        return None, False, "ACCESS_POINT_NOT_FOUND"

    pass_public_id = event_data.get("pass_public_id")
    access_pass = Pass.objects.filter(public_id=pass_public_id).first() if pass_public_id else None

    WebhookInbox.objects.get_or_create(
        integration=integration,
        external_event_id=external_id,
        defaults={"payload": event_data, "processed": True},
    )

    event, created = record_access_event(
        access_pass=access_pass,
        access_point=access_point,
        event_type=event_data.get("event_type", AccessEvent.EventType.DEVICE_GRANTED),
        result=event_data.get("result", AccessEvent.Result.GRANTED),
        reason_code=event_data.get("reason_code", ""),
        source=AccessEvent.Source.WEBHOOK,
        integration_source=integration.code,
        external_event_id=external_id,
        metadata={"integration_code": integration.code},
        request=request,
    )
    return event, created, "OK"


def get_vms_archive_link_for_event(*, event: AccessEvent, actor, request=None) -> dict:
    """Build an authorized VMS archive link for an AccessEvent and log access in AuditLog."""
    if not event.vms_camera_id:
        return {"available": False, "detail": "Камера не привязана к событию прохода."}

    vms_integration = Integration.objects.filter(
        integration_type=Integration.IntegrationType.VMS,
        is_active=True,
    ).first()
    if vms_integration is None:
        return {"available": False, "detail": "Активная интеграция VMS не настроена."}

    adapter = get_adapter(vms_integration)
    if not isinstance(adapter, VMSAdapter):
        return {"available": False, "detail": "Адаптер не поддерживает VMS."}

    link_data = adapter.build_archive_link(event.vms_camera_id, event.timestamp)
    log_audit_event(
        actor=actor,
        action="VMS_ARCHIVE_LINK_ACCESSED",
        object_type="AccessEvent",
        object_id=str(event.id),
        new_values={"camera_id": event.vms_camera_id, "integration": vms_integration.code},
        result="SUCCESS",
        description="Получена ссылка на видеоархив VMS",
        request=request,
    )
    return {"available": True, **link_data}


def run_sync_job(integration: Integration, actor=None) -> SyncJob:
    job = SyncJob.objects.create(integration=integration, status=SyncJob.Status.RUNNING)
    adapter = get_adapter(integration)
    try:
        if isinstance(adapter, AccessControlAdapter):
            events = adapter.sync_events()
            processed = 0
            for ev in events:
                _e, created, _code = ingest_external_event(integration=integration, event_data=ev)
                if created:
                    processed += 1
            job.events_processed = processed
        job.status = SyncJob.Status.SUCCESS
    except Exception as exc:
        job.status = SyncJob.Status.FAILED
        job.error_message = str(exc)
    finally:
        job.finished_at = timezone.now()
        job.save(update_fields=["status", "events_processed", "error_message", "finished_at"])
    return job
