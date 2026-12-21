"""Tests for ACS/VMS adapters, outbox retry/DLQ, HMAC webhooks, VMS RBAC, Reports export, Celery tasks, and Bootstrap UI."""
import hashlib
import hmac
import json
import time
from datetime import timedelta

import pytest
from django.utils import timezone

from apps.access_events.models import AccessEvent
from apps.access_events.services import record_access_event
from apps.audit.models import AuditLog
from apps.integrations.models import IntegrationCommand
from apps.integrations.services import process_outbox_command, run_health_check
from apps.passes.models import Pass
from apps.passes.services import create_pass, revoke_pass
from apps.passes.tasks import expire_outdated_passes, notify_expiring_passes


@pytest.mark.django_db
def test_mock_acs_health_outbox_dlq_and_command_state_distinction(
    api_client, acs_admin, sec_admin, hr_user, employee, department, mock_integrations
):
    acs = mock_integrations["acs"]
    res = run_health_check(acs, actor=acs_admin)
    assert res["status"] == "HEALTHY"
    assert res["is_mock"] is True
    assert res["mode"] == "MOCK / REFERENCE"

    # Simulate offline controller -> revoke pass enqueues outbox command -> retries -> DEAD_LETTER
    acs.config = {"simulate_offline": True}
    acs.save()

    p = create_pass(
        actor=hr_user,
        pass_type=Pass.PassType.PERMANENT,
        pass_number="INT-001",
        employee=employee,
        department=department,
    )
    revoke_pass(access_pass=p, actor=sec_admin, reason="Revoked while offline")
    cmd = IntegrationCommand.objects.filter(integration=acs, command_type=IntegrationCommand.CommandType.REVOKE_CREDENTIAL).first()
    assert cmd is not None
    cmd.max_retries = 2
    cmd.save()

    process_outbox_command(cmd)
    cmd.refresh_from_db()
    assert cmd.status == IntegrationCommand.Status.RETRYING

    process_outbox_command(cmd)
    cmd.refresh_from_db()
    assert cmd.status == IntegrationCommand.Status.DEAD_LETTER

    # Bring controller back online with deferred confirmation -> COMMAND_SENT (not confirmed yet)
    acs.config = {"simulate_offline": False, "defer_confirmation": True}
    acs.save()
    grant_cmd = IntegrationCommand.objects.create(
        integration=acs,
        command_type=IntegrationCommand.CommandType.GRANT_ACCESS,
        payload={"access_point_id": "KPP-1", "credential": p.public_id},
    )
    process_outbox_command(grant_cmd)
    grant_cmd.refresh_from_db()
    assert grant_cmd.status == IntegrationCommand.Status.COMMAND_SENT


@pytest.mark.security
@pytest.mark.django_db
def test_webhook_hmac_replay_and_idempotency(api_client, mock_integrations, topology, hr_user, employee, department):
    acs = mock_integrations["acs"]
    p = create_pass(
        actor=hr_user,
        pass_type=Pass.PassType.PERMANENT,
        pass_number="WH-001",
        employee=employee,
        department=department,
    )
    body_dict = {
        "external_event_id": "ext-evt-9001",
        "access_point_code": topology["ap_a"].code,
        "pass_public_id": p.public_id,
        "event_type": AccessEvent.EventType.DEVICE_GRANTED,
        "result": AccessEvent.Result.GRANTED,
    }
    raw_body = json.dumps(body_dict).encode("utf-8")
    now_ts = str(int(time.time()))
    valid_sig = hmac.new(acs.webhook_secret.encode("utf-8"), f"{now_ts}.".encode("ascii") + raw_body, hashlib.sha256).hexdigest()

    # Invalid signature rejected
    bad_resp = api_client.post(
        f"/api/v1/integrations/{acs.code}/webhook/",
        data=raw_body,
        content_type="application/json",
        HTTP_X_EAPMS_TIMESTAMP=now_ts,
        HTTP_X_EAPMS_SIGNATURE="sha256=deadbeef",
    )
    assert bad_resp.status_code == 401

    # Expired timestamp rejected (replay protection)
    old_ts = str(int(time.time()) - 9999)
    old_sig = hmac.new(acs.webhook_secret.encode("utf-8"), f"{old_ts}.".encode("ascii") + raw_body, hashlib.sha256).hexdigest()
    replay_resp = api_client.post(
        f"/api/v1/integrations/{acs.code}/webhook/",
        data=raw_body,
        content_type="application/json",
        HTTP_X_EAPMS_TIMESTAMP=old_ts,
        HTTP_X_EAPMS_SIGNATURE=f"sha256={old_sig}",
    )
    assert replay_resp.status_code == 401

    # Valid delivery creates AccessEvent; duplicate delivery is idempotent
    r1 = api_client.post(
        f"/api/v1/integrations/{acs.code}/webhook/",
        data=raw_body,
        content_type="application/json",
        HTTP_X_EAPMS_TIMESTAMP=now_ts,
        HTTP_X_EAPMS_SIGNATURE=f"sha256={valid_sig}",
    )
    assert r1.status_code == 201
    assert r1.json()["created"] is True

    r2 = api_client.post(
        f"/api/v1/integrations/{acs.code}/webhook/",
        data=raw_body,
        content_type="application/json",
        HTTP_X_EAPMS_TIMESTAMP=now_ts,
        HTTP_X_EAPMS_SIGNATURE=f"sha256={valid_sig}",
    )
    assert r2.status_code == 200
    assert r2.json()["idempotent_duplicate"] is True
    assert AccessEvent.objects.filter(external_event_id="ext-evt-9001").count() == 1


@pytest.mark.security
@pytest.mark.django_db
def test_vms_archive_link_rbac_and_audit(api_client, officer_user, sec_admin, hr_user, employee, department, topology, mock_integrations):
    p = create_pass(
        actor=hr_user,
        pass_type=Pass.PassType.PERMANENT,
        pass_number="VMS-001",
        employee=employee,
        department=department,
    )
    ev, _ = record_access_event(
        access_pass=p,
        access_point=topology["ap_a"],
        event_type=AccessEvent.EventType.ENTRY,
        operator=officer_user,
    )

    # Officer without can_view_video is denied
    api_client.force_authenticate(user=officer_user)
    assert api_client.get(f"/api/v1/access-events/{ev.id}/vms-link/").status_code == 403

    # Security admin with can_view_video gets link and audit entry is written
    api_client.force_authenticate(user=sec_admin)
    ok = api_client.get(f"/api/v1/access-events/{ev.id}/vms-link/")
    assert ok.status_code == 200
    assert ok.json()["available"] is True
    assert ok.json()["facial_recognition_enabled"] is False
    assert AuditLog.objects.filter(action="VMS_ARCHIVE_LINK_ACCESSED", object_id=str(ev.id)).exists()


@pytest.mark.django_db
def test_reports_export_csv_xlsx_pdf_and_celery_tasks(
    api_client, auditor_user, viewer_user, reception_user, sec_admin, visitor, employee, department
):
    # Create one expired pass and one expiring-soon pass
    create_pass(
        actor=reception_user,
        pass_type=Pass.PassType.TEMPORARY,
        pass_number="CEL-EXP-1",
        visitor=visitor,
        host_employee=employee,
        department=department,
        valid_from=timezone.now() - timedelta(days=2),
        valid_until=timezone.now() - timedelta(hours=1),
    )
    create_pass(
        actor=reception_user,
        pass_type=Pass.PassType.TEMPORARY,
        pass_number="CEL-SOON-1",
        visitor=visitor,
        host_employee=employee,
        department=department,
        valid_from=timezone.now() - timedelta(hours=1),
        valid_until=timezone.now() + timedelta(days=1),
    )

    expired_count = expire_outdated_passes()
    assert expired_count == 1
    notified_first = notify_expiring_passes(days_ahead=3)
    notified_second = notify_expiring_passes(days_ahead=3)
    assert notified_first >= 1
    assert notified_second == 0  # deduplicated

    # Viewer forbidden from report exports
    api_client.force_authenticate(user=viewer_user)
    assert api_client.get("/api/v1/reports/?type=passes&format=csv").status_code == 403

    # Auditor can export CSV, XLSX, PDF
    api_client.force_authenticate(user=auditor_user)
    for fmt, ctype in (
        ("csv", "text/csv"),
        ("xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        ("pdf", "application/pdf"),
    ):
        r = api_client.get(f"/api/v1/reports/?type=passes&format={fmt}")
        assert r.status_code == 200
        assert ctype in r["Content-Type"]


@pytest.mark.django_db
def test_bootstrap_ui_views_and_rbac_menu(client, officer_user, viewer_user):
    client.force_login(officer_user)
    assert client.get("/").status_code == 200
    assert client.get("/passes/").status_code == 200
    assert client.get("/qr-validation/").status_code == 200
    assert client.get("/access-events/").status_code == 200
    assert client.get("/audit/").status_code == 403  # Officer cannot access audit log

    client.force_login(viewer_user)
    dash = client.get("/")
    assert dash.status_code == 200
    assert client.get("/qr-validation/").status_code == 403
    assert client.get("/passes/create/").status_code == 403
