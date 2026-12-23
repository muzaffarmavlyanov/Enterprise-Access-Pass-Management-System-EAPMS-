"""Regression tests for P1 reliability, concurrency, and on-premise ops (reliability-concurrency-ops-p1)."""
from datetime import datetime, time, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest
from django.conf import settings
from django.core.cache import cache
from django.db import IntegrityError
from django.utils import timezone

from apps.access_control.models import AccessPolicy
from apps.access_events.models import AccessEvent
from apps.access_events.services import record_access_event
from apps.accounts.services import is_rate_limited, record_failed_attempt
from apps.integrations.models import Integration, IntegrationCommand
from apps.integrations.tasks import process_pending_acs_commands, sync_active_integrations
from apps.passes.models import Pass
from apps.passes.pdf_service import generate_pass_pdf
from apps.passes.services import create_pass
from apps.passes.tasks import expire_outdated_passes
from apps.qr_validation.models import QRValidation
from apps.qr_validation.services import _check_policy_and_antipassback, issue_qr_token


# ---------------------------------------------------------------------------
# Group 1: Transactions, Locking, Rate Limit, PDF Caching & Time Windows
# ---------------------------------------------------------------------------


@pytest.mark.concurrency
@pytest.mark.django_db
def test_record_access_event_savepoint_recovers_from_concurrent_integrity_error(
    hr_user, officer_user, employee, department, topology
):
    p = create_pass(
        actor=hr_user,
        pass_type=Pass.PassType.PERMANENT,
        pass_number="SP-001",
        employee=employee,
        department=department,
    )
    first_ev, created = record_access_event(
        access_pass=p,
        access_point=topology["ap_a"],
        event_type=AccessEvent.EventType.DEVICE_GRANTED,
        source=AccessEvent.Source.WEBHOOK,
        integration_source="mock-acs-1",
        external_event_id="race-evt-1",
        operator=officer_user,
    )
    assert created is True

    # Simulate a concurrent race where initial .first() misses and create() raises IntegrityError
    real_create = AccessEvent.objects.create
    with patch("apps.access_events.services.AccessEvent.objects.filter") as mock_filter, patch(
        "apps.access_events.services.AccessEvent.objects.create",
        side_effect=IntegrityError("duplicate key"),
    ):
        mock_filter.return_value.first.return_value = None
        ev2, created2 = record_access_event(
            access_pass=p,
            access_point=topology["ap_a"],
            event_type=AccessEvent.EventType.DEVICE_GRANTED,
            source=AccessEvent.Source.WEBHOOK,
            integration_source="mock-acs-1",
            external_event_id="race-evt-1",
            operator=officer_user,
        )
        assert real_create is not None
        assert created2 is False
        assert ev2.pk == first_ev.pk


@pytest.mark.concurrency
@pytest.mark.django_db
def test_issue_qr_token_increments_versions_and_revokes_previous(hr_user, employee, department):
    p = create_pass(
        actor=hr_user,
        pass_type=Pass.PassType.PERMANENT,
        pass_number="QR-VER-1",
        employee=employee,
        department=department,
    )
    t2, _, _ = issue_qr_token(access_pass=p, actor=hr_user)
    t3, _, _ = issue_qr_token(access_pass=p, actor=hr_user)
    assert t2.version == 2
    assert t3.version == 3
    assert p.qr_tokens.filter(is_revoked=False).count() == 1
    assert p.qr_tokens.filter(is_revoked=False).first().version == 3


@pytest.mark.concurrency
def test_atomic_rate_limit_counter_increments_monotonically():
    cache.clear()
    ident = "10.0.0.1:testuser"
    counts = [record_failed_attempt("login", ident) for _ in range(5)]
    assert counts == [1, 2, 3, 4, 5]
    assert is_rate_limited("login", ident) is True


@pytest.mark.django_db
def test_pdf_generation_is_atomic_and_reuses_fresh_cached_file(hr_user, employee, department):
    p = create_pass(
        actor=hr_user,
        pass_type=Pass.PassType.PERMANENT,
        pass_number="PDF-CACHE-1",
        employee=employee,
        department=department,
    )
    rel1 = generate_pass_pdf(p, qr_verification_url="https://access.company.local/verify/t1")
    abs_path = Path(settings.MEDIA_ROOT) / rel1
    assert abs_path.is_file()
    assert abs_path.read_bytes().startswith(b"%PDF")
    mtime1 = abs_path.stat().st_mtime
    p.refresh_from_db()
    updated1 = p.updated_at

    # Second call for unchanged pass reuses existing file without overwriting or bumping updated_at
    rel2 = generate_pass_pdf(p, qr_verification_url="https://access.company.local/verify/t1")
    assert rel2 == rel1
    assert abs_path.stat().st_mtime == mtime1
    p.refresh_from_db()
    assert p.updated_at == updated1


@pytest.mark.django_db
def test_overnight_access_policy_window_and_naive_datetime_renew(
    api_client, hr_user, employee, department, topology
):
    night_policy = AccessPolicy.objects.create(
        name="Ночная смена 22:00-06:00",
        allowed_from_time=time(22, 0),
        allowed_until_time=time(6, 0),
    )
    p = create_pass(
        actor=hr_user,
        pass_type=Pass.PassType.PERMANENT,
        pass_number="NIGHT-001",
        employee=employee,
        department=department,
        qr_mode=Pass.QRMode.STATIC,
        access_policy=night_policy,
    )
    tz = timezone.get_current_timezone()
    at_2330 = timezone.make_aware(datetime(2026, 6, 15, 23, 30), tz)
    at_0200 = timezone.make_aware(datetime(2026, 6, 16, 2, 0), tz)
    at_1400 = timezone.make_aware(datetime(2026, 6, 16, 14, 0), tz)

    assert _check_policy_and_antipassback(
        access_pass=p, access_point=topology["ap_a"], intended_direction="ENTRY", token_mode=Pass.QRMode.STATIC, now=at_2330
    ) is None
    assert _check_policy_and_antipassback(
        access_pass=p, access_point=topology["ap_a"], intended_direction="ENTRY", token_mode=Pass.QRMode.STATIC, now=at_0200
    ) is None
    assert _check_policy_and_antipassback(
        access_pass=p, access_point=topology["ap_a"], intended_direction="ENTRY", token_mode=Pass.QRMode.STATIC, now=at_1400
    ) == QRValidation.ReasonCode.TIME_WINDOW_DENIED

    # Naive ISO datetime on renew endpoint succeeds with HTTP 200
    api_client.force_authenticate(user=hr_user)
    naive_future = (timezone.localtime() + timedelta(days=30)).replace(tzinfo=None).isoformat(timespec="seconds")
    resp = api_client.post(f"/api/v1/passes/{p.public_id}/renew/", {"valid_until": naive_future}, format="json")
    assert resp.status_code == 200


# ---------------------------------------------------------------------------
# Group 2: Celery Outbox, Sync Fault Isolation & Auto-Expiry ACS Revocation
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.django_db
def test_sync_active_integrations_isolates_broken_adapter_and_expiry_enqueues_acs_revocation(
    mock_integrations, reception_user, visitor, department
):
    # Create a second broken active ACS integration
    Integration.objects.create(
        name="Broken ACS",
        code="broken-acs-1",
        integration_type=Integration.IntegrationType.ACS,
        adapter_name="nonexistent_vendor_adapter",
        is_active=True,
    )

    # sync_active_integrations must still succeed for mock-acs-1 despite broken-acs-1
    synced = sync_active_integrations()
    assert synced == 1

    # Outdated pass auto-expiry must enqueue REVOKE_CREDENTIAL outbox command
    p = create_pass(
        actor=reception_user,
        pass_type=Pass.PassType.TEMPORARY,
        pass_number="AUTO-EXP-ACS-1",
        visitor=visitor,
        department=department,
        valid_from=timezone.now() - timedelta(hours=4),
        valid_until=timezone.now() - timedelta(minutes=10),
    )
    expired = expire_outdated_passes()
    assert expired >= 1
    p.refresh_from_db()
    assert p.status == Pass.Status.EXPIRED
    assert IntegrationCommand.objects.filter(
        command_type=IntegrationCommand.CommandType.REVOKE_CREDENTIAL,
        payload__pass_public_id=p.public_id,
    ).exists()

    # Outbox task claims and processes the pending command
    processed = process_pending_acs_commands()
    assert processed >= 1


def test_celery_reliability_settings_configured():
    assert settings.CELERY_TASK_SOFT_TIME_LIMIT < settings.CELERY_TASK_TIME_LIMIT
    assert settings.CELERY_TASK_ACKS_LATE is True
    assert settings.CELERY_TASK_REJECT_ON_WORKER_LOST is True


# ---------------------------------------------------------------------------
# Group 3: Dockerfile PG16, Backup/Restore, Redis Auth, Celery Health & Nginx
# ---------------------------------------------------------------------------


def test_dockerfile_and_backup_restore_scripts_hardened():
    base = Path(settings.BASE_DIR)
    dockerfile = (base / "Dockerfile").read_text(encoding="utf-8")
    assert "postgresql-client" in dockerfile

    backup_sh = (base / "docker" / "backup.sh").read_text(encoding="utf-8")
    assert "sha256sum" in backup_sh
    assert "SHA256SUMS" in backup_sh

    restore_sh = (base / "docker" / "restore.sh").read_text(encoding="utf-8")
    assert "--single-transaction" in restore_sh
    assert "sha256sum -c SHA256SUMS" in restore_sh
    assert "*..*" in restore_sh


def test_compose_redis_auth_celery_healthchecks_and_nginx_hardening():
    base = Path(settings.BASE_DIR)
    for compose_name in ("docker-compose.yml", "docker-compose-sample.yml"):
        text = (base / compose_name).read_text(encoding="utf-8")
        assert "--requirepass" in text
        assert "--maxmemory" in text
        assert "celery -A config inspect ping" in text
        assert "celery_beat:" in text

    env_example = (base / ".env.example").read_text(encoding="utf-8")
    assert "REDIS_PASSWORD=" in env_example

    nginx_ssl = (base / "docker" / "nginx-ssl.conf").read_text(encoding="utf-8")
    nginx_http = (base / "docker" / "nginx-http.conf").read_text(encoding="utf-8")
    for conf in (nginx_ssl, nginx_http):
        assert "server_tokens off;" in conf
        assert "limit_req_zone" in conf
        assert "limit_req zone=eapms_auth" in conf
    assert "Strict-Transport-Security" in nginx_ssl
