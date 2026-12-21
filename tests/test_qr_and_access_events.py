"""Tests for QR signing, key rotation, dynamic QR replay protection, real-time expiry, policy, anti-passback, and AccessEvent separation."""
from datetime import timedelta

import pytest
from django.core.exceptions import ValidationError
from django.utils import timezone

from apps.access_events.models import AccessEvent
from apps.access_events.services import get_pass_occupancy_status, record_access_event
from apps.passes.models import Pass
from apps.passes.services import block_pass, create_pass
from apps.qr_validation.models import QRValidation
from apps.qr_validation.services import generate_dynamic_qr, issue_qr_token, validate_qr_token


@pytest.mark.security
@pytest.mark.django_db
def test_qr_signing_key_rotation_reissue_and_zero_pii_on_tamper(
    settings, hr_user, officer_user, employee, department, topology
):
    settings.QR_SIGNING_KEYS = {"k1": "first-secret-key-32-bytes-minimum", "k2": "second-secret-key-32-bytes-min"}
    settings.QR_ACTIVE_KEY_ID = "k1"

    p = create_pass(
        actor=hr_user,
        pass_type=Pass.PassType.PERMANENT,
        pass_number="QR-ROT-1",
        employee=employee,
        department=department,
        qr_mode=Pass.QRMode.STATIC,
        access_policy=topology["policy_a"],
    )
    _tok1, signed1, url1 = issue_qr_token(access_pass=p, actor=hr_user, mode=Pass.QRMode.STATIC)
    assert employee.full_name not in signed1

    # Rotate active signing key to k2; old k1 token still verifies until reissued
    settings.QR_ACTIVE_KEY_ID = "k2"
    ok = validate_qr_token(raw_token_or_url=url1, checked_by=officer_user, access_point=topology["ap_a"])
    assert ok.is_valid is True

    # Reissue under k2 automatically revokes k1 token
    _tok2, _signed2, url2 = issue_qr_token(access_pass=p, actor=hr_user, mode=Pass.QRMode.STATIC)
    revoked_check = validate_qr_token(raw_token_or_url=url1, checked_by=officer_user, access_point=topology["ap_a"])
    assert revoked_check.is_valid is False
    assert revoked_check.reason_code == QRValidation.ReasonCode.TOKEN_REVOKED

    ok2 = validate_qr_token(raw_token_or_url=url2, checked_by=officer_user, access_point=topology["ap_a"])
    assert ok2.is_valid is True

    # Tampered signature rejected with zero PII
    tampered = signed1[:-4] + "XXXX"
    bad = validate_qr_token(raw_token_or_url=tampered, checked_by=officer_user, access_point=topology["ap_a"])
    assert bad.is_valid is False
    assert bad.reason_code == QRValidation.ReasonCode.INVALID_SIGNATURE
    assert bad.holder_info == {}


@pytest.mark.security
@pytest.mark.django_db
def test_dynamic_qr_replay_protection_and_separation_from_access_event(
    hr_user, officer_user, employee, department, topology
):
    p = create_pass(
        actor=hr_user,
        pass_type=Pass.PassType.PERMANENT,
        pass_number="DYN-001",
        employee=employee,
        department=department,
        qr_mode=Pass.QRMode.DYNAMIC,
        access_policy=topology["policy_a"],
    )
    dyn = generate_dynamic_qr(access_pass=p, actor=hr_user, ttl_seconds=60)

    # 1. Valid QR scan creates QRValidation ONLY — zero AccessEvent created
    outcome = validate_qr_token(
        raw_token_or_url=dyn["verification_url"],
        checked_by=officer_user,
        access_point=topology["ap_a"],
        intended_direction="ENTRY",
    )
    assert outcome.is_valid is True
    assert QRValidation.objects.filter(access_pass=p).count() == 1
    assert AccessEvent.objects.filter(access_pass=p).count() == 0

    # 2. Explicit operator confirmation creates AccessEvent and consumes dynamic nonce atomically
    ev, created = record_access_event(
        access_pass=p,
        access_point=topology["ap_a"],
        event_type=AccessEvent.EventType.ENTRY,
        qr_validation=outcome.validation,
        operator=officer_user,
    )
    assert created is True
    assert AccessEvent.objects.filter(access_pass=p).count() == 1

    # 3. Replaying the same dynamic QR token fails with TOKEN_ALREADY_USED
    replay = validate_qr_token(
        raw_token_or_url=dyn["verification_url"],
        checked_by=officer_user,
        access_point=topology["ap_a"],
        intended_direction="EXIT",
    )
    assert replay.is_valid is False
    assert replay.reason_code == QRValidation.ReasonCode.TOKEN_ALREADY_USED


@pytest.mark.django_db
def test_zone_policy_realtime_expiry_antipassback_and_onetime_used(
    reception_user, hr_user, sec_admin, officer_user, employee, visitor, department, topology
):
    # Multi-use permanent pass restricted to Zone A with Anti-passback
    perm = create_pass(
        actor=hr_user,
        pass_type=Pass.PassType.PERMANENT,
        pass_number="APB-001",
        employee=employee,
        department=department,
        qr_mode=Pass.QRMode.STATIC,
        access_policy=topology["policy_a"],
    )
    _t, _s, perm_url = issue_qr_token(access_pass=perm, actor=hr_user, mode=Pass.QRMode.STATIC)

    # Unauthorized Zone B rejected
    zone_fail = validate_qr_token(raw_token_or_url=perm_url, checked_by=officer_user, access_point=topology["ap_b"])
    assert zone_fail.is_valid is False
    assert zone_fail.reason_code == QRValidation.ReasonCode.ZONE_NOT_ALLOWED

    # Entry at Zone A succeeds -> record ENTRY -> second ENTRY triggers ANTI_PASSBACK_VIOLATION
    record_access_event(
        access_pass=perm,
        access_point=topology["ap_a"],
        event_type=AccessEvent.EventType.ENTRY,
        operator=officer_user,
    )
    apb_fail = validate_qr_token(
        raw_token_or_url=perm_url,
        checked_by=officer_user,
        access_point=topology["ap_a"],
        intended_direction="ENTRY",
    )
    assert apb_fail.is_valid is False
    assert apb_fail.reason_code == QRValidation.ReasonCode.ANTI_PASSBACK_VIOLATION

    # Occupancy is authoritative for Zone A (all_points_tracked=True) and non-authoritative for Zone B
    occ_a = get_pass_occupancy_status(perm, zone=topology["zone_a"])
    assert occ_a["status"] == "INSIDE"
    assert occ_a["authoritative"] is True
    occ_b = get_pass_occupancy_status(perm, zone=topology["zone_b"])
    assert occ_b["authoritative"] is False

    # Blocking pass immediately invalidates static QR
    block_pass(access_pass=perm, actor=sec_admin, reason="Lost")
    blk = validate_qr_token(raw_token_or_url=perm_url, checked_by=officer_user, access_point=topology["ap_a"])
    assert blk.is_valid is False
    assert blk.reason_code == QRValidation.ReasonCode.PASS_BLOCKED

    # One-time temporary pass transitions to USED after single passage
    temp = create_pass(
        actor=reception_user,
        pass_type=Pass.PassType.TEMPORARY,
        pass_number="ONCE-001",
        visitor=visitor,
        host_employee=employee,
        department=department,
        usage_mode=Pass.UsageMode.ONE_TIME,
        qr_mode=Pass.QRMode.STATIC,
        valid_until=timezone.now() + timedelta(hours=2),
    )
    _tt, _ts, temp_url = issue_qr_token(access_pass=temp, actor=reception_user, mode=Pass.QRMode.STATIC)
    record_access_event(
        access_pass=temp,
        access_point=topology["ap_a"],
        event_type=AccessEvent.EventType.ENTRY,
        operator=officer_user,
    )
    temp.refresh_from_db()
    assert temp.status == Pass.Status.USED
    re_scan = validate_qr_token(raw_token_or_url=temp_url, checked_by=officer_user, access_point=topology["ap_a"])
    assert re_scan.is_valid is False
    assert re_scan.reason_code == QRValidation.ReasonCode.PASS_ALREADY_USED

    # Real-time expiry check catches expired pass even before Celery runs
    expired_temp = create_pass(
        actor=reception_user,
        pass_type=Pass.PassType.TEMPORARY,
        pass_number="EXP-RT-001",
        visitor=visitor,
        host_employee=employee,
        department=department,
        valid_from=timezone.now() - timedelta(hours=3),
        valid_until=timezone.now() - timedelta(minutes=5),
    )
    _et, _es, exp_url = issue_qr_token(access_pass=expired_temp, actor=reception_user, mode=Pass.QRMode.STATIC)
    exp_check = validate_qr_token(raw_token_or_url=exp_url, checked_by=officer_user, access_point=topology["ap_a"])
    assert exp_check.is_valid is False
    assert exp_check.reason_code == QRValidation.ReasonCode.PASS_EXPIRED
