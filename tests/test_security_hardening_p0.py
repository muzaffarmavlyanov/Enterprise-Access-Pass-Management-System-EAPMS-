"""Regression tests for P0 security hardening (security-hardening-p0)."""
import base64
import io
from datetime import timedelta
from pathlib import Path

import pytest
from django.conf import settings
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.test import override_settings
from django.utils import timezone
from django_otp.plugins.otp_totp.models import TOTPDevice
from openpyxl import load_workbook

from apps.accounts.models import CriticalActionApproval
from apps.access_events.models import AccessEvent
from apps.access_events.services import record_access_event
from apps.audit.models import AuditLog
from apps.passes.models import Pass
from apps.passes.services import block_pass, create_pass, revoke_pass, unblock_pass
from apps.qr_validation.models import QRValidation
from apps.qr_validation.services import generate_dynamic_qr, validate_qr_token
from apps.qr_validation.signing import sign_qr_payload


# ---------------------------------------------------------------------------
# Group 1: Auth, MFA, Login Redirect & Trusted-Proxy Client IP
# ---------------------------------------------------------------------------


@pytest.mark.security
@pytest.mark.django_db
def test_mfa_setup_never_discloses_secret_after_confirmation_and_rate_limits(client, sys_admin, login_with_mfa):
    cache.clear()
    device = TOTPDevice.objects.create(user=sys_admin, name="default", confirmed=True)
    secret_uri = device.config_url

    # Unverified session with confirmed device MUST be redirected to /accounts/mfa/verify/ without leaking config_url
    client.force_login(sys_admin)
    resp = client.get("/accounts/mfa/setup/")
    assert resp.status_code == 302
    assert resp.url == "/accounts/mfa/verify/"
    assert secret_uri.encode() not in resp.content

    # Verified session with confirmed device MUST NOT disclose config_url or QR code
    login_with_mfa(client, sys_admin)
    resp_verified = client.get("/accounts/mfa/setup/")
    assert resp_verified.status_code == 200
    body_verified = resp_verified.content.decode("utf-8")
    assert "otpauth://" not in body_verified
    assert "data:image/png;base64," not in body_verified


@pytest.mark.security
@pytest.mark.django_db
def test_mfa_setup_displays_qr_code_for_unenrolled_user(client, sec_admin):
    client.force_login(sec_admin)
    resp = client.get("/accounts/mfa/setup/")
    assert resp.status_code == 200
    body = resp.content.decode("utf-8")
    assert "data:image/png;base64," in body
    assert "otpauth://" in body


@pytest.mark.security
@pytest.mark.django_db
def test_mfa_setup_post_rate_limiting(client, sec_admin):
    cache.clear()
    client.force_login(sec_admin)
    max_attempts = int(getattr(settings, "LOGIN_RATE_LIMIT_MAX_ATTEMPTS", 5))
    for _ in range(max_attempts):
        r = client.post("/accounts/mfa/setup/", {"token": "000000"})
        assert r.status_code == 400
    r_locked = client.post("/accounts/mfa/setup/", {"token": "000000"})
    assert r_locked.status_code == 429


@pytest.mark.security
@pytest.mark.django_db
def test_privileged_role_mfa_enforced_even_without_device_and_no_basic_auth(client, api_client, sys_admin):
    # Unenrolled privileged user redirected on Web UI and blocked with 403 MFA_REQUIRED on API
    client.force_login(sys_admin)
    web_resp = client.get("/")
    assert web_resp.status_code == 302
    assert web_resp.url == "/accounts/mfa/setup/"

    api_resp = client.get("/api/v1/passes/")
    assert api_resp.status_code == 403
    assert api_resp.json()["code"] == "MFA_REQUIRED"

    # HTTP Basic Auth must not authenticate privileged users on DRF API
    creds = base64.b64encode(b"sysadmin:StrongPass123!").decode("ascii")
    basic_resp = api_client.get("/api/v1/passes/", HTTP_AUTHORIZATION=f"Basic {creds}")
    assert basic_resp.status_code in {401, 403}


@pytest.mark.security
@pytest.mark.django_db
def test_login_open_redirect_blocked_and_safe_next_allowed(client, viewer_user):
    cache.clear()
    r_evil = client.post(
        "/accounts/login/",
        {"username": viewer_user.username, "password": "StrongPass123!", "next": "https://evil.example/phish"},
    )
    assert r_evil.status_code == 302
    assert r_evil.url == "/"

    client.post("/accounts/logout/")
    r_proto_rel = client.post(
        "/accounts/login/",
        {"username": viewer_user.username, "password": "StrongPass123!", "next": "//evil.example/phish"},
    )
    assert r_proto_rel.status_code == 302
    assert r_proto_rel.url == "/"

    client.post("/accounts/logout/")
    r_ok = client.post(
        "/accounts/login/",
        {"username": viewer_user.username, "password": "StrongPass123!", "next": "/passes/"},
    )
    assert r_ok.status_code == 302
    assert r_ok.url == "/passes/"


@pytest.mark.security
@pytest.mark.django_db
def test_trusted_proxy_ip_extraction_blocks_xff_spoofing(client, viewer_user):
    cache.clear()
    # Untrusted REMOTE_ADDR: X-Forwarded-For MUST be ignored
    with override_settings(TRUSTED_PROXY_NETWORKS=["127.0.0.1/32"]):
        client.post(
            "/accounts/login/",
            {"username": viewer_user.username, "password": "WrongPassword!"},
            REMOTE_ADDR="198.51.100.5",
            HTTP_X_FORWARDED_FOR="203.0.113.99",
        )
        log = AuditLog.objects.filter(action="LOGIN_FAILED", object_id=viewer_user.username).first()
        assert log is not None
        assert log.ip_address == "198.51.100.5"

        # Trusted REMOTE_ADDR (proxy): X-Forwarded-For client IP is accepted
        client.post(
            "/accounts/login/",
            {"username": viewer_user.username, "password": "StrongPass123!"},
            REMOTE_ADDR="127.0.0.1",
            HTTP_X_FORWARDED_FOR="203.0.113.42",
        )
        ok_log = AuditLog.objects.filter(action="LOGIN_SUCCESS", object_id=str(viewer_user.pk)).first()
        assert ok_log is not None
        assert ok_log.ip_address == "203.0.113.42"


# ---------------------------------------------------------------------------
# Group 2: PassViewSet Lock-Down, QR Reissue Guards & Maker-Checker Binding
# ---------------------------------------------------------------------------


@pytest.mark.security
@pytest.mark.django_db
def test_pass_viewset_disallows_patch_put_delete_and_guards_reissue_qr(
    api_client, hr_user, reception_user, sec_admin, employee, department
):
    p = create_pass(
        actor=hr_user,
        pass_type=Pass.PassType.PERMANENT,
        pass_number="SEC-PASS-001",
        employee=employee,
        department=department,
    )

    # Raw PATCH, PUT, DELETE must return 405 Method Not Allowed
    api_client.force_authenticate(user=hr_user)
    assert api_client.patch(f"/api/v1/passes/{p.public_id}/", {"status": Pass.Status.REVOKED}).status_code == 405
    assert api_client.put(f"/api/v1/passes/{p.public_id}/", {"status": Pass.Status.REVOKED}).status_code == 405
    assert api_client.delete(f"/api/v1/passes/{p.public_id}/").status_code == 405

    # RECEPTION cannot reissue QR for a PERMANENT pass
    api_client.force_authenticate(user=reception_user)
    assert api_client.post(f"/api/v1/passes/{p.public_id}/reissue-qr/").status_code == 403

    # Cannot reissue QR for a BLOCKED or REVOKED pass
    block_pass(access_pass=p, actor=sec_admin, reason="Security hold")
    api_client.force_authenticate(user=hr_user)
    assert api_client.post(f"/api/v1/passes/{p.public_id}/reissue-qr/").status_code == 400


@pytest.mark.security
@pytest.mark.django_db
def test_maker_checker_enforces_object_binding_action_type_and_single_use(
    hr_user, sec_admin, sys_admin, employee, visitor, department, future_dt
):
    p1 = create_pass(
        actor=hr_user,
        pass_type=Pass.PassType.PERMANENT,
        pass_number="MC-001",
        employee=employee,
        department=department,
    )
    p2 = create_pass(
        actor=sec_admin,
        pass_type=Pass.PassType.TEMPORARY,
        pass_number="MC-002",
        visitor=visitor,
        valid_until=future_dt,
    )
    block_pass(access_pass=p1, actor=sec_admin, reason="Hold 1")
    block_pass(access_pass=p2, actor=sec_admin, reason="Hold 2")

    # Approval bound to p1 with UNBLOCK_PASS
    approval = CriticalActionApproval.objects.create(
        action_type=CriticalActionApproval.ActionType.UNBLOCK_PASS,
        target_object_type="Pass",
        target_object_id=p1.public_id,
        reason="Unblock p1",
        requested_by=sec_admin,
    )
    approval.approve(sys_admin, "Approved")

    # Cannot use p1's approval on p2
    with pytest.raises(ValidationError):
        unblock_pass(access_pass=p2, actor=sec_admin, approval=approval)

    # Cannot use UNBLOCK_PASS approval to revoke p1
    with pytest.raises(ValidationError):
        revoke_pass(access_pass=p1, actor=sec_admin, approval=approval)

    # Valid use on p1 succeeds and transitions approval to EXECUTED
    unblocked = unblock_pass(access_pass=p1, actor=sec_admin, approval=approval)
    assert unblocked.status == Pass.Status.ACTIVE
    approval.refresh_from_db()
    assert approval.status == CriticalActionApproval.Status.EXECUTED

    # Replaying already-EXECUTED approval fails
    block_pass(access_pass=p1, actor=sec_admin, reason="Hold again")
    with pytest.raises(ValidationError):
        unblock_pass(access_pass=p1, actor=sec_admin, approval=approval)


# ---------------------------------------------------------------------------
# Group 3: QR Policy Fail-Closed, Anti-Downgrade, Passage Policy & XSS
# ---------------------------------------------------------------------------


@pytest.mark.security
@pytest.mark.django_db
def test_qr_validate_fails_closed_on_unknown_access_point_and_blocks_static_downgrade(
    api_client, officer_user, hr_user, employee, department, topology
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
    token_obj = p.qr_tokens.filter(is_revoked=False).first()

    # Forging a STATIC-mode signed token for a DYNAMIC-mode pass MUST fail with DYNAMIC_QR_REQUIRED
    downgraded_token, _ = sign_qr_payload(token_id=str(token_obj.id), mode=Pass.QRMode.STATIC)
    out = validate_qr_token(raw_token_or_url=downgraded_token, checked_by=officer_user, access_point=topology["ap_a"])
    assert not out.is_valid
    assert out.reason_code == QRValidation.ReasonCode.DYNAMIC_QR_REQUIRED

    # Valid dynamic token with unknown access_point_code MUST fail closed (HTTP 400)
    dyn = generate_dynamic_qr(access_pass=p, actor=hr_user)
    api_client.force_authenticate(user=officer_user)
    resp = api_client.post(
        "/api/v1/qr/validate/",
        {"token": dyn["signed_token"], "access_point_code": "UNKNOWN_GATE_999", "intended_direction": "ENTRY"},
        format="json",
    )
    assert resp.status_code == 400
    assert resp.json()["valid"] is False
    assert resp.json()["reason_code"] == "ACCESS_POINT_INVALID"


@pytest.mark.security
@pytest.mark.django_db
def test_record_access_event_enforces_expiry_zone_policy_and_qr_validation_linkage(
    hr_user, reception_user, officer_user, employee, visitor, department, topology, future_dt
):
    # 1. Forbidden zone rejected on record_access_event
    p_zone = create_pass(
        actor=hr_user,
        pass_type=Pass.PassType.PERMANENT,
        pass_number="AE-ZONE-1",
        employee=employee,
        department=department,
        access_policy=topology["policy_a"],
    )
    with pytest.raises(ValidationError):
        record_access_event(
            access_pass=p_zone,
            access_point=topology["ap_b"],  # Zone B not in policy_a
            event_type=AccessEvent.EventType.ENTRY,
            operator=officer_user,
        )

    # 2. Expired pass rejected on record_access_event
    p_exp = create_pass(
        actor=reception_user,
        pass_type=Pass.PassType.TEMPORARY,
        pass_number="AE-EXP-1",
        visitor=visitor,
        valid_from=timezone.now() - timedelta(hours=3),
        valid_until=timezone.now() - timedelta(minutes=5),
    )
    with pytest.raises(ValidationError):
        record_access_event(
            access_pass=p_exp,
            access_point=topology["ap_a"],
            event_type=AccessEvent.EventType.ENTRY,
            operator=officer_user,
        )

    # 3. Failed or mismatched QRValidation rejected on record_access_event
    p_other = create_pass(
        actor=reception_user,
        pass_type=Pass.PassType.TEMPORARY,
        pass_number="AE-OTH-1",
        visitor=visitor,
        valid_until=future_dt,
    )
    bad_val = QRValidation.objects.create(
        access_pass=p_zone,
        result=QRValidation.Result.INVALID,
        reason_code=QRValidation.ReasonCode.ZONE_NOT_ALLOWED,
    )
    with pytest.raises(ValidationError):
        record_access_event(
            access_pass=p_zone,
            access_point=topology["ap_a"],
            event_type=AccessEvent.EventType.ENTRY,
            qr_validation=bad_val,
            operator=officer_user,
        )

    other_val = QRValidation.objects.create(
        access_pass=p_other,
        result=QRValidation.Result.VALID,
        reason_code=QRValidation.ReasonCode.OK,
    )
    with pytest.raises(ValidationError):
        record_access_event(
            access_pass=p_zone,
            access_point=topology["ap_a"],
            event_type=AccessEvent.EventType.ENTRY,
            qr_validation=other_val,
            operator=officer_user,
        )


@pytest.mark.security
def test_qr_scanner_js_uses_safe_dom_apis_without_innerhtml():
    js_path = Path(settings.BASE_DIR) / "static" / "js" / "qr_scanner.js"
    content = js_path.read_text(encoding="utf-8")
    assert "innerHTML" not in content
    assert "textContent" in content


# ---------------------------------------------------------------------------
# Group 4: Reports Audit RBAC, Formula Neutralization & Docker Config
# ---------------------------------------------------------------------------


@pytest.mark.security
@pytest.mark.django_db
def test_reports_audit_rbac_and_spreadsheet_formula_neutralization(
    api_client, hr_user, acs_admin, auditor_user, reception_user, department, future_dt
):
    # HR_MANAGER and ACCESS_CONTROL_ADMIN must be denied type=audit
    api_client.force_authenticate(user=hr_user)
    assert api_client.get("/api/v1/reports/?type=audit&format=csv").status_code == 403

    api_client.force_authenticate(user=acs_admin)
    assert api_client.get("/api/v1/reports/?type=audit&format=csv").status_code == 403

    # AUDITOR is allowed
    api_client.force_authenticate(user=auditor_user)
    assert api_client.get("/api/v1/reports/?type=audit&format=csv").status_code == 200

    # Formula injection payloads neutralized in CSV and XLSX
    from apps.visitors.models import Visitor

    evil_visitor = Visitor.objects.create(
        full_name='=HYPERLINK("http://evil.example","Click")',
        organization="+cmd|' /C calc'!A0",
    )
    create_pass(
        actor=reception_user,
        pass_type=Pass.PassType.TEMPORARY,
        pass_number="FRM-001",
        visitor=evil_visitor,
        department=department,
        valid_until=future_dt,
    )

    csv_resp = api_client.get("/api/v1/reports/?type=passes&format=csv")
    assert csv_resp.status_code == 200
    csv_text = csv_resp.content.decode("utf-8-sig")
    assert '\'=HYPERLINK("http://evil.example","Click")' in csv_text or "'=HYPERLINK" in csv_text

    xlsx_resp = api_client.get("/api/v1/reports/?type=passes&format=xlsx")
    assert xlsx_resp.status_code == 200
    wb = load_workbook(io.BytesIO(xlsx_resp.content))
    ws = wb.active
    all_values = [cell.value for row in ws.iter_rows() for cell in row if isinstance(cell.value, str)]
    assert any(v.startswith("'=HYPERLINK") for v in all_values)


@pytest.mark.security
def test_dockerignore_excludes_env_and_nginx_has_no_env_file():
    base = Path(settings.BASE_DIR)
    dockerignore = base / ".dockerignore"
    assert dockerignore.exists()
    ignore_lines = {line.strip() for line in dockerignore.read_text(encoding="utf-8").splitlines()}
    assert ".env" in ignore_lines
    assert ".env.*" in ignore_lines

    for compose_name in ("docker-compose.yml", "docker-compose-sample.yml"):
        compose_text = (base / compose_name).read_text(encoding="utf-8")
        nginx_section = compose_text.split("  nginx:\n", 1)[1].split("\nvolumes:", 1)[0]
        assert "env_file:" not in nginx_section
        assert "ENABLE_SSL:" in nginx_section
