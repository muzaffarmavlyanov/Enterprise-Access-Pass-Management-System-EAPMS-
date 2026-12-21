"""Tests for 8-role RBAC, TOTP MFA enforcement, rate limiting, Maker-Checker, AuditLog immutability, and Notifications."""
import pytest
from django.core.exceptions import PermissionDenied, ValidationError
from django_otp.plugins.otp_totp.models import TOTPDevice

from apps.accounts.models import CriticalActionApproval, UserRole
from apps.accounts.services import request_critical_action
from apps.audit.models import AuditLog
from apps.audit.services import log_audit_event
from apps.notifications.models import Notification
from apps.notifications.services import notify_user
from apps.passes.models import Pass
from apps.passes.services import create_pass


@pytest.mark.security
@pytest.mark.django_db
def test_rbac_blocks_reception_and_viewer_from_revoking_permanent_pass(
    api_client, hr_user, reception_user, viewer_user, employee, department
):
    p = create_pass(
        actor=hr_user,
        pass_type=Pass.PassType.PERMANENT,
        pass_number="PERM-RBAC-1",
        employee=employee,
        department=department,
    )
    for unauthorized in (reception_user, viewer_user):
        api_client.force_authenticate(user=unauthorized)
        resp = api_client.post(f"/api/v1/passes/{p.public_id}/revoke/", {"reason": "test"})
        assert resp.status_code == 403


@pytest.mark.security
@pytest.mark.django_db
def test_auditor_read_only_on_audit_and_forbidden_on_mutations(api_client, auditor_user, sec_admin):
    entry = log_audit_event(
        actor=sec_admin,
        action="TEST_ACTION",
        object_type="Pass",
        object_id="APS-123",
    )
    api_client.force_authenticate(user=auditor_user)
    assert api_client.get("/api/v1/audit/").status_code == 200
    assert api_client.delete(f"/api/v1/audit/{entry.id}/").status_code in (403, 405)
    assert api_client.patch(f"/api/v1/audit/{entry.id}/", {"action": "HACK"}).status_code in (403, 405)


@pytest.mark.security
@pytest.mark.django_db
def test_audit_log_immutability_and_secret_masking(sec_admin):
    entry = log_audit_event(
        actor=sec_admin,
        action="SECRET_TEST",
        object_type="User",
        object_id=str(sec_admin.pk),
        new_values={"password": "PlainPassword123", "raw_token": "abc.def", "safe": "visible"},
    )
    assert entry.new_values["password"] == "***REDACTED***"
    assert entry.new_values["raw_token"] == "***REDACTED***"
    assert entry.new_values["safe"] == "visible"

    with pytest.raises(PermissionDenied):
        entry.description = "tampered"
        entry.save()

    with pytest.raises(PermissionDenied):
        entry.delete()

    with pytest.raises(PermissionDenied):
        AuditLog.objects.filter(pk=entry.pk).update(description="tampered")


@pytest.mark.security
@pytest.mark.django_db
def test_maker_checker_blocks_self_approval_and_allows_second_admin(sec_admin, sys_admin):
    approval = request_critical_action(
        requested_by=sec_admin,
        action_type=CriticalActionApproval.ActionType.REVOKE_PERMANENT_PASS,
        target_object_type="Pass",
        target_object_id="APS-0001",
        reason="Lost badge",
    )
    with pytest.raises(ValidationError):
        approval.approve(sec_admin, comment="Self-approval attempt")

    approval.approve(sys_admin, comment="Approved by second admin")
    approval.refresh_from_db()
    assert approval.status == CriticalActionApproval.Status.APPROVED
    assert approval.approved_by == sys_admin


@pytest.mark.security
@pytest.mark.django_db
def test_privileged_role_mfa_middleware_blocks_unverified_api_and_redirects_ui(client, sys_admin):
    TOTPDevice.objects.create(user=sys_admin, name="default", confirmed=True)
    client.force_login(sys_admin)

    ui_resp = client.get("/")
    assert ui_resp.status_code == 302
    assert "/accounts/mfa/verify/" in ui_resp["Location"]

    api_resp = client.get("/api/v1/passes/")
    assert api_resp.status_code == 403
    assert api_resp.json()["code"] == "MFA_REQUIRED"


@pytest.mark.security
@pytest.mark.django_db
def test_login_rate_limiting(client, hr_user, settings):
    settings.LOGIN_RATE_LIMIT_MAX_ATTEMPTS = 2
    for _ in range(2):
        r = client.post("/accounts/login/", {"username": hr_user.username, "password": "wrong"})
        assert r.status_code == 401
    r3 = client.post("/accounts/login/", {"username": hr_user.username, "password": "wrong"})
    assert r3.status_code == 429


@pytest.mark.django_db
def test_notification_deduplication(sec_admin):
    n1, c1 = notify_user(recipient=sec_admin, title="Alert", message="Msg", dedup_key="key-1")
    n2, c2 = notify_user(recipient=sec_admin, title="Alert", message="Msg", dedup_key="key-1")
    assert c1 is True
    assert c2 is False
    assert n1.id == n2.id
    assert Notification.objects.filter(recipient=sec_admin, dedup_key="key-1").count() == 1
