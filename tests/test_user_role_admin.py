"""Tests for User Management API, expanded roles (PASS_REGISTRAR, ORG_MANAGER), and self-demotion protection."""
from datetime import timedelta

import pytest
from django.utils import timezone

from apps.accounts.models import User, UserRole
from apps.audit.models import AuditLog
from apps.passes.models import Pass


@pytest.mark.security
@pytest.mark.django_db
def test_system_admin_user_management_api_and_self_protection(api_client, sys_admin):
    api_client.force_authenticate(user=sys_admin)

    # Create checkpoint officer user
    resp = api_client.post(
        "/api/v1/users/",
        {
            "username": "kpp_guard_1",
            "email": "guard1@company.local",
            "role": UserRole.SECURITY_OFFICER,
            "password": "GuardStrongPassword123!",
        },
    )
    assert resp.status_code == 201
    user_id = resp.json()["id"]
    assert AuditLog.objects.filter(action="USER_CREATED", object_id=user_id).exists()

    # Reset password redacts plaintext password in audit log
    reset_resp = api_client.post(
        f"/api/v1/users/{user_id}/reset-password/",
        {"password": "NewGuardPassword456!"},
    )
    assert reset_resp.status_code == 200
    audit = AuditLog.objects.filter(action="USER_PASSWORD_RESET", object_id=user_id).first()
    assert audit is not None
    assert audit.new_values["password"] == "***REDACTED***"

    # Self-deactivation and self-demotion are rejected
    assert api_client.patch(f"/api/v1/users/{sys_admin.pk}/", {"is_active": False}).status_code == 400
    assert api_client.patch(f"/api/v1/users/{sys_admin.pk}/", {"role": UserRole.VIEWER}).status_code == 400

    # Role matrix endpoint works
    roles_resp = api_client.get("/api/v1/users/roles/")
    assert roles_resp.status_code == 200
    role_codes = {r["role"] for r in roles_resp.json()}
    assert {UserRole.SYSTEM_ADMIN, UserRole.PASS_REGISTRAR, UserRole.ORG_MANAGER, UserRole.SECURITY_OFFICER}.issubset(role_codes)


@pytest.mark.security
@pytest.mark.django_db
def test_pass_registrar_and_org_manager_role_boundaries(
    api_client, make_user, employee, visitor, department
):
    registrar = make_user("registrar1", UserRole.PASS_REGISTRAR)
    org_mgr = make_user("orgmgr1", UserRole.ORG_MANAGER)

    # PASS_REGISTRAR can create both permanent and temporary passes, but cannot manage users
    api_client.force_authenticate(user=registrar)
    perm_resp = api_client.post(
        "/api/v1/passes/",
        {
            "pass_type": Pass.PassType.PERMANENT,
            "pass_number": "REG-PERM-1",
            "employee": str(employee.pk),
            "department": str(department.pk),
        },
    )
    assert perm_resp.status_code == 201

    temp_resp = api_client.post(
        "/api/v1/passes/",
        {
            "pass_type": Pass.PassType.TEMPORARY,
            "pass_number": "REG-TEMP-1",
            "visitor": str(visitor.pk),
            "host_employee": str(employee.pk),
            "department": str(department.pk),
            "valid_until": (timezone.now() + timedelta(days=1)).isoformat(),
        },
    )
    assert temp_resp.status_code == 201
    assert api_client.get("/api/v1/users/").status_code == 403

    # ORG_MANAGER can create organizations and assign visitors, but cannot validate QR or manage users
    api_client.force_authenticate(user=org_mgr)
    org_resp = api_client.post(
        "/api/v1/organizations/",
        {"name": "ООО Контрагент", "code": "INN-123456789"},
    )
    assert org_resp.status_code == 201
    org_id = org_resp.json()["id"]

    vis_resp = api_client.post(
        "/api/v1/visitors/",
        {"full_name": "Каримов Сардор", "organization_ref": org_id},
    )
    assert vis_resp.status_code == 201
    assert vis_resp.json()["organization"] == "ООО Контрагент"
    assert api_client.post("/api/v1/qr/validate/", {"token": "abc"}).status_code == 403
    assert api_client.get("/api/v1/users/").status_code == 403
