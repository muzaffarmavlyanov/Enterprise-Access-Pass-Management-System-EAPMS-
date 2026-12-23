"""Tests for full Web UI CRUD workflows (Users, Org Structure, Employees, Organizations, Visitors, Access Topology, Integrations)."""
import pytest

from apps.access_control.models import AccessPoint, AccessPolicy, AccessZone
from apps.accounts.models import User, UserRole
from apps.departments.models import Department
from apps.employees.models import Employee
from apps.integrations.models import Integration
from apps.visitors.models import Organization, Visitor


@pytest.mark.django_db
def test_system_admin_full_web_ui_crud_workflows(client, sys_admin, login_with_mfa):
    login_with_mfa(client, sys_admin)

    # 1. Create Department (Org Structure)
    r = client.post("/departments/create/", {"code": "OPS-01", "name": "Операционный блок", "is_active": "on"})
    assert r.status_code == 302
    dept = Department.objects.get(code="OPS-01")
    assert client.get("/departments/").status_code == 200

    # 2. Create Employee
    r = client.post(
        "/employees/create/",
        {
            "full_name": "Рахимов Олим",
            "employee_code": "EMP-501",
            "position": "Инженер",
            "department": str(dept.pk),
            "is_active": "on",
        },
    )
    assert r.status_code == 302
    assert Employee.objects.filter(employee_code="EMP-501").exists()

    # 3. Create External Organization & assign Visitor
    r = client.post(
        "/organizations/create/",
        {"name": "АО СтройСервис", "code": "INN-555111", "is_active": "on"},
    )
    assert r.status_code == 302
    org = Organization.objects.get(code="INN-555111")

    r = client.post(
        "/visitors/create/",
        {"full_name": "Юсупов Азиз", "organization_ref": str(org.pk), "is_active": "on"},
    )
    assert r.status_code == 302
    vis = Visitor.objects.get(full_name="Юсупов Азиз")
    assert vis.organization_ref == org
    assert vis.organization == "АО СтройСервис"

    # 4. Create System User via Web UI
    r = client.post(
        "/users/create/",
        {
            "username": "registrar_ui",
            "role": UserRole.PASS_REGISTRAR,
            "password": "RegistrarPass123!",
            "is_active": "on",
        },
    )
    assert r.status_code == 302
    assert User.objects.filter(username="registrar_ui", role=UserRole.PASS_REGISTRAR).exists()
    assert client.get("/users/").status_code == 200

    # 5. Create Zone, Access Point, Policy, and Integration via Web UI
    assert client.post("/access-points/zones/create/", {"code": "Z-MAIN", "name": "Главная зона", "all_points_tracked": "on"}).status_code == 302
    zone = AccessZone.objects.get(code="Z-MAIN")
    assert client.post("/access-points/create/", {"code": "KPP-NEW", "name": "КПП Север", "zone": str(zone.pk)}).status_code == 302
    assert AccessPoint.objects.filter(code="KPP-NEW").exists()
    assert client.post("/access-points/policies/create/", {"name": "Базовая политика", "allowed_zones": [str(zone.pk)], "enforce_anti_passback": "on"}).status_code == 302
    assert AccessPolicy.objects.filter(name="Базовая политика").exists()
    assert client.post("/integrations/create/", {"code": "mock-ui-1", "name": "Mock UI ACS", "adapter_name": "mock_acs", "is_mock": "on"}).status_code == 302
    assert Integration.objects.filter(code="mock-ui-1").exists()


@pytest.mark.security
@pytest.mark.django_db
def test_unauthorized_roles_blocked_from_web_ui_create_forms(client, viewer_user, auditor_user):
    for user in (viewer_user, auditor_user):
        client.force_login(user)
        for path in (
            "/users/",
            "/users/create/",
            "/departments/create/",
            "/employees/create/",
            "/organizations/create/",
            "/visitors/create/",
            "/access-points/create/",
            "/integrations/create/",
        ):
            assert client.get(path).status_code == 403
