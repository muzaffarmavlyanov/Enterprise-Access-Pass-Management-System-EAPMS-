"""Regression tests for P2 architecture, performance, UX, and code cleanliness (architecture-performance-ux-p2)."""
from datetime import timedelta

import pytest
from django.conf import settings
from django.contrib.messages import constants as message_constants
from django.utils import timezone

from apps.access_events.models import AccessEvent
from apps.audit.models import AuditLog
from apps.dashboard import views as dashboard_views
from apps.dashboard.services import get_dashboard_metrics
from apps.departments.models import Department
from apps.employees.models import Employee
from apps.integrations.models import IntegrationCommand
from apps.notifications.models import Notification
from apps.notifications.services import notify_roles, notify_user
from apps.passes.models import Pass
from apps.passes.services import create_pass
from apps.visitors.models import Organization, Visitor


# ---------------------------------------------------------------------------
# Group 1: Notifications Inbox & Integration DLQ Visibility
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_notifications_api_user_isolation_mark_read_and_sidebar_badge(
    client, api_client, viewer_user, hr_user
):
    n1, _ = notify_user(recipient=viewer_user, title="Alert 1", message="Body 1")
    n2, _ = notify_user(recipient=viewer_user, title="Alert 2", message="Body 2")
    other, _ = notify_user(recipient=hr_user, title="HR Only", message="Secret")

    api_client.force_authenticate(user=viewer_user)
    resp = api_client.get("/api/v1/notifications/")
    assert resp.status_code == 200
    ids = {item["id"] for item in resp.json()["results"]}
    assert str(n1.id) in ids and str(n2.id) in ids
    assert str(other.id) not in ids

    # Cannot mark another user's notification read
    assert api_client.post(f"/api/v1/notifications/{other.id}/read/").status_code == 404
    other.refresh_from_db()
    assert other.is_read is False

    # Can mark own notification read
    r_read = api_client.post(f"/api/v1/notifications/{n1.id}/read/")
    assert r_read.status_code == 200
    assert r_read.json()["is_read"] is True

    # Web UI inbox and sidebar unread count badge (1 remaining unread)
    client.force_login(viewer_user)
    web = client.get("/notifications/")
    assert web.status_code == 200
    html = web.content.decode("utf-8")
    assert "Alert 2" in html
    assert "/notifications/" in html

    # Mark all read via API
    r_all = api_client.post("/api/v1/notifications/read-all/")
    assert r_all.status_code == 200
    assert r_all.json()["marked_read"] == 1


@pytest.mark.django_db
def test_integration_dlq_commands_api_rbac_and_filtering(
    api_client, acs_admin, viewer_user, reception_user, mock_integrations
):
    cmd = IntegrationCommand.objects.create(
        integration=mock_integrations["acs"],
        command_type=IntegrationCommand.CommandType.REVOKE_CREDENTIAL,
        payload={"pass_public_id": "APS-DEAD-1"},
        status=IntegrationCommand.Status.DEAD_LETTER,
        retry_count=5,
        last_error="Controller unreachable",
    )

    api_client.force_authenticate(user=viewer_user)
    assert api_client.get("/api/v1/integrations/commands/").status_code == 403

    api_client.force_authenticate(user=reception_user)
    assert api_client.get("/api/v1/integrations/commands/").status_code == 403

    api_client.force_authenticate(user=acs_admin)
    resp = api_client.get("/api/v1/integrations/commands/?status=DEAD_LETTER")
    assert resp.status_code == 200
    results = resp.json()["results"]
    assert any(r["id"] == str(cmd.id) and r["last_error"] == "Controller unreachable" for r in results)


# ---------------------------------------------------------------------------
# Group 2: Query Optimization, Pagination & Report Date Validation
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_dashboard_metrics_30_day_denials_and_annotated_org_visitors_count(
    api_client, hr_user, reception_user, employee, department, topology
):
    p = create_pass(
        actor=hr_user,
        pass_type=Pass.PassType.PERMANENT,
        pass_number="KPI-001",
        employee=employee,
        department=department,
    )
    # One recent denial (within 30 days) and one old denial (45 days ago)
    AccessEvent.objects.create(
        access_pass=p,
        access_point=topology["ap_a"],
        event_type=AccessEvent.EventType.ACCESS_DENIED,
        result=AccessEvent.Result.DENIED,
        timestamp=timezone.now() - timedelta(days=2),
    )
    AccessEvent.objects.create(
        access_pass=p,
        access_point=topology["ap_b"],
        event_type=AccessEvent.EventType.ACCESS_DENIED,
        result=AccessEvent.Result.DENIED,
        timestamp=timezone.now() - timedelta(days=45),
    )
    metrics = get_dashboard_metrics()
    assert metrics["kpis"]["total_passes"] >= 1
    point_names = {row["access_point__name"] for row in metrics["charts"]["denials_by_point"]}
    assert topology["ap_a"].name in point_names
    assert topology["ap_b"].name not in point_names

    # Annotated OrganizationViewSet visitors_count
    org = Organization.objects.create(name="ООО Аннотация", code="ORG-ANN-1")
    Visitor.objects.create(full_name="V1", organization_ref=org, organization=org.name)
    Visitor.objects.create(full_name="V2", organization_ref=org, organization=org.name)
    api_client.force_authenticate(user=reception_user)
    resp = api_client.get("/api/v1/organizations/")
    assert resp.status_code == 200
    matched = [o for o in resp.json()["results"] if o["code"] == "ORG-ANN-1"]
    assert len(matched) == 1
    assert matched[0]["visitors_count"] == 2

    # Bulk notify_roles deduplication
    c1 = notify_roles(roles=[hr_user.role], title="Bulk Test", message="Msg", dedup_key="bulk-key-1")
    c2 = notify_roles(roles=[hr_user.role], title="Bulk Test", message="Msg", dedup_key="bulk-key-1")
    assert c1 >= 1
    assert c2 == 0


@pytest.mark.django_db
def test_web_pagination_and_report_date_validation(
    client, api_client, viewer_user, auditor_user, department
):
    # Create 28 employees -> page 2 should return remaining 3
    Employee.objects.bulk_create(
        [
            Employee(
                full_name=f"Сотрудник {i:02d}",
                employee_code=f"PG-EMP-{i:02d}",
                position="Инженер",
                department=department,
            )
            for i in range(28)
        ]
    )
    client.force_login(viewer_user)
    r_p2 = client.get("/employees/?page=2")
    assert r_p2.status_code == 200
    html = r_p2.content.decode("utf-8")
    assert "2 / 2" in html

    # Malformed date_from returns HTTP 400 instead of 500
    api_client.force_authenticate(user=auditor_user)
    r_bad = api_client.get("/api/v1/reports/?type=passes&date_from=not-a-date")
    assert r_bad.status_code == 400

    r_ok = api_client.get("/api/v1/reports/?type=passes&date_from=2025-01-01&date_to=2030-12-31")
    assert r_ok.status_code == 200


# ---------------------------------------------------------------------------
# Group 3: UX Consistency, Web/API Validation & Audit Parity, Dead Code
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_message_tags_pass_detail_rbac_no_broken_icons_and_dead_views_removed(
    client, viewer_user, hr_user, employee, department
):
    assert settings.MESSAGE_TAGS[message_constants.ERROR] == "danger"

    p = create_pass(
        actor=hr_user,
        pass_type=Pass.PassType.PERMANENT,
        pass_number="UX-001",
        employee=employee,
        department=department,
    )
    client.force_login(viewer_user)
    resp = client.get(f"/passes/{p.public_id}/")
    assert resp.status_code == 200
    html = resp.content.decode("utf-8")
    assert "bootstrap-icons.min.css" not in html
    assert 'name="action" value="revoke"' not in html
    assert 'name="action" value="block"' not in html

    # Dead shadowed views removed from apps/dashboard/views.py
    for dead_name in ("employees_list_view", "visitors_list_view", "access_points_list_view", "integrations_list_view"):
        assert not hasattr(dashboard_views, dead_name)


@pytest.mark.django_db
def test_web_crud_full_clean_and_api_delete_audit_parity(
    client, api_client, hr_user, reception_user, department
):
    # Invalid email rejected via full_clean() on Web UI employee creation
    client.force_login(hr_user)
    r_bad_email = client.post(
        "/employees/create/",
        {
            "full_name": "Bad Email User",
            "employee_code": "BAD-EMAIL-1",
            "position": "Tester",
            "department": str(department.pk),
            "email": "not-an-email",
            "is_active": "on",
        },
    )
    assert r_bad_email.status_code == 200
    assert not Employee.objects.filter(employee_code="BAD-EMAIL-1").exists()

    # API DELETE on Department, Employee, Organization, Visitor writes AuditLog entries
    api_client.force_authenticate(user=hr_user)
    dept2 = Department.objects.create(name="Временный отдел", code="TMP-DEL-1")
    emp2 = Employee.objects.create(full_name="Del Emp", employee_code="DEL-EMP-1", position="P", department=dept2)
    assert api_client.delete(f"/api/v1/employees/{emp2.pk}/").status_code == 204
    assert AuditLog.objects.filter(action="EMPLOYEE_DELETED", object_id=str(emp2.pk)).exists()

    assert api_client.delete(f"/api/v1/departments/{dept2.pk}/").status_code == 204
    assert AuditLog.objects.filter(action="DEPARTMENT_DELETED", object_id=str(dept2.pk)).exists()

    api_client.force_authenticate(user=reception_user)
    org2 = Organization.objects.create(name="Del Org", code="DEL-ORG-1")
    vis2 = Visitor.objects.create(full_name="Del Vis", organization_ref=org2, organization=org2.name)
    assert api_client.delete(f"/api/v1/visitors/{vis2.pk}/").status_code == 204
    assert AuditLog.objects.filter(action="VISITOR_DELETED", object_id=str(vis2.pk)).exists()

    assert api_client.delete(f"/api/v1/organizations/{org2.pk}/").status_code == 204
    assert AuditLog.objects.filter(action="ORGANIZATION_DELETED", object_id=str(org2.pk)).exists()
