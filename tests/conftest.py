"""Shared pytest fixtures for EAPMS test suite."""
from datetime import timedelta

import pytest
from django.utils import timezone
from rest_framework.test import APIClient

from apps.access_control.models import (
    AccessController,
    AccessPoint,
    AccessPolicy,
    AccessZone,
    Building,
    Site,
)
from apps.accounts.models import User, UserRole
from apps.departments.models import Department
from apps.employees.models import Employee
from apps.integrations.models import Integration
from apps.visitors.models import Visitor


@pytest.fixture
def make_user(db):
    def _make(username: str, role: str, password: str = "StrongPass123!", can_view_video: bool = False):
        return User.objects.create_user(
            username=username,
            email=f"{username}@company.local",
            password=password,
            role=role,
            can_view_video=can_view_video,
        )

    return _make


@pytest.fixture
def sys_admin(make_user):
    return make_user("sysadmin", UserRole.SYSTEM_ADMIN, can_view_video=True)


@pytest.fixture
def sec_admin(make_user):
    return make_user("secadmin", UserRole.SECURITY_ADMIN, can_view_video=True)


@pytest.fixture
def hr_user(make_user):
    return make_user("hrmanager", UserRole.HR_MANAGER)


@pytest.fixture
def reception_user(make_user):
    return make_user("reception", UserRole.RECEPTION)


@pytest.fixture
def officer_user(make_user):
    return make_user("officer", UserRole.SECURITY_OFFICER)


@pytest.fixture
def acs_admin(make_user):
    return make_user("acsadmin", UserRole.ACCESS_CONTROL_ADMIN, can_view_video=True)


@pytest.fixture
def auditor_user(make_user):
    return make_user("auditor", UserRole.AUDITOR)


@pytest.fixture
def viewer_user(make_user):
    return make_user("viewer", UserRole.VIEWER)


@pytest.fixture
def api_client():
    return APIClient()


@pytest.fixture
def department(db):
    return Department.objects.create(name="Отдел разработки", code="DEV-01")


@pytest.fixture
def employee(db, department):
    return Employee.objects.create(
        full_name="Иванов Иван Иванович",
        employee_code="EMP-001",
        position="Старший инженер",
        department=department,
        email="ivanov@company.local",
    )


@pytest.fixture
def visitor(db):
    return Visitor.objects.create(
        full_name="Петров Пётр Петрович",
        organization="ООО Партнёр",
        phone="+998901234567",
    )


@pytest.fixture
def topology(db):
    site = Site.objects.create(name="Главный кампус", code="SITE-HQ")
    building = Building.objects.create(site=site, name="Корпус А", code="BLD-A")
    zone_a = AccessZone.objects.create(building=building, name="Офисная зона A", code="ZONE-A", all_points_tracked=True)
    zone_b = AccessZone.objects.create(building=building, name="Серверная зона B", code="ZONE-B", all_points_tracked=False)
    ctrl = AccessController.objects.create(name="Mock Controller 1", code="CTRL-1", vendor="MOCK")
    ap_a = AccessPoint.objects.create(
        zone=zone_a,
        controller=ctrl,
        name="КПП-1 Главный",
        code="KPP-1",
        vms_camera_id="CAM-KPP-1",
    )
    ap_b = AccessPoint.objects.create(
        zone=zone_b,
        controller=ctrl,
        name="Серверная дверь",
        code="SRV-1",
    )
    policy_a = AccessPolicy.objects.create(name="Только зона A (APB)", enforce_anti_passback=True)
    policy_a.allowed_zones.add(zone_a)
    return {
        "site": site,
        "building": building,
        "zone_a": zone_a,
        "zone_b": zone_b,
        "controller": ctrl,
        "ap_a": ap_a,
        "ap_b": ap_b,
        "policy_a": policy_a,
    }


@pytest.fixture
def mock_integrations(db):
    acs = Integration.objects.create(
        name="Mock ACS Reference",
        code="mock-acs-1",
        integration_type=Integration.IntegrationType.ACS,
        adapter_name="mock_acs",
        is_mock=True,
        webhook_secret="super-secret-webhook-key-32-bytes",
    )
    vms = Integration.objects.create(
        name="Mock VMS Reference",
        code="mock-vms-1",
        integration_type=Integration.IntegrationType.VMS,
        adapter_name="mock_vms",
        is_mock=True,
        config={"base_url": "https://vms.company.local/archive"},
    )
    return {"acs": acs, "vms": vms}


@pytest.fixture
def future_dt():
    return timezone.now() + timedelta(days=5)


@pytest.fixture
def login_with_mfa():
    """Log a user into a Django test client and mark a confirmed TOTP device verified in session."""
    from django_otp import DEVICE_ID_SESSION_KEY
    from django_otp.plugins.otp_totp.models import TOTPDevice

    def _login(client_obj, user):
        device, _ = TOTPDevice.objects.get_or_create(user=user, name="default", defaults={"confirmed": True})
        if not device.confirmed:
            device.confirmed = True
            device.save(update_fields=["confirmed"])
        client_obj.force_login(user)
        session = client_obj.session
        session[DEVICE_ID_SESSION_KEY] = device.persistent_id
        session.save()
        return device

    return _login
