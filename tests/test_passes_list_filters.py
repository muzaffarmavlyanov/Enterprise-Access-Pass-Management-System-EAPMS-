"""Tests for visitor company column, full-field filtering, and pagination preservation on /passes/."""
from datetime import timedelta

import pytest
from django.utils import timezone

from apps.passes.models import Pass
from apps.passes.services import block_pass, create_pass
from apps.visitors.models import Organization, Visitor


@pytest.mark.django_db
def test_passes_list_displays_visitor_company_and_supports_all_field_filters(
    client, viewer_user, hr_user, reception_user, sec_admin, employee, department
):
    now = timezone.now()
    org_a = Organization.objects.create(name="ООО Альфа Строй", code="FLT-ORG-A")
    org_b = Organization.objects.create(name="АО Бета Сервис", code="FLT-ORG-B")
    vis_a = Visitor.objects.create(full_name="Сидоров Алексей", organization_ref=org_a, organization=org_a.name)
    vis_b = Visitor.objects.create(full_name="Кузнецова Мария", organization_ref=org_b, organization=org_b.name)

    p_emp = create_pass(
        actor=hr_user,
        pass_type=Pass.PassType.PERMANENT,
        pass_number="FLT-PERM-01",
        employee=employee,
        department=department,
        qr_mode=Pass.QRMode.STATIC,
        valid_until=now + timedelta(days=90),
    )
    p_a = create_pass(
        actor=reception_user,
        pass_type=Pass.PassType.TEMPORARY,
        pass_number="FLT-TEMP-A1",
        visitor=vis_a,
        department=department,
        usage_mode=Pass.UsageMode.ONE_TIME,
        qr_mode=Pass.QRMode.DYNAMIC,
        valid_until=now + timedelta(days=10),
    )
    p_b = create_pass(
        actor=reception_user,
        pass_type=Pass.PassType.TEMPORARY,
        pass_number="FLT-TEMP-B1",
        visitor=vis_b,
        usage_mode=Pass.UsageMode.MULTI_USE,
        qr_mode=Pass.QRMode.STATIC,
        valid_until=now + timedelta(days=40),
    )
    block_pass(access_pass=p_b, actor=sec_admin, reason="Test block")

    client.force_login(viewer_user)

    # Company column displays visitor organization
    r_all = client.get("/passes/")
    assert r_all.status_code == 200
    body_all = r_all.content.decode("utf-8")
    assert "ООО Альфа Строй" in body_all
    assert "АО Бета Сервис" in body_all

    # Filter by visitor organization
    r_org = client.get(f"/passes/?organization={org_a.pk}")
    body_org = r_org.content.decode("utf-8")
    assert "FLT-TEMP-A1" in body_org
    assert "FLT-TEMP-B1" not in body_org
    assert "FLT-PERM-01" not in body_org

    # Filter by pass_number, public_id, holder, pass_type, usage_mode, qr_mode, status, department
    assert "FLT-TEMP-A1" in client.get("/passes/?pass_number=TEMP-A1").content.decode("utf-8")
    assert "FLT-TEMP-B1" not in client.get("/passes/?pass_number=TEMP-A1").content.decode("utf-8")

    assert "FLT-PERM-01" in client.get(f"/passes/?public_id={p_emp.public_id[:12]}").content.decode("utf-8")
    assert "FLT-TEMP-A1" in client.get("/passes/?holder=Сидоров").content.decode("utf-8")
    assert "FLT-TEMP-B1" not in client.get("/passes/?holder=Сидоров").content.decode("utf-8")

    r_combo = client.get(
        f"/passes/?pass_type=TEMPORARY&usage_mode=ONE_TIME&qr_mode=DYNAMIC&status=ACTIVE&department={department.pk}"
    )
    body_combo = r_combo.content.decode("utf-8")
    assert "FLT-TEMP-A1" in body_combo
    assert "FLT-TEMP-B1" not in body_combo

    # Filter by valid_until date range
    d_from = (now + timedelta(days=5)).date().isoformat()
    d_to = (now + timedelta(days=15)).date().isoformat()
    body_dates = client.get(f"/passes/?valid_until_from={d_from}&valid_until_to={d_to}").content.decode("utf-8")
    assert "FLT-TEMP-A1" in body_dates
    assert "FLT-TEMP-B1" not in body_dates

    # Malformed UUID and date inputs must return HTTP 200 without crashing
    r_bad = client.get("/passes/?organization=not-a-uuid&department=bad&valid_until_from=invalid&valid_until_to=99-99")
    assert r_bad.status_code == 200


@pytest.mark.django_db
def test_passes_list_pagination_preserves_active_filters(client, viewer_user, reception_user):
    now = timezone.now()
    org = Organization.objects.create(name="ООО Пагинация", code="PAG-ORG-1")
    vis = Visitor.objects.create(full_name="Посетитель Тест", organization_ref=org, organization=org.name)

    for idx in range(28):
        create_pass(
            actor=reception_user,
            pass_type=Pass.PassType.TEMPORARY,
            pass_number=f"PAG-PASS-{idx:03d}",
            visitor=vis,
            valid_until=now + timedelta(days=10),
        )

    client.force_login(viewer_user)
    r1 = client.get(f"/passes/?organization={org.pk}")
    assert r1.status_code == 200
    html1 = r1.content.decode("utf-8")
    assert f"organization={org.pk}&amp;page=2" in html1 or f"organization={org.pk}&page=2" in html1

    r2 = client.get(f"/passes/?organization={org.pk}&page=2")
    assert r2.status_code == 200
    assert "2 / 2" in r2.content.decode("utf-8")
