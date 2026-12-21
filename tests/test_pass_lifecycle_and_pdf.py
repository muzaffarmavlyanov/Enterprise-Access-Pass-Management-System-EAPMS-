"""Tests for permanent/temporary pass lifecycle, cryptographic IDs, renewal, and ReportLab PDF generation."""
import re
from datetime import timedelta
from unittest.mock import patch

import pytest
from django.core.exceptions import ValidationError
from django.utils import timezone

from apps.passes.models import Pass, generate_pass_id
from apps.passes.services import block_pass, create_pass, renew_pass, revoke_pass, unblock_pass


@pytest.mark.django_db
def test_cryptographic_public_id_format_and_collision_retry(hr_user, employee, department):
    p1 = create_pass(
        actor=hr_user,
        pass_type=Pass.PassType.PERMANENT,
        pass_number="ID-001",
        employee=employee,
        department=department,
    )
    assert re.fullmatch(r"APS-[0-9A-F]{32}", p1.public_id)

    # Simulate collision on initial save followed by fresh ID on retry
    fresh_id = generate_pass_id()
    with patch("apps.passes.models.generate_pass_id", side_effect=[fresh_id]):
        p2 = Pass(
            pass_type=Pass.PassType.PERMANENT,
            pass_number="ID-002",
            employee=employee,
            department=department,
            public_id=p1.public_id,
        )
        p2.save()
        assert p2.public_id == fresh_id
        assert p2.public_id != p1.public_id


@pytest.mark.django_db
def test_permanent_pass_block_unblock_renew_and_irreversible_revoke(
    api_client, hr_user, sec_admin, employee, department, future_dt
):
    p = create_pass(
        actor=hr_user,
        pass_type=Pass.PassType.PERMANENT,
        pass_number="PERM-100",
        employee=employee,
        department=department,
    )
    assert p.status == Pass.Status.ACTIVE

    p = block_pass(access_pass=p, actor=sec_admin, reason="Security review")
    assert p.status == Pass.Status.BLOCKED

    p = unblock_pass(access_pass=p, actor=sec_admin, reason="Cleared")
    assert p.status == Pass.Status.ACTIVE

    p = renew_pass(access_pass=p, new_valid_until=future_dt, actor=hr_user, reason="Extended")
    assert p.valid_until == future_dt

    p = revoke_pass(access_pass=p, actor=sec_admin, reason="Terminated")
    assert p.status == Pass.Status.REVOKED
    assert p.qr_tokens.filter(is_revoked=False).count() == 0

    with pytest.raises(ValidationError):
        unblock_pass(access_pass=p, actor=sec_admin)
    with pytest.raises(ValidationError):
        renew_pass(access_pass=p, new_valid_until=future_dt + timedelta(days=10), actor=hr_user)


@pytest.mark.django_db
def test_pdf_generation_for_permanent_and_temporary_passes(
    api_client, hr_user, reception_user, employee, visitor, department, future_dt
):
    perm = create_pass(
        actor=hr_user,
        pass_type=Pass.PassType.PERMANENT,
        pass_number="PDF-PERM-1",
        employee=employee,
        department=department,
    )
    temp = create_pass(
        actor=reception_user,
        pass_type=Pass.PassType.TEMPORARY,
        pass_number="PDF-TEMP-1",
        visitor=visitor,
        host_employee=employee,
        visit_purpose="Аудит",
        department=department,
        usage_mode=Pass.UsageMode.ONE_TIME,
        valid_until=future_dt,
    )

    api_client.force_authenticate(user=hr_user)
    for obj in (perm, temp):
        resp = api_client.get(f"/api/v1/passes/{obj.public_id}/pdf/")
        assert resp.status_code == 200
        assert resp["Content-Type"] == "application/pdf"
        content = b"".join(resp.streaming_content)
        assert content.startswith(b"%PDF-")
        assert len(content) > 500
