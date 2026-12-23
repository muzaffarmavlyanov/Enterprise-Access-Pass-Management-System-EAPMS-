"""Tests for the idempotent seed_demo_data management command."""
import pytest
from django.core.management import call_command

from apps.accounts.models import User, UserRole
from apps.departments.models import Department
from apps.employees.models import Employee
from apps.passes.models import Pass
from apps.visitors.models import Organization, Visitor


@pytest.mark.django_db
def test_seed_demo_data_creates_expected_entities_and_is_idempotent():
    call_command("seed_demo_data")

    # Main organization + 5 sub-departments
    assert Department.objects.filter(code="HQ-MAIN").exists()
    assert Department.objects.filter(parent__code="HQ-MAIN").count() == 5

    # All 10 RBAC roles present
    seeded_roles = set(User.objects.filter(username__startswith="demo_").values_list("role", flat=True))
    assert seeded_roles == set(UserRole.values)

    # 10 main-org employees, each with a PERMANENT pass
    assert Employee.objects.filter(employee_code__startswith="EMP-HQ-").count() == 10
    assert Pass.objects.filter(pass_number__startswith="DEMO-PERM-", pass_type=Pass.PassType.PERMANENT).count() == 10

    # 4 external organizations, 10 visitors in each (40 total), each with a TEMPORARY pass
    orgs = Organization.objects.filter(code__startswith="INN-30110000")
    assert orgs.count() == 4
    for org in orgs:
        assert org.visitors.count() == 10
    assert Visitor.objects.filter(organization_ref__code__startswith="INN-30110000").count() == 40
    assert Pass.objects.filter(pass_number__startswith="DEMO-TEMP-", pass_type=Pass.PassType.TEMPORARY).count() == 40

    # Every seeded pass has an active QR token
    for p in Pass.objects.filter(pass_number__startswith="DEMO-"):
        assert p.qr_tokens.filter(is_revoked=False).count() == 1

    # Second run must be idempotent (no duplicates)
    call_command("seed_demo_data")
    assert User.objects.filter(username__startswith="demo_").count() == 10
    assert Organization.objects.filter(code__startswith="INN-30110000").count() == 4
    assert Visitor.objects.filter(organization_ref__code__startswith="INN-30110000").count() == 40
    assert Pass.objects.filter(pass_number__startswith="DEMO-").count() == 50
