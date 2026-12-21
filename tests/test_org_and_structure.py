"""Tests for hierarchical Department org structure (cycle protection) and Organization -> Visitor assignment."""
import pytest
from django.core.exceptions import ValidationError

from apps.departments.models import Department
from apps.visitors.models import Organization, Visitor


@pytest.mark.django_db
def test_department_hierarchy_and_cycle_prevention():
    root = Department.objects.create(name="Департамент ИТ", code="IT-ROOT")
    child = Department.objects.create(name="Отдел разработки", code="IT-DEV", parent=root)
    grandchild = Department.objects.create(name="Группа Backend", code="IT-BE", parent=child)

    assert grandchild.full_path == "Департамент ИТ / Отдел разработки / Группа Backend"

    # Self-parent rejected
    with pytest.raises(ValidationError):
        root.parent = root
        root.save()

    # Ancestor cycle rejected
    with pytest.raises(ValidationError):
        root.parent = grandchild
        root.save()


@pytest.mark.django_db
def test_organization_creation_and_visitor_assignment():
    org = Organization.objects.create(
        name="ООО ТехПартнёр",
        code="INN-998877665",
        contact_person="Алиев Рустам",
        phone="+998901112233",
    )
    vis = Visitor.objects.create(full_name="Назаров Тимур", organization_ref=org)
    assert vis.organization == "ООО ТехПартнёр"
    assert org.visitors.count() == 1
