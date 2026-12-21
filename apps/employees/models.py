"""Employee profile model."""
import uuid

from django.db import models
from django.utils.translation import gettext_lazy as _

from apps.departments.models import Department
from apps.passes.storage import employee_photo_upload_to


class Employee(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    full_name = models.CharField(_("ФИО"), max_length=255, db_index=True)
    employee_code = models.CharField(_("Табельный номер"), max_length=64, unique=True)
    position = models.CharField(_("Должность"), max_length=150)
    department = models.ForeignKey(
        Department,
        on_delete=models.PROTECT,
        related_name="employees",
        verbose_name=_("Подразделение"),
    )
    email = models.EmailField(_("Email"), blank=True)
    phone = models.CharField(_("Телефон"), max_length=32, blank=True)
    photo = models.ImageField(
        _("Фотография"),
        upload_to=employee_photo_upload_to,
        blank=True,
        null=True,
    )
    is_active = models.BooleanField(_("Активен"), default=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Сотрудник")
        verbose_name_plural = _("Сотрудники")
        ordering = ["full_name"]

    def __str__(self) -> str:
        return f"{self.full_name} ({self.employee_code})"
