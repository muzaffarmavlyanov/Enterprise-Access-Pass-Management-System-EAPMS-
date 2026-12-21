"""External Organization directory and Visitor profile models."""
import uuid

from django.db import models
from django.utils.translation import gettext_lazy as _

from apps.passes.storage import visitor_photo_upload_to


class Organization(models.Model):
    """External contractor, partner, or guest organization."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(_("Название организации"), max_length=200, unique=True, db_index=True)
    code = models.CharField(_("ИНН / Код"), max_length=64, unique=True, db_index=True)
    contact_person = models.CharField(_("Контактное лицо"), max_length=150, blank=True)
    phone = models.CharField(_("Телефон"), max_length=32, blank=True)
    address = models.CharField(_("Адрес"), max_length=300, blank=True)
    is_active = models.BooleanField(_("Активна"), default=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Организация")
        verbose_name_plural = _("Организации")
        ordering = ["name"]

    def __str__(self) -> str:
        return f"{self.name} ({self.code})"


class Visitor(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    full_name = models.CharField(_("ФИО посетителя"), max_length=255, db_index=True)
    organization_ref = models.ForeignKey(
        Organization,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="visitors",
        verbose_name=_("Организация (справочник)"),
    )
    organization = models.CharField(_("Организация"), max_length=200, blank=True, db_index=True)
    phone = models.CharField(_("Телефон"), max_length=32, blank=True)
    document_reference = models.CharField(
        _("Реквизиты документа (маскированные)"),
        max_length=64,
        blank=True,
        help_text=_("Минимизация ПДн: хранить только серию/последние цифры при необходимости."),
    )
    photo = models.ImageField(
        _("Фотография"),
        upload_to=visitor_photo_upload_to,
        blank=True,
        null=True,
    )
    is_active = models.BooleanField(default=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Посетитель")
        verbose_name_plural = _("Посетители")
        ordering = ["full_name"]

    def save(self, *args, **kwargs):
        if self.organization_ref_id:
            self.organization = self.organization_ref.name
        super().save(*args, **kwargs)

    def __str__(self) -> str:
        org_label = self.organization_ref.name if self.organization_ref_id else self.organization
        return f"{self.full_name} ({org_label})"
