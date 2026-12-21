"""Permanent and Temporary Pass models with cryptographically secure public IDs."""
import secrets
import uuid

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import IntegrityError, models, transaction
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from apps.access_control.models import AccessPolicy
from apps.departments.models import Department
from apps.employees.models import Employee
from apps.passes.storage import pass_document_upload_to
from apps.visitors.models import Visitor


def generate_pass_id() -> str:
    """Generate cryptographically secure unique public pass ID: APS-<32 uppercase hex>."""
    return f"APS-{secrets.token_hex(16).upper()}"


class Pass(models.Model):
    """Unified Pass model supporting Permanent employee passes and Temporary visitor passes."""

    class PassType(models.TextChoices):
        PERMANENT = "PERMANENT", _("Постоянный")
        TEMPORARY = "TEMPORARY", _("Временный")

    class Status(models.TextChoices):
        PENDING = "PENDING", _("Ожидает подтверждения")
        APPROVED = "APPROVED", _("Одобрен")
        ACTIVE = "ACTIVE", _("Активен")
        SUSPENDED = "SUSPENDED", _("Приостановлен")
        USED = "USED", _("Использован")
        EXPIRED = "EXPIRED", _("Истёк")
        BLOCKED = "BLOCKED", _("Заблокирован")
        REVOKED = "REVOKED", _("Аннулирован")

    class UsageMode(models.TextChoices):
        ONE_TIME = "ONE_TIME", _("Одноразовый")
        MULTI_USE = "MULTI_USE", _("Многоразовый")

    class QRMode(models.TextChoices):
        DYNAMIC = "DYNAMIC", _("Динамический QR")
        STATIC = "STATIC", _("Статический QR")

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    public_id = models.CharField(
        _("Уникальный ID пропуска"),
        max_length=40,
        unique=True,
        db_index=True,
        editable=False,
        default=generate_pass_id,
    )
    pass_number = models.CharField(_("Номер пропуска"), max_length=64, unique=True, db_index=True)
    pass_type = models.CharField(_("Тип пропуска"), max_length=16, choices=PassType.choices, db_index=True)
    status = models.CharField(_("Статус"), max_length=16, choices=Status.choices, default=Status.ACTIVE, db_index=True)
    usage_mode = models.CharField(
        _("Режим использования"),
        max_length=16,
        choices=UsageMode.choices,
        default=UsageMode.MULTI_USE,
    )
    qr_mode = models.CharField(
        _("Режим QR"),
        max_length=16,
        choices=QRMode.choices,
        default=QRMode.DYNAMIC,
    )

    # Permanent pass holder
    employee = models.ForeignKey(
        Employee,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="passes",
        verbose_name=_("Сотрудник"),
    )

    # Temporary pass holder & visit context
    visitor = models.ForeignKey(
        Visitor,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="passes",
        verbose_name=_("Посетитель"),
    )
    host_employee = models.ForeignKey(
        Employee,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="hosted_temporary_passes",
        verbose_name=_("Принимающий сотрудник"),
    )
    visit_purpose = models.CharField(_("Цель визита"), max_length=255, blank=True)

    department = models.ForeignKey(
        Department,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="passes",
        verbose_name=_("Подразделение"),
    )
    access_policy = models.ForeignKey(
        AccessPolicy,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="passes",
        verbose_name=_("Политика доступа"),
    )

    issued_at = models.DateTimeField(_("Дата выдачи"), default=timezone.now)
    valid_from = models.DateTimeField(_("Действителен с"), default=timezone.now, db_index=True)
    valid_until = models.DateTimeField(_("Действителен до"), null=True, blank=True, db_index=True)

    comment = models.TextField(_("Комментарий"), blank=True)
    pdf_relative_path = models.CharField(max_length=255, blank=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="created_passes",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Пропуск")
        verbose_name_plural = _("Пропуска")
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["pass_type", "status"]),
            models.Index(fields=["valid_until", "status"]),
        ]
        constraints = [
            models.CheckConstraint(
                condition=(
                    models.Q(valid_until__isnull=True)
                    | models.Q(valid_until__gt=models.F("valid_from"))
                ),
                name="pass_valid_until_after_valid_from",
            ),
        ]

    @property
    def holder_name(self) -> str:
        if self.pass_type == self.PassType.PERMANENT and self.employee:
            return self.employee.full_name
        if self.pass_type == self.PassType.TEMPORARY and self.visitor:
            return self.visitor.full_name
        return ""

    @property
    def holder_photo(self):
        if self.pass_type == self.PassType.PERMANENT and self.employee and self.employee.photo:
            return self.employee.photo
        if self.pass_type == self.PassType.TEMPORARY and self.visitor and self.visitor.photo:
            return self.visitor.photo
        return None

    def clean(self) -> None:
        if self.pass_type == self.PassType.PERMANENT:
            if not self.employee_id:
                raise ValidationError(_("Для постоянного пропуска необходимо указать сотрудника."))
            if self.status in {self.Status.PENDING, self.Status.APPROVED, self.Status.USED}:
                raise ValidationError(_("Недопустимый статус для постоянного пропуска."))
        elif self.pass_type == self.PassType.TEMPORARY:
            if not self.visitor_id:
                raise ValidationError(_("Для временного пропуска необходимо указать посетителя."))
            if not self.valid_until:
                raise ValidationError(_("Для временного пропуска необходимо указать дату окончания действия."))
        if self.valid_until and self.valid_from and self.valid_until <= self.valid_from:
            raise ValidationError(_("Дата окончания должна быть позже даты начала."))

    def save(self, *args, **kwargs):
        if not self.public_id:
            self.public_id = generate_pass_id()
        # Handle hypothetical public_id collision with bounded retry
        for attempt in range(5):
            try:
                with transaction.atomic():
                    return super().save(*args, **kwargs)
            except IntegrityError as exc:
                if "public_id" in str(exc).lower() and attempt < 4:
                    self.public_id = generate_pass_id()
                    continue
                raise

    def __str__(self) -> str:
        return f"{self.pass_number} ({self.public_id}) — {self.holder_name}"


class PassDocument(models.Model):
    """Supporting private document attached to a pass."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    access_pass = models.ForeignKey(Pass, on_delete=models.CASCADE, related_name="documents")
    title = models.CharField(_("Название документа"), max_length=200)
    file = models.FileField(_("Файл"), upload_to=pass_document_upload_to)
    uploaded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
    )
    uploaded_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = _("Документ пропуска")
        verbose_name_plural = _("Документы пропусков")
        ordering = ["-uploaded_at"]
