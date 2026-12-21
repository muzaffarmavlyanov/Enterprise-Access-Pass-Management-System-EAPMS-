"""AccessEvent model recording actual physical entries, exits, and denials."""
import uuid

from django.conf import settings
from django.db import models
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from apps.access_control.models import AccessController, AccessPoint
from apps.passes.models import Pass
from apps.qr_validation.models import QRValidation


class AccessEvent(models.Model):
    """Physical passage or denial event — strictly distinct from QRValidation."""

    class EventType(models.TextChoices):
        ENTRY = "ENTRY", _("Вход")
        EXIT = "EXIT", _("Выход")
        ACCESS_DENIED = "ACCESS_DENIED", _("Отказ в доступе")
        MANUAL_ENTRY = "MANUAL_ENTRY", _("Ручной вход")
        MANUAL_EXIT = "MANUAL_EXIT", _("Ручной выход")
        DEVICE_GRANTED = "DEVICE_GRANTED", _("Проход подтверждён устройством")
        DEVICE_DENIED = "DEVICE_DENIED", _("Отказ устройства")
        UNKNOWN = "UNKNOWN", _("Неизвестно")

    class Result(models.TextChoices):
        GRANTED = "GRANTED", _("Разрешён")
        DENIED = "DENIED", _("Отказано")
        UNKNOWN = "UNKNOWN", _("Неизвестно")

    class Source(models.TextChoices):
        OPERATOR_UI = "OPERATOR_UI", _("Оператор КПП (UI)")
        OPERATOR_API = "OPERATOR_API", _("Оператор (API)")
        ACS_CONTROLLER = "ACS_CONTROLLER", _("Контроллер СКУД")
        WEBHOOK = "WEBHOOK", _("Внешний Webhook")
        SYNC_JOB = "SYNC_JOB", _("Синхронизация СКУД")

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    access_pass = models.ForeignKey(
        Pass,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="access_events",
    )
    qr_validation = models.ForeignKey(
        QRValidation,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="access_events",
    )
    event_type = models.CharField(max_length=24, choices=EventType.choices, db_index=True)
    access_point = models.ForeignKey(
        AccessPoint,
        on_delete=models.PROTECT,
        related_name="access_events",
    )
    controller = models.ForeignKey(
        AccessController,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="access_events",
    )
    operator = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="recorded_access_events",
    )
    timestamp = models.DateTimeField(default=timezone.now, db_index=True)
    result = models.CharField(max_length=16, choices=Result.choices, default=Result.GRANTED, db_index=True)
    reason_code = models.CharField(max_length=64, blank=True)
    source = models.CharField(max_length=24, choices=Source.choices, default=Source.OPERATOR_UI, db_index=True)
    integration_source = models.CharField(max_length=64, blank=True, db_index=True)
    external_event_id = models.CharField(max_length=128, blank=True, db_index=True)
    vms_camera_id = models.CharField(max_length=128, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = _("Событие прохода")
        verbose_name_plural = _("События проходов")
        ordering = ["-timestamp"]
        indexes = [
            models.Index(fields=["timestamp", "event_type"]),
            models.Index(fields=["access_pass", "timestamp"]),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=["integration_source", "external_event_id"],
                condition=~models.Q(external_event_id=""),
                name="unique_external_access_event_idempotency",
            )
        ]

    def __str__(self) -> str:
        return f"[{self.timestamp}] {self.event_type} @ {self.access_point.code} ({self.result})"
