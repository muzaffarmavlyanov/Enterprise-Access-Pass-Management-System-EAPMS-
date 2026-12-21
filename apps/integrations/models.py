"""ACS/VMS Integration, Transactional Outbox Command, SyncJob, and WebhookInbox models."""
import uuid

from django.db import models
from django.utils import timezone
from django.utils.translation import gettext_lazy as _


class Integration(models.Model):
    class IntegrationType(models.TextChoices):
        ACS = "ACS", _("СКУД / Контроллеры")
        VMS = "VMS", _("Видеонаблюдение (VMS/NVR)")
        HRM = "HRM", _("HRM / ERP")

    class HealthStatus(models.TextChoices):
        HEALTHY = "HEALTHY", _("Доступна")
        DEGRADED = "DEGRADED", _("Деградация")
        UNAVAILABLE = "UNAVAILABLE", _("Недоступна")
        UNKNOWN = "UNKNOWN", _("Неизвестно")

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(_("Название интеграции"), max_length=150, unique=True)
    code = models.CharField(_("Код"), max_length=64, unique=True)
    integration_type = models.CharField(max_length=16, choices=IntegrationType.choices, default=IntegrationType.ACS)
    adapter_name = models.CharField(
        _("Адаптер"),
        max_length=64,
        default="mock_acs",
        help_text=_("Зарегистрированное имя адаптера (например, mock_acs, mock_vms)."),
    )
    is_mock = models.BooleanField(
        _("Тестовый Mock-адаптер (не реальное оборудование)"),
        default=True,
    )
    endpoint_url = models.URLField(blank=True)
    webhook_secret = models.CharField(max_length=128, blank=True)
    config = models.JSONField(default=dict, blank=True)
    is_active = models.BooleanField(default=True, db_index=True)
    health_status = models.CharField(max_length=16, choices=HealthStatus.choices, default=HealthStatus.UNKNOWN)
    last_health_check_at = models.DateTimeField(null=True, blank=True)
    last_error = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = _("Интеграция")
        verbose_name_plural = _("Интеграции")
        ordering = ["name"]

    def __str__(self) -> str:
        mode = " [MOCK / REFERENCE]" if self.is_mock else ""
        return f"{self.name}{mode}"


class IntegrationCommand(models.Model):
    """Transactional outbox for outbound ACS commands with retry and DLQ."""

    class CommandType(models.TextChoices):
        GRANT_ACCESS = "GRANT_ACCESS", _("Разрешить доступ")
        DENY_ACCESS = "DENY_ACCESS", _("Запретить доступ")
        REVOKE_CREDENTIAL = "REVOKE_CREDENTIAL", _("Отозвать идентификатор")
        SYNC_CREDENTIAL = "SYNC_CREDENTIAL", _("Синхронизировать идентификатор")

    class Status(models.TextChoices):
        PENDING = "PENDING", _("В очереди")
        COMMAND_SENT = "COMMAND_SENT", _("Команда отправлена")
        COMMAND_CONFIRMED = "COMMAND_CONFIRMED", _("Команда подтверждена контроллером")
        PASSAGE_RECORDED = "PASSAGE_RECORDED", _("Проход зарегистрирован")
        RETRYING = "RETRYING", _("Повторная попытка")
        DEAD_LETTER = "DEAD_LETTER", _("Ошибка (DLQ)")

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    integration = models.ForeignKey(Integration, on_delete=models.CASCADE, related_name="commands")
    command_type = models.CharField(max_length=32, choices=CommandType.choices, db_index=True)
    payload = models.JSONField(default=dict)
    status = models.CharField(max_length=24, choices=Status.choices, default=Status.PENDING, db_index=True)
    retry_count = models.PositiveSmallIntegerField(default=0)
    max_retries = models.PositiveSmallIntegerField(default=5)
    next_retry_at = models.DateTimeField(default=timezone.now, db_index=True)
    response_payload = models.JSONField(default=dict, blank=True)
    last_error = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("Команда интеграции (Outbox)")
        verbose_name_plural = _("Команды интеграций (Outbox)")
        ordering = ["-created_at"]


class SyncJob(models.Model):
    """Tracks manual or scheduled ACS synchronization runs."""

    class Status(models.TextChoices):
        RUNNING = "RUNNING", _("Выполняется")
        SUCCESS = "SUCCESS", _("Успешно")
        FAILED = "FAILED", _("Ошибка")

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    integration = models.ForeignKey(Integration, on_delete=models.CASCADE, related_name="sync_jobs")
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.RUNNING)
    events_processed = models.PositiveIntegerField(default=0)
    error_message = models.TextField(blank=True)
    started_at = models.DateTimeField(auto_now_add=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = _("Задача синхронизации")
        verbose_name_plural = _("Задачи синхронизации")
        ordering = ["-started_at"]


class WebhookInbox(models.Model):
    """Audit & idempotency record for authenticated incoming webhooks."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    integration = models.ForeignKey(Integration, on_delete=models.CASCADE, related_name="webhooks")
    external_event_id = models.CharField(max_length=128, db_index=True)
    received_at = models.DateTimeField(auto_now_add=True)
    processed = models.BooleanField(default=False)
    payload = models.JSONField(default=dict)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["integration", "external_event_id"],
                name="unique_webhook_inbox_per_integration",
            )
        ]
