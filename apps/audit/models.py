"""Immutable Audit Log model."""
import uuid

from django.conf import settings
from django.core.exceptions import PermissionDenied
from django.db import models
from django.utils.translation import gettext_lazy as _


class ImmutableAuditQuerySet(models.QuerySet):
    def update(self, **kwargs):
        raise PermissionDenied("AuditLog records are immutable and cannot be updated.")

    def delete(self):
        raise PermissionDenied("AuditLog records are immutable and cannot be deleted.")


class AuditLog(models.Model):
    """Immutable security audit trail with correlation ID and masked diffs."""

    class Result(models.TextChoices):
        SUCCESS = "SUCCESS", _("Успешно")
        FAILURE = "FAILURE", _("Ошибка")
        DENIED = "DENIED", _("Отказано")

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="audit_logs",
    )
    service_account = models.CharField(max_length=100, blank=True)
    action = models.CharField(max_length=64, db_index=True)
    object_type = models.CharField(max_length=64, db_index=True)
    object_id = models.CharField(max_length=128, db_index=True)
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=512, blank=True)
    old_values = models.JSONField(default=dict, blank=True)
    new_values = models.JSONField(default=dict, blank=True)
    result = models.CharField(max_length=16, choices=Result.choices, default=Result.SUCCESS, db_index=True)
    description = models.TextField(blank=True)
    correlation_id = models.CharField(max_length=64, db_index=True)

    objects = ImmutableAuditQuerySet.as_manager()

    class Meta:
        verbose_name = _("Запись аудита")
        verbose_name_plural = _("Журнал аудита")
        ordering = ["-timestamp"]
        indexes = [
            models.Index(fields=["timestamp", "action"]),
            models.Index(fields=["object_type", "object_id"]),
        ]

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise PermissionDenied("AuditLog records are immutable and cannot be modified.")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise PermissionDenied("AuditLog records are immutable and cannot be deleted.")

    def __str__(self) -> str:
        return f"[{self.timestamp}] {self.action} {self.object_type}:{self.object_id} ({self.result})"
