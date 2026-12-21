"""Cryptographically signed QRToken, DynamicQRNonce, and QRValidation models."""
import uuid

from django.conf import settings
from django.db import models
from django.utils.translation import gettext_lazy as _

from apps.access_control.models import AccessPoint
from apps.passes.models import Pass


class QRToken(models.Model):
    """Server-side record of an issued opaque QR token version for a Pass."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    access_pass = models.ForeignKey(Pass, on_delete=models.CASCADE, related_name="qr_tokens")
    version = models.PositiveIntegerField(default=1)
    key_id = models.CharField(max_length=32, default="k1")
    mode = models.CharField(max_length=16, choices=Pass.QRMode.choices, default=Pass.QRMode.DYNAMIC)
    token_hash = models.CharField(max_length=64, unique=True, db_index=True)
    is_revoked = models.BooleanField(default=False, db_index=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    revocation_reason = models.CharField(max_length=128, blank=True)
    issued_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = _("QR-токен")
        verbose_name_plural = _("QR-токены")
        ordering = ["-version"]
        constraints = [
            models.UniqueConstraint(fields=["access_pass", "version"], name="unique_qr_token_version_per_pass")
        ]

    def __str__(self) -> str:
        return f"QR v{self.version} for {self.access_pass.public_id} ({'REVOKED' if self.is_revoked else 'ACTIVE'})"


class DynamicQRNonce(models.Model):
    """Short-lived single-use nonce for Dynamic QR replay protection."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    qr_token = models.ForeignKey(QRToken, on_delete=models.CASCADE, related_name="nonces")
    nonce_hash = models.CharField(max_length=64, unique=True, db_index=True)
    session_key_hash = models.CharField(max_length=64, blank=True)
    issued_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(db_index=True)
    used_at = models.DateTimeField(null=True, blank=True, db_index=True)

    class Meta:
        verbose_name = _("Одноразовый Nonce динамического QR")
        verbose_name_plural = _("Nonce динамических QR")
        ordering = ["-issued_at"]


class QRValidation(models.Model):
    """Recorded QR validation check — strictly separate from physical AccessEvent."""

    class Result(models.TextChoices):
        VALID = "VALID", _("Действителен")
        INVALID = "INVALID", _("Недействителен")

    class ReasonCode(models.TextChoices):
        OK = "OK", _("Проверка пройдена")
        MALFORMED_TOKEN = "MALFORMED_TOKEN", _("Неверный формат токена")
        INVALID_SIGNATURE = "INVALID_SIGNATURE", _("Неверная криптографическая подпись")
        PASS_NOT_FOUND = "PASS_NOT_FOUND", _("Пропуск не найден")
        TOKEN_REVOKED = "TOKEN_REVOKED", _("Токен отозван")
        TOKEN_EXPIRED = "TOKEN_EXPIRED", _("Срок действия QR-токена истёк")
        TOKEN_ALREADY_USED = "TOKEN_ALREADY_USED", _("Одноразовый QR-токен уже использован")
        DYNAMIC_QR_REQUIRED = "DYNAMIC_QR_REQUIRED", _("Политика требует динамический QR")
        PASS_NOT_YET_ACTIVE = "PASS_NOT_YET_ACTIVE", _("Пропуск ещё не активен")
        PASS_EXPIRED = "PASS_EXPIRED", _("Срок действия пропуска истёк")
        PASS_BLOCKED = "PASS_BLOCKED", _("Пропуск заблокирован")
        PASS_REVOKED = "PASS_REVOKED", _("Пропуск аннулирован")
        PASS_SUSPENDED = "PASS_SUSPENDED", _("Пропуск приостановлен")
        PASS_ALREADY_USED = "PASS_ALREADY_USED", _("Одноразовый пропуск уже использован")
        ZONE_NOT_ALLOWED = "ZONE_NOT_ALLOWED", _("Зона доступа не разрешена политикой")
        TIME_WINDOW_DENIED = "TIME_WINDOW_DENIED", _("Доступ запрещён в текущее время")
        DAILY_LIMIT_EXCEEDED = "DAILY_LIMIT_EXCEEDED", _("Превышен дневной лимит проходов")
        ANTI_PASSBACK_VIOLATION = "ANTI_PASSBACK_VIOLATION", _("Нарушение Anti-passback")
        STATUS_UNVERIFIABLE = "STATUS_UNVERIFIABLE", _("Невозможно подтвердить актуальный статус")

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    access_pass = models.ForeignKey(
        Pass,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="validations",
    )
    qr_token = models.ForeignKey(
        QRToken,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="validations",
    )
    dynamic_nonce = models.ForeignKey(
        DynamicQRNonce,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="validations",
    )
    access_point = models.ForeignKey(
        AccessPoint,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="qr_validations",
    )
    checked_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="performed_validations",
    )
    intended_direction = models.CharField(max_length=16, default="ENTRY")
    result = models.CharField(max_length=16, choices=Result.choices, db_index=True)
    reason_code = models.CharField(max_length=40, choices=ReasonCode.choices, db_index=True)
    checked_at = models.DateTimeField(auto_now_add=True, db_index=True)
    metadata = models.JSONField(default=dict, blank=True)

    class Meta:
        verbose_name = _("Проверка QR")
        verbose_name_plural = _("Проверки QR")
        ordering = ["-checked_at"]
        indexes = [
            models.Index(fields=["checked_at", "result"]),
        ]
