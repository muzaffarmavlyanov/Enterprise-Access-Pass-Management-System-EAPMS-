"""Physical access topology and access policy models."""
import uuid

from django.db import models
from django.utils.translation import gettext_lazy as _


class Site(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(_("Площадка"), max_length=150, unique=True)
    code = models.CharField(_("Код"), max_length=32, unique=True)
    address = models.CharField(_("Адрес"), max_length=300, blank=True)
    is_active = models.BooleanField(default=True)

    class Meta:
        verbose_name = _("Площадка")
        verbose_name_plural = _("Площадки")
        ordering = ["name"]

    def __str__(self) -> str:
        return self.name


class Building(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    site = models.ForeignKey(Site, on_delete=models.PROTECT, related_name="buildings")
    name = models.CharField(_("Здание"), max_length=150)
    code = models.CharField(_("Код"), max_length=32, unique=True)
    is_active = models.BooleanField(default=True)

    class Meta:
        verbose_name = _("Здание")
        verbose_name_plural = _("Здания")
        ordering = ["site__name", "name"]

    def __str__(self) -> str:
        return f"{self.site.name} / {self.name}"


class AccessZone(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    building = models.ForeignKey(Building, on_delete=models.PROTECT, related_name="zones")
    name = models.CharField(_("Зона доступа"), max_length=150)
    code = models.CharField(_("Код зоны"), max_length=32, unique=True)
    security_level = models.PositiveSmallIntegerField(default=1)
    all_points_tracked = models.BooleanField(
        _("Все точки входа/выхода контролируются"),
        default=False,
        help_text=_("Только при True статус 'внутри/снаружи' считается достоверным."),
    )
    is_active = models.BooleanField(default=True)

    class Meta:
        verbose_name = _("Зона доступа")
        verbose_name_plural = _("Зоны доступа")
        ordering = ["name"]

    def __str__(self) -> str:
        return f"{self.code} — {self.name}"


class AccessController(models.Model):
    class HealthStatus(models.TextChoices):
        ONLINE = "ONLINE", _("Онлайн")
        OFFLINE = "OFFLINE", _("Офлайн")
        DEGRADED = "DEGRADED", _("Деградация")
        UNKNOWN = "UNKNOWN", _("Неизвестно")

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(_("Контроллер"), max_length=150)
    code = models.CharField(_("Код контроллера"), max_length=64, unique=True)
    vendor = models.CharField(_("Производитель"), max_length=100, default="MOCK")
    external_id = models.CharField(max_length=128, blank=True, db_index=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    health_status = models.CharField(max_length=16, choices=HealthStatus.choices, default=HealthStatus.UNKNOWN)
    last_heartbeat = models.DateTimeField(null=True, blank=True)
    is_active = models.BooleanField(default=True)

    class Meta:
        verbose_name = _("Контроллер СКУД")
        verbose_name_plural = _("Контроллеры СКУД")
        ordering = ["name"]

    def __str__(self) -> str:
        return f"{self.name} ({self.vendor})"


class AccessPoint(models.Model):
    class PointType(models.TextChoices):
        CHECKPOINT = "CHECKPOINT", _("КПП")
        TURNSTILE = "TURNSTILE", _("Турникет")
        DOOR = "DOOR", _("Дверь")
        GATE = "GATE", _("Ворота")

    class DirectionMode(models.TextChoices):
        ENTRY = "ENTRY", _("Только вход")
        EXIT = "EXIT", _("Только выход")
        BIDIRECTIONAL = "BIDIRECTIONAL", _("Вход и выход")

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    zone = models.ForeignKey(AccessZone, on_delete=models.PROTECT, related_name="access_points")
    controller = models.ForeignKey(
        AccessController,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="access_points",
    )
    name = models.CharField(_("Точка доступа"), max_length=150)
    code = models.CharField(_("Код точки"), max_length=64, unique=True)
    point_type = models.CharField(max_length=20, choices=PointType.choices, default=PointType.CHECKPOINT)
    direction_mode = models.CharField(max_length=20, choices=DirectionMode.choices, default=DirectionMode.BIDIRECTIONAL)
    external_point_id = models.CharField(max_length=128, blank=True, db_index=True)
    vms_camera_id = models.CharField(
        _("ID камеры VMS"),
        max_length=128,
        blank=True,
        help_text=_("Идентификатор связанной камеры для перехода к архиву VMS/NVR."),
    )
    is_active = models.BooleanField(default=True)

    class Meta:
        verbose_name = _("Точка доступа")
        verbose_name_plural = _("Точки доступа")
        ordering = ["name"]

    def __str__(self) -> str:
        return f"{self.code} — {self.name}"


class Reader(models.Model):
    class ReaderType(models.TextChoices):
        QR_CAMERA = "QR_CAMERA", _("QR-камера")
        QR_HARDWARE = "QR_HARDWARE", _("Аппаратный QR-сканер")
        RFID = "RFID", _("RFID/NFC считыватель")

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    access_point = models.ForeignKey(AccessPoint, on_delete=models.CASCADE, related_name="readers")
    name = models.CharField(max_length=120)
    reader_type = models.CharField(max_length=20, choices=ReaderType.choices, default=ReaderType.QR_HARDWARE)
    external_reader_id = models.CharField(max_length=128, blank=True)
    is_active = models.BooleanField(default=True)

    class Meta:
        verbose_name = _("Считыватель")
        verbose_name_plural = _("Считыватели")


class AccessPolicy(models.Model):
    """Defines allowed zones, time windows, directions, and anti-passback rules."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(_("Название политики"), max_length=150, unique=True)
    description = models.TextField(blank=True)
    allowed_zones = models.ManyToManyField(AccessZone, blank=True, related_name="policies")
    allowed_from_time = models.TimeField(_("Разрешено с (время)"), null=True, blank=True)
    allowed_until_time = models.TimeField(_("Разрешено до (время)"), null=True, blank=True)
    allowed_weekdays = models.JSONField(
        _("Разрешённые дни недели (0=Пн..6=Вс)"),
        default=list,
        blank=True,
    )
    enforce_anti_passback = models.BooleanField(_("Включить Anti-passback"), default=True)
    max_entries_per_day = models.PositiveIntegerField(_("Макс. входов в день"), null=True, blank=True)
    require_dynamic_qr = models.BooleanField(_("Требовать только динамический QR"), default=False)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = _("Политика доступа")
        verbose_name_plural = _("Политики доступа")
        ordering = ["name"]

    def __str__(self) -> str:
        return self.name
