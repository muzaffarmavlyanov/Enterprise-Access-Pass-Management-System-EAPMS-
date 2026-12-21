"""Accounts, 8-role RBAC, and Maker-Checker approval models."""
import uuid

from django.contrib.auth.models import AbstractUser
from django.core.exceptions import ValidationError
from django.db import models
from django.utils import timezone
from django.utils.translation import gettext_lazy as _


class UserRole(models.TextChoices):
    SYSTEM_ADMIN = "SYSTEM_ADMIN", _("Системный администратор")
    SECURITY_ADMIN = "SECURITY_ADMIN", _("Администратор безопасности")
    PASS_REGISTRAR = "PASS_REGISTRAR", _("Регистратор пропусков")
    ORG_MANAGER = "ORG_MANAGER", _("Менеджер организаций и посетителей")
    HR_MANAGER = "HR_MANAGER", _("HR-менеджер")
    RECEPTION = "RECEPTION", _("Ресепшн")
    SECURITY_OFFICER = "SECURITY_OFFICER", _("Сотрудник КПП / Охраны")
    ACCESS_CONTROL_ADMIN = "ACCESS_CONTROL_ADMIN", _("Администратор СКУД")
    AUDITOR = "AUDITOR", _("Аудитор")
    VIEWER = "VIEWER", _("Наблюдатель")


ROLE_PERMISSIONS_MATRIX = [
    {
        "role": UserRole.SYSTEM_ADMIN,
        "label": _("Системный администратор"),
        "scope": _("Полное управление всеми данными: пользователи, роли, оргструктура, сотрудники, организации, посетители, пропуска, КПП, СКУД, отчёты, аудит."),
    },
    {
        "role": UserRole.SECURITY_ADMIN,
        "label": _("Администратор безопасности"),
        "scope": _("Управление пропусками (блокировка, разблокировка, отзыв), политиками доступа, сотрудниками, посетителями, организациями, отчётами и чтение аудита."),
    },
    {
        "role": UserRole.PASS_REGISTRAR,
        "label": _("Регистратор пропусков"),
        "scope": _("Регистрация, продление, печать PDF и перевыпуск QR для постоянных и временных пропусков; просмотр сотрудников, посетителей и организаций."),
    },
    {
        "role": UserRole.ORG_MANAGER,
        "label": _("Менеджер организаций и посетителей"),
        "scope": _("Создание и управление внешними организациями, регистрация посетителей и привязка их к организациям."),
    },
    {
        "role": UserRole.HR_MANAGER,
        "label": _("HR-менеджер"),
        "scope": _("Управление оргструктурой предприятия, сотрудниками и жизненным циклом постоянных пропусков."),
    },
    {
        "role": UserRole.RECEPTION,
        "label": _("Ресепшн"),
        "scope": _("Управление организациями, посетителями и временными пропусками."),
    },
    {
        "role": UserRole.SECURITY_OFFICER,
        "label": _("Сотрудник КПП / Охраны"),
        "scope": _("Проверка QR-пропусков на КПП и регистрация фактических проходов (вход/выход/отказ)."),
    },
    {
        "role": UserRole.ACCESS_CONTROL_ADMIN,
        "label": _("Администратор СКУД"),
        "scope": _("Управление площадками, зданиями, зонами, точками доступа (КПП), контроллерами, политиками и интеграциями СКУД/VMS."),
    },
    {
        "role": UserRole.AUDITOR,
        "label": _("Аудитор"),
        "scope": _("Чтение журнала аудита и экспорт отчётов (PDF/XLSX/CSV) без права изменения данных."),
    },
    {
        "role": UserRole.VIEWER,
        "label": _("Наблюдатель"),
        "scope": _("Ограниченный просмотр операционной панели и реестров без права редактирования."),
    },
]


PRIVILEGED_ROLES = frozenset(
    {
        UserRole.SYSTEM_ADMIN,
        UserRole.SECURITY_ADMIN,
        UserRole.ACCESS_CONTROL_ADMIN,
    }
)


class User(AbstractUser):
    """Custom EAPMS user with strict backend RBAC role and VMS video permission."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    role = models.CharField(
        _("Роль"),
        max_length=32,
        choices=UserRole.choices,
        default=UserRole.VIEWER,
        db_index=True,
    )
    can_view_video = models.BooleanField(
        _("Доступ к архиву видеонаблюдения"),
        default=False,
        help_text=_("Отдельное разрешение на переход к ссылкам архива VMS/NVR."),
    )
    mfa_required_override = models.BooleanField(
        _("Принудительная MFA"),
        default=False,
    )
    department_name = models.CharField(_("Подразделение"), max_length=150, blank=True)

    class Meta:
        verbose_name = _("Пользователь")
        verbose_name_plural = _("Пользователи")
        ordering = ["username"]

    @property
    def requires_mfa(self) -> bool:
        return self.role in PRIVILEGED_ROLES or self.mfa_required_override

    def has_role(self, *roles: str) -> bool:
        if not self.is_authenticated or not self.is_active:
            return False
        return self.role in roles

    def __str__(self) -> str:
        return f"{self.username} ({self.get_role_display()})"


class CriticalActionApproval(models.Model):
    """Maker-checker workflow enforcing separation of duties for critical actions."""

    class ActionType(models.TextChoices):
        REVOKE_PERMANENT_PASS = "REVOKE_PERMANENT_PASS", _("Отзыв постоянного пропуска")
        UNBLOCK_PASS = "UNBLOCK_PASS", _("Разблокировка пропуска")
        POLICY_CHANGE = "POLICY_CHANGE", _("Изменение политики доступа")
        ROLE_CHANGE = "ROLE_CHANGE", _("Изменение роли пользователя")

    class Status(models.TextChoices):
        PENDING = "PENDING", _("Ожидает утверждения")
        APPROVED = "APPROVED", _("Утверждено")
        REJECTED = "REJECTED", _("Отклонено")
        EXECUTED = "EXECUTED", _("Выполнено")

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    action_type = models.CharField(max_length=40, choices=ActionType.choices, db_index=True)
    target_object_type = models.CharField(max_length=64)
    target_object_id = models.CharField(max_length=64, db_index=True)
    payload = models.JSONField(default=dict, blank=True)
    reason = models.TextField()

    requested_by = models.ForeignKey(
        User,
        on_delete=models.PROTECT,
        related_name="requested_critical_actions",
    )
    approved_by = models.ForeignKey(
        User,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="approved_critical_actions",
    )
    status = models.CharField(
        max_length=20,
        choices=Status.choices,
        default=Status.PENDING,
        db_index=True,
    )
    decision_comment = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    decided_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = _("Запрос на утверждение (Maker-Checker)")
        verbose_name_plural = _("Запросы на утверждение (Maker-Checker)")
        ordering = ["-created_at"]
        constraints = [
            models.CheckConstraint(
                condition=~models.Q(requested_by=models.F("approved_by")),
                name="maker_checker_no_self_approval",
            )
        ]

    def clean(self) -> None:
        if self.approved_by_id and self.approved_by_id == self.requested_by_id:
            raise ValidationError(_("Инициатор не может утвердить собственный запрос (Separation of Duties)."))

    def approve(self, approver: User, comment: str = "") -> None:
        if self.status != self.Status.PENDING:
            raise ValidationError(_("Запрос уже обработан."))
        if approver.pk == self.requested_by_id:
            raise ValidationError(_("Инициатор не может утвердить собственный запрос (Separation of Duties)."))
        if approver.role not in {UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN}:
            raise ValidationError(_("Недостаточно прав для утверждения критической операции."))
        self.approved_by = approver
        self.status = self.Status.APPROVED
        self.decision_comment = comment
        self.decided_at = timezone.now()
        self.full_clean()
        self.save(update_fields=["approved_by", "status", "decision_comment", "decided_at"])

    def reject(self, approver: User, comment: str = "") -> None:
        if self.status != self.Status.PENDING:
            raise ValidationError(_("Запрос уже обработан."))
        if approver.pk == self.requested_by_id:
            raise ValidationError(_("Инициатор не может отклонить собственный запрос как проверяющий."))
        if approver.role not in {UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN}:
            raise ValidationError(_("Недостаточно прав для отклонения критической операции."))
        self.approved_by = approver
        self.status = self.Status.REJECTED
        self.decision_comment = comment
        self.decided_at = timezone.now()
        self.full_clean()
        self.save(update_fields=["approved_by", "status", "decision_comment", "decided_at"])
