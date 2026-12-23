"""Pass lifecycle business logic: create, block, unblock, revoke, renew, approve."""
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from apps.accounts.models import CriticalActionApproval, User, UserRole
from apps.audit.services import log_audit_event
from apps.passes.models import Pass


def _enqueue_acs_revocation(access_pass: Pass) -> None:
    """Enqueue credential revocation commands for active ACS integrations inside the same TX."""
    from apps.integrations.services import enqueue_revoke_credential_for_pass

    enqueue_revoke_credential_for_pass(access_pass)


@transaction.atomic
def create_pass(*, actor: User, request=None, **data) -> Pass:
    pass_type = data.get("pass_type")
    if pass_type == Pass.PassType.PERMANENT and actor.role not in {
        UserRole.SYSTEM_ADMIN,
        UserRole.SECURITY_ADMIN,
        UserRole.PASS_REGISTRAR,
        UserRole.HR_MANAGER,
    }:
        raise PermissionDenied(_("Недостаточно прав для создания постоянного пропуска."))
    if pass_type == Pass.PassType.TEMPORARY and actor.role not in {
        UserRole.SYSTEM_ADMIN,
        UserRole.SECURITY_ADMIN,
        UserRole.PASS_REGISTRAR,
        UserRole.RECEPTION,
    }:
        raise PermissionDenied(_("Недостаточно прав для создания временного пропуска."))

    access_pass = Pass(created_by=actor, **data)
    access_pass.full_clean()
    access_pass.save()

    # Automatically issue initial active QR token
    from apps.qr_validation.services import issue_qr_token

    issue_qr_token(access_pass=access_pass, actor=actor, request=request)

    log_audit_event(
        actor=actor,
        action="PASS_CREATED",
        object_type="Pass",
        object_id=access_pass.public_id,
        new_values={
            "pass_number": access_pass.pass_number,
            "pass_type": access_pass.pass_type,
            "status": access_pass.status,
            "usage_mode": access_pass.usage_mode,
        },
        result="SUCCESS",
        description=f"Создан пропуск {access_pass.pass_number}",
        request=request,
    )
    return access_pass


@transaction.atomic
def block_pass(*, access_pass: Pass, actor: User, reason: str = "", request=None) -> Pass:
    if actor.role not in {UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN}:
        raise PermissionDenied(_("Только администратор безопасности может блокировать пропуска."))
    locked = Pass.objects.select_for_update().get(pk=access_pass.pk)
    if locked.status == Pass.Status.REVOKED:
        raise ValidationError(_("Аннулированный пропуск нельзя заблокировать."))
    old_status = locked.status
    locked.status = Pass.Status.BLOCKED
    if reason:
        locked.comment = f"{locked.comment}\n[BLOCKED] {reason}".strip()
    locked.save(update_fields=["status", "comment", "updated_at"])

    _enqueue_acs_revocation(locked)

    log_audit_event(
        actor=actor,
        action="PASS_BLOCKED",
        object_type="Pass",
        object_id=locked.public_id,
        old_values={"status": old_status},
        new_values={"status": locked.status, "reason": reason},
        result="SUCCESS",
        description=reason or "Пропуск заблокирован",
        request=request,
    )
    return locked


def _consume_maker_checker_approval(
    *,
    approval: CriticalActionApproval,
    expected_action_type: str,
    target_public_id: str,
) -> CriticalActionApproval:
    """Atomically lock, validate object/action binding, and mark a Maker-Checker approval executed."""
    locked_approval = CriticalActionApproval.objects.select_for_update().get(pk=approval.pk)
    if locked_approval.status != CriticalActionApproval.Status.APPROVED:
        raise ValidationError(_("Запрос maker-checker не утверждён или уже выполнен."))
    if locked_approval.approved_by_id is None or locked_approval.approved_by_id == locked_approval.requested_by_id:
        raise ValidationError(_("Нарушение разделения обязанностей (maker-checker)."))
    if locked_approval.action_type != expected_action_type:
        raise ValidationError(_("Тип действия запроса maker-checker не соответствует выполняемой операции."))
    if str(locked_approval.target_object_id) != str(target_public_id):
        raise ValidationError(_("Запрос maker-checker относится к другому пропуску."))
    locked_approval.status = CriticalActionApproval.Status.EXECUTED
    locked_approval.save(update_fields=["status"])
    return locked_approval


@transaction.atomic
def unblock_pass(*, access_pass: Pass, actor: User, reason: str = "", approval: CriticalActionApproval | None = None, request=None) -> Pass:
    if actor.role not in {UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN}:
        raise PermissionDenied(_("Только администратор безопасности может разблокировать пропуска."))
    locked = Pass.objects.select_for_update().get(pk=access_pass.pk)
    if locked.status != Pass.Status.BLOCKED:
        raise ValidationError(_("Разблокировать можно только заблокированный пропуск."))
    if approval is not None:
        _consume_maker_checker_approval(
            approval=approval,
            expected_action_type=CriticalActionApproval.ActionType.UNBLOCK_PASS,
            target_public_id=locked.public_id,
        )

    old_status = locked.status
    locked.status = Pass.Status.ACTIVE
    if reason:
        locked.comment = f"{locked.comment}\n[UNBLOCKED] {reason}".strip()
    locked.save(update_fields=["status", "comment", "updated_at"])

    log_audit_event(
        actor=actor,
        action="PASS_UNBLOCKED",
        object_type="Pass",
        object_id=locked.public_id,
        old_values={"status": old_status},
        new_values={"status": locked.status, "reason": reason},
        result="SUCCESS",
        description=reason or "Пропуск разблокирован",
        request=request,
    )
    return locked


@transaction.atomic
def revoke_pass(*, access_pass: Pass, actor: User, reason: str = "", approval: CriticalActionApproval | None = None, request=None) -> Pass:
    if actor.role not in {UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.HR_MANAGER}:
        raise PermissionDenied(_("Недостаточно прав для аннулирования пропуска."))
    if access_pass.pass_type == Pass.PassType.PERMANENT and actor.role == UserRole.RECEPTION:
        raise PermissionDenied(_("Ресепшн не может аннулировать постоянные пропуска."))

    locked = Pass.objects.select_for_update().get(pk=access_pass.pk)
    if locked.status == Pass.Status.REVOKED:
        raise ValidationError(_("Пропуск уже аннулирован."))

    if approval is not None:
        _consume_maker_checker_approval(
            approval=approval,
            expected_action_type=CriticalActionApproval.ActionType.REVOKE_PERMANENT_PASS,
            target_public_id=locked.public_id,
        )

    old_status = locked.status
    locked.status = Pass.Status.REVOKED
    if reason:
        locked.comment = f"{locked.comment}\n[REVOKED] {reason}".strip()
    locked.save(update_fields=["status", "comment", "updated_at"])

    # Immediately revoke all QR tokens
    from apps.qr_validation.models import QRToken

    QRToken.objects.filter(access_pass=locked, is_revoked=False).update(
        is_revoked=True,
        revoked_at=timezone.now(),
        revocation_reason=reason or "PASS_REVOKED",
    )

    _enqueue_acs_revocation(locked)

    log_audit_event(
        actor=actor,
        action="PASS_REVOKED",
        object_type="Pass",
        object_id=locked.public_id,
        old_values={"status": old_status},
        new_values={"status": locked.status, "reason": reason},
        result="SUCCESS",
        description=reason or "Пропуск аннулирован",
        request=request,
    )
    return locked


@transaction.atomic
def renew_pass(*, access_pass: Pass, new_valid_until, actor: User, reason: str = "", request=None) -> Pass:
    if actor.role not in {
        UserRole.SYSTEM_ADMIN,
        UserRole.SECURITY_ADMIN,
        UserRole.PASS_REGISTRAR,
        UserRole.HR_MANAGER,
        UserRole.RECEPTION,
    }:
        raise PermissionDenied(_("Недостаточно прав для продления пропуска."))
    locked = Pass.objects.select_for_update().get(pk=access_pass.pk)
    if locked.status in {Pass.Status.REVOKED, Pass.Status.USED}:
        raise ValidationError(_("Аннулированный или использованный пропуск нельзя продлить."))
    if new_valid_until <= locked.valid_from or new_valid_until <= timezone.now():
        raise ValidationError(_("Новая дата окончания должна быть в будущем и позже даты начала."))

    old_until = locked.valid_until.isoformat() if locked.valid_until else None
    old_status = locked.status
    locked.valid_until = new_valid_until
    if locked.status == Pass.Status.EXPIRED:
        locked.status = Pass.Status.ACTIVE
    locked.save(update_fields=["valid_until", "status", "updated_at"])

    log_audit_event(
        actor=actor,
        action="PASS_RENEWED",
        object_type="Pass",
        object_id=locked.public_id,
        old_values={"valid_until": old_until, "status": old_status},
        new_values={"valid_until": locked.valid_until.isoformat(), "status": locked.status},
        result="SUCCESS",
        description=reason or "Продление срока действия пропуска",
        request=request,
    )
    return locked


@transaction.atomic
def approve_temporary_pass(*, access_pass: Pass, actor: User, request=None) -> Pass:
    if actor.role not in {UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.PASS_REGISTRAR, UserRole.RECEPTION}:
        raise PermissionDenied(_("Недостаточно прав для подтверждения временного пропуска."))
    locked = Pass.objects.select_for_update().get(pk=access_pass.pk)
    if locked.pass_type != Pass.PassType.TEMPORARY or locked.status not in {Pass.Status.PENDING, Pass.Status.APPROVED}:
        raise ValidationError(_("Активировать можно только ожидающий временный пропуск."))
    old_status = locked.status
    locked.status = Pass.Status.ACTIVE
    locked.save(update_fields=["status", "updated_at"])
    log_audit_event(
        actor=actor,
        action="PASS_APPROVED",
        object_type="Pass",
        object_id=locked.public_id,
        old_values={"status": old_status},
        new_values={"status": locked.status},
        result="SUCCESS",
        description="Временный пропуск одобрен и активирован",
        request=request,
    )
    return locked


@transaction.atomic
def reissue_pass_qr(*, access_pass: Pass, actor: User, request=None):
    """Reissue QR token only for ACTIVE passes by roles authorized for the pass type."""
    locked = Pass.objects.select_for_update().get(pk=access_pass.pk)
    if locked.pass_type == Pass.PassType.PERMANENT and actor.role not in {
        UserRole.SYSTEM_ADMIN,
        UserRole.SECURITY_ADMIN,
        UserRole.PASS_REGISTRAR,
        UserRole.HR_MANAGER,
    }:
        raise PermissionDenied(_("Недостаточно прав для перевыпуска QR постоянного пропуска."))
    if locked.pass_type == Pass.PassType.TEMPORARY and actor.role not in {
        UserRole.SYSTEM_ADMIN,
        UserRole.SECURITY_ADMIN,
        UserRole.PASS_REGISTRAR,
        UserRole.RECEPTION,
    }:
        raise PermissionDenied(_("Недостаточно прав для перевыпуска QR временного пропуска."))
    if locked.status != Pass.Status.ACTIVE:
        raise ValidationError(_("Перевыпуск QR возможен только для активного пропуска."))

    from apps.qr_validation.services import issue_qr_token

    token_obj, signed, url = issue_qr_token(access_pass=locked, actor=actor, request=request)
    log_audit_event(
        actor=actor,
        action="PASS_QR_REISSUED",
        object_type="Pass",
        object_id=locked.public_id,
        new_values={"version": token_obj.version, "key_id": token_obj.key_id, "mode": token_obj.mode},
        result="SUCCESS",
        description="Перевыпущен QR-токен пропуска",
        request=request,
    )
    return token_obj, signed, url
