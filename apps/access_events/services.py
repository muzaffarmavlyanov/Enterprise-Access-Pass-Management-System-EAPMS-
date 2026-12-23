"""Transactional AccessEvent recording, one-time consumption, anti-passback, and occupancy."""
from datetime import timedelta

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from apps.access_control.models import AccessController, AccessPoint, AccessZone
from apps.access_events.models import AccessEvent
from apps.audit.services import log_audit_event
from apps.passes.models import Pass
from apps.qr_validation.models import DynamicQRNonce, QRValidation
from apps.qr_validation.services import _check_policy_and_antipassback

GRANTED_PASSAGE_TYPES = frozenset(
    {
        AccessEvent.EventType.ENTRY,
        AccessEvent.EventType.EXIT,
        AccessEvent.EventType.MANUAL_ENTRY,
        AccessEvent.EventType.MANUAL_EXIT,
        AccessEvent.EventType.DEVICE_GRANTED,
    }
)


@transaction.atomic
def record_access_event(
    *,
    access_pass: Pass | None,
    access_point: AccessPoint,
    event_type: str,
    result: str = AccessEvent.Result.GRANTED,
    qr_validation: QRValidation | None = None,
    controller: AccessController | None = None,
    operator=None,
    reason_code: str = "",
    source: str = AccessEvent.Source.OPERATOR_UI,
    integration_source: str = "",
    external_event_id: str = "",
    timestamp=None,
    metadata: dict | None = None,
    request=None,
) -> tuple[AccessEvent, bool]:
    """
    Atomically record a physical AccessEvent.
    Returns (event, created). Duplicate external_event_id returns (existing, False) idempotently.
    """
    # 1. Idempotency check for external events
    if external_event_id:
        existing = AccessEvent.objects.filter(
            integration_source=integration_source,
            external_event_id=external_event_id,
        ).first()
        if existing is not None:
            return existing, False

    now = timestamp or timezone.now()

    # 2. Lock Pass row to eliminate race conditions on ONE_TIME usage, DynamicQRNonce, and Anti-passback
    locked_pass = None
    if access_pass is not None:
        locked_pass = Pass.objects.select_for_update().select_related("access_policy").get(pk=access_pass.pk)

        if result == AccessEvent.Result.GRANTED and event_type in GRANTED_PASSAGE_TYPES:
            if locked_pass.status != Pass.Status.ACTIVE:
                raise ValidationError(_("Невозможно подтвердить проход: пропуск не активен."))

            if locked_pass.valid_from and now < locked_pass.valid_from:
                raise ValidationError(_("Невозможно подтвердить проход: срок действия пропуска ещё не начался."))
            if locked_pass.valid_until and now > locked_pass.valid_until:
                raise ValidationError(_("Невозможно подтвердить проход: срок действия пропуска истёк."))

            if qr_validation is not None:
                if qr_validation.result != QRValidation.Result.VALID:
                    raise ValidationError(_("Невозможно подтвердить проход по неуспешной проверке QR."))
                if qr_validation.access_pass_id != locked_pass.pk:
                    raise ValidationError(_("Проверка QR относится к другому пропуску."))

            # Consume dynamic QR nonce atomically if linked to a Dynamic QR validation
            if qr_validation and qr_validation.dynamic_nonce_id:
                skew = timedelta(seconds=int(getattr(settings, "QR_CLOCK_SKEW_SECONDS", 10)))
                nonce_obj = DynamicQRNonce.objects.select_for_update().filter(
                    pk=qr_validation.dynamic_nonce_id
                ).first()
                if nonce_obj is None or nonce_obj.used_at is not None:
                    raise ValidationError(_("Одноразовый токен динамического QR уже использован."))
                if now > nonce_obj.expires_at + skew:
                    raise ValidationError(_("Срок действия одноразового токена динамического QR истёк."))
                nonce_obj.used_at = now
                nonce_obj.save(update_fields=["used_at"])

            # Enforce AccessPolicy (zones, schedule, dynamic QR, daily limit) and Anti-passback under Pass lock
            intended_direction = (
                "EXIT"
                if event_type in {AccessEvent.EventType.EXIT, AccessEvent.EventType.MANUAL_EXIT}
                else "ENTRY"
            )
            token_mode = (
                Pass.QRMode.DYNAMIC
                if (qr_validation and qr_validation.dynamic_nonce_id)
                or source in {AccessEvent.Source.WEBHOOK, AccessEvent.Source.ACS_CONTROLLER, AccessEvent.Source.SYNC_JOB}
                or (qr_validation is None and not (locked_pass.access_policy and locked_pass.access_policy.is_active and locked_pass.access_policy.require_dynamic_qr))
                else Pass.QRMode.STATIC
            )

            policy_error = _check_policy_and_antipassback(
                access_pass=locked_pass,
                access_point=access_point,
                intended_direction=intended_direction,
                token_mode=token_mode,
                now=now,
            )
            if policy_error:
                raise ValidationError(_(f"Доступ запрещён политикой безопасности ({policy_error})."))

            # Transition ONE_TIME temporary pass to USED atomically
            if (
                locked_pass.pass_type == Pass.PassType.TEMPORARY
                and locked_pass.usage_mode == Pass.UsageMode.ONE_TIME
            ):
                locked_pass.status = Pass.Status.USED
                locked_pass.save(update_fields=["status", "updated_at"])

    # 3. Create AccessEvent inside a nested savepoint so PostgreSQL IntegrityError recovery
    # does not abort the outer atomic block
    try:
        with transaction.atomic():
            event = AccessEvent.objects.create(
                access_pass=locked_pass,
                qr_validation=qr_validation,
                event_type=event_type,
                access_point=access_point,
                controller=controller or access_point.controller,
                operator=operator if getattr(operator, "is_authenticated", False) else None,
                timestamp=now,
                result=result,
                reason_code=reason_code,
                source=source,
                integration_source=integration_source,
                external_event_id=external_event_id,
                vms_camera_id=access_point.vms_camera_id,
                metadata=metadata or {},
            )
    except IntegrityError:
        if external_event_id:
            existing = AccessEvent.objects.get(
                integration_source=integration_source,
                external_event_id=external_event_id,
            )
            return existing, False
        raise

    log_audit_event(
        actor=operator,
        service_account=integration_source if not getattr(operator, "is_authenticated", False) else "",
        action=f"ACCESS_EVENT_{event_type}",
        object_type="AccessEvent",
        object_id=str(event.id),
        new_values={
            "pass_public_id": locked_pass.public_id if locked_pass else None,
            "access_point": access_point.code,
            "result": result,
            "source": source,
        },
        result="SUCCESS" if result == AccessEvent.Result.GRANTED else "DENIED",
        description=f"Зарегистрировано событие {event_type} ({result})",
        request=request,
    )
    return event, True


def get_pass_occupancy_status(access_pass: Pass, zone: AccessZone | None = None) -> dict:
    """
    Compute inside/outside presence status.
    Marks status as authoritative ONLY when all required zone points are tracked.
    """
    qs = AccessEvent.objects.filter(
        access_pass=access_pass,
        event_type__in=[
            AccessEvent.EventType.ENTRY,
            AccessEvent.EventType.EXIT,
            AccessEvent.EventType.MANUAL_ENTRY,
            AccessEvent.EventType.MANUAL_EXIT,
        ],
        result=AccessEvent.Result.GRANTED,
    ).select_related("access_point", "access_point__zone")

    if zone is not None:
        qs = qs.filter(access_point__zone=zone)

    last_event = qs.order_by("-timestamp").first()
    target_zone = zone or (last_event.access_point.zone if last_event else None)
    authoritative = bool(target_zone and target_zone.all_points_tracked)

    if last_event is None:
        return {
            "status": "UNKNOWN",
            "authoritative": authoritative,
            "note": "Нет зарегистрированных проходов.",
        }

    is_inside = last_event.event_type in {
        AccessEvent.EventType.ENTRY,
        AccessEvent.EventType.MANUAL_ENTRY,
    }
    return {
        "status": "INSIDE" if is_inside else "OUTSIDE",
        "authoritative": authoritative,
        "last_event_at": last_event.timestamp.isoformat(),
        "last_access_point": last_event.access_point.code,
        "note": (
            "Достоверный статус (все точки зоны контролируются)."
            if authoritative
            else "Неполные данные: не все точки входа/выхода зоны отслеживаются."
        ),
    }
