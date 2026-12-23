"""QR issuance, reissue, dynamic QR generation, and real-time server-side validation."""
import secrets
from dataclasses import dataclass
from datetime import timedelta

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import DatabaseError, transaction
from django.utils import timezone

from apps.access_control.models import AccessPoint
from apps.audit.services import log_audit_event
from apps.passes.models import Pass
from apps.qr_validation.models import DynamicQRNonce, QRToken, QRValidation
from apps.qr_validation.signing import (
    QRSigningError,
    build_verification_url,
    hash_value,
    sign_qr_payload,
    verify_qr_signature,
)


@dataclass
class ValidationOutcome:
    validation: QRValidation
    is_valid: bool
    reason_code: str
    holder_info: dict


@transaction.atomic
def issue_qr_token(*, access_pass: Pass, actor=None, mode: str | None = None, request=None) -> tuple[QRToken, str, str]:
    """Issue a new QRToken version, automatically revoking any previous active tokens for the pass."""
    now = timezone.now()
    locked_pass = Pass.objects.select_for_update().get(pk=access_pass.pk)
    QRToken.objects.filter(access_pass=locked_pass, is_revoked=False).update(
        is_revoked=True,
        revoked_at=now,
        revocation_reason="REISSUED",
    )
    last_version = (
        QRToken.objects.filter(access_pass=locked_pass).order_by("-version").values_list("version", flat=True).first()
        or 0
    )
    resolved_mode = mode or locked_pass.qr_mode
    token_obj = QRToken(
        access_pass=locked_pass,
        version=last_version + 1,
        mode=resolved_mode,
        issued_by=actor if getattr(actor, "is_authenticated", False) else None,
    )
    signed_token, key_id = sign_qr_payload(token_id=str(token_obj.id), mode=resolved_mode)
    token_obj.key_id = key_id
    token_obj.token_hash = hash_value(signed_token)
    token_obj.save()

    log_audit_event(
        actor=actor,
        action="QR_TOKEN_ISSUED",
        object_type="Pass",
        object_id=access_pass.public_id,
        new_values={"token_id": str(token_obj.id), "version": token_obj.version, "mode": resolved_mode},
        result="SUCCESS",
        description=f"Выпущен QR-токен v{token_obj.version}",
        request=request,
    )
    return token_obj, signed_token, build_verification_url(signed_token)


def get_active_static_qr_url(access_pass: Pass) -> str:
    """Return a freshly signed static verification URL for the current active QRToken."""
    token_obj = access_pass.qr_tokens.filter(is_revoked=False).order_by("-version").first()
    if token_obj is None:
        token_obj, signed_token, url = issue_qr_token(access_pass=access_pass, mode=access_pass.qr_mode)
        return url
    signed_token, _kid = sign_qr_payload(token_id=str(token_obj.id), mode=access_pass.qr_mode)
    return build_verification_url(signed_token)


@transaction.atomic
def generate_dynamic_qr(*, access_pass: Pass, actor=None, session_key: str = "", ttl_seconds: int | None = None, request=None) -> dict:
    """Generate a short-lived signed Dynamic QR token with a unique single-use nonce."""
    if access_pass.status != Pass.Status.ACTIVE:
        raise ValidationError("Динамический QR доступен только для активного пропуска.")

    token_obj = access_pass.qr_tokens.filter(is_revoked=False).order_by("-version").first()
    if token_obj is None:
        token_obj, _signed, _url = issue_qr_token(access_pass=access_pass, actor=actor, mode=Pass.QRMode.DYNAMIC, request=request)

    ttl = int(ttl_seconds or getattr(settings, "QR_DYNAMIC_TTL_SECONDS", 60))
    nonce_plain = secrets.token_urlsafe(18)
    expires_at = timezone.now() + timedelta(seconds=ttl)

    DynamicQRNonce.objects.create(
        qr_token=token_obj,
        nonce_hash=hash_value(nonce_plain),
        session_key_hash=hash_value(session_key) if session_key else "",
        expires_at=expires_at,
    )

    signed_token, _kid = sign_qr_payload(
        token_id=str(token_obj.id),
        mode=Pass.QRMode.DYNAMIC,
        nonce=nonce_plain,
        ttl_seconds=ttl,
    )

    return {
        "pass_public_id": access_pass.public_id,
        "mode": Pass.QRMode.DYNAMIC,
        "signed_token": signed_token,
        "verification_url": build_verification_url(signed_token),
        "expires_at": expires_at.isoformat(),
        "refresh_interval_seconds": max(10, ttl - 10),
    }


def _check_policy_and_antipassback(
    *,
    access_pass: Pass,
    access_point: AccessPoint | None,
    intended_direction: str,
    token_mode: str,
    now,
) -> str | None:
    """Evaluate AccessPolicy (zone, time window, weekday, dynamic QR, daily limit) and Anti-passback."""
    policy = access_pass.access_policy
    if (
        access_pass.qr_mode == Pass.QRMode.DYNAMIC
        or (policy and policy.is_active and policy.require_dynamic_qr)
    ) and token_mode != Pass.QRMode.DYNAMIC:
        return QRValidation.ReasonCode.DYNAMIC_QR_REQUIRED

    if policy and policy.is_active:

        if access_point is not None and policy.allowed_zones.exists():
            if not policy.allowed_zones.filter(pk=access_point.zone_id).exists():
                return QRValidation.ReasonCode.ZONE_NOT_ALLOWED

        local_now = timezone.localtime(now)
        if policy.allowed_weekdays and local_now.weekday() not in policy.allowed_weekdays:
            return QRValidation.ReasonCode.TIME_WINDOW_DENIED

        if policy.allowed_from_time and policy.allowed_until_time:
            current_t = local_now.time()
            if policy.allowed_from_time <= policy.allowed_until_time:
                in_window = policy.allowed_from_time <= current_t <= policy.allowed_until_time
            else:
                # Overnight shift window (e.g., 22:00 - 06:00)
                in_window = current_t >= policy.allowed_from_time or current_t <= policy.allowed_until_time
            if not in_window:
                return QRValidation.ReasonCode.TIME_WINDOW_DENIED

        if policy.max_entries_per_day:
            from apps.access_events.models import AccessEvent

            start_of_day = local_now.replace(hour=0, minute=0, second=0, microsecond=0)
            entries_today = AccessEvent.objects.filter(
                access_pass=access_pass,
                event_type__in=[
                    AccessEvent.EventType.ENTRY,
                    AccessEvent.EventType.MANUAL_ENTRY,
                    AccessEvent.EventType.DEVICE_GRANTED,
                ],
                result=AccessEvent.Result.GRANTED,
                timestamp__gte=start_of_day,
            ).count()
            if entries_today >= policy.max_entries_per_day:
                return QRValidation.ReasonCode.DAILY_LIMIT_EXCEEDED

    # Anti-passback check
    enforce_apb = bool(policy.enforce_anti_passback) if (policy and policy.is_active) else False
    if enforce_apb and intended_direction in {"ENTRY", "EXIT"}:
        from apps.access_events.models import AccessEvent

        last_passage = (
            AccessEvent.objects.filter(
                access_pass=access_pass,
                event_type__in=[
                    AccessEvent.EventType.ENTRY,
                    AccessEvent.EventType.EXIT,
                    AccessEvent.EventType.MANUAL_ENTRY,
                    AccessEvent.EventType.MANUAL_EXIT,
                ],
                result=AccessEvent.Result.GRANTED,
            )
            .order_by("-timestamp")
            .first()
        )
        if last_passage:
            last_was_entry = last_passage.event_type in {
                AccessEvent.EventType.ENTRY,
                AccessEvent.EventType.MANUAL_ENTRY,
            }
            if intended_direction == "ENTRY" and last_was_entry:
                return QRValidation.ReasonCode.ANTI_PASSBACK_VIOLATION
            if intended_direction == "EXIT" and not last_was_entry:
                return QRValidation.ReasonCode.ANTI_PASSBACK_VIOLATION

    return None


def validate_qr_token(
    *,
    raw_token_or_url: str,
    checked_by=None,
    access_point: AccessPoint | None = None,
    intended_direction: str = "ENTRY",
    consume_nonce_now: bool = False,
    request=None,
) -> ValidationOutcome:
    """
    Validate a QR token in real time on the server and record a QRValidation.
    NEVER creates an AccessEvent (strict separation of QR Validation vs physical passage).
    """
    now = timezone.now()

    def _record(
        *,
        result: str,
        reason_code: str,
        access_pass: Pass | None = None,
        qr_token: QRToken | None = None,
        dynamic_nonce: DynamicQRNonce | None = None,
        holder_info: dict | None = None,
    ) -> ValidationOutcome:
        val = QRValidation.objects.create(
            access_pass=access_pass,
            qr_token=qr_token,
            dynamic_nonce=dynamic_nonce,
            access_point=access_point,
            checked_by=checked_by if getattr(checked_by, "is_authenticated", False) else None,
            intended_direction=intended_direction,
            result=result,
            reason_code=reason_code,
            metadata={"mode": qr_token.mode if qr_token else ""},
        )
        log_audit_event(
            actor=checked_by,
            action="QR_VALIDATED",
            object_type="Pass",
            object_id=access_pass.public_id if access_pass else "UNKNOWN",
            new_values={
                "validation_id": str(val.id),
                "result": result,
                "reason_code": reason_code,
                "access_point": access_point.code if access_point else "",
            },
            result="SUCCESS" if result == QRValidation.Result.VALID else "DENIED",
            description=f"QR validation: {result} ({reason_code})",
            request=request,
        )
        return ValidationOutcome(
            validation=val,
            is_valid=(result == QRValidation.Result.VALID),
            reason_code=reason_code,
            holder_info=holder_info or {},
        )

    # 1. Verify cryptographic format & signature (zero PII leaked on error)
    try:
        payload = verify_qr_signature(raw_token_or_url)
    except QRSigningError as exc:
        return _record(result=QRValidation.Result.INVALID, reason_code=exc.reason_code)

    # 2. Live DB verification (Fail Secure on DB error)
    try:
        with transaction.atomic():
            qr_token = (
                QRToken.objects.select_related(
                    "access_pass",
                    "access_pass__employee",
                    "access_pass__employee__department",
                    "access_pass__visitor",
                    "access_pass__department",
                    "access_pass__access_policy",
                )
                .filter(pk=payload["tid"])
                .first()
            )
            if qr_token is None or qr_token.access_pass is None:
                return _record(result=QRValidation.Result.INVALID, reason_code=QRValidation.ReasonCode.PASS_NOT_FOUND)

            access_pass = qr_token.access_pass
            if qr_token.is_revoked:
                return _record(
                    result=QRValidation.Result.INVALID,
                    reason_code=QRValidation.ReasonCode.TOKEN_REVOKED,
                    access_pass=access_pass,
                    qr_token=qr_token,
                )

            # Dynamic QR nonce check (atomic)
            dynamic_nonce = None
            token_mode = payload.get("mode", Pass.QRMode.STATIC)
            if token_mode == Pass.QRMode.DYNAMIC:
                nonce_raw = payload.get("nonce")
                if not nonce_raw:
                    return _record(
                        result=QRValidation.Result.INVALID,
                        reason_code=QRValidation.ReasonCode.MALFORMED_TOKEN,
                        access_pass=access_pass,
                        qr_token=qr_token,
                    )
                dynamic_nonce = (
                    DynamicQRNonce.objects.select_for_update()
                    .filter(qr_token=qr_token, nonce_hash=hash_value(str(nonce_raw)))
                    .first()
                )
                if dynamic_nonce is None:
                    return _record(
                        result=QRValidation.Result.INVALID,
                        reason_code=QRValidation.ReasonCode.INVALID_SIGNATURE,
                        access_pass=access_pass,
                        qr_token=qr_token,
                    )
                if dynamic_nonce.used_at is not None:
                    return _record(
                        result=QRValidation.Result.INVALID,
                        reason_code=QRValidation.ReasonCode.TOKEN_ALREADY_USED,
                        access_pass=access_pass,
                        qr_token=qr_token,
                        dynamic_nonce=dynamic_nonce,
                    )
                skew = timedelta(seconds=int(getattr(settings, "QR_CLOCK_SKEW_SECONDS", 10)))
                if now > dynamic_nonce.expires_at + skew:
                    return _record(
                        result=QRValidation.Result.INVALID,
                        reason_code=QRValidation.ReasonCode.TOKEN_EXPIRED,
                        access_pass=access_pass,
                        qr_token=qr_token,
                        dynamic_nonce=dynamic_nonce,
                    )

            # Live pass status checks
            status_map = {
                Pass.Status.BLOCKED: QRValidation.ReasonCode.PASS_BLOCKED,
                Pass.Status.REVOKED: QRValidation.ReasonCode.PASS_REVOKED,
                Pass.Status.SUSPENDED: QRValidation.ReasonCode.PASS_SUSPENDED,
                Pass.Status.USED: QRValidation.ReasonCode.PASS_ALREADY_USED,
                Pass.Status.EXPIRED: QRValidation.ReasonCode.PASS_EXPIRED,
                Pass.Status.PENDING: QRValidation.ReasonCode.PASS_NOT_YET_ACTIVE,
                Pass.Status.APPROVED: QRValidation.ReasonCode.PASS_NOT_YET_ACTIVE,
            }
            if access_pass.status != Pass.Status.ACTIVE:
                return _record(
                    result=QRValidation.Result.INVALID,
                    reason_code=status_map.get(access_pass.status, QRValidation.ReasonCode.STATUS_UNVERIFIABLE),
                    access_pass=access_pass,
                    qr_token=qr_token,
                    dynamic_nonce=dynamic_nonce,
                )

            # Real-time time bounds (never rely solely on periodic Celery expiry)
            if access_pass.valid_from and now < access_pass.valid_from:
                return _record(
                    result=QRValidation.Result.INVALID,
                    reason_code=QRValidation.ReasonCode.PASS_NOT_YET_ACTIVE,
                    access_pass=access_pass,
                    qr_token=qr_token,
                    dynamic_nonce=dynamic_nonce,
                )
            if access_pass.valid_until and now > access_pass.valid_until:
                return _record(
                    result=QRValidation.Result.INVALID,
                    reason_code=QRValidation.ReasonCode.PASS_EXPIRED,
                    access_pass=access_pass,
                    qr_token=qr_token,
                    dynamic_nonce=dynamic_nonce,
                )

            # Policy & Anti-passback checks
            policy_error = _check_policy_and_antipassback(
                access_pass=access_pass,
                access_point=access_point,
                intended_direction=intended_direction,
                token_mode=token_mode,
                now=now,
            )
            if policy_error:
                return _record(
                    result=QRValidation.Result.INVALID,
                    reason_code=policy_error,
                    access_pass=access_pass,
                    qr_token=qr_token,
                    dynamic_nonce=dynamic_nonce,
                )

            if consume_nonce_now and dynamic_nonce is not None:
                updated = DynamicQRNonce.objects.filter(pk=dynamic_nonce.pk, used_at__isnull=True).update(used_at=now)
                if updated != 1:
                    return _record(
                        result=QRValidation.Result.INVALID,
                        reason_code=QRValidation.ReasonCode.TOKEN_ALREADY_USED,
                        access_pass=access_pass,
                        qr_token=qr_token,
                        dynamic_nonce=dynamic_nonce,
                    )

            holder_info = {
                "public_id": access_pass.public_id,
                "pass_number": access_pass.pass_number,
                "pass_type": access_pass.pass_type,
                "usage_mode": access_pass.usage_mode,
                "qr_mode": token_mode,
                "holder_name": access_pass.holder_name,
                "department": access_pass.department.name if access_pass.department else "",
                "organization": access_pass.visitor.organization if access_pass.visitor else "",
                "valid_until": access_pass.valid_until.isoformat() if access_pass.valid_until else None,
                "has_photo": bool(access_pass.holder_photo),
            }
            return _record(
                result=QRValidation.Result.VALID,
                reason_code=QRValidation.ReasonCode.OK,
                access_pass=access_pass,
                qr_token=qr_token,
                dynamic_nonce=dynamic_nonce,
                holder_info=holder_info,
            )
    except DatabaseError:
        return ValidationOutcome(
            validation=QRValidation(
                result=QRValidation.Result.INVALID,
                reason_code=QRValidation.ReasonCode.STATUS_UNVERIFIABLE,
            ),
            is_valid=False,
            reason_code=QRValidation.ReasonCode.STATUS_UNVERIFIABLE,
            holder_info={},
        )
