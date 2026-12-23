"""Dashboard KPI and chart data aggregation service."""
from datetime import timedelta

from django.db.models import Count, Q
from django.utils import timezone

from apps.access_events.models import AccessEvent
from apps.integrations.models import Integration
from apps.passes.models import Pass
from apps.qr_validation.models import QRValidation


def get_dashboard_metrics() -> dict:
    now = timezone.now()
    today_start = timezone.localtime(now).replace(hour=0, minute=0, second=0, microsecond=0)
    soon_cutoff = now + timedelta(days=7)
    denial_window_start = now - timedelta(days=30)

    pass_qs = Pass.objects.all()
    pass_agg = pass_qs.aggregate(
        total_passes=Count("id"),
        active_permanent=Count(
            "id",
            filter=Q(pass_type=Pass.PassType.PERMANENT, status=Pass.Status.ACTIVE),
        ),
        active_temporary=Count(
            "id",
            filter=Q(pass_type=Pass.PassType.TEMPORARY, status=Pass.Status.ACTIVE),
        ),
        blocked_revoked_expired=Count(
            "id",
            filter=Q(status__in=[Pass.Status.BLOCKED, Pass.Status.REVOKED, Pass.Status.EXPIRED]),
        ),
        expiring_soon=Count(
            "id",
            filter=Q(
                status=Pass.Status.ACTIVE,
                valid_until__isnull=False,
                valid_until__gte=now,
                valid_until__lte=soon_cutoff,
            ),
        ),
    )

    qr_today = QRValidation.objects.filter(checked_at__gte=today_start).count()
    events_agg = AccessEvent.objects.filter(timestamp__gte=today_start).aggregate(
        entries_today=Count(
            "id",
            filter=Q(
                event_type__in=[
                    AccessEvent.EventType.ENTRY,
                    AccessEvent.EventType.MANUAL_ENTRY,
                    AccessEvent.EventType.DEVICE_GRANTED,
                ],
                result=AccessEvent.Result.GRANTED,
            ),
        ),
        exits_today=Count(
            "id",
            filter=Q(
                event_type__in=[AccessEvent.EventType.EXIT, AccessEvent.EventType.MANUAL_EXIT],
                result=AccessEvent.Result.GRANTED,
            ),
        ),
        denials_today=Count("id", filter=Q(result=AccessEvent.Result.DENIED)),
    )

    status_breakdown = list(pass_qs.values("status").annotate(count=Count("id")).order_by("status"))
    denials_by_point = list(
        AccessEvent.objects.filter(result=AccessEvent.Result.DENIED, timestamp__gte=denial_window_start)
        .values("access_point__name")
        .annotate(count=Count("id"))
        .order_by("-count")[:10]
    )
    integrations = list(
        Integration.objects.values("name", "code", "integration_type", "is_mock", "health_status", "last_health_check_at")
    )
    recent_events = list(
        AccessEvent.objects.select_related("access_pass", "access_point", "operator").order_by("-timestamp")[:15]
    )

    return {
        "kpis": {
            "total_passes": pass_agg["total_passes"],
            "active_permanent": pass_agg["active_permanent"],
            "active_temporary": pass_agg["active_temporary"],
            "blocked_revoked_expired": pass_agg["blocked_revoked_expired"],
            "expiring_soon": pass_agg["expiring_soon"],
            "qr_validations_today": qr_today,
            "entries_today": events_agg["entries_today"],
            "exits_today": events_agg["exits_today"],
            "denials_today": events_agg["denials_today"],
        },
        "charts": {
            "status_breakdown": status_breakdown,
            "denials_by_point": denials_by_point,
        },
        "integrations": integrations,
        "recent_events": recent_events,
    }
