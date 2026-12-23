"""Bootstrap 5.3 Russian server-side views covering all EAPMS menu sections."""
import uuid
from datetime import datetime, time

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.paginator import Paginator
from django.db.models import Q
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.utils.dateparse import parse_date, parse_datetime
from django.utils.translation import gettext as _
from django.views.decorators.http import require_POST

from apps.access_control.models import AccessPoint, AccessPolicy
from apps.access_events.models import AccessEvent
from apps.accounts.models import UserRole
from apps.accounts.permissions import role_required
from apps.audit.models import AuditLog
from apps.dashboard.services import get_dashboard_metrics
from apps.departments.models import Department
from apps.employees.models import Employee
from apps.notifications.models import Notification
from apps.passes.models import Pass
from apps.passes.services import block_pass, create_pass, revoke_pass, unblock_pass
from apps.qr_validation.services import generate_dynamic_qr, issue_qr_token
from apps.visitors.models import Organization, Visitor


def paginate_queryset(request, queryset, per_page: int = 25):
    paginator = Paginator(queryset, per_page)
    return paginator.get_page(request.GET.get("page"))


@login_required
def index_view(request):
    metrics = get_dashboard_metrics()
    return render(request, "dashboard/index.html", {"metrics": metrics})


def _parse_uuid_or_none(raw_value: str) -> str | None:
    if not raw_value:
        return None
    try:
        return str(uuid.UUID(raw_value.strip()))
    except (ValueError, TypeError):
        return None


@login_required
def passes_list_view(request, filter_mode: str = "all"):
    qs = Pass.objects.select_related(
        "employee",
        "visitor",
        "visitor__organization_ref",
        "department",
        "access_policy",
    ).all()
    title = _("Все пропуска")
    if filter_mode == "permanent":
        qs = qs.filter(pass_type=Pass.PassType.PERMANENT)
        title = _("Постоянные пропуска")
    elif filter_mode == "temporary":
        qs = qs.filter(pass_type=Pass.PassType.TEMPORARY)
        title = _("Временные пропуска")
    elif filter_mode == "expired":
        qs = qs.filter(status=Pass.Status.EXPIRED)
        title = _("Истёкшие пропуска")

    q = request.GET.get("q", "").strip()
    pass_number = request.GET.get("pass_number", "").strip()
    public_id = request.GET.get("public_id", "").strip()
    pass_type = request.GET.get("pass_type", "").strip()
    holder = request.GET.get("holder", "").strip()
    organization = request.GET.get("organization", "").strip()
    department = request.GET.get("department", "").strip()
    status_filter = request.GET.get("status", "").strip()
    usage_mode = request.GET.get("usage_mode", "").strip()
    qr_mode = request.GET.get("qr_mode", "").strip()
    valid_until_from = request.GET.get("valid_until_from", "").strip()
    valid_until_to = request.GET.get("valid_until_to", "").strip()

    if q:
        qs = qs.filter(
            Q(public_id__icontains=q)
            | Q(pass_number__icontains=q)
            | Q(employee__full_name__icontains=q)
            | Q(visitor__full_name__icontains=q)
            | Q(visitor__organization__icontains=q)
            | Q(visitor__organization_ref__name__icontains=q)
            | Q(department__name__icontains=q)
        )
    if pass_number:
        qs = qs.filter(pass_number__icontains=pass_number)
    if public_id:
        qs = qs.filter(public_id__icontains=public_id)
    if pass_type and filter_mode not in {"permanent", "temporary"} and pass_type in Pass.PassType.values:
        qs = qs.filter(pass_type=pass_type)
    if holder:
        qs = qs.filter(Q(employee__full_name__icontains=holder) | Q(visitor__full_name__icontains=holder))

    org_uuid = _parse_uuid_or_none(organization)
    if org_uuid:
        qs = qs.filter(visitor__organization_ref_id=org_uuid)

    dept_uuid = _parse_uuid_or_none(department)
    if dept_uuid:
        qs = qs.filter(department_id=dept_uuid)

    if status_filter and status_filter in Pass.Status.values:
        qs = qs.filter(status=status_filter)
    if usage_mode and usage_mode in Pass.UsageMode.values:
        qs = qs.filter(usage_mode=usage_mode)
    if qr_mode and qr_mode in Pass.QRMode.values:
        qs = qs.filter(qr_mode=qr_mode)

    tz = timezone.get_current_timezone()
    parsed_from = parse_date(valid_until_from) if valid_until_from else None
    if parsed_from:
        qs = qs.filter(valid_until__gte=timezone.make_aware(datetime.combine(parsed_from, time.min), tz))
    parsed_to = parse_date(valid_until_to) if valid_until_to else None
    if parsed_to:
        qs = qs.filter(valid_until__lte=timezone.make_aware(datetime.combine(parsed_to, time.max), tz))

    query_params = request.GET.copy()
    query_params.pop("page", None)
    query_string = query_params.urlencode()

    page_obj = paginate_queryset(request, qs)
    return render(
        request,
        "dashboard/passes_list.html",
        {
            "title": title,
            "filter_mode": filter_mode,
            "passes": page_obj,
            "page_obj": page_obj,
            "query_string": query_string,
            "q": q,
            "status_filter": status_filter,
            "filters": {
                "q": q,
                "pass_number": pass_number,
                "public_id": public_id,
                "pass_type": pass_type,
                "holder": holder,
                "organization": organization,
                "department": department,
                "status": status_filter,
                "usage_mode": usage_mode,
                "qr_mode": qr_mode,
                "valid_until_from": valid_until_from,
                "valid_until_to": valid_until_to,
            },
            "status_choices": Pass.Status.choices,
            "pass_type_choices": Pass.PassType.choices,
            "usage_mode_choices": Pass.UsageMode.choices,
            "qr_mode_choices": Pass.QRMode.choices,
            "organizations": Organization.objects.all().order_by("name"),
            "departments": Department.objects.all().order_by("name"),
        },
    )


@role_required(UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.PASS_REGISTRAR, UserRole.HR_MANAGER, UserRole.RECEPTION)
def pass_create_view(request):
    if request.method == "POST":
        pass_type = request.POST.get("pass_type", Pass.PassType.PERMANENT)
        data = {
            "pass_type": pass_type,
            "pass_number": request.POST.get("pass_number", "").strip(),
            "usage_mode": request.POST.get("usage_mode", Pass.UsageMode.MULTI_USE),
            "qr_mode": request.POST.get("qr_mode", Pass.QRMode.DYNAMIC),
            "visit_purpose": request.POST.get("visit_purpose", "").strip(),
            "comment": request.POST.get("comment", "").strip(),
            "department_id": request.POST.get("department") or None,
            "access_policy_id": request.POST.get("access_policy") or None,
        }
        if pass_type == Pass.PassType.PERMANENT:
            data["employee_id"] = request.POST.get("employee") or None
        else:
            data["visitor_id"] = request.POST.get("visitor") or None
            data["host_employee_id"] = request.POST.get("host_employee") or None

        raw_until = request.POST.get("valid_until", "").strip()
        if raw_until:
            parsed = parse_datetime(raw_until)
            if parsed:
                data["valid_until"] = parsed

        try:
            created = create_pass(actor=request.user, request=request, **data)
            messages.success(request, _("Пропуск %(num)s успешно создан.") % {"num": created.pass_number})
            return redirect("dashboard:pass_detail", public_id=created.public_id)
        except (ValidationError, PermissionDenied) as exc:
            messages.error(request, str(exc))

    return render(
        request,
        "dashboard/pass_create.html",
        {
            "employees": Employee.objects.filter(is_active=True),
            "visitors": Visitor.objects.filter(is_active=True),
            "departments": Department.objects.filter(is_active=True),
            "policies": AccessPolicy.objects.filter(is_active=True),
        },
    )


@login_required
def pass_detail_view(request, public_id: str):
    access_pass = get_object_or_404(
        Pass.objects.select_related("employee", "visitor", "host_employee", "department", "access_policy"),
        public_id=public_id,
    )
    if request.method == "POST":
        action = request.POST.get("action")
        reason = request.POST.get("reason", "").strip()
        try:
            if action == "block":
                block_pass(access_pass=access_pass, actor=request.user, reason=reason, request=request)
                messages.warning(request, _("Пропуск заблокирован."))
            elif action == "unblock":
                unblock_pass(access_pass=access_pass, actor=request.user, reason=reason, request=request)
                messages.success(request, _("Пропуск разблокирован."))
            elif action == "revoke":
                revoke_pass(access_pass=access_pass, actor=request.user, reason=reason, request=request)
                messages.danger(request, _("Пропуск аннулирован.")) if hasattr(messages, "danger") else messages.error(request, _("Пропуск аннулирован."))
            elif action == "reissue_qr":
                issue_qr_token(access_pass=access_pass, actor=request.user, request=request)
                messages.success(request, _("QR-токен перевыпущен; предыдущая версия отозвана."))
        except (ValidationError, PermissionDenied) as exc:
            messages.error(request, str(exc))
        return redirect("dashboard:pass_detail", public_id=public_id)

    dynamic_qr = None
    if access_pass.status == Pass.Status.ACTIVE and access_pass.qr_mode == Pass.QRMode.DYNAMIC:
        dynamic_qr = generate_dynamic_qr(
            access_pass=access_pass,
            actor=request.user,
            session_key=request.session.session_key or "",
            request=request,
        )

    return render(
        request,
        "dashboard/pass_detail.html",
        {
            "pass_obj": access_pass,
            "dynamic_qr": dynamic_qr,
            "events": access_pass.access_events.select_related("access_point", "operator")[:20],
            "validations": access_pass.validations.select_related("access_point", "checked_by")[:20],
        },
    )


@role_required(UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.SECURITY_OFFICER)
def qr_scanner_view(request):
    access_points = AccessPoint.objects.filter(is_active=True).select_related("zone")
    return render(request, "dashboard/qr_scanner.html", {"access_points": access_points})


@login_required
def access_events_list_view(request):
    page_obj = paginate_queryset(
        request,
        AccessEvent.objects.select_related("access_pass", "access_point", "operator").all(),
    )
    rows = [
        [
            e.timestamp.strftime("%d.%m.%Y %H:%M:%S"),
            e.get_event_type_display(),
            e.get_result_display(),
            e.access_pass.public_id if e.access_pass else "-",
            e.access_point.code,
            e.get_source_display(),
            e.operator.username if e.operator else "-",
        ]
        for e in page_obj
    ]
    return render(
        request,
        "dashboard/generic_table.html",
        {
            "title": _("Проходы и события"),
            "headers": ["Время", "Тип", "Результат", "Пропуск", "Точка", "Источник", "Оператор"],
            "rows": rows,
            "page_obj": page_obj,
        },
    )


@login_required
def notifications_list_view(request):
    page_obj = paginate_queryset(
        request,
        Notification.objects.filter(recipient=request.user).order_by("-created_at"),
    )
    return render(request, "dashboard/notifications_list.html", {"page_obj": page_obj})


@login_required
@require_POST
def notifications_mark_all_read_view(request):
    Notification.objects.filter(recipient=request.user, is_read=False).update(is_read=True)
    messages.success(request, _("Все уведомления отмечены прочитанными."))
    return redirect("dashboard:notifications_list")


@role_required(UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.AUDITOR, UserRole.HR_MANAGER, UserRole.ACCESS_CONTROL_ADMIN)
def reports_page_view(request):
    return render(request, "dashboard/reports.html")


@role_required(UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.AUDITOR)
def audit_list_view(request):
    page_obj = paginate_queryset(request, AuditLog.objects.select_related("actor").all())
    rows = [
        [
            a.timestamp.strftime("%d.%m.%Y %H:%M:%S"),
            a.actor.username if a.actor else a.service_account,
            a.action,
            f"{a.object_type}:{a.object_id}",
            a.result,
            a.correlation_id,
        ]
        for a in page_obj
    ]
    return render(
        request,
        "dashboard/generic_table.html",
        {
            "title": _("Журнал аудита"),
            "headers": ["Время", "Актор", "Действие", "Объект", "Результат", "Correlation ID"],
            "rows": rows,
            "page_obj": page_obj,
        },
    )


@login_required
def settings_page_view(request):
    return render(request, "dashboard/settings.html")
