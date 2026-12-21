"""Bootstrap 5.3 Russian server-side views covering all EAPMS menu sections."""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied, ValidationError
from django.db.models import Q
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.dateparse import parse_datetime
from django.utils.translation import gettext as _

from apps.access_control.models import AccessPoint, AccessPolicy
from apps.access_events.models import AccessEvent
from apps.accounts.models import UserRole
from apps.accounts.permissions import role_required
from apps.audit.models import AuditLog
from apps.dashboard.services import get_dashboard_metrics
from apps.departments.models import Department
from apps.employees.models import Employee
from apps.integrations.models import Integration
from apps.passes.models import Pass
from apps.passes.services import block_pass, create_pass, revoke_pass, unblock_pass
from apps.qr_validation.services import generate_dynamic_qr, issue_qr_token
from apps.visitors.models import Visitor


@login_required
def index_view(request):
    metrics = get_dashboard_metrics()
    return render(request, "dashboard/index.html", {"metrics": metrics})


@login_required
def passes_list_view(request, filter_mode: str = "all"):
    qs = Pass.objects.select_related("employee", "visitor", "department", "access_policy").all()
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
    if q:
        qs = qs.filter(
            Q(public_id__icontains=q)
            | Q(pass_number__icontains=q)
            | Q(employee__full_name__icontains=q)
            | Q(visitor__full_name__icontains=q)
            | Q(visitor__organization__icontains=q)
            | Q(department__name__icontains=q)
        )
    status_filter = request.GET.get("status", "").strip()
    if status_filter:
        qs = qs.filter(status=status_filter)

    return render(
        request,
        "dashboard/passes_list.html",
        {
            "title": title,
            "passes": qs[:200],
            "q": q,
            "status_filter": status_filter,
            "status_choices": Pass.Status.choices,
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
def employees_list_view(request):
    items = Employee.objects.select_related("department").all()[:200]
    rows = [[e.full_name, e.employee_code, e.position, e.department.name, "Активен" if e.is_active else "Неактивен"] for e in items]
    return render(
        request,
        "dashboard/generic_table.html",
        {"title": _("Сотрудники"), "headers": ["ФИО", "Табельный №", "Должность", "Подразделение", "Статус"], "rows": rows},
    )


@login_required
def visitors_list_view(request):
    items = Visitor.objects.all()[:200]
    rows = [[v.full_name, v.organization, v.phone or "-", "Активен" if v.is_active else "Архив"] for v in items]
    return render(
        request,
        "dashboard/generic_table.html",
        {"title": _("Посетители"), "headers": ["ФИО", "Организация", "Телефон", "Статус"], "rows": rows},
    )


@login_required
def access_events_list_view(request):
    items = AccessEvent.objects.select_related("access_pass", "access_point", "operator").all()[:200]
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
        for e in items
    ]
    return render(
        request,
        "dashboard/generic_table.html",
        {
            "title": _("Проходы и события"),
            "headers": ["Время", "Тип", "Результат", "Пропуск", "Точка", "Источник", "Оператор"],
            "rows": rows,
        },
    )


@login_required
def access_points_list_view(request):
    items = AccessPoint.objects.select_related("zone", "controller").all()[:200]
    rows = [
        [
            ap.code,
            ap.name,
            ap.get_point_type_display(),
            ap.zone.name,
            ap.controller.name if ap.controller else "-",
            ap.vms_camera_id or "-",
        ]
        for ap in items
    ]
    return render(
        request,
        "dashboard/generic_table.html",
        {
            "title": _("Точки доступа"),
            "headers": ["Код", "Название", "Тип", "Зона", "Контроллер", "Камера VMS"],
            "rows": rows,
        },
    )


@role_required(UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.ACCESS_CONTROL_ADMIN)
def integrations_list_view(request):
    items = Integration.objects.all()
    rows = [
        [
            i.code,
            i.name,
            i.get_integration_type_display(),
            "MOCK / REFERENCE" if i.is_mock else "PRODUCTION",
            i.get_health_status_display(),
            i.last_health_check_at.strftime("%d.%m.%Y %H:%M") if i.last_health_check_at else "-",
        ]
        for i in items
    ]
    return render(
        request,
        "dashboard/generic_table.html",
        {
            "title": _("Интеграции СКУД и VMS"),
            "headers": ["Код", "Название", "Тип", "Режим", "Статус", "Проверка"],
            "rows": rows,
        },
    )


@role_required(UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.AUDITOR, UserRole.HR_MANAGER, UserRole.ACCESS_CONTROL_ADMIN)
def reports_page_view(request):
    return render(request, "dashboard/reports.html")


@role_required(UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.AUDITOR)
def audit_list_view(request):
    items = AuditLog.objects.select_related("actor").all()[:200]
    rows = [
        [
            a.timestamp.strftime("%d.%m.%Y %H:%M:%S"),
            a.actor.username if a.actor else a.service_account,
            a.action,
            f"{a.object_type}:{a.object_id}",
            a.result,
            a.correlation_id,
        ]
        for a in items
    ]
    return render(
        request,
        "dashboard/generic_table.html",
        {
            "title": _("Журнал аудита"),
            "headers": ["Время", "Актор", "Действие", "Объект", "Результат", "Correlation ID"],
            "rows": rows,
        },
    )


@login_required
def settings_page_view(request):
    return render(request, "dashboard/settings.html")
