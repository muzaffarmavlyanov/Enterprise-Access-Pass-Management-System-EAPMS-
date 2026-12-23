"""Full Bootstrap 5.3 Web UI CRUD views for Users/Roles, Org Structure, Employees, Organizations, Visitors, Access Topology, and Integrations."""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.db import IntegrityError
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.translation import gettext as _
from django.views.decorators.http import require_POST

from apps.access_control.models import (
    AccessController,
    AccessPoint,
    AccessPolicy,
    AccessZone,
    Building,
    Site,
)
from apps.accounts.models import ROLE_PERMISSIONS_MATRIX, User, UserRole
from apps.accounts.permissions import role_required
from apps.audit.services import log_audit_event
from apps.departments.models import Department
from apps.employees.models import Employee
from apps.integrations.models import Integration
from apps.integrations.services import run_health_check, run_sync_job
from apps.passes.storage import validate_uploaded_file
from apps.visitors.models import Organization, Visitor


# =============================================================================
# 1. Users & Roles (SYSTEM_ADMIN)
# =============================================================================

@role_required(UserRole.SYSTEM_ADMIN)
def users_list_view(request):
    users = User.objects.all().order_by("username")
    return render(
        request,
        "dashboard/users_list.html",
        {"users": users, "role_matrix": ROLE_PERMISSIONS_MATRIX},
    )


@role_required(UserRole.SYSTEM_ADMIN)
def user_create_view(request):
    if request.method == "POST":
        username = request.POST.get("username", "").strip()
        email = request.POST.get("email", "").strip()
        first_name = request.POST.get("first_name", "").strip()
        last_name = request.POST.get("last_name", "").strip()
        role = request.POST.get("role", UserRole.VIEWER)
        department_name = request.POST.get("department_name", "").strip()
        password = request.POST.get("password", "")
        can_view_video = request.POST.get("can_view_video") == "on"
        is_active = request.POST.get("is_active", "on") == "on"

        try:
            if not username:
                raise ValidationError(_("Имя пользователя обязательно."))
            validate_password(password)
            user = User(
                username=username,
                email=email,
                first_name=first_name,
                last_name=last_name,
                role=role,
                department_name=department_name,
                can_view_video=can_view_video,
                is_active=is_active,
                is_staff=(role == UserRole.SYSTEM_ADMIN),
            )
            user.set_password(password)
            user.save()
            log_audit_event(
                actor=request.user,
                action="USER_CREATED",
                object_type="User",
                object_id=str(user.pk),
                new_values={"username": user.username, "role": user.role, "is_active": user.is_active},
                request=request,
            )
            messages.success(request, _("Пользователь %(u)s создан.") % {"u": user.username})
            return redirect("dashboard:users_list")
        except (ValidationError, IntegrityError) as exc:
            messages.error(request, str(exc))

    return render(
        request,
        "dashboard/user_form.html",
        {"role_choices": UserRole.choices, "edit_user": None},
    )


@role_required(UserRole.SYSTEM_ADMIN)
def user_edit_view(request, user_id):
    target = get_object_or_404(User, pk=user_id)
    if request.method == "POST":
        new_role = request.POST.get("role", target.role)
        new_active = request.POST.get("is_active") == "on"
        new_password = request.POST.get("password", "").strip()

        if target.pk == request.user.pk and (not new_active or new_role != UserRole.SYSTEM_ADMIN):
            messages.error(request, _("Нельзя деактивировать или понизить собственную учётную запись администратора."))
        else:
            try:
                old_values = {"role": target.role, "is_active": target.is_active, "can_view_video": target.can_view_video}
                target.email = request.POST.get("email", "").strip()
                target.first_name = request.POST.get("first_name", "").strip()
                target.last_name = request.POST.get("last_name", "").strip()
                target.department_name = request.POST.get("department_name", "").strip()
                target.role = new_role
                target.is_active = new_active
                target.can_view_video = request.POST.get("can_view_video") == "on"
                target.is_staff = new_role == UserRole.SYSTEM_ADMIN
                if new_password:
                    validate_password(new_password, user=target)
                    target.set_password(new_password)
                target.save()
                log_audit_event(
                    actor=request.user,
                    action="USER_UPDATED",
                    object_type="User",
                    object_id=str(target.pk),
                    old_values=old_values,
                    new_values={"role": target.role, "is_active": target.is_active, "password_changed": bool(new_password)},
                    request=request,
                )
                messages.success(request, _("Учётная запись %(u)s обновлена.") % {"u": target.username})
                return redirect("dashboard:users_list")
            except (ValidationError, IntegrityError) as exc:
                messages.error(request, str(exc))

    return render(
        request,
        "dashboard/user_form.html",
        {"role_choices": UserRole.choices, "edit_user": target},
    )


# =============================================================================
# 2. Enterprise Org Structure (Departments)
# =============================================================================

@login_required
def departments_list_view(request):
    departments = Department.objects.select_related("parent").all().order_by("code")
    return render(request, "dashboard/departments_list.html", {"departments": departments})


@role_required(UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.HR_MANAGER)
def department_create_view(request):
    if request.method == "POST":
        try:
            dept = Department(
                name=request.POST.get("name", "").strip(),
                code=request.POST.get("code", "").strip(),
                parent_id=request.POST.get("parent") or None,
                is_active=request.POST.get("is_active", "on") == "on",
            )
            dept.save()
            log_audit_event(
                actor=request.user,
                action="DEPARTMENT_CREATED",
                object_type="Department",
                object_id=str(dept.pk),
                new_values={"name": dept.name, "code": dept.code},
                request=request,
            )
            messages.success(request, _("Подразделение %(n)s создано.") % {"n": dept.name})
            return redirect("dashboard:departments_list")
        except (ValidationError, IntegrityError) as exc:
            messages.error(request, str(exc))

    return render(
        request,
        "dashboard/department_form.html",
        {"parents": Department.objects.all(), "dept": None},
    )


@role_required(UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.HR_MANAGER)
def department_edit_view(request, dept_id):
    dept = get_object_or_404(Department, pk=dept_id)
    if request.method == "POST":
        try:
            dept.name = request.POST.get("name", "").strip()
            dept.code = request.POST.get("code", "").strip()
            dept.parent_id = request.POST.get("parent") or None
            dept.is_active = request.POST.get("is_active") == "on"
            dept.save()
            log_audit_event(
                actor=request.user,
                action="DEPARTMENT_UPDATED",
                object_type="Department",
                object_id=str(dept.pk),
                new_values={"name": dept.name, "code": dept.code, "is_active": dept.is_active},
                request=request,
            )
            messages.success(request, _("Подразделение обновлено."))
            return redirect("dashboard:departments_list")
        except (ValidationError, IntegrityError) as exc:
            messages.error(request, str(exc))

    return render(
        request,
        "dashboard/department_form.html",
        {"parents": Department.objects.exclude(pk=dept.pk), "dept": dept},
    )


# =============================================================================
# 3. Employees
# =============================================================================

@login_required
def employees_list_view(request):
    from apps.dashboard.views import paginate_queryset

    page_obj = paginate_queryset(request, Employee.objects.select_related("department").all().order_by("full_name"))
    return render(request, "dashboard/employees_list.html", {"employees": page_obj, "page_obj": page_obj})


@role_required(UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.HR_MANAGER)
def employee_create_view(request):
    if request.method == "POST":
        photo = request.FILES.get("photo")
        try:
            if photo:
                validate_uploaded_file(photo, allow_pdf=False)
            emp = Employee(
                full_name=request.POST.get("full_name", "").strip(),
                employee_code=request.POST.get("employee_code", "").strip(),
                position=request.POST.get("position", "").strip(),
                department_id=request.POST.get("department"),
                email=request.POST.get("email", "").strip(),
                phone=request.POST.get("phone", "").strip(),
                photo=photo,
                is_active=request.POST.get("is_active", "on") == "on",
            )
            emp.full_clean()
            emp.save()
            log_audit_event(
                actor=request.user,
                action="EMPLOYEE_CREATED",
                object_type="Employee",
                object_id=str(emp.pk),
                new_values={"full_name": emp.full_name, "employee_code": emp.employee_code},
                request=request,
            )
            messages.success(request, _("Сотрудник %(n)s добавлен.") % {"n": emp.full_name})
            return redirect("dashboard:employees_list")
        except (ValidationError, IntegrityError, ValueError) as exc:
            messages.error(request, str(exc))

    return render(
        request,
        "dashboard/employee_form.html",
        {"departments": Department.objects.filter(is_active=True), "emp": None},
    )


@role_required(UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.HR_MANAGER)
def employee_edit_view(request, emp_id):
    emp = get_object_or_404(Employee, pk=emp_id)
    if request.method == "POST":
        photo = request.FILES.get("photo")
        old_values = {
            "full_name": emp.full_name,
            "employee_code": emp.employee_code,
            "email": emp.email,
            "is_active": emp.is_active,
        }
        try:
            if photo:
                validate_uploaded_file(photo, allow_pdf=False)
                emp.photo = photo
            emp.full_name = request.POST.get("full_name", "").strip()
            emp.employee_code = request.POST.get("employee_code", "").strip()
            emp.position = request.POST.get("position", "").strip()
            emp.department_id = request.POST.get("department")
            emp.email = request.POST.get("email", "").strip()
            emp.phone = request.POST.get("phone", "").strip()
            emp.is_active = request.POST.get("is_active") == "on"
            emp.full_clean()
            emp.save()
            log_audit_event(
                actor=request.user,
                action="EMPLOYEE_UPDATED",
                object_type="Employee",
                object_id=str(emp.pk),
                old_values=old_values,
                new_values={"full_name": emp.full_name, "email": emp.email, "is_active": emp.is_active},
                request=request,
            )
            messages.success(request, _("Карточка сотрудника обновлена."))
            return redirect("dashboard:employees_list")
        except (ValidationError, IntegrityError, ValueError) as exc:
            messages.error(request, str(exc))

    return render(
        request,
        "dashboard/employee_form.html",
        {"departments": Department.objects.filter(is_active=True), "emp": emp},
    )


# =============================================================================
# 4. External Organizations & Visitors
# =============================================================================

@login_required
def organizations_list_view(request):
    from apps.dashboard.views import paginate_queryset

    page_obj = paginate_queryset(request, Organization.objects.all().order_by("name"))
    return render(request, "dashboard/organizations_list.html", {"organizations": page_obj, "page_obj": page_obj})


@role_required(UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.ORG_MANAGER, UserRole.RECEPTION)
def organization_create_view(request):
    if request.method == "POST":
        try:
            org = Organization(
                name=request.POST.get("name", "").strip(),
                code=request.POST.get("code", "").strip(),
                contact_person=request.POST.get("contact_person", "").strip(),
                phone=request.POST.get("phone", "").strip(),
                address=request.POST.get("address", "").strip(),
                is_active=request.POST.get("is_active", "on") == "on",
            )
            org.full_clean()
            org.save()
            log_audit_event(
                actor=request.user,
                action="ORGANIZATION_CREATED",
                object_type="Organization",
                object_id=str(org.pk),
                new_values={"name": org.name, "code": org.code},
                request=request,
            )
            messages.success(request, _("Организация %(n)s создана.") % {"n": org.name})
            return redirect("dashboard:organizations_list")
        except (ValidationError, IntegrityError) as exc:
            messages.error(request, str(exc))

    return render(request, "dashboard/organization_form.html", {"org": None})


@role_required(UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.ORG_MANAGER, UserRole.RECEPTION)
def organization_edit_view(request, org_id):
    org = get_object_or_404(Organization, pk=org_id)
    if request.method == "POST":
        old_values = {"name": org.name, "code": org.code, "is_active": org.is_active}
        try:
            org.name = request.POST.get("name", "").strip()
            org.code = request.POST.get("code", "").strip()
            org.contact_person = request.POST.get("contact_person", "").strip()
            org.phone = request.POST.get("phone", "").strip()
            org.address = request.POST.get("address", "").strip()
            org.is_active = request.POST.get("is_active") == "on"
            org.full_clean()
            org.save()
            log_audit_event(
                actor=request.user,
                action="ORGANIZATION_UPDATED",
                object_type="Organization",
                object_id=str(org.pk),
                old_values=old_values,
                new_values={"name": org.name, "is_active": org.is_active},
                request=request,
            )
            messages.success(request, _("Организация обновлена."))
            return redirect("dashboard:organizations_list")
        except (ValidationError, IntegrityError) as exc:
            messages.error(request, str(exc))

    return render(request, "dashboard/organization_form.html", {"org": org})


@login_required
def visitors_list_view(request):
    from apps.dashboard.views import paginate_queryset

    page_obj = paginate_queryset(
        request,
        Visitor.objects.select_related("organization_ref").all().order_by("full_name"),
    )
    return render(request, "dashboard/visitors_list.html", {"visitors": page_obj, "page_obj": page_obj})


@role_required(UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.ORG_MANAGER, UserRole.RECEPTION)
def visitor_create_view(request):
    if request.method == "POST":
        photo = request.FILES.get("photo")
        try:
            if photo:
                validate_uploaded_file(photo, allow_pdf=False)
            org_ref_id = request.POST.get("organization_ref") or None
            org_text = request.POST.get("organization", "").strip()
            if not org_ref_id and not org_text:
                raise ValidationError(_("Выберите организацию из справочника или укажите название."))
            vis = Visitor(
                full_name=request.POST.get("full_name", "").strip(),
                organization_ref_id=org_ref_id,
                organization=org_text,
                phone=request.POST.get("phone", "").strip(),
                document_reference=request.POST.get("document_reference", "").strip(),
                photo=photo,
                is_active=request.POST.get("is_active", "on") == "on",
            )
            vis.full_clean()
            vis.save()
            log_audit_event(
                actor=request.user,
                action="VISITOR_CREATED",
                object_type="Visitor",
                object_id=str(vis.pk),
                new_values={"full_name": vis.full_name, "organization": vis.organization},
                request=request,
            )
            messages.success(request, _("Посетитель %(n)s добавлен.") % {"n": vis.full_name})
            return redirect("dashboard:visitors_list")
        except (ValidationError, IntegrityError) as exc:
            messages.error(request, str(exc))

    return render(
        request,
        "dashboard/visitor_form.html",
        {"organizations": Organization.objects.filter(is_active=True), "vis": None},
    )


@role_required(UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.ORG_MANAGER, UserRole.RECEPTION)
def visitor_edit_view(request, vis_id):
    vis = get_object_or_404(Visitor, pk=vis_id)
    if request.method == "POST":
        photo = request.FILES.get("photo")
        old_values = {"full_name": vis.full_name, "organization": vis.organization, "is_active": vis.is_active}
        try:
            if photo:
                validate_uploaded_file(photo, allow_pdf=False)
                vis.photo = photo
            vis.full_name = request.POST.get("full_name", "").strip()
            vis.organization_ref_id = request.POST.get("organization_ref") or None
            org_text = request.POST.get("organization", "").strip()
            if org_text:
                vis.organization = org_text
            vis.phone = request.POST.get("phone", "").strip()
            vis.document_reference = request.POST.get("document_reference", "").strip()
            vis.is_active = request.POST.get("is_active") == "on"
            vis.full_clean()
            vis.save()
            log_audit_event(
                actor=request.user,
                action="VISITOR_UPDATED",
                object_type="Visitor",
                object_id=str(vis.pk),
                old_values=old_values,
                new_values={"full_name": vis.full_name, "organization": vis.organization},
                request=request,
            )
            messages.success(request, _("Карточка посетителя обновлена."))
            return redirect("dashboard:visitors_list")
        except (ValidationError, IntegrityError) as exc:
            messages.error(request, str(exc))

    return render(
        request,
        "dashboard/visitor_form.html",
        {"organizations": Organization.objects.filter(is_active=True), "vis": vis},
    )


# =============================================================================
# 5. Access Topology (Zones, Access Points, Policies) & Integrations
# =============================================================================

@login_required
def access_points_list_view(request):
    return render(
        request,
        "dashboard/access_points_list.html",
        {
            "access_points": AccessPoint.objects.select_related("zone", "zone__building", "controller").all(),
            "zones": AccessZone.objects.select_related("building", "building__site").all(),
            "policies": AccessPolicy.objects.prefetch_related("allowed_zones").all(),
        },
    )


@role_required(UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.ACCESS_CONTROL_ADMIN)
def access_zone_create_view(request):
    if request.method == "POST":
        try:
            site, _created = Site.objects.get_or_create(
                code=request.POST.get("site_code", "SITE-MAIN").strip() or "SITE-MAIN",
                defaults={"name": request.POST.get("site_name", "Главная площадка").strip() or "Главная площадка"},
            )
            building, _created = Building.objects.get_or_create(
                code=request.POST.get("building_code", "BLD-MAIN").strip() or "BLD-MAIN",
                defaults={"site": site, "name": request.POST.get("building_name", "Основной корпус").strip() or "Основной корпус"},
            )
            zone = AccessZone.objects.create(
                building=building,
                name=request.POST.get("name", "").strip(),
                code=request.POST.get("code", "").strip(),
                all_points_tracked=request.POST.get("all_points_tracked") == "on",
            )
            log_audit_event(
                actor=request.user,
                action="ACCESS_ZONE_CREATED",
                object_type="AccessZone",
                object_id=str(zone.pk),
                new_values={"code": zone.code, "name": zone.name},
                request=request,
            )
            messages.success(request, _("Зона доступа %(n)s создана.") % {"n": zone.name})
            return redirect("dashboard:access_points_list")
        except (ValidationError, IntegrityError) as exc:
            messages.error(request, str(exc))
    return render(request, "dashboard/access_zone_form.html")


@role_required(UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.ACCESS_CONTROL_ADMIN)
def access_point_create_view(request):
    if request.method == "POST":
        try:
            ap = AccessPoint.objects.create(
                zone_id=request.POST.get("zone"),
                controller_id=request.POST.get("controller") or None,
                name=request.POST.get("name", "").strip(),
                code=request.POST.get("code", "").strip(),
                point_type=request.POST.get("point_type", AccessPoint.PointType.CHECKPOINT),
                direction_mode=request.POST.get("direction_mode", AccessPoint.DirectionMode.BIDIRECTIONAL),
                vms_camera_id=request.POST.get("vms_camera_id", "").strip(),
            )
            log_audit_event(
                actor=request.user,
                action="ACCESS_POINT_CREATED",
                object_type="AccessPoint",
                object_id=str(ap.pk),
                new_values={"code": ap.code, "name": ap.name},
                request=request,
            )
            messages.success(request, _("Точка доступа %(n)s создана.") % {"n": ap.name})
            return redirect("dashboard:access_points_list")
        except (ValidationError, IntegrityError, ValueError) as exc:
            messages.error(request, str(exc))

    return render(
        request,
        "dashboard/access_point_form.html",
        {
            "zones": AccessZone.objects.filter(is_active=True),
            "controllers": AccessController.objects.filter(is_active=True),
            "point_types": AccessPoint.PointType.choices,
            "direction_modes": AccessPoint.DirectionMode.choices,
        },
    )


@role_required(UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.ACCESS_CONTROL_ADMIN)
def access_policy_create_view(request):
    if request.method == "POST":
        try:
            policy = AccessPolicy.objects.create(
                name=request.POST.get("name", "").strip(),
                description=request.POST.get("description", "").strip(),
                enforce_anti_passback=request.POST.get("enforce_anti_passback") == "on",
                require_dynamic_qr=request.POST.get("require_dynamic_qr") == "on",
            )
            zone_ids = request.POST.getlist("allowed_zones")
            if zone_ids:
                policy.allowed_zones.set(zone_ids)
            log_audit_event(
                actor=request.user,
                action="ACCESS_POLICY_CREATED",
                object_type="AccessPolicy",
                object_id=str(policy.pk),
                new_values={"name": policy.name},
                request=request,
            )
            messages.success(request, _("Политика доступа %(n)s создана.") % {"n": policy.name})
            return redirect("dashboard:access_points_list")
        except (ValidationError, IntegrityError) as exc:
            messages.error(request, str(exc))

    return render(
        request,
        "dashboard/access_policy_form.html",
        {"zones": AccessZone.objects.filter(is_active=True)},
    )


@role_required(UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.ACCESS_CONTROL_ADMIN)
def integrations_list_view(request):
    from apps.integrations.models import IntegrationCommand

    integrations = Integration.objects.all().order_by("name")
    dlq_commands = (
        IntegrationCommand.objects.select_related("integration")
        .filter(status__in=[IntegrationCommand.Status.DEAD_LETTER, IntegrationCommand.Status.RETRYING])
        .order_by("-updated_at")[:25]
    )
    return render(
        request,
        "dashboard/integrations_list.html",
        {"integrations": integrations, "dlq_commands": dlq_commands},
    )


@role_required(UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.ACCESS_CONTROL_ADMIN)
def integration_create_view(request):
    if request.method == "POST":
        try:
            integ = Integration.objects.create(
                name=request.POST.get("name", "").strip(),
                code=request.POST.get("code", "").strip(),
                integration_type=request.POST.get("integration_type", Integration.IntegrationType.ACS),
                adapter_name=request.POST.get("adapter_name", "mock_acs"),
                is_mock=request.POST.get("is_mock", "on") == "on",
                endpoint_url=request.POST.get("endpoint_url", "").strip(),
            )
            log_audit_event(
                actor=request.user,
                action="INTEGRATION_CREATED",
                object_type="Integration",
                object_id=integ.code,
                new_values={"name": integ.name, "is_mock": integ.is_mock},
                request=request,
            )
            messages.success(request, _("Интеграция %(n)s создана.") % {"n": integ.name})
            return redirect("dashboard:integrations_list")
        except (ValidationError, IntegrityError) as exc:
            messages.error(request, str(exc))
    return render(
        request,
        "dashboard/integration_form.html",
        {"integration_types": Integration.IntegrationType.choices},
    )


@role_required(UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.ACCESS_CONTROL_ADMIN)
@require_POST
def integration_action_view(request, integ_id, action_name: str):
    integ = get_object_or_404(Integration, pk=integ_id)
    if action_name == "health":
        res = run_health_check(integ, actor=request.user, request=request)
        messages.info(request, f"Health Check ({integ.code}): {res.get('status')}")
    elif action_name == "sync":
        job = run_sync_job(integ, actor=request.user)
        messages.info(request, f"Sync ({integ.code}): {job.status}, событий: {job.events_processed}")
    return redirect("dashboard:integrations_list")
