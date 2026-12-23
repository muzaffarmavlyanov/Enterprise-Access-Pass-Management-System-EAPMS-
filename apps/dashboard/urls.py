from django.urls import path

from apps.dashboard import admin_views, views

app_name = "dashboard"

urlpatterns = [
    path("", views.index_view, name="index"),
    # Passes
    path("passes/", views.passes_list_view, {"filter_mode": "all"}, name="passes_list"),
    path("passes/permanent/", views.passes_list_view, {"filter_mode": "permanent"}, name="passes_permanent"),
    path("passes/temporary/", views.passes_list_view, {"filter_mode": "temporary"}, name="passes_temporary"),
    path("passes/expired/", views.passes_list_view, {"filter_mode": "expired"}, name="passes_expired"),
    path("passes/create/", views.pass_create_view, name="passes_create"),
    path("passes/<str:public_id>/", views.pass_detail_view, name="pass_detail"),
    # Users & Roles
    path("users/", admin_views.users_list_view, name="users_list"),
    path("users/create/", admin_views.user_create_view, name="user_create"),
    path("users/<uuid:user_id>/edit/", admin_views.user_edit_view, name="user_edit"),
    # Org Structure (Departments)
    path("departments/", admin_views.departments_list_view, name="departments_list"),
    path("departments/create/", admin_views.department_create_view, name="department_create"),
    path("departments/<uuid:dept_id>/edit/", admin_views.department_edit_view, name="department_edit"),
    # Employees
    path("employees/", admin_views.employees_list_view, name="employees_list"),
    path("employees/create/", admin_views.employee_create_view, name="employee_create"),
    path("employees/<uuid:emp_id>/edit/", admin_views.employee_edit_view, name="employee_edit"),
    # External Organizations
    path("organizations/", admin_views.organizations_list_view, name="organizations_list"),
    path("organizations/create/", admin_views.organization_create_view, name="organization_create"),
    path("organizations/<uuid:org_id>/edit/", admin_views.organization_edit_view, name="organization_edit"),
    # Visitors
    path("visitors/", admin_views.visitors_list_view, name="visitors_list"),
    path("visitors/create/", admin_views.visitor_create_view, name="visitor_create"),
    path("visitors/<uuid:vis_id>/edit/", admin_views.visitor_edit_view, name="visitor_edit"),
    # QR Validation & Events
    path("qr-validation/", views.qr_scanner_view, name="qr_scanner"),
    path("access-events/", views.access_events_list_view, name="access_events_list"),
    # Access Topology & Policies
    path("access-points/", admin_views.access_points_list_view, name="access_points_list"),
    path("access-points/zones/create/", admin_views.access_zone_create_view, name="access_zone_create"),
    path("access-points/create/", admin_views.access_point_create_view, name="access_point_create"),
    path("access-points/policies/create/", admin_views.access_policy_create_view, name="access_policy_create"),
    # Integrations
    path("integrations/", admin_views.integrations_list_view, name="integrations_list"),
    path("integrations/create/", admin_views.integration_create_view, name="integration_create"),
    path("integrations/<uuid:integ_id>/<str:action_name>/", admin_views.integration_action_view, name="integration_action"),
    # Notifications, Reports, Audit, Settings
    path("notifications/", views.notifications_list_view, name="notifications_list"),
    path("notifications/read-all/", views.notifications_mark_all_read_view, name="notifications_read_all"),
    path("reports/", views.reports_page_view, name="reports_page"),
    path("audit/", views.audit_list_view, name="audit_list"),
    path("settings/", views.settings_page_view, name="settings_page"),
]
