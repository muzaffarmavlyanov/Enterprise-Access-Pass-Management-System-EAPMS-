"""REST API v1 URL routing."""
from django.urls import include, path
from rest_framework.routers import DefaultRouter

from apps.access_control.api import AccessControllerViewSet, AccessPointViewSet, AccessPolicyViewSet
from apps.access_events.api import AccessEventViewSet
from apps.accounts.api import UserViewSet
from apps.audit.api import AuditLogViewSet
from apps.departments.api import DepartmentViewSet
from apps.employees.api import EmployeeViewSet
from apps.integrations.api import IntegrationCommandListAPIView, IntegrationViewSet, IntegrationWebhookAPIView
from apps.notifications.api import NotificationViewSet
from apps.passes.api import PassViewSet, protected_media_view
from apps.qr_validation.api import QRGenerateAPIView, QRValidateAPIView
from apps.reports.api import ReportExportAPIView
from apps.visitors.api import OrganizationViewSet, VisitorViewSet

router = DefaultRouter()
router.register("users", UserViewSet, basename="api-users")
router.register("departments", DepartmentViewSet, basename="api-departments")
router.register("employees", EmployeeViewSet, basename="api-employees")
router.register("organizations", OrganizationViewSet, basename="api-organizations")
router.register("visitors", VisitorViewSet, basename="api-visitors")
router.register("passes", PassViewSet, basename="api-passes")
router.register("access-events", AccessEventViewSet, basename="api-access-events")
router.register("access-points", AccessPointViewSet, basename="api-access-points")
router.register("access-control/controllers", AccessControllerViewSet, basename="api-controllers")
router.register("access-control/policies", AccessPolicyViewSet, basename="api-policies")
router.register("integrations", IntegrationViewSet, basename="api-integrations")
router.register("notifications", NotificationViewSet, basename="api-notifications")
router.register("audit", AuditLogViewSet, basename="api-audit")

urlpatterns = [
    path("qr/generate/", QRGenerateAPIView.as_view(), name="api-qr-generate"),
    path("qr/validate/", QRValidateAPIView.as_view(), name="api-qr-validate"),
    path("integrations/commands/", IntegrationCommandListAPIView.as_view(), name="api-integration-commands"),
    path("integrations/<str:integration_code>/webhook/", IntegrationWebhookAPIView.as_view(), name="api-integration-webhook"),
    path("reports/", ReportExportAPIView.as_view(), name="api-reports"),
    path("media/<path:file_path>", protected_media_view, name="api-protected-media"),
    path("", include(router.urls)),
]
