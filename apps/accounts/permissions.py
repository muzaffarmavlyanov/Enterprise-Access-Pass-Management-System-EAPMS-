"""Backend RBAC permission classes for DRF and decorators for Django views."""
from functools import wraps

from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from rest_framework.permissions import BasePermission, SAFE_METHODS

from apps.accounts.models import UserRole


class RolePermission(BasePermission):
    """DRF permission enforcing allowed roles on the backend."""

    allowed_roles: tuple[str, ...] = ()
    read_roles: tuple[str, ...] = ()

    def has_permission(self, request, view) -> bool:
        user = request.user
        if not user or not user.is_authenticated or not user.is_active:
            return False
        if request.method in SAFE_METHODS and self.read_roles:
            return user.role in self.read_roles or user.role in self.allowed_roles
        return user.role in self.allowed_roles


def roles_permission(allowed_roles: tuple[str, ...], read_roles: tuple[str, ...] = ()):
    """Factory creating a concrete RolePermission class."""
    return type(
        "DynamicRolePermission",
        (RolePermission,),
        {"allowed_roles": allowed_roles, "read_roles": read_roles},
    )


class IsSystemAdmin(RolePermission):
    allowed_roles = (UserRole.SYSTEM_ADMIN,)


class IsSecurityOrSystemAdmin(RolePermission):
    allowed_roles = (UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN)


class CanManageEmployees(RolePermission):
    allowed_roles = (UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.HR_MANAGER)
    read_roles = (
        UserRole.SYSTEM_ADMIN,
        UserRole.SECURITY_ADMIN,
        UserRole.PASS_REGISTRAR,
        UserRole.HR_MANAGER,
        UserRole.RECEPTION,
        UserRole.SECURITY_OFFICER,
        UserRole.AUDITOR,
        UserRole.VIEWER,
    )


class CanManageOrganizations(RolePermission):
    allowed_roles = (
        UserRole.SYSTEM_ADMIN,
        UserRole.SECURITY_ADMIN,
        UserRole.ORG_MANAGER,
        UserRole.RECEPTION,
    )
    read_roles = (
        UserRole.SYSTEM_ADMIN,
        UserRole.SECURITY_ADMIN,
        UserRole.ORG_MANAGER,
        UserRole.PASS_REGISTRAR,
        UserRole.RECEPTION,
        UserRole.SECURITY_OFFICER,
        UserRole.AUDITOR,
        UserRole.VIEWER,
    )


class CanManageVisitors(RolePermission):
    allowed_roles = (
        UserRole.SYSTEM_ADMIN,
        UserRole.SECURITY_ADMIN,
        UserRole.ORG_MANAGER,
        UserRole.RECEPTION,
    )
    read_roles = (
        UserRole.SYSTEM_ADMIN,
        UserRole.SECURITY_ADMIN,
        UserRole.ORG_MANAGER,
        UserRole.PASS_REGISTRAR,
        UserRole.RECEPTION,
        UserRole.SECURITY_OFFICER,
        UserRole.AUDITOR,
        UserRole.VIEWER,
    )


class CanManagePasses(RolePermission):
    allowed_roles = (
        UserRole.SYSTEM_ADMIN,
        UserRole.SECURITY_ADMIN,
        UserRole.PASS_REGISTRAR,
        UserRole.HR_MANAGER,
        UserRole.RECEPTION,
    )
    read_roles = (
        UserRole.SYSTEM_ADMIN,
        UserRole.SECURITY_ADMIN,
        UserRole.PASS_REGISTRAR,
        UserRole.HR_MANAGER,
        UserRole.RECEPTION,
        UserRole.SECURITY_OFFICER,
        UserRole.AUDITOR,
        UserRole.VIEWER,
    )


class CanValidateQR(RolePermission):
    allowed_roles = (
        UserRole.SYSTEM_ADMIN,
        UserRole.SECURITY_ADMIN,
        UserRole.SECURITY_OFFICER,
    )


class CanRecordAccessEvent(RolePermission):
    allowed_roles = (
        UserRole.SYSTEM_ADMIN,
        UserRole.SECURITY_ADMIN,
        UserRole.SECURITY_OFFICER,
        UserRole.ACCESS_CONTROL_ADMIN,
    )
    read_roles = (
        UserRole.SYSTEM_ADMIN,
        UserRole.SECURITY_ADMIN,
        UserRole.SECURITY_OFFICER,
        UserRole.ACCESS_CONTROL_ADMIN,
        UserRole.AUDITOR,
        UserRole.VIEWER,
    )


class CanManageAccessControl(RolePermission):
    allowed_roles = (
        UserRole.SYSTEM_ADMIN,
        UserRole.SECURITY_ADMIN,
        UserRole.ACCESS_CONTROL_ADMIN,
    )
    read_roles = (
        UserRole.SYSTEM_ADMIN,
        UserRole.SECURITY_ADMIN,
        UserRole.ACCESS_CONTROL_ADMIN,
        UserRole.SECURITY_OFFICER,
        UserRole.AUDITOR,
        UserRole.VIEWER,
    )


class CanViewAudit(RolePermission):
    allowed_roles = (
        UserRole.SYSTEM_ADMIN,
        UserRole.SECURITY_ADMIN,
        UserRole.AUDITOR,
    )

    def has_permission(self, request, view) -> bool:
        if request.method not in SAFE_METHODS:
            return False
        return super().has_permission(request, view)


class CanExportReports(RolePermission):
    allowed_roles = (
        UserRole.SYSTEM_ADMIN,
        UserRole.SECURITY_ADMIN,
        UserRole.AUDITOR,
        UserRole.HR_MANAGER,
        UserRole.ACCESS_CONTROL_ADMIN,
    )


class CanViewVMSVideo(BasePermission):
    """Strict permission check for VMS/NVR camera archive links."""

    def has_permission(self, request, view) -> bool:
        user = request.user
        if not user or not user.is_authenticated or not user.is_active:
            return False
        return bool(
            user.can_view_video
            and user.role
            in {
                UserRole.SYSTEM_ADMIN,
                UserRole.SECURITY_ADMIN,
                UserRole.SECURITY_OFFICER,
                UserRole.ACCESS_CONTROL_ADMIN,
                UserRole.AUDITOR,
            }
        )


def role_required(*roles: str):
    """Django view decorator enforcing RBAC on server-side views."""

    def decorator(view_func):
        @login_required
        @wraps(view_func)
        def _wrapped(request, *args, **kwargs):
            if request.user.role not in roles:
                from apps.audit.services import log_audit_event

                log_audit_event(
                    actor=request.user,
                    action="ACCESS_DENIED_RBAC",
                    object_type="View",
                    object_id=request.path,
                    result="DENIED",
                    description=f"Role {request.user.role} denied access to {request.path}",
                    request=request,
                )
                raise PermissionDenied("Недостаточно прав для выполнения операции.")
            return view_func(request, *args, **kwargs)

        return _wrapped

    return decorator
