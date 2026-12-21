"""Template context processor exposing RBAC flags and organization settings."""
from django.conf import settings

from apps.accounts.models import UserRole


def eapms_navigation(request):
    user = getattr(request, "user", None)
    role = getattr(user, "role", None) if user and user.is_authenticated else None
    return {
        "ORGANIZATION_NAME": getattr(settings, "ORGANIZATION_NAME", "Enterprise Corp"),
        "USER_ROLE": role,
        "CAN_MANAGE_USERS": role == UserRole.SYSTEM_ADMIN,
        "CAN_MANAGE_DEPARTMENTS": role in {UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.HR_MANAGER},
        "CAN_MANAGE_EMPLOYEES": role in {UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.HR_MANAGER},
        "CAN_MANAGE_ORGANIZATIONS": role
        in {UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.ORG_MANAGER, UserRole.RECEPTION},
        "CAN_MANAGE_VISITORS": role
        in {UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.ORG_MANAGER, UserRole.RECEPTION},
        "CAN_MANAGE_PASSES": role
        in {
            UserRole.SYSTEM_ADMIN,
            UserRole.SECURITY_ADMIN,
            UserRole.PASS_REGISTRAR,
            UserRole.HR_MANAGER,
            UserRole.RECEPTION,
        },
        "CAN_VALIDATE_QR": role
        in {UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.SECURITY_OFFICER},
        "CAN_MANAGE_ACCESS_CONTROL": role
        in {UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.ACCESS_CONTROL_ADMIN},
        "CAN_VIEW_AUDIT": role in {UserRole.SYSTEM_ADMIN, UserRole.SECURITY_ADMIN, UserRole.AUDITOR},
        "CAN_EXPORT_REPORTS": role
        in {
            UserRole.SYSTEM_ADMIN,
            UserRole.SECURITY_ADMIN,
            UserRole.AUDITOR,
            UserRole.HR_MANAGER,
            UserRole.ACCESS_CONTROL_ADMIN,
        },
        "IS_SYSTEM_ADMIN": role == UserRole.SYSTEM_ADMIN,
    }
