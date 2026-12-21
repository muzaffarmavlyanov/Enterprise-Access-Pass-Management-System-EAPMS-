"""MFA enforcement middleware for privileged roles."""
from django.http import JsonResponse
from django.shortcuts import redirect
from django_otp import user_has_device


EXEMPT_PREFIXES = (
    "/accounts/login/",
    "/accounts/logout/",
    "/accounts/mfa/",
    "/health/",
    "/ready/",
    "/static/",
)


class PrivilegedRoleMFAMiddleware:
    """Require TOTP MFA verification for privileged roles that have MFA configured or enforced."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        user = getattr(request, "user", None)
        path = request.path

        if (
            user
            and user.is_authenticated
            and getattr(user, "requires_mfa", False)
            and not any(path.startswith(prefix) for prefix in EXEMPT_PREFIXES)
        ):
            # Enforce MFA when the user has a confirmed OTP device or explicit override
            has_device = user_has_device(user, confirmed=True)
            if (has_device or user.mfa_required_override) and not user.is_verified():
                if path.startswith("/api/"):
                    return JsonResponse(
                        {
                            "detail": "Требуется подтверждение двухфакторной аутентификации (MFA).",
                            "code": "MFA_REQUIRED",
                        },
                        status=403,
                    )
                if has_device:
                    return redirect("/accounts/mfa/verify/")
                return redirect("/accounts/mfa/setup/")

        return self.get_response(request)
