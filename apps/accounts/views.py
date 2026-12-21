"""Authentication, TOTP MFA, and user/approval views."""
from django.contrib import messages
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.utils.translation import gettext as _
from django.views.decorators.http import require_http_methods
from django_otp import login as otp_login
from django_otp.plugins.otp_totp.models import TOTPDevice

from apps.accounts.services import (
    clear_failed_attempts,
    is_rate_limited,
    record_failed_attempt,
)
from apps.audit.services import log_audit_event


def _client_ip(request: HttpRequest) -> str:
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR", "unknown")


@require_http_methods(["GET", "POST"])
def login_view(request: HttpRequest) -> HttpResponse:
    if request.user.is_authenticated:
        return redirect("/")

    if request.method == "POST":
        username = request.POST.get("username", "").strip()
        password = request.POST.get("password", "")
        rl_id = f"{_client_ip(request)}:{username}"

        if is_rate_limited("login", rl_id):
            log_audit_event(
                actor=None,
                action="LOGIN_RATE_LIMITED",
                object_type="User",
                object_id=username,
                result="DENIED",
                description="Превышено число попыток входа",
                request=request,
            )
            return render(
                request,
                "accounts/login.html",
                {"error": _("Слишком много неудачных попыток входа. Повторите позже.")},
                status=429,
            )

        user = authenticate(request, username=username, password=password)
        if user is None:
            record_failed_attempt("login", rl_id)
            log_audit_event(
                actor=None,
                action="LOGIN_FAILED",
                object_type="User",
                object_id=username,
                result="FAILURE",
                description="Неверные учётные данные",
                request=request,
            )
            return render(
                request,
                "accounts/login.html",
                {"error": _("Неверное имя пользователя или пароль.")},
                status=401,
            )

        clear_failed_attempts("login", rl_id)
        login(request, user)
        log_audit_event(
            actor=user,
            action="LOGIN_SUCCESS",
            object_type="User",
            object_id=str(user.pk),
            result="SUCCESS",
            description="Успешная аутентификация",
            request=request,
        )
        if user.requires_mfa and TOTPDevice.objects.filter(user=user, confirmed=True).exists():
            return redirect("/accounts/mfa/verify/")
        return redirect(request.POST.get("next") or "/")

    return render(request, "accounts/login.html")


@login_required
@require_http_methods(["POST"])
def logout_view(request: HttpRequest) -> HttpResponse:
    log_audit_event(
        actor=request.user,
        action="LOGOUT",
        object_type="User",
        object_id=str(request.user.pk),
        result="SUCCESS",
        description="Выход из системы",
        request=request,
    )
    logout(request)
    return redirect("/accounts/login/")


@login_required
@require_http_methods(["GET", "POST"])
def mfa_setup_view(request: HttpRequest) -> HttpResponse:
    device, _created = TOTPDevice.objects.get_or_create(
        user=request.user,
        name="default",
        defaults={"confirmed": False},
    )
    if request.method == "POST":
        token = request.POST.get("token", "").strip()
        if device.verify_token(token):
            device.confirmed = True
            device.save(update_fields=["confirmed"])
            otp_login(request, device)
            log_audit_event(
                actor=request.user,
                action="MFA_ENABLED",
                object_type="User",
                object_id=str(request.user.pk),
                result="SUCCESS",
                description="TOTP MFA активирована",
                request=request,
            )
            messages.success(request, _("Двухфакторная аутентификация успешно настроена."))
            return redirect("/")
        return render(
            request,
            "accounts/mfa_setup.html",
            {"config_url": device.config_url, "error": _("Неверный одноразовый код.")},
            status=400,
        )

    return render(request, "accounts/mfa_setup.html", {"config_url": device.config_url})


@login_required
@require_http_methods(["GET", "POST"])
def mfa_verify_view(request: HttpRequest) -> HttpResponse:
    device = TOTPDevice.objects.filter(user=request.user, confirmed=True).first()
    if device is None:
        return redirect("/accounts/mfa/setup/")

    if request.method == "POST":
        rl_id = f"{_client_ip(request)}:{request.user.pk}"
        if is_rate_limited("mfa", rl_id):
            log_audit_event(
                actor=request.user,
                action="MFA_RATE_LIMITED",
                object_type="User",
                object_id=str(request.user.pk),
                result="DENIED",
                description="Превышено число попыток MFA",
                request=request,
            )
            return render(
                request,
                "accounts/mfa_verify.html",
                {"error": _("Слишком много неудачных попыток MFA. Повторите позже.")},
                status=429,
            )

        token = request.POST.get("token", "").strip()
        if device.verify_token(token):
            clear_failed_attempts("mfa", rl_id)
            otp_login(request, device)
            log_audit_event(
                actor=request.user,
                action="MFA_VERIFIED",
                object_type="User",
                object_id=str(request.user.pk),
                result="SUCCESS",
                description="MFA успешно подтверждена",
                request=request,
            )
            return redirect("/")

        record_failed_attempt("mfa", rl_id)
        log_audit_event(
            actor=request.user,
            action="MFA_FAILED",
            object_type="User",
            object_id=str(request.user.pk),
            result="FAILURE",
            description="Неверный код MFA",
            request=request,
        )
        return render(
            request,
            "accounts/mfa_verify.html",
            {"error": _("Неверный код подтверждения.")},
            status=401,
        )

    return render(request, "accounts/mfa_verify.html")
