"""Security headers and request correlation ID middleware."""
import uuid
from contextvars import ContextVar

_correlation_id_var: ContextVar[str] = ContextVar("correlation_id", default="")


def get_current_correlation_id() -> str:
    return _correlation_id_var.get() or str(uuid.uuid4())


class CorrelationIdMiddleware:
    """Attach a unique correlation ID to every request and response."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        incoming = request.META.get("HTTP_X_CORRELATION_ID", "").strip()
        corr_id = incoming[:64] if incoming else str(uuid.uuid4())
        request.correlation_id = corr_id
        token = _correlation_id_var.set(corr_id)
        try:
            response = self.get_response(request)
            response["X-Correlation-ID"] = corr_id
            return response
        finally:
            _correlation_id_var.reset(token)


class SecurityHeadersMiddleware:
    """Enforce strict Content-Security-Policy and browser hardening headers."""

    CSP_POLICY = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        # Allow Swagger UI assets only on schema docs route if needed
        if not request.path.startswith("/api/docs/"):
            response.setdefault("Content-Security-Policy", self.CSP_POLICY)
        response.setdefault("Permissions-Policy", "camera=(self), microphone=(), geolocation=()")
        response.setdefault("Referrer-Policy", "same-origin")
        return response
