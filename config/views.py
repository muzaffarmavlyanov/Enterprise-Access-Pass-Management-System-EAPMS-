"""Healthcheck and readiness endpoints for Docker/Nginx probes."""
from django.db import connection
from django.http import JsonResponse


def health_view(request):
    """Liveness probe: process is alive."""
    return JsonResponse({"status": "ok", "service": "eapms"})


def ready_view(request):
    """Readiness probe: verify database connectivity."""
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
            cursor.fetchone()
    except Exception:
        return JsonResponse({"status": "not_ready", "database": "unavailable"}, status=503)
    return JsonResponse({"status": "ready", "database": "ok"})
