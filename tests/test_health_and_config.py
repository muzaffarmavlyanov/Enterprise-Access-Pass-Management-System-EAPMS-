"""Tests for health/ready endpoints, security headers, correlation ID, and OpenAPI schema."""
import pytest


@pytest.mark.django_db
def test_health_and_ready_endpoints(client):
    h = client.get("/health/")
    assert h.status_code == 200
    assert h.json()["status"] == "ok"
    assert "X-Correlation-ID" in h
    assert "Content-Security-Policy" in h

    r = client.get("/ready/")
    assert r.status_code == 200
    assert r.json()["database"] == "ok"


@pytest.mark.django_db
def test_openapi_schema_generated(api_client, sys_admin):
    api_client.force_authenticate(user=sys_admin)
    resp = api_client.get("/api/schema/")
    assert resp.status_code == 200
    body = resp.content.decode("utf-8")
    assert "/api/v1/passes/" in body
    assert "/api/v1/qr/validate/" in body
    assert "/api/v1/access-events/" in body
