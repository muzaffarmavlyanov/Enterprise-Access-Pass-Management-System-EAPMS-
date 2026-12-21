"""Tests for ENABLE_SSL transport security toggle in prod settings and Nginx configs."""
import importlib
from pathlib import Path

from django.conf import settings


def _load_prod_settings(monkeypatch, enable_ssl_value: str):
    monkeypatch.setenv("ENABLE_SSL", enable_ssl_value)
    import config.settings.prod as prod_mod

    return importlib.reload(prod_mod)


def test_prod_settings_enable_ssl_true_enforces_https(monkeypatch):
    prod = _load_prod_settings(monkeypatch, "True")
    assert prod.ENABLE_SSL is True
    assert prod.SECURE_SSL_REDIRECT is True
    assert prod.SESSION_COOKIE_SECURE is True
    assert prod.CSRF_COOKIE_SECURE is True
    assert prod.SECURE_HSTS_SECONDS == 31536000
    assert prod.SECURE_HSTS_INCLUDE_SUBDOMAINS is True
    assert prod.SECURE_HSTS_PRELOAD is True
    assert prod.SECURE_PROXY_SSL_HEADER == ("HTTP_X_FORWARDED_PROTO", "https")


def test_prod_settings_enable_ssl_false_allows_http_port_80(monkeypatch):
    prod = _load_prod_settings(monkeypatch, "False")
    assert prod.ENABLE_SSL is False
    assert prod.SECURE_SSL_REDIRECT is False
    assert prod.SESSION_COOKIE_SECURE is False
    assert prod.CSRF_COOKIE_SECURE is False
    assert prod.SECURE_HSTS_SECONDS == 0
    assert prod.SECURE_HSTS_INCLUDE_SUBDOMAINS is False
    assert prod.SECURE_HSTS_PRELOAD is False
    assert prod.SECURE_PROXY_SSL_HEADER is None


def test_nginx_http_and_ssl_templates_exist_and_protect_private_media():
    docker_dir = Path(settings.BASE_DIR) / "docker"
    http_conf = (docker_dir / "nginx-http.conf").read_text(encoding="utf-8")
    ssl_conf = (docker_dir / "nginx-ssl.conf").read_text(encoding="utf-8")
    entrypoint = (docker_dir / "nginx-entrypoint.sh").read_text(encoding="utf-8")

    # HTTP-only config listens on 80, preserves Host:port via $http_host, has zero SSL directives, and protects /internal-media/
    assert "listen 80;" in http_conf
    assert "proxy_set_header Host $http_host;" in http_conf
    assert "ssl_certificate" not in http_conf
    assert "listen 443" not in http_conf
    assert "location /internal-media/" in http_conf
    assert "internal;" in http_conf

    # SSL config enforces TLS on 443, preserves Host:port via $http_host, and protects /internal-media/
    assert "listen 443 ssl;" in ssl_conf
    assert "proxy_set_header Host $http_host;" in ssl_conf
    assert "ssl_certificate /etc/nginx/certs/server.crt;" in ssl_conf
    assert "internal;" in ssl_conf

    # Entrypoint switches based on ENABLE_SSL
    assert "ENABLE_SSL" in entrypoint
    assert "nginx-http.conf" in entrypoint
    assert "nginx-ssl.conf" in entrypoint
