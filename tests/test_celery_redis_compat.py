"""Regression tests for Celery/Kombu/redis-py compatibility and startup retry config."""
from django.conf import settings
from kombu.transport.redis import Channel


def test_celery_broker_connection_retry_on_startup_enabled():
    assert getattr(settings, "CELERY_BROKER_CONNECTION_RETRY_ON_STARTUP", False) is True


def test_kombu_redis_transport_accepts_installed_redis_version():
    """Kombu 5.7.0 requires redis-py >= 6.1.0; _get_client() must not raise VersionMismatch."""
    client_cls = Channel._get_client(Channel.__new__(Channel))
    assert client_cls is not None
