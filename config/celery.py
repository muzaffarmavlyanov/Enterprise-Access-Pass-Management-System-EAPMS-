import os

from celery import Celery
from celery.schedules import crontab

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings.prod")

app = Celery("eapms")
app.config_from_object("django.conf:settings", namespace="CELERY")
app.autodiscover_tasks()

app.conf.beat_schedule = {
    "expire-outdated-passes-every-5m": {
        "task": "apps.passes.tasks.expire_outdated_passes",
        "schedule": crontab(minute="*/5"),
    },
    "notify-expiring-passes-daily": {
        "task": "apps.passes.tasks.notify_expiring_passes",
        "schedule": crontab(hour=8, minute=0),
    },
    "process-pending-acs-commands-every-1m": {
        "task": "apps.integrations.tasks.process_pending_acs_commands",
        "schedule": crontab(minute="*/1"),
    },
    "sync-active-integrations-every-10m": {
        "task": "apps.integrations.tasks.sync_active_integrations",
        "schedule": crontab(minute="*/10"),
    },
    "cleanup-nonces-and-temp-daily": {
        "task": "apps.passes.tasks.cleanup_expired_nonces_and_temp_files",
        "schedule": crontab(hour=3, minute=0),
    },
    "verify-media-integrity-daily": {
        "task": "apps.passes.tasks.verify_media_integrity",
        "schedule": crontab(hour=4, minute=0),
    },
}
