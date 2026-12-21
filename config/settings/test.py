"""Test settings for EAPMS pytest suite."""
import tempfile
from pathlib import Path

from .base import *  # noqa: F401, F403

DEBUG = False
ALLOWED_HOSTS = ["localhost", "127.0.0.1", "testserver"]

# Use PostgreSQL when TEST_USE_POSTGRES=1 (e.g., Docker Compose CI), else SQLite in-memory/file
if os.environ.get("TEST_USE_POSTGRES", "0") != "1":  # noqa: F405
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": ":memory:",
        }
    }

# Fast password hashing in tests while keeping Argon2 available for explicit hasher tests
PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.MD5PasswordHasher",
    "django.contrib.auth.hashers.Argon2PasswordHasher",
]

MEDIA_ROOT = Path(tempfile.mkdtemp(prefix="eapms_test_media_"))
USE_X_ACCEL_REDIRECT = False

CELERY_TASK_ALWAYS_EAGER = True
CELERY_TASK_EAGER_PROPAGATES = True

# Disable DRF throttling globally in tests except where explicitly tested
REST_FRAMEWORK["DEFAULT_THROTTLE_CLASSES"] = []  # noqa: F405
