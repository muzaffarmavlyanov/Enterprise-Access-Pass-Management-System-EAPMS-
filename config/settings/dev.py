"""Development settings for EAPMS."""
from .base import *  # noqa: F401, F403

DEBUG = True
ALLOWED_HOSTS = ["localhost", "127.0.0.1", "0.0.0.0", "testserver"]

# Allow SQLite fallback in local dev if POSTGRES_HOST is explicitly set to 'sqlite'
if os.environ.get("USE_SQLITE_DEV", "0") == "1":  # noqa: F405
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": BASE_DIR / "db.sqlite3",  # noqa: F405
        }
    }

USE_X_ACCEL_REDIRECT = False
