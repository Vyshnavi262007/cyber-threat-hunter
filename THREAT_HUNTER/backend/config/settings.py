"""Django settings. Secrets and deployment options come from environment variables (see ../.env.example).
A project-root `.env` file is read if present (simple KEY=VALUE parser, no extra dependency)."""
import logging
import os
import secrets
import sys
from datetime import timedelta
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent          # backend/
PROJECT_ROOT = BASE_DIR.parent                             # threat-hunter/ (contains ml, agents, capture ...)
sys.path.insert(0, str(PROJECT_ROOT))


def _load_dotenv(path):
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


_load_dotenv(PROJECT_ROOT / ".env")
_load_dotenv(BASE_DIR / ".env")


def env_list(name, default):
    v = os.environ.get(name, "")
    return [x.strip() for x in v.split(",") if x.strip()] or default


DEBUG = os.environ.get("DJANGO_DEBUG", "1") == "1"
SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "")
if not SECRET_KEY:
    if not DEBUG:
        raise RuntimeError("DJANGO_SECRET_KEY must be set when DJANGO_DEBUG=0.")
    SECRET_KEY = secrets.token_urlsafe(50)                 # per-process dev key; API uses DB tokens so nothing is invalidated
    logging.getLogger("config").warning("DJANGO_SECRET_KEY not set: using a temporary development key.")
ALLOWED_HOSTS = env_list("DJANGO_ALLOWED_HOSTS", ["localhost", "127.0.0.1", "testserver"])

INSTALLED_APPS = [
    "django.contrib.contenttypes",
    "django.contrib.auth",
    "corsheaders",
    "rest_framework",
    "rest_framework.authtoken",
    "alerts",
    "hunter",
]
MIDDLEWARE = [
    "corsheaders.middleware.CorsMiddleware",
    "django.middleware.security.SecurityMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]
ROOT_URLCONF = "config.urls"
WSGI_APPLICATION = "config.wsgi.application"

# SQLite by default (zero setup). PostgreSQL: set DATABASE_URL-style variables below; models avoid SQLite-only features.
if os.environ.get("DB_ENGINE", "sqlite") == "postgres":
    DATABASES = {"default": {"ENGINE": "django.db.backends.postgresql", "NAME": os.environ.get("DB_NAME", "threat_hunter"),
                             "USER": os.environ.get("DB_USER", ""), "PASSWORD": os.environ.get("DB_PASSWORD", ""),
                             "HOST": os.environ.get("DB_HOST", "localhost"), "PORT": os.environ.get("DB_PORT", "5432")}}
else:
    DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3",
                             "NAME": os.environ.get("SQLITE_PATH", str(BASE_DIR / "db.sqlite3")),
                             "OPTIONS": {"timeout": 30}}}
AUTH_TOKEN_TTL_HOURS = max(1, int(os.environ.get("AUTH_TOKEN_TTL_HOURS", "24")))
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
USE_TZ = True
TIME_ZONE = "UTC"

CORS_ALLOWED_ORIGINS = env_list("CORS_ALLOWED_ORIGINS", ["http://localhost:5173", "http://127.0.0.1:5173"])
CSRF_TRUSTED_ORIGINS = CORS_ALLOWED_ORIGINS
# The API authenticates with an Authorization: Token header (no cookies), so CSRF does not apply to it.
SECURE_CONTENT_TYPE_NOSNIFF = True
X_FRAME_OPTIONS = "DENY"
if not DEBUG:
    SECURE_SSL_REDIRECT = os.environ.get("DJANGO_SSL_REDIRECT", "1") == "1"
    SESSION_COOKIE_SECURE = CSRF_COOKIE_SECURE = True

REST_FRAMEWORK = {
    "URL_FORMAT_OVERRIDE": None,                       # allow ?format=csv|md|html on export endpoints
    "DEFAULT_RENDERER_CLASSES": ["rest_framework.renderers.JSONRenderer"],
    "DEFAULT_AUTHENTICATION_CLASSES": ["hunter.authentication.ExpiringTokenAuthentication"],
    "DEFAULT_PERMISSION_CLASSES": ["hunter.permissions.RolePermission"],
    "DEFAULT_THROTTLE_CLASSES": ["rest_framework.throttling.AnonRateThrottle", "rest_framework.throttling.UserRateThrottle"],
    "DEFAULT_THROTTLE_RATES": {"anon": os.environ.get("THROTTLE_ANON", "120/min"),
                               "user": os.environ.get("THROTTLE_USER", "1200/min"),
                               "login": os.environ.get("THROTTLE_LOGIN", "10/min"),
                               "heavy": os.environ.get("THROTTLE_HEAVY", "30/min"),
                               "gemini": os.environ.get("THROTTLE_GEMINI", "40/min")},
    "EXCEPTION_HANDLER": "hunter.errors.safe_exception_handler",
}

# Uploads / resource limits
MAX_UPLOAD_MB = int(os.environ.get("MAX_UPLOAD_MB", "500"))
DATA_UPLOAD_MAX_MEMORY_SIZE = 2 * 1024 * 1024               # JSON bodies; multipart files stream to disk
FILE_UPLOAD_MAX_MEMORY_SIZE = 2 * 1024 * 1024
UPLOAD_DIR = Path(os.environ.get("UPLOAD_DIR", str(PROJECT_ROOT / "data" / "uploads")))
DATASET_SEARCH_DIRS = [PROJECT_ROOT / "data", PROJECT_ROOT / "data" / "MachineLearningCVE", UPLOAD_DIR]
PCAP_DIRS = [PROJECT_ROOT / "fixtures", PROJECT_ROOT / "data" / "pcaps"]
MAX_JOB_INCIDENTS = int(os.environ.get("MAX_JOB_INCIDENTS", "200"))
MAX_EVIDENCE_FLOWS = int(os.environ.get("MAX_EVIDENCE_FLOWS", "500"))
STORE_BENIGN_SAMPLE = int(os.environ.get("STORE_BENIGN_SAMPLE", "2000"))   # deprecated; retained for older .env files, not used by new full-row jobs

ML_ARTIFACTS_DIR = PROJECT_ROOT / "ml" / "artifacts"

LOGGING = {
    "version": 1, "disable_existing_loggers": False,
    "formatters": {"std": {"format": "%(asctime)s %(levelname)s %(name)s: %(message)s"}},
    "handlers": {"console": {"class": "logging.StreamHandler", "formatter": "std"}},
    "root": {"handlers": ["console"], "level": os.environ.get("LOG_LEVEL", "INFO")},
}
