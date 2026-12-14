"""
Production settings.
All security headers and HTTPS enforcement are active here.
Deployed behind Nginx (see docs/deployment-checklist.md).
"""

import environ
from django.core.exceptions import ImproperlyConfigured

from .base import *  # noqa: F401, F403

env = environ.Env()

# ---------------------------------------------------------------------------
# Core – hard OFF in production (Security rule 12)
# ---------------------------------------------------------------------------
DEBUG = False

ALLOWED_HOSTS = env.list("ALLOWED_HOSTS")  # e.g. ["sokolink.rw", "api.sokolink.rw"]

# ---------------------------------------------------------------------------
# Database – MySQL in production (T9: encryption at rest, least-privilege user)
# ---------------------------------------------------------------------------
DATABASES = {
    "default": env.db("DATABASE_URL"),  # mysql://user:pass@host/db
}

# ---------------------------------------------------------------------------
# HTTPS enforcement (SR-10 / T16)
# ---------------------------------------------------------------------------
SECURE_SSL_REDIRECT = True

# Tell Django that Nginx has already terminated TLS and forwarded the header
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

# ---------------------------------------------------------------------------
# HSTS – tell browsers to only connect over HTTPS (SR-10)
# ---------------------------------------------------------------------------
SECURE_HSTS_SECONDS = 31536000  # 1 year
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True

# ---------------------------------------------------------------------------
# Cookie security (T2: account takeover)
# ---------------------------------------------------------------------------
SESSION_COOKIE_SECURE = True  # only sent over HTTPS
CSRF_COOKIE_SECURE = True  # only sent over HTTPS
SESSION_COOKIE_HTTPONLY = True  # not accessible from JavaScript
CSRF_COOKIE_HTTPONLY = True

# ---------------------------------------------------------------------------
# Additional security headers
# ---------------------------------------------------------------------------
SECURE_CONTENT_TYPE_NOSNIFF = True  # prevent MIME-type sniffing (T10)
X_FRAME_OPTIONS = "DENY"  # prevent clickjacking (T10)
SECURE_REFERRER_POLICY = "same-origin"  # limit Referer header leakage (T9)

# ---------------------------------------------------------------------------
# CSRF trusted origins – loaded from env (comma-separated)
# ---------------------------------------------------------------------------
CSRF_TRUSTED_ORIGINS = env.list("CSRF_TRUSTED_ORIGINS", default=[])

# ---------------------------------------------------------------------------
# SMS backend – must be a real provider; no default (T13/SR-11)
# ConsoleSmsBackend raises ImproperlyConfigured when DEBUG=False anyway,
# but being explicit here prevents accidental omission.
# ---------------------------------------------------------------------------
SMS_BACKEND = env("SMS_BACKEND")  # required; no fallback in production

# ---------------------------------------------------------------------------
# Cache – must be Redis in production for cross-worker throttle sharing (T13)
# See docs/threat-model.md T13 residual-risk note on LocMemCache.
# ---------------------------------------------------------------------------
CACHES = {
    "default": env.cache(
        "CACHE_URL"
    ),  # required; locmemcache:// is not acceptable in prod
}

# ---------------------------------------------------------------------------
# Channels – Redis in production (must use TLS in prod: rediss://)
# ---------------------------------------------------------------------------
CHANNEL_LAYERS = {
    "default": {
        "BACKEND": "channels_redis.core.RedisChannelLayer",
        "CONFIG": {
            "hosts": [env("REDIS_URL")],
        },
    },
}

# ---------------------------------------------------------------------------
# Email – real SMTP in production
# ---------------------------------------------------------------------------
EMAIL_BACKEND = "django.core.mail.backends.smtp.EmailBackend"
EMAIL_HOST = env("EMAIL_HOST")
EMAIL_PORT = env.int("EMAIL_PORT", default=587)
EMAIL_HOST_USER = env("EMAIL_HOST_USER")
EMAIL_HOST_PASSWORD = env("EMAIL_HOST_PASSWORD")
EMAIL_USE_TLS = True

# ---------------------------------------------------------------------------
# NUM_PROXIES – must be explicitly set in production (T13/SR-11).
# Without this, all IP-based throttles (OtpIpThrottle, LoginThrottle,
# ListingCreateThrottle) see every request as 127.0.0.1 and throttle all
# users together.  Set NUM_PROXIES=1 in .env for a single Nginx layer.
# env.int() with no default raises ImproperlyConfigured if the var is absent.
# ---------------------------------------------------------------------------
_num_proxies = env.int("NUM_PROXIES")  # required in prod; no default (T13/SR-11)
if _num_proxies < 1:
    raise ImproperlyConfigured(
        "NUM_PROXIES must be ≥ 1 in production (behind Nginx). "
        "Set NUM_PROXIES=1 in .env. "
        "Without this, IP-based throttles see only 127.0.0.1 (T13/SR-11)."
    )
REST_FRAMEWORK["NUM_PROXIES"] = _num_proxies  # noqa: F405  # Mitigates T13/SR-11

# ---------------------------------------------------------------------------
# Logging – errors go to console (captured by systemd/Docker); security events
# to sokolink.security logger (and later to the AuditLog model in Phase 1+)
# ---------------------------------------------------------------------------
LOGGING["handlers"]["mail_admins"] = {  # noqa: F405
    "level": "ERROR",
    "class": "django.utils.log.AdminEmailHandler",
    "filters": ["require_debug_false"],  # noqa: F405
}
LOGGING["loggers"]["django.request"]["handlers"] = [  # noqa: F405
    "mail_admins",
    "console",
]
