"""Central configuration for the Security Misconfiguration Detection System.

Every value can be overridden with an environment variable, which is how the
test-suite and production deployments change behaviour without editing code.
"""
import os
import secrets

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")


def _env_bool(name, default):
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def _load_secret_key():
    """Use SECRET_KEY from the environment, else a key persisted in instance/."""
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    os.makedirs(INSTANCE_DIR, exist_ok=True)
    path = os.path.join(INSTANCE_DIR, "secret.key")
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read().strip()
    key = secrets.token_hex(32)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(key)
    return key


APP_ENV = os.environ.get("APP_ENV", "development").lower()


class Config:
    # ---- Flask ---------------------------------------------------------
    SECRET_KEY = _load_secret_key()
    APP_ENV = APP_ENV
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", False)
    MAX_CONTENT_LENGTH = 64 * 1024  # API bodies are tiny
    TEMPLATES_AUTO_RELOAD = True

    # ---- Database ------------------------------------------------------
    DATABASE_PATH = os.environ.get("DATABASE_PATH", os.path.join(INSTANCE_DIR, "database.db"))

    # ---- Default account (created on first start if no users exist) -----
    DEFAULT_ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
    DEFAULT_ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "Admin@123")

    # ---- Scanner safety settings --------------------------------------
    # Loopback targets (127.0.0.0/8, ::1) are only scannable in development
    # mode, so Juice Shop / DVWA labs work locally but a deployed instance
    # cannot be used to probe its own host.
    ALLOW_LOCALHOST = _env_bool("ALLOW_LOCALHOST", APP_ENV == "development")
    # RFC1918 / unique-local ranges stay blocked unless explicitly enabled
    # (e.g. a lab VM on 192.168.x.x).  Cloud metadata IPs are ALWAYS blocked.
    ALLOW_PRIVATE_NETWORKS = _env_bool("ALLOW_PRIVATE_NETWORKS", False)
    REQUEST_TIMEOUT = float(os.environ.get("REQUEST_TIMEOUT", 6))
    MAX_REDIRECTS = int(os.environ.get("MAX_REDIRECTS", 5))
    MAX_BODY_BYTES = int(os.environ.get("MAX_BODY_BYTES", 256 * 1024))
    PROBE_DELAY = float(os.environ.get("PROBE_DELAY", 0.25))   # min seconds between requests
    MAX_REQUESTS_PER_SCAN = int(os.environ.get("MAX_REQUESTS_PER_SCAN", 80))
    USER_AGENT = "SecMisconfigScanner/1.0 (authorized academic security testing)"

    # ---- Application rate limiting (per user, sliding window) ---------
    SCAN_RATE_LIMIT = int(os.environ.get("SCAN_RATE_LIMIT", 10))        # scans ...
    SCAN_RATE_WINDOW = int(os.environ.get("SCAN_RATE_WINDOW", 60))      # ... per N seconds
    LOGIN_RATE_LIMIT = int(os.environ.get("LOGIN_RATE_LIMIT", 10))
    LOGIN_RATE_WINDOW = int(os.environ.get("LOGIN_RATE_WINDOW", 300))


SCAN_SETTING_KEYS = (
    "ALLOW_LOCALHOST", "ALLOW_PRIVATE_NETWORKS", "REQUEST_TIMEOUT", "MAX_REDIRECTS",
    "MAX_BODY_BYTES", "PROBE_DELAY", "MAX_REQUESTS_PER_SCAN", "USER_AGENT",
)


def scan_settings(source=None):
    """Extract the scanner-relevant settings from a mapping (default: Config)."""
    out = {}
    for key in SCAN_SETTING_KEYS:
        if source is not None and key in source:
            out[key] = source[key]
        else:
            out[key] = getattr(Config, key)
    return out
