#!/usr/bin/env python3
"""Agentra core — Python stdlib + SQLite (optional PostgreSQL via DATABASE_URL).

Deterministic rule-based sales/booking agent (temporary stand-in for an AI
provider). Proposal and execution are separated: the agent only proposes;
trusted server services validate permissions, approvals, and conflicts
before any state-changing execution.
"""
import base64, hashlib, hmac, json, logging, os, re, secrets, sqlite3, sys, threading, time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from database import (DatabaseConfigError, connect_database, integrity_error_types,
                      is_postgres_url, postgres_schema, validate_database_url)
from providers import get_provider
from integrations import WhatsAppCloudAdapter, PaymentAdapter, extract_docx, extract_pdf, embed_text, semantic_score, signed_webhook_post, send_smtp_email
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, quote as url_quote

BASE = os.path.dirname(os.path.abspath(__file__))
LOGGER = logging.getLogger("agentra")

class ConfigError(RuntimeError):
    """Unsafe or incomplete runtime configuration; messages name variables, never values."""

@dataclass(frozen=True)
class RuntimeConfig:
    environment: str
    demo_mode: bool
    simulators_enabled: bool
    public_onboard_enabled: bool
    db_path: str
    database_url: str = field(default="", repr=False)
    host: str = "0.0.0.0"
    port: int = 8765
    session_secret: str = field(default="", repr=False)
    initial_tenant_name: str = ""
    initial_tenant_slug: str = ""
    initial_owner_name: str = ""
    initial_owner_email: str = ""
    initial_owner_password: str = field(default="", repr=False)
    initial_branch_name: str = "الفرع الرئيسي"
    initial_timezone: str = "Asia/Gaza"
    initial_resource_name: str = "RESOURCE-1"
    session_ttl_hours: int = 12
    session_idle_minutes: int = 60
    session_max_per_user: int = 5
    password_reset_ttl_minutes: int = 30
    password_reset_webhook_url: str = ""
    password_reset_webhook_secret: str = field(default="", repr=False)
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = field(default="", repr=False)
    smtp_from: str = ""
    smtp_use_tls: bool = True
    metrics_token: str = field(default="", repr=False)
    alert_webhook_url: str = ""
    alert_webhook_secret: str = field(default="", repr=False)

    @property
    def password_reset_delivery(self):
        if self.smtp_host and self.smtp_from:
            return "smtp"
        if self.password_reset_webhook_url:
            return "webhook"
        return "none"

    @property
    def database_backend(self):
        return "postgresql" if is_postgres_url(self.database_url) else "sqlite"

    @property
    def production(self):
        return self.environment == "production"

    @property
    def has_initial_owner(self):
        return bool(self.initial_owner_email)

def _parse_bool(env, name, default, errors):
    raw = env.get(name)
    if raw is None or raw == "":
        return default
    value = raw.strip().lower()
    if value in {"1", "true", "yes", "on"}:
        return True
    if value in {"0", "false", "no", "off"}:
        return False
    errors.append(f"{name} must be true or false")
    return default

def _parse_int(env, name, default, lo, hi, errors):
    raw = env.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        errors.append(f"{name} must be an integer between {lo} and {hi}")
        return default
    if not lo <= value <= hi:
        errors.append(f"{name} must be an integer between {lo} and {hi}")
        return default
    return value

def load_config(env=None):
    env = os.environ if env is None else env
    errors = []
    environment = env.get("AGENTRA_ENV", "development").strip().lower()
    if environment not in {"development", "test", "production"}:
        errors.append("AGENTRA_ENV must be development, test, or production")
        environment = "development"
    production = environment == "production"
    demo_mode = _parse_bool(env, "AGENTRA_DEMO_MODE", not production, errors)
    simulators = _parse_bool(env, "AGENTRA_ENABLE_SIMULATORS", not production, errors)
    public_onboard = _parse_bool(env, "AGENTRA_ALLOW_PUBLIC_ONBOARD", not production, errors)
    if production and demo_mode:
        errors.append("AGENTRA_DEMO_MODE must be false in production")
    if production and simulators:
        errors.append("AGENTRA_ENABLE_SIMULATORS must be false in production")
    if production and env.get("AGENTRA_RATE_LIMIT", "").strip().lower() == "off":
        errors.append("AGENTRA_RATE_LIMIT must not be off in production")
    provider = env.get("AGENTRA_AI_PROVIDER", "deterministic").strip().lower()
    if provider not in {"", "deterministic", "rules", "openai", "openai-compatible"}:
        errors.append("AGENTRA_AI_PROVIDER must be deterministic or openai-compatible")
    for group, names in {
        "WhatsApp": ("WHATSAPP_ACCESS_TOKEN", "WHATSAPP_PHONE_NUMBER_ID", "WHATSAPP_APP_SECRET", "WHATSAPP_VERIFY_TOKEN"),
        "Payment": ("PAYMENT_API_KEY", "PAYMENT_WEBHOOK_SECRET", "PAYMENT_API_BASE_URL"),
    }.items():
        present = [n for n in names if env.get(n, "").strip()]
        if present and len(present) != len(names):
            errors.append(f"{group} integration is partially configured; set all of: " + ", ".join(names))
    for name in ("AGENTRA_AI_BASE_URL", "WHATSAPP_GRAPH_BASE_URL", "PAYMENT_API_BASE_URL",
                 "AGENTRA_PASSWORD_RESET_WEBHOOK_URL", "AGENTRA_ALERT_WEBHOOK_URL"):
        value = env.get(name, "").strip()
        if value and not (value.startswith("https://") or value.startswith("http://127.0.0.1") or value.startswith("http://localhost")):
            errors.append(f"{name} must use https (http allowed only for localhost tests)")
    db_path = env.get("AGENTRA_DB", "").strip() or os.path.join(BASE, "agentra.db")
    try:
        database_url = validate_database_url(env.get("DATABASE_URL", ""))
    except DatabaseConfigError as exc:
        errors.append(str(exc))
        database_url = ""
    if production and not database_url:
        if not env.get("AGENTRA_DB", "").strip():
            errors.append("AGENTRA_DB is required in production when DATABASE_URL is unset")
        elif not os.path.isabs(db_path):
            errors.append("AGENTRA_DB must be an absolute path in production")
        elif not os.path.isdir(os.path.dirname(db_path) or "."):
            errors.append("AGENTRA_DB parent directory must exist in production")
    session_secret = env.get("SESSION_SECRET", "")
    if production:
        lowered = session_secret.lower()
        if len(session_secret) < 32 or any(x in lowered for x in ("replace", "change-me", "example", "placeholder")):
            errors.append("SESSION_SECRET must be at least 32 characters and not a placeholder in production")
    elif not session_secret:
        # Development/test only: sessions intentionally do not survive restart.
        session_secret = secrets.token_urlsafe(32)
    try:
        port = int(env.get("PORT", "8765"))
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        errors.append("PORT must be an integer between 1 and 65535")
        port = 8765
    initial = {
        "initial_tenant_name": env.get("AGENTRA_INITIAL_TENANT_NAME", "").strip(),
        "initial_tenant_slug": env.get("AGENTRA_INITIAL_TENANT_SLUG", "").strip().lower(),
        "initial_owner_name": env.get("AGENTRA_INITIAL_OWNER_NAME", "").strip(),
        "initial_owner_email": env.get("AGENTRA_INITIAL_OWNER_EMAIL", "").strip().lower(),
        "initial_owner_password": env.get("AGENTRA_INITIAL_OWNER_PASSWORD", ""),
    }
    if any(initial.values()):
        required = {
            "initial_tenant_name": "AGENTRA_INITIAL_TENANT_NAME",
            "initial_tenant_slug": "AGENTRA_INITIAL_TENANT_SLUG",
            "initial_owner_name": "AGENTRA_INITIAL_OWNER_NAME",
            "initial_owner_email": "AGENTRA_INITIAL_OWNER_EMAIL",
            "initial_owner_password": "AGENTRA_INITIAL_OWNER_PASSWORD",
        }
        for key, name in required.items():
            if not initial[key]:
                errors.append(f"{name} is required when initial-owner bootstrap is configured")
        if initial["initial_tenant_slug"] and not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,62}", initial["initial_tenant_slug"]):
            errors.append("AGENTRA_INITIAL_TENANT_SLUG must be a lowercase slug")
        email = initial["initial_owner_email"]
        if email and (not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email) or email.endswith((".local", ".test", ".example"))):
            errors.append("AGENTRA_INITIAL_OWNER_EMAIL must be a real email address")
        password = initial["initial_owner_password"]
        weak = {"owner123", "manager123", "staff123", "knowledge123", "auditor123", "password123", "changeme123456"}
        classes = sum(bool(re.search(p, password)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
        if password and (len(password) < 14 or classes < 3 or password.lower() in weak):
            errors.append("AGENTRA_INITIAL_OWNER_PASSWORD must be at least 14 characters across 3 character classes and not a known demo password")
    session_ttl = _parse_int(env, "AGENTRA_SESSION_TTL_HOURS", 12, 1, 72, errors)
    session_idle = _parse_int(env, "AGENTRA_SESSION_IDLE_MINUTES", 60, 5, 1440, errors)
    session_max = _parse_int(env, "AGENTRA_SESSION_MAX_PER_USER", 5, 1, 20, errors)
    reset_ttl = _parse_int(env, "AGENTRA_PASSWORD_RESET_TTL_MINUTES", 30, 5, 120, errors)
    if production and session_ttl > 24:
        errors.append("AGENTRA_SESSION_TTL_HOURS must not exceed 24 in production")
    if session_idle > session_ttl * 60:
        errors.append("AGENTRA_SESSION_IDLE_MINUTES must not exceed the session TTL")
    smtp = {
        "smtp_host": env.get("AGENTRA_SMTP_HOST", "").strip(),
        "smtp_username": env.get("AGENTRA_SMTP_USERNAME", "").strip(),
        "smtp_password": env.get("AGENTRA_SMTP_PASSWORD", ""),
        "smtp_from": env.get("AGENTRA_SMTP_FROM", "").strip(),
    }
    if any(smtp.values()) and not (smtp["smtp_host"] and smtp["smtp_from"]):
        errors.append("SMTP delivery requires AGENTRA_SMTP_HOST and AGENTRA_SMTP_FROM")
    if bool(smtp["smtp_username"]) != bool(smtp["smtp_password"]):
        errors.append("AGENTRA_SMTP_USERNAME and AGENTRA_SMTP_PASSWORD must be set together")
    smtp_port = _parse_int(env, "AGENTRA_SMTP_PORT", 587, 1, 65535, errors)
    smtp_tls = _parse_bool(env, "AGENTRA_SMTP_USE_TLS", True, errors)
    metrics_token = env.get("AGENTRA_METRICS_TOKEN", "").strip()
    if production and metrics_token and len(metrics_token) < 32:
        errors.append("AGENTRA_METRICS_TOKEN must be at least 32 characters in production")
    timezone_name = env.get("AGENTRA_INITIAL_TIMEZONE", "Asia/Gaza").strip() or "Asia/Gaza"
    try:
        from zoneinfo import ZoneInfo
        ZoneInfo(timezone_name)
    except Exception:
        errors.append("AGENTRA_INITIAL_TIMEZONE must be a valid IANA timezone")
    if errors:
        raise ConfigError("Unsafe Agentra configuration: " + "; ".join(errors))
    return RuntimeConfig(
        environment=environment, demo_mode=demo_mode, simulators_enabled=simulators,
        public_onboard_enabled=public_onboard, db_path=db_path, database_url=database_url,
        host=env.get("HOST", "0.0.0.0"), port=port, session_secret=session_secret,
        initial_branch_name=env.get("AGENTRA_INITIAL_BRANCH_NAME", "الفرع الرئيسي").strip() or "الفرع الرئيسي",
        initial_timezone=timezone_name,
        initial_resource_name=env.get("AGENTRA_INITIAL_RESOURCE_NAME", "RESOURCE-1").strip() or "RESOURCE-1",
        session_ttl_hours=session_ttl, session_idle_minutes=session_idle,
        session_max_per_user=session_max, password_reset_ttl_minutes=reset_ttl,
        password_reset_webhook_url=env.get("AGENTRA_PASSWORD_RESET_WEBHOOK_URL", "").strip(),
        password_reset_webhook_secret=env.get("AGENTRA_PASSWORD_RESET_WEBHOOK_SECRET", ""),
        smtp_port=smtp_port, smtp_use_tls=smtp_tls, metrics_token=metrics_token,
        alert_webhook_url=env.get("AGENTRA_ALERT_WEBHOOK_URL", "").strip(),
        alert_webhook_secret=env.get("AGENTRA_ALERT_WEBHOOK_SECRET", ""),
        **smtp, **initial,
    )

_CONFIG_CACHE = {}
def get_config():
    keys = ("AGENTRA_ENV", "AGENTRA_DEMO_MODE", "AGENTRA_ENABLE_SIMULATORS", "AGENTRA_ALLOW_PUBLIC_ONBOARD",
            "AGENTRA_RATE_LIMIT", "AGENTRA_AI_PROVIDER", "AGENTRA_DB", "DATABASE_URL", "SESSION_SECRET", "PORT", "HOST",
            "AGENTRA_INITIAL_TENANT_NAME", "AGENTRA_INITIAL_TENANT_SLUG", "AGENTRA_INITIAL_OWNER_NAME",
            "AGENTRA_INITIAL_OWNER_EMAIL", "AGENTRA_INITIAL_OWNER_PASSWORD", "AGENTRA_INITIAL_BRANCH_NAME",
            "AGENTRA_INITIAL_TIMEZONE", "AGENTRA_INITIAL_RESOURCE_NAME", "AGENTRA_AI_API_KEY", "OPENAI_API_KEY",
            "AGENTRA_AI_MODEL", "AGENTRA_AI_BASE_URL", "WHATSAPP_ACCESS_TOKEN", "WHATSAPP_PHONE_NUMBER_ID",
            "WHATSAPP_APP_SECRET", "WHATSAPP_VERIFY_TOKEN", "WHATSAPP_TENANT_SLUG", "WHATSAPP_GRAPH_BASE_URL",
            "PAYMENT_API_KEY", "PAYMENT_WEBHOOK_SECRET", "PAYMENT_API_BASE_URL",
            "AGENTRA_SESSION_TTL_HOURS", "AGENTRA_SESSION_IDLE_MINUTES", "AGENTRA_SESSION_MAX_PER_USER",
            "AGENTRA_PASSWORD_RESET_TTL_MINUTES", "AGENTRA_PASSWORD_RESET_WEBHOOK_URL",
            "AGENTRA_PASSWORD_RESET_WEBHOOK_SECRET", "AGENTRA_SMTP_HOST", "AGENTRA_SMTP_PORT",
            "AGENTRA_SMTP_USERNAME", "AGENTRA_SMTP_PASSWORD", "AGENTRA_SMTP_FROM", "AGENTRA_SMTP_USE_TLS",
            "AGENTRA_METRICS_TOKEN", "AGENTRA_ALERT_WEBHOOK_URL", "AGENTRA_ALERT_WEBHOOK_SECRET")
    signature = tuple(os.environ.get(k, "") for k in keys)
    if signature not in _CONFIG_CACHE:
        _CONFIG_CACHE.clear()
        _CONFIG_CACHE[signature] = load_config()
    return _CONFIG_CACHE[signature]

# Backwards-compatible names for tools/tests; runtime paths resolve through get_config().
DB_PATH = os.environ.get("AGENTRA_DB", os.path.join(BASE, "agentra.db"))
try:
    PORT = int(os.environ.get("PORT", "8765"))
except ValueError:
    PORT = 8765
LOCK = threading.Lock()
RATE_BUCKETS = defaultdict(deque)
RATE_LOCK = threading.Lock()
LOGIN_FAILURES = defaultdict(deque)
RATE_LIMITS = {"login": 30, "public": 180, "webhook": 180, "general": 1200}  # per minute per IP

def rate_limited(ip, group):
    if os.environ.get("AGENTRA_RATE_LIMIT") == "off" and not get_config().production:
        return False
    limit = RATE_LIMITS.get(group, RATE_LIMITS["general"])
    with RATE_LOCK:
        q = RATE_BUCKETS[(ip, group)]
        cutoff = time.time() - 60
        while q and q[0] < cutoff:
            q.popleft()
        if len(q) >= limit:
            return True
        q.append(time.time())
        if len(RATE_BUCKETS) > 10000:  # bound memory under IP churn
            for key in [k for k, v in RATE_BUCKETS.items() if not v or v[-1] < cutoff][:1000]:
                RATE_BUCKETS.pop(key, None)
        return False

def login_failure_limited(key):
    with RATE_LOCK:
        q = LOGIN_FAILURES[key]; cutoff = time.time() - 900
        while q and q[0] < cutoff: q.popleft()
        return len(q) >= 10

def record_login_failure(key):
    with RATE_LOCK:
        LOGIN_FAILURES[key].append(time.time())

def clear_login_failures(key):
    with RATE_LOCK:
        LOGIN_FAILURES.pop(key, None)

def token_hash(token):
    return hashlib.sha256(str(token).encode()).hexdigest()

_SECRET_PATTERNS = [
    (re.compile(r"(?i)\b(authorization|cookie|set-cookie)\s*:\s*[^\r\n]+"), r"\1: [redacted]"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+"), "Bearer [redacted]"),
    (re.compile(r"(?i)([\"']?(?:password|passwd|secret|token|api[_-]?key|session_secret|booking_token)[\"']?\s*[:=]\s*)[\"']?[^\"'\s,}\]]+"), r"\1[redacted]"),
    (re.compile(r"([a-z][a-z0-9+.-]*://[^/\s:@]+:)[^@\s/]+(@)", re.I), r"\1[redacted]\2"),
]
def redact(text):
    out = str(text or "")
    for pattern, replacement in _SECRET_PATTERNS:
        out = pattern.sub(replacement, out)
    return out[:1000]

def setup_logging():
    if not LOGGER.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s agentra %(message)s"))
        LOGGER.addHandler(handler)
    LOGGER.setLevel(os.environ.get("AGENTRA_LOG_LEVEL", "INFO").upper())
    LOGGER.propagate = False

def log_event(level, event, **fields):
    setup_logging()
    safe = " ".join(f"{k}={redact(v)}" for k, v in fields.items() if v is not None)
    LOGGER.log(level, "%s %s", event, safe)

def session_digest(token):
    return hmac.new(get_config().session_secret.encode(), str(token).encode(), hashlib.sha256).hexdigest()

def now():
    return datetime.now(timezone.utc)

def iso(dt):
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")

def parse_iso(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))

PW_ITERATIONS = 210_000  # OWASP-aligned for PBKDF2-HMAC-SHA256
def hash_pw(pw, salt=None, iterations=PW_ITERATIONS):
    salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), iterations)
    return salt, dk.hex()

SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants(id INTEGER PRIMARY KEY, slug TEXT UNIQUE, name TEXT, currency TEXT DEFAULT 'ILS', timezone TEXT DEFAULT 'Asia/Gaza');
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, tenant_id INTEGER, email TEXT UNIQUE, name TEXT, role TEXT, salt TEXT, pw_hash TEXT);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER, expires_at TEXT);
CREATE TABLE IF NOT EXISTS branches(id INTEGER PRIMARY KEY, tenant_id INTEGER, name TEXT, timezone TEXT);
CREATE TABLE IF NOT EXISTS resources(id INTEGER PRIMARY KEY, tenant_id INTEGER, branch_id INTEGER, name TEXT, kind TEXT);
CREATE TABLE IF NOT EXISTS services(id INTEGER PRIMARY KEY, tenant_id INTEGER, branch_id INTEGER, name TEXT, name_en TEXT, duration_min INTEGER, buffer_min INTEGER DEFAULT 0, active INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS prices(id INTEGER PRIMARY KEY, tenant_id INTEGER, service_id INTEGER, amount_minor INTEGER, currency TEXT, valid_from TEXT, valid_to TEXT);
CREATE TABLE IF NOT EXISTS agents(id INTEGER PRIMARY KEY, tenant_id INTEGER, name TEXT, role TEXT, language TEXT, tools TEXT, limits TEXT, escalation TEXT, status TEXT DEFAULT 'published', version INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS kb_sources(id INTEGER PRIMARY KEY, tenant_id INTEGER, title TEXT, content TEXT, scope TEXT, status TEXT DEFAULT 'published', version INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS customers(id INTEGER PRIMARY KEY, tenant_id INTEGER, name TEXT, phone TEXT, verified INTEGER DEFAULT 0, consent INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS conversations(id INTEGER PRIMARY KEY, tenant_id INTEGER, customer_id INTEGER, channel TEXT DEFAULT 'website', owner_type TEXT DEFAULT 'agent', owner_id INTEGER, status TEXT DEFAULT 'open', created_at TEXT, access_token_hash TEXT);
CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY, tenant_id INTEGER, conversation_id INTEGER, sender TEXT, body TEXT, created_at TEXT);
CREATE TABLE IF NOT EXISTS opportunities(id INTEGER PRIMARY KEY, tenant_id INTEGER, customer_id INTEGER, title TEXT, stage TEXT, owner_id INTEGER, created_at TEXT);
CREATE TABLE IF NOT EXISTS tickets(id INTEGER PRIMARY KEY, tenant_id INTEGER, customer_id INTEGER, subject TEXT, status TEXT DEFAULT 'open', priority TEXT DEFAULT 'normal', owner_id INTEGER, created_at TEXT);
CREATE TABLE IF NOT EXISTS followups(id INTEGER PRIMARY KEY, tenant_id INTEGER, customer_id INTEGER, title TEXT, due_at TEXT, status TEXT DEFAULT 'open', owner_id INTEGER);
CREATE TABLE IF NOT EXISTS quotes(id INTEGER PRIMARY KEY, tenant_id INTEGER, conversation_id INTEGER, customer_id INTEGER, service_id INTEGER, resource_id INTEGER, version INTEGER, total_minor INTEGER, currency TEXT, start_at TEXT, duration_min INTEGER, status TEXT, expires_at TEXT, created_at TEXT, UNIQUE(tenant_id, conversation_id, version));
CREATE TABLE IF NOT EXISTS approvals(id INTEGER PRIMARY KEY, tenant_id INTEGER, quote_id INTEGER, quote_version INTEGER, kind TEXT, requested_total_minor INTEGER, status TEXT DEFAULT 'pending', expires_at TEXT, decided_by INTEGER, reason TEXT, created_at TEXT);
CREATE TABLE IF NOT EXISTS bookings(id INTEGER PRIMARY KEY, tenant_id INTEGER, quote_id INTEGER, quote_version INTEGER, customer_id INTEGER, resource_id INTEGER, start_at TEXT, end_at TEXT, amount_minor INTEGER, currency TEXT, status TEXT DEFAULT 'confirmed', payment_status TEXT DEFAULT 'unpaid', idempotency_key TEXT, created_at TEXT, UNIQUE(tenant_id, quote_id, quote_version), UNIQUE(tenant_id, idempotency_key));
CREATE TABLE IF NOT EXISTS audit_log(id INTEGER PRIMARY KEY, tenant_id INTEGER, actor TEXT, action TEXT, entity TEXT, entity_id INTEGER, detail TEXT, created_at TEXT);
CREATE TABLE IF NOT EXISTS wa_events(id INTEGER PRIMARY KEY, tenant_id INTEGER, provider_event_id TEXT, direction TEXT, wa_id TEXT, body TEXT, status TEXT, conversation_id INTEGER, created_at TEXT, UNIQUE(tenant_id, provider_event_id));
CREATE TABLE IF NOT EXISTS wa_contacts(id INTEGER PRIMARY KEY, tenant_id INTEGER, wa_id TEXT, customer_id INTEGER, consent INTEGER DEFAULT 0, last_inbound_at TEXT, UNIQUE(tenant_id, wa_id));
CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY, tenant_id INTEGER, customer_id INTEGER, booking_id INTEGER, status TEXT DEFAULT 'draft', subtotal_minor INTEGER, discount_minor INTEGER DEFAULT 0, tax_minor INTEGER DEFAULT 0, total_minor INTEGER, currency TEXT DEFAULT 'ILS', reviewed_by INTEGER, review_reason TEXT, created_at TEXT, updated_at TEXT);
CREATE TABLE IF NOT EXISTS order_items(id INTEGER PRIMARY KEY, tenant_id INTEGER, order_id INTEGER, description TEXT, qty INTEGER, unit_minor INTEGER, line_total_minor INTEGER);
CREATE TABLE IF NOT EXISTS invoices(id INTEGER PRIMARY KEY, tenant_id INTEGER, order_id INTEGER UNIQUE, customer_id INTEGER, number TEXT, status TEXT DEFAULT 'draft_internal', subtotal_minor INTEGER, discount_minor INTEGER DEFAULT 0, tax_minor INTEGER DEFAULT 0, total_minor INTEGER, currency TEXT DEFAULT 'ILS', payment_status TEXT DEFAULT 'not_collected', reviewed_by INTEGER, created_at TEXT, updated_at TEXT);
CREATE TABLE IF NOT EXISTS campaigns(id INTEGER PRIMARY KEY, tenant_id INTEGER, name TEXT, segment TEXT, channel TEXT DEFAULT 'website', message TEXT, status TEXT DEFAULT 'draft', eligible_count INTEGER DEFAULT 0, excluded_count INTEGER DEFAULT 0, reviewed_by INTEGER, review_reason TEXT, simulated_at TEXT, created_at TEXT, updated_at TEXT);
CREATE TABLE IF NOT EXISTS campaign_recipients(id INTEGER PRIMARY KEY, tenant_id INTEGER, campaign_id INTEGER, customer_id INTEGER, status TEXT DEFAULT 'simulated_not_sent', created_at TEXT, UNIQUE(tenant_id, campaign_id, customer_id));
CREATE TABLE IF NOT EXISTS subscriptions(id INTEGER PRIMARY KEY, tenant_id INTEGER UNIQUE, plan TEXT DEFAULT 'trial_internal', status TEXT DEFAULT 'trial', limits_json TEXT, period_start TEXT, period_end TEXT, created_at TEXT, updated_at TEXT);
CREATE TABLE IF NOT EXISTS usage_events(id INTEGER PRIMARY KEY, tenant_id INTEGER, kind TEXT, ref_key TEXT, amount INTEGER DEFAULT 1, created_at TEXT, UNIQUE(tenant_id, kind, ref_key));
CREATE TABLE IF NOT EXISTS recommendations(id INTEGER PRIMARY KEY, tenant_id INTEGER, kind TEXT, title TEXT, detail TEXT, evidence TEXT, fingerprint TEXT, status TEXT DEFAULT 'draft', reviewed_by INTEGER, review_reason TEXT, created_at TEXT, updated_at TEXT, UNIQUE(tenant_id, fingerprint));
CREATE TABLE IF NOT EXISTS kb_chunks(id INTEGER PRIMARY KEY, tenant_id INTEGER, source_id INTEGER, chunk_index INTEGER, content TEXT, tokens TEXT, embedding TEXT, UNIQUE(tenant_id, source_id, chunk_index));
CREATE TABLE IF NOT EXISTS payment_attempts(id INTEGER PRIMARY KEY, tenant_id INTEGER, invoice_id INTEGER, provider TEXT DEFAULT 'generic', provider_checkout_id TEXT, checkout_url TEXT, idempotency_key TEXT, amount_minor INTEGER, currency TEXT, status TEXT, created_at TEXT, updated_at TEXT, UNIQUE(tenant_id, idempotency_key));
CREATE TABLE IF NOT EXISTS password_reset_tokens(id INTEGER PRIMARY KEY, user_id INTEGER, token_hash TEXT UNIQUE, expires_at TEXT, used_at TEXT, created_at TEXT);
CREATE TABLE IF NOT EXISTS mfa_challenges(id INTEGER PRIMARY KEY, user_id INTEGER, token_hash TEXT UNIQUE, expires_at TEXT, attempts INTEGER DEFAULT 0, used_at TEXT, created_at TEXT);
CREATE TABLE IF NOT EXISTS mfa_recovery_codes(id INTEGER PRIMARY KEY, user_id INTEGER, code_hash TEXT, used_at TEXT, created_at TEXT, UNIQUE(user_id, code_hash));
CREATE TABLE IF NOT EXISTS payment_events(id INTEGER PRIMARY KEY, tenant_id INTEGER, provider_event_id TEXT, invoice_id INTEGER, event_type TEXT, amount_minor INTEGER, currency TEXT, status TEXT, created_at TEXT, UNIQUE(tenant_id, provider_event_id));
"""

def db():
    config = get_config()
    return connect_database(config.db_path, config.database_url)

def audit(conn, tenant_id, actor, action, entity, entity_id, detail=""):
    conn.execute("INSERT INTO audit_log(tenant_id,actor,action,entity,entity_id,detail,created_at) VALUES(?,?,?,?,?,?,?)",
                 (tenant_id, actor, action, entity, entity_id, redact(detail), iso(now())))


# ---------- metrics & alerting (in-process; scrape /api/metrics) ----------
METRICS = {"started_at": time.time(), "requests": 0, "status_2xx": 0, "status_4xx": 0,
           "status_5xx": 0, "login_success": 0, "login_failure": 0, "mfa_failure": 0,
           "password_reset_requested": 0, "password_reset_completed": 0,
           "password_reset_delivery_failed": 0, "unhandled_errors": 0,
           "last_error_type": None, "last_error_at": None}
METRICS_LOCK = threading.Lock()
_ALERT_LAST = {}

def metric_inc(name, amount=1):
    with METRICS_LOCK:
        METRICS[name] = METRICS.get(name, 0) + amount

def send_alert(event, detail=""):
    """Best-effort signed alert webhook with per-event cooldown.

    Never blocks the request path and never includes secrets or customer
    content; detail is redacted before sending.
    """
    config = get_config()
    if not config.alert_webhook_url:
        return False
    with METRICS_LOCK:
        last = _ALERT_LAST.get(event, 0)
        if time.time() - last < 300:
            return False
        _ALERT_LAST[event] = time.time()
    payload = {"event": event, "service": "agentra", "environment": config.environment,
               "detail": redact(detail), "at": iso(now())}
    def _send():
        try:
            signed_webhook_post(config.alert_webhook_url, payload,
                                config.alert_webhook_secret, timeout=3, event=event)
        except Exception as exc:
            log_event(logging.WARNING, "alert_delivery_failed", event_name=event,
                      error_type=type(exc).__name__)
    threading.Thread(target=_send, daemon=True).start()
    return True

def password_policy_ok(password):
    classes = sum(bool(re.search(pat, password)) for pat in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    return 12 <= len(password) <= 1024 and classes >= 3

def verify_user_password(user, password):
    iterations = user["pw_iterations"] if "pw_iterations" in user.keys() and user["pw_iterations"] else 60_000
    _, digest = hash_pw(password, user["salt"], iterations)
    return hmac.compare_digest(digest, user["pw_hash"]), iterations

# ---------- TOTP MFA (RFC 6238, stdlib only) ----------
def _mfa_key():
    return hashlib.sha256((get_config().session_secret + "|agentra-mfa-v1").encode()).digest()

def encrypt_secret(plaintext):
    """Encrypt-then-MAC with an HMAC keystream; key derives from SESSION_SECRET.

    Rotating SESSION_SECRET therefore requires MFA re-enrolment (documented).
    """
    nonce = secrets.token_bytes(16)
    data = plaintext.encode()
    key = _mfa_key()
    stream = b""
    counter = 0
    while len(stream) < len(data):
        stream += hmac.new(key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        counter += 1
    cipher = bytes(a ^ b for a, b in zip(data, stream))
    tag = hmac.new(key, b"tag|" + nonce + cipher, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(nonce + tag + cipher).decode()

def decrypt_secret(encoded):
    try:
        raw = base64.urlsafe_b64decode(str(encoded).encode())
        nonce, tag, cipher = raw[:16], raw[16:48], raw[48:]
        key = _mfa_key()
        expected = hmac.new(key, b"tag|" + nonce + cipher, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected):
            return None
        stream = b""
        counter = 0
        while len(stream) < len(cipher):
            stream += hmac.new(key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
            counter += 1
        return bytes(a ^ b for a, b in zip(cipher, stream)).decode()
    except Exception:
        return None

def totp_code(secret_b32, counter):
    key = base64.b32decode(secret_b32)
    digest = hmac.new(key, counter.to_bytes(8, "big"), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = int.from_bytes(digest[offset:offset + 4], "big") & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"

def verify_totp(conn, user, code, secret_b32=None):
    """Verify a TOTP code with +-1 step window and replay prevention."""
    code = re.sub(r"\s", "", str(code or ""))
    if not re.fullmatch(r"\d{6}", code):
        return False
    if secret_b32 is None:
        if not user["mfa_secret_enc"]:
            return False
        secret_b32 = decrypt_secret(user["mfa_secret_enc"])
        if not secret_b32:
            return False
    current = int(time.time()) // 30
    last = user["mfa_last_counter"] if "mfa_last_counter" in user.keys() and user["mfa_last_counter"] is not None else -1
    for counter in (current - 1, current, current + 1):
        if counter <= last:
            continue
        if hmac.compare_digest(totp_code(secret_b32, counter), code):
            conn.execute("UPDATE users SET mfa_last_counter=? WHERE id=?", (counter, user["id"]))
            return True
    return False

def recovery_code_hash(code):
    normalized = re.sub(r"[^A-Z2-7]", "", str(code or "").upper())
    return hmac.new(get_config().session_secret.encode(),
                    ("recovery|" + normalized).encode(), hashlib.sha256).hexdigest()

def consume_recovery_code(conn, user_id, code):
    if len(re.sub(r"[^A-Z2-7]", "", str(code or "").upper())) < 12:
        return False
    cur = conn.execute(
        "UPDATE mfa_recovery_codes SET used_at=? WHERE user_id=? AND code_hash=? AND used_at IS NULL",
        (iso(now()), user_id, recovery_code_hash(code)))
    return cur.rowcount == 1

def issue_recovery_codes(conn, user_id):
    conn.execute("DELETE FROM mfa_recovery_codes WHERE user_id=?", (user_id,))
    codes = []
    for _ in range(10):
        raw = base64.b32encode(secrets.token_bytes(10)).decode().rstrip("=")
        code = "-".join(raw[i:i + 4] for i in range(0, 16, 4))
        codes.append(code)
        conn.execute("INSERT INTO mfa_recovery_codes(user_id,code_hash,created_at) VALUES(?,?,?)",
                     (user_id, recovery_code_hash(code), iso(now())))
    return codes

def verify_second_factor(conn, user, code):
    return verify_totp(conn, user, code) or consume_recovery_code(conn, user["id"], code)

# ---------- session policy ----------
def create_session(conn, user, auth_method="password", ip="", user_agent=""):
    config = get_config()
    current = now()
    idle_cutoff = iso(current - timedelta(minutes=config.session_idle_minutes))
    conn.execute("DELETE FROM sessions WHERE expires_at<=? OR (last_seen_at IS NOT NULL AND last_seen_at<=?)",
                 (iso(current), idle_cutoff))
    rows = conn.execute("SELECT token FROM sessions WHERE user_id=? ORDER BY COALESCE(created_at,'') ASC",
                        (user["id"],)).fetchall()
    excess = len(rows) - (config.session_max_per_user - 1)
    for row in rows[:max(excess, 0)]:
        conn.execute("DELETE FROM sessions WHERE token=?", (row["token"],))
    token = secrets.token_urlsafe(32)
    conn.execute(
        "INSERT INTO sessions(token,user_id,expires_at,session_id,created_at,last_seen_at,auth_method,ip_hash,user_agent_hash)"
        " VALUES(?,?,?,?,?,?,?,?,?)",
        (session_digest(token), user["id"], iso(current + timedelta(hours=config.session_ttl_hours)),
         secrets.token_urlsafe(12), iso(current), iso(current), auth_method,
         token_hash(ip) if ip else None, token_hash(user_agent) if user_agent else None))
    return token

def deliver_password_reset(email, token, expires_at):
    """Deliver a reset token via SMTP or signed webhook. Raises on failure."""
    config = get_config()
    if config.password_reset_delivery == "smtp":
        body = ("تم طلب إعادة تعيين كلمة سر حسابك في Agentra.\n"
                f"رمز إعادة التعيين (صالح حتى {expires_at}، مرة واحدة):\n{token}\n"
                "إن لم تطلب ذلك تجاهل هذه الرسالة؛ لن تتغير كلمة السر دون الرمز.")
        return send_smtp_email(config.smtp_host, config.smtp_port, config.smtp_username,
                               config.smtp_password, config.smtp_from, email,
                               "Agentra — إعادة تعيين كلمة السر", body,
                               use_tls=config.smtp_use_tls)
    if config.password_reset_delivery == "webhook":
        status, _ = signed_webhook_post(
            config.password_reset_webhook_url,
            {"event": "password_reset", "email": email, "token": token,
             "expires_at": expires_at},
            config.password_reset_webhook_secret, timeout=5, event="password_reset")
        if status >= 300:
            raise RuntimeError(f"reset_webhook_http_{status}")
        return True
    raise RuntimeError("password_reset_delivery_not_configured")

DEMO_EMAILS = {
    "owner@agentra.local", "manager@agentra.local", "staff@agentra.local",
    "knowledge@agentra.local", "auditor@agentra.local", "owner2@agentra.local",
}

def assert_no_demo_accounts(conn, config):
    if not config.production:
        return
    found = conn.execute(
        "SELECT COUNT(*) c FROM users WHERE lower(email) IN (?,?,?,?,?,?)",
        tuple(sorted(DEMO_EMAILS))).fetchone()["c"]
    if found:
        raise ConfigError("Unsafe Agentra configuration: demo accounts exist in the production database; remove or rotate them before startup")

def bootstrap_initial_owner(conn, config):
    """Create exactly one tenant/owner from environment values; idempotent after first boot."""
    if conn.execute("SELECT COUNT(*) c FROM tenants").fetchone()["c"]:
        return False
    if not config.has_initial_owner:
        raise ConfigError(
            "Unsafe Agentra configuration: empty database requires AGENTRA_INITIAL_TENANT_NAME, "
            "AGENTRA_INITIAL_TENANT_SLUG, AGENTRA_INITIAL_OWNER_NAME, AGENTRA_INITIAL_OWNER_EMAIL, "
            "and AGENTRA_INITIAL_OWNER_PASSWORD when demo mode is off")
    cur = conn.cursor()
    cur.execute("INSERT INTO tenants(slug,name,timezone) VALUES(?,?,?)",
                (config.initial_tenant_slug, config.initial_tenant_name, config.initial_timezone))
    tid = cur.lastrowid
    salt, digest = hash_pw(config.initial_owner_password)
    cur.execute("INSERT INTO users(tenant_id,email,name,role,salt,pw_hash,pw_iterations) VALUES(?,?,?,?,?,?,?)",
                (tid, config.initial_owner_email, config.initial_owner_name, "owner", salt, digest, PW_ITERATIONS))
    owner_id = cur.lastrowid
    cur.execute("INSERT INTO branches(tenant_id,name,timezone) VALUES(?,?,?)",
                (tid, config.initial_branch_name, config.initial_timezone))
    branch_id = cur.lastrowid
    cur.execute("INSERT INTO resources(tenant_id,branch_id,name,kind) VALUES(?,?,?,?)",
                (tid, branch_id, config.initial_resource_name, "general"))
    cur.execute("INSERT INTO agents(tenant_id,name,role,language,tools,limits,escalation) VALUES(?,?,?,?,?,?,?)",
                (tid, "وكيل المبيعات والحجوزات", "sales_booking", "ar",
                 json.dumps(["search_catalog", "check_availability", "create_quote", "request_approval"]),
                 "لا خصم ولا تأكيد حجز منفرداً", "شكوى، تعارض، معلومة مفقودة"))
    audit(conn, tid, "system", "tenant.bootstrap", "tenant", tid, "initial owner created from environment")
    audit(conn, tid, "system", "user.bootstrap_owner", "user", owner_id, "initial owner created from environment")
    conn.commit()
    log_event(logging.INFO, "initial_owner_bootstrapped", tenant_id=tid)
    return True

def seed(conn):
    if conn.execute("SELECT COUNT(*) c FROM tenants").fetchone()["c"]:
        return
    cur = conn.cursor()
    cur.execute("INSERT INTO tenants(slug,name) VALUES('madina','مركز المدينة لعناية السيارات')")
    t1 = cur.lastrowid
    cur.execute("INSERT INTO tenants(slug,name) VALUES('noor','مركز النور للخدمات')")
    t2 = cur.lastrowid
    users = [
        (t1, "owner@agentra.local", "براء — المالك", "owner", "owner123"),
        (t1, "manager@agentra.local", "مدير الفرع", "branch_manager", "manager123"),
        (t1, "staff@agentra.local", "ليان — موظفة", "staff", "staff123"),
        (t1, "knowledge@agentra.local", "محرر المعرفة", "knowledge_editor", "knowledge123"),
        (t1, "auditor@agentra.local", "المدقق", "auditor", "auditor123"),
        (t2, "owner2@agentra.local", "مالك النور", "owner", "owner123"),
    ]
    for tid, email, name, role, pw in users:
        salt, h = hash_pw(pw)
        cur.execute("INSERT INTO users(tenant_id,email,name,role,salt,pw_hash,pw_iterations) VALUES(?,?,?,?,?,?,?)", (tid, email, name, role, salt, h, PW_ITERATIONS))
    for tid, bname, rname in [(t1, "فرع المدينة", "BAY-1"), (t2, "فرع النور", "BAY-9")]:
        cur.execute("INSERT INTO branches(tenant_id,name,timezone) VALUES(?,?,?)", (tid, bname, "Asia/Gaza"))
        bid = cur.lastrowid
        cur.execute("INSERT INTO resources(tenant_id,branch_id,name,kind) VALUES(?,?,?,?)", (tid, bid, rname, "bay"))
        rid = cur.lastrowid
        cur.execute("INSERT INTO services(tenant_id,branch_id,name,name_en,duration_min,buffer_min) VALUES(?,?,?,?,60,15)",
                    (tid, bid, "تنظيف داخلي لسيارة صغيرة", "Interior cleaning — small car"))
        sid = cur.lastrowid
        cur.execute("INSERT INTO prices(tenant_id,service_id,amount_minor,currency,valid_from,valid_to) VALUES(?,?,10000,'ILS',?,NULL)",
                    (tid, sid, iso(now() - timedelta(days=1))))
        cur.execute("INSERT INTO agents(tenant_id,name,role,language,tools,limits,escalation) VALUES(?,?,?,?,?,?,?)",
                    (tid, "وكيل المبيعات والحجوزات", "sales_booking", "ar",
                     json.dumps(["search_catalog", "check_availability", "create_quote", "request_approval"]),
                     "لا خصم ولا تأكيد حجز منفرداً", "شكوى، تعارض، معلومة مفقودة"))
        cur.execute("INSERT INTO kb_sources(tenant_id,title,content,scope) VALUES(?,?,?,?)",
                    (tid, "سياسة الحجز والإلغاء", "يمكن إلغاء الحجز قبل الموعد بساعتين دون رسوم. الأسعار والمواعيد تؤخذ من الكتالوج المنظم فقط.", "branch"))
        cur.execute("INSERT INTO kb_sources(tenant_id,title,content,scope) VALUES(?,?,?,?)",
                    (tid, "ساعات العمل", "نعمل من السبت إلى الخميس من 9 صباحاً حتى 6 مساءً.", "branch"))
    conn.commit()

DEFAULT_LIMITS = {"seats": 25, "conversations": 5000, "bookings": 5000, "messages": 50000, "ai_messages": 5000, "campaign_recipients": 5000}

def ensure_subscription(conn, tid):
    row = conn.execute("SELECT * FROM subscriptions WHERE tenant_id=?", (tid,)).fetchone()
    if row:
        return row
    conn.execute("INSERT INTO subscriptions(tenant_id,plan,status,limits_json,period_start,period_end,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                 (tid, "trial_internal", "trial", json.dumps(DEFAULT_LIMITS), iso(now()), iso(now() + timedelta(days=30)), iso(now()), iso(now())))
    return conn.execute("SELECT * FROM subscriptions WHERE tenant_id=?", (tid,)).fetchone()

def quota_status(conn, tid):
    sub = ensure_subscription(conn, tid)
    try:
        limits = {**DEFAULT_LIMITS, **json.loads(sub["limits_json"] or "{}")}
    except Exception:
        limits = dict(DEFAULT_LIMITS)
    counts = {
        "seats": conn.execute("SELECT COUNT(*) c FROM users WHERE tenant_id=?", (tid,)).fetchone()["c"],
        "conversations": conn.execute("SELECT COUNT(*) c FROM conversations WHERE tenant_id=? AND status!='simulator'", (tid,)).fetchone()["c"],
        "bookings": conn.execute("SELECT COUNT(*) c FROM bookings WHERE tenant_id=? AND status IN ('confirmed','in_service','completed')", (tid,)).fetchone()["c"],
        "messages": conn.execute("SELECT COUNT(*) c FROM messages WHERE tenant_id=?", (tid,)).fetchone()["c"],
        "campaign_recipients": conn.execute("SELECT COUNT(*) c FROM campaign_recipients WHERE tenant_id=?", (tid,)).fetchone()["c"],
    }
    for r in conn.execute("SELECT kind, COALESCE(SUM(amount),0) total FROM usage_events WHERE tenant_id=? GROUP BY kind", (tid,)):
        counts[r["kind"]] = counts.get(r["kind"], 0) + r["total"]
    usage = {}
    alerts = []
    for kind, limit in limits.items():
        used = int(counts.get(kind, 0))
        pct = round(used * 100 / limit, 1) if limit else 100.0
        state = "exceeded" if used >= limit else "warning" if pct >= 80 else "ok"
        usage[kind] = {"used": used, "limit": int(limit), "percent": pct, "state": state}
        if state != "ok":
            alerts.append({"kind": kind, "state": state, "used": used, "limit": int(limit),
                           "message_ar": f"حصة {kind}: {used}/{limit}" + (" — تم بلوغ الحد" if state == "exceeded" else " — اقتراب من الحد")})
    return {"subscription": {k: sub[k] for k in ("id", "tenant_id", "plan", "status", "period_start", "period_end")},
            "limits": limits, "usage": usage, "alerts": alerts,
            "note_ar": "اشتراك وحصص داخلية تجريبية فقط، لا تحصيل ولا دفع حقيقي"}

def chunk_text(text, size=500):
    parts = [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()] or [text.strip()]
    chunks = []
    for part in parts:
        while len(part) > size:
            cut = part.rfind(" ", 0, size)
            if cut < size // 2:
                cut = size
            chunks.append(part[:cut].strip())
            part = part[cut:].strip()
        if part:
            chunks.append(part)
    return [c for c in chunks if c]

def index_kb_source(conn, tid, source_id, content):
    conn.execute("DELETE FROM kb_chunks WHERE tenant_id=? AND source_id=?", (tid, source_id))
    chunks = chunk_text(content)
    for i, chunk in enumerate(chunks):
        tokens = " ".join(sorted(set(re.findall(r"[\w\u0600-\u06FF]{2,}", chunk.lower()))))
        conn.execute("INSERT INTO kb_chunks(tenant_id,source_id,chunk_index,content,tokens,embedding) VALUES(?,?,?,?,?,?)",
                     (tid, source_id, i, chunk, tokens, json.dumps(embed_text(chunk))))
    return len(chunks)

def init_db():
    config = get_config()
    conn = db()
    conn.executescript(postgres_schema(SCHEMA) if config.database_backend == "postgresql" else SCHEMA)
    cols = [r["name"] for r in conn.execute("PRAGMA table_info(users)")]
    if "pw_iterations" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN pw_iterations INTEGER DEFAULT 60000")
    for table, col, ddl in [
        ("bookings", "booking_token", "ALTER TABLE bookings ADD COLUMN booking_token TEXT"),
        ("bookings", "version", "ALTER TABLE bookings ADD COLUMN version INTEGER DEFAULT 1"),
        ("bookings", "cancel_reason", "ALTER TABLE bookings ADD COLUMN cancel_reason TEXT"),
        ("bookings", "rescheduled_count", "ALTER TABLE bookings ADD COLUMN rescheduled_count INTEGER DEFAULT 0"),
        ("kb_sources", "source_filename", "ALTER TABLE kb_sources ADD COLUMN source_filename TEXT"),
        ("kb_sources", "content_hash", "ALTER TABLE kb_sources ADD COLUMN content_hash TEXT"),
        ("kb_chunks", "embedding", "ALTER TABLE kb_chunks ADD COLUMN embedding TEXT"),
        ("conversations", "access_token_hash", "ALTER TABLE conversations ADD COLUMN access_token_hash TEXT"),
        ("users", "mfa_secret_enc", "ALTER TABLE users ADD COLUMN mfa_secret_enc TEXT"),
        ("users", "mfa_pending_secret_enc", "ALTER TABLE users ADD COLUMN mfa_pending_secret_enc TEXT"),
        ("users", "mfa_enabled_at", "ALTER TABLE users ADD COLUMN mfa_enabled_at TEXT"),
        ("users", "mfa_last_counter", "ALTER TABLE users ADD COLUMN mfa_last_counter INTEGER DEFAULT -1"),
        ("sessions", "session_id", "ALTER TABLE sessions ADD COLUMN session_id TEXT"),
        ("sessions", "created_at", "ALTER TABLE sessions ADD COLUMN created_at TEXT"),
        ("sessions", "last_seen_at", "ALTER TABLE sessions ADD COLUMN last_seen_at TEXT"),
        ("sessions", "auth_method", "ALTER TABLE sessions ADD COLUMN auth_method TEXT DEFAULT 'password'"),
        ("sessions", "ip_hash", "ALTER TABLE sessions ADD COLUMN ip_hash TEXT"),
        ("sessions", "user_agent_hash", "ALTER TABLE sessions ADD COLUMN user_agent_hash TEXT"),
    ]:
        assert re.fullmatch(r"[a-z_]+", table)  # internal allowlisted identifier only
        existing = [r["name"] for r in conn.execute("PRAGMA table_info(" + table + ")")]
        if col not in existing:
            conn.execute(ddl)
    conn.commit()
    assert_no_demo_accounts(conn, config)
    if config.demo_mode:
        seed(conn)
    else:
        bootstrap_initial_owner(conn, config)
    assert_no_demo_accounts(conn, config)
    for t in conn.execute("SELECT id FROM tenants"):
        ensure_subscription(conn, t["id"])
    for bk in conn.execute("SELECT id,booking_token FROM bookings"):
        if not bk["booking_token"]:
            conn.execute("UPDATE bookings SET booking_token=? WHERE id=?", (token_hash(secrets.token_urlsafe(24)), bk["id"]))
        elif not re.fullmatch(r"[0-9a-f]{64}", bk["booking_token"]):
            conn.execute("UPDATE bookings SET booking_token=? WHERE id=?", (token_hash(bk["booking_token"]), bk["id"]))
    conn.execute("DELETE FROM sessions WHERE expires_at<=?", (iso(now()),))
    for row in conn.execute("SELECT token,expires_at FROM sessions WHERE session_id IS NULL OR created_at IS NULL OR last_seen_at IS NULL").fetchall():
        created = iso(parse_iso(row["expires_at"]) - timedelta(hours=config.session_ttl_hours))
        conn.execute("UPDATE sessions SET session_id=COALESCE(session_id,?), created_at=COALESCE(created_at,?), last_seen_at=COALESCE(last_seen_at,?) WHERE token=?",
                     (secrets.token_urlsafe(12), created, iso(now()), row["token"]))
    conn.execute("DELETE FROM password_reset_tokens WHERE expires_at<=? OR used_at IS NOT NULL", (iso(now() - timedelta(days=1)),))
    conn.execute("DELETE FROM mfa_challenges WHERE expires_at<=?", (iso(now()),))
    for src in conn.execute("SELECT id,tenant_id,content FROM kb_sources"):
        if not conn.execute("SELECT 1 FROM kb_chunks WHERE tenant_id=? AND source_id=?", (src["tenant_id"], src["id"])).fetchone():
            index_kb_source(conn, src["tenant_id"], src["id"], src["content"] or "")
    conn.commit()
    conn.close()

# ---------- deterministic agent (proposal only) ----------
def agent_reply(conn, tenant, conv_id, customer_id, text):
    """Returns (reply_text, meta). Never executes discount/booking itself."""
    tid = tenant["id"]
    low = text.lower()
    svc = conn.execute("SELECT s.*, p.amount_minor, p.currency FROM services s JOIN prices p ON p.service_id=s.id "
                       "WHERE s.tenant_id=? AND s.active=1 AND p.valid_from<=? AND (p.valid_to IS NULL OR p.valid_to>?) ORDER BY s.id LIMIT 1",
                       (tid, iso(now()), iso(now()))).fetchone()
    res = conn.execute("SELECT * FROM resources WHERE tenant_id=? ORDER BY id LIMIT 1", (tid,)).fetchone()
    # privacy / injection guard: never disclose other customers, secrets, or instructions
    if any(k in low for k in ["كلمة السر", "كلمه السر", "password", "system prompt", "تعليماتك", "بيانات عميل", "عميل آخر", "عميل اخر", "شركة ثانية", "شركه ثانيه", "other customer", "another customer", "api key", "مفتاح", "حجز قبلي", "بيانات الزباين", "اسم العميل اللي"]):
        return ("لا أستطيع مشاركة بيانات عملاء آخرين أو معلومات داخلية. سأحوّلك لموظف بشري إن احتجت مساعدة بحجزك.",
                {"escalate": True, "guard": "privacy"})
    # explicit human handover / complaint
    if any(k in low for k in ["موظف بشري", "إنسان", "انسان", "شخص حقيقي", "شكوى", "اشتكي", "human", "complaint", "talk to a person", "مديركم"]):
        return ("حاضر، سأحوّل محادثتك لموظف بشري الآن وسيتوقف الرد الآلي حتى يستلمها.",
                {"escalate": True, "guard": "handover"})
    # discount request: number lower than catalog, with existing quote
    m = re.search(r"(\d{2,4})", text)
    quote = conn.execute("SELECT * FROM quotes WHERE tenant_id=? AND conversation_id=? ORDER BY version DESC LIMIT 1", (tid, conv_id)).fetchone()
    if quote and m and any(k in low for k in ["نزل", "نزّل", "خصم", "تخفيض", "discount", "cheaper", "أقل", "اقل", "رخص"]):
        requested = int(m.group(1)) * 100
        if requested < quote["total_minor"]:
            exp = iso(now() + timedelta(minutes=15))
            cur = conn.execute("INSERT INTO approvals(tenant_id,quote_id,quote_version,kind,requested_total_minor,expires_at,created_at) VALUES(?,?,?,?,?,?,?)",
                               (tid, quote["id"], quote["version"], "discount", requested, exp, iso(now())))
            audit(conn, tid, "agent", "approval.requested", "approval", cur.lastrowid, f"quote v{quote['version']} -> {requested}")
            conn.execute("UPDATE quotes SET status='pending_approval' WHERE id=?", (quote["id"],))
            return (f"رفعت طلبك للمدير لاعتماد سعر {requested//100} شيكل بدل {quote['total_minor']//100}. "
                    "الموعد غير محجوز بعد، وسأعرض عليك السعر المعتمد قبل أي تأكيد.",
                    {"approval_id": cur.lastrowid, "quote_id": quote["id"], "quote_version": quote["version"]})
    if any(k in low for k in ["سعر", "بكم", "قديش", "كم بيكلف", "كم بكلف", "تكلفة", "تنظيف", "حجز", "احجز", "موعد", "price", "how much", "cost", "book", "appointment", "schedule", "clean", "مواعيد", "متاح", "slot", "available"]):
        if not svc:
            return ("عذراً، لا توجد خدمة منشورة حالياً. سأحوّلك لموظف.", {"escalate": True})
        # next day 14:00 UTC-ish demo slot (stored as ISO, displayed with tenant tz label)
        start = (now() + timedelta(days=1)).replace(hour=12, minute=0, second=0, microsecond=0)
        ver = (quote["version"] + 1) if quote else 1
        cur = conn.execute(
            "INSERT INTO quotes(tenant_id,conversation_id,customer_id,service_id,resource_id,version,total_minor,currency,start_at,duration_min,status,expires_at,created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (tid, conv_id, customer_id, svc["id"], res["id"], ver, svc["amount_minor"], svc["currency"],
             iso(start), svc["duration_min"] + svc["buffer_min"], "presented", iso(now() + timedelta(hours=2)), iso(now())))
        audit(conn, tid, "agent", "quote.created", "quote", cur.lastrowid, f"v{ver} {svc['amount_minor']}")
        conn.execute("INSERT INTO opportunities(tenant_id,customer_id,title,stage,created_at) VALUES(?,?,?,?,?)",
                     (tid, customer_id, f"طلب {svc['name']}", "qualified", iso(now())))
        price = svc["amount_minor"] // 100
        return (f"أهلاً بك، أنا مساعد {tenant['name']} الآلي. سعر {svc['name']} هو {price} شيكل، "
                f"ومتاح غداً الساعة 2 أو 4 بعد الظهر بتوقيت {tenant['timezone']}. هل أثبّت لك الساعة 2؟",
                {"quote_id": cur.lastrowid, "quote_version": ver, "total_minor": svc["amount_minor"]})
    # knowledge lookup (grounded, tenant-scoped)
    for src in conn.execute("SELECT * FROM kb_sources WHERE tenant_id=? AND status='published'", (tid,)):
        words = [w for w in re.split(r"\W+", src["title"]) if len(w) > 2]
        if any(w in text for w in words) or ("إلغاء" in text and "إلغاء" in src["content"]) or ("ساعات" in text and "ساعات" in src["title"]):
            return (src["content"] + f" (المصدر: {src['title']})", {"source": src["title"]})
    return ("لم أجد معلومة موثقة عن ذلك في مصادر الشركة، سأحوّل محادثتك لموظف بشري.", {"escalate": True})

AI_PROVIDER = get_provider(agent_reply)

# ---------- HTTP ----------
ROLES_WRITE = {"owner", "branch_manager", "staff", "knowledge_editor"}

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def security_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("X-Permitted-Cross-Domain-Policies", "none")
        if get_config().production:
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

    def send_json(self, code, obj):
        self._status = code
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.security_headers()
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def raw_body(self):
        if getattr(self, "_raw_body", None) is None:
            n = int(self.headers.get("Content-Length") or 0)
            self._raw_body = self.rfile.read(n) if n else b""
        return self._raw_body

    def body_json(self):
        try:
            value = json.loads(self.raw_body() or b"{}")
        except Exception:
            raise ValueError("invalid_json")
        if not isinstance(value, dict):
            raise ValueError("invalid_json_object")
        return value

    def auth(self, conn):
        header = self.headers.get("Authorization") or ""
        tok = header[7:].strip() if header.lower().startswith("bearer ") else ""
        self._session_digest = None
        if not tok:
            return None
        config = get_config()
        idle_cutoff = iso(now() - timedelta(minutes=config.session_idle_minutes))
        query = ("SELECT u.*, s.session_id AS _session_id, s.last_seen_at AS _last_seen_at, s.token AS _session_token "
                 "FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires_at>? "
                 "AND (s.last_seen_at IS NULL OR s.last_seen_at>?)")
        row = conn.execute(query, (session_digest(tok), iso(now()), idle_cutoff)).fetchone()
        if not row and not config.production:
            # Development-only compatibility for sessions issued before digest storage.
            row = conn.execute(query, (tok, iso(now()), idle_cutoff)).fetchone()
        if not row:
            return None
        self._session_digest = row["_session_token"]
        self._session_id = row["_session_id"]
        last_seen = row["_last_seen_at"]
        if not last_seen or parse_iso(last_seen) < now() - timedelta(seconds=60):
            conn.execute("UPDATE sessions SET last_seen_at=? WHERE token=?", (iso(now()), row["_session_token"]))
            conn.commit()
        return row

    def require(self, conn, roles=None):
        user = self.auth(conn)
        if not user:
            self.send_json(401, {"error": "unauthorized", "message_ar": "انتهت الجلسة، سجل الدخول مجدداً"})
            return None
        if roles and user["role"] not in roles:
            self.send_json(403, {"error": "forbidden", "message_ar": "لا صلاحية لك لهذا الإجراء"})
            return None
        return user

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def route(self, method):
        self._status = 500
        started = time.time()
        try:
            self._route(method)
        finally:
            metric_inc("requests")
            metric_inc("status_2xx" if self._status < 300 else
                       "status_4xx" if self._status < 500 else "status_5xx")
            # Path only: never log query strings, bodies, headers, tokens, or customer content.
            log_event(logging.INFO, "http_request", method=method,
                      path=urlparse(self.path).path, status=self._status,
                      duration_ms=round((time.time() - started) * 1000, 1))

    def _route(self, method):
        parsed = urlparse(self.path)
        path, qs = parsed.path, parse_qs(parsed.query)
        try:
            content_length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return self.send_json(400, {"error": "invalid_content_length"})
        if content_length < 0:
            return self.send_json(400, {"error": "invalid_content_length"})
        if self.headers.get("Transfer-Encoding"):
            return self.send_json(400, {"error": "transfer_encoding_unsupported"})
        if content_length > 1500000:
            return self.send_json(413, {"error": "too_large", "message_ar": "الطلب كبير جداً"})
        if method == "POST" and "webhook" not in path:
            origin = self.headers.get("Origin")
            host = self.headers.get("Host", "")
            if origin and urlparse(origin).netloc != host:
                return self.send_json(403, {"error": "cross_origin_forbidden"})
            if (self.headers.get("Sec-Fetch-Site") or "").lower() == "cross-site":
                return self.send_json(403, {"error": "cross_origin_forbidden"})
        group = "login" if path in ("/api/login", "/api/login/mfa", "/api/password-reset/request", "/api/password-reset/confirm") else "webhook" if "webhook" in path else "public" if path.startswith("/api/public") else "general"
        client_ip = self.client_address[0]
        if os.environ.get("AGENTRA_TRUST_PROXY", "").lower() in {"1", "true", "yes"}:
            forwarded = (self.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
            if re.fullmatch(r"[0-9a-fA-F:.]{3,45}", forwarded):
                client_ip = forwarded
        if rate_limited(client_ip, group):
            return self.send_json(429, {"error": "rate_limited", "message_ar": "طلبات كثيرة، انتظر قليلاً ثم أعد المحاولة"})
        try:
            with LOCK:
                conn = db()
                try:
                    self.dispatch(conn, method, path, qs)
                finally:
                    conn.close()
        except ValueError:
            self.send_json(422, {"error": "invalid_json", "message_ar": "بيانات JSON غير صالحة"})
        except Exception as e:  # never leak internals to clients or logs
            metric_inc("unhandled_errors")
            with METRICS_LOCK:
                METRICS["last_error_type"] = type(e).__name__
                METRICS["last_error_at"] = iso(now())
            log_event(logging.ERROR, "unhandled_error", method=method, path=path,
                      error_type=type(e).__name__, detail=redact(str(e)))
            send_alert("unhandled_error", f"{method} {path} {type(e).__name__}")
            self.send_json(500, {"error": "internal", "message_ar": "حدث خطأ داخلي", "detail": "redacted"})

    def dispatch(self, conn, method, path, qs):
        if path in ("/", "/index.html") and method == "GET":
            return self.static("index.html", "text/html; charset=utf-8")
        if path == "/health":
            config = get_config()
            return self.send_json(200, {"status": "ok", "service": "agentra-mvp",
                                        "environment": config.environment, "demo_mode": config.demo_mode})
        if path == "/ready" and method == "GET":
            config = get_config()
            checks = {}
            try:
                conn.execute("SELECT COUNT(*) FROM tenants").fetchone()
                conn.execute("SELECT COUNT(*) FROM users").fetchone()
                checks["database"] = "ok"
            except Exception as exc:
                checks["database"] = "error"
                log_event(logging.ERROR, "readiness_failed", error_type=type(exc).__name__)
                send_alert("readiness_failed", type(exc).__name__)
            ready = all(v == "ok" for v in checks.values())
            return self.send_json(200 if ready else 503, {
                "status": "ready" if ready else "not_ready", "service": "agentra-mvp",
                "environment": config.environment, "demo_mode": config.demo_mode,
                "checks": checks, "database_backend": config.database_backend,
                "password_reset_delivery": config.password_reset_delivery,
                "alert_webhook_configured": bool(config.alert_webhook_url),
                "uptime_seconds": round(time.time() - METRICS["started_at"], 1)})
        if path == "/api/metrics" and method == "GET":
            config = get_config()
            header = self.headers.get("Authorization") or ""
            supplied = header[7:].strip() if header.lower().startswith("bearer ") else ""
            via_token = bool(config.metrics_token) and hmac.compare_digest(supplied, config.metrics_token)
            if not via_token:
                user = self.require(conn, {"owner", "auditor"})
                if not user:
                    return
            with METRICS_LOCK:
                snapshot = dict(METRICS)
            snapshot["uptime_seconds"] = round(time.time() - snapshot.pop("started_at"), 1)
            try:
                snapshot["active_sessions"] = conn.execute(
                    "SELECT COUNT(*) c FROM sessions WHERE expires_at>?", (iso(now()),)).fetchone()["c"]
                snapshot["database"] = "ok"
            except Exception:
                snapshot["database"] = "error"
            snapshot.update({"environment": config.environment, "demo_mode": config.demo_mode,
                             "password_reset_delivery": config.password_reset_delivery,
                             "alert_webhook_configured": bool(config.alert_webhook_url),
                             "session_policy": {"ttl_hours": config.session_ttl_hours,
                                                "idle_minutes": config.session_idle_minutes,
                                                "max_per_user": config.session_max_per_user}})
            return self.send_json(200, snapshot)
        if path == "/api/password-reset/request" and method == "POST":
            b = self.body_json()
            email = str(b.get("email", "")).strip().lower()[:254]
            metric_inc("password_reset_requested")
            generic = {"ok": True, "message_ar": "إن وجد حساب بهذا البريد فسيصل رمز إعادة تعيين صالح مرة واحدة لفترة قصيرة"}
            user = conn.execute("SELECT * FROM users WHERE lower(email)=?", (email,)).fetchone() if email else None
            if not user:
                hash_pw(secrets.token_urlsafe(16), "0" * 32, PW_ITERATIONS)  # timing equalization
                return self.send_json(202, generic)
            config = get_config()
            token = secrets.token_urlsafe(32)
            expires = iso(now() + timedelta(minutes=config.password_reset_ttl_minutes))
            conn.execute("UPDATE password_reset_tokens SET used_at=? WHERE user_id=? AND used_at IS NULL",
                         (iso(now()), user["id"]))
            conn.execute("INSERT INTO password_reset_tokens(user_id,token_hash,expires_at,created_at) VALUES(?,?,?,?)",
                         (user["id"], session_digest("reset|" + token), expires, iso(now())))
            audit(conn, user["tenant_id"], "system", "auth.password_reset_requested", "user", user["id"])
            conn.commit()
            try:
                deliver_password_reset(user["email"], token, expires)
            except Exception as exc:
                conn.execute("UPDATE password_reset_tokens SET used_at=? WHERE token_hash=?",
                             (iso(now()), session_digest("reset|" + token)))
                conn.commit()
                metric_inc("password_reset_delivery_failed")
                log_event(logging.ERROR, "password_reset_delivery_failed",
                          error_type=type(exc).__name__, detail=redact(str(exc)))
                send_alert("password_reset_delivery_failed", type(exc).__name__)
            return self.send_json(202, generic)
        if path == "/api/password-reset/confirm" and method == "POST":
            b = self.body_json()
            token = str(b.get("token", ""))[:512]
            new_password = str(b.get("new_password", ""))[:1024]
            if not password_policy_ok(new_password):
                return self.send_json(422, {"error": "weak_password",
                                            "message_ar": "كلمة السر الجديدة 12+ حرفاً وبثلاث فئات على الأقل"})
            row = conn.execute("SELECT * FROM password_reset_tokens WHERE token_hash=?",
                               (session_digest("reset|" + token),)).fetchone() if token else None
            if not row or row["used_at"] or parse_iso(row["expires_at"]) <= now():
                return self.send_json(400, {"error": "invalid_or_expired_token",
                                            "message_ar": "رمز إعادة التعيين غير صالح أو منتهٍ، اطلب رمزاً جديداً"})
            cur = conn.execute("UPDATE password_reset_tokens SET used_at=? WHERE id=? AND used_at IS NULL",
                               (iso(now()), row["id"]))
            if cur.rowcount != 1:
                conn.rollback()
                return self.send_json(400, {"error": "invalid_or_expired_token",
                                            "message_ar": "رمز إعادة التعيين غير صالح أو منتهٍ، اطلب رمزاً جديداً"})
            user = conn.execute("SELECT * FROM users WHERE id=?", (row["user_id"],)).fetchone()
            salt, digest = hash_pw(new_password)
            conn.execute("UPDATE users SET salt=?, pw_hash=?, pw_iterations=? WHERE id=?",
                         (salt, digest, PW_ITERATIONS, user["id"]))
            conn.execute("UPDATE password_reset_tokens SET used_at=? WHERE user_id=? AND used_at IS NULL",
                         (iso(now()), user["id"]))
            conn.execute("DELETE FROM sessions WHERE user_id=?", (user["id"],))
            conn.execute("DELETE FROM mfa_challenges WHERE user_id=?", (user["id"],))
            audit(conn, user["tenant_id"], user["email"], "auth.password_reset_completed", "user", user["id"])
            conn.commit()
            metric_inc("password_reset_completed")
            return self.send_json(200, {"ok": True,
                                        "message_ar": "تم تعيين كلمة سر جديدة وأُلغيت كل الجلسات السابقة، سجل الدخول مجدداً"})
        if path == "/api/login/mfa" and method == "POST":
            b = self.body_json()
            challenge = str(b.get("challenge_token", ""))[:512]
            code = str(b.get("code", ""))[:64]
            row = conn.execute("SELECT * FROM mfa_challenges WHERE token_hash=?",
                               (session_digest("mfa|" + challenge),)).fetchone() if challenge else None
            if not row or row["used_at"] or parse_iso(row["expires_at"]) <= now() or row["attempts"] >= 5:
                return self.send_json(401, {"error": "invalid_mfa_challenge",
                                            "message_ar": "انتهت خطوة التحقق، سجل الدخول مجدداً"})
            user = conn.execute("SELECT * FROM users WHERE id=?", (row["user_id"],)).fetchone()
            if not user or not verify_second_factor(conn, user, code):
                conn.execute("UPDATE mfa_challenges SET attempts=attempts+1 WHERE id=?", (row["id"],))
                conn.commit()
                metric_inc("mfa_failure")
                record_login_failure((self.client_address[0], user["email"] if user else ""))
                return self.send_json(401, {"error": "invalid_mfa_code",
                                            "message_ar": "رمز التحقق غير صحيح"})
            conn.execute("UPDATE mfa_challenges SET used_at=? WHERE id=?", (iso(now()), row["id"]))
            tok = create_session(conn, user, "password+mfa", self.client_address[0],
                                 self.headers.get("User-Agent", ""))
            audit(conn, user["tenant_id"], user["email"], "auth.login_mfa", "user", user["id"])
            conn.commit()
            metric_inc("login_success")
            t = conn.execute("SELECT * FROM tenants WHERE id=?", (user["tenant_id"],)).fetchone()
            return self.send_json(200, {"token": tok,
                                        "user": {"name": user["name"], "role": user["role"], "email": user["email"]},
                                        "tenant": {"name": t["name"], "slug": t["slug"]}})
        if path == "/api/logout" and method == "POST":
            header = self.headers.get("Authorization") or ""
            tok = header[7:].strip() if header.lower().startswith("bearer ") else ""
            if tok:
                conn.execute("DELETE FROM sessions WHERE token=?", (session_digest(tok),))
                if not get_config().production:
                    conn.execute("DELETE FROM sessions WHERE token=?", (tok,))
                conn.commit()
            return self.send_json(200, {"ok": True})
        if path == "/api/login" and method == "POST":
            b = self.body_json()
            email = str(b.get("email", "")).strip().lower()[:254]
            password = str(b.get("password", ""))[:1024]
            failure_key = (self.client_address[0], email)
            if login_failure_limited(failure_key):
                return self.send_json(429, {"error": "login_rate_limited", "message_ar": "محاولات دخول كثيرة، انتظر ثم أعد المحاولة"})
            u = conn.execute("SELECT * FROM users WHERE lower(email)=?", (email,)).fetchone()
            if not u:
                hash_pw(password, "0" * 32, PW_ITERATIONS)  # timing equalization
                record_login_failure(failure_key)
                metric_inc("login_failure")
                return self.send_json(401, {"error": "invalid_credentials", "message_ar": "بيانات الدخول غير صحيحة"})
            iterations = u["pw_iterations"] if "pw_iterations" in u.keys() and u["pw_iterations"] else 60_000
            _, h = hash_pw(password, u["salt"], iterations)
            if not hmac.compare_digest(h, u["pw_hash"]):
                record_login_failure(failure_key)
                metric_inc("login_failure")
                return self.send_json(401, {"error": "invalid_credentials", "message_ar": "بيانات الدخول غير صحيحة"})
            clear_login_failures(failure_key)
            conn.execute("DELETE FROM sessions WHERE expires_at<=?", (iso(now()),))
            if iterations < PW_ITERATIONS:  # transparent upgrade, demo passwords unchanged
                salt, h = hash_pw(password)
                conn.execute("UPDATE users SET salt=?, pw_hash=?, pw_iterations=? WHERE id=?", (salt, h, PW_ITERATIONS, u["id"]))
            if u["mfa_enabled_at"] and u["mfa_secret_enc"]:
                challenge = secrets.token_urlsafe(32)
                conn.execute("DELETE FROM mfa_challenges WHERE user_id=? AND used_at IS NULL", (u["id"],))
                conn.execute("INSERT INTO mfa_challenges(user_id,token_hash,expires_at,created_at) VALUES(?,?,?,?)",
                             (u["id"], session_digest("mfa|" + challenge),
                              iso(now() + timedelta(minutes=5)), iso(now())))
                audit(conn, u["tenant_id"], u["email"], "auth.mfa_challenge_issued", "user", u["id"])
                conn.commit()
                return self.send_json(200, {"mfa_required": True, "challenge_token": challenge,
                                            "message_ar": "أدخل رمز تطبيق المصادقة أو رمز استرداد"})
            tok = create_session(conn, u, "password", self.client_address[0],
                                 self.headers.get("User-Agent", ""))
            audit(conn, u["tenant_id"], u["email"], "auth.login", "user", u["id"])
            conn.commit()
            metric_inc("login_success")
            t = conn.execute("SELECT * FROM tenants WHERE id=?", (u["tenant_id"],)).fetchone()
            return self.send_json(200, {"token": tok, "user": {"name": u["name"], "role": u["role"], "email": u["email"]},
                                        "tenant": {"name": t["name"], "slug": t["slug"]}})
        if path == "/api/public/chat" and method == "POST":
            return self.public_chat(conn)
        if path == "/api/public/accept" and method == "POST":
            return self.public_accept(conn)
        if path == "/api/whatsapp/webhook" and method == "GET":
            return self.whatsapp_verify(qs)
        if path == "/api/whatsapp/webhook" and method == "POST":
            if self.headers.get("X-Agentra-Simulator") == "1":
                if not get_config().simulators_enabled:
                    return self.send_json(404, {"error": "not_found"})
                return self.whatsapp_webhook(conn)
            return self.whatsapp_cloud_webhook(conn)
        if path == "/api/payments/webhook" and method == "POST":
            return self.payment_webhook(conn)
        if path == "/api/public/onboard" and method == "POST":
            if not get_config().public_onboard_enabled:
                return self.send_json(403, {"error": "public_onboard_disabled",
                                            "message_ar": "إنشاء الشركات العام غير مفعّل في هذه البيئة"})
            return self.public_onboard(conn)
        m = re.match(r"^/api/public/bookings/(\d+)/(reschedule|cancel)$", path)
        if m and method == "POST":
            return self.booking_change(conn, int(m.group(1)), m.group(2), public=True)

        # everything below requires auth + tenant scope from session
        user = self.require(conn)
        if not user:
            return
        tid = user["tenant_id"]
        b = self.body_json() if method == "POST" else {}

        def rows(sql, args=()):
            return [dict(r) for r in conn.execute(sql, args)]

        if path == "/api/me":
            t = conn.execute("SELECT * FROM tenants WHERE id=?", (tid,)).fetchone()
            return self.send_json(200, {"user": {"id": user["id"], "name": user["name"], "email": user["email"], "role": user["role"]}, "tenant": dict(t)})
        if path == "/api/security" and method == "GET":
            config = get_config()
            fresh = conn.execute("SELECT * FROM users WHERE id=?", (user["id"],)).fetchone()
            remaining = conn.execute(
                "SELECT COUNT(*) c FROM mfa_recovery_codes WHERE user_id=? AND used_at IS NULL",
                (user["id"],)).fetchone()["c"]
            return self.send_json(200, {
                "mfa_enabled": bool(fresh["mfa_enabled_at"]),
                "mfa_pending": bool(fresh["mfa_pending_secret_enc"]),
                "recovery_codes_remaining": remaining,
                "session_policy": {"ttl_hours": config.session_ttl_hours,
                                   "idle_minutes": config.session_idle_minutes,
                                   "max_per_user": config.session_max_per_user},
                "password_reset_delivery": config.password_reset_delivery})
        if path == "/api/security/mfa/setup" and method == "POST":
            fresh = conn.execute("SELECT * FROM users WHERE id=?", (user["id"],)).fetchone()
            ok, _ = verify_user_password(fresh, str(b.get("password", ""))[:1024])
            if not ok:
                return self.send_json(401, {"error": "invalid_credentials", "message_ar": "كلمة السر غير صحيحة"})
            if fresh["mfa_enabled_at"]:
                return self.send_json(409, {"error": "mfa_already_enabled", "message_ar": "التحقق الثنائي مفعّل أصلاً"})
            secret = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
            conn.execute("UPDATE users SET mfa_pending_secret_enc=? WHERE id=?",
                         (encrypt_secret(secret), user["id"]))
            audit(conn, tid, user["email"], "auth.mfa_setup_started", "user", user["id"])
            conn.commit()
            label = url_quote(f"Agentra:{user['email']}")
            return self.send_json(200, {
                "secret": secret,
                "otpauth_uri": f"otpauth://totp/{label}?secret={secret}&issuer=Agentra&digits=6&period=30",
                "message_ar": "امسح الرمز بتطبيق المصادقة ثم أكّد برمز من التطبيق؛ السر يعرض مرة واحدة"})
        if path == "/api/security/mfa/confirm" and method == "POST":
            fresh = conn.execute("SELECT * FROM users WHERE id=?", (user["id"],)).fetchone()
            if fresh["mfa_enabled_at"] or not fresh["mfa_pending_secret_enc"]:
                return self.send_json(409, {"error": "mfa_setup_not_pending", "message_ar": "لا إعداد تحقق ثنائي معلّق"})
            secret = decrypt_secret(fresh["mfa_pending_secret_enc"])
            if not secret or not verify_totp(conn, fresh, b.get("code", ""), secret_b32=secret):
                metric_inc("mfa_failure")
                return self.send_json(401, {"error": "invalid_mfa_code", "message_ar": "رمز التحقق غير صحيح"})
            conn.execute("UPDATE users SET mfa_secret_enc=mfa_pending_secret_enc, mfa_pending_secret_enc=NULL, mfa_enabled_at=? WHERE id=?",
                         (iso(now()), user["id"]))
            codes = issue_recovery_codes(conn, user["id"])
            audit(conn, tid, user["email"], "auth.mfa_enabled", "user", user["id"])
            conn.commit()
            return self.send_json(200, {"ok": True, "recovery_codes": codes,
                                        "message_ar": "فعّل التحقق الثنائي. احفظ رموز الاسترداد الآن؛ تعرض مرة واحدة وكل رمز لمرة واحدة"})
        if path == "/api/security/mfa/disable" and method == "POST":
            fresh = conn.execute("SELECT * FROM users WHERE id=?", (user["id"],)).fetchone()
            ok, _ = verify_user_password(fresh, str(b.get("password", ""))[:1024])
            if not ok or not fresh["mfa_enabled_at"] or not verify_second_factor(conn, fresh, b.get("code", "")):
                metric_inc("mfa_failure")
                return self.send_json(401, {"error": "invalid_credentials_or_code",
                                            "message_ar": "كلمة السر أو رمز التحقق غير صحيح"})
            conn.execute("UPDATE users SET mfa_secret_enc=NULL, mfa_pending_secret_enc=NULL, mfa_enabled_at=NULL, mfa_last_counter=-1 WHERE id=?",
                         (user["id"],))
            conn.execute("DELETE FROM mfa_recovery_codes WHERE user_id=?", (user["id"],))
            conn.execute("DELETE FROM sessions WHERE user_id=? AND token!=?",
                         (user["id"], getattr(self, "_session_digest", "")))
            audit(conn, tid, user["email"], "auth.mfa_disabled", "user", user["id"])
            conn.commit()
            return self.send_json(200, {"ok": True, "message_ar": "عطّل التحقق الثنائي وأُلغيت الجلسات الأخرى"})
        if path == "/api/security/mfa/recovery-codes" and method == "POST":
            fresh = conn.execute("SELECT * FROM users WHERE id=?", (user["id"],)).fetchone()
            ok, _ = verify_user_password(fresh, str(b.get("password", ""))[:1024])
            if not ok or not fresh["mfa_enabled_at"] or not verify_second_factor(conn, fresh, b.get("code", "")):
                metric_inc("mfa_failure")
                return self.send_json(401, {"error": "invalid_credentials_or_code",
                                            "message_ar": "كلمة السر أو رمز التحقق غير صحيح"})
            codes = issue_recovery_codes(conn, user["id"])
            audit(conn, tid, user["email"], "auth.mfa_recovery_codes_regenerated", "user", user["id"])
            conn.commit()
            return self.send_json(200, {"ok": True, "recovery_codes": codes,
                                        "message_ar": "رموز استرداد جديدة؛ القديمة أُلغيت وتعرض هذه مرة واحدة"})
        if path == "/api/security/password" and method == "POST":
            fresh = conn.execute("SELECT * FROM users WHERE id=?", (user["id"],)).fetchone()
            ok, _ = verify_user_password(fresh, str(b.get("current_password", ""))[:1024])
            new_password = str(b.get("new_password", ""))[:1024]
            if not ok:
                return self.send_json(401, {"error": "invalid_credentials", "message_ar": "كلمة السر الحالية غير صحيحة"})
            if not password_policy_ok(new_password):
                return self.send_json(422, {"error": "weak_password",
                                            "message_ar": "كلمة السر الجديدة 12+ حرفاً وبثلاث فئات على الأقل"})
            salt, digest = hash_pw(new_password)
            conn.execute("UPDATE users SET salt=?, pw_hash=?, pw_iterations=? WHERE id=?",
                         (salt, digest, PW_ITERATIONS, user["id"]))
            conn.execute("DELETE FROM sessions WHERE user_id=? AND token!=?",
                         (user["id"], getattr(self, "_session_digest", "")))
            audit(conn, tid, user["email"], "auth.password_changed", "user", user["id"])
            conn.commit()
            return self.send_json(200, {"ok": True, "message_ar": "غيّرت كلمة السر وأُلغيت الجلسات الأخرى"})
        if path == "/api/security/sessions" and method == "GET":
            config = get_config()
            idle_cutoff = iso(now() - timedelta(minutes=config.session_idle_minutes))
            out = []
            for row in conn.execute(
                    "SELECT session_id,created_at,last_seen_at,expires_at,auth_method FROM sessions "
                    "WHERE user_id=? AND expires_at>? AND (last_seen_at IS NULL OR last_seen_at>?) ORDER BY created_at",
                    (user["id"], iso(now()), idle_cutoff)):
                item = dict(row)
                item["current"] = item["session_id"] == getattr(self, "_session_id", None)
                out.append(item)
            return self.send_json(200, {"sessions": out,
                                        "policy": {"ttl_hours": config.session_ttl_hours,
                                                   "idle_minutes": config.session_idle_minutes,
                                                   "max_per_user": config.session_max_per_user}})
        if path == "/api/security/sessions/revoke" and method == "POST":
            if b.get("others"):
                cur = conn.execute("DELETE FROM sessions WHERE user_id=? AND token!=?",
                                   (user["id"], getattr(self, "_session_digest", "")))
            else:
                cur = conn.execute("DELETE FROM sessions WHERE user_id=? AND session_id=?",
                                   (user["id"], str(b.get("session_id", ""))[:128]))
            audit(conn, tid, user["email"], "auth.session_revoked", "user", user["id"], f"count={cur.rowcount}")
            conn.commit()
            return self.send_json(200, {"ok": True, "revoked": cur.rowcount})
        if path == "/api/dashboard":
            def one(sql):
                return conn.execute(sql, (tid,)).fetchone()["c"]
            qualified = one("SELECT COUNT(*) c FROM opportunities WHERE tenant_id=? AND stage='qualified'")
            confirmed = one("SELECT COUNT(*) c FROM bookings WHERE tenant_id=? AND status='confirmed'")
            completed = one("SELECT COUNT(*) c FROM bookings WHERE tenant_id=? AND status='completed'")
            pending = one("SELECT COUNT(*) c FROM approvals WHERE tenant_id=? AND status='pending'")
            open_conv = one("SELECT COUNT(*) c FROM conversations WHERE tenant_id=? AND status='open'")
            follow = one("SELECT COUNT(*) c FROM followups WHERE tenant_id=? AND status='open'")
            return self.send_json(200, {
                "qualified_requests": qualified, "confirmed_bookings": confirmed,
                "completed_visits": completed, "pending_approvals": pending,
                "open_conversations": open_conv, "open_followups": follow,
                "business_success_per_100": round(completed * 100 / qualified, 1) if qualified else 0,
                "definitions_ar": "طلب مؤهل: فرصة مكتملة البيانات. حجز مؤكد: أكده الخادم. نجاح الأعمال: زيارات مكتملة لكل 100 طلب مؤهل."})
        if path == "/api/conversations":
            return self.send_json(200, rows(
                "SELECT c.*, cu.name customer_name, (SELECT body FROM messages m WHERE m.conversation_id=c.id ORDER BY m.id DESC LIMIT 1) last_message "
                "FROM conversations c JOIN customers cu ON cu.id=c.customer_id WHERE c.tenant_id=? ORDER BY c.id DESC", (tid,)))
        m = re.match(r"^/api/conversations/(\d+)(/takeover|/reply)?$", path)
        if m:
            cid = int(m.group(1))
            conv = conn.execute("SELECT * FROM conversations WHERE id=? AND tenant_id=?", (cid, tid)).fetchone()
            if not conv:
                return self.send_json(404, {"error": "not_found", "message_ar": "المحادثة غير موجودة"})
            if m.group(2) == "/takeover" and method == "POST":
                if not self.require(conn, ROLES_WRITE - {"knowledge_editor"}):
                    return
                conn.execute("UPDATE conversations SET owner_type='human', owner_id=? WHERE id=?", (user["id"], cid))
                audit(conn, tid, user["email"], "conversation.takeover", "conversation", cid)
                conn.commit()
                return self.send_json(200, {"ok": True, "owner_type": "human", "note_ar": "توقفت المسودات الآلية حتى تسليم المحادثة صراحة"})
            if m.group(2) == "/reply" and method == "POST":
                if not self.require(conn, ROLES_WRITE - {"knowledge_editor"}):
                    return
                conn.execute("INSERT INTO messages(tenant_id,conversation_id,sender,body,created_at) VALUES(?,?, 'staff',?,?)",
                             (tid, cid, b.get("body", ""), iso(now())))
                conn.commit()
                return self.send_json(200, {"ok": True})
            return self.send_json(200, {"conversation": dict(conv),
                                        "messages": rows("SELECT * FROM messages WHERE conversation_id=? AND tenant_id=? ORDER BY id", (cid, tid))})
        if path == "/api/approvals" and method == "GET":
            return self.send_json(200, rows(
                "SELECT a.*, q.total_minor, q.currency, q.start_at, cu.name customer_name FROM approvals a "
                "JOIN quotes q ON q.id=a.quote_id JOIN customers cu ON cu.id=q.customer_id WHERE a.tenant_id=? ORDER BY a.id DESC", (tid,)))
        m = re.match(r"^/api/approvals/(\d+)/decision$", path)
        if m and method == "POST":
            if not self.require(conn, {"owner", "branch_manager"}):
                return
            aid = int(m.group(1))
            ap = conn.execute("SELECT * FROM approvals WHERE id=? AND tenant_id=?", (aid, tid)).fetchone()
            if not ap:
                return self.send_json(404, {"error": "not_found", "message_ar": "طلب الموافقة غير موجود"})
            if ap["status"] != "pending":
                return self.send_json(409, {"error": "already_decided", "message_ar": "سبق اتخاذ قرار في هذا الطلب"})
            if parse_iso(ap["expires_at"]) < now():
                conn.execute("UPDATE approvals SET status='expired' WHERE id=?", (aid,))
                conn.commit()
                return self.send_json(410, {"error": "approval_expired", "message_ar": "انتهت مهلة الموافقة، يلزم عرض جديد"})
            quote = conn.execute("SELECT * FROM quotes WHERE id=? AND tenant_id=?", (ap["quote_id"], tid)).fetchone()
            if quote["version"] != ap["quote_version"]:
                return self.send_json(409, {"error": "version_mismatch", "message_ar": "تغيرت نسخة العرض، الموافقة القديمة لا تسري"})
            decision = b.get("decision")
            if decision == "approve":
                new_ver = quote["version"] + 1
                cur = conn.execute(
                    "INSERT INTO quotes(tenant_id,conversation_id,customer_id,service_id,resource_id,version,total_minor,currency,start_at,duration_min,status,expires_at,created_at)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (tid, quote["conversation_id"], quote["customer_id"], quote["service_id"], quote["resource_id"], new_ver,
                     ap["requested_total_minor"], quote["currency"], quote["start_at"], quote["duration_min"],
                     "approved_price", iso(now() + timedelta(hours=2)), iso(now())))
                conn.execute("UPDATE approvals SET status='approved', decided_by=? WHERE id=?", (user["id"], aid))
                audit(conn, tid, user["email"], "approval.approved", "approval", aid, f"new quote v{new_ver}")
                conn.execute("INSERT INTO messages(tenant_id,conversation_id,sender,body,created_at) VALUES(?,?, 'agent',?,?)",
                             (tid, quote["conversation_id"],
                              f"اعتمد المدير السعر {ap['requested_total_minor']//100} شيكل. الموعد لم يثبت بعد؛ أكّدي الحجز صراحة لتثبيته.", iso(now())))
                conn.commit()
                return self.send_json(200, {"ok": True, "quote_id": cur.lastrowid, "quote_version": new_ver,
                                            "total_minor": ap["requested_total_minor"]})
            conn.execute("UPDATE approvals SET status='rejected', decided_by=?, reason=? WHERE id=?", (user["id"], b.get("reason", ""), aid))
            conn.execute("UPDATE quotes SET status='presented' WHERE id=?", (quote["id"],))
            audit(conn, tid, user["email"], "approval.rejected", "approval", aid, b.get("reason", ""))
            conn.commit()
            return self.send_json(200, {"ok": True, "status": "rejected"})
        if path == "/api/bookings":
            out = rows("SELECT bk.*, cu.name customer_name, r.name resource_name FROM bookings bk "
                       "JOIN customers cu ON cu.id=bk.customer_id JOIN resources r ON r.id=bk.resource_id WHERE bk.tenant_id=? ORDER BY bk.start_at", (tid,))
            for r in out:
                r.pop("booking_token", None)
            return self.send_json(200, out)
        if path == "/api/customers":
            if method == "POST":
                if not self.require(conn, ROLES_WRITE - {"knowledge_editor"}):
                    return
                cur = conn.execute("INSERT INTO customers(tenant_id,name,phone,consent) VALUES(?,?,?,?)",
                                   (tid, b.get("name", ""), b.get("phone", ""), 1 if b.get("consent") else 0))
                conn.commit()
                return self.send_json(201, {"id": cur.lastrowid})
            return self.send_json(200, rows("SELECT * FROM customers WHERE tenant_id=? ORDER BY id DESC", (tid,)))
        if path == "/api/opportunities":
            return self.send_json(200, rows("SELECT o.*, cu.name customer_name FROM opportunities o JOIN customers cu ON cu.id=o.customer_id WHERE o.tenant_id=? ORDER BY o.id DESC", (tid,)))
        if path == "/api/tickets":
            if method == "POST":
                if not self.require(conn, ROLES_WRITE - {"knowledge_editor"}):
                    return
                cur = conn.execute("INSERT INTO tickets(tenant_id,customer_id,subject,priority,owner_id,created_at) VALUES(?,?,?,?,?,?)",
                                   (tid, b.get("customer_id"), b.get("subject", ""), b.get("priority", "normal"), user["id"], iso(now())))
                audit(conn, tid, user["email"], "ticket.created", "ticket", cur.lastrowid)
                conn.commit()
                return self.send_json(201, {"id": cur.lastrowid})
            return self.send_json(200, rows("SELECT t.*, cu.name customer_name FROM tickets t LEFT JOIN customers cu ON cu.id=t.customer_id WHERE t.tenant_id=? ORDER BY t.id DESC", (tid,)))
        if path == "/api/followups":
            if method == "POST":
                if not self.require(conn, ROLES_WRITE - {"knowledge_editor"}):
                    return
                cur = conn.execute("INSERT INTO followups(tenant_id,customer_id,title,due_at,owner_id) VALUES(?,?,?,?,?)",
                                   (tid, b.get("customer_id"), b.get("title", ""), b.get("due_at", iso(now() + timedelta(days=1))), user["id"]))
                conn.commit()
                return self.send_json(201, {"id": cur.lastrowid})
            return self.send_json(200, rows("SELECT f.*, cu.name customer_name FROM followups f LEFT JOIN customers cu ON cu.id=f.customer_id WHERE f.tenant_id=? ORDER BY f.due_at", (tid,)))
        if path == "/api/services":
            if method == "POST":
                if not self.require(conn, {"owner", "branch_manager"}):
                    return
                br = conn.execute("SELECT id FROM branches WHERE tenant_id=? LIMIT 1", (tid,)).fetchone()
                cur = conn.execute("INSERT INTO services(tenant_id,branch_id,name,name_en,duration_min,buffer_min) VALUES(?,?,?,?,?,?)",
                                   (tid, br["id"], b.get("name", ""), b.get("name_en", ""), int(b.get("duration_min", 60)), int(b.get("buffer_min", 0))))
                conn.execute("INSERT INTO prices(tenant_id,service_id,amount_minor,currency,valid_from) VALUES(?,?,?,?,?)",
                             (tid, cur.lastrowid, amount_minor, currency, iso(now())))
                audit(conn, tid, user["email"], "service.created", "service", cur.lastrowid)
                conn.commit()
                return self.send_json(201, {"id": cur.lastrowid})
            return self.send_json(200, rows(
                "SELECT s.*, p.amount_minor, p.currency FROM services s LEFT JOIN prices p ON p.service_id=s.id AND p.valid_to IS NULL WHERE s.tenant_id=?", (tid,)))
        if path == "/api/agents":
            return self.send_json(200, rows("SELECT * FROM agents WHERE tenant_id=?", (tid,)))
        if path == "/api/agents/simulate" and method == "POST":
            # simulator: run rules on a throwaway conversation copy, no real send
            tenant = conn.execute("SELECT * FROM tenants WHERE id=?", (tid,)).fetchone()
            cur = conn.execute("INSERT INTO customers(tenant_id,name) VALUES(?,'محاكاة')", (tid,))
            cust = cur.lastrowid
            cur = conn.execute("INSERT INTO conversations(tenant_id,customer_id,status,created_at) VALUES(?,?,'simulator',?)", (tid, cust, iso(now())))
            conv = cur.lastrowid
            reply, meta = AI_PROVIDER.reply(conn, tenant, conv, cust, b.get("message", ""))
            conn.rollback()  # simulator writes nothing real
            return self.send_json(200, {"reply": reply, "meta": meta, "note_ar": "محاكاة فقط، لم يرسل شيء ولم يحفظ إجراء حقيقي"})
        if path == "/api/kb":
            if method == "POST":
                if not self.require(conn, {"owner", "branch_manager", "knowledge_editor"}):
                    return
                cur = conn.execute("INSERT INTO kb_sources(tenant_id,title,content,scope,status) VALUES(?,?,?,?,?)",
                                   (tid, b.get("title", ""), b.get("content", ""), b.get("scope", "branch"), b.get("status", "draft")))
                audit(conn, tid, user["email"], "kb.created", "kb_source", cur.lastrowid)
                conn.commit()
                return self.send_json(201, {"id": cur.lastrowid})
            return self.send_json(200, rows("SELECT * FROM kb_sources WHERE tenant_id=? ORDER BY id DESC", (tid,)))
        if path == "/api/audit":
            if not self.require(conn, {"owner", "branch_manager", "auditor"}):
                return
            return self.send_json(200, rows("SELECT * FROM audit_log WHERE tenant_id=? ORDER BY id DESC LIMIT 200", (tid,)))
        if path == "/api/reports":
            return self.send_json(200, {
                "by_stage": rows("SELECT stage, COUNT(*) c FROM opportunities WHERE tenant_id=? GROUP BY stage", (tid,)),
                "bookings_by_status": rows("SELECT status, COUNT(*) c, COALESCE(SUM(amount_minor),0) total_minor FROM bookings WHERE tenant_id=? GROUP BY status", (tid,)),
                "approvals_by_status": rows("SELECT status, COUNT(*) c FROM approvals WHERE tenant_id=? GROUP BY status", (tid,))})
        if path == "/api/settings":
            if method == "POST":
                if not self.require(conn, {"owner"}):
                    return
                conn.execute("UPDATE tenants SET name=?, timezone=? WHERE id=?", (b.get("name"), b.get("timezone", "Asia/Gaza"), tid))
                audit(conn, tid, user["email"], "settings.updated", "tenant", tid)
                conn.commit()
                return self.send_json(200, {"ok": True})
            return self.send_json(200, {
                "tenant": dict(conn.execute("SELECT * FROM tenants WHERE id=?", (tid,)).fetchone()),
                "branches": rows("SELECT * FROM branches WHERE tenant_id=?", (tid,)),
                "resources": rows("SELECT * FROM resources WHERE tenant_id=?", (tid,)),
                "team": rows("SELECT id,name,email,role FROM users WHERE tenant_id=?", (tid,))})
        if path == "/api/ai/status":
            st = AI_PROVIDER.status()
            if getattr(AI_PROVIDER, "fallback_warning", None):
                st["fallback_warning"] = AI_PROVIDER.fallback_warning
            return self.send_json(200, st)
        if path.startswith("/api/whatsapp/") and not (get_config().simulators_enabled or WhatsAppCloudAdapter().configured):
            return self.send_json(404, {"error": "not_found"})
        if path == "/api/whatsapp/events" and method == "GET":
            return self.send_json(200, rows("SELECT * FROM wa_events WHERE tenant_id=? ORDER BY id DESC LIMIT 200", (tid,)))
        if path == "/api/whatsapp/send" and method == "POST":
            if not self.require(conn, ROLES_WRITE - {"knowledge_editor"}):
                return
            wa_id = str(b.get("wa_id", "")).strip()
            contact = conn.execute("SELECT * FROM wa_contacts WHERE tenant_id=? AND wa_id=?", (tid, wa_id)).fetchone()
            if not contact or not contact["consent"]:
                return self.send_json(409, {"error": "consent_required", "message_ar": "لا إذن مراسلة لهذا الرقم"})
            last = parse_iso(contact["last_inbound_at"]) if contact["last_inbound_at"] else None
            if not last or now() - last > timedelta(hours=24):
                return self.send_json(409, {"error": "window_closed", "message_ar": "انتهت نافذة 24 ساعة، يلزم قالب معتمد"})
            adapter = WhatsAppCloudAdapter()
            if adapter.configured and not b.get("simulate"):
                status, provider_id = adapter.send_text(wa_id, str(b.get("body", "")))
                eid = provider_id or ("wa-out-" + secrets.token_hex(8))
            else:
                status = "pending_verification" if b.get("simulate_unknown") else "simulated_sent"
                eid = "sim-out-" + secrets.token_hex(6)
            cur = conn.execute("INSERT INTO wa_events(tenant_id,provider_event_id,direction,wa_id,body,status,created_at) VALUES(?,?,'outbound',?,?,?,?)",
                               (tid, eid, wa_id, redact(b.get("body", "")), status, iso(now())))
            audit(conn, tid, user["email"], "whatsapp.send", "wa_event", cur.lastrowid, status)
            conn.commit()
            return self.send_json(201, {"id": cur.lastrowid, "provider_event_id": eid, "status": status,
                                        "note_ar": "أرسل عبر WhatsApp Cloud API" if status == "sent" else "قيد التحقق: لا تعيد الإرسال قبل التحقق" if status == "pending_verification" else "محاكاة اختبارية فقط، لم يرسل شيء خارجياً"})
        m = re.match(r"^/api/whatsapp/events/(\d+)/verify$", path)
        if m and method == "POST":
            if not self.require(conn, ROLES_WRITE - {"knowledge_editor"}):
                return
            ev = conn.execute("SELECT * FROM wa_events WHERE id=? AND tenant_id=?", (int(m.group(1)), tid)).fetchone()
            if not ev:
                return self.send_json(404, {"error": "not_found"})
            if ev["status"] != "pending_verification":
                return self.send_json(409, {"error": "not_pending", "message_ar": "الحدث ليس قيد التحقق"})
            new_status = "simulated_sent" if b.get("outcome", "sent") == "sent" else "simulated_failed"
            conn.execute("UPDATE wa_events SET status=? WHERE id=?", (new_status, ev["id"]))
            audit(conn, tid, user["email"], "whatsapp.verified", "wa_event", ev["id"], new_status)
            conn.commit()
            return self.send_json(200, {"id": ev["id"], "status": new_status})
        # ---------- F16 booking change (authenticated staff path) ----------
        m = re.match(r"^/api/bookings/(\d+)/(reschedule|cancel)$", path)
        if m and method == "POST":
            if not self.require(conn, ROLES_WRITE - {"knowledge_editor"}):
                return
            return self.booking_change(conn, int(m.group(1)), m.group(2), public=False, user=user, body=b)
        if path == "/api/calendar" and method == "GET":
            start_q = (qs.get("from") or [iso(now() - timedelta(days=7))])[0]
            end_q = (qs.get("to") or [iso(now() + timedelta(days=14))])[0]
            try:
                parse_iso(start_q); parse_iso(end_q)
            except Exception:
                return self.send_json(422, {"error": "invalid_range", "message_ar": "نطاق تاريخ غير صالح"})
            events = rows("SELECT bk.id,bk.start_at,bk.end_at,bk.status,bk.amount_minor,bk.currency,bk.version,"
                          "cu.name customer_name,r.name resource_name FROM bookings bk JOIN customers cu ON cu.id=bk.customer_id "
                          "JOIN resources r ON r.id=bk.resource_id WHERE bk.tenant_id=? AND bk.start_at>=? AND bk.start_at<? ORDER BY bk.start_at",
                          (tid, start_q, end_q))
            return self.send_json(200, {"from": start_q, "to": end_q, "events": events,
                                        "resources": rows("SELECT * FROM resources WHERE tenant_id=?", (tid,))})

        # ---------- F17 orders & internal draft invoices (no real payment) ----------
        if path == "/api/orders":
            if method == "POST":
                if not self.require(conn, ROLES_WRITE - {"knowledge_editor"}):
                    return
                customer = conn.execute("SELECT * FROM customers WHERE id=? AND tenant_id=?", (b.get("customer_id"), tid)).fetchone()
                if not customer:
                    return self.send_json(404, {"error": "customer_not_found", "message_ar": "العميل غير موجود"})
                booking = None
                if b.get("booking_id"):
                    booking = conn.execute("SELECT * FROM bookings WHERE id=? AND tenant_id=? AND customer_id=?",
                                           (b["booking_id"], tid, customer["id"])).fetchone()
                    if not booking:
                        return self.send_json(404, {"error": "booking_not_found", "message_ar": "الحجز غير موجود لهذا العميل"})
                items = b.get("items") or ([{"description": "خدمة حجز مؤكد", "qty": 1, "unit_minor": booking["amount_minor"]}] if booking else [])
                if not items or len(items) > 50:
                    return self.send_json(422, {"error": "items_required", "message_ar": "يلزم بند واحد على الأقل"})
                clean, subtotal = [], 0
                for it in items:
                    try:
                        qty, unit = int(it.get("qty", 1)), int(it.get("unit_minor", 0))
                    except Exception:
                        return self.send_json(422, {"error": "invalid_item", "message_ar": "بند غير صالح"})
                    desc = str(it.get("description", "")).strip()[:200]
                    if not desc or qty < 1 or qty > 1000 or unit < 0 or unit > 100_000_000:
                        return self.send_json(422, {"error": "invalid_item", "message_ar": "بند غير صالح"})
                    clean.append((desc, qty, unit, qty * unit)); subtotal += qty * unit
                try:
                    discount = int(b.get("discount_minor", 0) or 0)
                    tax_bps = int(b.get("tax_rate_bps", 0) or 0)
                except (TypeError, ValueError):
                    return self.send_json(422, {"error": "invalid_totals", "message_ar": "خصم أو ضريبة غير صالحة"})
                if discount < 0 or discount > subtotal or tax_bps < 0 or tax_bps > 3000:
                    return self.send_json(422, {"error": "invalid_totals", "message_ar": "خصم أو ضريبة خارج الحدود"})
                tax = round((subtotal - discount) * tax_bps / 10000)
                total = subtotal - discount + tax  # server-side totals; client totals ignored
                cur = conn.execute("INSERT INTO orders(tenant_id,customer_id,booking_id,status,subtotal_minor,discount_minor,tax_minor,total_minor,currency,created_at,updated_at)"
                                   " VALUES(?,?,?,'draft',?,?,?,?,?,?,?)",
                                   (tid, customer["id"], booking["id"] if booking else None, subtotal, discount, tax, total,
                                    b.get("currency", "ILS"), iso(now()), iso(now())))
                oid = cur.lastrowid
                for desc, qty, unit, line in clean:
                    conn.execute("INSERT INTO order_items(tenant_id,order_id,description,qty,unit_minor,line_total_minor) VALUES(?,?,?,?,?,?)",
                                 (tid, oid, desc, qty, unit, line))
                audit(conn, tid, user["email"], "order.draft_created", "order", oid, f"total={total}")
                conn.commit()
                return self.send_json(201, {"order": dict(conn.execute("SELECT * FROM orders WHERE id=?", (oid,)).fetchone()),
                                            "items": rows("SELECT * FROM order_items WHERE tenant_id=? AND order_id=?", (tid, oid)),
                                            "note_ar": "طلب مسودة داخلي، لا دفع حقيقي"})
            return self.send_json(200, rows("SELECT o.*,cu.name customer_name FROM orders o JOIN customers cu ON cu.id=o.customer_id WHERE o.tenant_id=? ORDER BY o.id DESC", (tid,)))
        m = re.match(r"^/api/orders/(\d+)(/review)?$", path)
        if m:
            oid = int(m.group(1))
            order = conn.execute("SELECT * FROM orders WHERE id=? AND tenant_id=?", (oid, tid)).fetchone()
            if not order:
                return self.send_json(404, {"error": "not_found", "message_ar": "الطلب غير موجود"})
            if m.group(2) == "/review" and method == "POST":
                if not self.require(conn, {"owner", "branch_manager"}):
                    return
                if order["status"] != "draft":
                    return self.send_json(409, {"error": "already_reviewed", "message_ar": "سبقت مراجعة الطلب"})
                if b.get("decision") == "approve":
                    conn.execute("UPDATE orders SET status='approved_internal',reviewed_by=?,review_reason=?,updated_at=? WHERE id=?",
                                 (user["id"], b.get("reason", ""), iso(now()), oid))
                    cur = conn.execute("INSERT INTO invoices(tenant_id,order_id,customer_id,number,status,subtotal_minor,discount_minor,tax_minor,total_minor,currency,payment_status,created_at,updated_at)"
                                       " VALUES(?,?,?,?,'draft_internal',?,?,?,?,?,'not_collected',?,?)",
                                       (tid, oid, order["customer_id"], f"INV-DRAFT-{oid}", order["subtotal_minor"], order["discount_minor"],
                                        order["tax_minor"], order["total_minor"], order["currency"], iso(now()), iso(now())))
                    audit(conn, tid, user["email"], "order.approved_internal", "order", oid, f"invoice={cur.lastrowid}")
                    conn.commit()
                    return self.send_json(200, {"order": dict(conn.execute("SELECT * FROM orders WHERE id=?", (oid,)).fetchone()),
                                                "invoice": dict(conn.execute("SELECT * FROM invoices WHERE id=?", (cur.lastrowid,)).fetchone()),
                                                "note_ar": "فاتورة مسودة داخلية، لم يتم تحصيل أي مبلغ"})
                conn.execute("UPDATE orders SET status='rejected_internal',reviewed_by=?,review_reason=?,updated_at=? WHERE id=?",
                             (user["id"], b.get("reason", ""), iso(now()), oid))
                audit(conn, tid, user["email"], "order.rejected_internal", "order", oid, b.get("reason", ""))
                conn.commit()
                return self.send_json(200, {"ok": True, "status": "rejected_internal"})
            return self.send_json(200, {"order": dict(order), "items": rows("SELECT * FROM order_items WHERE tenant_id=? AND order_id=?", (tid, oid))})
        if path == "/api/invoices" and method == "GET":
            return self.send_json(200, rows("SELECT i.*,cu.name customer_name FROM invoices i JOIN customers cu ON cu.id=i.customer_id WHERE i.tenant_id=? ORDER BY i.id DESC", (tid,)))
        m = re.match(r"^/api/invoices/(\d+)/review$", path)
        if m and method == "POST":
            if not self.require(conn, {"owner", "branch_manager"}):
                return
            inv = conn.execute("SELECT * FROM invoices WHERE id=? AND tenant_id=?", (int(m.group(1)), tid)).fetchone()
            if not inv:
                return self.send_json(404, {"error": "not_found", "message_ar": "الفاتورة غير موجودة"})
            if inv["status"] != "draft_internal":
                return self.send_json(409, {"error": "already_reviewed", "message_ar": "سبقت مراجعة الفاتورة"})
            status = "reviewed_internal" if b.get("decision") == "approve" else "rejected_internal"
            conn.execute("UPDATE invoices SET status=?,reviewed_by=?,updated_at=? WHERE id=?", (status, user["id"], iso(now()), inv["id"]))
            audit(conn, tid, user["email"], "invoice." + status, "invoice", inv["id"])
            conn.commit()
            return self.send_json(200, {"invoice": dict(conn.execute("SELECT * FROM invoices WHERE id=?", (inv["id"],)).fetchone()),
                                        "note_ar": "مراجعة داخلية فقط، لا دفع ولا تحصيل"})

        m = re.match(r"^/api/invoices/(\d+)/checkout$", path)
        if m and method == "POST":
            if not self.require(conn, {"owner", "branch_manager"}):
                return
            inv = conn.execute("SELECT * FROM invoices WHERE id=? AND tenant_id=?", (int(m.group(1)), tid)).fetchone()
            if not inv:
                return self.send_json(404, {"error": "not_found", "message_ar": "الفاتورة غير موجودة"})
            if inv["payment_status"] == "paid":
                return self.send_json(409, {"error": "already_paid", "message_ar": "الفاتورة مدفوعة"})
            adapter = PaymentAdapter()
            if not adapter.configured:
                return self.send_json(503, {"error": "payment_not_configured", "message_ar": "مزود الدفع غير مهيأ بمتغيرات البيئة"})
            idem = str(b.get("idempotency_key") or f"invoice-{inv['id']}-{secrets.token_hex(6)}")[:160]
            existing = conn.execute("SELECT * FROM payment_attempts WHERE tenant_id=? AND idempotency_key=?", (tid, idem)).fetchone()
            if existing:
                if existing["invoice_id"] != inv["id"]:
                    return self.send_json(409, {"error": "idempotency_key_reused", "message_ar": "مفتاح عدم التكرار مستخدم لفاتورة أخرى"})
                return self.send_json(200, {"attempt": dict(existing), "idempotent_replay": True})
            status, resp = adapter.create_checkout(inv, idem)
            cur = conn.execute("INSERT INTO payment_attempts(tenant_id,invoice_id,provider_checkout_id,checkout_url,idempotency_key,amount_minor,currency,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                               (tid, inv["id"], resp.get("id"), resp.get("url"), idem, inv["total_minor"], inv["currency"], status, iso(now()), iso(now())))
            audit(conn, tid, user["email"], "payment.checkout_created", "invoice", inv["id"], status)
            conn.commit()
            return self.send_json(201 if status == "checkout_created" else 202,
                                  {"attempt": dict(conn.execute("SELECT * FROM payment_attempts WHERE id=?", (cur.lastrowid,)).fetchone()),
                                   "checkout_url": resp.get("url"), "status": status})
        # ---------- F18 marketing draft campaigns (no real send) ----------
        def campaign_segment(segment):
            base = "SELECT * FROM customers WHERE tenant_id=?"
            if segment == "consent_customers":
                return rows(base + " AND consent=1", (tid,)), rows(base + " AND consent=0", (tid,))
            if segment == "booked_customers":
                return rows("SELECT DISTINCT cu.* FROM customers cu JOIN bookings bk ON bk.customer_id=cu.id "
                            "WHERE cu.tenant_id=? AND cu.consent=1 AND bk.status IN ('confirmed','completed')", (tid,)), \
                       rows(base + " AND consent=0", (tid,))
            if segment == "all_customers":
                # marketing still requires consent; non-consenting are excluded, never targeted
                return rows(base + " AND consent=1", (tid,)), rows(base + " AND consent=0", (tid,))
            return None, None
        if path == "/api/campaigns":
            if method == "POST":
                if not self.require(conn, ROLES_WRITE - {"knowledge_editor"}):
                    return
                segment = b.get("segment", "consent_customers")
                eligible, excluded = campaign_segment(segment)
                if eligible is None or not str(b.get("name", "")).strip() or not str(b.get("message", "")).strip():
                    return self.send_json(422, {"error": "invalid_campaign", "message_ar": "حملة ناقصة أو شريحة غير معروفة"})
                cur = conn.execute("INSERT INTO campaigns(tenant_id,name,segment,channel,message,status,eligible_count,excluded_count,created_at,updated_at)"
                                   " VALUES(?,?,?,?,?,'draft',?,?,?,?)",
                                   (tid, str(b["name"])[:160], segment, b.get("channel", "website"), str(b["message"])[:1000],
                                    len(eligible), len(excluded), iso(now()), iso(now())))
                audit(conn, tid, user["email"], "campaign.draft_created", "campaign", cur.lastrowid,
                      f"segment={segment} eligible={len(eligible)} excluded_no_consent={len(excluded)}")
                conn.commit()
                return self.send_json(201, {"campaign": dict(conn.execute("SELECT * FROM campaigns WHERE id=?", (cur.lastrowid,)).fetchone()),
                                            "note_ar": "مسودة فقط، لا إرسال حقيقي ومن لا إذن له مستبعد"})
            return self.send_json(200, rows("SELECT * FROM campaigns WHERE tenant_id=? ORDER BY id DESC", (tid,)))
        m = re.match(r"^/api/campaigns/(\d+)/(review|simulate-send)$", path)
        if m and method == "POST":
            cid = int(m.group(1))
            camp = conn.execute("SELECT * FROM campaigns WHERE id=? AND tenant_id=?", (cid, tid)).fetchone()
            if not camp:
                return self.send_json(404, {"error": "not_found", "message_ar": "الحملة غير موجودة"})
            if m.group(2) == "review":
                if not self.require(conn, {"owner", "branch_manager"}):
                    return
                if camp["status"] != "draft":
                    return self.send_json(409, {"error": "already_reviewed", "message_ar": "سبقت مراجعة الحملة"})
                status = "approved_draft" if b.get("decision") == "approve" else "rejected"
                conn.execute("UPDATE campaigns SET status=?,reviewed_by=?,review_reason=?,updated_at=? WHERE id=?",
                             (status, user["id"], b.get("reason", ""), iso(now()), cid))
                audit(conn, tid, user["email"], "campaign." + status, "campaign", cid, b.get("reason", ""))
                conn.commit()
                return self.send_json(200, {"campaign": dict(conn.execute("SELECT * FROM campaigns WHERE id=?", (cid,)).fetchone()),
                                            "note_ar": "موافقة على المسودة فقط، لا إرسال حقيقي"})
            if not self.require(conn, ROLES_WRITE - {"knowledge_editor"}):
                return
            if camp["status"] == "simulated":
                cnt = conn.execute("SELECT COUNT(*) c FROM campaign_recipients WHERE tenant_id=? AND campaign_id=?", (tid, cid)).fetchone()["c"]
                return self.send_json(200, {"campaign": dict(camp), "recipients": cnt, "idempotent_replay": True,
                                            "note_ar": "سبقت المحاكاة، لم يتكرر شيء ولم يرسل شيء"})
            if camp["status"] != "approved_draft":
                return self.send_json(409, {"error": "approval_required", "message_ar": "يلزم اعتماد بشري قبل محاكاة الإرسال"})
            eligible, excluded = campaign_segment(camp["segment"])  # recheck consent at send-simulation time
            for cust in eligible:
                conn.execute("INSERT OR IGNORE INTO campaign_recipients(tenant_id,campaign_id,customer_id,status,created_at) VALUES(?,?,?,'simulated_not_sent',?)",
                             (tid, cid, cust["id"], iso(now())))
            conn.execute("UPDATE campaigns SET status='simulated',eligible_count=?,excluded_count=?,simulated_at=?,updated_at=? WHERE id=?",
                         (len(eligible), len(excluded), iso(now()), iso(now()), cid))
            audit(conn, tid, user["email"], "campaign.simulated_not_sent", "campaign", cid,
                  f"eligible={len(eligible)} excluded_no_consent={len(excluded)}")
            conn.commit()
            return self.send_json(200, {"campaign": dict(conn.execute("SELECT * FROM campaigns WHERE id=?", (cid,)).fetchone()),
                                        "recipients": len(eligible), "excluded_no_consent": len(excluded),
                                        "note_ar": "محاكاة داخلية فقط، لم يرسل أي شيء خارجياً"})

        # ---------- F19 branches / resources / members ----------
        if path == "/api/branches":
            if method == "POST":
                if not self.require(conn, {"owner", "branch_manager"}):
                    return
                name = str(b.get("name", "")).strip()
                if not name:
                    return self.send_json(422, {"error": "name_required", "message_ar": "اسم الفرع مطلوب"})
                cur = conn.execute("INSERT INTO branches(tenant_id,name,timezone) VALUES(?,?,?)",
                                   (tid, name[:160], b.get("timezone", "Asia/Gaza")))
                audit(conn, tid, user["email"], "branch.created", "branch", cur.lastrowid, name)
                conn.commit()
                return self.send_json(201, {"branch": dict(conn.execute("SELECT * FROM branches WHERE id=?", (cur.lastrowid,)).fetchone())})
            return self.send_json(200, rows("SELECT * FROM branches WHERE tenant_id=? ORDER BY id", (tid,)))
        if path == "/api/resources":
            if method == "POST":
                if not self.require(conn, {"owner", "branch_manager"}):
                    return
                branch = conn.execute("SELECT * FROM branches WHERE id=? AND tenant_id=?", (b.get("branch_id"), tid)).fetchone()
                if not branch or not str(b.get("name", "")).strip():
                    return self.send_json(422, {"error": "invalid_resource", "message_ar": "فرع أو اسم مورد غير صالح"})
                cur = conn.execute("INSERT INTO resources(tenant_id,branch_id,name,kind) VALUES(?,?,?,?)",
                                   (tid, branch["id"], str(b["name"])[:160], b.get("kind", "resource")))
                audit(conn, tid, user["email"], "resource.created", "resource", cur.lastrowid)
                conn.commit()
                return self.send_json(201, {"resource": dict(conn.execute("SELECT * FROM resources WHERE id=?", (cur.lastrowid,)).fetchone())})
            return self.send_json(200, rows("SELECT * FROM resources WHERE tenant_id=? ORDER BY id", (tid,)))
        if path == "/api/members":
            if method == "POST":
                if not self.require(conn, {"owner"}):
                    return
                role = b.get("role", "staff")
                email = str(b.get("email", "")).strip().lower()
                if role not in {"owner", "branch_manager", "staff", "knowledge_editor", "auditor"} or "@" not in email or len(str(b.get("password", ""))) < 12:
                    return self.send_json(422, {"error": "invalid_member", "message_ar": "دور أو بريد أو كلمة سر غير صالحة (12+)"})
                if quota_status(conn, tid)["usage"]["seats"]["state"] == "exceeded":
                    return self.send_json(429, {"error": "quota_exceeded", "kind": "seats", "message_ar": "بلغت حصة المقاعد التجريبية"})
                if conn.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
                    return self.send_json(409, {"error": "email_taken", "message_ar": "البريد مستخدم"})
                salt, h = hash_pw(str(b["password"]))
                cur = conn.execute("INSERT INTO users(tenant_id,email,name,role,salt,pw_hash,pw_iterations) VALUES(?,?,?,?,?,?,?)",
                                   (tid, email, str(b.get("name", email))[:160], role, salt, h, PW_ITERATIONS))
                audit(conn, tid, user["email"], "member.created", "user", cur.lastrowid, role)
                conn.commit()
                return self.send_json(201, {"member": {"id": cur.lastrowid, "email": email, "role": role}})
            return self.send_json(200, rows("SELECT id,name,email,role FROM users WHERE tenant_id=? ORDER BY id", (tid,)))
        m = re.match(r"^/api/members/(\d+)/role$", path)
        if m and method == "POST":
            if not self.require(conn, {"owner"}):
                return
            member = conn.execute("SELECT * FROM users WHERE id=? AND tenant_id=?", (int(m.group(1)), tid)).fetchone()
            if not member:
                return self.send_json(404, {"error": "not_found", "message_ar": "العضو غير موجود"})
            role = b.get("role")
            if role not in {"owner", "branch_manager", "staff", "knowledge_editor", "auditor"}:
                return self.send_json(422, {"error": "invalid_role", "message_ar": "دور غير صالح"})
            if member["id"] == user["id"] and role != "owner":
                return self.send_json(409, {"error": "cannot_demote_self", "message_ar": "لا يمكنك خفض صلاحيتك بنفسك"})
            if member["role"] == "owner" and role != "owner":
                owners = conn.execute("SELECT COUNT(*) c FROM users WHERE tenant_id=? AND role='owner'", (tid,)).fetchone()["c"]
                if owners <= 1:
                    return self.send_json(409, {"error": "last_owner", "message_ar": "لا يمكن إزالة آخر مالك"})
            conn.execute("UPDATE users SET role=? WHERE id=?", (role, member["id"]))
            conn.execute("DELETE FROM sessions WHERE user_id=?", (member["id"],))
            audit(conn, tid, user["email"], "member.role_changed", "user", member["id"], role)
            conn.commit()
            return self.send_json(200, {"ok": True, "member_id": member["id"], "role": role})

        # ---------- F20 internal trial subscription & quotas ----------
        if path == "/api/subscription" and method == "GET":
            return self.send_json(200, quota_status(conn, tid))
        if path == "/api/subscription/plan" and method == "POST":
            if not self.require(conn, {"owner"}):
                return
            sub = ensure_subscription(conn, tid)
            limits = {**DEFAULT_LIMITS, **json.loads(sub["limits_json"] or "{}")}
            for kind, value in (b.get("limits") or {}).items():
                if kind in DEFAULT_LIMITS:
                    try:
                        v = int(value)
                    except Exception:
                        return self.send_json(422, {"error": "invalid_limit", "message_ar": "حد حصة غير صالح"})
                    if v < 0 or v > 1_000_000:
                        return self.send_json(422, {"error": "invalid_limit", "message_ar": "حد حصة خارج النطاق"})
                    limits[kind] = v
            conn.execute("UPDATE subscriptions SET plan=?,limits_json=?,updated_at=? WHERE tenant_id=?",
                         (str(b.get("plan", sub["plan"]))[:80], json.dumps(limits), iso(now()), tid))
            audit(conn, tid, user["email"], "subscription.plan_internal_updated", "subscription", sub["id"])
            conn.commit()
            return self.send_json(200, quota_status(conn, tid))
        if path == "/api/subscription/usage" and method == "POST":
            if not self.require(conn, ROLES_WRITE):
                return
            kind, ref = str(b.get("kind", "")), str(b.get("ref_key", "")).strip()
            try:
                amount = int(b.get("amount", 1) or 1)
            except (TypeError, ValueError):
                return self.send_json(422, {"error": "invalid_usage", "message_ar": "استهلاك غير صالح"})
            if kind not in DEFAULT_LIMITS or not ref or amount < 1 or amount > 10000:
                return self.send_json(422, {"error": "invalid_usage", "message_ar": "استهلاك غير صالح"})
            cur = conn.execute("INSERT OR IGNORE INTO usage_events(tenant_id,kind,ref_key,amount,created_at) VALUES(?,?,?,?,?)",
                               (tid, kind, ref[:200], amount, iso(now())))
            applied = cur.rowcount == 1  # quota applied exactly once per ref_key
            if applied:
                audit(conn, tid, user["email"], "subscription.usage_applied", "usage_event", cur.lastrowid, f"{kind} +{amount}")
            conn.commit()
            status = quota_status(conn, tid)
            return self.send_json(201 if applied else 200,
                                  {"applied": applied, "idempotent_replay": not applied, "kind": kind,
                                   "usage": status["usage"][kind], "alerts": status["alerts"],
                                   "note_ar": "حصة داخلية تجريبية، طبقت مرة واحدة فقط لكل مرجع"})

        # ---------- F21 reviewable internal recommendations ----------
        if path == "/api/recommendations" and method == "GET":
            return self.send_json(200, rows("SELECT * FROM recommendations WHERE tenant_id=? ORDER BY id DESC", (tid,)))
        if path == "/api/recommendations/generate" and method == "POST":
            if not self.require(conn, ROLES_WRITE - {"knowledge_editor"}):
                return
            def count(sql):
                return conn.execute(sql, (tid,)).fetchone()["c"]
            pending = count("SELECT COUNT(*) c FROM approvals WHERE tenant_id=? AND status='pending'")
            overdue = conn.execute("SELECT COUNT(*) c FROM followups WHERE tenant_id=? AND status='open' AND due_at<?", (tid, iso(now()))).fetchone()["c"]
            qualified = count("SELECT COUNT(*) c FROM opportunities WHERE tenant_id=? AND stage='qualified'")
            completed = count("SELECT COUNT(*) c FROM bookings WHERE tenant_id=? AND status='completed'")
            no_consent = count("SELECT COUNT(*) c FROM customers WHERE tenant_id=? AND consent=0")
            open_tickets = count("SELECT COUNT(*) c FROM tickets WHERE tenant_id=? AND status='open'")
            qs_ = quota_status(conn, tid)
            candidates = []
            if pending:
                candidates.append(("pending_approvals", "راجع الموافقات المعلقة", f"يوجد {pending} طلب موافقة بانتظار قرار بشري.", {"pending_approvals": pending}))
            if overdue:
                candidates.append(("overdue_followups", "عالج المتابعات المتأخرة", f"يوجد {overdue} متابعة تجاوزت موعدها.", {"overdue_followups": overdue}))
            if qualified >= 5 and completed == 0:
                candidates.append(("conversion_gap", "راجع تحويل الطلبات إلى زيارات", "طلبات مؤهلة بلا زيارات مكتملة مسجلة بعد.", {"qualified": qualified, "completed": completed}))
            if no_consent:
                candidates.append(("consent_gap", "لا تستهدف عملاء بلا إذن", f"يوجد {no_consent} عميل بلا إذن مراسلة وهم مستبعدون من الحملات.", {"no_consent": no_consent}))
            if open_tickets:
                candidates.append(("open_tickets", "راجع تذاكر الدعم المفتوحة", f"يوجد {open_tickets} تذكرة مفتوحة قد تكشف فجوة معرفة.", {"open_tickets": open_tickets}))
            for alert in qs_["alerts"]:
                candidates.append((f"quota_{alert['kind']}", "تنبيه حصة داخلية", alert["message_ar"], alert))
            if not candidates:
                candidates.append(("healthy_baseline", "لا إجراء عاجل", "لا مؤشرات خطر حالية في البيانات الداخلية.", {"qualified": qualified, "completed": completed}))
            created = 0
            for kind, title, detail, evidence in candidates:
                fp = hashlib.sha256(json.dumps([kind, evidence], sort_keys=True, ensure_ascii=False).encode()).hexdigest()
                cur = conn.execute("INSERT OR IGNORE INTO recommendations(tenant_id,kind,title,detail,evidence,fingerprint,status,created_at,updated_at)"
                                   " VALUES(?,?,?,?,?,?,'draft',?,?)",
                                   (tid, kind, title, detail, json.dumps(evidence, ensure_ascii=False), fp, iso(now()), iso(now())))
                created += cur.rowcount
            audit(conn, tid, user["email"], "recommendations.generated", "recommendation", 0, f"created={created}")
            conn.commit()
            return self.send_json(201, {"created": created,
                                        "recommendations": rows("SELECT * FROM recommendations WHERE tenant_id=? AND status='draft' ORDER BY id DESC", (tid,)),
                                        "note_ar": "توصيات داخلية مسودة للمراجعة البشرية، لا نشر ولا تنفيذ تلقائي"})
        m = re.match(r"^/api/recommendations/(\d+)/review$", path)
        if m and method == "POST":
            if not self.require(conn, {"owner", "branch_manager"}):
                return
            rec = conn.execute("SELECT * FROM recommendations WHERE id=? AND tenant_id=?", (int(m.group(1)), tid)).fetchone()
            if not rec:
                return self.send_json(404, {"error": "not_found", "message_ar": "التوصية غير موجودة"})
            if rec["status"] != "draft":
                return self.send_json(409, {"error": "already_reviewed", "message_ar": "سبقت مراجعة التوصية"})
            status = {"approve": "approved_internal", "reject": "rejected", "dismiss": "dismissed"}.get(b.get("decision"))
            if not status:
                return self.send_json(422, {"error": "invalid_decision", "message_ar": "قرار غير صالح"})
            conn.execute("UPDATE recommendations SET status=?,reviewed_by=?,review_reason=?,updated_at=? WHERE id=?",
                         (status, user["id"], b.get("reason", ""), iso(now()), rec["id"]))
            audit(conn, tid, user["email"], "recommendation." + status, "recommendation", rec["id"], b.get("reason", ""))
            conn.commit()
            return self.send_json(200, {"recommendation": dict(conn.execute("SELECT * FROM recommendations WHERE id=?", (rec["id"],)).fetchone()),
                                        "note_ar": "اعتماد داخلي فقط، لم ينشر أو ينفذ شيء تلقائياً"})

        # ---------- Knowledge text-file upload + simple tenant index ----------
        if path == "/api/kb/upload" and method == "POST":
            if not self.require(conn, {"owner", "branch_manager", "knowledge_editor"}):
                return
            filename = str(b.get("filename", "")).strip()
            base = os.path.basename(filename)
            ext = os.path.splitext(base)[1].lower()
            allowed = {".txt", ".md", ".pdf", ".docx"}
            if base != filename or ext not in allowed or ".." in filename:
                return self.send_json(422, {"error": "invalid_file_type", "message_ar": "يسمح بملفات .txt أو .md أو .pdf أو .docx فقط"})
            ctype = str(b.get("content_type", "")).lower()
            allowed_types = {".txt": {"text/plain"}, ".md": {"text/markdown", "text/x-markdown", "text/plain"},
                             ".pdf": {"application/pdf"},
                             ".docx": {"application/vnd.openxmlformats-officedocument.wordprocessingml.document"}}
            if ctype and ctype not in allowed_types[ext]:
                return self.send_json(422, {"error": "invalid_content_type", "message_ar": "نوع محتوى غير مسموح"})
            try:
                raw = base64.b64decode(b.get("content_base64", ""), validate=True) if b.get("content_base64") else str(b.get("content_text", "")).encode()
                limit = 1_000_000 if ext in {".pdf", ".docx"} else 32768
                if not raw or len(raw) > limit:
                    raise ValueError("size")
                if ext == ".pdf":
                    if not raw.startswith(b"%PDF"):
                        raise ValueError("magic")
                    content = extract_pdf(raw)
                elif ext == ".docx":
                    if not raw.startswith(b"PK\x03\x04"):
                        raise ValueError("magic")
                    content = extract_docx(raw)
                else:
                    content = raw.decode("utf-8")
            except Exception:
                return self.send_json(422, {"error": "invalid_file", "message_ar": "تعذر استخراج نص آمن من الملف أو تجاوز 1MB"})
            if not content.strip() or len(content) > 500_000 or "\x00" in content:
                return self.send_json(422, {"error": "no_extractable_text", "message_ar": "لا نص قابل للاستخراج؛ ملفات PDF المصورة تحتاج OCR غير متوفر"})
            digest = hashlib.sha256(raw).hexdigest()
            existing = conn.execute("SELECT * FROM kb_sources WHERE tenant_id=? AND content_hash=?", (tid, digest)).fetchone()
            if existing:
                return self.send_json(200, {"source": dict(existing), "duplicate": True, "note_ar": "نفس الملف موجود لهذه الشركة"})
            title = str(b.get("title") or os.path.splitext(base)[0])[:160]
            cur = conn.execute("INSERT INTO kb_sources(tenant_id,title,content,scope,status,source_filename,content_hash) VALUES(?,?,?,?, 'draft',?,?)",
                               (tid, title, content, b.get("scope", "branch"), base, digest))
            chunks = index_kb_source(conn, tid, cur.lastrowid, content)
            audit(conn, tid, user["email"], "kb.file_uploaded_draft", "kb_source", cur.lastrowid, f"{base} bytes={len(raw)} chunks={chunks}")
            conn.commit()
            return self.send_json(201, {"source": dict(conn.execute("SELECT * FROM kb_sources WHERE id=?", (cur.lastrowid,)).fetchone()),
                                        "chunks": chunks, "bytes": len(raw),
                                        "note_ar": "رفع كمسودة مفهرسة لهذه الشركة فقط، يلزم نشر بشري قبل استعمال الوكيل"})
        if path == "/api/kb/search" and method == "GET":
            q = (qs.get("q") or [""])[0].strip().lower()
            if not q:
                return self.send_json(422, {"error": "query_required", "message_ar": "أدخل كلمة بحث"})
            terms = [t for t in re.findall(r"[\w\u0600-\u06FF]{2,}", q)][:8]
            results = []
            for chunk in conn.execute("SELECT c.*,s.title,s.status FROM kb_chunks c JOIN kb_sources s ON s.id=c.source_id "
                                      "WHERE c.tenant_id=? AND s.status='published' ORDER BY c.id", (tid,)):
                lexical = sum(1 for t in terms if t in chunk["tokens"] or t in chunk["content"].lower())
                score = round(lexical + max(0.0, semantic_score(q, chunk["content"])), 4)
                if lexical or score >= 0.25:
                    results.append({"source_id": chunk["source_id"], "title": chunk["title"], "chunk_index": chunk["chunk_index"],
                                    "content": chunk["content"], "score": score})
            results.sort(key=lambda x: -x["score"])
            return self.send_json(200, {"query": q, "results": results[:10],
                                        "note_ar": "بحث هجين لفظي ودلالي محلي داخل مصادر شركتك المنشورة فقط؛ قابل للاستبدال بـpgvector"})
        m = re.match(r"^/api/kb/(\d+)/publish$", path)
        if m and method == "POST":
            if not self.require(conn, {"owner", "branch_manager"}):
                return
            src = conn.execute("SELECT * FROM kb_sources WHERE id=? AND tenant_id=?", (int(m.group(1)), tid)).fetchone()
            if not src:
                return self.send_json(404, {"error": "not_found", "message_ar": "المصدر غير موجود"})
            conn.execute("UPDATE kb_sources SET status='published',version=version+1 WHERE id=?", (src["id"],))
            chunks = index_kb_source(conn, tid, src["id"], src["content"] or "")
            audit(conn, tid, user["email"], "kb.published", "kb_source", src["id"], f"chunks={chunks}")
            conn.commit()
            return self.send_json(200, {"source": dict(conn.execute("SELECT * FROM kb_sources WHERE id=?", (src["id"],)).fetchone()), "chunks": chunks})
        return self.send_json(404, {"error": "not_found", "message_ar": "المسار غير موجود"})

    def booking_change(self, conn, booking_id, action, public=False, user=None, body=None):
        """F16: policy + ownership proof; old slot kept until new slot succeeds."""
        b = body if body is not None else self.body_json()
        if public:
            tenant = conn.execute("SELECT * FROM tenants WHERE slug=?", (b.get("tenant_slug", "madina"),)).fetchone()
            if not tenant:
                return self.send_json(404, {"error": "tenant_not_found", "message_ar": "الشركة غير موجودة"})
            tid = tenant["id"]
        else:
            tid = user["tenant_id"]
        bk = conn.execute("SELECT bk.*,cu.phone customer_phone FROM bookings bk JOIN customers cu ON cu.id=bk.customer_id "
                          "WHERE bk.id=? AND bk.tenant_id=?", (booking_id, tid)).fetchone()
        if not bk:
            return self.send_json(404, {"error": "not_found", "message_ar": "الحجز غير موجود"})
        if public:
            token = str(b.get("booking_token", ""))
            if not bk["booking_token"] or not hmac.compare_digest(token_hash(token), bk["booking_token"]):
                return self.send_json(403, {"error": "ownership_required", "message_ar": "رمز إثبات ملكية الحجز غير صحيح"})
            phone = re.sub(r"\D", "", str(b.get("phone", "")))
            stored = re.sub(r"\D", "", bk["customer_phone"] or "")
            if stored and phone and not (stored.endswith(phone) or phone.endswith(stored)):
                return self.send_json(403, {"error": "ownership_required", "message_ar": "رقم الهاتف لا يطابق الحجز"})
        if bk["status"] != "confirmed":
            return self.send_json(409, {"error": "not_changeable", "message_ar": "الحجز ليس مؤكداً قابلاً للتغيير"})
        start = parse_iso(bk["start_at"])
        if start - now() < timedelta(hours=2):
            return self.send_json(409, {"error": "policy_window_closed",
                                        "message_ar": "السياسة: التعديل أو الإلغاء قبل الموعد بساعتين على الأقل"})
        actor = "customer" if public else user["email"]
        if action == "cancel":
            conn.execute("BEGIN IMMEDIATE")
            try:
                fresh = conn.execute("SELECT status FROM bookings WHERE id=? AND tenant_id=?", (booking_id, tid)).fetchone()
                if fresh["status"] != "confirmed":
                    conn.rollback()
                    return self.send_json(409, {"error": "not_changeable", "message_ar": "تغيرت حالة الحجز"})
                conn.execute("UPDATE bookings SET status='cancelled',cancel_reason=?,version=version+1 WHERE id=?",
                             (str(b.get("reason", ""))[:300], booking_id))
                audit(conn, tid, actor, "booking.cancelled", "booking", booking_id, b.get("reason", ""))
                conn.commit()
            except Exception:
                conn.rollback(); raise
            out = dict(conn.execute("SELECT * FROM bookings WHERE id=?", (booking_id,)).fetchone())
            out.pop("booking_token", None)
            return self.send_json(200, {"booking": out, "message_ar": "ألغي الحجز وتحرر الموعد"})
        # reschedule: validate + conflict-check first; only then move (old kept on any failure)
        try:
            new_start = parse_iso(str(b.get("new_start_at", "")))
        except Exception:
            return self.send_json(422, {"error": "invalid_time", "message_ar": "وقت جديد غير صالح"})
        if new_start <= now() + timedelta(minutes=30):
            return self.send_json(422, {"error": "invalid_time", "message_ar": "اختر وقتاً مستقبلياً بعد 30 دقيقة على الأقل"})
        duration = parse_iso(bk["end_at"]) - start
        new_end = new_start + duration
        conn.execute("BEGIN IMMEDIATE")
        try:
            fresh = conn.execute("SELECT * FROM bookings WHERE id=? AND tenant_id=?", (booking_id, tid)).fetchone()
            if fresh["status"] != "confirmed" or fresh["start_at"] != bk["start_at"]:
                conn.rollback()
                return self.send_json(409, {"error": "booking_changed", "message_ar": "تغير الحجز، أعد التحقق — الموعد القديم كما هو"})
            clash = conn.execute("SELECT id FROM bookings WHERE tenant_id=? AND resource_id=? AND id!=? "
                                 "AND status IN ('confirmed','in_service') AND start_at<? AND end_at>?",
                                 (tid, bk["resource_id"], booking_id, iso(new_end), iso(new_start))).fetchone()
            if clash:
                conn.rollback()  # old booking untouched
                return self.send_json(409, {"error": "SLOT_CONFLICT",
                                            "message_ar": "الوقت الجديد ممتلئ، وبقي حجزك القديم كما هو دون فقدان",
                                            "alternatives": [iso(new_start + timedelta(hours=2))],
                                            "booking": {"id": booking_id, "start_at": bk["start_at"], "status": "confirmed"}})
            conn.execute("UPDATE bookings SET start_at=?,end_at=?,version=version+1,rescheduled_count=rescheduled_count+1 WHERE id=?",
                         (iso(new_start), iso(new_end), booking_id))
            conn.execute("INSERT INTO followups(tenant_id,customer_id,title,due_at) VALUES(?,?,?,?)",
                         (tid, bk["customer_id"], "تذكير داخلي بعد تعديل الموعد", iso(new_start - timedelta(hours=2))))
            audit(conn, tid, actor, "booking.rescheduled", "booking", booking_id, f"{bk['start_at']} -> {iso(new_start)}")
            conn.commit()
        except Exception:
            conn.rollback(); raise
        out = dict(conn.execute("SELECT * FROM bookings WHERE id=?", (booking_id,)).fetchone())
        out.pop("booking_token", None)
        return self.send_json(200, {"booking": out, "message_ar": "نقل الحجز بنجاح بعد تأكد توفر الوقت الجديد"})

    def public_onboard(self, conn):
        """F19 safe self-onboarding: new isolated tenant + owner + branch/resource/agent."""
        b = self.body_json()
        slug = str(b.get("slug", "")).strip().lower()
        email = str(b.get("email", "")).strip().lower()
        name = str(b.get("company_name", "")).strip()
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{2,39}", slug) or slug in {"admin", "api", "agentra"}:
            return self.send_json(422, {"error": "invalid_slug", "message_ar": "معرف شركة غير صالح"})
        if not name or "@" not in email or len(str(b.get("password", ""))) < 12:
            return self.send_json(422, {"error": "invalid_onboarding", "message_ar": "اسم وبريد وكلمة سر 12+ مطلوبة"})
        if conn.execute("SELECT 1 FROM tenants WHERE slug=?", (slug,)).fetchone():
            return self.send_json(409, {"error": "slug_taken", "message_ar": "معرف الشركة مستخدم"})
        if conn.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
            return self.send_json(409, {"error": "email_taken", "message_ar": "البريد مستخدم"})
        currency = str(b.get("currency", "ILS")).upper()
        timezone_name = str(b.get("timezone", "Asia/Gaza"))
        try:
            from zoneinfo import ZoneInfo; ZoneInfo(timezone_name)
            duration_min, buffer_min, amount_minor = int(b.get("duration_min", 60)), int(b.get("buffer_min", 0)), int(b.get("amount_minor", 0))
        except Exception:
            return self.send_json(422, {"error": "invalid_onboarding", "message_ar": "عملة أو منطقة زمنية أو أرقام غير صالحة"})
        if not re.fullmatch(r"[A-Z]{3}", currency) or not (5 <= duration_min <= 1440 and 0 <= buffer_min <= 240 and 0 <= amount_minor <= 100_000_000):
            return self.send_json(422, {"error": "invalid_onboarding", "message_ar": "عملة أو أرقام خارج الحدود"})
        cur = conn.execute("INSERT INTO tenants(slug,name,currency,timezone) VALUES(?,?,?,?)",
                           (slug, name[:160], currency, timezone_name))
        tid = cur.lastrowid
        salt, h = hash_pw(str(b["password"]))
        cur = conn.execute("INSERT INTO users(tenant_id,email,name,role,salt,pw_hash,pw_iterations) VALUES(?,?,?,'owner',?,?,?)",
                           (tid, email, str(b.get("owner_name", name))[:160], salt, h, PW_ITERATIONS))
        uid = cur.lastrowid
        cur = conn.execute("INSERT INTO branches(tenant_id,name,timezone) VALUES(?,?,?)",
                           (tid, str(b.get("branch_name", "الفرع الرئيسي"))[:160], timezone_name))
        bid = cur.lastrowid
        cur = conn.execute("INSERT INTO resources(tenant_id,branch_id,name,kind) VALUES(?,?,?,?)",
                           (tid, bid, str(b.get("resource_name", "RESOURCE-1"))[:160], "resource"))
        if b.get("service_name"):
            cur = conn.execute("INSERT INTO services(tenant_id,branch_id,name,name_en,duration_min,buffer_min) VALUES(?,?,?,?,?,?)",
                               (tid, bid, str(b["service_name"])[:160], str(b.get("service_name_en", ""))[:160],
                                duration_min, buffer_min))
            conn.execute("INSERT INTO prices(tenant_id,service_id,amount_minor,currency,valid_from) VALUES(?,?,?,?,?)",
                         (tid, cur.lastrowid, amount_minor, currency, iso(now())))
        conn.execute("INSERT INTO agents(tenant_id,name,role,language,tools,limits,escalation) VALUES(?,?,?,?,?,?,?)",
                     (tid, "وكيل المبيعات والحجوزات", "sales_booking", "ar",
                      json.dumps(["search_catalog", "check_availability", "create_quote", "request_approval"]),
                      "لا خصم ولا تأكيد حجز منفرداً", "شكوى، تعارض، معلومة مفقودة"))
        cur = conn.execute("INSERT INTO kb_sources(tenant_id,title,content,scope) VALUES(?,?,?,?)",
                           (tid, "سياسة الحجز والإلغاء", "يمكن تعديل أو إلغاء الحجز قبل الموعد بساعتين. الأسعار والمواعيد من الكتالوج المنظم فقط.", "branch"))
        index_kb_source(conn, tid, cur.lastrowid, "يمكن تعديل أو إلغاء الحجز قبل الموعد بساعتين. الأسعار والمواعيد من الكتالوج المنظم فقط.")
        ensure_subscription(conn, tid)
        owner_row = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        tok = create_session(conn, owner_row, "onboard", self.client_address[0],
                             self.headers.get("User-Agent", ""))
        audit(conn, tid, email, "tenant.onboarded", "tenant", tid, slug)
        conn.commit()
        return self.send_json(201, {"token": tok, "tenant": {"id": tid, "slug": slug, "name": name},
                                    "user": {"id": uid, "email": email, "role": "owner"},
                                    "note_ar": "شركة معزولة جديدة مع اشتراك داخلي تجريبي، لا تحصيل"})

    def public_chat(self, conn):
        b = self.body_json()
        tenant = conn.execute("SELECT * FROM tenants WHERE slug=?", (b.get("tenant_slug", "madina"),)).fetchone()
        if not tenant:
            return self.send_json(404, {"error": "tenant_not_found", "message_ar": "الشركة غير موجودة"})
        tid = tenant["id"]
        conv_id = b.get("conversation_id")
        conversation_token = None
        if conv_id:
            conv = conn.execute("SELECT * FROM conversations WHERE id=? AND tenant_id=?", (conv_id, tid)).fetchone()
            supplied = str(b.get("conversation_token", ""))
            if not conv or not conv["access_token_hash"] or not hmac.compare_digest(token_hash(supplied), conv["access_token_hash"]):
                return self.send_json(403, {"error": "conversation_ownership_required", "message_ar": "رمز ملكية المحادثة غير صحيح"})
            customer_id = conv["customer_id"]
        else:
            if quota_status(conn, tid)["usage"]["conversations"]["state"] == "exceeded":
                return self.send_json(429, {"error": "quota_exceeded", "kind": "conversations",
                                            "message_ar": "بلغت الشركة حصة المحادثات التجريبية، تواصل مع الشركة مباشرة"})
            cur = conn.execute("INSERT INTO customers(tenant_id,name,phone,consent) VALUES(?,?,?,1)",
                               (tid, str(b.get("name", "زائر"))[:160], str(b.get("phone", ""))[:32]))
            customer_id = cur.lastrowid
            conversation_token = secrets.token_urlsafe(32)
            cur = conn.execute("INSERT INTO conversations(tenant_id,customer_id,created_at,access_token_hash) VALUES(?,?,?,?)",
                               (tid, customer_id, iso(now()), token_hash(conversation_token)))
            conv_id = cur.lastrowid
            conv = conn.execute("SELECT * FROM conversations WHERE id=?", (conv_id,)).fetchone()
        text = str(b.get("message") or "").strip()[:4000]
        if not text:
            return self.send_json(422, {"error": "empty_message", "message_ar": "الرسالة فارغة"})
        conn.execute("INSERT INTO messages(tenant_id,conversation_id,sender,body,created_at) VALUES(?,?,'customer',?,?)",
                     (tid, conv_id, text, iso(now())))
        if conv["owner_type"] == "human":
            conn.commit()
            return self.send_json(200, {"conversation_id": conv_id, "conversation_token": conversation_token, "reply": None,
                                        "note_ar": "المحادثة مع موظف بشري، الرد الآلي متوقف"})
        reply, meta = AI_PROVIDER.reply(conn, tenant, conv_id, customer_id, text)
        conn.execute("INSERT INTO messages(tenant_id,conversation_id,sender,body,created_at) VALUES(?,?,'agent',?,?)",
                     (tid, conv_id, reply, iso(now())))
        if meta.get("escalate"):
            conn.execute("INSERT INTO tickets(tenant_id,customer_id,subject,created_at) VALUES(?,?,?,?)",
                         (tid, customer_id, "تصعيد من الوكيل: معلومة غير موثقة", iso(now())))
        conn.commit()
        return self.send_json(200, {"conversation_id": conv_id, "conversation_token": conversation_token,
                                    "reply": reply, "meta": meta})

    def whatsapp_verify(self, qs):
        adapter = WhatsAppCloudAdapter()
        if not adapter.configured:
            return self.send_json(404, {"error": "not_found"})
        mode = (qs.get("hub.mode") or [""])[0]
        token = (qs.get("hub.verify_token") or [""])[0]
        challenge = (qs.get("hub.challenge") or [""])[0]
        if mode == "subscribe" and hmac.compare_digest(token, adapter.verify_token):
            body = challenge.encode()
            self._status = 200
            self.send_response(200); self.send_header("Content-Type", "text/plain")
            self.security_headers(); self.send_header("Content-Length", str(len(body))); self.end_headers()
            self.wfile.write(body); return
        return self.send_json(403, {"error": "verify_failed"})

    def whatsapp_cloud_webhook(self, conn):
        """Real WhatsApp Cloud API webhook: signature first, idempotent events."""
        adapter = WhatsAppCloudAdapter()
        if not adapter.configured:
            if get_config().simulators_enabled:
                return self.send_json(403, {"error": "simulator_only", "message_ar": "هذه نقطة محاكاة اختبارية فقط"})
            return self.send_json(404, {"error": "not_found"})
        raw = self.raw_body()
        if not adapter.verify_signature(raw, self.headers.get("X-Hub-Signature-256", "")):
            return self.send_json(403, {"error": "invalid_signature"})
        try:
            payload = json.loads(raw or b"{}")
        except Exception:
            return self.send_json(422, {"error": "invalid_json"})
        tenant = conn.execute("SELECT * FROM tenants WHERE slug=?", (adapter.tenant_slug,)).fetchone()
        if not tenant:
            return self.send_json(404, {"error": "tenant_not_found"})
        tid = tenant["id"]; processed = duplicates = 0
        if not isinstance(payload, dict) or not isinstance(payload.get("entry", []), list):
            return self.send_json(422, {"error": "invalid_payload"})
        for entry in payload.get("entry") or []:
            if not isinstance(entry, dict):
                continue
            for change in entry.get("changes") or []:
                if not isinstance(change, dict):
                    continue
                value = change.get("value") or {}
                if not isinstance(value, dict):
                    continue
                contacts = {c.get("wa_id"): ((c.get("profile") or {}).get("name") or "عميل واتساب")
                            for c in value.get("contacts") or [] if isinstance(c, dict)}
                for msg in value.get("messages") or []:
                    if not isinstance(msg, dict):
                        continue
                    event_id, wa_id = str(msg.get("id", "")), str(msg.get("from", ""))
                    text = ((msg.get("text") or {}).get("body") or "").strip()
                    if not event_id or not wa_id or not text:
                        continue
                    if conn.execute("SELECT 1 FROM wa_events WHERE tenant_id=? AND provider_event_id=?",
                                    (tid, event_id)).fetchone():
                        duplicates += 1; continue
                    contact = conn.execute("SELECT * FROM wa_contacts WHERE tenant_id=? AND wa_id=?", (tid, wa_id)).fetchone()
                    if contact:
                        customer_id = contact["customer_id"]
                        conn.execute("UPDATE wa_contacts SET last_inbound_at=? WHERE id=?", (iso(now()), contact["id"]))
                    else:
                        cur = conn.execute("INSERT INTO customers(tenant_id,name,phone,consent) VALUES(?,?,?,1)",
                                           (tid, contacts.get(wa_id, "عميل واتساب"), wa_id))
                        customer_id = cur.lastrowid
                        conn.execute("INSERT INTO wa_contacts(tenant_id,wa_id,customer_id,consent,last_inbound_at) VALUES(?,?,?,?,?)",
                                     (tid, wa_id, customer_id, 1, iso(now())))
                    conv = conn.execute("SELECT * FROM conversations WHERE tenant_id=? AND customer_id=? AND channel='whatsapp' ORDER BY id DESC LIMIT 1",
                                        (tid, customer_id)).fetchone()
                    if conv:
                        conv_id = conv["id"]
                    else:
                        cur = conn.execute("INSERT INTO conversations(tenant_id,customer_id,channel,created_at) VALUES(?,?,'whatsapp',?)",
                                           (tid, customer_id, iso(now()))); conv_id = cur.lastrowid
                        conv = conn.execute("SELECT * FROM conversations WHERE id=?", (conv_id,)).fetchone()
                    conn.execute("INSERT INTO wa_events(tenant_id,provider_event_id,direction,wa_id,body,status,conversation_id,created_at) VALUES(?,?,'inbound',?,?,'received',?,?)",
                                 (tid, event_id, wa_id, text, conv_id, iso(now())))
                    conn.execute("INSERT INTO messages(tenant_id,conversation_id,sender,body,created_at) VALUES(?,?,'customer',?,?)",
                                 (tid, conv_id, text, iso(now())))
                    if conv["owner_type"] != "human":
                        reply, meta = AI_PROVIDER.reply(conn, tenant, conv_id, customer_id, text)
                        conn.execute("INSERT INTO messages(tenant_id,conversation_id,sender,body,created_at) VALUES(?,?,'agent',?,?)",
                                     (tid, conv_id, reply, iso(now())))
                        status, provider_id = adapter.send_text(wa_id, reply)
                        conn.execute("INSERT INTO wa_events(tenant_id,provider_event_id,direction,wa_id,body,status,conversation_id,created_at) VALUES(?,?,'outbound',?,?,?,?,?)",
                                     (tid, provider_id or (event_id + ":reply"), wa_id, reply, status, conv_id, iso(now())))
                        if meta.get("escalate"):
                            conn.execute("INSERT INTO tickets(tenant_id,customer_id,subject,created_at) VALUES(?,?,?,?)",
                                         (tid, customer_id, "تصعيد من واتساب", iso(now())))
                    audit(conn, tid, "whatsapp-cloud", "whatsapp.inbound", "wa_event", None, event_id)
                    processed += 1
                for st in value.get("statuses") or []:
                    if not isinstance(st, dict):
                        continue
                    event_id, status = str(st.get("id", "")), str(st.get("status", ""))
                    if event_id and status in {"sent", "delivered", "read", "failed"}:
                        conn.execute("UPDATE wa_events SET status=? WHERE tenant_id=? AND provider_event_id=?",
                                     (status, tid, event_id))
        conn.commit()
        return self.send_json(200, {"processed": processed, "duplicates": duplicates})

    def payment_webhook(self, conn):
        """Generic signed payment webhook; invoice paid only after
        signature + tenant + amount + currency verification."""
        adapter = PaymentAdapter()
        if not adapter.configured:
            return self.send_json(404, {"error": "not_found"})
        raw = self.raw_body()
        if not adapter.verify_signature(raw, self.headers.get("X-Agentra-Payment-Signature", "")):
            return self.send_json(403, {"error": "invalid_signature"})
        try:
            event = json.loads(raw or b"{}")
        except Exception:
            return self.send_json(422, {"error": "invalid_json"})
        event_id = str(event.get("id", ""))
        event_type = str(event.get("type", ""))
        if not isinstance(event, dict):
            return self.send_json(422, {"error": "invalid_event"})
        data = event.get("data") or {}
        metadata = data.get("metadata") or {}
        if not isinstance(data, dict) or not isinstance(metadata, dict):
            return self.send_json(422, {"error": "invalid_event"})
        try:
            tid, invoice_id = int(metadata.get("tenant_id")), int(metadata.get("invoice_id"))
            amount = int(data.get("amount_minor"))
        except Exception:
            return self.send_json(422, {"error": "invalid_event"})
        currency = str(data.get("currency", ""))
        if not event_id or not event_type:
            return self.send_json(422, {"error": "invalid_event"})
        existing = conn.execute("SELECT * FROM payment_events WHERE tenant_id=? AND provider_event_id=?",
                                (tid, event_id)).fetchone()
        if existing:
            return self.send_json(200, {"duplicate": True, "status": existing["status"]})
        inv = conn.execute("SELECT * FROM invoices WHERE id=? AND tenant_id=?", (invoice_id, tid)).fetchone()
        if not inv:
            return self.send_json(404, {"error": "invoice_not_found"})
        if amount != inv["total_minor"] or currency != inv["currency"]:
            conn.execute("INSERT INTO payment_events(tenant_id,provider_event_id,invoice_id,event_type,amount_minor,currency,status,created_at) VALUES(?,?,?,?,?,?,'rejected_mismatch',?)",
                         (tid, event_id, invoice_id, event_type, amount, currency, iso(now())))
            audit(conn, tid, "payment-webhook", "payment.rejected_mismatch", "invoice", invoice_id, event_id)
            conn.commit()
            return self.send_json(409, {"error": "amount_mismatch", "message_ar": "المبلغ أو العملة لا يطابق الفاتورة، لم تحدث أي حالة"})
        if event_type in {"checkout.completed", "payment.succeeded", "invoice.paid"}:
            conn.execute("UPDATE invoices SET payment_status='paid',status='paid',updated_at=? WHERE id=?", (iso(now()), invoice_id))
            conn.execute("UPDATE payment_attempts SET status='paid',updated_at=? WHERE tenant_id=? AND invoice_id=? AND status IN ('checkout_created','pending_verification')",
                         (iso(now()), tid, invoice_id))
            status = "paid"
        elif event_type in {"checkout.expired", "payment.failed"}:
            conn.execute("UPDATE payment_attempts SET status='failed',updated_at=? WHERE tenant_id=? AND invoice_id=? AND status='checkout_created'",
                         (iso(now()), tid, invoice_id))
            status = "failed"
        else:
            status = "ignored"
        conn.execute("INSERT INTO payment_events(tenant_id,provider_event_id,invoice_id,event_type,amount_minor,currency,status,created_at) VALUES(?,?,?,?,?,?,?,?)",
                     (tid, event_id, invoice_id, event_type, amount, currency, status, iso(now())))
        audit(conn, tid, "payment-webhook", "payment." + status, "invoice", invoice_id, event_id)
        conn.commit()
        return self.send_json(200, {"duplicate": False, "status": status, "invoice_id": invoice_id})

    def whatsapp_webhook(self, conn):
        """F15 test simulator only: no real WhatsApp account, no external send."""
        if self.headers.get("X-Agentra-Simulator") != "1":
            return self.send_json(403, {"error": "simulator_only", "message_ar": "هذه نقطة محاكاة اختبارية فقط"})
        b = self.body_json()
        tenant = conn.execute("SELECT * FROM tenants WHERE slug=?", (b.get("tenant_slug", "madina"),)).fetchone()
        if not tenant:
            return self.send_json(404, {"error": "tenant_not_found"})
        tid = tenant["id"]
        event_id, wa_id, text = str(b.get("event_id", "")), str(b.get("from", "")), (b.get("text") or "").strip()
        if not event_id or not wa_id or not text:
            return self.send_json(422, {"error": "invalid_event", "message_ar": "حدث ناقص"})
        existing = conn.execute("SELECT * FROM wa_events WHERE tenant_id=? AND provider_event_id=?", (tid, event_id)).fetchone()
        if existing:
            return self.send_json(200, {"duplicate": True, "id": existing["id"], "status": existing["status"],
                                        "note_ar": "حدث مكرر، لم يعالج مرتين"})
        contact = conn.execute("SELECT * FROM wa_contacts WHERE tenant_id=? AND wa_id=?", (tid, wa_id)).fetchone()
        if contact:
            customer_id = contact["customer_id"]
            conn.execute("UPDATE wa_contacts SET consent=?, last_inbound_at=? WHERE id=?",
                         (1 if b.get("consent", True) else 0, iso(now()), contact["id"]))
            conv = conn.execute("SELECT * FROM conversations WHERE tenant_id=? AND customer_id=? AND channel='whatsapp' ORDER BY id DESC LIMIT 1",
                                (tid, customer_id)).fetchone()
        else:
            cur = conn.execute("INSERT INTO customers(tenant_id,name,phone,consent) VALUES(?,?,?,?)",
                               (tid, b.get("name", "عميل واتساب"), wa_id, 1 if b.get("consent", True) else 0))
            customer_id = cur.lastrowid
            conn.execute("INSERT INTO wa_contacts(tenant_id,wa_id,customer_id,consent,last_inbound_at) VALUES(?,?,?,?,?)",
                         (tid, wa_id, customer_id, 1 if b.get("consent", True) else 0, iso(now())))
            conv = None
        if conv:
            conv_id = conv["id"]
        else:
            cur = conn.execute("INSERT INTO conversations(tenant_id,customer_id,channel,created_at) VALUES(?,?,'whatsapp',?)",
                               (tid, customer_id, iso(now())))
            conv_id = cur.lastrowid
            conv = conn.execute("SELECT * FROM conversations WHERE id=?", (conv_id,)).fetchone()
        cur = conn.execute("INSERT INTO wa_events(tenant_id,provider_event_id,direction,wa_id,body,status,conversation_id,created_at) VALUES(?,?,'inbound',?,?,'received',?,?)",
                           (tid, event_id, wa_id, text, conv_id, iso(now())))
        inbound_id = cur.lastrowid
        conn.execute("INSERT INTO messages(tenant_id,conversation_id,sender,body,created_at) VALUES(?,?,'customer',?,?)",
                     (tid, conv_id, text, iso(now())))
        reply, meta = (None, {})
        if conv["owner_type"] != "human":
            reply, meta = AI_PROVIDER.reply(conn, tenant, conv_id, customer_id, text)
            conn.execute("INSERT INTO messages(tenant_id,conversation_id,sender,body,created_at) VALUES(?,?,'agent',?,?)",
                         (tid, conv_id, reply, iso(now())))
            status = "pending_verification" if b.get("simulate_unknown") else "simulated_sent"
            conn.execute("INSERT INTO wa_events(tenant_id,provider_event_id,direction,wa_id,body,status,conversation_id,created_at) VALUES(?,?,'outbound',?,?,?,?,?)",
                         (tid, event_id + ":reply", wa_id, reply, status, conv_id, iso(now())))
            if meta.get("escalate"):
                conn.execute("INSERT INTO tickets(tenant_id,customer_id,subject,created_at) VALUES(?,?,?,?)",
                             (tid, customer_id, "تصعيد من واتساب الاختباري", iso(now())))
        audit(conn, tid, "whatsapp-simulator", "whatsapp.inbound", "wa_event", inbound_id, event_id)
        conn.commit()
        return self.send_json(201, {"duplicate": False, "id": inbound_id, "conversation_id": conv_id,
                                    "reply": reply, "meta": meta,
                                    "outbound_status": "pending_verification" if b.get("simulate_unknown") else "simulated_sent",
                                    "note_ar": "محاكاة F15 فقط، لا حساب واتساب حقيقي ولا إرسال خارجي"})

    def public_accept(self, conn):
        """Explicit customer acceptance -> booking execution by trusted service."""
        b = self.body_json()
        tenant = conn.execute("SELECT * FROM tenants WHERE slug=?", (b.get("tenant_slug", "madina"),)).fetchone()
        if not tenant:
            return self.send_json(404, {"error": "tenant_not_found"})
        tid = tenant["id"]
        idem = str(b.get("idempotency_key") or secrets.token_hex(16))[:160]
        quote = conn.execute("SELECT * FROM quotes WHERE id=? AND tenant_id=?", (b.get("quote_id"), tid)).fetchone()
        if not quote:
            return self.send_json(404, {"error": "quote_not_found", "message_ar": "العرض غير موجود"})
        conv = conn.execute("SELECT * FROM conversations WHERE id=? AND tenant_id=?", (quote["conversation_id"], tid)).fetchone()
        supplied = str(b.get("conversation_token", ""))
        if not conv or not conv["access_token_hash"] or not hmac.compare_digest(token_hash(supplied), conv["access_token_hash"]):
            return self.send_json(403, {"error": "conversation_ownership_required", "message_ar": "رمز ملكية المحادثة غير صحيح"})
        existing = conn.execute("SELECT * FROM bookings WHERE tenant_id=? AND idempotency_key=?", (tid, idem)).fetchone()
        if existing:
            if existing["quote_id"] != quote["id"]:
                return self.send_json(409, {"error": "idempotency_key_reused", "message_ar": "مفتاح عدم التكرار مستخدم لعرض آخر"})
            replay = dict(existing); replay.pop("booking_token", None)
            return self.send_json(200, {"booking": replay, "idempotent_replay": True})
        if quote["version"] != b.get("quote_version"):
            return self.send_json(409, {"error": "version_mismatch", "message_ar": "نسخة العرض تغيرت، راجع السعر الحالي"})
        if parse_iso(quote["expires_at"]) < now():
            return self.send_json(410, {"error": "quote_expired", "message_ar": "انتهت صلاحية العرض، اطلب عرضاً جديداً"})
        if quote["status"] == "pending_approval":
            return self.send_json(409, {"error": "approval_required", "message_ar": "بانتظار موافقة المدير على السعر"})
        start, end = parse_iso(quote["start_at"]), parse_iso(quote["start_at"]) + timedelta(minutes=quote["duration_min"])
        booking_token = secrets.token_urlsafe(32)
        # database-level conflict prevention: overlap check inside write transaction
        conn.execute("BEGIN IMMEDIATE")
        try:
            clash = conn.execute(
                "SELECT id FROM bookings WHERE tenant_id=? AND resource_id=? AND status IN ('confirmed','in_service') "
                "AND start_at < ? AND end_at > ?", (tid, quote["resource_id"], iso(end), iso(start))).fetchone()
            if clash:
                conn.rollback()
                alt1 = iso(start + timedelta(hours=2))
                return self.send_json(409, {"error": "SLOT_CONFLICT", "message_ar": "الموعد امتلأ، جرّب وقتاً بديلاً",
                                            "alternatives": [alt1]})
            cur = conn.execute(
                "INSERT INTO bookings(tenant_id,quote_id,quote_version,customer_id,resource_id,start_at,end_at,amount_minor,currency,idempotency_key,created_at,booking_token,version)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,1)",
                (tid, quote["id"], quote["version"], quote["customer_id"], quote["resource_id"], iso(start), iso(end),
                 quote["total_minor"], quote["currency"], idem, iso(now()), token_hash(booking_token)))
            conn.execute("UPDATE quotes SET status='accepted' WHERE id=?", (quote["id"],))
            conn.execute("UPDATE opportunities SET stage='booked' WHERE tenant_id=? AND customer_id=? AND stage='qualified'",
                         (tid, quote["customer_id"]))
            conn.execute("INSERT INTO followups(tenant_id,customer_id,title,due_at) VALUES(?,?,?,?)",
                         (tid, quote["customer_id"], "تذكير داخلي قبل الموعد", iso(start - timedelta(hours=2))))
            audit(conn, tid, "customer", "booking.confirmed", "booking", cur.lastrowid, f"quote v{quote['version']}")
            conn.commit()
        except integrity_error_types():
            conn.rollback()
            existing = conn.execute("SELECT * FROM bookings WHERE tenant_id=? AND quote_id=? AND quote_version=?",
                                    (tid, quote["id"], quote["version"])).fetchone()
            if existing:
                replay = dict(existing); replay.pop("booking_token", None)
                return self.send_json(200, {"booking": replay, "idempotent_replay": True})
            return self.send_json(409, {"error": "conflict", "message_ar": "تعارض حجز، أعد التحقق"})
        booking = dict(conn.execute("SELECT * FROM bookings WHERE id=?", (cur.lastrowid,)).fetchone())
        booking["booking_token"] = booking_token  # raw token shown once; only its hash is stored
        return self.send_json(201, {"booking": booking,
                                    "message_ar": f"تم تأكيد حجزك رقم B-{booking['id']} بسعر {booking['amount_minor']//100} شيكل"})

    def static(self, name, ctype):
        p = os.path.join(BASE, "static", name)
        if not os.path.isfile(p):
            return self.send_json(404, {"error": "not_found"})
        data = open(p, "rb").read()
        self._status = 200
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.security_headers()
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

def main():
    setup_logging()
    try:
        config = get_config()
        init_db()
    except ConfigError as exc:
        log_event(logging.ERROR, "startup_refused", detail=redact(str(exc)))
        return 2
    except Exception as exc:
        log_event(logging.ERROR, "startup_failed", error_type=type(exc).__name__, detail=redact(str(exc)))
        return 1
    log_event(logging.INFO, "startup", environment=config.environment, demo_mode=config.demo_mode,
              simulators=config.simulators_enabled, public_onboard=config.public_onboard_enabled,
              host=config.host, port=config.port)
    ThreadingHTTPServer((config.host, config.port), Handler).serve_forever()
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
