
import json
from functools import lru_cache
from pathlib import Path
from typing import Literal

import re

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


# Fixed list of test targets: public addresses whose owners provide them for scanner testing. A constant in code, not a setting that can be
# read from .env or changed from the app. Only `admin` accounts can use them, each has its own low daily limit (per UTC day, counted from the
# permanent audit events), and every scan is audited. docs/ACCURACY_LAB.md records each owner's terms and what was verified.
#   permission "explicit": the owner's published statement allows scanning; the target is ENABLED.
#   permission "not_stated": no written permission could be verified; the target is LISTED but DISABLED. To enable it, someone who has read
#   the owner's current terms changes "enabled" to True here, in a reviewed commit.
TEST_TARGETS = {
    "scanme.nmap.org": {"scans_per_day": 10, "permission": "explicit", "enabled": True},         # published by the Nmap project for test scans
    "testphp.vulnweb.com": {"scans_per_day": 2, "permission": "not_stated", "enabled": False},   # Acunetix demo site
    "demo.testfire.net": {"scans_per_day": 2, "permission": "not_stated", "enabled": False},     # AltoroMutual demo bank (HCL AppScan)
}
APPROVED_TEST_TARGETS = tuple(name for name, rule in TEST_TARGETS.items() if rule["enabled"])
LISTED_BUT_DISABLED_TARGETS = tuple(name for name, rule in TEST_TARGETS.items() if not rule["enabled"])
TEST_TARGET_SCANS_PER_DAY = 10   # the default; each target's own limit is in TEST_TARGETS
TEST_TARGET_RECHECKS_PER_DAY = 20   # re-scans of single findings on a test target, separate from its scans


# The product name and domain live in ONE file, app/brand.json, which the website build reads too. BRAND_NAME, BRAND_SHORT and SITE_DOMAIN
# override it. The verification prefix is separate on purpose: owners have it on their websites, so old ones are accepted for ever.
BRAND_FILE = json.loads((Path(__file__).resolve().parent.parent / "brand.json").read_text(encoding="utf-8"))
VERIFY_PREFIXES = (BRAND_FILE["verifyPrefix"], *BRAND_FILE["oldVerifyPrefixes"])     # the first one is what we ask new owners for


class Settings(BaseSettings):
    environment: Literal["development", "production"] = "development"   # ENVIRONMENT; anything else stops the start-up (app/core/environment.py)
    brand_name: str = BRAND_FILE["name"]      # BRAND_NAME: the product name in text, emails and reports
    brand_short: str = BRAND_FILE["short"]    # BRAND_SHORT: one word, for User-Agents, email subject tags and file names
    app_name: str = f"{BRAND_FILE['name']} API"
    app_version: str = "0.1.0"

    database_url: str = "sqlite:///./snwebshield_dev.db"
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    evidence_root: Path = Path.home() / "SNWebShield-Private" / "evidence"
    evidence_max_bytes: int = Field(default=10 * 1024 * 1024, ge=1024, le=25 * 1024 * 1024)
    evidence_retention_days: int = Field(default=365, ge=1, le=3650)

    notification_channel: Literal["dashboard", "smtp"] = "dashboard"
    notification_recipient: str = ""
    smtp_host: str = ""
    smtp_port: int = Field(default=465, ge=1, le=65535)
    smtp_sender: str = ""
    smtp_username: str = ""
    smtp_password: SecretStr = SecretStr("")

    # Immutable image ID, not a tag or arbitrary Docker arguments. SSH uses the OS agent/config.
    # Set true once the VM runner from Milestone 1 (per-run isolation inspection) is installed.

    # JWT authentication settings
    jwt_secret_key: SecretStr = SecretStr("")
    jwt_access_token_minutes: int = Field(default=20, ge=1, le=1440)   # no longer used (cookie sessions); kept so existing .env files still load
    mfa_encryption_key: SecretStr = SecretStr("")                    # MFA_ENCRYPTION_KEY: Fernet key for two-factor secrets; only in .env
    webhook_encryption_key: SecretStr = SecretStr("")                # WEBHOOK_ENCRYPTION_KEY: Fernet key for webhook addresses and secrets; only in .env
    session_idle_minutes: int = Field(default=30, ge=5, le=240)      # signed out after this long without using the app
    session_max_hours: int = Field(default=12, ge=1, le=72)          # and after this long in any case
    jwt_issuer: str = "snwebshield-api"
    jwt_audience: str = "snwebshield-admin"

    # Login brute-force protection (failures per window; see services/auth_audit.py).
    login_max_failures: int = Field(default=5, ge=1, le=100)
    login_window_minutes: int = Field(default=15, ge=1, le=1440)

    # --- Self-service accounts (Phase 1) ---
    # Used to build the links in verification and password-reset emails.
    frontend_base_url: str = Field(default="http://localhost:5173", pattern=r"^https?://[A-Za-z0-9.-]+(:\d{1,5})?$")
    # Account emails use SMTP when SMTP_HOST and SMTP_SENDER are set; otherwise (development only) each email
    # is written as a .eml file to this private folder, which must stay outside the repository.
    mail_outbox_dir: Path = Path.home() / "SNWebShield-Private" / "outbox"
    smtp_security: Literal["ssl", "starttls"] = "ssl"
    email_verification_hours: int = Field(default=24, ge=1, le=168)
    password_reset_minutes: int = Field(default=60, ge=10, le=1440)
    # Sign-ups per client address, and reset/verification emails per address, within signup_window_minutes.
    signup_max_per_ip: int = Field(default=5, ge=1, le=1000)
    account_email_max_per_ip: int = Field(default=10, ge=1, le=1000)
    signup_window_minutes: int = Field(default=60, ge=1, le=1440)

    # --- Ownership verification and scans ---
    ownership_cache_hours: int = Field(default=24, ge=1, le=168)
    ownership_http_timeout_seconds: float = Field(default=8.0, ge=1, le=30)
    scan_max_concurrent: int = Field(default=3, ge=1, le=20)
    dev_unlimited_scans: bool = False                   # DEV_UNLIMITED_SCANS: development only; skips the daily scan and re-check limits
    scan_max_per_website: Literal[1] = 1  # enforced by a unique index on active scans
    scan_time_limit_seconds: int = Field(default=900, ge=30, le=7200)            # standard scan: 15 minutes
    scan_full_time_limit_seconds: int = Field(default=3600, ge=60, le=14400)     # full 1-65535 scan: 60 minutes
    # --- Detection limits (Phase 2) ---
    scan_connect_concurrency: int = Field(default=100, ge=1, le=500)
    scan_port_timeout_seconds: float = Field(default=1.5, ge=0.2, le=10)
    scan_ports_per_second: int = Field(default=300, ge=1, le=2000)
    scan_probe_timeout_seconds: float = Field(default=3.0, ge=0.5, le=15)   # per open port: banner, HTTP and TLS together
    scan_probe_concurrency: int = Field(default=8, ge=1, le=50)
    scan_banner_max_bytes: int = Field(default=1024, ge=64, le=8192)
    scan_http_body_max_bytes: int = Field(default=256 * 1024, ge=4096, le=2 * 1024 * 1024)
    scan_http_request_timeout_seconds: float = Field(default=3.0, ge=0.5, le=15)
    scan_dns_timeout_seconds: float = Field(default=2.5, ge=0.5, le=15)      # per attempt: short, because a failing look-up is retried
    scan_dns_attempts: int = Field(default=3, ge=1, le=5)                     # 1 try + 2 retries before a look-up is "could not check"
    # A SECOND resolver tried on the retry (plain DNS, never DNS-over-HTTPS). Comma-separated; empty = only this machine's resolvers.
    scan_dns_fallback_resolvers: str = "1.1.1.1,9.9.9.9"
    crtsh_timeout_seconds: float = Field(default=6.0, ge=1, le=15)           # short: never holds up the scan
    crtsh_retry_seconds: float = Field(default=2.0, ge=0, le=30)             # wait before the one retry
    subdomain_cache_days: int = Field(default=7, ge=1, le=30)                # how long the last good answer may be shown, with its date
    # How often a running scan re-reads the website, owner and verification, so it can stop cleanly (seconds).
    scan_guard_poll_seconds: float = Field(default=1.0, ge=0.2, le=10)
    # Extra addresses of this server (comma-separated) that a scan must never target, on top of its own
    # interface addresses, which are detected automatically.
    server_public_ips: str = ""

    # --- Identification (Phase 3A): vulnerability databases ---
    # Optional. Works without a key (slower: 5 requests per 30 s). Put the key ONLY in backend/.env; it is never logged.
    nvd_api_key: SecretStr = SecretStr("")
    # Wordfence Intelligence (WordPress plugin, theme and core vulnerabilities): free for commercial use with an API key from wordfence.com.
    # Put the key ONLY in backend/.env as WORDFENCE_API_KEY. It is sent only in the Authorization header to www.wordfence.com and is never logged or stored.
    wordfence_api_key: SecretStr = SecretStr("")
    vuln_cache_hours: int = Field(default=24, ge=1, le=168)
    vuln_http_timeout_seconds: float = Field(default=10.0, ge=1, le=30)
    vuln_max_response_bytes: int = Field(default=8 * 1024 * 1024, ge=65536, le=32 * 1024 * 1024)
    scan_identify_budget_seconds: int = Field(default=90, ge=10, le=900)   # all vulnerability look-ups of one scan together
    scan_tls_probe_timeout_seconds: float = Field(default=2.0, ge=0.5, le=10)
    scan_tls_handshake_timeout_seconds: float = Field(default=1.2, ge=0.1, le=10)   # how long to wait for a TLS answer from a port that may be plain HTTP

    recheck_time_limit_seconds: int = Field(default=120, ge=30, le=900)    # one "re-scan to confirm fix"
    # Phase 5 (monitor). Uptime checks do not count against scan limits; the test target is checked less often.
    uptime_interval_seconds: int = Field(default=300, ge=60, le=3600)
    test_target_uptime_interval_seconds: int = Field(default=1800, ge=60, le=86400)
    uptime_timeout_seconds: float = Field(default=10.0, ge=1.0, le=30.0)
    uptime_failures_before_alert: int = Field(default=2, ge=1, le=10)
    uptime_keep_days: int = Field(default=30, ge=1, le=365)
    scheduled_scans_per_tick: int = Field(default=5, ge=1, le=100)
    certificate_alert_days: int = Field(default=14, ge=1, le=90)
    alert_repeat_hours: int = Field(default=24, ge=1, le=720)
    site_domain: str = BRAND_FILE["domain"]   # SITE_DOMAIN; the landing page build reads the same one
    public_app_url: str = "http://127.0.0.1:5173/app/"   # used in the links inside alert emails
    # --- Phase 7 (payments, Razorpay). Keys come ONLY from backend/.env; they are never logged, returned or stored in the database. ---
    razorpay_key_id: str = ""                          # RAZORPAY_KEY_ID      rzp_test_...
    razorpay_key_secret: SecretStr = SecretStr("")     # RAZORPAY_KEY_SECRET
    razorpay_webhook_secret: SecretStr = SecretStr("")  # RAZORPAY_WEBHOOK_SECRET (you choose it when you add the webhook in the Razorpay dashboard)
    razorpay_allow_live: bool = False                  # live keys (rzp_live_...) are refused unless this is true
    gst_mode: Literal["none", "exclusive", "inclusive"] = "none"   # none: no GST; exclusive: GST is added at checkout; inclusive: prices already include it
    gst_percent: float = Field(default=18.0, ge=0, le=40)
    # Delete my account. The ledger holds only account ids and dates; it lives outside the database so that a restored backup deletes them again.
    deletion_grace_days: int = Field(default=7, ge=1, le=30)
    deletion_ledger_file: Path = Path.home() / "SNWebShield-Private" / "deleted-accounts.jsonl"
    billing_retention_years: int = Field(default=8, ge=1, le=20)      # [RETENTION - confirm with CA]
    billing_grace_days: int = Field(default=7, ge=0, le=30)          # after a failed payment: reminders on day 1, 4 and 7, then back to Free
    plan_choice_days: int = Field(default=7, ge=1, le=60)            # time to choose which websites stay active after the plan drops
    billing_enabled: bool = False                       # BILLING_ENABLED=false: no NEW checkouts or plan changes; cancel, reconcile and webhooks still work
    billing_reconcile_seconds: int = Field(default=300, ge=60, le=3600)
    billing_seller_name: str = "SNIT"
    billing_seller_address: str = "Dilsukhnagar, Hyderabad, Telangana, India"
    billing_seller_gstin: str = ""                     # empty until the company is GST-registered; then it appears on invoices
    # Development safety: when set (comma-separated domains), the monitor schedules scans and runs uptime checks ONLY for these domains.
    # Empty (the default, and what production uses) means every verified website.
    monitor_domain_allowlist: str = ""

    # --- Score and grade (spec section 7): start at 100, subtract per open confirmed finding ---
    # Points for the FIRST problem of each severity; each further one costs `score_diminish` times the previous. The cap is the best score possible while one is open.
    log_folder: str = ""          # empty: ~/SNWebShield-Private/logs
    failure_log_max_bytes: int = Field(default=1024 * 1024, ge=200, le=50 * 1024 * 1024)
    failure_log_backups: int = Field(default=3, ge=1, le=20)
    score_weight_critical: int = Field(default=30, ge=0, le=100)
    score_weight_high: int = Field(default=12, ge=0, le=100)
    score_weight_medium: int = Field(default=5, ge=0, le=100)
    score_weight_low: int = Field(default=2, ge=0, le=100)
    score_diminish: float = Field(default=0.5, ge=0.0, lt=1.0)
    score_cap_critical: int = Field(default=59, ge=0, le=100)
    score_cap_high: int = Field(default=74, ge=0, le=100)
    score_cap_medium: int = Field(default=89, ge=0, le=100)
    # Each further problem of the worst severity lowers its cap by this much, never below that severity's floor (the next band down).
    score_cap_step: int = Field(default=5, ge=0, le=50)
    score_floor_critical: int = Field(default=40, ge=0, le=100)
    score_floor_high: int = Field(default=60, ge=0, le=100)
    score_floor_medium: int = Field(default=75, ge=0, le=100)
    grade_a_min: int = Field(default=90, ge=0, le=100)
    grade_b_min: int = Field(default=75, ge=0, le=100)
    grade_c_min: int = Field(default=60, ge=0, le=100)
    grade_d_min: int = Field(default=40, ge=0, le=100)

    # --- Nuclei engine (Phase 3B). OFF by default; it also needs its self-test to pass at run time. ---
    nuclei_enabled: bool = True      # development default: ON, but it only runs while its self-test passes (and is skipped if the binary is not installed)
    nuclei_dir: Path = Path.home() / "SNWebShield-Private" / "engines"          # where the pinned binary is installed (outside the repo)
    nuclei_log_dir: Path = Path.home() / "SNWebShield-Private" / "nuclei-logs"  # one proxy log per scan
    nuclei_run_seconds: int = Field(default=180, ge=30, le=1800)                # hard limit for one QUICK Nuclei run (it runs alongside the vulnerability and end-of-life steps)
    nuclei_deep_run_seconds: int = Field(default=600, ge=60, le=3600)           # hard limit for a DEEP run (all templates; scheduled deep scans, Phase 5)
    nuclei_max_quick_cves: int = Field(default=300, ge=0, le=1000)
    nuclei_rate_limit: int = Field(default=25, ge=1, le=50)                     # requests per second (to the one host)
    nuclei_concurrency: int = Field(default=10, ge=1, le=10)
    nuclei_max_output_bytes: int = Field(default=1024 * 1024, ge=65536, le=8 * 1024 * 1024)
    nuclei_selftest_valid_minutes: int = Field(default=240, ge=1, le=1440)   # the cheap parts (binary hash, templates, firewall rule) are re-checked on EVERY scan

    # --- ZAP engine (pinned ZAP 2.17.1 + its own pinned Java). Stays off unless its self-test passes. ---
    zap_enabled: bool = False        # PAUSED until its live proof is done; when on, it only runs while the self-test passes
    zap_dir: Path = Path.home() / "SNWebShield-Private" / "engines"             # where the pinned ZAP and Java are installed (outside the repo)
    zap_work_dir: Path = Path.home() / "SNWebShield-Private" / "zap-runs"       # one private, throw-away ZAP home folder per run
    zap_log_dir: Path = Path.home() / "SNWebShield-Private" / "zap-logs"        # one egress-proxy log per run
    zap_heap_mb: int = Field(default=1024, ge=512, le=4096)                     # Java heap (-Xmx) for a baseline run
    zap_memory_limit_mb: int = Field(default=1536, ge=768, le=6144)             # hard cap for the whole ZAP process (Windows job object)
    zap_cpu_count: int = Field(default=2, ge=1, le=8)                           # cores ZAP may use (-XX:ActiveProcessorCount and the job CPU cap)
    zap_start_seconds: int = Field(default=90, ge=20, le=300)                   # time for the daemon to answer its API after start
    zap_selftest_valid_minutes: int = Field(default=240, ge=1, le=1440)
    zap_spider_minutes: int = Field(default=5, ge=1, le=10)                     # baseline crawl cap; a cut-off crawl is "could not check"
    zap_passive_seconds: int = Field(default=60, ge=10, le=300)                 # time for the passive rules to finish after the crawl
    zap_slot_wait_seconds: int = Field(default=120, ge=0, le=600)               # how long a scan waits for the one ZAP slot
    zap_requests_per_second: int = Field(default=10, ge=1, le=25)
    zap_spider_max_children: int = Field(default=100, ge=5, le=1000)            # pages followed under one folder
    zap_max_alerts_per_rule: int = Field(default=10, ge=1, le=50)

    # Sent only when the API itself is served over HTTPS.
    hsts_max_age_seconds: int = Field(default=31536000, ge=0, le=63072000)

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @field_validator("brand_name", "brand_short")
    @classmethod
    def safe_brand(cls, value, info):
        """The name goes into email and HTTP headers and into pages, so only plain characters are allowed."""
        pattern = r"[A-Za-z0-9][A-Za-z0-9 .-]{0,39}" if info.field_name == "brand_name" else r"[A-Za-z0-9][A-Za-z0-9-]{0,23}"
        if not re.fullmatch(pattern, value):
            raise ValueError(f"{info.field_name.upper()} may use only letters, digits, hyphens" + (", spaces and dots" if info.field_name == "brand_name" else ""))
        return value

    @field_validator("environment", mode="before")
    @classmethod
    def clean_environment(cls, value):
        return value.strip().lower() if isinstance(value, str) else value

    @field_validator("cors_origins")
    @classmethod
    def _strict_cors(cls, value: str) -> str:
        # Credentials are allowed, so a wildcard or a malformed origin must fail at start-up.
        for origin in (part.strip() for part in value.split(",") if part.strip()):
            if not re.fullmatch(r"https?://[A-Za-z0-9.-]+(:\d{1,5})?", origin):
                raise ValueError("CORS_ORIGINS must be comma-separated http(s) origins without wildcards or paths")
        return value

    @property
    def approved_test_targets(self) -> tuple[str, ...]:
        """Read-only. There is no environment variable or API for this list."""
        return APPROVED_TEST_TARGETS

    @property
    def test_target_rechecks_per_day(self) -> int:
        return TEST_TARGET_RECHECKS_PER_DAY

    def monitor_may_touch(self, domain: str | None) -> bool:
        allowed = {d.strip().lower() for d in self.monitor_domain_allowlist.split(",") if d.strip()}
        return not allowed or (domain or "").lower() in allowed

    @property
    def test_target_scans_per_day(self) -> int:
        return TEST_TARGET_SCANS_PER_DAY

    def test_target_limit(self, domain: str | None) -> int:
        """Scans per UTC day for one test target (each target has its own low limit)."""
        return int(TEST_TARGETS.get(domain or "", {}).get("scans_per_day", TEST_TARGET_SCANS_PER_DAY))

    def test_target_disabled(self, domain: str | None) -> bool:
        return (domain or "") in LISTED_BUT_DISABLED_TARGETS

    @property
    def cors_origin_list(self) -> list[str]:
        return [
            origin.strip()
            for origin in self.cors_origins.split(",")
            if origin.strip()
        ]


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
