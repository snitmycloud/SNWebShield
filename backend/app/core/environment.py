"""ENVIRONMENT: "development" (the default) or "production".

In production:
  * development-only tools (the accuracy benchmark, the CVE audit, ground truth import, any future dev token tool) REFUSE to run;
  * lab mode (private test addresses, not built yet) is refused: whatever builds it must call `lab_mode_allowed()`;
  * debug output is off (no API documentation pages, no debug mode, quieter logs);
  * cookies are secure-only (any Set-Cookie the API ever sends gets the Secure attribute).
Any other value is a start-up error: the product does not guess.
"""
import logging

from app.core.config import settings

DEV_ONLY_MESSAGE = "{tool} is a development-only tool and refuses to run when ENVIRONMENT=production."


def is_production() -> bool:
    return settings.environment == "production"


def unlimited_scans() -> bool:
    """DEV_UNLIMITED_SCANS, which is ignored when ENVIRONMENT=production."""
    return bool(settings.dev_unlimited_scans) and not is_production()


def report_ignored_dev_settings() -> None:
    if settings.dev_unlimited_scans and is_production():
        logging.getLogger("snwebshield").error("DEV_UNLIMITED_SCANS is set but ENVIRONMENT=production: it is ignored and the daily limits stay on.")


def refuse_in_production(tool: str) -> bool:
    """Call at the start of a development-only tool. Returns True (after saying why) when it must stop."""
    if is_production():
        print(DEV_ONLY_MESSAGE.format(tool=tool))
        return True
    return False


def lab_mode_allowed() -> bool:
    """Lab mode (scanning a fixed list of private lab addresses) can never be switched on in production."""
    return not is_production()


def debug_output() -> bool:
    return not is_production()


def secure_cookies_only() -> bool:
    return is_production()


def apply_logging() -> None:
    """Quieter product logs in production (warnings and errors only); informational logs in development."""
    logging.getLogger("snwebshield").setLevel(logging.WARNING if is_production() else logging.INFO)
