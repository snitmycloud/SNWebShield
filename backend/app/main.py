from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import inspect

from app.api.routes import alerts as alert_routes, admin_users, auth, billing as billing_routes, branding as branding_routes, finding_reports as report_routes, health, webhooks as webhook_routes, websites
from app.core import environment
from app.core.config import settings
from app.core.headers import SecurityHeadersMiddleware
from app.core.origin import OriginCheckMiddleware
from app.db.session import engine
from app.models import (  # noqa: F401 - register the model relationships
    Admin,
    AuthorizationAuditEvent,
    Client,
    Website,
    WebsiteAuthorization,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    inspector = inspect(engine)
    if not inspector.has_table("website_authorizations") or "timestamps_verified" not in {
        column["name"] for column in inspector.get_columns("website_authorizations")
    }:
        raise RuntimeError("Database migration required. From backend run: python -m alembic upgrade head")
    if not all(inspector.has_table(name) for name in ("authorization_evidence", "evidence_reviews", "evidence_events")) or "evidence_revision" not in {c["name"] for c in inspector.get_columns("website_authorizations")} or "evidence_review_id" not in {c["name"] for c in inspector.get_columns("authorization_audit_events")}:
        raise RuntimeError("Evidence migration required: python -m alembic upgrade head")
    if not inspector.has_table("jobs") or not inspector.has_table("monitoring_configs"):
        raise RuntimeError("Operations migration required: python -m alembic upgrade head")
    if not inspector.has_table("assessment_requests"):
        raise RuntimeError("Assessment migration required: python -m alembic upgrade head")
    if not inspector.has_table("assessment_reports"):
        raise RuntimeError("Local assessment migration required: python -m alembic upgrade head")
    if not all(inspector.has_table(name) for name in ("observation_reviews", "reviewed_assessment_exports")):
        raise RuntimeError("Analyst review migration required: python -m alembic upgrade head")
    if not inspector.has_table("finding_due_dates"):
        raise RuntimeError("Findings migration required: python -m alembic upgrade head")
    if not inspector.has_table("vulnerabilities"):
        raise RuntimeError("Vulnerability migration required: python -m alembic upgrade head")
    if not inspector.has_table("vulnerability_signoffs"):
        raise RuntimeError("Analyst workbench migration required: python -m alembic upgrade head")
    if not all(inspector.has_table(name) for name in ("vapt_reports", "vapt_report_approvals", "vapt_report_artifacts", "vapt_report_events")):
        raise RuntimeError("VAPT reporting migration required: python -m alembic upgrade head")
    if not all(inspector.has_table(name) for name in ("vulnerability_remediations", "remediation_events", "retest_requests", "assessment_closures")):
        raise RuntimeError("Remediation migration required: python -m alembic upgrade head")
    if not all(inspector.has_table(name) for name in ("auth_events", "revoked_tokens", "assessment_closure_reopenings")) or "purged_at" not in {c["name"] for c in inspector.get_columns("authorization_evidence")}:
        raise RuntimeError("Production hardening migration required: python -m alembic upgrade head")
    if not all(inspector.has_table(name) for name in ("scan_ports", "scan_technologies", "scan_observations")):
        raise RuntimeError("Detection migration required (back up first): python -m alembic upgrade head")
    if not all(inspector.has_table(name) for name in ("finding_states", "finding_rechecks", "uptime_checks", "uptime_states", "score_history", "alerts", "alert_preferences")):
        raise RuntimeError("Finding lifecycle migration required (back up first): python -m alembic upgrade head")
    if not all(inspector.has_table(name) for name in ("scan_findings", "vuln_cache")):
        raise RuntimeError("Findings migration required (back up first): python -m alembic upgrade head")
    if not all(inspector.has_table(name) for name in ("scans", "account_tokens", "retired_tables")) or not {
            "owner_id", "removed_at"} <= {c["name"] for c in inspector.get_columns("websites")}:
        raise RuntimeError("Self-service migration required (back up first): python -m alembic upgrade head")
    try:   # a landing page with old prices is only a warning (checkout uses plans.json), but it is logged clearly at every start
        from app.services import site_check
        site_check.log_result()
    except Exception:
        pass
    yield


def create_app() -> FastAPI:
    """Built from ENVIRONMENT: in production there are no API documentation pages and debug output is off."""
    production = environment.is_production()
    environment.apply_logging()
    environment.report_ignored_dev_settings()
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            f"{settings.brand_name} API. Customers sign up, add websites and prove ownership (DNS TXT, file or meta tag); "
            "ownership verification is the only approval step and starts the first scan automatically."
        ),
        lifespan=lifespan,
        debug=False,   # never, in any environment
        docs_url=None if production else "/docs", redoc_url=None if production else "/redoc", openapi_url=None if production else "/openapi.json",
    )
    app.add_middleware(OriginCheckMiddleware)      # innermost of the three: a refusal still gets the CORS and security headers
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "OPTIONS"],     # no DELETE: removals are POSTs (test_cors_methods.py)
        allow_headers=["Content-Type", "X-CSRF-Token", "X-SNWS-Background"],
        max_age=600,
    )
    # Added last so it is outermost and also decorates CORS preflight and error responses.
    app.add_middleware(SecurityHeadersMiddleware)
    for router in (health.router, auth.router, websites.router, admin_users.router, alert_routes.router, billing_routes.router, report_routes.router, webhook_routes.router, branding_routes.router):
        app.include_router(router, prefix="/api/v1")
    return app


app = create_app()
