"""Report a wrong result (owners) and the review list (administrators); exploit data status (administrators)."""
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.api.routes.websites import _owned, _visible
from app.core.security import get_current_account, require_platform_admin
from app.db.session import get_db
from app.models.admin import Admin
from app.models.intel import FindingReport
from app.services import finding_reports, intel

router = APIRouter(tags=["Reports"])


class ReportIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(max_length=20)
    comment: str = Field(default="", max_length=2000)


class ReviewIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: str = Field(max_length=20)
    note: str = Field(default="", max_length=2000)


@router.post("/websites/{website_id}/findings/{fingerprint}/report", status_code=201)
def report_finding(website_id: int, fingerprint: str, payload: ReportIn, account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    """Only the owner. The fingerprint must be a finding of one of this website's scans."""
    website = _owned(db, account, website_id)
    if not (1 <= len(fingerprint) <= 64):
        raise HTTPException(404, "Finding not found")
    report = finding_reports.submit(db, account, website, fingerprint, payload.reason, payload.comment)
    db.commit()
    return finding_reports.view(report)


@router.get("/websites/{website_id}/finding-reports")
def my_reports(website_id: int, account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    website = _visible(db, account, website_id)
    return {"reports": finding_reports.mine(db, account, website.id)}


# ---- administrator ---------------------------------------------------------------------------------------------------------------------------

@router.get("/admin/finding-reports")
def review_list(status: str | None = Query(default=None, max_length=20), check_id: str | None = Query(default=None, max_length=120),
                cve: str | None = Query(default=None, max_length=40), limit: int = Query(default=200, ge=1, le=500),
                admin: Admin = Depends(require_platform_admin), db: Session = Depends(get_db)):
    return finding_reports.admin_list(db, status=status, check_id=check_id, cve=cve, limit=limit)


@router.get("/admin/finding-reports/export", response_class=PlainTextResponse)
def review_export(status: str | None = Query(default=None, max_length=20), admin: Admin = Depends(require_platform_admin), db: Session = Depends(get_db)):
    return PlainTextResponse(finding_reports.export_csv(db, status), media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": 'attachment; filename="finding-reports.csv"'})


@router.post("/admin/finding-reports/{report_id}/review")
def review_report(report_id: int, payload: ReviewIn, admin: Admin = Depends(require_platform_admin), db: Session = Depends(get_db)):
    report = db.get(FindingReport, report_id)
    if report is None:
        raise HTTPException(404, "Report not found")
    finding_reports.review(db, admin, report, payload.status, payload.note)
    db.commit()
    return finding_reports.view(report, admin=True)


@router.get("/admin/intel")
def exploit_data(admin: Admin = Depends(require_platform_admin), db: Session = Depends(get_db)):
    """When the KEV list and the EPSS scores were last updated, how many records, and whether they are stale (older than 7 days or never loaded)."""
    return intel.source_states(db)


@router.get("/admin/distro-data")
def distro_data_state(admin: Admin = Depends(require_platform_admin), db: Session = Depends(get_db)):
    """Ubuntu security data used to decide whether a CVE is fixed in the package a server runs: freshness, records, last error."""
    from app.services import distro_data, wordfence_data
    return {**distro_data.state_view(db), **wordfence_data.state_view(db)}

