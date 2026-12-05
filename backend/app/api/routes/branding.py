"""Settings > Report branding. Always the signed-in account's own."""
from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.core.security import get_current_account
from app.db.session import get_db
from app.models.admin import Admin
from app.models.branding import ReportBranding
from app.services import branding, limits
from app.services import job_engine as engine

router = APIRouter(prefix="/branding", tags=["Report branding"])


class Branding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    company_name: str = Field(max_length=200)
    logo: str | None = Field(default=None, max_length=branding.MAX_LOGO_BYTES * 4 // 3 + 8)   # base64; None keeps the saved one
    remove_logo: bool = False
    powered_by: bool = True


@router.get("")
def my_branding(account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    return branding.view(db, account)


LOGO_HEADERS = {"X-Content-Type-Options": "nosniff", "Content-Security-Policy": "default-src 'none'; sandbox; frame-ancestors 'none'",
                "Content-Disposition": "attachment; filename=logo", "Cache-Control": "private, no-store", "Cross-Origin-Resource-Policy": "same-site"}


@router.get("/logo")
def my_logo(account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    """The signed-in account's own logo. There is no id in the address, so nobody else's can be asked for."""
    found = branding.stored_logo(db.get(ReportBranding, account.id))
    if found is None:
        raise HTTPException(404, "No logo is saved")
    return Response(content=found[0], media_type=found[1], headers=LOGO_HEADERS)


@router.put("")
def save_branding(payload: Branding, account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    if not branding.included(account):
        raise limits.refused(402, "plan_feature", limits.info("white_label", "Your own report branding is part of the Business plan.", upgrade=True))
    try:
        row = branding.save(db, account, payload.company_name, payload.logo, payload.remove_logo, payload.powered_by)
    except branding.BrandingError as error:
        raise HTTPException(422, {"code": "branding_not_accepted", "message": str(error)}) from None
    engine.event(db, "branding_saved", actor_id=account.id, detail={"logo": row.logo_type, "powered_by": row.powered_by})
    db.commit()
    return branding.view(db, account)


@router.post("/remove")
def remove_branding(account: Admin = Depends(get_current_account), db: Session = Depends(get_db)):
    row = db.get(ReportBranding, account.id)      # removing is always allowed, also after a downgrade
    if row is not None:
        db.delete(row)
        engine.event(db, "branding_removed", actor_id=account.id)
        db.commit()
    return branding.view(db, account)
