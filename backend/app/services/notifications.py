"""The notification bell: the signed-in account's own alerts (the same events as the email alerts), whether or not email is on.

Only rows owned by the account are ever read or changed, and rows of removed websites are not shown.
"""
from sqlalchemy import func, select, update

from app.core.time import as_utc, utc_now
from app.models.watch import Alert
from app.models.website import Website

SHOWN = 50


def _mine(account_id: int):
    visible = select(Website.id).where(Website.owner_id == account_id, Website.removed_at.is_(None))
    return (Alert.owner_id == account_id, Alert.website_id.in_(visible))


def _view(row: Alert, website: Website) -> dict:
    name = website.name or website.domain or f"website {website.id}"
    prefix = f"[{name}] "
    return {"id": row.id, "type": row.alert_type, "website_id": row.website_id, "website": name,
            "title": row.subject[len(prefix):] if row.subject.startswith(prefix) else row.subject,
            "message": row.message or "", "link": row.link or f"#/websites/{row.website_id}",
            "created_at": as_utc(row.created_at).isoformat(), "read": row.read_at is not None}


def listing(db, account_id: int) -> dict:
    rows = db.execute(select(Alert, Website).join(Website, Website.id == Alert.website_id).where(*_mine(account_id))
                      .order_by(Alert.created_at.desc(), Alert.id.desc()).limit(SHOWN)).all()
    unread = db.scalar(select(func.count()).select_from(Alert).where(*_mine(account_id), Alert.read_at.is_(None))) or 0
    return {"unread": unread, "items": [_view(row, website) for row, website in rows]}


def mark_read(db, account_id: int, notification_id: int) -> bool:
    """False when there is no such notification of this account (someone else's id looks exactly like a missing one)."""
    row = db.scalar(select(Alert).where(Alert.id == notification_id, *_mine(account_id)))
    if row is None:
        return False
    row.read_at = row.read_at or utc_now()
    return True


def mark_all_read(db, account_id: int, up_to: int) -> None:
    """Only up to the newest one the person was shown, so an alert that arrived meanwhile stays unread."""
    db.execute(update(Alert).where(*_mine(account_id), Alert.read_at.is_(None), Alert.id <= up_to)
               .values(read_at=utc_now()).execution_options(synchronize_session=False))
