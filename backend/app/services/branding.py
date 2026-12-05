"""Report branding for plans whose `report` includes "white_label". The plan is checked here, on the server.

A logo is accepted only as PNG or JPEG, judged from its bytes (never the file name or a declared type). SVG is not accepted:
it can carry scripts. Nothing is decoded or converted; the size is read from the image header."""
import base64
import binascii
import struct

from app.core.time import utc_now
from app.models.admin import Admin
from app.models.branding import ReportBranding
from app.services import plans

MAX_LOGO_BYTES = 200 * 1024
MIN_SIDE, MAX_SIDE = 16, 2000
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
JPEG_SIZE_MARKERS = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}


class BrandingError(ValueError):
    pass


def included(account: Admin) -> bool:
    return "white_label" in plans.get(account.plan).get("report", [])


def _png_size(data: bytes) -> tuple[int, int] | None:
    if len(data) < 33 or data[12:16] != b"IHDR" or b"IEND" not in data[-16:]:
        return None
    return struct.unpack(">II", data[16:24])


def _jpeg_size(data: bytes) -> tuple[int, int] | None:
    if not data.rstrip(b"\x00").endswith(b"\xff\xd9"):
        return None
    i = 2
    while i + 9 <= len(data):
        if data[i] != 0xFF:
            return None
        marker = data[i + 1]
        if marker == 0xFF:
            i += 1
            continue
        if marker in JPEG_SIZE_MARKERS:
            height, width = struct.unpack(">HH", data[i + 5:i + 9])
            return width, height
        i += 2 + max(2, struct.unpack(">H", data[i + 2:i + 4])[0])
    return None


def read_logo(encoded: str) -> tuple[bytes, str]:
    try:
        data = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        raise BrandingError("The logo could not be read. Choose a PNG or JPEG file.") from None
    if len(data) > MAX_LOGO_BYTES:
        raise BrandingError("The logo is larger than 200 KB. Make it smaller and try again.")
    if data.startswith(PNG_MAGIC):
        kind, size = "image/png", _png_size(data)
    elif data.startswith(b"\xff\xd8\xff"):
        kind, size = "image/jpeg", _jpeg_size(data)
    else:
        raise BrandingError("Only PNG and JPEG logos are accepted (not SVG or other types).")
    if size is None:
        raise BrandingError("That image looks damaged or incomplete. Save it again as PNG or JPEG.")
    if not all(MIN_SIDE <= side <= MAX_SIDE for side in size):
        raise BrandingError(f"The logo must be between {MIN_SIDE} and {MAX_SIDE} pixels on each side.")
    return data, kind


def clean_name(name: str) -> str:
    name = " ".join("".join(c for c in (name or "") if c.isprintable()).split())
    if not 2 <= len(name) <= 80:
        raise BrandingError("Enter the company name to show on reports (2 to 80 characters).")
    return name


def save(db, account: Admin, name: str, logo: str | None, remove_logo: bool, powered_by: bool) -> ReportBranding:
    """`logo` None keeps the saved one. Everything is checked before anything changes."""
    name = clean_name(name)
    new = read_logo(logo) if logo else None
    row = db.get(ReportBranding, account.id)
    if row is None:
        row = ReportBranding(account_id=account.id)
        db.add(row)
    row.company_name, row.powered_by, row.updated_at = name, powered_by, utc_now()
    if new:
        row.logo, row.logo_type = new
    elif remove_logo:
        row.logo = row.logo_type = None
    return row


def view(db, account: Admin) -> dict:
    allowed = included(account)
    row = db.get(ReportBranding, account.id)
    saved = None
    if row is not None:
        saved = {"company_name": row.company_name, "powered_by": row.powered_by,
                 "logo": f"data:{row.logo_type};base64,{base64.b64encode(row.logo).decode()}" if row.logo else None}
    return {"included": allowed, "branding": saved, "active": allowed and saved is not None, "max_logo_bytes": MAX_LOGO_BYTES}
