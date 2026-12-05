"""Report branding for plans whose `report` includes "white_label". The plan is checked here, on the server.

A logo is accepted only as PNG or JPEG, judged from its bytes (never the file name or a declared type). SVG is not accepted:
it can carry scripts. The file is rebuilt from the parts needed to draw it, so metadata (EXIF, XMP, comments, text chunks) is not
stored. Anything after the end of the image refuses the whole file. Pixels are never re-encoded."""
import base64
import binascii
import struct
import zlib

from app.core.time import utc_now
from app.models.admin import Admin
from app.models.branding import ReportBranding
from app.services import plans

MAX_LOGO_BYTES = 200 * 1024
MIN_SIDE, MAX_SIDE = 16, 2000
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
PNG_KEEP = {b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"gAMA", b"cHRM", b"sRGB"}     # every other chunk is dropped
MAX_PIXEL_BYTES = MAX_SIDE * MAX_SIDE * 8 + MAX_SIDE * 2
JPEG_SIZE_MARKERS = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}
JPEG_KEEP = JPEG_SIZE_MARKERS | {0xC4, 0xCC, 0xDA, 0xDB, 0xDC, 0xDD}                    # tables, frame and scan segments
JPEG_DROP = {0xE0 + n for n in range(16)} | {0xFE}                                      # application data and comments
LOGO_TYPES = {"image/png": PNG_MAGIC, "image/jpeg": b"\xff\xd8\xff"}


class BrandingError(ValueError):
    pass


def included(account: Admin) -> bool:
    return "white_label" in plans.get(account.plan).get("report", [])


def _clean_png(data: bytes) -> tuple[bytes, tuple[int, int]] | None:
    """The needed chunks only, or None when the file is damaged or has anything after IEND."""
    out, pixels, size, at = [PNG_MAGIC], [], None, len(PNG_MAGIC)
    while at + 12 <= len(data):
        length, kind = struct.unpack(">I4s", data[at:at + 8])
        end = at + 12 + length
        if end > len(data) or struct.unpack(">I", data[end - 4:end])[0] != zlib.crc32(data[at + 4:end - 4]):
            return None
        if size is None:
            if kind != b"IHDR" or length != 13:
                return None
            size = struct.unpack(">II", data[at + 8:at + 16])
        if kind in PNG_KEEP:
            out.append(data[at:end])
        elif not kind[0] & 0x20:            # an unknown chunk that is needed to draw the image
            return None
        if kind == b"IDAT":
            pixels.append(data[at + 8:end - 4])
        at = end
        if kind == b"IEND":
            if at != len(data) or length or not _one_stream(b"".join(pixels)):
                return None
            return b"".join(out), size
    return None


def _one_stream(compressed: bytes) -> bool:
    """The pixel data is exactly one complete compressed stream of a sane size, with nothing hidden after it."""
    stream = zlib.decompressobj()
    try:
        stream.decompress(compressed, MAX_PIXEL_BYTES)
    except zlib.error:
        return False
    return stream.eof and not stream.unused_data and not stream.unconsumed_tail


def _clean_jpeg(data: bytes) -> tuple[bytes, tuple[int, int]] | None:
    """The needed segments only, or None when the file is damaged or has anything after the end-of-image marker."""
    out, size, scanned, at = [b"\xff\xd8"], None, False, 2
    while at + 2 <= len(data):
        if data[at] != 0xFF:
            return None
        marker = data[at + 1]
        if marker == 0xFF:                  # fill byte
            at += 1
            continue
        if marker == 0xD9:
            if at + 2 != len(data) or size is None or not scanned:
                return None
            return b"".join(out + [b"\xff\xd9"]), size
        if at + 4 > len(data):
            return None
        length = struct.unpack(">H", data[at + 2:at + 4])[0]
        end = at + 2 + length
        if length < 2 or end > len(data):
            return None
        segment = data[at:end]
        adobe = marker == 0xEE and length == 14 and segment[4:9] == b"Adobe"     # says how the colours are stored
        if marker in JPEG_KEEP or adobe:
            out.append(segment)
        elif marker not in JPEG_DROP:
            return None
        if marker in JPEG_SIZE_MARKERS:
            if length < 7:
                return None
            height, width = struct.unpack(">HH", segment[5:9])
            size = (width, height)
        at = end
        if marker == 0xDA:                  # compressed picture data runs until the next real marker
            scanned, start = True, at
            while at + 1 < len(data) and not (data[at] == 0xFF and data[at + 1] not in (0x00, 0xFF) and not 0xD0 <= data[at + 1] <= 0xD7):
                at += 1
            out.append(data[start:at])
    return None


def read_logo(encoded: str) -> tuple[bytes, str]:
    try:
        data = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        raise BrandingError("The logo could not be read. Choose a PNG or JPEG file.") from None
    if len(data) > MAX_LOGO_BYTES:
        raise BrandingError("The logo is larger than 200 KB. Make it smaller and try again.")
    if data.startswith(PNG_MAGIC):
        kind, cleaned = "image/png", _clean_png(data)
    elif data.startswith(b"\xff\xd8\xff"):
        kind, cleaned = "image/jpeg", _clean_jpeg(data)
    else:
        raise BrandingError("Only PNG and JPEG logos are accepted (not SVG or other types).")
    if cleaned is None:
        raise BrandingError("That image is damaged, incomplete or has extra data after its end. Save it again as a plain PNG or JPEG.")
    data, size = cleaned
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


def stored_logo(row: ReportBranding | None) -> tuple[bytes, str] | None:
    """The saved logo, only if its type is one we accept and the bytes still look like it."""
    if row is None or not row.logo or row.logo_type not in LOGO_TYPES or not row.logo.startswith(LOGO_TYPES[row.logo_type]):
        return None
    return row.logo, row.logo_type


def view(db, account: Admin) -> dict:
    allowed = included(account)
    row = db.get(ReportBranding, account.id)
    saved = None
    if row is not None:
        saved = {"company_name": row.company_name, "powered_by": row.powered_by, "has_logo": stored_logo(row) is not None}
    return {"included": allowed, "branding": saved, "active": allowed and saved is not None, "max_logo_bytes": MAX_LOGO_BYTES}
