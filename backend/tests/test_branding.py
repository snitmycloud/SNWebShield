"""White-label reports: plan checked on the server, logos judged by their bytes, own account only."""
import base64
import struct
import zlib

import pytest
from sqlalchemy import select

from app.db.session import SessionLocal
from app.models.admin import Admin
from app.models.branding import ReportBranding
from app.models.jobs import ExecutionEvent
from account_helpers import account_headers
from test_monitor import client  # noqa: F401  (fixture)

B = "/api/v1/branding"


def chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


def png(width=64, height=32, extra=b"", pixels=None):
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) + extra
            + chunk(b"IDAT", zlib.compress(b"\x00") if pixels is None else pixels) + chunk(b"IEND", b""))


def segment(marker, data):
    return bytes([0xFF, marker]) + struct.pack(">H", len(data) + 2) + data


def jpeg(width=64, height=32, extra=b""):
    return (b"\xff\xd8" + extra + segment(0xDB, b"\x00" + b"\x01" * 64) + segment(0xC0, struct.pack(">BHH", 8, height, width) + b"\x01\x01\x11\x00")
            + segment(0xDA, b"\x01\x01\x00\x00\x3f\x00") + b"\x12\xff\x00\x34\xff\xd0\x56" + b"\xff\xd9")


def b64(data):
    return base64.b64encode(data).decode()


def save(client, headers, name="Acme Security", **extra):
    return client.put(B, headers=headers, json={"company_name": name, **extra})


@pytest.mark.parametrize("plan", ["free", "pro"])
def test_only_the_business_plan_can_save_branding(client, plan):
    account_id, _, headers = account_headers(client, plan=plan)
    refused = save(client, headers)
    assert refused.status_code == 402 and "Business" in refused.json()["detail"]["message"]
    assert client.get(B, headers=headers).json()["included"] is False
    with SessionLocal() as db:
        assert db.get(ReportBranding, account_id) is None


@pytest.mark.parametrize("image, kind", [(png(), "image/png"), (jpeg(), "image/jpeg")])
def test_a_png_or_jpeg_logo_is_saved_and_returned(client, image, kind):
    account_id, _, headers = account_headers(client, plan="business")
    body = save(client, headers, logo=b64(image)).json()
    assert body["active"] is True and body["branding"]["has_logo"] is True and "logo" not in body["branding"] and body["branding"]["powered_by"] is True
    served = client.get(f"{B}/logo", headers=headers)
    assert served.content == image and served.headers["content-type"] == kind
    kept = save(client, headers, name="New name", powered_by=False).json()["branding"]      # no logo sent: the saved one stays
    assert kept["has_logo"] and kept["company_name"] == "New name" and kept["powered_by"] is False
    assert save(client, headers, remove_logo=True).json()["branding"]["has_logo"] is False
    assert client.get(f"{B}/logo", headers=headers).status_code == 404
    with SessionLocal() as db:
        assert db.scalar(select(ExecutionEvent.id).where(ExecutionEvent.action == "branding_saved", ExecutionEvent.actor_id == account_id).limit(1))


@pytest.mark.parametrize("data", [b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>", b"GIF89a" + b"0" * 40,
                                  b"\x89PNG\r\n\x1a\n" + b"<script>", png()[:-12], png(4000, 40), png(8, 8), jpeg()[:-2], jpeg(9000, 20),
                                  png(extra=chunk(b"tEXt", b"0" * (200 * 1024))),
                                  png() + b"<script>", png() + b"\x00", jpeg() + b"PK\x03\x04", jpeg() + b"\x00", jpeg() + jpeg(),
                                  png(pixels=zlib.compress(b"\x00") + b"hidden"), png(extra=chunk(b"ABCD", b"x"))],
                         ids=["svg", "gif", "png-header-only", "png-cut", "png-too-wide", "png-too-small", "jpeg-cut", "jpeg-too-wide", "over-200kb",
                              "png-trailing", "png-trailing-zero", "jpeg-trailing", "jpeg-trailing-zero", "two-jpegs", "png-hidden-in-pixels", "png-unknown-critical"])
def test_other_damaged_or_oversized_files_are_refused_and_nothing_changes(client, data):
    account_id, _, headers = account_headers(client, plan="business")
    assert save(client, headers, logo=b64(data)).status_code == 422
    with SessionLocal() as db:
        assert db.get(ReportBranding, account_id) is None


def test_bad_base64_names_and_extra_fields_are_refused(client):
    _, _, headers = account_headers(client, plan="business")
    assert save(client, headers, logo="not base64!").status_code == 422
    assert save(client, headers, name=" a ").status_code == 422
    assert save(client, headers, name="x" * 81).status_code == 422
    assert save(client, headers, account_id=1).status_code == 422


def test_each_account_sees_only_its_own_and_changes_need_csrf(client):
    _, _, first = account_headers(client, plan="business")
    _, _, second = account_headers(client, plan="business")
    save(client, first, logo=b64(png()))
    assert client.get(B, headers=second).json()["branding"] is None
    client.post(f"{B}/remove", headers=second)
    assert client.get(B, headers=first).json()["branding"]["company_name"] == "Acme Security"
    client.cookies.clear()
    assert save(client, {"Cookie": first["Cookie"]}).status_code == 403
    assert client.get(B).status_code == 401


def test_after_a_downgrade_it_is_not_used_and_can_still_be_removed(client):
    account_id, _, headers = account_headers(client, plan="business")
    save(client, headers)
    with SessionLocal() as db:
        db.get(Admin, account_id).plan = "pro"
        db.commit()
    body = client.get(B, headers=headers).json()
    assert body["active"] is False and body["branding"]["company_name"] == "Acme Security"
    assert save(client, headers).status_code == 402
    assert client.post(f"{B}/remove", headers=headers).json()["branding"] is None


def test_the_logo_is_served_only_as_an_image_with_locked_down_headers(client):
    _, _, headers = account_headers(client, plan="business")
    save(client, headers, logo=b64(png()))
    served = client.get(f"{B}/logo", headers=headers)
    assert served.headers["content-type"] == "image/png" and served.headers["x-content-type-options"] == "nosniff"
    assert served.headers["content-security-policy"].startswith("default-src 'none'; sandbox")
    assert served.headers["content-disposition"].startswith("attachment") and "no-store" in served.headers["cache-control"]


def test_a_logo_is_only_visible_to_its_own_account(client):
    owner, _, first = account_headers(client, plan="business")
    _, _, second = account_headers(client, plan="business")
    _, _, staff = account_headers(client, "admin")
    save(client, first, logo=b64(png()))
    assert client.get(f"{B}/logo", headers=second).status_code == 404 and client.get(f"{B}/logo", headers=staff).status_code == 404
    assert client.get(f"{B}/logo/{owner}", headers=second).status_code == 404      # there is no address by id
    client.cookies.clear()
    assert client.get(f"{B}/logo").status_code == 401


@pytest.mark.parametrize("kind, stored", [("text/html", b"<script>alert(1)</script>"), ("image/png", b"<html>"), ("image/svg+xml", b"<svg/>")])
def test_a_stored_row_that_is_not_an_accepted_image_is_never_served(client, kind, stored):
    account_id, _, headers = account_headers(client, plan="business")
    save(client, headers)
    with SessionLocal() as db:
        row = db.get(ReportBranding, account_id)
        row.logo, row.logo_type = stored, kind
        db.commit()
    assert client.get(f"{B}/logo", headers=headers).status_code == 404
    assert client.get(B, headers=headers).json()["branding"]["has_logo"] is False


@pytest.mark.parametrize("image, clean", [
    (png(extra=chunk(b"tEXt", b"Author\x00SECRET-GPS") + chunk(b"eXIf", b"SECRET-GPS") + chunk(b"iCCP", b"SECRET-GPS")), png()),
    (jpeg(extra=segment(0xE0, b"JFIF\x00SECRET-GPS") + segment(0xE1, b"Exif\x00\x00SECRET-GPS") + segment(0xFE, b"SECRET-GPS")), jpeg())],
    ids=["png", "jpeg"])
def test_metadata_is_stripped_and_the_picture_data_is_kept_exactly(client, image, clean):
    _, _, headers = account_headers(client, plan="business")
    assert save(client, headers, logo=b64(image)).status_code == 200
    served = client.get(f"{B}/logo", headers=headers).content
    assert served == clean and b"SECRET" not in served
