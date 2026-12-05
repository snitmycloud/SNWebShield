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


def png(width=64, height=32, extra=b""):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"\x00")) + extra + chunk(b"IEND", b""))


def jpeg(width=64, height=32):
    return (b"\xff\xd8" + b"\xff\xe0" + struct.pack(">H", 4) + b"ab" + b"\xff\xc0" + struct.pack(">HBHH", 11, 8, height, width)
            + b"\x01\x01\x11\x00" + b"\xff\xd9")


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
    assert body["active"] is True and body["branding"]["logo"] == f"data:{kind};base64,{b64(image)}" and body["branding"]["powered_by"] is True
    kept = save(client, headers, name="New name", powered_by=False).json()["branding"]      # no logo sent: the saved one stays
    assert kept["logo"] and kept["company_name"] == "New name" and kept["powered_by"] is False
    assert save(client, headers, remove_logo=True).json()["branding"]["logo"] is None
    with SessionLocal() as db:
        assert db.scalar(select(ExecutionEvent.id).where(ExecutionEvent.action == "branding_saved", ExecutionEvent.actor_id == account_id).limit(1))


@pytest.mark.parametrize("data", [b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>", b"GIF89a" + b"0" * 40,
                                  b"\x89PNG\r\n\x1a\n" + b"<script>", png()[:-12], png(4000, 40), png(8, 8), jpeg()[:-2], jpeg(9000, 20),
                                  png(extra=b"0" * (200 * 1024))],
                         ids=["svg", "gif", "png-header-only", "png-cut", "png-too-wide", "png-too-small", "jpeg-cut", "jpeg-too-wide", "over-200kb"])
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
    client.delete(B, headers=second)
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
    assert client.delete(B, headers=headers).json()["branding"] is None
