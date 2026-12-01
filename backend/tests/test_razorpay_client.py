"""The Razorpay HTTP client: any error body shape becomes a short RazorpayError; keys never appear in errors or logs."""
import io
import json
import urllib.error

import pytest
from pydantic import SecretStr

from app.core.config import settings
from app.services import razorpay_client as rc

SECRET = "super-secret-key-value-123"


@pytest.fixture(autouse=True)
def keys(monkeypatch):
    monkeypatch.setattr(settings, "razorpay_key_id", "rzp_test_abcdef123")
    monkeypatch.setattr(settings, "razorpay_key_secret", SecretStr(SECRET))


def fail_with(monkeypatch, status, body):
    def boom(request, timeout=None):
        raise urllib.error.HTTPError(request.full_url, status, "err", {}, io.BytesIO(body if isinstance(body, bytes) else json.dumps(body).encode()))
    monkeypatch.setattr(rc.urllib.request, "urlopen", boom)


@pytest.mark.parametrize("body,code,text", [
    ({"error": {"code": "BAD_REQUEST_ERROR", "description": "Plan not found"}}, "BAD_REQUEST_ERROR", "Plan not found"),
    ({"error": "Authentication failed"}, "http_error", "Authentication failed"),
    ({"error": {"description": "only a description"}}, "http_error", "only a description"),
    ({"message": "plain message"}, "http_error", "plain message"),
    ("just a string", "http_error", "just a string"),
    ([{"error": {"code": "X", "description": "in a list"}}], "X", "in a list"),
    ([], "http_error", ""),
    ({"error": None}, "http_error", ""),
    ({"error": 401}, "http_error", ""),
    (b"", "http_error", ""),
    (b"<html><body>Bad gateway</body></html>", "http_error", "<html><body>Bad gateway</body></html>"),
    (b"\xff\xfe\x00 not utf8", "http_error", None),
])
def test_any_error_body_shape_gives_a_short_error_and_never_crashes(monkeypatch, body, code, text):
    fail_with(monkeypatch, 401, body)
    with pytest.raises(rc.RazorpayError) as caught:
        rc._http("GET", "/plans", None)
    assert caught.value.code == code and caught.value.status == 401
    if text is not None:
        assert str(caught.value) == (text or code)
    assert len(str(caught.value)) <= 200 and len(caught.value.code) <= 40


def test_a_huge_body_is_cut_short(monkeypatch):
    fail_with(monkeypatch, 500, {"error": {"code": "C" * 500, "description": "d" * 5000}})
    with pytest.raises(rc.RazorpayError) as caught:
        rc._http("GET", "/plans", None)
    assert len(caught.value.code) == 40 and len(str(caught.value)) == 200


def test_keys_echoed_by_the_service_are_removed_from_the_error(monkeypatch):
    fail_with(monkeypatch, 401, {"error": {"code": "BAD_REQUEST_ERROR", "description": f"bad key rzp_test_abcdef123 / {SECRET}"}})
    with pytest.raises(rc.RazorpayError) as caught:
        rc._http("GET", "/plans", None)
    text = str(caught.value) + repr(caught.value)
    assert SECRET not in text and "rzp_test_abcdef123" not in text and "***" in text


def test_a_network_failure_is_unreachable_without_details(monkeypatch):
    def boom(request, timeout=None):
        raise OSError(f"cannot reach with {SECRET}")
    monkeypatch.setattr(rc.urllib.request, "urlopen", boom)
    with pytest.raises(rc.RazorpayError) as caught:
        rc._http("GET", "/plans", None)
    assert caught.value.code == "unreachable" and SECRET not in str(caught.value)


def test_the_check_command_reports_a_401_in_plain_words_without_keys(monkeypatch, capsys):
    from app.cli import razorpay_check
    fail_with(monkeypatch, 401, {"error": "Authentication failed"})
    assert razorpay_check.main(["--create"]) == 2
    out = capsys.readouterr().out
    assert "refused" in out and SECRET not in out and "rzp_test_abcdef123" not in out
