"""The rename to the new brand: one source for the name, and websites verified under the old name keep working."""
import pytest

from app.core.config import BRAND_FILE, VERIFY_PREFIXES, Settings, settings
from app.services import mailer, mfa, ownership, scanner_identity

TOKEN = "0123456789abcdef0123456789abcdef"


def page(status=200, body=""):
    return ownership.Fetched(status, body, "")


def serving(files):
    """A fake site: path -> body; anything else is 404. Remembers what was asked for."""
    asked = []

    def fetch(host, path):
        asked.append(path)
        return page(200, files[path]) if path in files else page(404)

    fetch.asked = asked
    return fetch


def test_the_name_and_domain_come_from_one_file():
    assert (settings.brand_name, settings.brand_short, settings.site_domain) == (BRAND_FILE["name"], BRAND_FILE["short"], BRAND_FILE["domain"])
    assert (settings.brand_name, settings.site_domain) == ("Cyberssn", "cyberssn.com")
    assert VERIFY_PREFIXES == ("cyberssn", "snwebshield")
    assert scanner_identity.USER_AGENT == f"Cyberssn-Scanner/{settings.app_version} (+https://cyberssn.com/scanner)"
    assert mfa.ISSUER == "Cyberssn"


def test_the_sender_and_message_id_use_the_brand_and_domain(monkeypatch):
    monkeypatch.setattr(settings, "smtp_sender", "")
    message = mailer._message("a@example.com", "Subject", "Body")
    assert message["From"] == "Cyberssn <no-reply@cyberssn.com>" and message["Message-ID"].endswith("@cyberssn.com>")


@pytest.mark.parametrize("bad", ["Evil\r\nBcc: x@y", "<b>x</b>", "", "a" * 60])
def test_a_brand_name_that_could_break_a_header_or_page_is_refused(bad):
    with pytest.raises(ValueError):
        Settings(brand_name=bad, jwt_secret_key=settings.jwt_secret_key)


def test_new_instructions_use_only_the_new_name():
    assert ownership.txt_value(TOKEN) == f"cyberssn-verify={TOKEN}"
    assert ownership.file_path(TOKEN) == f"/.well-known/cyberssn-{TOKEN}.txt"
    assert ownership.meta_tag(TOKEN) == f'<meta name="cyberssn-verify" content="{TOKEN}">'


@pytest.mark.parametrize("prefix", ["cyberssn", "snwebshield"])
def test_dns_accepts_both_names(prefix):
    assert ownership.check_dns("example.com", TOKEN, lookup=lambda d: ["v=spf1 -all", f"{prefix}-verify={TOKEN}"]).ok


@pytest.mark.parametrize("prefix", ["cyberssn", "snwebshield"])
def test_meta_tag_accepts_both_names(prefix):
    body = f'<html><head><meta name="{prefix}-verify" content="{TOKEN}"></head></html>'
    assert ownership.check_meta("example.com", TOKEN, fetch=lambda h, p: page(200, body)).ok


@pytest.mark.parametrize("prefix", ["cyberssn", "snwebshield"])
def test_file_accepts_both_names(prefix):
    fetch = serving({f"/.well-known/{prefix}-{TOKEN}.txt": TOKEN})
    assert ownership.check_file("example.com", TOKEN, fetch=fetch).ok


@pytest.mark.parametrize("record", [f"other-verify={TOKEN}", f"xcyberssn-verify={TOKEN}", "cyberssn-verify=wrong", f"snwebshield-verify={TOKEN}x"])
def test_nothing_else_is_accepted(record):
    assert not ownership.check_dns("example.com", TOKEN, lookup=lambda d: [record]).ok


def test_a_missing_file_is_reported_with_the_new_name():
    result = ownership.check_file("example.com", TOKEN, fetch=serving({}))
    assert result.state == "not_found" and f"cyberssn-{TOKEN}.txt" in result.hint


def test_an_old_file_we_could_not_read_is_never_reported_as_missing():
    def fetch(host, path):
        if "snwebshield" in path:
            raise TimeoutError("https")
        return page(404)

    result = ownership.check_file("example.com", TOKEN, fetch=fetch)
    assert not result.ok and result.state != "not_found"


def test_a_site_that_cannot_be_reached_is_asked_only_once():
    asked = []

    def fetch(host, path):
        asked.append(path)
        raise ownership.NoHttps("refused")

    assert ownership.check_file("example.com", TOKEN, fetch=fetch).state == "no_https" and len(asked) == 1
