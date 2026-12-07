"""Domain ownership verification: the only approval step.

Three methods, the owner picks one:
* DNS TXT  - `<prefix>-verify=<token>` on the domain (looked up through this machine's DNS resolver).
* File     - https://<domain>/.well-known/<prefix>-<token>.txt containing the token.
* Meta tag - <meta name="<prefix>-verify" content="<token>"> on https://<domain>/.
  <prefix> is the current brand's; the prefixes of earlier names are accepted too (config.VERIFY_PREFIXES).

Web checks are hardened: the host is resolved once and every answer must be a public address (no private,
metadata or own-server addresses), the connection is pinned to that address, HTTPS certificates are verified
for the host name, redirects are followed only within the same host over HTTPS (re-validated each hop), and at
most 256 KB is read. Responses are untrusted data: they are compared, cut short and stripped of control
characters before being shown back.
"""
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from html.parser import HTMLParser
import http.client
import socket
import ssl
from urllib.parse import urljoin, urlsplit

from sqlalchemy import select

from app.core import environment
from app.core.config import VERIFY_PREFIXES, settings
from app.core.time import as_utc, utc_now
from app.models.admin import Admin
from app.models.website import Website
from app.services import domains, ip_policy

MAX_BODY = 256 * 1024
MAX_REDIRECTS = 3
PREFIX = VERIFY_PREFIXES[0]
META_NAME = f"{PREFIX}-verify"
META_NAMES = tuple(f"{prefix}-verify" for prefix in VERIFY_PREFIXES)
DNS_HINT_NO_HTTPS = ("Your website does not have working HTTPS, so the file and meta-tag methods cannot be used. "
                     "Use the DNS TXT method instead.")


@dataclass
class CheckResult:
    method: str
    state: str  # verified | not_found | no_https | could_not_check | redirected
    expected: str
    found: list[str] = field(default_factory=list)
    message: str = ""
    hint: str = ""

    @property
    def ok(self) -> bool:
        return self.state == "verified"

    def as_dict(self) -> dict:
        return {**asdict(self), "ok": self.ok}


def _clean(text: str, limit: int = 200) -> str:
    text = "".join(c if c.isprintable() else " " for c in str(text)).strip()
    return text[:limit] + ("…" if len(text) > limit else "")


def txt_value(token: str, prefix: str = PREFIX) -> str:
    return f"{prefix}-verify={token}"


def file_path(token: str, prefix: str = PREFIX) -> str:
    return f"/.well-known/{prefix}-{token}.txt"


def meta_tag(token: str) -> str:
    return f'<meta name="{META_NAME}" content="{token}">'


def counterpart(domain: str) -> str | None:
    """example.com <-> www.example.com. Only this one pair is ever treated as 'the same site' for a redirect."""
    if not domain or domain.count(".") < 1:
        return None
    return domain[4:] if domain.startswith("www.") else f"www.{domain}"


def instructions(website: Website) -> dict:
    token, domain = website.verification_token, website.domain
    return {
        "dns": {"record_type": "TXT", "host": domain, "value": txt_value(token),
                "note": "Add this TXT record at your DNS provider. Changes can take a few minutes to appear."},
        "file": {"url": f"https://{domain}{file_path(token)}", "content": token, "file_name": f"{PREFIX}-{token}.txt",
                 "folder": "/.well-known/",
                 "note": "Upload a plain text file at exactly this address containing only the code. Needs working HTTPS."},
        "meta": {"page": f"https://{domain}/", "tag": meta_tag(token),
                 "note": "Put this tag inside the <head> of your homepage. Needs working HTTPS."},
    }


# --- DNS -----------------------------------------------------------------------------------------

def _dns_txt(domain: str) -> list[str]:
    import dns.exception
    import dns.resolver
    resolver = dns.resolver.Resolver()  # this machine's configured resolvers; never a third-party DoH service
    resolver.lifetime = 6.0
    try:
        answer = resolver.resolve(domain, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except (dns.resolver.NoNameservers, dns.exception.Timeout) as error:
        raise TimeoutError("dns") from error
    return [b"".join(record.strings).decode("utf-8", "replace") for record in answer]


def check_dns(domain: str, token: str, lookup=_dns_txt) -> CheckResult:
    expected = txt_value(token)
    try:
        records = lookup(domain)
    except Exception:
        return CheckResult("dns", "could_not_check", expected, [],
                           "We could not look up your DNS records right now.", "Wait a minute and click Verify again.")
    found = [_clean(r) for r in records[:10]]
    accepted = {txt_value(token, prefix) for prefix in VERIFY_PREFIXES}
    if any(r.strip() in accepted for r in records):
        return CheckResult("dns", "verified", expected, found, "DNS TXT record found. Ownership confirmed.")
    ours = [r for r in found if r.startswith(tuple(f"{name}=" for name in META_NAMES))]
    if ours:
        return CheckResult("dns", "not_found", expected, found,
                           f"We found a {settings.brand_name} TXT record, but its code does not match this website.",
                           "Replace it with the exact value shown, including the code.")
    return CheckResult("dns", "not_found", expected, found,
                       "No matching TXT record was found on " + domain + ".",
                       "Add the TXT record exactly as shown. DNS changes can take a few minutes (sometimes longer) to appear.")


# --- HTTPS ---------------------------------------------------------------------------------------

class NoHttps(Exception):
    pass


class _PinnedHTTPS(http.client.HTTPSConnection):
    """Connects to a pre-approved IP while verifying the certificate for the real host name."""

    def __init__(self, host, ip, timeout):
        super().__init__(host, 443, timeout=timeout, context=ssl.create_default_context())
        self._pinned_ip = ip

    def connect(self):
        sock = socket.create_connection((self._pinned_ip, 443), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


@dataclass
class Fetched:
    status: int
    body: str
    final_url: str
    redirected_to: str | None = None


def fetch_https(host: str, path: str) -> Fetched:
    """GET https://host/path. Raises ip_policy.Blocked, NoHttps or TimeoutError."""
    url = f"https://{host}{path}"
    for _ in range(MAX_REDIRECTS + 1):
        ip = ip_policy.resolve_public(host)[0]
        connection = _PinnedHTTPS(host, ip, settings.ownership_http_timeout_seconds)
        try:
            connection.request("GET", path, headers={"Host": host, "User-Agent": f"{settings.brand_short}-Verify/1.0",
                                                     "Accept": "text/html,text/plain;q=0.9,*/*;q=0.1"})
            response = connection.getresponse()
            body = response.read(MAX_BODY + 1)[:MAX_BODY]
            status, location = response.status, response.getheader("Location")
        except (ssl.SSLCertVerificationError, ssl.SSLError, ssl.CertificateError) as error:
            raise NoHttps("certificate") from error
        except ConnectionRefusedError as error:
            raise NoHttps("refused") from error
        except (socket.timeout, TimeoutError) as error:
            raise TimeoutError("https") from error
        except OSError as error:
            raise NoHttps("connect") from error
        finally:
            connection.close()
        text = body.decode("utf-8", "replace")
        if status in (301, 302, 303, 307, 308) and location:
            target = urljoin(url, location.strip())
            parts = urlsplit(target)
            if parts.scheme != "https" or (parts.hostname or "").lower().rstrip(".") != host or parts.port not in (None, 443):
                return Fetched(status, "", url, redirected_to=_clean(target, 300))
            path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
            url = target
            continue
        return Fetched(status, text, url)
    return Fetched(310, "", url, redirected_to="too many redirects")


def _web_failure(method: str, expected: str, error: Exception) -> CheckResult:
    if isinstance(error, ip_policy.Blocked):
        if error.code == "dns_lookup_failed":
            return CheckResult(method, "could_not_check", expected, [], "We could not find this domain in DNS.",
                               "Check the spelling, or wait if the domain is new.")
        return CheckResult(method, "could_not_check", expected, [],
                           "This domain points to a private or reserved network address, which we will not contact.",
                           "Make sure the domain points to your public website.")
    if isinstance(error, NoHttps):
        reason = {"certificate": "its HTTPS certificate is not valid for this name",
                  "refused": "nothing answers on the HTTPS port (443)"}.get(str(error), "we could not open an HTTPS connection")
        return CheckResult(method, "no_https", expected, [], f"We could not check your website because {reason}.",
                           DNS_HINT_NO_HTTPS)
    return CheckResult(method, "no_https" if isinstance(error, TimeoutError) else "could_not_check", expected, [],
                       "Your website did not answer over HTTPS in time.", DNS_HINT_NO_HTTPS)


def _no_address_hint(result: CheckResult, domain: str, error: Exception) -> CheckResult:
    """A bare domain often has no address of its own while www does: say so instead of "check the spelling"."""
    if isinstance(error, ip_policy.Blocked) and error.code == "dns_lookup_failed" and not domain.startswith("www."):
        result.message = f"{domain} has no address in DNS, so there is no page to read there."
        result.hint = f"If your website opens at www.{domain}, add www.{domain} as the website, or use the DNS TXT method."
    return result


def _redirected(method: str, expected: str, fetched: Fetched, domain: str) -> CheckResult:
    return CheckResult(method, "redirected", expected, [f"Redirected to {fetched.redirected_to}"],
                       f"https://{domain} redirects to another address, so we could not read the page there.",
                       f"Add the website exactly as it redirects (for example the www version), or use the DNS TXT method.")


def _redirect_host(result: CheckResult) -> str:
    text = (result.found or [""])[0].split("Redirected to ", 1)[-1]
    return (urlsplit(text).hostname or "").lower().rstrip(".")


def _follow_counterpart(single, method: str, domain: str, token: str, fetch) -> CheckResult:
    """Run a web check. If the site only redirects to its www/bare counterpart, check both and explain what happened.

    Only the exact pair example.com <-> www.example.com is considered, and the counterpart is fetched with the same hardened,
    public-address-only, same-host-only fetcher. Any other redirect keeps the old advice (add the site as it redirects).
    """
    first = single(domain, token, fetch)
    if first.state != "redirected":
        return first
    other = counterpart(domain)
    if not other or _redirect_host(first) != other:
        return first
    second = single(other, token, fetch)
    if second.ok:
        return CheckResult(method, "verified", first.expected, second.found,
                           f"{domain} redirects to {other}, and the code was found there. Ownership confirmed.")
    if second.state == "redirected" and _redirect_host(second) == domain:
        return CheckResult(method, "redirected", first.expected, [f"{domain} redirects to {other}, which redirects back to {domain}"],
                           f"{domain} and {other} redirect to each other, so neither one shows the page we need to read.",
                           "Put the file (or tag) on the version that does NOT redirect, or use the DNS TXT method.")
    return CheckResult(method, second.state, first.expected, second.found,
                       f"{domain} redirects to {other}. We checked both addresses. " + second.message,
                       second.hint or f"Put the code on https://{other}, or use the DNS TXT method.")


def check_file(domain: str, token: str, fetch=fetch_https) -> CheckResult:
    return _follow_counterpart(_check_file_at, "file", domain, token, fetch)


def check_meta(domain: str, token: str, fetch=fetch_https) -> CheckResult:
    return _follow_counterpart(_check_meta_at, "meta", domain, token, fetch)


def _check_file_at(domain: str, token: str, fetch=fetch_https) -> CheckResult:
    """The file under the current name, then under earlier names. When none verifies, a place we COULD NOT check is reported as that,
    never as "not found": an owner who still has the old file must not lose verification because one request failed."""
    results = []
    for prefix in VERIFY_PREFIXES:
        result = _check_one_file(domain, token, file_path(token, prefix), fetch)
        if result.ok:
            return result
        results.append(result)
        if result.state not in ("not_found", "redirected"):     # the site itself could not be reached: another name changes nothing
            break
    return next((r for r in results if r.state != "not_found"), results[0])


def _check_one_file(domain: str, token: str, path: str, fetch) -> CheckResult:
    expected = token
    try:
        fetched = fetch(domain, path)
    except Exception as error:
        return _no_address_hint(_web_failure("file", expected, error), domain, error)
    if fetched.redirected_to:
        return _redirected("file", expected, fetched, domain)
    first_line = fetched.body.strip().splitlines()[0] if fetched.body.strip() else ""
    found = [f"HTTP {fetched.status}" + (f": {_clean(first_line, 120)}" if first_line else " (empty)")]
    if fetched.status == 200 and fetched.body.strip() == token:
        return CheckResult("file", "verified", expected, found, "Verification file found. Ownership confirmed.")
    if fetched.status == 404:
        message = "The verification file was not found (the server answered 404 Not Found)."
    elif fetched.status == 200:
        message = "The address answered, but the file does not contain only the verification code."
    else:
        message = f"The server answered HTTP {fetched.status} instead of the file."
    return CheckResult("file", "not_found", expected, found, message,
                       f"Create the file at https://{domain}{path} containing only the code.")


class _MetaFinder(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.values = []

    def handle_starttag(self, tag, attrs):
        if tag == "meta":
            values = {k.lower(): (v or "") for k, v in attrs}
            if values.get("name", "").strip().lower() in META_NAMES:
                self.values.append(values.get("content", ""))


def _check_meta_at(domain: str, token: str, fetch=fetch_https) -> CheckResult:
    expected = meta_tag(token)
    try:
        fetched = fetch(domain, "/")
    except Exception as error:
        return _no_address_hint(_web_failure("meta", expected, error), domain, error)
    if fetched.redirected_to:
        return _redirected("meta", expected, fetched, domain)
    if fetched.status != 200:
        return CheckResult("meta", "not_found", expected, [f"HTTP {fetched.status}"],
                           f"Your homepage answered HTTP {fetched.status}, so we could not read it.",
                           "Make sure https://" + domain + "/ loads, then try again.")
    finder = _MetaFinder()
    try:
        finder.feed(fetched.body)
    except Exception:
        pass
    found = [meta_tag(_clean(v, 80)) for v in finder.values[:5]]
    if any(v.strip() == token for v in finder.values):
        return CheckResult("meta", "verified", expected, found, "Meta tag found. Ownership confirmed.")
    if found:
        return CheckResult("meta", "not_found", expected, found,
                           f"We found a {settings.brand_name} meta tag, but its code does not match this website.",
                           "Replace it with the exact tag shown.")
    return CheckResult("meta", "not_found", expected, [f"No {META_NAME} meta tag on the homepage"],
                       "The verification meta tag was not found on your homepage.",
                       "Add the tag inside <head>. If your site caches pages, clear the cache, then try again.")


CHECKS = {"dns": check_dns, "file": check_file, "meta": check_meta}


def run_check(website: Website, method: str) -> CheckResult:
    return CHECKS[method](website.domain, website.verification_token)


# --- Coverage and re-checks ------------------------------------------------------------------------

def covering_website(db, website: Website) -> Website | None:
    """A verified website of the same owner whose verification covers this one (example.com covers shop.example.com)."""
    if not website.owner_id or not website.domain:
        return None
    candidates = domains.parents(website.domain)
    if not candidates:
        return None
    for parent in db.scalars(select(Website).where(Website.owner_id == website.owner_id, Website.domain.in_(candidates),
                                                   Website.verification_status == "verified",
                                                   Website.removed_at.is_(None))):
        # A test target proves nothing about its subdomains, so it never covers them.
        if parent.verification_method not in ("parent", "test_target") and domains.covers(parent.domain, website.domain):
            return parent
    return None


def record(website: Website, result: CheckResult, now=None) -> None:
    now = now or utc_now()
    website.verification_result = {**result.as_dict(), "checked_at": now.isoformat()}
    if result.ok:
        if website.verification_status != "verified":
            website.verified_at = now
        website.verification_status = "verified"
        website.verification_method = result.method
        website.verification_checked_at = now


# --- Manual verification by an administrator (demo backup) --------------------------------------------------------

MANUAL_HOURS = 24
MANUAL_LABEL = "Manually verified by admin"
MANUAL_REASON_MIN = 20
CONSENT_METHODS = {"email": "Email", "written_letter": "Written letter", "in_person": "In person"}
# Words that are not an answer. A name or reason that is only these (or the same few words repeated) is refused.
_FILLER = {"admin", "only", "test", "testing", "tests", "demo", "ok", "okay", "none", "na", "n/a", "nil", "owner", "me", "self", "myself", "yes", "no",
           "company", "name", "asdf", "qwerty", "xxx", "abc", "temp", "temporary", "just", "because", "needed", "need", "for", "the", "a", "is", "i", "am"}


MANUAL_REAL_WORDS = 5
# Phrases that stand in for an answer, wherever they appear in the reason.
_PLACEHOLDER = (r"\badmin[\s-]*only\b", r"\bi\s*(am|'m|m)\s+(the\s+)?(real\s+)?owner\b", r"\bi\s+am\s+agreed\b", r"\b(just|only)\s+(a\s+|for\s+)?test(ing)?\b",
                r"\btest(ing)?\s+(only|purposes?)\b", r"\bdemo\s+only\b", r"\blorem\s+ipsum\b")
PRODUCTION_REFUSAL = "Manual verification is switched off in production. Verify the website with a DNS record, a file or a meta tag."


def _real_words(words: list[str]) -> set[str]:
    """Different words of two or more letters that could be a word (they have a vowel): "xx", "123" and "asdfg hjkl" do not count."""
    import re
    return {w for w in words if re.fullmatch(r"[a-z][a-z']+", w) and re.search(r"[aeiouy]", w)}


def _words(text: str) -> list[str]:
    import re
    return re.findall(r"[a-z0-9']+", (text or "").lower())


def manual_details_problem(owner_name: str, consent_method: str, reason: str) -> tuple[str, str] | None:
    """The details an administrator must give to verify a website by hand. Returns (field, plain message) for the first problem, or None.

    Required: who the owner is (a person or company name), how they consented (email, written letter or in person) and a real reason of
    at least 20 characters. "admin only", "test", "demo" and the like are not reasons and are refused."""
    name = (owner_name or "").strip()
    squashed = "".join(c for c in name.lower() if c.isalnum())   # "n/a" -> "na"
    if len(name) < 2 or len(name) > 120 or not any(c.isalpha() for c in name) or squashed in _FILLER or all(w in _FILLER for w in _words(name)):
        return "owner_name", "Enter the name of the website's owner or their company (not \"admin\", \"test\" or \"owner\")."
    if consent_method not in CONSENT_METHODS:
        return "consent_method", "Say how the owner gave consent: email, written letter or in person."
    text = (reason or "").strip()
    words = _words(text)
    useful = [w for w in words if w not in _FILLER]
    if len(text) < MANUAL_REASON_MIN or len(text) > 300:
        return "reason", f"Write a reason of at least {MANUAL_REASON_MIN} characters (at most 300) that says what the owner agreed to."
    import re
    placeholder = any(re.search(pattern, text, re.IGNORECASE) for pattern in _PLACEHOLDER)
    if placeholder or len(_real_words(words)) < MANUAL_REAL_WORDS or len(useful) < 2:
        return "reason", "That is not a reason. Say what the owner agreed to, for example: \"Owner Asha Rao emailed on 26 Nov to allow a scan for the customer demo.\""
    return None


def manual_expires_at(website: Website) -> datetime | None:
    try:
        return as_utc(datetime.fromisoformat((website.verification_result or {}).get("expires_at")))
    except (TypeError, ValueError):
        return None


def manual_expired(website: Website, now=None) -> bool:
    """A manual verification past its 24 hours, or one with no readable expiry (fail closed)."""
    if website.verification_method != "manual" or website.verification_status != "verified":
        return False
    if environment.is_production():
        return True      # production accepts only DNS, file and meta-tag verification: a manual one counts as ended
    expires = manual_expires_at(website)
    return expires is None or expires <= (now or utc_now())


def has_valid_verification(db, website: Website, now=None) -> bool:
    """Read-only: is this website verified RIGHT NOW? The stored status must be `verified`, a manual verification must not have run out
    (the status is only switched to `lost` when something next touches the website), the owner must be an active account, and a test
    target must still be on the approved list. The monitor, the scheduler and the uptime checks use this before touching a website."""
    now = now or utc_now()
    if website.removed_at is not None or not website.owner_id or not website.domain or website.verification_status != "verified":
        return False
    owner = db.get(Admin, website.owner_id)
    if owner is None or not owner.running:
        return False
    if website.verification_method == "manual":
        return not manual_expired(website, now)
    if website.verification_method == "test_target":
        return website.domain in settings.approved_test_targets and owner.role == "admin"
    return True


def expire_manual(website: Website, now=None) -> bool:
    """Turn an expired manual verification into `lost` (scans pause). Returns True if it changed."""
    now = now or utc_now()
    if not manual_expired(website, now):
        return False
    website.verification_status = "lost"
    website.verification_result = {**(website.verification_result or {}), "ok": False, "state": "not_found",
                                    "message": PRODUCTION_REFUSAL if environment.is_production() else "The administrator's manual verification has expired (it lasts 24 hours).",
                                    "hint": "Verify this website with DNS, a file or a meta tag to keep scanning it.", "checked_at": now.isoformat()}
    return True


def grant_manual(website: Website, admin: Admin, reason: str, now=None, *, owner_name: str = "", consent_method: str = "") -> dict:
    """Mark the website verified by an administrator for 24 hours. The caller has already checked the role and writes the audit event."""
    now = now or utc_now()
    expires = now + timedelta(hours=MANUAL_HOURS)
    website.verification_status, website.verification_method = "verified", "manual"
    website.verified_at = website.verification_checked_at = now
    website.verification_result = {
        "ok": True, "method": "manual", "state": "verified", "expected": "", "found": [], "label": MANUAL_LABEL,
        "message": f"{MANUAL_LABEL} until {expires.strftime('%d %b %Y, %H:%M')} UTC.", "hint": "",
        "granted_by_id": admin.id, "granted_by": admin.full_name or admin.email, "reason": reason.strip(), "granted_at": now.isoformat(),
        "owner_name": owner_name.strip(), "consent_method": consent_method, "consent_label": CONSENT_METHODS.get(consent_method, ""),
        "expires_at": expires.isoformat(), "checked_at": now.isoformat()}
    return website.verification_result


def mark_covered(website: Website, parent: Website, now=None) -> None:
    now = now or utc_now()
    result = CheckResult("parent", "verified", parent.domain, [parent.domain],
                         f"Covered by your verified domain {parent.domain}.")
    record(website, result, now)


def ensure_verified(db, website: Website, now=None) -> tuple[bool, str]:
    """Re-check ownership before a scan (cached for OWNERSHIP_CACHE_HOURS). Returns (allowed, reason_code).

    A definite failure marks the website `lost`, which pauses scans until the owner fixes it. A check that
    could not be performed refuses this scan but does not change the status (fail closed, no false alarm).
    """
    now = now or utc_now()
    if website.verification_status != "verified":
        return False, "not_verified"
    if website.verification_method == "manual":
        owner = db.get(Admin, website.owner_id) if website.owner_id else None
        if expire_manual(website, now) or owner is None or not owner.running:
            return False, "verification_lost"
        return True, "manual"
    if website.verification_method == "test_target":
        # No DNS proof exists for a test target: it is allowed only while the domain is on the fixed approved list
        # and its owner is a currently active admin account.
        owner = db.get(Admin, website.owner_id) if website.owner_id else None
        if (website.domain in settings.approved_test_targets and owner is not None
                and owner.is_active and owner.role == "admin"):
            return True, "test_target"
        return False, "not_verified"
    if website.verification_method == "parent":
        parent = covering_website(db, website)
        if parent is None:
            website.verification_status = "lost"
            website.verification_result = {**(website.verification_result or {}), "ok": False, "state": "not_found",
                                            "message": "The parent domain that covered this website is no longer verified.",
                                            "hint": "Verify this website directly, or re-verify the parent domain.",
                                            "checked_at": now.isoformat()}
            return False, "verification_lost"
        allowed, reason = ensure_verified(db, parent, now)
        if allowed:
            website.verification_checked_at = now
        elif reason == "verification_lost":
            website.verification_status = "lost"
        return allowed, reason
    fresh = website.verification_checked_at and as_utc(website.verification_checked_at) > now - timedelta(
        hours=settings.ownership_cache_hours)
    if fresh:
        return True, "cached"
    result = run_check(website, website.verification_method)
    if result.ok:
        record(website, result, now)
        return True, "rechecked"
    if result.state in ("could_not_check", "no_https"):
        # The site or DNS did not answer: we cannot tell, so refuse this scan without declaring the proof gone.
        return False, "could_not_recheck"
    website.verification_status = "lost"
    website.verification_result = {**result.as_dict(), "checked_at": now.isoformat(),
                                   "message": "We could no longer find your verification. " + result.message}
    return False, "verification_lost"
