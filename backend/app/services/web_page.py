"""Did we actually see the website? Follow safe same-site redirects, and name it when we only reached a gate (maintenance, login, firewall, error).

Redirect rules (all must hold, at most MAX_HOPS hops):
  * same site only: the same host (for example http to https), or the pair example.com <-> www.example.com;
  * the target host is covered by the website's verified domain (verifying example.com covers www; verifying www covers only www);
  * never from https down to http; only the default ports (or a port the scan itself found open);
  * a different host is resolved ONCE, checked by the address policy (private and other forbidden addresses refused) and that address is pinned;
    the same host keeps the scan's pinned address.
Anything else is not followed: it stays a note and the page counts as not seen.
"""
import asyncio
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from app.services import domains, ip_policy, pacer as pacing

MAX_HOPS = 3
REDIRECTS = (301, 302, 303, 307, 308)
MAINTENANCE_TITLE = re.compile(r"<title[^>]*>[^<]{0,80}?(maintenance|be right back|be back soon|coming soon|temporarily unavailable)[^<]{0,80}</title>", re.I)
LOGIN_PATH = re.compile(r"(log[-_]?in|sign[-_]?in|sso|auth|wp-login|password)", re.I)
PASSWORD_FIELD = re.compile(r"""<input[^>]+type\s*=\s*["']?password""", re.I)
SAFE_PATH = re.compile(r"^/[!-~]{0,500}$")

# gate -> words. A gate means: we did not see the website's real page.
GATE_WORDS = {
    "maintenance_page": "it showed a maintenance or temporarily-unavailable page",
    "login_required": "it asked for a login before showing anything",
    pacing.BLOCKED_REASON: "it was blocked by the site's firewall",
    "server_error": "the website answered with a server error",
    "no_home_page": "the home page was not found",
    "redirects_elsewhere": "it redirects to an address we do not follow",
    "too_many_redirects": "it redirects too many times",
    "no_answer": "the web server did not answer",
}


@dataclass
class Followed:
    page: object                     # the WebPage we ended on
    host: str
    ip: str
    port: int
    tls: bool
    hops: list = field(default_factory=list)     # ["https://www.example.com/"]
    stopped: str | None = None       # why a redirect was not followed
    target: str | None = None        # the address we did not follow


def same_site(current: str, target: str) -> bool:
    return target == current or target == f"www.{current}" or current == f"www.{target}"


def next_hop(host: str, port: int, tls: bool, path: str, location: str, verified: str, open_ports=()) -> tuple:
    """((host, port, tls, path), None) when the redirect may be followed, else (None, address we will not follow)."""
    base = f"{'https' if tls else 'http'}://{host}{'' if port == (443 if tls else 80) else f':{port}'}{path}"
    try:
        parsed = urlsplit(urljoin(base, str(location or "").strip()))
        new_port = parsed.port
    except ValueError:
        return None, str(location)[:200]
    shown = f"{parsed.scheme}://{parsed.netloc}"[:200]
    target = (parsed.hostname or "").lower().rstrip(".")
    new_tls = parsed.scheme == "https"
    if parsed.scheme not in ("http", "https") or parsed.username or parsed.password or not target:
        return None, shown
    new_port = new_port or (443 if new_tls else 80)
    if not same_site(host, target) or not domains.covers(verified, target):
        return None, shown
    if tls and not new_tls:
        return None, shown
    if new_port not in (80, 443) and new_port not in set(open_ports):
        return None, shown
    new_path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
    if not SAFE_PATH.match(new_path):
        return None, shown
    return (target, new_port, new_tls, new_path), None


async def follow(page, *, host: str, ip: str, port: int, tls: bool, verified: str, fetch_page, resolve=None, open_ports=(), guard=None, pinned: dict | None = None) -> Followed:
    """`fetch_page(ip, port, host, tls, path)` returns a WebPage or None. `pinned`: host -> address already resolved in this scan."""
    resolve = resolve or ip_policy.resolve_public
    pinned = pinned if pinned is not None else {}
    pinned.setdefault(host, ip)
    out = Followed(page, host, ip, port, tls)
    path, seen = "/", {(host, port, tls, "/")}
    while out.page is not None and out.page.status in REDIRECTS:
        location = (out.page.headers or {}).get("location", "")
        step, refused = next_hop(out.host, out.port, out.tls, path, location, verified, open_ports)
        if step is None:
            out.stopped, out.target = "redirects_elsewhere", refused
            return out
        if len(out.hops) >= MAX_HOPS or step in seen:
            out.stopped, out.target = "too_many_redirects", f"{'https' if step[2] else 'http'}://{step[0]}"
            return out
        seen.add(step)
        new_host, new_port, new_tls, path = step
        if guard is not None:
            guard.check()
        address = pinned.get(new_host)
        if address is None:
            try:
                answers = await asyncio.to_thread(resolve, new_host)
                address = answers[0]
            except (ip_policy.Blocked, IndexError, OSError):
                out.stopped, out.target = "redirects_elsewhere", new_host
                return out
            if ":" in address:
                out.stopped, out.target = "redirects_elsewhere", new_host
                return out
            pinned[new_host] = address
        nxt = await fetch_page(address, new_port, new_host, new_tls, path)
        if nxt is None:
            out.stopped, out.target = "no_answer", new_host
            return out
        out.hops.append(f"{'https' if new_tls else 'http'}://{new_host}{'' if new_port in (80, 443) else f':{new_port}'}{path[:100]}")
        out.page, out.host, out.ip, out.port, out.tls = nxt, new_host, address, new_port, new_tls
    return out


def gate(page, stopped: str | None = None) -> str | None:
    """None when we saw a real page, else the reason we did not."""
    if page is None:
        return "no_answer"
    if stopped:
        return stopped
    status = page.status or 0
    kind = pacing.classify(status, page.headers, page.body)
    if kind in (pacing.RATE_LIMITED, pacing.BLOCKED, pacing.REFUSED):
        return pacing.BLOCKED_REASON
    if kind == pacing.AUTH:
        return "login_required"
    if status == 503:
        return "maintenance_page"
    if status in REDIRECTS:
        return "login_required" if LOGIN_PATH.search((page.headers or {}).get("location", "")) else "redirects_elsewhere"
    if status in (404, 410):
        return "no_home_page"
    if status >= 400:
        return "server_error"
    body = page.body or ""
    if len(body) < 20000 and MAINTENANCE_TITLE.search(body):
        return "maintenance_page"
    return None


def looks_like_login(page) -> bool:
    """A real page that is only a way in: its security settings are checked, what lies behind it is not."""
    return page is not None and 200 <= (page.status or 0) < 300 and bool(PASSWORD_FIELD.search((page.body or "")[:200_000]))
