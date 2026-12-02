"""WordPress detection: core, plugins and themes, with versions where the site shows them. PASSIVE and safe.

What it reads:
  * the home page the scan already fetched (no crawling): asset paths under /wp-content/plugins/<slug>/ and /wp-content/themes/<slug>/ and their `?ver=` values,
    the generator meta tag, /wp-includes/ files that carry the core version;
  * a few single GETs of PUBLIC files, on the verified site only, through the scan's one pinned IP: /feed/ (core generator), /readme.html (core version),
    /wp-content/plugins/<slug>/readme.txt ("Stable tag") and /wp-content/themes/<slug>/style.css (the theme header), only for slugs the page itself showed.
What it never does: guess plugin names, probe a list of popular plugins, log in, submit anything, follow redirects, or contact another host.

Safety rules (tested):
  * Only GET, only paths this module builds itself from a slug that matched `[a-z0-9][a-z0-9._-]{0,99}` (so `..`, encoded dots, spaces, slashes and upper case never reach a request).
  * At most MAX_REQUESTS requests per scan, a small concurrency, cancellable (the scan guard is checked before every request).
  * Everything from the site is untrusted data: versions and names are validated and clipped, and a file only counts when its content looks right (a site that answers
    200 to everything gives no version).
  * A version we cannot read stays unknown. Unknown is never "safe" and never "confirmed".
"""
import asyncio
import re
from collections import Counter
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlparse

MAX_REQUESTS = 120
MAX_PLUGINS = 60
MAX_THEMES = 10
CONCURRENCY = 4
MAX_BASE_DEPTH = 3

SLUG = re.compile(r"^[a-z0-9][a-z0-9._-]{0,99}$")
VERSION = re.compile(r"^[0-9][0-9A-Za-z._+~-]{0,40}$")
BASE = re.compile(r"^(?:/[A-Za-z0-9_-]{1,40}){0,%d}$" % MAX_BASE_DEPTH)
MAX_URLS = 3000
URL_REACH = 300
LEFT_STOP = frozenset("\"'()<>= \t\r\n\f")
RIGHT_STOP = frozenset("\"'()<> \t\r\n\f")
MARKERS = ("/wp-content/", "/wp-includes/")
WORDPRESS_HINTS = ("/wp-content/", "/wp-includes/", "api.w.org", "name=\"generator\"", "name='generator'", "name=generator")
GENERATOR = re.compile(r"""<meta[^>]+name\s*=\s*["']generator["'][^>]+content\s*=\s*["']WordPress\s+([0-9][0-9A-Za-z._-]{0,20})["']""", re.I)
GENERATOR_REV = re.compile(r"""<meta[^>]+content\s*=\s*["']WordPress\s+([0-9][0-9A-Za-z._-]{0,20})["'][^>]+name\s*=\s*["']generator["']""", re.I)
API_LINK = re.compile(r"""rel\s*=\s*["']https://api\.w\.org/["']""", re.I)
FEED_GENERATOR = re.compile(r"<generator>\s*https?://wordpress\.org/\?v=([0-9][0-9A-Za-z._-]{0,20})\s*</generator>", re.I)
README_HTML_VERSION = re.compile(r"Version\s+([0-9]+(?:\.[0-9]+){1,3})")
README_HEADER = re.compile(r"^\s*===\s*(.{1,150}?)\s*===", re.M)
STABLE_TAG = re.compile(r"^\s*Stable tag\s*:\s*([^\r\n]{1,60})", re.I | re.M)
THEME_NAME = re.compile(r"^\s*(?:/\*+)?\s*Theme Name\s*:\s*([^\r\n]{1,120})", re.I | re.M)
THEME_VERSION = re.compile(r"^\s*(?:\*\s*)?Version\s*:\s*([^\r\n]{1,60})", re.I | re.M)
THEME_TEMPLATE = re.compile(r"^\s*(?:\*\s*)?Template\s*:\s*([^\r\n]{1,100})", re.I | re.M)
# the only /wp-includes/ files whose ?ver= is the WordPress version itself (others carry the version of a library inside WordPress)
CORE_VER_FILES = ("/wp-includes/css/dist/block-library/style.min.css", "/wp-includes/js/wp-emoji-release.min.js", "/wp-includes/js/wp-embed.min.js",
                  "/wp-includes/css/classic-themes.min.css", "/wp-includes/css/dashicons.min.css")

FILE_SOURCES = ("readme_txt", "style_css", "readme_html", "generator", "feed")      # the site's own declaration: can support a confirmed finding
ASSET_SOURCES = ("asset_ver",)                                                      # a number in a file address: never enough on its own


@dataclass
class Component:
    kind: str                       # plugin | theme | core
    slug: str
    name: str | None = None
    version: str | None = None
    source: str | None = None       # where the version came from (see FILE_SOURCES / ASSET_SOURCES)
    asset_versions: list = field(default_factory=list)
    conflict: str | None = None     # another source names a different version
    parent_of: str | None = None    # for a child theme: the parent's slug

    def as_dict(self) -> dict:
        return {"kind": self.kind, "slug": self.slug, "name": self.name, "version": self.version, "source": self.source,
                "asset_versions": self.asset_versions[:5], "conflict": self.conflict, "parent_of": self.parent_of}


@dataclass
class SiteScan:
    is_wordpress: bool = False
    base: str = ""
    core: Component | None = None
    plugins: dict = field(default_factory=dict)
    themes: dict = field(default_factory=dict)
    requests: int = 0
    failed: int = 0
    capped: bool = False
    notes: list = field(default_factory=list)


# ---- parsing a page ---------------------------------------------------------------------------------------------------------------------------

def _same_site(netloc: str, domain: str) -> bool:
    host = netloc.lower().rsplit("@", 1)[-1].split(":")[0]
    strip = lambda name: name[4:] if name.startswith("www.") else name
    return strip(host) == strip(domain.lower())


def _version(value) -> str | None:
    text = str(value or "").strip().strip("'\"")
    return text if VERSION.match(text) else None


def _asset_urls(text: str) -> list[str]:
    """Every address around "/wp-content/" or "/wp-includes/" in the page: found by looking for the two markers and walking at most 300 characters either way,
    so a hostile page costs a bounded amount of work (no backtracking) and at most MAX_URLS addresses are looked at."""
    found, lowered = [], text.lower()
    for marker in MARKERS:
        position = 0
        while len(found) < MAX_URLS:
            index = lowered.find(marker, position)
            if index < 0:
                break
            start = index
            while start > 0 and index - start < URL_REACH and text[start - 1] not in LEFT_STOP:
                start -= 1
            end = index + len(marker)
            stop = min(len(text), end + URL_REACH)
            while end < stop and text[end] not in RIGHT_STOP:
                end += 1
            found.append(text[start:end])
            position = index + len(marker)
    return found


def parse_page(html: str, domain: str) -> dict:
    """What one page shows: WordPress signals, the base path, plugin and theme slugs with the ?ver= values seen, and the core version where the page declares it.
    Only addresses on the scanned site itself count (a CDN or another host is ignored)."""
    text = (html or "")[:600_000]
    out = {"wordpress": False, "base": None, "plugins": {}, "themes": {}, "core": []}
    lowered = text.lower()
    if not any(hint in lowered for hint in WORDPRESS_HINTS):      # nearly every site that is not WordPress ends here, with no further work
        return out
    if GENERATOR.search(text) or GENERATOR_REV.search(text):
        out["wordpress"] = True
        found = GENERATOR.search(text) or GENERATOR_REV.search(text)
        version = _version(found.group(1))
        if version:
            out["core"].append((version, "generator"))
    if API_LINK.search(text):
        out["wordpress"] = True
    for raw in _asset_urls(text):
        try:
            parsed = urlparse(raw if "://" in raw or raw.startswith("//") else "https://site.invalid" + (raw if raw.startswith("/") else "/" + raw))
        except ValueError:
            continue
        if (parsed.netloc and parsed.netloc != "site.invalid") and not _same_site(parsed.netloc, domain):
            continue
        path = parsed.path
        folder = re.search(r"^(.*?)/wp-(content|includes)/", path)
        if not folder or not BASE.match(folder.group(1)):
            continue
        out["wordpress"] = True
        if out["base"] is None:
            out["base"] = folder.group(1)
        ver = _version((parse_qs(parsed.query).get("ver") or [None])[0])
        item = re.search(r"/wp-content/(plugins|themes)/([^/]+)/", path)
        if item:
            slug = item.group(2)
            if SLUG.match(slug):
                bucket = out["plugins" if item.group(1) == "plugins" else "themes"]
                bucket.setdefault(slug, [])
                if ver:
                    bucket[slug].append(ver)
        elif ver and any(path.endswith(f) for f in CORE_VER_FILES):
            out["core"].append((ver, "asset_ver"))
    return out


def parse_feed(xml: str) -> str | None:
    found = FEED_GENERATOR.search((xml or "")[:20_000])
    return _version(found.group(1)) if found else None


def parse_readme_html(html: str) -> str | None:
    head = (html or "")[:8000]
    found = README_HTML_VERSION.search(head) if "wordpress" in head.lower() else None
    return _version(found.group(1)) if found else None


def _clean_name(value: str) -> str | None:
    """A plugin or theme name from a file on the site (untrusted): markup removed, only plain characters kept, clipped."""
    return re.sub(r"[^\w .,+&'()-]", "", re.sub(r"<[^>]*>", "", value or "")).strip()[:100] or None


def parse_readme_txt(text: str) -> dict | None:
    """{"name", "version"} from a plugin's readme.txt, or None when the file does not look like one (a site answering 200 to everything gives no version).
    `Stable tag: trunk` (or anything that is not a version) gives version None."""
    head = (text or "")[:60_000]
    header = README_HEADER.search(head[:4000])
    if not header:
        return None
    tag = STABLE_TAG.search(head)
    name = _clean_name(header.group(1))
    return {"name": name, "version": _version(tag.group(1)) if tag else None}


def parse_style_css(text: str) -> dict | None:
    head = (text or "")[:8000]
    name = THEME_NAME.search(head)
    if not name:
        return None
    version = THEME_VERSION.search(head)
    template = THEME_TEMPLATE.search(head)
    parent = (template.group(1).strip().lower() if template else None)
    return {"name": _clean_name(name.group(1)), "version": _version(version.group(1)) if version else None,
            "parent": parent if parent and SLUG.match(parent) else None}


# ---- the scan -------------------------------------------------------------------------------------------------------------------------------

def _best_core(candidates: list) -> tuple[str | None, str | None, str | None]:
    """(version, source, conflict). The site's own declarations come before a number in a file address; different answers are reported, not hidden."""
    order = {"generator": 0, "feed": 1, "readme_html": 2, "asset_ver": 3}
    if not candidates:
        return None, None, None
    ranked = sorted(candidates, key=lambda c: order.get(c[1], 9))
    version, source = ranked[0]
    others = sorted({v for v, _ in ranked if v != version})
    return version, source, (f"another source says {', '.join(others)}" if others else None)


def _common(versions: list) -> str | None:
    counted = Counter(versions).most_common(1)
    return counted[0][0] if counted and counted[0][1] >= 2 else None


async def detect(pages: list[str], domain: str, fetch, *, guard=None, max_requests: int = MAX_REQUESTS, concurrency: int = CONCURRENCY) -> SiteScan:
    """`pages`: the HTML of the home page(s) the scan already has. `fetch(path)`: a coroutine returning an object with .status and .body (bytes), or None; it talks
    only to the scan's pinned IP (see detect_exposed.make_fetcher). Returns what the site shows."""
    site = SiteScan()
    seen = [parse_page(page, domain) for page in pages]
    if not any(p["wordpress"] for p in seen):
        return site
    site.is_wordpress = True
    site.base = next((p["base"] for p in seen if p["base"] is not None), "") or ""
    core_candidates = [c for p in seen for c in p["core"]]
    plugin_vers: dict[str, list] = {}
    theme_vers: dict[str, list] = {}
    for p in seen:
        for bucket, target in ((p["plugins"], plugin_vers), (p["themes"], theme_vers)):
            for slug, versions in bucket.items():
                target.setdefault(slug, []).extend(versions)
    limit = asyncio.Semaphore(concurrency)

    async def get(path: str):
        async with limit:
            if guard is not None:
                guard.check()
            if site.requests >= max_requests:
                site.capped = True
                return None
            site.requests += 1
            response = await fetch(path)
            if response is None:
                site.failed += 1
                return None
            return response if response.status == 200 else None

    # core: only when the page did not already declare it
    if not any(s in ("generator", "feed") for _, s in core_candidates):
        body = await get(f"{site.base}/feed/")
        version = parse_feed(body.body.decode("utf-8", "replace")) if body else None
        if version:
            core_candidates.append((version, "feed"))
    if not any(s in ("generator", "feed", "readme_html") for _, s in core_candidates):
        body = await get(f"{site.base}/readme.html")
        version = parse_readme_html(body.body.decode("utf-8", "replace")) if body else None
        if version:
            core_candidates.append((version, "readme_html"))
    version, source, conflict = _best_core(core_candidates)
    site.core = Component("core", "wordpress", "WordPress", version, source, conflict=conflict)

    plugin_slugs = sorted(plugin_vers)[:MAX_PLUGINS]
    theme_slugs = sorted(theme_vers)[:MAX_THEMES]
    if len(plugin_vers) > MAX_PLUGINS or len(theme_vers) > MAX_THEMES:
        site.capped = True
        site.notes.append("The page loads more plugins or themes than we check in one scan.")

    async def plugin(slug):
        comp = Component("plugin", slug, asset_versions=sorted(set(plugin_vers[slug])))
        body = await get(f"{site.base}/wp-content/plugins/{slug}/readme.txt")
        parsed = parse_readme_txt(body.body.decode("utf-8", "replace")) if body else None
        common = _common(plugin_vers[slug])
        if parsed and parsed["version"]:
            comp.name, comp.version, comp.source = parsed["name"], parsed["version"], "readme_txt"
            if common and common != comp.version:
                comp.conflict = f"the file addresses say {common}"
        else:
            comp.name = parsed["name"] if parsed else None
            if common:
                comp.version, comp.source = common, "asset_ver"
        site.plugins[slug] = comp

    async def theme(slug, parent_of=None):
        comp = Component("theme", slug, asset_versions=sorted(set(theme_vers.get(slug, []))), parent_of=parent_of)
        body = await get(f"{site.base}/wp-content/themes/{slug}/style.css")
        parsed = parse_style_css(body.body.decode("utf-8", "replace")) if body else None
        if parsed:
            comp.name = parsed["name"]
            if parsed["version"]:
                comp.version, comp.source = parsed["version"], "style_css"
            if parsed["parent"] and parsed["parent"] != slug and parent_of is None:
                comp.parent_of = None
                site.themes[slug] = comp
                if parsed["parent"] not in theme_vers and len(site.themes) < MAX_THEMES:
                    theme_vers.setdefault(parsed["parent"], [])
                    await theme(parsed["parent"], parent_of=slug)
                return
        if comp.version is None:
            common = _common(theme_vers.get(slug, []))
            if common:
                comp.version, comp.source = common, "asset_ver"
        site.themes[slug] = comp

    tasks = [asyncio.create_task(plugin(s)) for s in plugin_slugs] + [asyncio.create_task(theme(s)) for s in theme_slugs]
    try:
        await asyncio.gather(*tasks)
    except BaseException:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise
    return site
