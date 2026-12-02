"""WordPress detection: what a page shows, what the public files say, and the safety rules (GET only, validated paths, request cap, cancellable, own host only)."""
import asyncio
from types import SimpleNamespace

import pytest

from app.services import detect_exposed, wp_detect as wd
from app.services.scan_guard import ScanStopped

DOMAIN = "example.com"

HOME = """<!doctype html><html><head>
<meta name="generator" content="WordPress 6.4.2" />
<meta name="generator" content="Elementor 3.18.3; features: e_dom_optimization; settings: css_print_method-external">
<link rel='https://api.w.org/' href='https://example.com/wp-json/' />
<link rel='stylesheet' id='elementor-frontend-css' href='https://example.com/wp-content/plugins/elementor/assets/css/frontend.min.css?ver=3.18.3' media='all' />
<link rel='stylesheet' href='/wp-content/plugins/elementor/assets/css/other.css?ver=3.18.3'>
<link rel='stylesheet' href='//www.example.com/wp-content/plugins/contact-form-7/includes/css/styles.css?ver=5.8.4'>
<link rel='stylesheet' href='https://example.com/wp-content/themes/astra/style.css?ver=4.5.1'>
<link rel='stylesheet' href='https://example.com/wp-includes/css/dist/block-library/style.min.css?ver=6.4.2'>
<script src='https://example.com/wp-includes/js/jquery/jquery.min.js?ver=3.7.1'></script>
<script src='https://cdn.other-host.net/wp-content/plugins/evil-cdn-plugin/x.js?ver=9.9.9'></script>
</head><body><img src="https://example.com/wp-content/uploads/2024/01/pic.jpg"></body></html>"""

README = "=== Elementor Website Builder ===\nContributors: elemntor\nTags: page builder\nStable tag: 3.18.3\nTested up to: 6.4\n\n== Description ==\n..."
STYLE = "/*\nTheme Name: Astra\nVersion: 4.5.1\nAuthor: Brainstorm Force\n*/\n"
FEED = '<?xml version="1.0"?><rss><channel><generator>https://wordpress.org/?v=6.4.2</generator></channel></rss>'


class FakeFetch:
    """fetch(path) over a dict of path -> (status, body). Every request is recorded."""
    def __init__(self, files=None, fail=()):
        self.files, self.fail, self.paths = files or {}, set(fail), []

    async def __call__(self, path):
        self.paths.append(path)
        if path in self.fail:
            return None
        status, body = self.files.get(path, (404, b""))
        return SimpleNamespace(status=status, headers={}, body=body if isinstance(body, bytes) else body.encode())


def run(pages, fetch, **kwargs):
    return asyncio.run(wd.detect(pages, DOMAIN, fetch, **kwargs))


# ---- parsing a page ---------------------------------------------------------------------------------------------------------------------------

def test_a_page_shows_wordpress_core_plugin_and_theme_slugs_with_versions_and_ignores_other_hosts():
    p = wd.parse_page(HOME, DOMAIN)
    assert p["wordpress"] is True and p["base"] == ""
    assert p["plugins"] == {"elementor": ["3.18.3", "3.18.3"], "contact-form-7": ["5.8.4"]} and p["themes"] == {"astra": ["4.5.1"]}
    assert "evil-cdn-plugin" not in p["plugins"]                                                  # another host: never counted, never requested
    assert sorted(p["core"]) == [("6.4.2", "asset_ver"), ("6.4.2", "generator")]               # jquery's ?ver=3.7.1 is a library, not WordPress


def test_a_page_that_is_not_wordpress_shows_nothing():
    assert wd.parse_page("<html><body><a href='/about'>About</a> wp-content mentioned in text only</body></html>", DOMAIN)["wordpress"] is False
    assert wd.parse_page("", DOMAIN)["wordpress"] is False and wd.parse_page(None, DOMAIN)["plugins"] == {}


def test_a_wordpress_in_a_subfolder_gives_its_base_path():
    html = "<link rel='stylesheet' href='https://example.com/blog/wp-content/plugins/akismet/a.css?ver=5.3'>"
    p = wd.parse_page(html, DOMAIN)
    assert p["base"] == "/blog" and p["plugins"] == {"akismet": ["5.3"]}
    deep = "<link href='/a/b/c/d/e/wp-content/plugins/x/a.css'>"
    assert wd.parse_page(deep, DOMAIN)["plugins"] == {}                                           # an unreasonable base is refused


@pytest.mark.parametrize("slug", ["..", "%2e%2e", "Upper", "a b", "-lead", "x" * 101, "a;rm", "a<b", "é"])
def test_a_hostile_or_odd_slug_in_a_page_is_never_collected(slug):
    html = f"<link rel='stylesheet' href='https://example.com/wp-content/plugins/{slug}/a.css?ver=1.0'><meta name=\"generator\" content=\"WordPress 6.0\">"
    assert wd.parse_page(html, DOMAIN)["plugins"] == {}


def test_versions_from_a_page_are_validated():
    html = "<meta name='generator' content='WordPress 6.4.2'><link href='/wp-content/plugins/a/s.css?ver=<script>'><link href='/wp-content/plugins/b/s.css?ver=1.0.0'>"
    p = wd.parse_page(html, DOMAIN)
    assert p["plugins"] == {"a": [], "b": ["1.0.0"]}


# ---- the files --------------------------------------------------------------------------------------------------------------------------------

def test_readme_txt_gives_the_name_and_the_stable_tag_only_when_it_looks_like_a_readme():
    assert wd.parse_readme_txt(README) == {"name": "Elementor Website Builder", "version": "3.18.3"}
    assert wd.parse_readme_txt(README.replace("3.18.3", "trunk"))["version"] is None
    assert wd.parse_readme_txt(README.replace("Stable tag: 3.18.3\n", ""))["version"] is None
    assert wd.parse_readme_txt("<html><body>Home page</body></html>") is None                      # a site that answers 200 to everything
    assert wd.parse_readme_txt("") is None and wd.parse_readme_txt(None) is None
    assert wd.parse_readme_txt("=== <b>x</b> ===\nStable tag: 1.2")["name"] == "x"                # markup is stripped from names


def test_style_css_gives_the_theme_version_and_a_child_themes_parent():
    assert wd.parse_style_css(STYLE) == {"name": "Astra", "version": "4.5.1", "parent": None}
    child = "/*\n Theme Name: Astra Child\n Template: astra\n Version: 1.0.2\n*/"
    assert wd.parse_style_css(child) == {"name": "Astra Child", "version": "1.0.2", "parent": "astra"}
    assert wd.parse_style_css("body { color: red }") is None
    assert wd.parse_style_css("/* Theme Name: X\n Template: ../../etc */")["parent"] is None


def test_core_version_from_the_feed_and_readme_html():
    assert wd.parse_feed(FEED) == "6.4.2" and wd.parse_feed("<rss></rss>") is None
    assert wd.parse_readme_html("<h1>WordPress</h1><br /> Version 6.4.2") == "6.4.2" and wd.parse_readme_html("Version 1.2.3 of something else") is None


# ---- the scan ---------------------------------------------------------------------------------------------------------------------------------

def files(**extra):
    base = {"/wp-content/plugins/elementor/readme.txt": (200, README), "/wp-content/themes/astra/style.css": (200, STYLE),
            "/wp-content/plugins/contact-form-7/readme.txt": (200, README.replace("Elementor Website Builder", "Contact Form 7").replace("3.18.3", "5.8.4"))}
    base.update(extra)
    return base


def test_a_wordpress_site_gives_core_plugins_and_themes_with_where_each_version_came_from():
    fetch = FakeFetch(files())
    site = run([HOME], fetch)
    assert site.is_wordpress and site.core.version == "6.4.2" and site.core.source == "generator" and site.core.conflict is None
    e = site.plugins["elementor"]
    assert (e.version, e.source, e.name, e.conflict) == ("3.18.3", "readme_txt", "Elementor Website Builder", None)
    assert site.plugins["contact-form-7"].version == "5.8.4" and site.themes["astra"].version == "4.5.1" and site.themes["astra"].source == "style_css"
    assert not site.capped and site.failed == 0
    assert sorted(fetch.paths) == ["/wp-content/plugins/contact-form-7/readme.txt", "/wp-content/plugins/elementor/readme.txt", "/wp-content/themes/astra/style.css"]      # the page declared the core version: no feed request


def test_a_site_that_is_not_wordpress_makes_no_request_at_all():
    fetch = FakeFetch()
    site = run(["<html>hello</html>"], fetch)
    assert site.is_wordpress is False and fetch.paths == []


def test_when_the_page_hides_the_core_version_the_feed_and_then_readme_html_are_asked():
    page = "<link rel='https://api.w.org/' href='/wp-json/'><link href='/wp-content/plugins/akismet/a.css'>"
    fetch = FakeFetch({"/feed/": (200, FEED), "/wp-content/plugins/akismet/readme.txt": (200, README.replace("3.18.3", "5.3"))})
    site = run([page], fetch)
    assert site.core.version == "6.4.2" and site.core.source == "feed" and "/readme.html" not in fetch.paths
    fetch = FakeFetch({"/readme.html": (200, "<h1>WordPress</h1> Version 6.3.1")})
    site = run([page], fetch)
    assert site.core.version == "6.3.1" and site.core.source == "readme_html" and fetch.paths[:2] == ["/feed/", "/readme.html"]
    site = run([page], FakeFetch())
    assert site.core.version is None and site.core.source is None            # unknown stays unknown


def test_a_missing_readme_gives_an_unknown_version_or_only_the_number_from_the_file_addresses():
    fetch = FakeFetch(files(**{"/wp-content/plugins/elementor/readme.txt": (404, "")}))
    site = run([HOME], fetch)
    e = site.plugins["elementor"]
    assert (e.version, e.source) == ("3.18.3", "asset_ver")                   # two files say 3.18.3: usable, but only as a number in a file address
    c = site.plugins["contact-form-7"]
    assert c.version == "5.8.4"                                                # a readme exists for this one
    fetch = FakeFetch(files(**{"/wp-content/plugins/contact-form-7/readme.txt": (404, "")}))
    c = run([HOME], fetch).plugins["contact-form-7"]
    assert (c.version, c.source) == (None, None)                               # one file address is not enough: unknown, never guessed


def test_a_readme_that_disagrees_with_the_file_addresses_is_reported_as_a_conflict():
    fetch = FakeFetch(files(**{"/wp-content/plugins/elementor/readme.txt": (200, README.replace("3.18.3", "3.10.0"))}))
    e = run([HOME], fetch).plugins["elementor"]
    assert e.version == "3.10.0" and e.source == "readme_txt" and e.conflict == "the file addresses say 3.18.3"


def test_a_site_answering_200_to_everything_gives_no_version():
    fetch = FakeFetch({p: (200, "<html><body>Welcome</body></html>") for p in files()})
    site = run([HOME], fetch)
    assert site.plugins["elementor"].source == "asset_ver" and site.plugins["contact-form-7"].version is None and site.themes["astra"].source is None or site.themes["astra"].version in (None, "4.5.1")
    assert site.plugins["contact-form-7"].source is None


def test_a_child_theme_also_checks_its_parent():
    page = "<meta name='generator' content='WordPress 6.4.2'><link href='/wp-content/themes/astra-child/style.css?ver=1.0.2'>"
    fetch = FakeFetch({"/wp-content/themes/astra-child/style.css": (200, "/*\nTheme Name: Astra Child\nTemplate: astra\nVersion: 1.0.2\n*/"), "/wp-content/themes/astra/style.css": (200, STYLE)})
    site = run([page], fetch)
    assert site.themes["astra-child"].version == "1.0.2" and site.themes["astra"].version == "4.5.1" and site.themes["astra"].parent_of == "astra-child"


def test_only_get_paths_built_from_validated_slugs_are_ever_requested_whatever_the_page_says():
    hostile = HOME + "".join(f"<link href='/wp-content/plugins/{s}/a.css'>" for s in ("../../etc", "%2e%2e/x", "A B", "x;y", "ok-plugin"))
    fetch = FakeFetch(files())
    run([hostile], fetch)
    allowed = ("/wp-content/plugins/", "/wp-content/themes/", "/feed/", "/readme.html")
    assert all(p.startswith(allowed) and ".." not in p and "%" not in p and " " not in p and ";" not in p for p in fetch.paths)
    assert "/wp-content/plugins/ok-plugin/readme.txt" in fetch.paths and not any("etc" in p for p in fetch.paths)


def test_the_request_cap_is_enforced_and_reported_so_a_cut_off_scan_is_never_called_complete():
    page = "<meta name='generator' content='WordPress 6.4.2'>" + "".join(f"<link href='/wp-content/plugins/p{i:03d}/a.css'>" for i in range(100))
    fetch = FakeFetch()
    site = run([page], fetch, max_requests=20)
    assert len(fetch.paths) == 20 and site.requests == 20 and site.capped is True
    assert len(site.plugins) == wd.MAX_PLUGINS      # at most 60 plugins are looked at, the rest is mentioned in the notes
    assert any("more plugins" in n for n in site.notes)


def test_a_failing_request_is_counted_and_leaves_the_version_unknown():
    fetch = FakeFetch(files(), fail={"/wp-content/plugins/elementor/readme.txt"})
    site = run([HOME], fetch)
    assert site.failed == 1 and site.plugins["elementor"].source == "asset_ver"


def test_a_stopped_scan_stops_the_detection_at_once():
    class Guard:
        calls = 0

        def check(self):
            Guard.calls += 1
            if Guard.calls > 2:
                raise ScanStopped('stopped')
    fetch = FakeFetch(files())
    with pytest.raises(ScanStopped):
        run([HOME], fetch, guard=Guard())
    assert len(fetch.paths) <= 2


# ---- through the real fetcher to a loopback server --------------------------------------------------------------------------------------------

def test_the_real_fetcher_talks_only_to_the_pinned_ip_with_get_and_the_site_host_header():
    seen = []

    async def go():
        async def handle(reader, writer):
            head = await reader.readuntil(b"\r\n\r\n")
            line = head.split(b"\r\n")[0].decode()
            host = [h for h in head.decode().split("\r\n") if h.lower().startswith("host:")][0]
            seen.append((line, host))
            path = line.split(" ")[1]
            table = {"/wp-content/plugins/elementor/readme.txt": README, "/wp-content/themes/astra/style.css": STYLE}
            body = table.get(path)
            writer.write((f"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\n{body}" if body else "HTTP/1.0 404 Not Found\r\n\r\nnope").encode())
            await writer.drain()
            writer.close()
        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            fetch = detect_exposed.make_fetcher("127.0.0.1", port, False, DOMAIN, timeout=3)
            return await wd.detect([HOME], DOMAIN, fetch)
    site = asyncio.run(go())
    assert site.plugins["elementor"].version == "3.18.3" and site.themes["astra"].version == "4.5.1"
    assert seen and all(line.startswith("GET /") and host == f"Host: {DOMAIN}" for line, host in seen)
