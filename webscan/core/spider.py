"""A small, polite, breadth-first crawler.

The checks operate on the pages it collects, so a single crawl feeds every
content-based test instead of each test re-fetching the site.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET  # nosec B405: parsing our own fetched sitemap responses
from collections import deque
from dataclasses import dataclass, field
from functools import cached_property
from urllib.parse import parse_qsl, urldefrag, urlparse

from bs4 import BeautifulSoup

from .http import HttpClient, Response, join, same_origin

SKIP_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".avif",
    ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".webm", ".mp3", ".zip",
    ".gz", ".pdf", ".dmg", ".exe",
)

# Body regexes see at most this much of a page, so a pattern that backtracks
# badly on hostile input stays bounded.
MAX_MATCH_CHARS = 1_000_000


@dataclass
class Form:
    action: str
    method: str
    inputs: list[dict[str, str]] = field(default_factory=list)
    page_url: str = ""

    @property
    def field_names(self) -> list[str]:
        return [i.get("name", "") for i in self.inputs if i.get("name")]

    @property
    def has_password(self) -> bool:
        return any(i.get("type", "").lower() == "password" for i in self.inputs)

    @property
    def has_file_upload(self) -> bool:
        return any(i.get("type", "").lower() == "file" for i in self.inputs)


@dataclass
class Page:
    url: str
    response: Response
    soup: BeautifulSoup | None = None
    forms: list[Form] = field(default_factory=list)
    links: list[str] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)

    @property
    def is_html(self) -> bool:
        ctype = self.response.header("Content-Type") or ""
        return "html" in ctype.lower()

    @cached_property
    def body(self) -> str:
        """The part of the response text that checks run their patterns over."""
        return self.response.text[:MAX_MATCH_CHARS]


@dataclass
class CrawlResult:
    pages: list[Page] = field(default_factory=list)
    # Every URL requested, redirectors included: they leave no page of their own.
    requested: list[str] = field(default_factory=list)
    injection_points: set[str] = field(default_factory=set)

    @property
    def root(self) -> Page | None:
        return self.pages[0] if self.pages else None

    @property
    def forms(self) -> list[Form]:
        return [form for page in self.pages for form in page.forms]


def same_site(a: str, b: str) -> bool:
    """Same host, treating ``www.example.com`` and ``example.com`` as one site."""
    host_a, host_b = ((urlparse(url).hostname or "").removeprefix("www.") for url in (a, b))
    return bool(host_a) and host_a == host_b


def landing_url(client: HttpClient, target: str, cookie: str = "", credential_headers: bool = False) -> str:
    """Where ``target`` redirects to, if that is still the same site (http->https, apex->www).

    Checks judge this URL, so an HTTP address that redirects to HTTPS is not
    reported as unencrypted. Credentials follow to the landing host, never from
    HTTPS down to HTTP and never to another site.
    """
    first = client.get(target, cache=True)
    if not first.ok or not same_site(target, first.url):
        return target
    final = urldefrag(first.url)[0]
    downgraded = target.startswith("https://") and not final.startswith("https://")
    if same_origin(target, final) or downgraded or not (cookie or credential_headers):
        return final

    client.bind_credentials(final)
    if cookie:
        client.set_cookie_string(cookie, final)
    # The redirect dropped the credentials, so ``final`` may be a login page:
    # enter the landing origin again where the redirect did, now authenticated.
    entry = next((url for url in first.history if same_origin(url, final)), final)
    again = client.get(entry, cache=True)
    return urldefrag(again.url)[0] if again.ok and same_origin(again.url, final) else final


def _safe_join(base: str, href: str) -> str | None:
    try:
        return join(base, href.strip())
    except ValueError:  # e.g. "http://[bad/": one malformed link must not end the crawl
        return None


def _extract(soup: BeautifulSoup, url: str) -> tuple[list[str], list[str], list[Form]]:
    """The absolute links, script URLs and forms of a document served at ``url``."""
    base_tag = soup.find("base", href=True)
    base = (_safe_join(url, base_tag["href"]) if base_tag else None) or url

    links = [
        _safe_join(base, anchor["href"]) for anchor in soup.find_all(["a", "area"], href=True)
        if not anchor["href"].strip().lower().startswith(("javascript:", "mailto:", "tel:", "#", "data:"))
    ]
    scripts = [_safe_join(base, script["src"]) for script in soup.find_all("script", src=True)]
    forms = []
    for element in soup.find_all("form"):
        # A form without an action submits to its own page, whatever <base> says.
        action = (element.get("action") or "").strip()
        form = Form(
            action=(_safe_join(base, action) if action else None) or url,
            method=(element.get("method") or "GET").upper(),
            page_url=url,
        )
        for field_el in element.find_all(["input", "textarea", "select"]):
            form.inputs.append(
                {
                    "name": field_el.get("name", "") or "",
                    "type": (field_el.get("type") or field_el.name or "").lower(),
                    "id": field_el.get("id", "") or "",
                    "value": field_el.get("value", "") or "",
                }
            )
        forms.append(form)
    return [link for link in links if link], [src for src in scripts if src], forms


def _parse_page(url: str, response: Response) -> Page:
    page = Page(url=url, response=response)
    if not page.is_html or not response.text:
        return page
    page.soup = BeautifulSoup(response.text, "html.parser")
    page.links, page.scripts, page.forms = _extract(page.soup, url)
    return page


def _sitemap_urls(client: HttpClient, sitemap_url: str, _depth: int = 0) -> list[str]:
    """Fetch a sitemap (or sitemap index) and return the page URLs it lists.

    Sitemaps are XML, not HTML, so the normal page parser never extracts links
    from them; this is a dedicated pass so robots.txt sitemaps actually widen
    the crawl instead of consuming a page slot for nothing.
    """
    if _depth > 1:  # a sitemap index pointing at a sitemap index is unusual; bound it
        return []
    try:
        response = client.get(sitemap_url, cache=True)
    except Exception:  # noqa: BLE001
        return []
    if not response.ok or not response.text:
        return []
    try:
        root = ET.fromstring(response.text)  # nosec B314: our own fetched sitemap XML
    except ET.ParseError:
        return []
    tag = root.tag.rsplit("}", 1)[-1]  # strip the XML namespace
    locs = [_safe_join(sitemap_url, el.text) for el in root.iter()
            if el.tag.rsplit("}", 1)[-1] == "loc" and el.text]
    locs = [loc for loc in locs if loc]
    if tag == "sitemapindex":
        urls: list[str] = []
        for loc in locs[:10]:
            if same_origin(sitemap_url, loc):
                urls.extend(_sitemap_urls(client, loc, _depth + 1))
        return urls
    return locs


def _merge_rendered(page: Page, dom: str, url: str) -> None:
    """Union links/forms/scripts discovered in a rendered DOM into ``page``."""
    try:
        soup = BeautifulSoup(dom, "html.parser")
    except Exception:  # noqa: BLE001
        return
    links, scripts, forms = _extract(soup, url)
    page.links = list(dict.fromkeys([*page.links, *links]))
    page.scripts = list(dict.fromkeys([*page.scripts, *scripts]))
    seen_forms = {(f.action, tuple(f.field_names)) for f in page.forms}
    for form in forms:
        key = (form.action, tuple(form.field_names))
        if key not in seen_forms:
            seen_forms.add(key)
            page.forms.append(form)


def crawl(
    client: HttpClient,
    start_url: str,
    max_pages: int = 15,
    max_depth: int = 2,
    render: bool = False,
    respect_robots: bool = False,
) -> CrawlResult:
    result = CrawlResult()
    seen: set[str] = set()
    queue: deque[tuple[str, int]] = deque([(start_url, 0)])

    policy = None
    if respect_robots:
        from .robots import RobotsPolicy
        policy = RobotsPolicy.fetch(client, start_url, client.user_agent)
        # Parse same-origin sitemaps (XML, not HTML) for the URLs they list, so
        # honouring robots.txt actually widens coverage instead of just
        # consuming a page slot on an unparseable sitemap document.
        for entry in policy.sitemaps[:5]:
            sm = _safe_join(start_url, entry)
            if not sm or not same_origin(start_url, sm):
                continue
            for page_url in _sitemap_urls(client, sm)[:max_pages]:
                if same_origin(start_url, page_url):
                    queue.append((page_url, max_depth))

    # Links that fail or lead off-site yield no page, so requests need a limit too.
    max_requests = max_pages * 3 + 10
    while queue and len(result.pages) < max_pages and len(result.requested) < max_requests:
        url, depth = queue.popleft()
        url, _ = urldefrag(url)
        if url in seen:
            continue
        seen.add(url)
        if urlparse(url).path.lower().endswith(SKIP_EXTENSIONS):
            continue
        if policy is not None and not policy.allowed(url):
            continue

        response = client.get(url, cache=True)
        result.requested.append(url)
        if not response.ok:
            continue
        for name, _value in parse_qsl(urlparse(url).query):
            result.injection_points.add(f"{urlparse(url).path}?{name}")
        # Relative links resolve against where a redirect ended up. A scheme/www
        # variant keeps the requested URL: callers filter by the origin they gave.
        page_url, on_site = url, True
        final = urldefrag(response.url or url)[0]
        if same_origin(start_url, final):
            if final != url and final in seen:
                continue
            seen.add(final)
            page_url = final
        elif not same_site(start_url, final):
            if result.pages:  # another site's page is not a finding about this one
                continue
            on_site = False
        page = _parse_page(page_url, response)
        if not on_site:
            page.links, page.scripts, page.forms = [], [], []
        elif render and page.is_html:
            from .render import render_html
            dom = render_html(page_url)
            if dom:
                _merge_rendered(page, dom, page_url)
        result.pages.append(page)

        for name, _value in parse_qsl(urlparse(page_url).query):
            result.injection_points.add(f"{urlparse(page_url).path}?{name}")
        for form in page.forms:
            for name in form.field_names:
                result.injection_points.add(f"{urlparse(form.action).path}#{name}")

        if depth < max_depth:
            for link in page.links:
                if same_origin(start_url, link) and link not in seen:
                    queue.append((link, depth + 1))
    return result
