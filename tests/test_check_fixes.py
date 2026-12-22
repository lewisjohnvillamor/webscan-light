"""Regression tests for the crawler, the checks and the vulnerability feeds."""
from __future__ import annotations

import http.server
import json
import re
import ssl
import threading
import time

import pytest

from webscan.checks import content
from webscan.checks.tech import detect
from webscan.core import tlsinfo
from webscan.core.context import ScanContext
from webscan.core.engine import ScanOptions, run_scan
from webscan.core.http import HttpClient, Response
from webscan.core.models import Classification
from webscan.core.registry import get_check, load_checks
from webscan.core.robots import RobotsPolicy
from webscan.core.spider import MAX_MATCH_CHARS, CrawlResult, _parse_page, crawl
from webscan.data.signatures import SIGNATURES, Span
from webscan.intel import cache, osv
from webscan.intel.feeds import CVE, Intel

URL = "https://ex.com/"
HTML = {"Content-Type": "text/html"}


@pytest.fixture(autouse=True)
def _env(monkeypatch, tmp_path):
    monkeypatch.setenv("WEBSCAN_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("WEBSCAN_ALLOW_PRIVATE", "1")
    load_checks()


def reply(body="", headers=None, status=200, url=URL, cookies=()):
    return Response(url, status, {**HTML, **(headers or {})}, body, body.encode(), 1, "GET", {},
                    cookies=list(cookies))


class FakeClient(HttpClient):
    """Answers from ``route(method, url)`` instead of the network."""

    def __init__(self, route=None):
        super().__init__()
        self.route = route or (lambda method, url: reply(status=404, url=url))

    def request(self, method, url, **kwargs):
        return self.route(method, url)


def context(*pages, target=URL, route=None, **kwargs):
    parsed = [_parse_page(page.url, page) for page in pages or [reply()]]
    return ScanContext(target=target, client=FakeClient(route), crawl=CrawlResult(pages=parsed), **kwargs)


def rows(test_id, ctx):
    return [row for finding in get_check(test_id).func(ctx) for row in finding.table.rows]


def body_rows(test_id, body, **kwargs):
    return rows(test_id, context(reply(body, **kwargs)))


@pytest.fixture
def serve():
    """Start loopback servers from ``route(path) -> (status, headers, body)``; each records its requests."""
    running = []

    def start(route):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                httpd.seen.append((self.path, self.headers.get("Authorization"), self.headers.get("Cookie")))
                status, headers, body = route(self.path)
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body.encode())

            def log_message(self, *args):
                pass

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        httpd.seen = []
        httpd.origin = f"http://127.0.0.1:{httpd.server_address[1]}"
        threading.Thread(target=httpd.serve_forever, args=(0.02,), daemon=True).start()
        running.append(httpd)
        return httpd

    yield start
    for httpd in running:
        httpd.shutdown()


# --- crawler
def test_malformed_links_do_not_end_the_crawl(serve):
    site = serve(lambda path: (200, HTML, '<a href="http://[bad/">x</a><script src="http://[bad/x.js"></script>'
                                          '<form action="http://[bad/"></form><a href="/ok">k</a>'))
    pages = crawl(HttpClient(), site.origin + "/").pages
    assert [page.url for page in pages] == [site.origin + "/", site.origin + "/ok"]
    assert body_rows("cross_domain_inclusion", '<script src="http://[bad/x.js"></script>') == []


def test_links_resolve_against_the_redirected_url(serve):
    routes = {"/": (302, {"Location": "/en/"}, ""), "/en/": (200, HTML, '<a href="about">a</a>')}
    site = serve(lambda path: routes.get(path, (200, HTML, "ok")))
    assert [p.url for p in crawl(HttpClient(), site.origin + "/").pages] == [
        site.origin + "/en/", site.origin + "/en/about"]


def test_base_href_is_honoured():
    page = _parse_page(URL, reply('<base href="/app/"><a href="x">x</a><form></form><form action="go"></form>'))
    assert page.links == [URL + "app/x"]
    assert [form.action for form in page.forms] == [URL, URL + "app/go"]


def test_pages_of_other_sites_are_not_crawled(serve):
    other = serve(lambda path: (200, HTML, "<form><input type=password></form>"))
    elsewhere = other.origin.replace("127.0.0.1", "localhost") + "/login"
    site = serve(lambda path: (302, {"Location": elsewhere}, "") if path == "/go"
                 else (200, HTML, '<a href="/go">login</a>'))
    result = crawl(HttpClient(), site.origin + "/")
    assert [page.url for page in result.pages] == [site.origin + "/"]
    # When the target itself redirects away, that page's forms are not the target's.
    assert crawl(HttpClient(), site.origin + "/go").forms == []


@pytest.mark.parametrize("bom", ["", "\ufeff", "\u00ef\u00bb\u00bf"])
def test_robots_txt_with_a_byte_order_mark(bom):
    client = FakeClient(lambda method, url: reply(f"{bom}User-agent: *\nDisallow: /private"))
    assert not RobotsPolicy.fetch(client, URL, "webscan").allowed(URL + "private")


# --- landing URL
def _site_pair(serve, host="127.0.0.1"):
    landing = serve(lambda path: (200, HTML, "members" if path == "/en/" else "x"))
    destination = landing.origin.replace("127.0.0.1", host)
    front = serve(lambda path: (302, {"Location": destination + "/en/"}, ""))
    return front, landing, destination


def _scan(target, **options):
    return run_scan(ScanOptions(target=target, offline=True, only=["secure_communication"], **options))


def test_checks_judge_the_landing_url_and_credentials_follow(serve):
    front, landing, destination = _site_pair(serve)
    result = _scan(front.origin, extra_headers={"Authorization": "Bearer t"}, cookie="sid=1", logged_in="members")
    assert result.target == front.origin + "/"
    assert result.findings[0].table.rows[0][0] == destination + "/en/"
    assert landing.seen[-1] == ("/en/", "Bearer t", "sid=1")
    assert result.errors == []


def test_credentials_do_not_follow_to_another_site(serve):
    front, landing, _ = _site_pair(serve, host="localhost")
    result = _scan(front.origin, extra_headers={"Authorization": "Bearer t"}, cookie="sid=1")
    assert result.findings[0].table.rows[0][0] == front.origin + "/"
    assert landing.seen and all(seen[1:] == (None, None) for seen in landing.seen)


@pytest.mark.parametrize(("target", "final", "bound"), [
    ("http://ex.com/", "https://www.ex.com/en/", True),
    ("https://ex.com/", "http://ex.com/", False),
])
def test_credentials_are_never_rebound_to_plain_http(target, final, bound):
    from webscan.core.engine import _landing_url
    client = FakeClient(lambda method, url: reply(url=final))
    client.bind_credentials(target)
    assert _landing_url(client, ScanOptions(target=target, cookie="sid=1"), target) == final
    assert client._may_send_credentials(final) is bound
    assert bool(list(client.session.cookies)) is bound


# --- matching: same results as the plain regex, in linear time
def _span_regex(span):
    closer = f"[^{span.closer}]*"
    return span.opener.pattern + closer + closer.join(f"(?:{n.pattern})" for n in span.needles)


OLD_JWT = r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"
OLD_PEM = (r"-----BEGIN (?:RSA )?PRIVATE KEY-----[\s\S]{40,}?-----END (?:RSA )?PRIVATE KEY-----")
OLD_EMAIL = r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"
OLD_SELECT = r"(?is)\bselect\s+.+\s+from\s+"
LINEAR = {
    "email": (lambda t: list(content._emails(t)), lambda t: re.findall(OLD_EMAIL, t),
              ["a", "b1", "@", ".", "com", "-", " ", "é", "x.org", "%"]),
    "comment": (lambda t: list(content._comments(t)), lambda t: re.findall(r"<!--(.*?)-->", t, re.S),
                ["<!--", "-->", "-", ">", "a", "<!-", "\n"]),
    "pem": (content._has_full_pem, lambda t: bool(re.search(OLD_PEM, t)),
            ["-----BEGIN PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----", "-----END PRIVATE KEY-----",
             "A" * 13, "A" * 27, "\n"]),
    "jwt": (content._find_jwt, lambda t: (m := re.search(OLD_JWT, t)) and m.group(),
            ["eyJ", "eyJ" + "a" * 10, ".", "b" * 5, "c" * 10, ".eyJ" + "d" * 10, " "]),
    "sql": (content._looks_like_sql, lambda t: bool(re.search(OLD_SELECT, t)),
            ["select", " ", "  ", "\n", "from", "a", "*"]),
    "robots": (lambda t: bool(rows("robots", context(route=lambda m, u: reply(t, {"Content-Type": "text/plain"})))),
               lambda t: bool(re.search(r"(?im)^\s*(allow|sitemap)\s*:", t)),
               ["\n", "\r", " ", "\t", "allow", "Sitemap", ":", "/x"]),
}
SPANS = {signature["name"]: matcher for signature in SIGNATURES for matcher in signature.get("html", [])
         if isinstance(matcher, Span)}
SPAN_TOKENS = {
    "Next.js": ["<script", " ", ">", 'id="__NEXT_DATA__"', "a"],
    "Vue.js": ["<div", " ", ">", 'id="app"', "data-server-rendered", "a"],
    "Tailwind CSS": ['class="', '"', "flex", "grid", " ", "items-center", "-"],
    "Open Graph": ["<meta", " ", ">", 'property="og:', "<"],
    "Priority Hints": ["<link", "<img", " ", ">", "fetchpriority="],
    "PWA": ["<link", " ", ">", 'rel="manifest"', "rel='manifest'"],
}


@pytest.mark.parametrize("name", LINEAR)
def test_linear_matchers_agree_with_the_regex_they_replace(name):
    import random
    matcher, reference, tokens = LINEAR[name]
    rng = random.Random(7)
    hits = 0
    for _ in range(4000):
        text = "".join(rng.choice(tokens) for _ in range(rng.randint(1, 14)))
        expected = reference(text)
        assert matcher(text) == expected, repr(text)
        hits += bool(expected)
    assert hits


def test_every_span_agrees_with_its_regex():
    import random
    assert SPANS.keys() == SPAN_TOKENS.keys()
    rng = random.Random(7)
    for name, tokens in SPAN_TOKENS.items():
        reference, hits = re.compile(_span_regex(SPANS[name])), 0
        for _ in range(4000):
            text = "".join(rng.choice(tokens) for _ in range(rng.randint(1, 14)))
            expected = bool(reference.search(text))
            assert bool(SPANS[name].search(text)) is expected, (name, text)
            hits += expected
        assert hits, name


@pytest.mark.parametrize(("name", "unit"), [
    ("email", "a"), ("comment", "<!--"), ("pem", "-----BEGIN PRIVATE KEY-----"), ("jwt", "eyJ"),
    ("sql", "select "), ("sql", " "), ("robots", "\n"),
    ("Next.js", "<script "), ("Vue.js", '<div id="app"'), ("Tailwind CSS", "flex "),
    ("Open Graph", "<meta "), ("Priority Hints", "<link "), ("PWA", "<link "),
])
def test_hostile_pages_do_not_stall_the_matchers(name, unit):
    # The regexes these replaced need minutes to hours at this size.
    matcher = LINEAR[name][0] if name in LINEAR else SPANS[name].search
    prefix = {"sql": "select ", "Tailwind CSS": 'class="'}.get(name, "")
    text = prefix + unit * (1_000_000 // len(unit))
    started = time.monotonic()
    matcher(text)
    assert time.monotonic() - started < 5


def test_only_the_start_of_a_huge_page_is_matched():
    page = _parse_page(URL, reply("x" * (MAX_MATCH_CHARS + 50)))
    assert len(page.body) == MAX_MATCH_CHARS


# --- technologies
def versions(body="", server=None, cookies=()):
    page = reply(body, {"Server": server} if server else None, cookies=cookies)
    return {tech.name: tech.version for tech in detect(context(page))}


@pytest.mark.parametrize(("server", "expected"), [
    ("Apache-Coyote/1.1", {"Apache Tomcat": None}),
    ("Apache Tomcat/9.0.1", {"Apache Tomcat": "9.0.1"}),
    ("Jetty(9.4.43.v20210629)", {"Jetty": "9.4.43"}),
    ("Apache/2.4.6 (CentOS) PHP/5.4.16", {"Apache": "2.4.6", "CentOS": None, "PHP": "5.4.16"}),
])
def test_versions_from_the_server_header(server, expected):
    assert versions(server=server) == expected


@pytest.mark.parametrize(("src", "name", "version"), [
    ("https://ajax.googleapis.com/ajax/libs/jquery/3.4.1/jquery.min.js", "jQuery", "3.4.1"),
    ("https://cdn.jsdelivr.net/npm/jquery@3.4.1/dist/jquery.min.js", "jQuery", "3.4.1"),
    ("https://code.jquery.com/jquery-3.7.1.slim.min.js", "jQuery", "3.7.1"),
    ("/js/jquery-1.12.4.min.js", "jQuery", "1.12.4"),
    ("/js/jquery1.12.4.min.js", "jQuery", "1.12.4"),
    ("/js/jquery.js", "jQuery", None),
    ("https://cdn.jsdelivr.net/npm/bootstrap@4.3.1/dist/js/bootstrap.bundle.min.js", "Bootstrap", "4.3.1"),
    ("/libs/twitter-bootstrap/4.3.1/js/bootstrap.min.js", "Bootstrap", "4.3.1"),
    ("https://unpkg.com/react@17.0.2/umd/react.production.min.js", "React", "17.0.2"),
    ("https://unpkg.com/react-dom@18/umd/react-dom.development.js", "React", None),
    ("https://cdnjs.cloudflare.com/ajax/libs/vue/2.6.10/vue.min.js", "Vue.js", "2.6.10"),
    ("/npm/vue@3.3.4/dist/vue.global.js", "Vue.js", "3.3.4"),
    ("/js/vue.min.js", "Vue.js", None),
])
def test_versions_from_script_urls(src, name, version):
    assert versions(f'<script src="{src}"></script>') == {name: version}


def test_other_libraries_are_not_mistaken_for_known_ones():
    assert versions('<script src="/jquery-ui.min.js"></script><script src="/vue-router.js"></script>') == {}


def test_versions_from_text_are_numbers():
    assert versions("the jQuery .on() method") == {}
    assert versions("/*! jQuery v3.6.0. */") == {"jQuery": "3.6.0"}


def test_flask_session_cookie():
    signature = "A" * 27
    assert "Flask" in versions(cookies=[f"session=eyJ1c2VyIjoxfQ.ZxYabc.{signature}; HttpOnly"])
    assert "Flask" in versions(cookies=[f"session=.eJwlzjEOwj.ZxYabc.{signature}"])
    assert "Flask" not in versions(cookies=["session=eyJhbGciOiJI.eyJzdWIiOiIx." + "A" * 43])


# --- methods and files
def _methods(answers, default):
    ctx = context(route=lambda method, url: answers.get(method, default))
    ctx.shared["authorized"] = True
    return [row[1] for row in rows("debug_methods", ctx)]


def test_debug_methods_need_a_different_answer_than_an_unknown_one():
    assert _methods({}, reply("home page")) == []
    assert _methods({"PUT": reply(status=201)}, reply(status=405)) == ["PUT"]


def test_trace_and_track_echoes():
    echo = {name: reply(f"{name} / HTTP/1.1\r\nHost: x") for name in ("TRACE", "TRACK")}
    assert _methods(echo, reply(status=405)) == ["TRACE", "TRACK"]
    assert _methods({"TRACE": reply("<title>Trace Systems</title>")}, reply(status=405)) == []


def test_catch_all_pages_are_not_well_known_files():
    ctx = context(route=lambda method, url: reply("<title>App</title>Contact: sales", url=url))
    assert rows("client_access_policy", ctx) == []
    assert len(rows("security_txt", ctx)) == 1
    plain = context(route=lambda m, u: reply("Contact: mailto:a@ex.com", {"Content-Type": "text/plain"}))
    assert rows("security_txt", plain) == []


@pytest.mark.parametrize("policy", ['<cross-domain-policy><allow-access-from domain="*"/>',
                                    "<cross-domain-policy><allow-access-from domain='*'/>",
                                    '<access-policy><domain uri="*"/>'])
def test_wildcard_client_access_policies(policy):
    ctx = context(route=lambda method, url: reply(policy, {"Content-Type": "text/xml"}, url=url))
    assert all("Wildcard" in row[1] for row in rows("client_access_policy", ctx))


# --- headers
@pytest.mark.parametrize(("policy", "expected"), [
    ("script-src 'nonce-r4' 'strict-dynamic' 'unsafe-inline' https:; object-src 'none'", []),
    ("script-src 'sha256-abc=' 'unsafe-inline'", []),
    ("frame-ancestors 'none', script-src 'self' 'unsafe-inline'", ["script-src"]),
    ("script-src 'self' 'unsafe-inline', frame-ancestors 'none'", ["script-src"]),
    ("style-src 'self' data:", []),
    ("default-src *; script-src 'UNSAFE-EVAL' data:", ["default-src", "script-src", "script-src"]),
])
def test_unsafe_csp(policy, expected):
    page = reply(headers={"Content-Security-Policy": policy})
    assert [row[1] for row in rows("csp_unsafe", context(page))] == expected


@pytest.mark.parametrize(("test_id", "header", "value", "flagged"), [
    ("hsts", "Strict-Transport-Security", "max-age=0", True),
    ("hsts", "Strict-Transport-Security", "includeSubDomains", True),
    ("hsts", "Strict-Transport-Security", 'includeSubDomains; max-age="300"', False),
    ("xcto", "X-Content-Type-Options", "nosniff, nosniff", False),
    ("xcto", "X-Content-Type-Options", "sniff", True),
])
def test_header_values_are_parsed(test_id, header, value, flagged):
    assert bool(rows(test_id, context(reply(headers={header: value})))) is flagged


# --- transport
def test_only_downloaded_links_are_mixed_content():
    markup = ('<link rel="profile" href="http://gmpg.org/xfn/11"><link rel=canonical href="http://ex.com/">'
              '<link rel="Shortcut ICON" href="http://ex.com/i"><link rel=stylesheet href=" http://ex.com/c">')
    assert [row[2] for row in body_rows("mixed_content", markup)] == ["http://ex.com/i", "http://ex.com/c"]


def test_a_failed_connection_is_not_a_bad_certificate(monkeypatch):
    def connect(error):
        def raise_error(*args, **kwargs):
            raise error
        monkeypatch.setattr(tlsinfo.socket, "create_connection", raise_error)
        return rows("untrusted_cert", context(tls=tlsinfo.inspect(URL)))

    assert connect(ConnectionRefusedError()) == connect(TimeoutError()) == connect(ssl.SSLError("no protocol")) == []
    untrusted = ssl.SSLCertVerificationError("self-signed")
    untrusted.verify_message = "self-signed certificate"  # set by the handshake
    assert connect(untrusted)[0][2] == "self-signed certificate"


def test_custom_https_ports_have_no_http_twin():
    def route(method, url):
        return reply("The plain HTTP request was sent to HTTPS port", status=400, url=url)
    assert rows("secure_communication", context(target="https://ex.com:8443/", route=route)) == []
    assert rows("secure_communication", context(target="https://ex.com:443/", route=route))[0][0] == "http://ex.com/"


# --- content
@pytest.mark.parametrize("text", [
    "<b>Warning</b>:  include(/x/a.php): failed to open stream", "Warning: include(a.php): failed",
    "<b>Fatal error</b>:  Uncaught Error", "System.Data.SqlClient.SqlException: Incorrect",
    "System.NullReferenceException: Object", "System.Web.HttpException: x",
])
def test_framework_error_messages(text):
    assert len(body_rows("error_messages", text)) == 1
    assert body_rows("error_messages", "Warning: be careful") == []


@pytest.mark.parametrize("label", ["ENCRYPTED PRIVATE KEY", "PGP PRIVATE KEY BLOCK", "RSA PRIVATE KEY"])
def test_private_key_labels(label):
    assert len(body_rows("pem_private_key", f"-----BEGIN {label}-----{'A' * 99}-----END {label}-----")) == 1
    assert len(body_rows("pem_partial_key", f"-----BEGIN {label}-----AAAA")) == 1


@pytest.mark.parametrize("secret", ["123-45-6789", 'password="hunter22"', "AKIAIOSFODNN7EXAMPLE",
                                    "mysql://root:pw@", 'secret="' + "s" * 80 + '"'])
def test_redaction_shows_at_most_a_quarter(secret):
    evidence = body_rows("sensitive_data", f" {secret} ")[0][2]
    shown = evidence.split("…")[0]
    assert secret.startswith(shown) and len(shown) <= len(secret) / 4
    assert evidence.endswith(f"… ({len(secret)} chars)")


def test_password_in_response_looks_past_placeholders_and_labels():
    assert body_rows("password_in_response", '{"password":"Enter your password"}') == []
    assert body_rows("password_in_response", '{"password":"********"}') == []
    assert len(body_rows("password_in_response", '{"password":"undefined"} {"password":"hunter2real"}')) == 1


@pytest.mark.parametrize(("text", "found"), [
    ('<a href="/home/products/shoes">', False), ("https://x.com/opt/file", False),
    ("in <b>/home/bob/www/a.php</b>", True), ('"root":"/var/www/html/x"', True),
])
def test_paths_in_links_are_not_disclosures(text, found):
    assert bool(body_rows("path_disclosure", text)) is found


def test_session_id_in_the_path():
    assert body_rows("session_token_in_url", '<a href="/a;jsessionid=ABC123">x</a>')[0][1] == "jsessionid"


def test_one_debug_flag_is_one_row():
    for text in ("debug = true", "DEBUG = True", "debug: 1"):
        assert len(body_rows("debug_messages", text)) == 1


# --- cookies
def test_a_weaker_copy_of_a_cookie_is_reported():
    pages = [reply(cookies=["sid=a; HttpOnly; Secure"]), reply(url=URL + "2", cookies=["sid=b"])]
    assert [row[0] for row in rows("cookie_httponly", context(*pages))] == [URL + "2"]


@pytest.mark.parametrize(("attributes", "flagged"), [
    ("Max-Age=0", False), ("Expires=Thu, 01-Jan-1970 00:00:01 GMT", False),
    ("Expires=Thu, 01 Jan 1970 00:00:00 GMT", False), ("Max-Age=60; Expires=Thu, 01 Jan 1970 00:00:00 GMT", True),
    ("Expires=Fri, 01 Jan 2100 00:00:00 GMT", True), ("Expires=garbage", True), ("Path=/", True),
])
def test_deleted_cookies_are_ignored(attributes, flagged):
    assert bool(rows("cookie_httponly", context(reply(cookies=[f"old=; {attributes}"])))) is flagged


def test_cookie_domain_is_case_insensitive():
    page = reply(url="https://www.ex.com/", cookies=["sid=a; Domain=.Ex.com"])
    assert len(rows("cookie_domain", context(page, target="https://www.ex.com/"))) == 1


# --- vulnerability feeds
def test_a_broken_cache_is_only_a_miss(monkeypatch, tmp_path):
    path = cache._path_for("nvd", "k")
    for damaged in (b"\xff\xfe", b"[]", b"{}", b"null", b'{"_cached_at": "x"}'):
        path.write_bytes(damaged)
        assert cache.get("nvd", "k") is None
    (tmp_path / "file").write_text("")
    monkeypatch.setenv("WEBSCAN_CACHE_DIR", str(tmp_path / "file" / "sub"))  # cannot be created
    cache.put("nvd", "k", 1)
    assert Intel(offline=True).cves_for("a:b", "1") == []


def test_offline_uses_old_cache_entries():
    old = {"_cached_at": time.time() - 90 * cache.DAY}
    for namespace, key, value in (("nvd", "a:b@1", [CVE("CVE-1").as_dict()]), ("kev", "catalog", ["CVE-1"]),
                                  ("epss", "CVE-1", {"epss": 0.5, "percentile": 0.9})):
        cache._path_for(namespace, key).write_text(json.dumps({**old, "value": value}))
    assert cache.get("nvd", "a:b@1") is None
    intel = Intel(offline=True)
    cves = intel.cves_for("a:b", "1")
    intel.enrich_epss(cves)
    intel.enrich_kev(cves)
    assert [(cve.id, cve.epss_score, cve.kev) for cve in cves] == [("CVE-1", 0.5, True)]


def test_nvd_results_are_not_truncated(monkeypatch):
    class Session:
        def get(self, url, params, **kwargs):
            found = [{"cve": {"id": f"CVE-{n}"}} for n in range(350)][: int(params["resultsPerPage"])]
            page = Response(url, 200, {}, "", b"", 1, "GET", {})
            page.raise_for_status = lambda: None
            page.json = lambda: {"totalResults": 350, "vulnerabilities": found}
            return page

    intel = Intel()
    monkeypatch.setattr(intel, "session", Session())
    monkeypatch.setattr(intel, "_throttle", lambda: None)
    assert len(intel.cves_for("php:php", "5.2.0")) == 350


def test_cvss_v3_primary_score_is_preferred():
    def score(**metrics):
        return Intel._parse_nvd_item({"cve": {"id": "CVE-1", "metrics": metrics}}).cvss
    v4 = [{"cvssData": {"baseScore": 9.3}}]
    v31 = [{"type": "Secondary", "cvssData": {"baseScore": 5.0}}, {"type": "Primary", "cvssData": {"baseScore": 7.5}}]
    assert score(cvssMetricV40=v4, cvssMetricV31=v31) == 7.5
    assert score(cvssMetricV40=v4) == 9.3
    assert ("CVSS V3", "7.0") in Classification(cvss_v3=7.0).as_rows()


@pytest.mark.parametrize(("vector", "score"), [  # scores as published by NVD / FIRST
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ("CVSS:3.1/AV:N", None), ("CVSS:4.0/AV:N/AC:L", None), ("", None),
])
def test_cvss_vectors(vector, score):
    assert osv._cvss3_base_score(vector) == score


def test_osv_severity_and_fixed_versions():
    advisory = {
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [
            {"package": {"name": "django"}, "ranges": [
                {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "deadbeef"}]},
                {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.2.13"}]}]},
            {"package": {"name": "django"}, "ranges": [
                {"type": "ECOSYSTEM", "events": [{"introduced": "4.0"}, {"fixed": "4.0.4"}]}]},
            {"package": {"name": "other"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "9"}]}]},
        ],
    }
    assert osv._severity(advisory) == "CRITICAL"
    assert osv._fixed_version(advisory) == "3.2.13, 4.0.4"
    assert (osv._severity({}), osv._fixed_version({})) == ("UNKNOWN", "")
