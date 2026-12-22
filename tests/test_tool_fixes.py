"""Regression tests for tool correctness fixes. DNS is stubbed; HTTP and TLS use loopback servers."""
from __future__ import annotations

import html
import http.server
import json
import re
import shutil
import socket
import ssl
import struct
import subprocess
import threading
import time
import types
from pathlib import Path
from urllib.parse import parse_qsl, urlparse

import pytest

from webscan.core.http import HttpClient, normalize_target
from webscan.core.http import Response as ClientResponse
from webscan.core.toolreport import ToolReport
from webscan.tools import (
    apiscan,
    cloud,
    codescan,
    deps,
    dns_email,
    dnsutil,
    injection,
    injection_tools,
    manifests,
    network,
    ports,
    recon,
    secrets,
    sniper,
    sqli,
    ssl_scan,
    stored_xss,
    subdomains,
    takeover,
    typosquat,
    urlfuzzer,
    vhosts,
    webmisc,
    xss,
)
from webscan.tools.adapters import nmap, nuclei
from webscan.tools.base import ToolOptions, target_host

OPTS = ToolOptions(authorized=True, timeout=5)


def titles(report) -> list[str]:
    return [f.title for f in report.findings]


# --------------------------------------------------------------------------- fixtures

@pytest.fixture
def site():
    """site(handler) starts a server; handler(method, path, params, headers) -> body or (status, headers, body)."""
    running = []

    def start(handler) -> str:
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                url = urlparse(self.path)
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                params = dict(parse_qsl(url.query, keep_blank_values=True)) | dict(parse_qsl(body))
                result = handler(self.command, url.path, params, self.headers)
                status, headers, text = result if isinstance(result, tuple) else (200, {}, result)
                # Written by hand: send_header() would refuse the CR/LF a vulnerable app lets through.
                head = "".join(f"{k}: {v}\r\n" for k, v in ({"Content-Type": "text/html"} | headers).items())
                self.wfile.write(f"HTTP/1.0 {status} X\r\n{head}\r\n{text}".encode())

            do_POST = do_GET

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        running.append(httpd)
        return f"http://127.0.0.1:{httpd.server_address[1]}"

    yield start
    for httpd in running:
        httpd.shutdown()
        httpd.server_close()


@pytest.fixture
def page(site):
    """A one-parameter page, linked from the home page as /p?q=1."""
    return lambda render: site(
        lambda method, path, params, headers: '<a href="/p?q=1">x</a>' if path == "/" else render(params.get("q", "")))


@pytest.fixture
def dns(monkeypatch):
    """A fake DoH resolver: dns[(name, type)] = [(answer type number, data), ...]; dns.down fails every lookup."""
    class Zone(dict):
        down = False
        queries = 0

    zone = Zone()

    def doh(endpoint, name, rtype, timeout):
        zone.queries += 1
        if zone.down:
            return None
        answers = zone.get((name, rtype), [])
        return {"Status": 0 if answers else 3, "Answer": [{"type": t, "data": d} for t, d in answers]}

    def no_system_dns(*args, **kwargs):
        raise socket.gaierror("no DNS in tests")

    monkeypatch.setattr(dnsutil, "_doh", doh)
    monkeypatch.setattr(dnsutil.socket, "getaddrinfo", no_system_dns)
    dnsutil.clear_cache()
    yield zone
    dnsutil.clear_cache()


@pytest.fixture
def web(monkeypatch):
    """web(handler) answers every HttpClient request; handler(url, kwargs) -> (status, text) or None for an error."""
    def install(handler):
        def request(self, method, url, **kwargs):
            answer = handler(url, kwargs)
            status, text = answer or (0, "")
            return ClientResponse(url, status, {}, text, text.encode(), 1, method, {},
                                  error=None if answer else "ConnectionError: stub")
        monkeypatch.setattr(HttpClient, "request", request)
    return install


# --------------------------------------------------------------------------- targets

def test_normalize_target_keeps_query_only_on_request():
    assert normalize_target("http://x/a?id=1#f") == "http://x/a"
    assert normalize_target("http://x/a?id=1#f", keep_query=True) == "http://x/a?id=1"


@pytest.mark.parametrize(("target", "host"), [
    ("https://u:p@Example.com:8443/a?b=1", "example.com"), ("example.com?x=1", "example.com"),
    ("http://[::1]:80/", "::1"), ("2001:db8::1", "2001:db8::1"), ("example.com:notaport", "example.com"),
    ("example.com.", "example.com"),
])
def test_target_host(target, host):
    assert target_host(target) == host


@pytest.mark.parametrize(("host", "expected"), [
    ("www.example.com", "example.com"), ("a.b.example.co.uk", "example.co.uk"), ("example.com.au", "example.com.au"),
    ("me.github.io", "me.github.io"), ("192.0.2.5", "192.0.2.5"), ("localhost", "localhost"),
])
def test_registrable_domain(host, expected):
    assert subdomains.registrable_domain(host) == expected


# --------------------------------------------------------------------------- injection detectors

def test_target_query_parameters_are_tested(site):
    url = site(lambda m, p, q, h: "SQL syntax error MySQL" if "'" in q.get("id", "") else "ok")
    assert titles(sqli.run(f"{url}/item?id=1", OPTS)) == ["SQL injection in parameter 'id' (error-based)"]


def test_blank_parameters_are_injection_points(site):
    url = site(lambda m, p, q, h: "ok")
    points = injection.discover(HttpClient(timeout=5), f"{url}/?q=", 3, 1)
    assert [(pt.param, pt.original) for pt in points] == [("q", "")]


def test_static_text_is_not_an_injection(page):
    url = page(lambda q: "docs: root:x:0:0:root, uid=0(root), SQLSTATE[42000]")
    for run in (sqli.run, injection_tools.lfi, injection_tools.cmdi):
        assert titles(run(url, OPTS)) == []


def test_injection_evidence_added_by_the_payload_is_found(page):
    url = page(lambda q: "root:x:0:0:root" if "etc/passwd" in q else "uid=0(root)" if ";id" in q else "ok")
    assert len(titles(injection_tools.lfi(url, OPTS))) == 1
    assert len(titles(injection_tools.cmdi(url, OPTS))) == 1


@pytest.mark.parametrize("period", [2, 3, 4, 5])
def test_rotating_content_is_not_boolean_sqli(page, period):
    calls = []

    def render(q):
        calls.append(q)
        return "x" * (900 if len(calls) % period == 0 else 500)
    assert titles(sqli.run(page(render), OPTS)) == []


def test_boolean_sqli_is_found(page):
    url = page(lambda q: "none" if q.endswith("'1'='2") else "row " * 50)
    assert titles(sqli.run(url, OPTS)) == ["SQL injection in parameter 'q' (boolean-based)"]


@pytest.mark.parametrize(("delay", "found"), [
    (lambda secs, n: secs, True),                       # really sleeps
    (lambda secs, n: 5 if n == 1 else 0, False),        # one slow answer
    (lambda secs, n: 5, False),                         # always slow
])
def test_delay_must_follow_the_requested_sleep(monkeypatch, delay, found):
    clock = [0.0]
    sent = []

    class Point:
        original = "1"

        def send(self, client, value):
            sent.append(value)
            clock[0] += 0.1 + delay(int(value.split()[-1]) if "sleep" in value else 0, len(sent))
            return types.SimpleNamespace(ok=True)
    monkeypatch.setattr(injection.time, "monotonic", lambda: clock[0])
    assert bool(injection.confirmed_delay(None, Point(), lambda n: f"sleep {n}", 5, 2)) is found


def test_ssti_detects_jinja2(page):
    from jinja2 import Environment, TemplateError

    def render(q):
        try:
            return Environment(autoescape=True).from_string("Hi " + q).render()
        except TemplateError:
            return 500, {}, "error"
    assert titles(injection_tools.ssti(page(render), OPTS)) == ["Server-side template injection in 'q'"]


def attribute(value: str) -> str:
    return f'<input value="{value}">'


@pytest.mark.parametrize(("render", "found"), [
    (lambda q: f"<p>{q}</p>", True),
    (lambda q: f"<title>{html.escape(q)}</title><p>{q}</p>", True),                    # only the second is raw
    (lambda q: attribute(re.sub("[<>]", "", q)), True),      # quote ends the attribute
    (lambda q: attribute(re.sub("[<>\"']", "", q)), False),                # the page's own "> follows
    (lambda q: f"<p>{html.escape(q, quote=False)}</p>", False),                        # quotes are harmless in text
    (lambda q: attribute(q.replace('"', "&quot;")), False),
    (lambda q: (200, {"Content-Type": "application/json"}, json.dumps({"q": q})), False),
])
def test_reflected_xss_context(page, render, found):
    assert bool(titles(xss.run(page(render), OPTS))) is found


def test_stored_xss_on_a_page_seen_in_the_first_crawl(site):
    entries = []

    def guestbook(method, path, params, headers):
        if method == "POST":
            entries.append(params["msg"])
        return '<form method="post" action="/"><input name="msg" type="text"></form>' + "".join(entries)
    assert len(titles(stored_xss.run(site(guestbook), OPTS))) == 1


def test_stored_xss_sends_get_forms_in_the_query(site):
    entries = []

    def app(method, path, params, headers):
        if path == "/add":
            entries.append(params.get("msg", ""))
        return '<form action="/add"><input name="msg" type="text"></form>' + "".join(entries)
    assert len(titles(stored_xss.run(site(app), OPTS))) == 1


def test_crlf_injection_is_found_and_port_is_reported(site):
    url = site(lambda m, p, q, h: '<a href="/r?q=1">x</a>' if p == "/"
               else (302, {"Location": "/" + q.get("q", "")}, ""))
    report = webmisc.run(url, OPTS)
    assert "CRLF / header injection via 'q'" in titles(report)
    assert {f.port for f in report.findings} == {f"{urlparse(url).port}/tcp"}


# --------------------------------------------------------------------------- fuzzer and API scanner

@pytest.mark.parametrize("answer", [
    lambda p: (302, {"Location": "/login"}, ""),
    lambda p: (302, {"Location": f"/login?next={p}"}, ""),
    lambda p: (403, {}, "no"),
    lambda p: (403, {}, "no") if p.startswith("/.") else (404, {}, ""),
    lambda p: f"<h1>Page not found</h1><p>Nothing lives at {p}, sorry about that.</p>",
])
def test_fuzzer_ignores_catch_all_answers(site, answer):
    assert urlfuzzer.run(site(lambda m, p, q, h: answer(p)), OPTS).sections[0].table.rows == []


def test_fuzzer_reports_a_file_as_long_as_the_error_page(site):
    url = site(lambda m, p, q, h: "DB_PASSWORD=Kx9vQ2hunterZ" if p == "/.env" else "<h1>Page not found</h1>")
    assert titles(urlfuzzer.run(url, OPTS)) == ["Sensitive path exposed: /.env (200)"]


@pytest.mark.parametrize(("get", "post", "expected"), [
    ("<div id=root></div>", "<div id=root></div>", set()),
    ((404, {}, ""), '{"errors":[{"message":"introspection is disabled: __schema"}]}', set()),
    ((404, {}, ""), '{"data":{"__schema":{"queryType":{"name":"Query"}}}}', {"GraphQL introspection enabled"}),
    ("<title>GraphiQL</title>", (404, {}, ""), {"Interactive GraphQL console publicly accessible"}),
])
def test_graphql_needs_a_graphql_answer(site, get, post, expected):
    url = site(lambda m, p, q, h: post if m == "POST" else get if p.endswith("graphql") else (404, {}, ""))
    assert set(titles(apiscan.run(url, OPTS))) == expected


# --------------------------------------------------------------------------- DNS

def test_lookup_returns_only_the_requested_type(dns):
    dns["app.example.com", "A"] = [(5, "x.github.io."), (1, "192.0.2.4")]
    assert dnsutil.lookup("app.example.com") == ("192.0.2.4",)


def test_lookup_joins_txt_strings(dns):
    dns["e.com", "TXT"] = [(16, '"v=spf1 include:_spf.goo" "gle.com -all"'), (16, "bare")]
    assert dnsutil.lookup("e.com", "TXT") == ("v=spf1 include:_spf.google.com -all", "bare")


def test_lookup_tells_failure_from_absence_and_does_not_cache_it(dns):
    dns.down = True
    assert dnsutil.lookup("e.com", "TXT") is None
    assert dnsutil.resolve("e.com", "TXT") == ()
    dns.down = False
    assert dnsutil.lookup("e.com", "TXT") == ()


def test_lookup_cache_expires(dns, monkeypatch):
    dns["e.com", "A"] = [(1, "192.0.2.1")]
    dnsutil.lookup("e.com")
    dns["e.com", "A"] = [(1, "192.0.2.2")]
    queries = dns.queries
    assert dnsutil.lookup("e.com") == ("192.0.2.1",) and dns.queries == queries
    later = time.monotonic() + dnsutil.CACHE_SECONDS + 1
    monkeypatch.setattr(dnsutil.time, "monotonic", lambda: later)
    assert dnsutil.lookup("e.com") == ("192.0.2.2",)


def test_lookup_of_literals_and_invalid_names(dns):
    assert dnsutil.lookup("192.0.2.5") == ("192.0.2.5",)
    assert dnsutil.lookup("192.0.2.5", "CNAME") == ()
    assert dnsutil.lookup("a..example.com") == ()
    assert dns.queries == 0


def _mail(dns, spf="v=spf1 -all", dmarc="v=DMARC1; p=reject"):
    dnsutil.clear_cache()
    dns["e.com", "TXT"] = [(16, f'"{spf}"')]
    dns["_dmarc.e.com", "TXT"] = [(16, f'"{dmarc}"')]
    return {f.test_id for f in dns_email.run("https://www.e.com/", OPTS).findings}


def test_dns_email_does_not_report_failed_lookups_as_missing(dns):
    dns.down = True
    report = dns_email.run("e.com", OPTS)
    assert report.findings == [] and report.status == "Failed"
    assert "SPF" in report.errors[0]
    assert {row[1] for row in report.sections[0].table.rows} == {"Not performed"}


def test_spf_policy(dns):
    assert "spf_permissive" in _mail(dns, spf="v=spf1 a mx all")
    assert "spf_permissive" in _mail(dns, spf="v=spf1 +all exp=x.e.com")
    assert "spf_soft" in _mail(dns, spf="v=spf1 ~all exp=x.e.com")
    assert not {"spf_permissive", "spf_soft", "spf_missing"} & _mail(dns)


def test_dmarc_policy(dns):
    assert "dmarc_none" not in _mail(dns, dmarc="v=DMARC1; p = reject")
    assert "dmarc_none" in _mail(dns, dmarc="v=DMARC1; p=none")
    dns["mail.e.com", "TXT"] = [(16, '"v=spf1 -all"')]
    for policy, weak in (("p=reject", False), ("p=reject; sp=none", True)):
        dnsutil.clear_cache()
        dns["_dmarc.e.com", "TXT"] = [(16, f'"v=DMARC1; {policy}"')]
        ids = {f.test_id for f in dns_email.run("mail.e.com", OPTS).findings}
        assert ("dmarc_none" in ids) is weak and "dmarc_missing" not in ids


def test_dkim_needs_a_usable_key(dns):
    key = ("default._domainkey.e.com", "TXT")
    for record, missing in (("v=DKIM1; p=", True), ("v=spf1 exp=x.e.com -all", True), ("v=DKIM1; p=MIGf", False),
                            ("k=rsa; p=MIGf", False)):
        dns[key] = [(16, f'"{record}"')]
        assert ("dkim_missing" in _mail(dns)) is missing, record


@pytest.mark.parametrize(("messages", "is_open"), [
    ([(0, 1), (0, 1)], True), ([(0, 5)], True), ([(5, 0)], False), ([(0, 1)], False)])
def test_axfr_counts_records_across_messages(monkeypatch, messages, is_open):
    stream = b""
    for rcode, answers in messages:
        body = struct.pack(">HHHHHH", 0x1337, 0x8400 | rcode, 1, answers, 0, 0) + b"x" * 20
        stream += struct.pack(">H", len(body)) + body

    class Sock:
        data = stream
        __enter__ = lambda self: self  # noqa: E731
        __exit__ = sendall = settimeout = lambda self, *args: None

        def recv(self, size):  # one byte at a time, as TCP may deliver it
            chunk, self.data = self.data[:1], self.data[1:]
            return chunk
    monkeypatch.setattr(dns_email.socket, "create_connection", lambda *a, **k: Sock())
    assert dns_email._try_axfr("e.com", "192.0.2.1", 1) is is_open


# --------------------------------------------------------------------------- names and hosts

def test_crtsh_names_must_be_inside_the_domain(web):
    web(lambda url, kw: (200, json.dumps([{"name_value": "notexample.com\n*.a.example.com"}, None, {}])))
    assert subdomains._crtsh("example.com", 1) == {"a.example.com"}
    web(lambda url, kw: (200, "<html>busy</html>"))
    assert subdomains._crtsh("example.com", 1) == set()


def test_wildcard_dns_does_not_make_every_guess_live(monkeypatch):
    def resolve(name, rtype="A", timeout=8.0):
        return () if rtype != "A" else ("192.0.2.7",) if name == "api.example.com" else ("192.0.2.9",)
    monkeypatch.setattr(subdomains, "resolve", resolve)
    monkeypatch.setattr(subdomains, "_crtsh", lambda *a: {"old.example.com"})
    report = subdomains.run("example.com", OPTS)
    assert [row[0] for row in report.sections[0].table.rows] == ["api.example.com", "old.example.com"]
    assert "wildcard" in report.sections[0].intro


def _takeover(name="a.example.com"):
    return takeover._check(name, 1, HttpClient(timeout=1))


def test_takeover_finds_a_dangling_cname(dns, web):
    web(lambda url, kw: pytest.fail("no address, so nothing to fetch"))
    dns["a.example.com", "CNAME"] = dns["a.example.com", "A"] = [(5, "Gone.herokuapp.com.")]
    assert _takeover()["service"] == "Heroku"


@pytest.mark.parametrize("cname", ["github.io.internal.example.net", "notgithub.io", "db.us-east-1.rds.amazonaws.com"])
def test_takeover_matches_whole_suffixes(dns, web, cname):
    web(lambda url, kw: None)
    dns["a.example.com", "CNAME"] = [(5, cname)]
    assert _takeover() is None


def test_takeover_ignores_cloudfront_blocks_and_failed_lookups(dns, web, monkeypatch):
    web(lambda url, kw: (403, "The request could not be satisfied. Request blocked."))
    dns["a.example.com", "CNAME"] = [(5, "d1.cloudfront.net")]
    dns["a.example.com", "A"] = [(1, "192.0.2.1")]
    assert _takeover() is None
    monkeypatch.setattr(takeover, "lookup", lambda *a: None)
    assert _takeover() is None


def test_typosquat_and_cloud_use_the_registered_name(monkeypatch, web):
    seen = []
    monkeypatch.setattr(typosquat, "resolve", lambda name, *a: seen.append(name) or ())
    typosquat.run("https://www.example.co.uk/", OPTS)
    assert "exmple.co.uk" in seen and not any(n.endswith(".example.co.uk") for n in seen)
    assert not any(v.startswith("-") or ".-" in v for v in typosquat._variants("a-b", "com"))
    urls = []
    web(lambda url, kw: urls.append(url))
    cloud.run("www.example.com", OPTS)
    assert "https://example-backup.s3.amazonaws.com/" in urls and not any("www" in u for u in urls)


def test_vhosts_needs_a_baseline(dns, web):
    dns["e.com", "A"] = [(1, "192.0.2.5")]
    options = ToolOptions(authorized=True, offline=True)
    web(lambda url, kw: None if kw["headers"]["Host"].startswith("webscan-") else (200, "default"))
    report = vhosts.run("e.com", options)
    assert report.status == "Failed" and "baseline" in report.errors[0]

    # https is closed, plain http serves one distinct host
    web(lambda url, kw: None if url.startswith("https") else
        (200, "x" * 500 if kw["headers"]["Host"] == "admin.e.com" else "default"))
    assert [row[0] for row in vhosts.run("e.com", options).sections[0].table.rows] == ["admin.e.com"]


def test_vhosts_accepts_an_ip_with_a_hostname_list(web, tmp_path):
    names = tmp_path / "names.txt"
    names.write_text("shop.example\nwww\n")
    web(lambda url, kw: (200, "x" * 500 if kw["headers"]["Host"] == "shop.example" else "default"))
    report = vhosts.run("192.0.2.5", ToolOptions(authorized=True, wordlist=str(names)))
    assert [row[0] for row in report.sections[0].table.rows] == ["shop.example"]
    assert vhosts.run("192.0.2.5", OPTS).status == "Failed"


@pytest.mark.parametrize("payload", [
    "[]", "{", '{"entities": null, "nameservers": null}', '{"events": [{"eventAction": "registration", '
    '"eventDate": null}]}', '{"entities": [{"roles": ["registrar"], "vcardArray": [1, [null]]}]}'])
def test_rdap_survives_odd_answers(web, payload):
    web(lambda url, kw: (200, payload))
    assert isinstance(recon._rdap("e.com", 1), list)


# --------------------------------------------------------------------------- TLS

@pytest.fixture(scope="module")
def expired_cert(tmp_path_factory):
    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("needs the openssl command")
    folder = tmp_path_factory.mktemp("cert")
    (folder / "index").touch()
    (folder / "serial").write_text("01")
    (folder / "ca.cnf").write_text(
        "[ca]\ndefault_ca=x\n[x]\ndatabase=index\nserial=serial\nnew_certs_dir=.\ndefault_md=sha256\npolicy=p\n"
        "x509_extensions=ext\n[p]\ncommonName=supplied\n[ext]\nsubjectAltName=DNS:localhost\n")
    for args in ("req -new -newkey rsa:2048 -nodes -keyout key.pem -out req.pem -subj /CN=localhost",
                 "ca -batch -config ca.cnf -selfsign -keyfile key.pem -in req.pem -out cert.pem -notext "
                 "-startdate 20200101000000Z -enddate 20210101000000Z"):
        subprocess.run([openssl, *args.split()], cwd=folder, check=True, capture_output=True)
    return folder


@pytest.fixture
def tls_server(expired_cert):
    listener = socket.create_server(("127.0.0.1", 0))

    def start(newest) -> str:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.set_ciphers("DEFAULT:@SECLEVEL=0")
        context.minimum_version = ssl.TLSVersion.TLSv1
        context.maximum_version = newest
        context.load_cert_chain(expired_cert / "cert.pem", expired_cert / "key.pem")

        def serve():
            while True:
                try:
                    conn, _ = listener.accept()
                except OSError:
                    return
                try:
                    context.wrap_socket(conn, server_side=True).close()
                except OSError:
                    conn.close()
        threading.Thread(target=serve, daemon=True).start()
        return f"127.0.0.1:{listener.getsockname()[1]}"

    yield start
    listener.close()


@pytest.mark.filterwarnings("ignore::DeprecationWarning")
def test_ssl_describes_an_expired_certificate_and_old_protocols(tls_server):
    report = ssl_scan.run(tls_server(ssl.TLSVersion.TLSv1_3), OPTS)
    assert "Certificate has expired" in titles(report)
    facts = dict(report.sections[0].kv)
    assert facts["Subject"] == "commonName=localhost" and facts["Subject Alternative Names"] == "localhost"
    assert facts["Trusted by system store"] == "No"
    assert {"Deprecated protocol enabled: TLSv1.0", "Deprecated protocol enabled: TLSv1.1"} <= set(titles(report))


@pytest.mark.filterwarnings("ignore::DeprecationWarning")
def test_ssl_reports_a_server_with_only_old_protocols(tls_server):
    report = ssl_scan.run(tls_server(ssl.TLSVersion.TLSv1), OPTS)
    assert report.status == "Finished"
    assert "No modern TLS (1.2/1.3) offered" in titles(report)
    assert dict(report.sections[0].kv)["Trusted by system store"] == "Unknown"


def test_ssl_expiry_title_is_stable(monkeypatch):
    soon = time.strftime("%b %d %H:%M:%S %Y GMT", time.gmtime(time.time() + 5.5 * 86400))

    class Conn:
        __enter__ = lambda self: self  # noqa: E731
        __exit__ = lambda self, *args: None  # noqa: E731
        getpeercert = lambda self: {"notAfter": soon}  # noqa: E731
    monkeypatch.setattr(ssl_scan.socket, "create_connection", lambda *a, **k: Conn())
    monkeypatch.setattr(ssl_scan.ssl, "create_default_context",
                        lambda: types.SimpleNamespace(wrap_socket=lambda *a, **k: Conn()))
    monkeypatch.setattr(ssl_scan, "_try_protocol", lambda *a: (True, None))
    finding = next(f for f in ssl_scan.run("e.com", OPTS).findings if f.test_id == "ssl_expiring")
    assert finding.title == "Certificate expires soon" and finding.table.rows[0][2] == "5"


def test_ssl_rejects_a_bad_port():
    assert ssl_scan.run("example.com:notaport", OPTS).status == "Failed"


# --------------------------------------------------------------------------- ports, network, adapters

@pytest.fixture
def open_port():
    with socket.create_server(("127.0.0.1", 0)) as listener:
        yield listener.getsockname()[1]


@pytest.mark.parametrize("spec", ["80;443", "80,x", "443-80", ","])
def test_bad_port_lists_are_refused(spec):
    options = ToolOptions(authorized=True, ports=spec)
    for run in (ports.run, network.run):
        report = run("127.0.0.1", options)
        assert report.status == "Failed" and "port list" in report.errors[0]


def test_port_scan_of_an_unresolvable_host_fails(dns):
    report = ports.run("nope.invalid", ToolOptions(authorized=True, ports="80"))
    assert report.status == "Failed" and "resolve" in report.errors[0]


def test_network_finds_a_host_with_only_the_requested_port(open_port, monkeypatch):
    monkeypatch.setattr(network, "DISCOVERY_PORTS", [1])
    report = network.run("127.0.0.1/32", ToolOptions(authorized=True, ports=str(open_port), timeout=1))
    assert dict(report.stats)["Live hosts"] == "1" and dict(report.stats)["Open ports"] == "1"


def test_network_says_when_the_target_is_larger_than_the_limit(monkeypatch):
    monkeypatch.setattr(network, "_alive", lambda *a: False)
    report = network.run("192.0.2.0/24", ToolOptions(authorized=True, max_items=10))
    assert "10-host limit" in report.errors[0] and "192.0.2.10" in report.errors[0]
    assert network.run("192.0.2.0/29", ToolOptions(authorized=True, max_items=10)).errors == []


@pytest.fixture
def engine(monkeypatch):
    """engine(module, stdout, stderr, returncode) fakes the external binary and records its argv."""
    def install(module, stdout="", stderr="", returncode=0):
        calls = []

        def run(argv, **kwargs):
            calls.append(argv)
            return types.SimpleNamespace(stdout=stdout, stderr=stderr, returncode=returncode)
        monkeypatch.setattr(module, "path", lambda: module.BINARY)
        monkeypatch.setattr(module, "version", lambda: "test")
        monkeypatch.setattr(module, "subprocess",
                            types.SimpleNamespace(run=run, TimeoutExpired=subprocess.TimeoutExpired))
        return calls
    return install


XML = '<?xml version="1.0"?><nmaprun>{}</nmaprun>'


def test_nmap_scans_exactly_the_requested_ports(engine):
    calls = engine(nmap, XML.format("<host/>"))
    assert nmap.run("192.0.2.1", ToolOptions(authorized=True, ports="1-2000,8080")).status == "Finished"
    assert calls[0][calls[0].index("-p") + 1] == "1-2000,8080"
    nmap.run("http://[2001:db8::1]:80/", OPTS)
    assert calls[1][-2:] == ["-6", "2001:db8::1"]


@pytest.mark.parametrize("xml", [XML.format(""), XML.format('<host timedout="true"/>'), '<?xml version="1.0"?><nmap'])
def test_nmap_scan_problems_are_not_a_clean_result(engine, xml):
    engine(nmap, xml, 'Failed to resolve "nope.invalid".')
    report = nmap.run("nope.invalid", OPTS)
    assert report.status == "Error" and "Failed to resolve" in report.errors[0] and not report.sections


def test_nuclei_failure_is_not_a_clean_result(engine):
    engine(nuclei, stderr="[INF] starting\n[FTL] no templates provided for scan", returncode=1)
    report = nuclei.run("http://h/", OPTS)
    assert report.status == "Error" and report.errors == ["[FTL] no templates provided for scan"]
    assert not report.sections


def test_nuclei_gets_the_query_as_a_single_target(engine):
    calls = engine(nuclei)
    nuclei.run("http://h/?id=1,2", OPTS)
    assert calls[0][2] == "http://h/?id=1%2C2"
    assert nuclei.run("http://h/a,b", OPTS).status == "Blocked"


def test_sniper_passes_its_options_on(monkeypatch):
    seen = {}

    def stage(name):
        def run(target, options):
            seen[name] = target
            report = ToolReport(tool=name, tool_name=name, target=target)
            report.errors.append("partial")
            return report.finish()
        return types.SimpleNamespace(run=run)

    for name in ("recon_tool", "ssl_scan", "ports_tool", "subdomains_tool", "takeover_tool"):
        monkeypatch.setattr(sniper, name, stage(name))
    counts = {"Critical": 1, "High": 0, "Medium": 2, "Low": 0, "Info": 0}
    monkeypatch.setattr(sniper, "run_scan", lambda options: seen.update(scan=options) or types.SimpleNamespace(
        findings=[], rating_counts=counts, status="Finished"))
    report = sniper.run("https://h.example:8443/app", ToolOptions(authorized=True, cookie="sid=1", delay=2))
    assert seen["ssl_scan"] == "h.example:8443" and seen["ports_tool"] == "h.example"
    assert (seen["scan"].cookie, seen["scan"].delay, seen["scan"].authorized) == ("sid=1", 2, True)
    assert "1C/0H/2M/0L/0I" in report.sections[0].table.rows[0][2]
    assert "SSL/TLS: partial" in report.errors


# --------------------------------------------------------------------------- manifests

def pairs(found) -> list[tuple[str, str]]:
    return [(d["name"], d["version"]) for d in found]


def test_requirements():
    text = "requests[security]==2.19.0 ; python_version > '3'\ndjango == 3.2  # pinned\nfoo==1.*\nbar>=1\n"
    assert pairs(manifests._pypi_req(text)) == [("requests", "2.19.0"), ("django", "3.2")]


def test_go_mod():
    text = """module x
go 1.21
require github.com/gin-gonic/gin v1.6.0
require (
\tgit.sr.ht/~sbinet/gg v0.3.1
\tgolang.org/x/text v0.3.0 // indirect
\texample.com/local v1.0.0
)
exclude (
\tgithub.com/bad/mod v1.0.0
)
retract v1.0.1
replace golang.org/x/text => golang.org/x/text v0.3.8
replace example.com/local => ../local
"""
    assert pairs(manifests._go_mod(text)) == [
        ("github.com/gin-gonic/gin", "1.6.0"), ("git.sr.ht/~sbinet/gg", "0.3.1"), ("golang.org/x/text", "0.3.8")]


def test_yarn_lock():
    berry = """__metadata:
  version: 6

"@babel/core@npm:^7.0.0, @babel/core@npm:^7.1.0":
  version: 7.2.0

"app@workspace:.":
  version: 0.0.0-use.local

"typescript@patch:typescript@^4.0.0#~builtin<compat/typescript>":
  version: 4.9.5
"""
    assert pairs(manifests._yarn_lock(berry)) == [("@babel/core", "7.2.0"), ("typescript", "4.9.5")]
    classic = ('# yarn lockfile v1\n\nfoo@npm:lodash@^4.0.0:\n  version "4.17.20"\n\n'
               'left-pad@^1.0.0:\n  version "1.3.0"\n')
    assert pairs(manifests._yarn_lock(classic)) == [("lodash", "4.17.20"), ("left-pad", "1.3.0")]


def test_npm_lock():
    assert pairs(manifests._npm_lock(json.dumps({"packages": {
        "": {"version": "1.0.0"}, "packages/web": {"name": "@me/web", "version": "1.0.0"},
        "node_modules/web": {"resolved": "packages/web", "link": True},
        "node_modules/foo": {"name": "lodash", "version": "4.17.20"},
        "node_modules/a/node_modules/@b/c": {"version": "2.0.0"}}}))) == [("lodash", "4.17.20"), ("@b/c", "2.0.0")]
    assert pairs(manifests._npm_lock(json.dumps({"dependencies": {
        "foo": {"version": "npm:lodash@4.17.20", "dependencies": {"b": {"version": "1.0.0"}}},
        "g": {"version": "git+ssh://git@github.com/x/y.git#abc"}}}))) == [("lodash", "4.17.20"), ("b", "1.0.0")]


def test_gemfile_lock_drops_the_platform():
    text = "GEM\n  specs:\n    nokogiri (1.13.0-x86_64-linux)\n    rack (2.0.1)\n"
    assert pairs(manifests._gemfile_lock(text)) == [("nokogiri", "1.13.0"), ("rack", "2.0.1")]


@pytest.mark.parametrize("name", ["package-lock.json", "Pipfile.lock", "composer.lock"])
@pytest.mark.parametrize("text", ["[]", "null", "{", '{"packages": [1], "default": [1], "dependencies": 3}',
                                  '{"packages": {"node_modules/a": 1}, "default": {"a": "*"}}'])
def test_json_lockfiles_of_the_wrong_shape(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    assert manifests.find_and_parse(str(tmp_path)) == []


def test_manifest_encodings_names_and_location(tmp_path):
    root = tmp_path / "build" / "project"      # a build directory above the project is not part of it
    (root / "requirements").mkdir(parents=True)
    (root / "node_modules").mkdir()
    (root / "requirements.txt").write_bytes("django==2.0\r\n".encode("utf-16"))
    (root / "requirements-prod.txt").write_bytes(b"\xef\xbb\xbfflask==1.0\n")
    (root / "requirements" / "base.txt").write_text("jinja2==2.0\n")
    (root / "node_modules" / "requirements.txt").write_text("skipped==1.0\n")
    assert set(pairs(manifests.find_and_parse(str(root)))) == {("django", "2.0"), ("flask", "1.0"), ("jinja2", "2.0")}


@pytest.mark.parametrize("installed,expected", [("3.2.5", "3.2.14"), ("4.0.1", "4.0.4"), ("4.1.0", "")])
def test_upgrade_advice_stays_on_the_nearest_fixed_branch(installed, expected):
    best, _ = deps._upgrade_advice({"name": "django", "version": installed}, ["3.2.13, 4.0.4", "3.2.14, 4.0.3"])
    assert best == expected


@pytest.mark.parametrize("html,title", [
    ("<html><head><TITLE lang=en> A\n b </TITLE>", "A b"), ("<title>", ""), ("<p>none</p>", ""),
])
def test_typosquat_title(html, title):
    from webscan.tools import typosquat
    assert typosquat._title(html) == title


def test_upgrade_advice_clears_every_advisory():
    dep = {"name": "django", "version": "2.0"}
    assert deps._upgrade_advice(dep, ["2.0.2", "2.2.28", "2.2.9"]) == ("2.2.28", "Upgrade django to 2.2.28 or later.")
    best, advice = deps._upgrade_advice(dep, ["2.0.2", "1.11.29", ""])
    assert best == "2.0.2" and "2 of the advisories" in advice
    assert deps._upgrade_advice(dep, ["", "5a3f0c"])[0] == ""
    assert deps._version_key("2.0rc1") < deps._version_key("2.0") < deps._version_key("2.0.1")


def test_offline_dependencies_are_reported_as_unchecked(tmp_path):
    (tmp_path / "requirements.txt").write_text("webscan-uncached-package==2.0\n")
    report = deps.run(str(tmp_path), ToolOptions(offline=True))
    assert "1 of 1 dependencies could not be checked" in report.errors[0]


# --------------------------------------------------------------------------- secrets and code scan

SECRET = "Kx9vQ2" + "hunterZ"  # assembled so no literal credential is committed


@pytest.mark.parametrize("line", [
    f'"password": "{SECRET}",',
    '{"aws_secret_access_key": "' + "Ab1/" * 10 + '"}',
    "-----BEGIN PGP PRIVATE KEY" + " BLOCK-----",
    "-----BEGIN ENCRYPTED PRIVATE" + " KEY-----",
    f"redis://:{SECRET}@cache:6379/0",
    f'password = "greatest{SECRET}"',
    f'password="changeme123"; db_password="{SECRET}"',
    'key="AIza' + "a" * 34 + '-"',
])
def test_secrets_found(line):
    assert len(secrets.find_secrets(line)) == 1


@pytest.mark.parametrize("line", [
    "postgres://${DB_USER}:${DB_PASS}@db/app", 'f"postgres://{user}:{pw}@db/app"', 'password = "test1234"',
    'password: "{{ vault_password }}"', f"DB_PASSWORD={SECRET}",
])
def test_secrets_not_reported(line):
    assert secrets.find_secrets(line) == []


def test_env_files_may_hold_unquoted_secrets(tmp_path):
    (tmp_path / ".env").write_text(f"DB_PASSWORD={SECRET}\nAPI_TOKEN=$FROM_VAULT\nSECRET=changeme1\n")
    report = secrets.run(str(tmp_path), ToolOptions())
    assert dict(report.stats)["Secrets found"] == "1"
    assert SECRET not in json.dumps(report.as_dict())


def test_redaction_hides_short_connection_passwords():
    assert "abc" not in secrets._redact("mysql://root:abc@")


def rules(line: str) -> list[str]:
    return [rule[0] for rule in codescan.SAST if rule[2].search(line)]


@pytest.mark.parametrize(("line", "expected"), [
    ("const m = /a(b)/.exec(str);", []), ("exec(code)", ["py_exec"]),
    ("model.eval()", []), ("eval(x)", ["eval"]), ("window.eval(x)", ["eval"]),
    ('cur.execute("SELECT * FROM t WHERE id = %s", (uid,))', []),
    ('cur.execute("SELECT * FROM t WHERE n LIKE \'%x\'")', []),
    ('cur.execute("SELECT * FROM t WHERE id = %s" % uid)', ["sql_fmt"]),
    ('cur.execute("SELECT * FROM t WHERE id = " + uid)', ["sql_fmt"]),
    ('cur.execute("DELETE FROM t WHERE id = {}".format(uid))', ["sql_fmt"]),
    ('cur.execute(f"SELECT * FROM t WHERE id = {uid}")', ["sql_fmt"]),
    ("yaml.load(open(p).read(), Loader=yaml.SafeLoader)", []), ("yaml.load(f)", ["deserialize"]),
])
def test_sast_rules(line, expected):
    assert rules(line) == expected


def scan(tmp_path: Path, files: dict[str, str]) -> dict[str, list]:
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    report = codescan.run(str(tmp_path), ToolOptions())
    assert report.status == "Finished"
    return {f.test_id: f.table.rows for f in report.findings}


def test_code_scan_under_a_directory_named_build(tmp_path):
    root = tmp_path / "build" / "project"
    found = scan(root, {"a.py": f'password = "{SECRET}"\nos.system(x)\n', "vendor/b.py": "os.system(y)\n"})
    assert found["sast_os_command"] == [["a.py", "2", "os.system(x)"]]
    assert dict(secrets.run(str(root), ToolOptions()).stats)["Secrets found"] == "1"


def test_code_scan_evidence_is_redacted(tmp_path):
    found = scan(tmp_path, {
        "a.py": f'requests.get(u, verify=False, token="{SECRET}")\n',
        "b.py": f'os.system("psql postgres://me:{SECRET}@db")\n',
        "package.json": json.dumps({"scripts": {"install": f"x --token='{SECRET}'"}}),
        "package-lock.json": json.dumps({"packages": {"node_modules/a": {
            "version": "1.0.0", "resolved": f"git+https://me:{SECRET}@git.example/a.git"}}})})
    assert {"sast_tls_off", "sast_os_command", "sc_install_scripts", "sc_nonregistry"} <= set(found)
    assert SECRET not in json.dumps(found)


def test_typosquat_dependencies(tmp_path):
    names = ["preact", "nuxt", "vuex", "color", "@me/reakt", "axois", "raect", "react"]
    found = scan(tmp_path, {"package.json": json.dumps({"dependencies": dict.fromkeys(names, "1")})})
    assert [row[1] for row in found["sc_typosquat"]] == ["axois", "raect"]


@pytest.mark.parametrize("files", [
    {"package.json": "[]", "package-lock.json": "[]"},
    {"package.json": '{"scripts": {"install": null}}', "package-lock.json": '{"packages": [1]}'},
    {"package-lock.json": '{"packages": {"node_modules/web": {"resolved": "packages/web", "link": true}}}'},
])
def test_code_scan_odd_npm_files(tmp_path, files):
    assert "sc_nonregistry" not in scan(tmp_path, files)


def test_dockerfile_images_and_users(tmp_path):
    found = scan(tmp_path, {
        "Dockerfile": "FROM python AS base\nFROM registry:5000/app\nFROM scratch\nFROM base\nFROM ${IMAGE}\n"
                      "from --platform=linux/amd64 node:latest as web\nFROM a@sha256:" + "0" * 64 + "\nUSER 0\n"})
    assert [row[1:] for row in found["cfg_dockerfile"]] == [
        ["1", "FROM without a pinned tag"], ["2", "FROM without a pinned tag"], ["6", "FROM ...:latest"],
        ["8", "USER root"]]


def test_unpinned_actions(tmp_path):
    found = scan(tmp_path, {".github/workflows/ci.yml": (
        "- uses: github/codeql-action/init@v3\n- uses: 'actions/checkout@v4'\n- uses: ./local\n"
        "- uses: actions/cache@" + "a" * 40 + "\n")})
    assert [row[2] for row in found["cfg_unpinned_action"]] == ["github/codeql-action/init@v3", "actions/checkout@v4"]


@pytest.mark.parametrize("target,landing,expected", [
    ("http://a.test/?q=1", "https://a.test/?q=1", "https://a.test/?q=1"),
    ("https://a.test/", "https://www.a.test/", "https://www.a.test/"),
    ("http://a.test/r?q=1", "http://a.test/home", "http://a.test/r?q=1"),  # same origin: test what was asked
    ("https://a.test/", "http://a.test/", "https://a.test/"),
    ("http://a.test/", "https://other.test/", "http://a.test/"),
    ("http://a.test/", "http://a.test:9000/", "http://a.test/"),
])
def test_active_tools_follow_the_site_to_its_landing_address(target, landing, expected):
    from types import SimpleNamespace

    from webscan.tools.injection import active_base

    client = SimpleNamespace(get=lambda url, **_: SimpleNamespace(ok=True, url=landing, history=[url]))
    assert active_base(client, target) == expected
