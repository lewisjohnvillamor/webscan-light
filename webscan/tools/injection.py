"""Shared injection-point discovery for the active detectors."""
from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from webscan.core.http import HttpClient, Response, same_origin
from webscan.core.spider import crawl, landing_url


@dataclass
class InjectionPoint:
    method: str          # GET or POST
    url: str             # request URL (query stripped for POST)
    param: str           # parameter name
    base_params: dict    # the other parameters, kept at their original values

    def build(self, value: str) -> tuple[str, str, dict]:
        """Return (method, url, data-or-None) with ``param`` set to ``value``."""
        params = dict(self.base_params)
        params[self.param] = value
        if self.method == "GET":
            parsed = urlparse(self.url)
            query = urlencode(params)
            return "GET", urlunparse(parsed._replace(query=query)), None
        return "POST", self.url, params

    def send(self, client: HttpClient, value: str) -> Response:
        method, url, data = self.build(value)
        return client.request(method, url, data=data, cache=False)

    @property
    def original(self) -> str:
        return self.base_params.get(self.param, "1")


def confirmed_delay(client: HttpClient, point: InjectionPoint, payload: Callable[[int], str],
                    long: int, short: int) -> float | None:
    """The delay in seconds if the response time follows the requested sleep, else None.

    A slow or jittery endpoint also answers late, so the short sleep must cost its own
    time on top of an ordinary request, and clearly less than the long one.
    """
    def timed(value: str) -> tuple[bool, float]:
        start = time.monotonic()
        resp = point.send(client, value)
        return resp.ok, time.monotonic() - start

    ok, slow = timed(payload(long))
    if not ok or slow < long - 0.5:
        return None
    ok_control, control = timed(point.original)
    ok_short, brief = timed(payload(short))
    if not (ok_control and ok_short):
        return None
    follows = short - 0.5 <= brief - control <= short + 1.5 and slow - brief >= (long - short) / 2
    return slow if follows else None


def active_base(client: HttpClient, target: str, cookie: str = "") -> str:
    """The URL to test: ``target``, or its https/www address when it only redirects there.

    Forms on the landing site post to that origin, so without this none would match.
    """
    landing = landing_url(client, target, cookie)
    port = urlparse(landing).port
    if same_origin(target, landing) or target.startswith("https://") and not landing.startswith("https://"):
        return target
    # Another port on the same host is a different service, not another address of the site.
    return landing if port in (None, 80, 443, urlparse(target).port) else target


def discover(client: HttpClient, target: str, max_pages: int, max_depth: int,
             render: bool = False, cookie: str = "") -> list[InjectionPoint]:
    """Crawl the target and enumerate GET/POST parameters worth testing."""
    target = active_base(client, target, cookie)
    result = crawl(client, target, max_pages=max_pages, max_depth=max_depth, render=render)
    points: list[InjectionPoint] = []
    seen: set[tuple] = set()

    for url in dict.fromkeys([*result.requested, *(page.url for page in result.pages)]):
        if not same_origin(target, url):
            continue
        query = dict(parse_qsl(urlparse(url).query, keep_blank_values=True))
        for name in query:
            key = ("GET", urlparse(url).path, name)
            if key not in seen:
                seen.add(key)
                points.append(InjectionPoint("GET", url, name, query))

    for form in result.forms:
        # Payloads go only to the scanned origin, never to a third party the page points at.
        if not same_origin(target, form.action):
            continue
        params = {i.get("name", ""): (i.get("value", "") or "test")
                  for i in form.inputs if i.get("name")}
        for name in list(params):
            key = (form.method, urlparse(form.action).path, name)
            if key in seen:
                continue
            seen.add(key)
            points.append(InjectionPoint(form.method, form.action, name, params))
    return points
