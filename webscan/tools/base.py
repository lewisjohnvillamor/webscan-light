"""Tool registry and shared options for the scanner suite.

Each tool is a callable that takes a target and ToolOptions and returns a
ToolReport. Tools register metadata so the CLI and web UI can list them.
"""
from __future__ import annotations

import functools
import ipaddress
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import urlparse

from webscan.core.toolreport import ToolReport


def split_target(target: str) -> tuple[str, int | None]:
    """(host, explicit port) of a URL, host[:port][/path] or IP literal; ValueError on a bad port."""
    target = target.strip()
    try:
        return str(ipaddress.ip_address(target.strip("[]"))), None  # a bare IPv6 address is all colons
    except ValueError:
        pass
    parsed = urlparse(target if "://" in target else "//" + target)
    return (parsed.hostname or "").rstrip("."), parsed.port


def target_host(target: str) -> str:
    try:
        return split_target(target)[0]
    except ValueError:
        try:
            return (urlparse(target if "://" in target else "//" + target).hostname or "").rstrip(".")
        except ValueError:
            return ""


ToolFunc = Callable[[str, "ToolOptions"], ToolReport]


@dataclass
class ToolOptions:
    timeout: float = 10.0
    workers: int = 40
    offline: bool = False
    verify_tls: bool = True
    # tool-specific knobs (only the relevant ones are read by each tool)
    ports: str = ""              # "top100" | "top1000" | "1-1024" | "80,443,..."
    wordlist: str = ""           # path to a custom wordlist
    max_items: int = 0           # cap results (0 = tool default)
    delay: float = 0.0           # min seconds between requests (politeness)
    render: bool = False         # render pages with headless Chromium (SPA support)
    cookie: str = ""             # cookie string for authenticated scanning
    active: bool = False         # opt-in to active payload testing
    authorized: bool = False     # explicit consent for intrusive tools
    extra: dict[str, str] = field(default_factory=dict)


@dataclass
class ToolSpec:
    id: str
    name: str
    category: str                # "Recon" | "Vulnerability" | "Exploit"
    description: str
    func: ToolFunc
    glyph: str = "🛡"
    active: bool = False         # sends payloads / is intrusive
    local_fs: bool = False       # reads the local filesystem (CLI only; unsafe over the web)
    target_hint: str = "URL or hostname"
    order: int = 100


_REGISTRY: dict[str, ToolSpec] = {}


BLOCKED_MESSAGE = ("Active testing is disabled. Re-run with --authorized (CLI) or tick the "
                   "authorization box (UI) to confirm you are permitted to test this target.")


def _require_authorization(spec: ToolSpec, func: ToolFunc) -> ToolFunc:
    @functools.wraps(func)
    def guarded(target: str, options: ToolOptions) -> ToolReport:
        if not options.authorized:
            report = ToolReport(tool=spec.id, tool_name=spec.name, target=target)
            report.errors.append(BLOCKED_MESSAGE)
            return report.finish("Blocked")
        return func(target, options)

    return guarded


def tool(**meta) -> Callable[[ToolFunc], ToolFunc]:
    # Active tools are wrapped so consent is enforced at every entry point
    # (CLI, web, scheduler, other tools calling run() directly), not just the UI.
    def decorator(func: ToolFunc) -> ToolFunc:
        spec = ToolSpec(func=func, **meta)
        if spec.id in _REGISTRY:
            raise ValueError(f"duplicate tool id: {spec.id}")
        if spec.active:
            spec.func = _require_authorization(spec, func)
        _REGISTRY[spec.id] = spec
        return spec.func

    return decorator


def all_tools() -> list[ToolSpec]:
    return sorted(_REGISTRY.values(), key=lambda s: (s.order, s.name))


def get_tool(tool_id: str) -> ToolSpec | None:
    return _REGISTRY.get(tool_id)


def load_tools() -> None:
    from webscan import tools as _tools  # noqa: F401  (imports every tool module)
