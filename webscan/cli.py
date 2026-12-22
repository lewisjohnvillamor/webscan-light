"""Command line interface."""
from __future__ import annotations

import argparse
import logging
import os
import re
import sys
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

from webscan import __version__
from webscan.core.durations import format_duration, parse_duration
from webscan.core.engine import ScanOptions, run_scan
from webscan.core.models import ScanResult, Severity
from webscan.core.registry import all_checks, load_checks
from webscan.report import csvout, jsonout, pdf, sarif
from webscan.report import html as html_report

SEVERITY_BY_NAME = {s.name.lower(): s for s in Severity}

MAX_TERMINAL_ROWS = 40

SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="webscan",
        description="webscan-light — a free, self-hosted website vulnerability scanner.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  webscan scan example.com\n"
            "  webscan scan https://example.com -f html -o report.html --open\n"
            "  webscan scan example.com -f pdf -o report.pdf\n"
            "  webscan scan example.com -f json --fail-on high\n"
            "  webscan serve --port 8000\n"
            "  webscan list-tests\n"
        ),
    )
    parser.add_argument("--version", action="version", version=f"webscan-light {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", help="scan a website and produce a report")
    scan.add_argument("target", help="URL or hostname to scan")
    scan.add_argument("-f", "--format", default="terminal",
                      choices=["terminal", "html", "pdf", "json", "sarif", "csv"],
                      help="report format (default: terminal)")
    scan.add_argument("-o", "--output", help="write the report to this path")
    scan.add_argument("--open", action="store_true", dest="open_report",
                      help="open the generated report in the default application")
    scan.add_argument("--max-pages", type=int, default=15, help="pages to crawl (default: 15)")
    scan.add_argument("--max-depth", type=int, default=2, help="crawl depth (default: 2)")
    scan.add_argument("--timeout", type=float, default=15.0, help="per-request timeout in seconds")
    scan.add_argument("--workers", type=int, default=8, help="parallel checks (default: 8)")
    scan.add_argument("--delay", type=float, default=0.0,
                      help="min seconds between requests (politeness; avoids rate-limits/bans)")
    scan.add_argument("--render", action="store_true", help="render pages with headless Chromium (JS/SPA support)")  # noqa: E501
    scan.add_argument("--respect-robots", action="store_true",
                      help="honour the target's robots.txt (polite, production-safe runs)")
    scan.add_argument("--insecure", action="store_true",
                      help="do not verify the target's TLS certificate")
    scan.add_argument("--offline", action="store_true",
                      help="skip online CVE/EPSS/KEV lookups and use only cached data")
    scan.add_argument("--min-cvss", type=float, default=0.0,
                      help="ignore CVEs scoring below this value (default: 0)")
    scan.add_argument("--user-agent", help="override the User-Agent header")
    scan.add_argument("-H", "--header", action="append", default=[], metavar="'Name: value'",
                      help="extra request header; repeatable (e.g. a session cookie)")
    scan.add_argument("--cookie", default="", metavar="'a=b; c=d'",
                      help="authenticate with a cookie string (logged-in scanning)")
    scan.add_argument("--authorized", action="store_true",
                      help="you may test this target: also try the PUT, DELETE and CONNECT methods, "
                           "which could change content")
    scan.add_argument("--login-url", default="", help="form-login URL to POST credentials to")
    scan.add_argument("--login-data", default="", metavar="'user=x&pass=y'",
                      help="form-login body (urlencoded) POSTed to --login-url")
    scan.add_argument("--logged-in", default="", metavar="TEXT",
                      help="text expected on the target once authenticated (verifies login)")
    scan.add_argument("--only", default="", metavar="IDS",
                      help="comma-separated test ids to run exclusively")
    scan.add_argument("--skip", default="", metavar="IDS",
                      help="comma-separated test ids to skip")
    scan.add_argument("--include-exchanges", action="store_true",
                      help="embed raw request/response pairs in HTML and PDF reports")
    scan.add_argument("--fail-on", choices=list(SEVERITY_BY_NAME), metavar="SEVERITY",
                      help="exit with status 2 if a finding at or above this severity is found")
    scan.add_argument("-q", "--quiet", action="store_true", help="suppress progress output")
    scan.add_argument("-v", "--verbose", action="store_true", help="log check failures in detail")

    serve = subparsers.add_parser("serve", help="run the local web UI")
    serve.add_argument("--host", default="127.0.0.1",
                       help="bind address (default: 127.0.0.1, loopback only)")
    serve.add_argument("--port", type=int, default=8000, help="port (default: 8000)")
    serve.add_argument("--reload", action="store_true", help="auto-reload on code changes")

    subparsers.add_parser("list-tests", help="list every test the website scanner performs")
    subparsers.add_parser("tools", help="list every tool in the suite")

    run_p = subparsers.add_parser("run", help="run a specific tool (see 'webscan tools')")
    run_p.add_argument("tool", help="tool id, e.g. ssl, ports, subdomains, xss")
    run_p.add_argument("target", help="URL, hostname, IP or CIDR (depends on the tool)")
    run_p.add_argument("-f", "--format", default="terminal",
                       choices=["terminal", "html", "pdf", "json", "csv"], help="report format")
    run_p.add_argument("-o", "--output", help="write the report to this path")
    run_p.add_argument("--open", action="store_true", dest="open_report",
                       help="open the generated report")
    run_p.add_argument("--ports", default="", help="ports for port/network scans (top100|top1000|1-1024|80,443)")
    run_p.add_argument("--wordlist", default="", help="custom wordlist for fuzz/subdomain tools")
    run_p.add_argument("--max-items", type=int, default=0, help="cap results / crawl breadth")
    run_p.add_argument("--timeout", type=float, default=10.0, help="per-request timeout")
    run_p.add_argument("--workers", type=int, default=40, help="parallel workers")
    run_p.add_argument("--delay", type=float, default=0.0, help="min seconds between requests (politeness)")
    run_p.add_argument("--render", action="store_true", help="render pages with headless Chromium (JS/SPA)")
    run_p.add_argument("--cookie", default="", metavar="COOKIE",
                       help="authenticate with a cookie string, e.g. 'a=b; c=d'")
    run_p.add_argument("--offline", action="store_true", help="skip online lookups")
    run_p.add_argument("--insecure", action="store_true", help="do not verify TLS")
    run_p.add_argument("--authorized", action="store_true",
                       help="confirm you are permitted to actively test this target (required by every active tool)")
    run_p.add_argument("--time-based", action="store_true", help="enable time-based SQLi probe")
    run_p.add_argument("--fail-on", choices=list(SEVERITY_BY_NAME), metavar="SEVERITY",
                       help="exit 2 if a finding at or above this severity is found, "
                            "1 if the tool was blocked from running")
    run_p.add_argument("-q", "--quiet", action="store_true")

    hist = subparsers.add_parser("history", help="list stored scans")
    hist.add_argument("query", nargs="?", default="", help="filter by target substring")
    hist.add_argument("--limit", type=int, default=30, help="rows to show (default: 30)")

    sch = subparsers.add_parser("schedule", help="add a recurring scan")
    sch.add_argument("tool", help="tool id (or 'website')")
    sch.add_argument("target", help="URL, host or domain")
    sch.add_argument("--every", default="1d", help="interval, e.g. 30m, 12h, 1d, 2w (default 1d)")
    sch.add_argument("--authorized", action="store_true", help="authorise active tools")

    subparsers.add_parser("schedules", help="list recurring scans").add_argument(
        "--remove", metavar="ID", help="delete a schedule by id")

    subparsers.add_parser("scheduler",
                          help="run the scheduler loop in the foreground (headless, no web UI)")

    update = subparsers.add_parser("update", help="pre-warm the CVE/EPSS/KEV cache")
    update.add_argument("software", nargs="*",
                        help="'vendor:product@version' pairs, e.g. f5:nginx@1.18.0")
    update.add_argument("--kev", action="store_true", help="refresh only the CISA KEV catalog")
    return parser


def _parse_headers(values: list[str]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for value in values:
        if ":" not in value:
            raise SystemExit(f"invalid --header value (expected 'Name: value'): {value}")
        name, _, content = value.partition(":")
        headers[name.strip()] = content.strip()
    return headers


def _default_output(target: str, extension: str, prefix: str = "") -> Path:
    try:
        host = urlparse(target if "://" in target else f"https://{target}").hostname
    except ValueError:
        host = None
    host = prefix + re.sub(r"[^\w.-]+", "-", host or "scan")
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return Path(f"webscan-{host}-{stamp}.{extension}")


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}{'' if count == 1 else 's'}"


def cmd_list_tests() -> int:
    load_checks()
    specs = all_checks()
    width = max(len(spec.test_id) for spec in specs)
    print(f"webscan-light performs {len(specs)} tests:\n")
    for spec in specs:
        print(f"  {spec.test_id.ljust(width)}  {spec.description}")
    return 0


def cmd_tools() -> int:
    from webscan.tools.base import all_tools, load_tools
    load_tools()
    specs = all_tools()
    width = max(len(s.id) for s in specs)
    print(f"webscan-light suite — {len(specs)} tools (plus 'webscan scan' for the website scanner):\n")
    order = {"Recon": 0, "Vulnerability": 1, "Exploit": 2}
    specs = sorted(specs, key=lambda s: (order.get(s.category, 9), s.order, s.name))
    current = ""
    for spec in specs:
        if spec.category != current:
            current = spec.category
            print(f"  {current}:")
        flag = "  [active]" if spec.active else ""
        print(f"    {spec.id.ljust(width)}  {spec.name}{flag}")
        print(f"    {' '.ljust(width)}  {spec.description}")
    print("\n  Run one with:  webscan run <tool> <target>")
    return 0


def cmd_history(args: argparse.Namespace) -> int:
    from webscan.core import history
    rows = history.list_scans(limit=args.limit, target=args.query or None)
    if not rows:
        print("No stored scans yet.")
        return 0
    print(f"{'DATE':<17} {'RISK':<9} {'FINDINGS':<9} {'TOOL':<20} TARGET")
    for r in rows:
        when = (r["created_at"] or "")[:16].replace("T", " ")
        print(f"{when:<17} {r['overall_risk']:<9} {str(r['findings_count']):<9} "
              f"{r['tool_name'][:20]:<20} {r['target']}")
    print(f"\n{len(rows)} scans. Open a full report with 'webscan serve' -> History.")
    return 0


def cmd_schedule(args: argparse.Namespace) -> int:
    from webscan.core import scheduler
    try:
        entry = scheduler.add_schedule(args.tool, args.target, parse_duration(args.every),
                                       {"authorized": args.authorized})
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"Scheduled {entry['tool_name']} on {entry['target']} every "
          f"{format_duration(entry['interval_seconds'])} (id {entry['id']}).")
    print("Run 'webscan scheduler' (or 'webscan serve') to execute due schedules.")
    return 0


def cmd_schedules(args: argparse.Namespace) -> int:
    from webscan.core import database
    if getattr(args, "remove", None):
        if not database.get_schedule(args.remove):
            print(f"error: no schedule with id '{args.remove}'", file=sys.stderr)
            return 1
        database.delete_schedule(args.remove)
        print(f"Removed schedule {args.remove}.")
        return 0
    rows = database.list_schedules()
    if not rows:
        print("No schedules yet. Add one with 'webscan schedule <tool> <target> --every 1d'.")
        return 0
    print(f"{'ID':<14}{'EVERY':<9}{'TOOL':<20}{'NEXT RUN':<18}TARGET")
    for r in rows:
        every = format_duration(r["interval_seconds"])
        nxt = (r["next_run"] or "")[:16].replace("T", " ")
        print(f"{r['id']:<14}{every:<9}{r['tool_name'][:20]:<20}{nxt:<18}{r['target']}")
    return 0


def cmd_scheduler(args: argparse.Namespace) -> int:
    import time

    from webscan.core import notify, scheduler
    channels = notify.channels_configured()
    print(f"webscan scheduler running. Alert channels: {', '.join(channels) or 'none configured'}.")
    print("Press Ctrl-C to stop.")
    try:
        while True:
            ran = scheduler.run_due()
            if ran:
                print(f"[{__import__('datetime').datetime.now():%H:%M:%S}] ran {ran} scheduled scan(s)")
            time.sleep(30)
    except KeyboardInterrupt:
        print("\nstopped.")
    return 0


def cmd_update(args: argparse.Namespace) -> int:
    from webscan.intel.feeds import Intel
    intel = Intel()
    if args.kev or not args.software:
        count = len(intel.kev_ids(refresh=True))
        if not intel.errors:
            print(f"CISA KEV catalog refreshed: {count} entries.")
        if args.kev:
            args.software = []
    total = done = 0
    for pair in args.software:
        if "@" not in pair:
            print(f"skipping '{pair}' (expected vendor:product@version)", file=sys.stderr)
            continue
        vp, _, version = pair.partition("@")
        cves = intel.cves_for(vp, version)
        intel.enrich_epss(cves)
        intel.enrich_kev(cves)
        total += len(cves)
        done += 1
        print(f"  {pair}: {len(cves)} CVEs cached")
    if args.software:
        print(f"Done. {total} CVEs cached for {_plural(done, 'product')}.")
    for error in intel.errors:
        print(f"note: {error}", file=sys.stderr)
    return 1 if intel.errors or done < len(args.software) else 0


def cmd_run(args: argparse.Namespace) -> int:
    from webscan.tools.base import ToolOptions, get_tool, load_tools
    from webscan.tools.ports import parse_ports
    load_tools()
    spec = get_tool(args.tool)
    if not spec:
        print(f"error: unknown tool '{args.tool}'. Run 'webscan tools' to list them.",
              file=sys.stderr)
        return 1

    options = ToolOptions(
        timeout=args.timeout, workers=args.workers, offline=args.offline,
        verify_tls=not args.insecure, ports=args.ports, wordlist=args.wordlist, delay=args.delay,
        render=args.render, cookie=args.cookie,
        max_items=args.max_items, active=True, authorized=args.authorized,
        extra={"time_based": "1"} if args.time_based else {},
    )
    if spec.active and not args.quiet and sys.stderr.isatty():
        print(f"  Running {spec.name} against {args.target} — only test systems you are "
              "authorised to.", file=sys.stderr)

    try:
        if args.ports and not parse_ports(args.ports):
            raise ValueError(f"invalid --ports value: {args.ports}")
        report = spec.func(args.target, options)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if report.status in ("Finished", "Partial"):
        try:
            from webscan.core import history
            history.record(report)
        except Exception:  # noqa: BLE001
            pass  # nosec B110: history persistence is best-effort

    try:
        _emit_tool(report, spec.id, args)
    except BrokenPipeError:
        raise
    except OSError as exc:
        print(f"error: could not write the report: {exc}", file=sys.stderr)
        return 1
    return _tool_exit(report, args)


def _emit_tool(report, tool_id: str, args: argparse.Namespace) -> None:
    from webscan.report import generic
    fmt = args.format
    if fmt == "terminal":
        _print_tool_terminal(report)
        return
    if args.output:
        output = Path(args.output)
    elif fmt in ("json", "csv") and not sys.stdout.isatty():
        if fmt == "csv":
            print(csvout.render_csv(report), end="")
        else:
            print(generic.render_json(report))
        return
    else:
        output = _default_output(report.target, fmt, prefix=f"{tool_id}-")

    if fmt == "html":
        generic.write(report, output)
    elif fmt == "json":
        _write_text(output, generic.render_json(report))
    elif fmt == "csv":
        _write_text(output, csvout.render_csv(report))
    else:
        try:
            pdf.html_to_pdf(generic.render(report), output)
        except pdf.PdfUnavailable as exc:
            print(f"error: {exc}", file=sys.stderr)
            fallback = output.with_suffix(".html")
            generic.write(report, fallback)
            print(f"wrote HTML instead: {fallback}", file=sys.stderr)
            return
    print(f"report written to {output}")
    if args.open_report:
        _open(output)


def _tool_exit(report, args) -> int:
    if report.status in ("Failed", "Blocked"):
        for error in report.errors:
            print(f"note: {error}", file=sys.stderr)
        # A blocked tool tested nothing, so it must not pass a --fail-on gate.
        return 1 if report.status == "Failed" or args.fail_on else 0
    if args.fail_on:
        threshold = SEVERITY_BY_NAME[args.fail_on]
        if any(f.severity >= threshold for f in report.findings):
            return 2
    return 0


def _print_tool_terminal(report) -> None:
    try:
        from rich.console import Console
        from rich.markup import escape
        from rich.table import Table as RichTable
    except ImportError:
        print(f"\n{report.tool_name} — {report.target}  [{report.status}]")
        for f in report.sorted_findings:
            print(f"  [{f.severity.label.upper()}] {f.title}")
        return
    # Everything taken from a scan is escaped: it may contain [markup].
    console = Console(emoji=False)
    console.print()
    console.rule(f"[bold]{report.tool_name}[/] · {escape(report.target)}")
    style = SEVERITY_STYLE[report.overall_risk]
    console.print(f"  Overall risk: [{style}]{report.overall_risk.label}[/]  "
                  f"· {_plural(len(report.findings), 'finding')} · {report.duration_seconds}s\n")
    for section in report.sections:
        if section.table and section.table.rows:
            table = RichTable(title=escape(section.title), title_justify="left", header_style="bold",
                              show_lines=False)
            for column in section.table.columns:
                table.add_column(escape(column))
            for row in section.table.rows[:MAX_TERMINAL_ROWS]:
                table.add_row(*[escape(str(c)[:80]) for c in row])
            console.print(table)
            hidden = len(section.table.rows) - MAX_TERMINAL_ROWS
            if hidden > 0:
                console.print(f"  … {_plural(hidden, 'more row')}; use -f html, json or pdf for all of them.")
        elif section.kv:
            console.print(f"[bold]{escape(section.title)}[/]")
            for k, v in section.kv:
                console.print(escape(f"  {k}: {v}"))
        console.print()
    if report.findings:
        table = RichTable(title="Findings", title_justify="left", header_style="bold")
        table.add_column("Risk", no_wrap=True)
        table.add_column("Finding")
        for f in report.sorted_findings:
            table.add_row(f"[{SEVERITY_STYLE[f.severity]}]{f.severity.label}[/]", escape(f.title))
        console.print(table)
    for error in report.errors:
        console.print(f"  [yellow]note:[/] {escape(error)}")
    console.print()


def cmd_serve(args: argparse.Namespace) -> int:
    try:
        import uvicorn
    except ImportError:
        print("The web UI needs starlette and uvicorn:\n  pip install 'webscan-light[web]'",
              file=sys.stderr)
        return 1
    reload = args.reload
    if reload:
        try:
            import watchfiles  # noqa: F401
        except ImportError:
            print("note: --reload needs watchfiles (pip install watchfiles); starting without it",
                  file=sys.stderr)
            reload = False
    exposed = args.host not in ("127.0.0.1", "localhost", "::1")
    if exposed and not os.environ.get("WEBSCAN_TOKEN", "").strip():
        if os.environ.get("WEBSCAN_NO_AUTH", "").lower() in ("1", "true", "yes", "on"):
            print("WARNING: WEBSCAN_NO_AUTH is set. Anyone who can reach this port can drive scans "
                  "from your server.", file=sys.stderr)
        else:
            import secrets
            os.environ["WEBSCAN_TOKEN"] = secrets.token_urlsafe(24)
            print("No WEBSCAN_TOKEN set for a non-loopback address, so one was generated for this run:\n\n"
                  f"    {os.environ['WEBSCAN_TOKEN']}\n\n"
                  "Use it to sign in. Set WEBSCAN_TOKEN=<secret> to keep the same one across restarts.",
                  file=sys.stderr)
    if exposed and os.environ.get("WEBSCAN_ALLOW_PRIVATE", "").lower() in ("1", "true", "yes", "on"):
        print("WARNING: WEBSCAN_ALLOW_PRIVATE is on and the server is exposed — targets may "
              "include your internal network.", file=sys.stderr)
    print(f"webscan-light UI -> http://{args.host}:{args.port}")
    uvicorn.run("webscan.web.app:app", host=args.host, port=args.port,
                reload=reload, log_level="info")
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )
    options = ScanOptions(
        target=args.target,
        max_pages=args.max_pages,
        max_depth=args.max_depth,
        timeout=args.timeout,
        workers=args.workers,
        verify_tls=not args.insecure,
        offline=args.offline,
        min_cvss=args.min_cvss,
        delay=args.delay,
        render=args.render,
        respect_robots=args.respect_robots,
        cookie=args.cookie,
        login_url=args.login_url,
        login_data=args.login_data,
        logged_in=args.logged_in,
        user_agent=args.user_agent,
        extra_headers=_parse_headers(args.header),
        authorized=args.authorized,
        only=[i.strip() for i in args.only.split(",") if i.strip()],
        skip=[i.strip() for i in args.skip.split(",") if i.strip()],
    )

    load_checks()
    unknown = {*options.only, *options.skip} - {spec.test_id for spec in all_checks()}
    if unknown:
        print(f"error: unknown test id(s): {', '.join(sorted(unknown))}. "
              "Run 'webscan list-tests' to list them.", file=sys.stderr)
        return 1

    progress = None if args.quiet else _make_progress()
    try:
        result = run_scan(options, progress=progress)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        if progress:
            progress("done", 0, 0)

    if result.status == "Finished":
        try:
            from webscan.core import history
            history.record(result)
        except Exception:  # noqa: BLE001
            pass  # nosec B110: history persistence is best-effort

    try:
        _emit(result, args)
    except BrokenPipeError:
        raise
    except OSError as exc:
        print(f"error: could not write the report: {exc}", file=sys.stderr)
        return 1

    if result.status == "Failed":
        for error in result.errors:
            print(f"error: {error}", file=sys.stderr)
        return 1
    if args.fail_on:
        threshold = SEVERITY_BY_NAME[args.fail_on]
        if any(finding.severity >= threshold for finding in result.findings):
            return 2
    return 0


def _make_progress():
    """A one-line progress indicator that stays quiet when not on a terminal."""
    state = {"last": None}
    is_tty = sys.stderr.isatty()

    def progress(stage: str, done: int, total: int) -> None:
        if stage == "done":
            if is_tty:
                print("\r" + " " * 70 + "\r", end="", file=sys.stderr)
            return
        if not is_tty:
            return
        if total and done != state["last"]:
            state["last"] = done
            bar_width = 24
            filled = int(bar_width * done / total)
            bar = "█" * filled + "░" * (bar_width - filled)
            print(f"\r  [{bar}] {done}/{total} checks", end="", file=sys.stderr, flush=True)
        elif not total:
            print(f"\r  {stage}…".ljust(60), end="", file=sys.stderr, flush=True)

    return progress


def _emit(result: ScanResult, args: argparse.Namespace) -> None:
    fmt = args.format
    if fmt == "terminal":
        _print_terminal(result)
        return

    extension = {"html": "html", "pdf": "pdf", "json": "json", "sarif": "sarif.json", "csv": "csv"}[fmt]
    if args.output:
        output = Path(args.output)
    elif fmt in ("json", "sarif", "csv") and not sys.stdout.isatty():
        # Piped machine-readable output goes to stdout.
        if fmt == "csv":
            print(csvout.render_csv(result), end="")
        else:
            print(jsonout.render(result) if fmt == "json" else sarif.render(result))
        return
    else:
        output = _default_output(result.target, extension)

    if fmt == "html":
        html_report.write(result, output, include_exchanges=args.include_exchanges)
    elif fmt == "json":
        jsonout.write(result, output)
    elif fmt == "sarif":
        sarif.write(result, output)
    elif fmt == "csv":
        _write_text(output, csvout.render_csv(result))
    else:
        try:
            pdf.write(result, output, include_exchanges=args.include_exchanges)
        except pdf.PdfUnavailable as exc:
            print(f"error: {exc}", file=sys.stderr)
            fallback = output.with_suffix(".html")
            html_report.write(result, fallback, include_exchanges=args.include_exchanges)
            print(f"wrote HTML instead: {fallback}", file=sys.stderr)
            return

    print(f"report written to {output}")
    if args.open_report:
        _open(output)


def _open(path: Path) -> None:
    import subprocess  # nosec B404: opener with a fixed argv list (no shell)
    opener = {"darwin": "open", "win32": "start"}.get(sys.platform, "xdg-open")
    try:
        subprocess.run([opener, str(path)], check=False,  # nosec B603: fixed argv, no shell
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except FileNotFoundError:
        pass


def _print_terminal(result: ScanResult) -> None:
    try:
        from rich.console import Console
        from rich.markup import escape
        from rich.table import Table as RichTable
    except ImportError:
        _print_plain(result)
        return

    # Everything taken from a scan is escaped: it may contain [markup].
    console = Console(emoji=False)
    console.print()
    console.rule(f"[bold]Website Vulnerability Scanner Report ({result.scan_type})")
    console.print(f"  [bold]{escape(result.target)}[/]\n")

    summary = RichTable.grid(padding=(0, 3))
    summary.add_column()
    summary.add_column()
    style = SEVERITY_STYLE[result.overall_risk]
    summary.add_row("Overall risk level", f"[{style}]{result.overall_risk.label}[/]")
    for name, count in result.rating_counts.items():
        severity = SEVERITY_BY_NAME[name.lower()]
        value = f"[{SEVERITY_STYLE[severity]}]{count}[/]" if count else str(count)
        summary.add_row(f"  {name}", value)
    summary.add_row("Scan duration", f"{result.duration_seconds} sec")
    summary.add_row("Tests performed", str(len(result.tests_performed)))
    summary.add_row("URLs spidered", str(result.stats.urls_spidered))
    summary.add_row("HTTP requests", str(result.stats.http_requests))
    summary.add_row("Scan status", result.status)
    console.print(summary)

    if result.findings:
        console.print()
        table = RichTable(title="Findings", title_justify="left", header_style="bold")
        table.add_column("Risk", no_wrap=True)
        table.add_column("Finding")
        table.add_column("Confidence", no_wrap=True)
        for finding in result.sorted_findings:
            table.add_row(
                f"[{SEVERITY_STYLE[finding.severity]}]{finding.severity.label}[/]",
                escape(finding.title),
                finding.confidence.value.title(),
            )
        console.print(table)
        console.print(
            "\n  Run with [bold]-f html -o report.html[/] for the full report "
            "with evidence, recommendations and references."
        )
    elif result.status == "Failed":
        console.print("\n  [bold red]Scan failed: the target was not assessed.[/]")
    else:
        console.print("\n  [green]No issues identified.[/]")

    for error in result.errors:
        console.print(f"  [yellow]note:[/] {escape(error)}")
    console.print()


def _print_plain(result: ScanResult) -> None:
    print(f"\nWebsite Vulnerability Scanner Report ({result.scan_type})")
    print(f"  {result.target}\n")
    print(f"  Overall risk level : {result.overall_risk.label}")
    for name, count in result.rating_counts.items():
        print(f"    {name:<9}: {count}")
    print(f"  Duration           : {result.duration_seconds} sec")
    print(f"  Tests performed    : {len(result.tests_performed)}")
    print(f"  Status             : {result.status}\n")
    for finding in result.sorted_findings:
        print(f"  [{finding.severity.label.upper():<8}] {finding.title} "
              f"({finding.confidence.value})")
    for error in result.errors:
        print(f"  note: {error}")
    print()


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        code = _dispatch(args)
        sys.stdout.flush()  # surface a closed pipe here, not during interpreter shutdown
        return code
    except BrokenPipeError:
        # The reader (e.g. head) closed the pipe. Point stdout elsewhere so the
        # flush at exit does not fail again.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 1


def _dispatch(args: argparse.Namespace) -> int:
    if args.command == "scan":
        return cmd_scan(args)
    if args.command == "serve":
        return cmd_serve(args)
    if args.command == "list-tests":
        return cmd_list_tests()
    if args.command == "tools":
        return cmd_tools()
    if args.command == "run":
        return cmd_run(args)
    if args.command == "update":
        return cmd_update(args)
    if args.command == "history":
        return cmd_history(args)
    if args.command == "schedule":
        return cmd_schedule(args)
    if args.command == "schedules":
        return cmd_schedules(args)
    if args.command == "scheduler":
        return cmd_scheduler(args)
    return 1


if __name__ == "__main__":
    sys.exit(main())
