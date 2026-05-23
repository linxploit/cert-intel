#!/usr/bin/env python3

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import re
import socket
import ssl
import sys
from datetime import datetime
from typing import Any, Optional
from urllib.parse import urlparse

import certifi
import requests
from rich import box
from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.logging import RichHandler
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.rule import Rule
from rich.table import Table
from rich.text import Text
from rich.theme import Theme

CERT_THEME = Theme(
    {
        "banner": "bold red",
        "header": "bold cyan",
        "label": "bold white",
        "value": "bright_cyan",
        "good": "bold green",
        "warn": "bold yellow",
        "critical": "bold red",
        "high": "red",
        "medium": "yellow",
        "info": "cyan",
        "muted": "dim white",
        "subdomain": "bright_white",
    }
)

console = Console(theme=CERT_THEME, highlight=False)

BANNER = """
[banner]
    ██████╗███████╗██████╗ ████████╗    ██╗███╗   ██╗████████╗███████╗██╗
   ██╔════╝██╔════╝██╔══██╗╚══██╔══╝    ██║████╗  ██║╚══██╔══╝██╔════╝██║
   ██║     █████╗  ██████╔╝   ██║       ██║██╔██╗ ██║   ██║   █████╗  ██║
   ██║     ██╔══╝  ██╔══██╗   ██║       ██║██║╚██╗██║   ██║   ██╔══╝  ██║
   ╚██████╗███████╗██║  ██║   ██║       ██║██║ ╚████║   ██║   ███████╗███████╗
    ╚═════╝╚══════╝╚═╝  ╚═╝   ╚═╝       ╚═╝╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚══════╝
[/banner]
[header]           CERTIFICATE INTELLIGENCE & CT LOG MINING  v3.0[/header]
[muted]           TLS/SSL Analysis · Transparency Logs · Subdomain Discovery[/muted]
"""

CRT_SH_URL = "https://crt.sh/?q={}&output=json"
DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)


def build_logger(verbose: bool, quiet: bool) -> logging.Logger:
    level = logging.WARNING if quiet else (logging.DEBUG if verbose else logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(message)s",
        handlers=[RichHandler(console=console, show_path=False, markup=True)],
    )
    return logging.getLogger("cert_intel")


def normalize_domain(raw: str) -> str:
    stripped = raw.strip().lower()
    if "://" in stripped:
        parsed = urlparse(stripped if "://" in stripped else f"https://{stripped}")
        stripped = parsed.hostname or stripped
    stripped = stripped.split("/")[0].split("?")[0]
    stripped = re.sub(r"^www\.", "", stripped)
    return stripped


def validate_domain(domain: str) -> str:
    normalized = normalize_domain(domain)
    if not DOMAIN_RE.match(normalized):
        raise argparse.ArgumentTypeError(f"Invalid domain: '{domain}'")
    return normalized


def validate_port(value: str) -> int:
    try:
        port = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"Port must be an integer, got '{value}'")
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"Port must be 1-65535, got {port}")
    return port


def validate_limit(value: str) -> int:
    try:
        limit = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"Limit must be an integer, got '{value}'")
    if limit < 1:
        raise argparse.ArgumentTypeError(f"Limit must be >= 1, got {limit}")
    return limit


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cert_intel",
        description="Certificate Intelligence & CT Log Mining Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  cert_intel example.com\n"
            "  cert_intel example.com --port 8443 --limit 200\n"
            "  cert_intel example.com --export results.json --verbose\n"
            "  cert_intel example.com --quiet --export out.json\n"
            "  cert_intel example.com --no-live\n"
            "  cert_intel example.com --no-ct\n"
        ),
    )
    parser.add_argument(
        "domain",
        type=validate_domain,
        help="Target domain to analyze (e.g. example.com)",
    )
    parser.add_argument(
        "--port",
        "-p",
        type=validate_port,
        default=443,
        metavar="PORT",
        help="TLS port to connect to (default: 443)",
    )
    parser.add_argument(
        "--limit",
        "-l",
        type=validate_limit,
        default=100,
        metavar="N",
        help="Maximum CT log entries to retrieve (default: 100)",
    )
    parser.add_argument(
        "--export",
        "-e",
        metavar="FILE",
        help="Export JSON report to FILE",
    )
    parser.add_argument(
        "--no-live",
        action="store_true",
        help="Skip live TLS certificate retrieval",
    )
    parser.add_argument(
        "--no-ct",
        action="store_true",
        help="Skip Certificate Transparency log query",
    )
    parser.add_argument(
        "--timeout",
        "-t",
        type=float,
        default=10.0,
        metavar="SECONDS",
        help="Network timeout in seconds (default: 10)",
    )
    verbosity = parser.add_mutually_exclusive_group()
    verbosity.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Enable debug-level output",
    )
    verbosity.add_argument(
        "--quiet",
        "-q",
        action="store_true",
        help="Suppress all output except critical errors and raw export data",
    )
    return parser


async def fetch_live_certificate(
    domain: str, port: int, timeout: float, log: logging.Logger
) -> dict[str, Any]:
    log.debug(f"Connecting to [value]{domain}[/value]:[value]{port}[/value] for live cert")
    loop = asyncio.get_event_loop()

    def _blocking_fetch() -> dict[str, Any]:
        ctx = ssl.create_default_context(cafile=certifi.where())
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((domain, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                der = ssock.getpeercert(binary_form=True)
                san: list[str] = [
                    v for t, v in cert.get("subjectAltName", []) if t == "DNS"
                ]
                return {
                    "subject": dict(x[0] for x in cert.get("subject", [])),
                    "issuer": dict(x[0] for x in cert.get("issuer", [])),
                    "not_before": cert.get("notBefore"),
                    "not_after": cert.get("notAfter"),
                    "serial_number": cert.get("serialNumber"),
                    "version": cert.get("version"),
                    "fingerprint_sha1": hashlib.sha1(der).hexdigest(),
                    "fingerprint_sha256": hashlib.sha256(der).hexdigest(),
                    "san": san,
                }

    try:
        return await loop.run_in_executor(None, _blocking_fetch)
    except socket.timeout:
        log.warning(f"Connection to [value]{domain}:{port}[/value] timed out")
        return {"error": f"Connection timed out after {timeout}s"}
    except ssl.SSLError as exc:
        log.warning(f"SSL error: {exc}")
        return {"error": f"SSL error: {exc}"}
    except OSError as exc:
        log.warning(f"Network error: {exc}")
        return {"error": f"Network error: {exc}"}


async def fetch_ct_logs(
    domain: str, limit: int, timeout: float, log: logging.Logger
) -> list[dict[str, Any]]:
    log.debug(f"Querying crt.sh for [value]{domain}[/value] (limit {limit})")
    url = CRT_SH_URL.format(domain)

    def _blocking_request() -> list[dict[str, Any]]:
        try:
            resp = requests.get(url, timeout=timeout)
            resp.raise_for_status()
            data = resp.json()
            results: list[dict[str, Any]] = []
            for entry in data[:limit]:
                results.append(
                    {
                        "id": entry.get("id"),
                        "issuer_name": entry.get("issuer_name"),
                        "name_value": entry.get("name_value", ""),
                        "not_before": entry.get("not_before"),
                        "not_after": entry.get("not_after"),
                        "serial_number": entry.get("serial_number"),
                    }
                )
            return results
        except requests.exceptions.Timeout:
            log.warning("crt.sh request timed out")
            return []
        except requests.exceptions.ConnectionError as exc:
            log.warning(f"crt.sh connection error: {exc}")
            return []
        except requests.exceptions.HTTPError as exc:
            log.warning(f"crt.sh HTTP error: {exc}")
            return []
        except (ValueError, KeyError) as exc:
            log.warning(f"crt.sh response parse error: {exc}")
            return []

    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(None, _blocking_request)


def extract_subdomains(ct_logs: list[dict[str, Any]], domain: str) -> list[str]:
    seen: set[str] = set()
    for cert in ct_logs:
        for name in cert.get("name_value", "").split("\n"):
            name = name.strip().lower().lstrip("*.")
            if name and name != domain and name.endswith(f".{domain}"):
                seen.add(name)
    return sorted(seen)


def analyze_security(cert: dict[str, Any]) -> list[dict[str, str]]:
    issues: list[dict[str, str]] = []
    if not cert or "error" in cert:
        return issues

    not_after = cert.get("not_after")
    if not_after:
        try:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            days = (expiry - datetime.now()).days
            if days < 0:
                issues.append({"severity": "CRITICAL", "issue": f"Certificate EXPIRED {abs(days)} days ago"})
            elif days < 7:
                issues.append({"severity": "CRITICAL", "issue": f"Expires in {days} days — renew immediately"})
            elif days < 30:
                issues.append({"severity": "HIGH", "issue": f"Expires in {days} days"})
            elif days < 90:
                issues.append({"severity": "MEDIUM", "issue": f"Expires in {days} days"})
        except ValueError:
            pass

    issuer_cn = cert.get("issuer", {}).get("commonName", "")
    subject_cn = cert.get("subject", {}).get("commonName", "")
    if issuer_cn and issuer_cn == subject_cn:
        issues.append({"severity": "HIGH", "issue": "Self-signed certificate detected"})

    return issues


def days_remaining(not_after: Optional[str]) -> Optional[int]:
    if not not_after:
        return None
    try:
        expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
        return (expiry - datetime.now()).days
    except ValueError:
        return None


def severity_style(severity: str) -> str:
    return {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium"}.get(severity, "info")


def render_live_cert_panel(cert: dict[str, Any]) -> Panel:
    if "error" in cert:
        content = Text(f"Could not retrieve certificate\n{cert['error']}", style="warn")
        return Panel(content, title="[header]Live TLS Certificate[/header]", border_style="cyan")

    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="label", min_width=22)
    grid.add_column(style="value")

    subject = cert.get("subject", {})
    issuer = cert.get("issuer", {})

    grid.add_row("Common Name", subject.get("commonName", "—"))
    grid.add_row("Organization", subject.get("organizationName", "—"))
    grid.add_row("Country", subject.get("countryName", "—"))
    grid.add_row("", "")
    grid.add_row("Issuer CN", issuer.get("commonName", "—"))
    grid.add_row("Issuer Org", issuer.get("organizationName", "—"))
    grid.add_row("", "")
    grid.add_row("Valid From", cert.get("not_before", "—"))
    grid.add_row("Valid Until", cert.get("not_after", "—"))

    dr = days_remaining(cert.get("not_after"))
    if dr is not None:
        if dr < 0:
            status_text = Text(f"EXPIRED ({abs(dr)} days ago)", style="critical")
        elif dr < 7:
            status_text = Text(f"EXPIRING IN {dr} DAYS", style="critical")
        elif dr < 30:
            status_text = Text(f"{dr} days remaining", style="warn")
        else:
            status_text = Text(f"{dr} days remaining", style="good")
        grid.add_row("Status", status_text)

    grid.add_row("", "")
    grid.add_row("Version", str(cert.get("version", "—")))
    grid.add_row("Serial Number", cert.get("serial_number", "—"))

    fp256 = cert.get("fingerprint_sha256", "")
    if fp256:
        grid.add_row("SHA-256 Fingerprint", fp256[:32])
        grid.add_row("", fp256[32:])

    san = cert.get("san", [])
    if san:
        grid.add_row("", "")
        grid.add_row(f"SANs ({len(san)})", ", ".join(san[:5]))
        if len(san) > 5:
            for chunk_start in range(5, min(len(san), 25), 5):
                grid.add_row("", ", ".join(san[chunk_start : chunk_start + 5]))
            if len(san) > 25:
                grid.add_row("", f"… and {len(san) - 25} more")

    issues = analyze_security(cert)
    if issues:
        grid.add_row("", "")
        for iss in issues:
            grid.add_row(
                Text(f"⚠ {iss['severity']}", style=severity_style(iss["severity"])),
                iss["issue"],
            )

    return Panel(grid, title="[header]Live TLS Certificate[/header]", border_style="cyan", padding=(1, 2))


def render_ct_table(ct_logs: list[dict[str, Any]]) -> Table:
    table = Table(
        box=box.SIMPLE_HEAD,
        border_style="cyan",
        header_style="header",
        show_lines=False,
        expand=True,
    )
    table.add_column("#", style="muted", width=4)
    table.add_column("ID", style="value", width=12)
    table.add_column("Issuer", style="info", no_wrap=False)
    table.add_column("Not Before", style="label", width=20)
    table.add_column("Not After", style="label", width=20)

    for i, cert in enumerate(ct_logs[:10], 1):
        issuer = cert.get("issuer_name", "Unknown")
        if len(issuer) > 55:
            issuer = issuer[:52] + "..."
        table.add_row(
            str(i),
            str(cert.get("id", "—")),
            issuer,
            str(cert.get("not_before", "—")),
            str(cert.get("not_after", "—")),
        )

    return table


def render_subdomains_panel(subdomains: list[str]) -> Panel:
    if not subdomains:
        return Panel(
            Text("No subdomains discovered from CT logs.", style="muted"),
            title="[header]Discovered Subdomains[/header]",
            border_style="cyan",
        )

    grid = Table.grid(padding=(0, 3))
    grid.add_column(style="subdomain")
    grid.add_column(style="subdomain")
    grid.add_column(style="subdomain")

    chunk = 3
    for i in range(0, min(len(subdomains), 90), chunk):
        row = subdomains[i : i + chunk]
        while len(row) < chunk:
            row.append("")
        grid.add_row(*[f"• {s}" if s else "" for s in row])

    if len(subdomains) > 90:
        extra = Text(f"\n  … and {len(subdomains) - 90} more subdomains", style="muted")
    else:
        extra = Text("")

    from rich.console import Group as RGroup
    content = RGroup(grid, extra)

    return Panel(
        content,
        title=f"[header]Discovered Subdomains ({len(subdomains)} total)[/header]",
        border_style="cyan",
        padding=(1, 2),
    )


def render_timeline_panel(ct_logs: list[dict[str, Any]]) -> Optional[Panel]:
    dates: list[datetime] = []
    for cert in ct_logs:
        nb = cert.get("not_before")
        if nb:
            for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
                try:
                    dates.append(datetime.strptime(nb, fmt))
                    break
                except ValueError:
                    continue

    if not dates:
        return None

    dates.sort()
    span_days = (dates[-1] - dates[0]).days

    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="label", min_width=28)
    grid.add_column(style="value")

    grid.add_row("First Certificate Issued", dates[0].strftime("%Y-%m-%d"))
    grid.add_row("Latest Certificate Issued", dates[-1].strftime("%Y-%m-%d"))
    grid.add_row("Total Certificates in Logs", str(len(dates)))
    if span_days > 0:
        rate = len(dates) / span_days
        grid.add_row("Average Rate", f"{rate:.3f} certs/day")
        grid.add_row("Observation Window", f"{span_days} days")

    return Panel(grid, title="[header]Certificate Timeline[/header]", border_style="cyan", padding=(1, 2))


def render_recommendations(
    live_cert: Optional[dict[str, Any]],
    ct_logs: list[dict[str, Any]],
    subdomains: list[str],
) -> Panel:
    items: list[tuple[str, str]] = []

    if live_cert and "error" not in live_cert:
        issues = analyze_security(live_cert)
        if not issues:
            items.append(("good", "Certificate is valid and properly configured"))
        for iss in issues:
            items.append((severity_style(iss["severity"]), f"[{iss['severity']}] {iss['issue']}"))
    elif live_cert and "error" in live_cert:
        items.append(("warn", f"Live cert unavailable: {live_cert['error']}"))

    if ct_logs:
        items.append(("info", f"CT logs contain {len(ct_logs)} historical entries — monitor for unauthorized issuances"))
    if subdomains:
        items.append(("info", f"{len(subdomains)} subdomains discovered — review attack surface"))
    if not items:
        items.append(("muted", "No data available for recommendations"))

    grid = Table.grid(padding=(0, 2))
    grid.add_column()
    for style, msg in items:
        grid.add_row(Text(f"▸ {msg}", style=style))

    return Panel(grid, title="[header]Recommendations[/header]", border_style="cyan", padding=(1, 2))


def export_report(
    path: str,
    domain: str,
    scan_id: str,
    start: datetime,
    end: datetime,
    live_cert: Optional[dict[str, Any]],
    ct_logs: list[dict[str, Any]],
    subdomains: list[str],
    log: logging.Logger,
) -> None:
    report = {
        "scan_id": scan_id,
        "domain": domain,
        "timestamp": start.isoformat(),
        "duration_seconds": (end - start).total_seconds(),
        "live_certificate": live_cert,
        "ct_logs": ct_logs[:500],
        "discovered_subdomains": subdomains,
        "security_issues": analyze_security(live_cert) if live_cert else [],
    }
    try:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, default=str)
        log.info(f"Report exported → [value]{path}[/value]")
        console.print(f"[good]✓[/good] Report saved to [value]{path}[/value]")
    except OSError as exc:
        log.error(f"Export failed: {exc}")
        console.print(f"[critical]✗[/critical] Export failed: {exc}")
        sys.exit(1)


async def run(args: argparse.Namespace, log: logging.Logger) -> None:
    quiet = args.quiet
    scan_id = datetime.now().strftime("%Y%m%d_%H%M%S")
    start_time = datetime.now()

    if not quiet:
        console.print(BANNER)
        console.print(Rule(style="cyan"))
        meta = Table.grid(padding=(0, 2))
        meta.add_column(style="label")
        meta.add_column(style="value")
        meta.add_row("Target", args.domain)
        meta.add_row("Port", str(args.port))
        meta.add_row("Scan ID", scan_id)
        meta.add_row("Started", start_time.strftime("%Y-%m-%d %H:%M:%S"))
        console.print(Panel(meta, title="[header]Scan Parameters[/header]", border_style="cyan", padding=(1, 2)))

    live_cert: Optional[dict[str, Any]] = None
    ct_logs: list[dict[str, Any]] = []

    tasks: list[asyncio.Task] = []

    if not quiet:
        progress = Progress(
            SpinnerColumn(),
            TextColumn("[info]{task.description}"),
            BarColumn(bar_width=30),
            TimeElapsedColumn(),
            console=console,
            transient=True,
        )
        with progress:
            live_task = progress.add_task("Retrieving live certificate…", total=None)
            ct_task = progress.add_task("Querying CT logs (crt.sh)…", total=None)

            async def _live() -> None:
                nonlocal live_cert
                if not args.no_live:
                    live_cert = await fetch_live_certificate(args.domain, args.port, args.timeout, log)
                progress.update(live_task, completed=True, description="Live certificate retrieved")

            async def _ct() -> None:
                nonlocal ct_logs
                if not args.no_ct:
                    ct_logs = await fetch_ct_logs(args.domain, args.limit, args.timeout, log)
                progress.update(ct_task, completed=True, description="CT logs retrieved")

            await asyncio.gather(_live(), _ct())
    else:
        async def _live_q() -> None:
            nonlocal live_cert
            if not args.no_live:
                live_cert = await fetch_live_certificate(args.domain, args.port, args.timeout, log)

        async def _ct_q() -> None:
            nonlocal ct_logs
            if not args.no_ct:
                ct_logs = await fetch_ct_logs(args.domain, args.limit, args.timeout, log)

        await asyncio.gather(_live_q(), _ct_q())

    end_time = datetime.now()
    subdomains = extract_subdomains(ct_logs, args.domain)

    if not quiet:
        console.print(Rule(style="cyan"))

        if live_cert is not None:
            console.print(render_live_cert_panel(live_cert))

        if ct_logs:
            console.print(
                Panel(
                    render_ct_table(ct_logs),
                    title=f"[header]CT Logs — {len(ct_logs)} Entries Retrieved[/header]",
                    border_style="cyan",
                    padding=(1, 1),
                )
            )
        else:
            console.print(Panel(Text("No CT log entries retrieved.", style="muted"), title="[header]CT Logs[/header]", border_style="cyan"))

        console.print(render_subdomains_panel(subdomains))

        timeline = render_timeline_panel(ct_logs)
        if timeline:
            console.print(timeline)

        console.print(render_recommendations(live_cert, ct_logs, subdomains))

        summary = Table.grid(padding=(0, 2))
        summary.add_column(style="label")
        summary.add_column(style="value")
        summary.add_row("Completed", end_time.strftime("%Y-%m-%d %H:%M:%S"))
        summary.add_row("Duration", f"{(end_time - start_time).total_seconds():.2f}s")
        summary.add_row("CT Entries", str(len(ct_logs)))
        summary.add_row("Subdomains Found", str(len(subdomains)))
        console.print(Panel(summary, title="[header]Summary[/header]", border_style="cyan", padding=(1, 2)))
        console.print(Rule(style="cyan"))

    if args.export:
        export_report(
            args.export,
            args.domain,
            scan_id,
            start_time,
            end_time,
            live_cert,
            ct_logs,
            subdomains,
            log,
        )
    elif args.quiet:
        payload = {
            "domain": args.domain,
            "live_certificate": live_cert,
            "ct_logs_count": len(ct_logs),
            "subdomains": subdomains,
        }
        sys.stdout.write(json.dumps(payload, default=str) + "\n")


def main() -> None:
    parser = build_arg_parser()
    try:
        args = parser.parse_args()
    except SystemExit as exc:
        sys.exit(2 if exc.code != 0 else 0)

    log = build_logger(args.verbose, args.quiet)

    try:
        asyncio.run(run(args, log))
    except KeyboardInterrupt:
        if not args.quiet:
            console.print("\n[warn]Interrupted by user[/warn]")
        sys.exit(130)
    except Exception as exc:
        log.error(f"Fatal error: {exc}")
        sys.exit(1)

    sys.exit(0)


if __name__ == "__main__":
    main()