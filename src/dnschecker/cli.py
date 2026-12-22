"""Command-line interface."""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

from . import BANNER, TAGLINE
from .config import Settings
from .domains import load_file, prepare
from .models import Status


def _csv_list(values: list[str]) -> list[str]:
    out = []
    for v in values:
        out += [x.strip() for x in v.split(",") if x.strip()]
    return out


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="dnschecker",
        description=f"{BANNER}: {TAGLINE}",
        epilog="Exit codes: 0 done, 2 bad input, 3 --fail-on threshold reached.",
    )
    p.add_argument("domains", nargs="*", help="root domains to check (comma-separated lists allowed)")
    p.add_argument("-i", "--input", action="append", default=[], metavar="FILE",
                   help="file of domains: CSV (first column, optional 'Domain' header) or one per line; "
                        "'-' for stdin (repeatable)")

    out = p.add_argument_group("output")
    out.add_argument("--format", choices=["console", "csv", "json"],
                     help="output format (default: console, or taken from the -o file extension)")
    out.add_argument("-o", "--output", type=Path, metavar="FILE", help="write the output to FILE instead of stdout")
    out.add_argument("-v", "--verbose", action="store_true", help="console: show passing results and details")
    out.add_argument("-q", "--quiet", action="store_true", help="console: summary table only")
    out.add_argument("--fail-on", choices=["never", "warn", "fail"], default="never",
                     help="exit with code 3 if any domain's overall status reaches this level (default never)")

    dns = p.add_argument_group("DNS")
    dns.add_argument("--dns", choices=["system", "doh"], help="recursive lookups via the system resolver (default) "
                     "or DNS-over-HTTPS (for networks that block port 53; no direct server tests)")
    dns.add_argument("--resolver", action="append", default=[], metavar="IP",
                     help="recursive resolver to use instead of the system's (repeatable)")
    dns.add_argument("--source-proxy", metavar="URL",
                     help="send lookups at public sources (RDAP, WHOIS, Certificate Transparency, DNS over HTTPS) "
                          "through this shared cache (sourcecache), e.g. http://127.0.0.1:3128; the domain's own "
                          "servers are never contacted through it (env: DNSCHECKER_SOURCE_PROXY)")
    dns.add_argument("--source-ca", metavar="FILE", help="the source cache's CA certificate (env: DNSCHECKER_SOURCE_CA)")
    dns.add_argument("--web-proxy", metavar="URL",
                     help="fetch the pages of subdomain-takeover checks through the source cache's web port, which "
                          "keeps them, e.g. http://127.0.0.1:3129 (env: DNSCHECKER_WEB_PROXY)")
    dns.add_argument("--no-source-cache", action="store_true",
                     help="ask public sources directly; by default the shared source cache (sourcecache) is used "
                          "when it is running (env: DNSCHECKER_SOURCE_CACHE=off)")
    dns.add_argument("--fresh", action="store_true",
                     help="the source cache fetches again every answer this run needs, even unexpired ones, keeps "
                          "the new ones and serves them: for a domain that has just changed hands, registrar or DNS "
                          "provider (env: DNSCHECKER_FRESH=1)")
    dns.add_argument("--doh-url", help="DNS-over-HTTPS endpoint (RFC 8484 wire format)")
    dns.add_argument("--no-direct", action="store_true",
                     help="never query authoritative servers directly (skips server, consistency and "
                          "propagation tests)")
    dns.add_argument("--force-direct", action="store_true",
                     help="query authoritative servers directly even if the network probe says it can't")
    dns.add_argument("--no-ipv6", action="store_true", help="don't query nameservers over IPv6")

    chk = p.add_argument_group("checks")
    chk.add_argument("--passive", action="store_true",
                     help="never contact the domain's own servers: no direct queries to its nameservers, no "
                          "HTTP fetches of its hosts")
    chk.add_argument("--no-rdap", action="store_true", help="skip RDAP (registration, expiry, locks)")
    chk.add_argument("--no-whois", action="store_true",
                     help="skip the port-43 WHOIS fallback used when a registry has no RDAP")
    chk.add_argument("--no-ct", action="store_true", help="skip the Certificate Transparency hostname search")
    chk.add_argument("--no-passive-sources", action="store_true",
                     help="skip the subdomain-aggregation service used for hostname discovery")
    chk.add_argument("--no-wordlist", action="store_true", help="don't try the built-in list of common hostnames")
    chk.add_argument("--wordlist", metavar="FILE", help="extra hostnames to try, one label per line")
    chk.add_argument("--no-nsec-walk", action="store_true", help="don't enumerate NSEC-signed zones")
    chk.add_argument("--max-hostnames", type=int, metavar="N", help="hostnames resolved per domain (default 3000)")
    chk.add_argument("--no-http", action="store_true",
                     help="no HTTP fingerprinting of takeover-prone hosts")
    chk.add_argument("--no-propagation", action="store_true", help="skip the public-resolver propagation check")
    chk.add_argument("--propagation-resolver", action="append", default=[], metavar="IP",
                     help="public resolver for the propagation check, replacing the built-in list (repeatable)")
    chk.add_argument("--trust-anchors", metavar="FILE",
                     help="root trust anchors (DS or DNSKEY records) replacing the built-in IANA anchors")

    p.add_argument("-w", "--workers", type=int, metavar="N", help="domains checked in parallel (default 4)")
    p.add_argument("--debug", action="store_true", help="debug logging to stderr")
    p.add_argument("--version", action="version", version=BANNER)
    return p


def apply_args(settings: Settings, args: argparse.Namespace) -> Settings:
    s = settings
    if args.dns:
        s.dns_mode = args.dns
    if args.resolver:
        s.resolvers = _csv_list(args.resolver)
    if args.doh_url:
        s.doh_url = args.doh_url
    if args.no_direct or s.dns_mode == "doh":
        s.direct = "off"
    elif args.force_direct:
        s.direct = "on"
    if args.no_ipv6:
        s.ipv6 = "off"
    s.passive = args.passive
    if args.no_rdap:
        s.rdap = False
    if args.source_proxy:
        s.source_proxy = args.source_proxy
    if args.source_ca:
        s.source_ca = args.source_ca
    if args.web_proxy:
        s.web_proxy = args.web_proxy
    if args.no_whois:
        s.whois = False
    if args.no_ct:
        s.ct = False
    if args.no_passive_sources:
        s.passive_sources = False
    if args.no_wordlist:
        s.wordlist = False
    if args.wordlist:
        s.wordlist_file = args.wordlist
    if args.no_nsec_walk:
        s.nsec_walk = False
    if args.max_hostnames:
        s.max_hostnames = args.max_hostnames
    if args.no_http:
        s.http_fingerprints = False
    if args.no_propagation:
        s.propagation = False
    if args.propagation_resolver:
        s.propagation_resolvers = _csv_list(args.propagation_resolver)
    if args.trust_anchors:
        s.trust_anchors = args.trust_anchors
    if args.workers:
        s.workers = args.workers
    return s


def output_format(args: argparse.Namespace) -> str:
    if args.format:
        return args.format
    if args.output:
        ext = args.output.suffix.lower()
        if ext in (".csv", ".json"):
            return ext[1:]
    return "console"


def _threshold_hit(reports, level: str) -> bool:
    if level == "never":
        return False
    limit = Status.WARN.rank if level == "warn" else Status.FAIL.rank
    return any(r.overall_status.rank >= limit and r.overall_status != Status.ERROR for r in reports)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    from rich.console import Console

    from .banner import show as show_banner

    show_banner()  # stderr, so CSV/JSON on stdout stay clean
    err = Console(stderr=True)
    logging.basicConfig(level=logging.DEBUG if args.debug else logging.WARNING,
                        format="%(levelname)s %(name)s: %(message)s", stream=sys.stderr)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)

    raw = list(args.domains)
    try:
        for f in args.input:
            raw += load_file(f)
    except OSError as e:
        err.print(f"[red]Cannot read input:[/red] {e}")
        return 2
    domains, rejected = prepare(raw)
    for r in rejected:
        err.print(f"[yellow]Skipping invalid domain:[/yellow] {r}")
    if not domains:
        err.print("[red]No domains to check.[/red] Give domains as arguments or with -i FILE.")
        return 2

    settings = apply_args(Settings.from_env(), args)
    fmt = output_format(args)

    from . import sharedcache

    note = sharedcache.apply_defaults(settings, "dnschecker", "DNSCHECKER", off=args.no_source_cache)
    if args.fresh or sharedcache.env_fresh("DNSCHECKER"):
        if not settings.source_proxy:
            print("dnschecker: --fresh needs the source cache (sourcecache); none is in use", file=sys.stderr)
            return 2
        import time

        settings.fresh_after = time.time()
        note += "; fresh data asked for"
    if note and not getattr(args, "quiet", False):
        err.print(f"[dim]{note}[/dim]")

    info: dict = {}
    for proxy in (settings.source_proxy, settings.web_proxy):
        if not proxy:
            continue
        from .http import source_cache_problem

        why = source_cache_problem(proxy, settings.source_ca)
        if why:
            print(f"dnschecker: {why}", file=sys.stderr)
            return 2
    reports = asyncio.run(_run_with_progress(settings, domains, err, info))

    if args.output:
        fh = open(args.output, "w", encoding="utf-8", newline="" if fmt == "csv" else None)
    else:
        fh = sys.stdout
    try:
        if fmt == "csv":
            from .output import csvout

            csvout.write(fh, reports)
        elif fmt == "json":
            from .output import jsonout

            jsonout.write(fh, reports, settings, info.get("network"), info.get("dnssec_source", ""))
        else:
            from .output import console as con

            out = Console(file=fh, width=None if fh is sys.stdout else 140,
                          force_terminal=None if fh is sys.stdout else False)
            con.render(out, reports, verbose=args.verbose, quiet=args.quiet)
    finally:
        if fh is not sys.stdout:
            fh.close()
            err.print(f"Wrote {len(reports)} result(s) to {args.output}")
    return 3 if _threshold_hit(reports, args.fail_on) else 0


async def _run_with_progress(settings: Settings, domains: list[str], err, info: dict) -> list:
    from .runner import evaluate_all

    if not err.is_terminal:
        return await evaluate_all(settings, domains, info=info)
    from rich.progress import BarColumn, MofNCompleteColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

    with Progress(SpinnerColumn(), TextColumn("{task.description}"), BarColumn(), MofNCompleteColumn(),
                  TimeElapsedColumn(), console=err, transient=True) as prog:
        task = prog.add_task("Checking", total=len(domains))
        active: dict[str, str] = {}

        def describe():
            names = ", ".join(f"{d} ({s})" for d, s in list(active.items())[:3])
            more = f" +{len(active) - 3}" if len(active) > 3 else ""
            prog.update(task, description=f"Checking {names}{more}" if names else "Checking")

        def on_start(d):
            active[d] = "starting"
            describe()

        def on_step(d, label):
            active[d] = label
            describe()

        def on_done(rep):
            active.pop(rep.domain, None)
            prog.advance(task)
            describe()

        return await evaluate_all(settings, domains, on_start=on_start, on_step=on_step, on_done=on_done, info=info)
