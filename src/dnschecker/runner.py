"""Evaluate domains: check order, dependencies and parallelism."""

from __future__ import annotations

import asyncio
import datetime as dt
import logging
from collections.abc import Callable

from .checks import (caa, consistency, delegation, dnssec, domain, hostnames, mail, nameservers, propagation, records,
                     servers, soa, takeover)
from .config import Settings
from .context import Ctx, RunState
from .dns import DNS, ROOT_V4, ROOT_V6, DohBackend, SystemBackend, probe_network
from .http import Http
from .models import DomainReport

log = logging.getLogger(__name__)


def build_run(settings: Settings, http: Http) -> RunState:
    if settings.dns_mode == "doh":
        backend = DohBackend(http, settings.doh_url)
    else:
        backend = SystemBackend(settings.resolvers or None, port=settings.dns_port if settings.resolvers else 53)
    main = DNS(backend, concurrency=24 if settings.dns_mode == "doh" else 64, timeout=settings.dns_timeout,
               port=settings.dns_port, fresh_after=settings.fresh_after)
    return RunState(settings=settings, dns=main, http=http)


async def prepare(run: RunState) -> None:
    """Once per run: can we query servers directly, and where does DNSSEC data come from?"""
    import dns.rdatatype

    s = run.settings
    if s.direct == "off":
        run.network = {"udp": "off", "tcp": "off", "ipv6": "off"}
    else:
        v4 = [ip for ip in s.root_servers if ":" not in ip] or ROOT_V4
        v6 = [ip for ip in s.root_servers if ":" in ip] or ([] if s.root_servers else ROOT_V6)
        run.network = await probe_network(run.dns, v4, v6) if v4 else {"udp": "blocked", "tcp": "blocked"}
        if not v6:
            run.network["ipv6"] = "blocked"
    if run.dns.mode == "system":
        # A resolver must give the root NS set; some networks intercept DNS
        # and answer only address queries.
        root_ns = await run.dns.query("", "NS")
        if not root_ns.ok:
            run.dns.backend = DohBackend(run.http, s.doh_url)
            run.dns.dnssec_backend = run.dns.backend
            run.dns._cache.clear()
            run.resolver_note = (f"The local resolver gave no usable answer for the root NS set "
                                 f"({root_ns.rcode}); all lookups went over DNS-over-HTTPS ({s.doh_url}).")
    if run.dns.dnssec_backend.name != "doh" and s.doh_url:
        run.dns.dnssec_fallback = DohBackend(run.http, s.doh_url)
    msg = await run.dns.raw("", "DNSKEY")
    has_sig = msg is not None and any(x.rdtype == dns.rdatatype.RRSIG for x in msg.answer)
    if run.dns.dnssec_backend.name == "doh":
        run.dnssec_source = "doh"
    elif has_sig:
        run.dnssec_source = "resolver"
    else:
        run.dns.dnssec_backend = DohBackend(run.http, s.doh_url)
        run.dnssec_source = "doh (the local resolver strips DNSSEC records)"
        run.dns._cache.pop(("raw", "", "DNSKEY"), None)


async def _guard(ctx: Ctx, name: str, coro) -> None:
    """Run one check; an unexpected exception becomes an ERROR finding, never a crash."""
    try:
        await coro
    except Exception as e:  # noqa: BLE001
        log.debug("check %s failed for %s", name, ctx.domain, exc_info=True)
        ctx.check(name).error("internal", f"Check failed unexpectedly: {type(e).__name__}: {e}"[:300])


async def evaluate(run: RunState, domain_name: str, index: int = 0,
                   progress: Callable[[str, str], None] | None = None) -> DomainReport:
    report = DomainReport(domain=domain_name, input_index=index,
                          evaluated_utc=dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat())
    ctx = Ctx(run, domain_name, report)

    def step(label: str) -> None:
        if progress:
            progress(domain_name, label)

    step("domain")
    await _guard(ctx, "domain", domain.exists(ctx))
    if report.exists is False:
        return report
    await _guard(ctx, "nameservers", nameservers.discover(ctx))
    if "zone" not in ctx.facts:
        return report

    step("records")
    await asyncio.gather(
        _guard(ctx, "domain", domain.registration(ctx)),
        _guard(ctx, "soa", soa.run(ctx)),
        _guard(ctx, "records", records.run(ctx)),
        _guard(ctx, "caa", caa.run(ctx)),
        _guard(ctx, "mail", mail.run(ctx)),
    )
    step("delegation")
    await asyncio.gather(
        _guard(ctx, "delegation", delegation.run(ctx)),
        _guard(ctx, "nameservers", nameservers.run(ctx)),
    )
    await nameservers.resolve_extra(ctx, ctx.facts.get("parent_ns") or [])
    step("server tests")
    await _guard(ctx, "servers", servers.run(ctx))
    await _guard(ctx, "consistency", consistency.run(ctx))
    step("DNSSEC")
    await _guard(ctx, "dnssec", dnssec.run(ctx))
    step("hostnames")
    await _guard(ctx, "hostnames", hostnames.run(ctx))
    step("takeover")
    await asyncio.gather(
        _guard(ctx, "takeover", takeover.run(ctx)),
        _guard(ctx, "propagation", propagation.run(ctx)),
    )
    net = run.network or {}
    if not ctx.direct and run.settings.direct != "off" and not run.settings.passive:
        report.notes.append(f"Direct queries to authoritative servers were not possible "
                            f"({ctx.direct_unavailable_reason()}); server, consistency and propagation tests "
                            "were skipped. Run from a host with open outbound DNS for the full analysis.")
    if net.get("udp") == "ok" and net.get("tcp") != "ok" and run.settings.direct == "auto":
        report.notes.append("Outbound DNS over TCP is blocked from this host; TCP tests were skipped.")
    if run.resolver_note:
        report.notes.append(run.resolver_note)
    if run.dns.dnssec_note and run.dns.dnssec_note not in report.notes:
        report.notes.append(run.dns.dnssec_note)
    if run.dnssec_source.startswith("doh ("):
        report.notes.append("DNSSEC data was fetched over DNS-over-HTTPS because the local resolver strips "
                            "DNSSEC records.")
    return report


async def evaluate_all(settings: Settings, domains: list[str],
                       on_start: Callable[[str], None] | None = None,
                       on_step: Callable[[str, str], None] | None = None,
                       on_done: Callable[[DomainReport], None] | None = None,
                       info: dict | None = None) -> list[DomainReport]:
    http = Http(source_proxy=settings.source_proxy, source_ca=settings.source_ca, web_proxy=settings.web_proxy,
                fresh_after=settings.fresh_after)
    run = build_run(settings, http)
    sem = asyncio.Semaphore(max(1, settings.workers))
    results: list[DomainReport | None] = [None] * len(domains)

    async def worker(i: int, d: str):
        async with sem:
            if on_start:
                on_start(d)
            rep = await evaluate(run, d, i + 1, on_step)
            results[i] = rep
            if on_done:
                on_done(rep)

    try:
        await prepare(run)
        if info is not None:
            info.update(network=run.network, dnssec_source=run.dnssec_source)
        await asyncio.gather(*(worker(i, d) for i, d in enumerate(domains)))
    finally:
        await http.close()
    return [r for r in results if r is not None]
