"""Hostname discovery: what names exist under the domain, found from a
zone transfer (when allowed), NSEC zone walking (when possible),
Certificate Transparency logs, service (SRV) records, the targets of the
zone's own records, and a list of common names. Each name is resolved, and
names that expose internal addressing or internal services are reported.
The list feeds the takeover check."""

from __future__ import annotations

import asyncio
import logging
from importlib import resources

from ..context import Ctx
from ..dns import norm_name
from ..domains import in_domain, is_hostname
from ..models import CheckResult
from .records import bad_address, sinkhole

log = logging.getLogger(__name__)

SRV_NAMES = [
    "_sip._tls", "_sip._tcp", "_sip._udp", "_sipfederationtls._tcp", "_autodiscover._tcp", "_xmpp-client._tcp",
    "_xmpp-server._tcp", "_jabber._tcp", "_caldav._tcp", "_caldavs._tcp", "_carddav._tcp", "_carddavs._tcp",
    "_imap._tcp", "_imaps._tcp", "_pop3._tcp", "_pop3s._tcp", "_submission._tcp", "_submissions._tcp",
    "_matrix._tcp", "_h323cs._tcp", "_turn._udp", "_stun._udp", "_ldap._tcp", "_ldaps._tcp", "_kerberos._tcp",
    "_kerberos._udp", "_kpasswd._tcp", "_gc._tcp", "_ldap._tcp.dc._msdcs", "_kerberos._tcp.dc._msdcs",
    "_vlmcs._tcp", "_minecraft._tcp", "_mta-sts._tcp",
]
# SRV records that belong to an internal directory service.
INTERNAL_SRV = {"_ldap._tcp.dc._msdcs", "_kerberos._tcp.dc._msdcs", "_gc._tcp", "_vlmcs._tcp"}


CT_PAGES = 10


def wordlist(extra_file: str = "") -> list[str]:
    text = resources.files("dnschecker.data").joinpath("subdomains.txt").read_text(encoding="utf-8")
    words = [w.strip().lower() for w in text.splitlines() if w.strip() and not w.startswith("#")]
    if extra_file:
        with open(extra_file, encoding="utf-8") as fh:
            words += [w.strip().lower() for w in fh if w.strip() and not w.startswith("#")]
    return list(dict.fromkeys(words))


async def ct_names(ctx: Ctx, domain: str) -> tuple[set[str], list[str]]:
    """Names from Certificate Transparency (two independent search services)."""
    names: set[str] = set()
    errors: list[str] = []

    async def crtsh():
        last = ""
        for attempt in range(3):  # its web front end fails often; 404 and 5xx are usually transient
            try:
                r = await ctx.http.client.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json",
                                                                         "exclude": "expired"}, timeout=60)
                if r.status_code == 200:
                    for row in r.json():
                        for n in str(row.get("name_value", "")).split("\n"):
                            names.add(n.strip().lower())
                    return
                last = f"HTTP {r.status_code}"
            except Exception as e:  # noqa: BLE001
                last = type(e).__name__
            if attempt < 2:
                await asyncio.sleep((3, 10)[attempt])
        errors.append(f"crt.sh: {last}")

    async def certspotter():
        after = None
        key = ctx.settings.certspotter_key
        headers = {"authorization": f"Bearer {key}"} if key else {}
        # Without a key the hourly allowance is small: one page per domain.
        for _ in range(CT_PAGES if key else 1):
            params = {"domain": domain, "include_subdomains": "true", "expand": "dns_names"}
            if after:
                params["after"] = after
            try:
                r = await ctx.http.client.get("https://api.certspotter.com/v1/issuances", params=params, timeout=40,
                                              headers=headers)
            except Exception as e:  # noqa: BLE001
                errors.append(f"certspotter: {type(e).__name__}")
                return
            if r.status_code != 200:
                if not after:
                    why = " (rate limit; an API key raises it)" if r.status_code == 429 and not key else ""
                    errors.append(f"certspotter: HTTP {r.status_code}{why}")
                return  # a later page refused (rate limit): keep what we have
            rows = r.json()
            for row in rows:
                for n in row.get("dns_names") or []:
                    names.add(str(n).strip().lower())
            if not rows or not rows[-1].get("id"):
                return
            after = rows[-1]["id"]

    await asyncio.gather(crtsh(), certspotter())
    return names, errors


async def passive_names(ctx: Ctx, domain: str) -> tuple[set[str], str]:
    """Names from a free subdomain-aggregation service (passive DNS and other public sources)."""
    try:
        r = await ctx.http.client.get("https://api.subdomain.center/", params={"domain": domain}, timeout=40)
        if r.status_code != 200:
            return set(), f"HTTP {r.status_code}"
        data = r.json()
        return {str(n).strip().lower() for n in data if isinstance(n, str)}, ""
    except Exception as e:  # noqa: BLE001
        return set(), type(e).__name__


async def nsec_walk(ctx: Ctx, zone: str) -> list[str]:
    """Follow the NSEC chain from the apex (needs plain NSEC)."""
    import dns.rdatatype

    good = ctx.facts.get("good_probes") or []
    server = good[0]["ip"] if ctx.active and good else None
    names: list[str] = []
    seen = {zone}
    cur = zone
    for _ in range(ctx.settings.max_walk):
        if server:
            rep = await ctx.dns.ask(server, cur, "NSEC", dnssec=True)
            msg = rep.msg if rep.ok else None
        else:
            msg = await ctx.dns.raw(cur, "NSEC")
        if msg is None:
            break
        nsec = next((x for x in list(msg.answer) + list(msg.authority) if x.rdtype == dns.rdatatype.NSEC), None)
        if nsec is None:
            break
        nxt = norm_name(nsec[0].next)
        if nxt in seen or not in_domain(nxt, zone) or nxt.startswith("\\000"):
            break
        seen.add(nxt)
        names.append(nxt)
        cur = nxt
    return names


async def resolve_host(ctx: Ctx, name: str) -> dict:
    from ..dns import Answer

    a = await ctx.dns.query(name, "A")
    # NXDOMAIN for A means the name doesn't exist at all (most names from
    # certificates and passive data): skip the AAAA lookup.
    aaaa = Answer(name, "AAAA", a.rcode, cname=a.cname, chain=a.chain) if a.nxdomain else \
        await ctx.dns.query(name, "AAAA")
    chain = a.chain or aaaa.chain
    rcode = a.rcode if a.rcode != "NOERROR" or a.ok else aaaa.rcode
    return {"name": name, "rcode": rcode, "cname_chain": chain, "a": a.records, "aaaa": aaaa.records,
            "failed": a.failed and aaaa.failed}


async def run(ctx: Ctx) -> CheckResult:
    c = ctx.check("hostnames")
    zone, d = ctx.facts["zone"], ctx.domain
    sources: dict[str, set[str]] = {}

    def add(names, src: str) -> None:
        for n in names:
            n = norm_name(n).removeprefix("*.")
            if n and in_domain(n, d) and is_hostname(n, allow_underscore=True):
                sources.setdefault(n, set()).add(src)

    axfr = ctx.facts.get("axfr_records") or []
    if axfr:
        add({n for n, _, _ in axfr}, "zone transfer")
    walked: list[str] = []
    if ctx.settings.nsec_walk and ctx.facts.get("denial") == "nsec":
        walked = await nsec_walk(ctx, zone)
        add(walked, "NSEC walk")
        c.data["nsec_walked"] = len(walked)
        if walked:
            c.info("nsec_enumerated", f"{len(walked)} names listed by walking the NSEC chain"
                   + (" (stopped at the limit)" if len(walked) >= ctx.settings.max_walk else ""))

    # Targets of the zone's own records.
    refs = set(ctx.facts.get("child_ns") or []) | set((ctx.data("mail").get("mx_ips") or {}).keys())
    mname = ctx.data("soa").get("mname")
    if mname:
        refs.add(mname)
    add(refs, "records")

    # Service records.
    srv_answers = await asyncio.gather(*(ctx.dns.query(f"{s}.{d}", "SRV") for s in SRV_NAMES))
    srv_found = {}
    for s, a in zip(SRV_NAMES, srv_answers):
        if a.ok:
            srv_found[s] = a.records
            add({f"{s}.{d}"}, "SRV")
            add({r.split()[-1] for r in a.records if len(r.split()) == 4 and r.split()[-1] != "."}, "SRV target")
    c.data["srv"] = srv_found
    internal = sorted(s for s in srv_found if s in INTERNAL_SRV)
    if internal:
        c.warn("internal_srv", f"Directory-service SRV records are published in public DNS: {', '.join(internal)}",
               "They name internal domain controllers, Kerberos or licensing servers, mapping the internal "
               "network for attackers. Keep them in internal DNS only.")

    # Certificate Transparency.
    if ctx.settings.ct:
        names, errors = await ct_names(ctx, d)
        add(names, "certificate transparency")
        c.data["ct_names"] = len({n for n in names if in_domain(n.removeprefix('*.'), d)})
        if errors and not names:
            c.info("ct_unavailable", f"Certificate Transparency search failed ({'; '.join(errors)}); hostnames from "
                   "certificates are missing")
        elif errors:
            c.info("ct_partial", f"One Certificate Transparency source failed ({'; '.join(errors)}); hostnames "
                   "found only in certificates may be missing")
        c.data["ct_errors"] = errors
        c.data["ct_wildcards"] = sorted({n for n in names if n.startswith("*.")})[:50]

    if ctx.settings.passive_sources:
        pnames, perr = await passive_names(ctx, d)
        add(pnames, "passive sources")
        if perr:
            c.data["passive_error"] = perr

    # Common names.
    wc = ctx.facts.get("wildcard") or {}
    if ctx.settings.wordlist:
        add({f"{w}.{d}" for w in wordlist(ctx.settings.wordlist_file)}, "wordlist")

    prio = {"zone transfer": 0, "NSEC walk": 1, "SRV": 2, "records": 3, "SRV target": 3,
            "certificate transparency": 4, "passive sources": 5, "wordlist": 9}
    ordered = sorted(sources, key=lambda n: (min(prio.get(s, 5) for s in sources[n]), n))
    limit = ctx.settings.max_hostnames
    if len(ordered) > limit:
        c.info("truncated", f"{len(ordered)} candidate names; only the first {limit} were resolved (--max-hostnames)")
        ordered = ordered[:limit]
    sem = asyncio.Semaphore(32)

    async def one(n: str) -> dict:
        async with sem:
            return await resolve_host(ctx, n)

    resolved = await asyncio.gather(*(one(n) for n in ordered))
    hosts = []
    gone = 0
    wc_a = set(wc.get("A") or [])
    wc_cname = wc.get("CNAME")
    for h in resolved:
        h["sources"] = sorted(sources[h["name"]])
        exists = h["rcode"] == "NOERROR" and (h["a"] or h["aaaa"] or h["cname_chain"])
        only_guess = h["sources"] == ["wordlist"]
        if exists and wc and only_guess and ((wc_a and set(h["a"]) == wc_a) or
                                             (wc_cname and h["cname_chain"] and h["cname_chain"][-1] == wc_cname)):
            continue  # answered by the wildcard: not a real name
        trusted = set(h["sources"]) & {"zone transfer", "NSEC walk", "SRV", "SRV target", "records"}
        if exists or h["cname_chain"] or h["failed"] or trusted:
            hosts.append(h)
        elif not only_guess:
            gone += 1  # seen in certificates or passive data, no longer in DNS
    ctx.facts["hostnames"] = hosts
    live = [h for h in hosts if h["a"] or h["aaaa"]]
    c.data["hosts"] = hosts
    by_src: dict[str, int] = {}
    for h in hosts:
        for s in h["sources"]:
            by_src[s] = by_src.get(s, 0) + 1
    c.data["by_source"] = by_src
    c.data["count"] = len(hosts)
    c.data["resolving"] = len(live)

    holes = sorted({h["name"] for h in live for ip in h["a"] + h["aaaa"] if sinkhole(ip)})
    if holes:
        c.info("sinkholed", f"{len(holes)} hostname(s) deliberately resolve to a null address (0.0.0.0, ::, or the "
               f"IPv6 discard prefix): {', '.join(holes[:8])}")
    private = [(h["name"], ip, bad_address(ip)) for h in live for ip in h["a"] + h["aaaa"]
               if bad_address(ip) and not sinkhole(ip)]
    if private:
        names = sorted({n for n, _, _ in private})
        c.warn("private_addresses", f"{len(names)} public hostname(s) resolve to private or reserved addresses: "
               + ", ".join(f"{n} ({ip})" for n, ip, _ in private[:8]) + (" …" if len(private) > 8 else ""),
               "Internal addressing exposed in public DNS maps the internal network; split-horizon DNS keeps "
               "these names internal.")
    failing = [h["name"] for h in hosts if h["failed"]]
    ctx.facts["failing_hosts"] = failing
    if failing:
        c.warn("lookup_failures", f"{len(failing)} hostname(s) fail to resolve (SERVFAIL/timeout): "
               f"{', '.join(failing[:8])}" + (" …" if len(failing) > 8 else ""),
               "Usually a broken delegation of a subdomain, or nameservers that no longer serve it.")
    c.data["no_longer_exist"] = gone
    c.ok("discovered", f"{len(hosts)} hostnames found ({len(live)} resolve): "
         + ", ".join(f"{k} {v}" for k, v in sorted(by_src.items(), key=lambda x: -x[1]))
         + (f"; {gone} more from certificates or passive data no longer exist" if gone else ""))
    return c
