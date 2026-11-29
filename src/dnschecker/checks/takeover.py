"""Subdomain takeover and other dangling-record risks.

* CNAMEs (on every discovered hostname, and on the wildcard) that end in a
  name that doesn't exist; flagged as a takeover when the target's domain is
  unregistered or the target is a hosting service where the name can be
  claimed.
* CNAMEs to takeover-prone services whose target still resolves but which
  answer with the service's "unclaimed" page (HTTP fingerprint).
* Subdomains delegated (NS) to servers that no longer serve them, at DNS
  hosting providers where anyone can create the zone.
* SPF include/redirect domains that are not registered.
"""

from __future__ import annotations

import asyncio
import re

from ..context import Ctx
from ..data.takeover import Service, match_dns_provider, match_service
from ..dns import norm_name
from ..domains import in_domain, org_domain
from ..lookups import registration_state
from ..models import CheckResult


async def _http_unclaimed(ctx: Ctx, host: str, svc: Service) -> bool:
    for scheme in ("https", "http"):
        try:
            r = await ctx.http.client.get(f"{scheme}://{host}/", timeout=8, follow_redirects=True)
        except Exception:  # noqa: BLE001 - unreachable over this scheme
            continue
        if svc.fingerprint and svc.fingerprint.lower() in r.text[:200_000].lower():
            return True
        return False
    return False


async def _dangling(ctx: Ctx, c: CheckResult, h: dict, findings: list) -> None:
    name, chain = h["name"], h["cname_chain"]
    final = chain[-1]
    svc = next((s for s in (match_service(x) for x in reversed(chain)) if s), None)
    row = {"name": name, "target": final, "service": svc.name if svc else ""}
    if h["rcode"] == "NXDOMAIN":
        zone = ctx.facts.get("zone", ctx.domain)
        state, how = ("registered", "")
        if not in_domain(final, zone):
            state, how = await registration_state(ctx.run, final)
        if state in ("unregistered", "probably_unregistered"):
            row["risk"] = "unregistered_target"
            c.fail("unregistered_target", f"{name} is a CNAME to {final}, whose domain {org_domain(final)} is not "
                   "registered: anyone can register it and take over the name",
                   f"{how}. Remove the record or register the domain.")
        elif svc and svc.nxdomain:
            row["risk"] = "claimable"
            sev = c.fail if svc.status == "vulnerable" else c.warn
            sev("claimable", f"{name} is a dangling CNAME to {final} ({svc.name}): the resource no longer exists "
                "and can be claimed by anyone with an account there",
                "Remove the record, or re-create the resource." + (" Claimability depends on the service's "
                                                                    "settings; confirm by hand." if svc.status == "edge"
                                                                    else ""))
        else:
            row["risk"] = "dangling"
            # Service-label names (_acme-challenge, DKIM selectors) usually
            # point at a provider's validation names, which outsiders can't create.
            (c.info if name.split(".")[0].startswith("_") else c.warn)("dangling_cname", f"{name} is a CNAME to {final}, which does not exist"
                   + (f" ({svc.name})" if svc else ""),
                   "A dangling alias. If the target name can ever be created by someone else (a lapsed "
                   "domain, a released cloud resource), they control this name.")
        findings.append(row)
        return
    if svc and svc.fingerprint and ctx.settings.http_fingerprints and not ctx.settings.passive and (h["a"] or h["aaaa"]):
        if await _http_unclaimed(ctx, name, svc):
            row["risk"] = "unclaimed"
            sev = c.fail if svc.status == "vulnerable" else c.warn
            sev("unclaimed", f"{name} points to {svc.name} ({final}), which answers that the resource is unclaimed: "
                "anyone with an account there can take over the name",
                "Remove the DNS record, or claim the resource again." + (" Confirm by hand: the service may "
                                                                         "require ownership verification."
                                                                         if svc.status == "edge" else ""))
            findings.append(row)


async def _delegation(ctx: Ctx, c: CheckResult, name: str, findings: list) -> None:
    """A failing name: find the delegation above it and test its servers."""
    import dns.flags
    import dns.rdatatype

    good = ctx.facts.get("good_probes") or []
    if not good:
        return
    rep = await ctx.dns.ask(good[0]["ip"], name, "A")
    if not rep.ok:
        return
    ns_rr = next((x for x in rep.msg.authority if x.rdtype == dns.rdatatype.NS
                  and norm_name(x.name) != ctx.facts["zone"]), None)
    if ns_rr is None:
        return
    cut = norm_name(ns_rr.name)
    if any(f.get("name") == cut for f in findings):
        return
    nshosts = sorted({norm_name(r.target) for r in ns_rr})
    dead, providers = [], set()
    for nh in nshosts:
        ips, _ = await ctx.dns.addresses(nh)
        ip = next((i for i in ips if ":" not in i), None)
        if not ip:
            dead.append(nh)
            state, _ = await registration_state(ctx.run, nh)
            if state in ("unregistered", "probably_unregistered"):
                c.fail("ns_unregistered", f"{cut} is delegated to {nh}, whose domain is not registered: whoever "
                       f"registers {org_domain(nh)} controls {cut}")
                findings.append({"name": cut, "target": nh, "risk": "unregistered_ns"})
                return
            continue
        r = await ctx.dns.ask(ip, cut, "SOA")
        if not r.ok or r.msg.rcode() != 0 or not r.msg.flags & dns.flags.AA:
            dead.append(nh)
            p = match_dns_provider(nh)
            if p:
                providers.add(p)
    if dead and len(dead) == len(nshosts):
        row = {"name": cut, "target": ", ".join(nshosts), "service": ", ".join(sorted(providers))}
        if providers:
            row["risk"] = "claimable_delegation"
            c.fail("claimable_delegation", f"{cut} is delegated to {', '.join(sorted(providers))} nameservers "
                   f"({', '.join(nshosts[:4])}) that do not serve it: anyone can create the zone there and take over "
                   f"{cut} and everything below it", "Remove the NS records for the subdomain, or re-create the zone "
                   "in the same account.")
        else:
            row["risk"] = "lame_delegation"
            c.warn("lame_subdelegation", f"{cut} is delegated to nameservers that do not serve it "
                   f"({', '.join(nshosts[:4])})", "A broken delegation: names below it don't resolve. If the "
                   "servers belong to a provider where anyone can add zones, it can be taken over.")
        findings.append(row)


async def run(ctx: Ctx) -> CheckResult:
    c = ctx.check("takeover")
    hosts: list[dict] = list(ctx.facts.get("hostnames") or [])
    names = {h["name"] for h in hosts}
    from .hostnames import resolve_host

    for extra in (ctx.domain, f"www.{ctx.domain}"):
        if extra not in names:
            hosts.append(await resolve_host(ctx, extra))
    findings: list = []
    sem = asyncio.Semaphore(16)

    async def one(h):
        async with sem:
            if h.get("cname_chain"):
                await _dangling(ctx, c, h, findings)

    await asyncio.gather(*(one(h) for h in hosts))
    with_cname = sum(1 for h in hosts if h.get("cname_chain"))

    # Wildcard CNAME: every name under the zone follows it.
    wc = ctx.facts.get("wildcard") or {}
    if wc.get("CNAME"):
        probe = await resolve_host(ctx, f"dc-wc-takeover.{ctx.facts['zone']}")
        if probe["cname_chain"]:
            probe["name"] = f"*.{ctx.facts['zone']} (wildcard)"
            await _dangling(ctx, c, probe, findings)

    # Broken subdomain delegations.
    if ctx.active:
        for name in (ctx.facts.get("failing_hosts") or [])[:20]:
            await _delegation(ctx, c, name, findings)

    # SPF include/redirect domains.
    spf = (ctx.data("mail").get("spf") or [""])[0]
    targets = sorted({m.group(2).lower().rstrip(".") for m in re.finditer(r"(include:|redirect=)([^\s]+)", spf)
                      if "%{" not in m.group(2)})
    states = await asyncio.gather(*(registration_state(ctx.run, t) for t in targets))
    for t, (state, how) in zip(targets, states):
        if state in ("unregistered", "probably_unregistered"):
            c.fail("spf_include_unregistered", f"SPF includes {t}, whose domain {org_domain(t)} is not registered",
                   f"{how}. Whoever registers it can authorize their own servers to send mail as "
                   f"{ctx.domain}.")
            findings.append({"name": ctx.domain, "target": t, "risk": "spf_include_unregistered"})
    c.data["findings"] = findings
    c.data["cnames_checked"] = with_cname
    c.data["hosts_checked"] = len(hosts)
    if not c.problems():
        c.ok("none", f"No dangling records: {with_cname} CNAMEs among {len(hosts)} hostnames checked"
             + ("" if ctx.settings.http_fingerprints and not ctx.settings.passive else " (HTTP fingerprints off)"))
    return c
