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
from ..data.takeover import EDGE_DNS_PROVIDERS, Service, claimability, match_dns_provider, match_service
from ..dns import norm_name
from ..domains import in_domain, is_hostname, org_domain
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


async def _dangling(ctx: Ctx, h: dict, rows: list) -> None:
    """Classify a CNAME'd hostname; the findings are grouped later."""
    name, chain = h["name"], h["cname_chain"]
    final = chain[-1]
    svc = next((s for s in (match_service(x) for x in reversed(chain)) if s), None)
    claim = "none"
    for x in reversed(chain):
        s2, st = claimability(x)
        if s2 is not None:
            svc, claim = s2, st
            break
    row = {"name": name, "target": final, "service": svc.name if svc else "",
           "edge": claim == "edge" or bool(svc and svc.status == "edge" and not svc.nxdomain)}
    if not is_hostname(final, allow_underscore=True):
        row["risk"] = "invalid_target"  # a URL or stray characters typed into a CNAME
        rows.append(row)
        return
    if h["rcode"] == "NXDOMAIN":
        zone = ctx.facts.get("zone", ctx.domain)
        state, how = ("registered", "")
        if not in_domain(final, zone):
            state, how = await registration_state(ctx.run, final, owner=ctx.domain)
        row["how"] = how
        if state in ("unregistered", "probably_unregistered"):
            row["risk"] = "unregistered_target"
        elif state in ("reserved", "internal", "own_tld"):
            row["risk"] = "internal_target"
        elif claim in ("vulnerable", "edge"):
            row["risk"] = "claimable"
        else:
            row["risk"] = "dangling"
        rows.append(row)
        return
    if svc and svc.fingerprint and ctx.settings.http_fingerprints and not ctx.settings.passive and (h["a"] or h["aaaa"]):
        if await _http_unclaimed(ctx, name, svc):
            row["risk"] = "unclaimed"
            rows.append(row)


def _examples(rows: list, n: int = 5) -> str:
    out = ", ".join(f"{r['name']} -> {r['target']}" for r in rows[:n])
    return out + (f" (+{len(rows) - n} more)" if len(rows) > n else "")


def _report(c: CheckResult, rows: list) -> None:
    """One finding per kind of risk (and service), listing the names."""
    groups: dict[tuple, list] = {}
    for r in rows:
        if r["risk"] == "dangling" and any(lbl.startswith("_") for lbl in r["name"].split(".")):
            r["risk"] = "dangling_service_label"
        groups.setdefault((r["risk"], r["service"], r["edge"]), []).append(r)
    for (risk, svc, edge), rs in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        rs.sort(key=lambda r: r["name"])
        n = len(rs)
        one = n == 1
        if risk == "unregistered_target":
            c.fail("unregistered_target",
                   (f"{rs[0]['name']} is a CNAME to {rs[0]['target']}, whose domain {org_domain(rs[0]['target'])} "
                    "is not registered: anyone can register it and take over the name") if one else
                   (f"{n} hostnames are CNAMEs to names whose domain is not registered: anyone can register those "
                    f"domains and take the names over: {_examples(rs)}"),
                   f"{rs[0].get('how', '')}. Remove the records or register the domains. Whether an outsider can "
                   "register them depends on the registry's rules for that top-level domain.")
        elif risk in ("claimable", "unclaimed"):
            sev = c.warn if edge else c.fail
            if risk == "claimable":
                text = (f"{rs[0]['name']} is a dangling CNAME to {rs[0]['target']} ({svc}): the resource no longer "
                        "exists, so anyone with an account there can claim it and take over the name") if one else (
                        f"{n} hostnames are dangling CNAMEs to {svc} resources that no longer exist: anyone with an "
                        f"account there can claim them and take over the names: {_examples(rs)}")
            else:
                text = (f"{rs[0]['name']} points to {svc} ({rs[0]['target']}), which answers that the resource is "
                        "unclaimed: anyone with an account there can claim it and take over the name") if one else (
                        f"{n} hostnames point to {svc}, which answers that the resources are unclaimed: anyone with "
                        f"an account there can take them over: {_examples(rs)}")
            sev(risk, text,
                "Remove the records, or re-create the resources." + (" Claimability depends on the service's "
                                                                     "settings; confirm by hand." if edge else ""))
        elif risk == "invalid_target":
            def shown(t: str) -> str:
                return "the DNS root (.)" if not t else repr(t)

            c.warn("invalid_target", (f"{rs[0]['name']} is a CNAME to {shown(rs[0]['target'])}, which is not a host "
                                      "name" if one else f"{n} CNAMEs hold something that is not a host name: "
                                      + ", ".join(f"{r['name']} -> {shown(r['target'])}" for r in rs[:5])),
                   "Often a URL typed where a host name belongs. The name can never resolve; fix or remove the record.")
        elif risk == "internal_target":
            c.info("internal_target", (f"{rs[0]['name']} is a CNAME to {rs[0]['target']}, a name that isn't public "
                                       f"({rs[0].get('how', '')})") if one else
                   f"{n} CNAMEs point to names that aren't public: {_examples(rs)}",
                   "Not a takeover risk (nobody else can create those names), but it exposes internal naming and "
                   "the names don't resolve for anyone outside.")
        else:
            label = " (service-label names such as DKIM or ACME)" if risk == "dangling_service_label" else ""
            c.info("dangling_cname", (f"{rs[0]['name']} is a CNAME to {rs[0]['target']}, which does not exist"
                                      + (f" ({svc})" if svc else "")) if one else
                   f"{n} stale CNAMEs{label} point to names that don't exist: {_examples(rs)}",
                   "Leftover records. As far as can be told nobody else can create these targets, so they are "
                   "not a takeover risk today; remove them before the target domains or services change hands.")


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
    dead, providers, refused = [], set(), 0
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
            refused += r.ok  # an explicit answer, not a timeout
            p = match_dns_provider(nh)
            if p:
                providers.add(p)
    if dead and len(dead) == len(nshosts):
        row = {"name": cut, "target": ", ".join(nshosts), "service": ", ".join(sorted(providers))}
        if providers and refused:  # at least one server said no, rather than timing out
            row["risk"] = "claimable_delegation"
            edge = providers <= EDGE_DNS_PROVIDERS
            (c.warn if edge else c.fail)(
                "claimable_delegation", f"{cut} is delegated to {', '.join(sorted(providers))} nameservers "
                f"({', '.join(nshosts[:4])}) that do not serve it: anyone can create the zone there and take over "
                f"{cut} and everything below it", "Remove the NS records for the subdomain, or re-create the zone in "
                "the same account." + (" This provider assigns nameservers per account, so a claimant must be given "
                                       "these same ones: possible, but not assured." if edge else ""))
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
    rows: list = []
    sem = asyncio.Semaphore(16)

    async def one(h):
        async with sem:
            if h.get("cname_chain"):
                await _dangling(ctx, h, rows)

    await asyncio.gather(*(one(h) for h in hosts))
    with_cname = sum(1 for h in hosts if h.get("cname_chain"))

    # Wildcard CNAME: every name under the zone follows it.
    wc = ctx.facts.get("wildcard") or {}
    if wc.get("CNAME"):
        probe = await resolve_host(ctx, f"dc-wc-takeover.{ctx.facts['zone']}")
        if probe["cname_chain"]:
            probe["name"] = f"*.{ctx.facts['zone']} (wildcard)"
            await _dangling(ctx, probe, rows)
    _report(c, rows)
    findings += [{k: r[k] for k in ("name", "target", "service", "risk")} for r in rows]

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
