"""The parent zone's delegation: what the parent's servers hand out for the
zone (NS set, glue, DS), whether they agree with each other and with the
zone itself, and whether the referral fits in a plain 512-byte UDP answer."""

from __future__ import annotations

import asyncio

from ..context import Ctx
from ..dns import norm_name
from ..domains import in_domain, parent_of
from ..lookups import find_zone
from ..models import CheckResult


def parse_referral(msg, zone: str) -> dict:
    """NS set, glue and AA flag from a parent server's response for ``zone NS``."""
    import dns.flags
    import dns.rcode
    import dns.rdatatype

    out = {"rcode": dns.rcode.to_text(msg.rcode()), "aa": bool(msg.flags & dns.flags.AA), "ns": set(),
           "glue": {}, "ns_ttl": None}
    for rrset in list(msg.authority) + list(msg.answer):
        if rrset.rdtype == dns.rdatatype.NS and norm_name(rrset.name.to_text()) == zone:
            out["ns"].update(norm_name(r.target.to_text()) for r in rrset)
            out["ns_ttl"] = rrset.ttl
    for rrset in msg.additional:
        if rrset.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
            out["glue"].setdefault(norm_name(rrset.name.to_text()), set()).update(r.address for r in rrset)
    return out


async def run(ctx: Ctx) -> CheckResult:
    c = ctx.check("delegation")
    zone = ctx.facts["zone"]
    child_ns: list[str] = ctx.facts.get("child_ns") or []
    if "." not in zone:
        return c.skip("the zone is a top-level domain")
    parent = await find_zone(ctx, parent_of(zone))
    ctx.facts["parent_zone"] = parent
    c.data.update(zone=zone, parent_zone=parent)

    if not ctx.direct:
        # Without direct queries the registry's view comes from RDAP.
        rdap_ns = ctx.data("domain").get("rdap_nameservers") or []
        c.info("direct_skipped", f"Parent referrals not queried ({ctx.direct_unavailable_reason()}): glue, "
               "parent-server agreement and referral size not tested")
        if rdap_ns and zone == ctx.data("domain").get("registered_domain"):
            c.data["parent_ns"] = rdap_ns
            _compare(c, set(rdap_ns), set(child_ns), "the registry (RDAP)")
        c.confidence = "medium"
        return c

    pns = await ctx.dns.query(parent, "NS")
    if not pns.ok:
        c.error("parent_ns_lookup", f"Could not find the nameservers of the parent zone {parent} "
                f"({pns.describe_failure()})")
        return c
    hosts = sorted(set(pns.records))
    resolved = await asyncio.gather(*(ctx.dns.addresses(h) for h in hosts))
    targets = []
    for h, (ips, _) in zip(hosts, resolved):
        for ip in ips:
            if ":" in ip and not ctx.ipv6:
                continue
            targets.append((h, ip))
    if not targets:
        c.error("parent_unresolved", f"None of the parent zone's nameservers ({parent}) resolve")
        return c

    async def ask(h: str, ip: str) -> dict:
        import dns.message

        r = await ctx.dns.ask(ip, zone, "NS")
        out = {"host": h, "ip": ip, "responding": r.ok, "error": r.error, "size": r.size}
        if r.ok:
            out.update(parse_referral(r.msg, zone))
            # Same question without EDNS: a referral must fit in 512 bytes
            # (RFC 1035) or old resolvers retry over TCP.
            q = dns.message.make_query(zone, "NS")
            q.flags = 0
            r2 = await ctx.dns.send(ip, q, follow_tc=False)
            if r2.ok:
                import dns.flags

                out["truncated_512"] = bool(r2.msg.flags & dns.flags.TC)
                out["size_512"] = r2.size
        return out

    results = await asyncio.gather(*(ask(h, ip) for h, ip in targets))
    live = [r for r in results if r["responding"]]
    c.data["parent_servers"] = [{k: (sorted(v) if isinstance(v, set) else v) for k, v in r.items() if k != "glue"}
                                for r in results]
    if not live:
        c.error("parent_unreachable", f"No nameserver of the parent zone {parent} answered direct queries")
        return c
    dead = [r for r in results if not r["responding"]]
    if dead:
        c.info("parent_server_unreachable", f"{len(dead)} of {len(results)} parent-zone server addresses did not "
               f"answer: {', '.join(r['host'] + ' ' + r['ip'] for r in dead[:5])}",
               "The parent zone's problem, not this domain's; resolvers use the other servers.")
    nx = [r for r in live if r["rcode"] == "NXDOMAIN"]
    if nx and len(nx) == len(live):
        c.fail("not_delegated", f"The parent zone {parent} has no delegation for {zone} (NXDOMAIN)",
               "The domain does not resolve; it may be suspended, expired or not yet delegated.")
        return c
    if nx:
        c.warn("partial_nxdomain", f"{len(nx)} of {len(live)} parent servers answer NXDOMAIN for {zone}",
               f"{', '.join(r['host'] for r in nx[:5])}: the delegation may be in the middle of changing.")
    ref = [r for r in live if r["ns"]]
    if not ref:
        c.fail("no_referral", f"The parent zone's servers give no NS records for {zone}")
        return c

    sets = {frozenset(r["ns"]) for r in ref}
    if len(sets) > 1:
        c.warn("parent_inconsistent", f"The parent zone's servers disagree about {zone}'s nameservers",
               "; ".join(f"{', '.join(sorted(s))}" for s in sets))
    parent_ns = set().union(*sets)
    ctx.facts["parent_ns"] = sorted(parent_ns)
    c.data["parent_ns"] = sorted(parent_ns)
    ttl = next((r["ns_ttl"] for r in ref if r["ns_ttl"] is not None), None)
    c.data["parent_ns_ttl"] = ttl
    if any(r["aa"] for r in ref):
        c.info("parent_also_child", f"Some parent servers answer authoritatively for {zone} (they host both "
               "zones), so the parent's own delegation could not be seen from them")
    _compare(c, parent_ns, set(child_ns), f"the parent zone ({parent})")

    # Glue.
    glue: dict[str, set] = {}
    for r in ref:
        for h, ips in r["glue"].items():
            glue.setdefault(h, set()).update(ips)
    ctx.facts["glue"] = {h: sorted(v) for h, v in glue.items()}
    c.data["glue"] = ctx.facts["glue"]
    ns_ips: dict[str, list[str]] = ctx.facts.get("ns_ips") or {}
    for h in sorted(parent_ns):
        in_zone = in_domain(h, zone)
        actual = set(ns_ips.get(h) or [])
        g = glue.get(h, set())
        if in_zone and not g:
            c.fail("missing_glue", f"In-zone nameserver {h} has no glue at the parent",
                   "Resolvers cannot find its address without already resolving the zone: it is unusable.")
        elif in_zone and not any(":" not in ip for ip in g):
            c.warn("no_ipv4_glue", f"In-zone nameserver {h} has no IPv4 glue at the parent")
        if g and actual and not g <= actual:
            wrong = sorted(g - actual)
            sev = c.fail if in_zone else c.warn
            fam = {":" in ip for ip in actual}
            if all((":" in ip) not in fam for ip in wrong):
                kind = "IPv6" if ":" in wrong[0] else "IPv4"
                rr = "AAAA" if kind == "IPv6" else "A"
                sev("bad_glue", f"Glue for {h} at the parent includes {kind} address {', '.join(wrong)}, but {h} "
                    f"publishes no {rr} record", "Resolvers use the glue: an address the server no longer has, "
                    "or a record missing from its zone.")
            else:
                sev("bad_glue", f"Glue for {h} at the parent ({', '.join(wrong)}) differs from its address in DNS "
                    f"({', '.join(sorted(actual))})", "Resolvers use the glue; queries go to an old or wrong address.")
        if in_zone and g and actual and any(":" in ip for ip in actual) and not any(":" in ip for ip in g):
            c.info("no_ipv6_glue", f"{h} has an IPv6 address but no IPv6 glue at the parent")

    trunc = [r for r in ref if r.get("truncated_512")]
    if trunc:
        c.warn("referral_truncated", f"The referral for {zone} does not fit in a 512-byte UDP answer "
               f"({max(r.get('size_512') or 0 for r in trunc)} bytes needed without EDNS)",
               "Resolvers without EDNS must retry over TCP; fewer or shorter nameserver names fix it.")
    if not c.problems():
        c.ok("valid", f"{parent} delegates {zone} to {len(parent_ns)} nameservers, consistently")
    return c


def _compare(c: CheckResult, parent_ns: set, child_ns: set, where: str) -> None:
    if not child_ns or not parent_ns:
        return
    if parent_ns == child_ns:
        c.ok("match", f"The nameservers at {where} match the zone's own NS records")
        return
    only_p, only_c = sorted(parent_ns - child_ns), sorted(child_ns - parent_ns)
    if only_p:
        c.warn("only_at_parent", f"Nameservers listed at {where} but not in the zone's NS records: "
               f"{', '.join(only_p)}",
               "Resolvers that query these get a different NS set from the zone; stale entries at the parent "
               "often point to servers that no longer serve the zone (lame delegation).")
    if only_c:
        c.warn("only_in_zone", f"Nameservers in the zone's NS records but not delegated by {where}: "
               f"{', '.join(only_c)}",
               "These servers are never used by resolvers starting from the parent; update the delegation "
               "at the registrar or remove them.")

