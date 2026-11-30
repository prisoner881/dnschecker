"""The zone's nameservers: count, names, addresses, network and provider
diversity, IPv6, and whether the domains they live in are registered."""

from __future__ import annotations

import asyncio
import ipaddress
import re

from ..context import Ctx
from ..dns import is_public_ip
from ..domains import in_domain, is_hostname, org_domain
from ..lookups import find_zone, origin_as, registration_state
from ..models import CheckResult


def dns_provider(host: str) -> str:
    """Provider key for a nameserver host: the registrable domain's label with
    numbering removed, so ns-1.awsdns-38.org and ns-2.awsdns-14.co.uk match."""
    label = org_domain(host).split(".")[0]
    return re.sub(r"-?\d+$", "", label) or label


async def discover(ctx: Ctx) -> None:
    """Zone apex, the zone's NS set and the nameservers' addresses (facts)."""
    zone = await find_zone(ctx, ctx.domain)
    ctx.facts["zone"] = zone
    ctx.report.zone = zone
    ns = await ctx.dns.query(zone, "NS")
    ctx.facts["ns_answer"] = ns
    hosts = sorted(set(ns.records)) if ns.ok else []
    ctx.facts["child_ns"] = hosts
    ctx.facts["ns_ttl"] = ns.ttl
    resolved = await asyncio.gather(*(ctx.dns.addresses(h) for h in hosts))
    ctx.facts["ns_ips"] = {h: ips for h, (ips, _) in zip(hosts, resolved)}
    ctx.facts["ns_addr_answers"] = {h: answers for h, (_, answers) in zip(hosts, resolved)}


async def resolve_extra(ctx: Ctx, hosts: list[str]) -> None:
    """Addresses for nameservers known only from the parent."""
    missing = [h for h in hosts if h not in ctx.facts["ns_ips"]]
    resolved = await asyncio.gather(*(ctx.dns.addresses(h) for h in missing))
    for h, (ips, _) in zip(missing, resolved):
        ctx.facts["ns_ips"][h] = ips


async def run(ctx: Ctx) -> CheckResult:
    c = ctx.check("nameservers")
    zone = ctx.facts["zone"]
    c.data["zone"] = zone
    if zone != ctx.domain:
        c.info("zone", f"{ctx.domain} is part of the zone {zone}; zone-level checks apply to that zone")
    ns = ctx.facts["ns_answer"]
    if ns.failed:
        c.error("lookup_failed", f"NS lookup for {zone} failed: {ns.describe_failure()}")
        return c
    hosts = ctx.facts["child_ns"]
    c.data["hosts"] = hosts
    c.data["ns_ttl"] = ctx.facts.get("ns_ttl")
    if not hosts:
        c.fail("no_ns", f"No NS records for {zone}")
        return c
    if len(hosts) < 2:
        c.fail("single_ns", f"Only one nameserver ({hosts[0]}); RFC 1034 and RFC 2182 require at least two")
    elif len(hosts) > 8:
        c.info("many_ns", f"{len(hosts)} nameservers; more than 8 rarely adds resilience and enlarges referrals")

    ns_ips: dict[str, list[str]] = ctx.facts["ns_ips"]
    answers = ctx.facts["ns_addr_answers"]
    c.data["host_ips"] = ns_ips
    for h in hosts:
        if not is_hostname(h):
            c.fail("bad_name", f"Nameserver name {h} is not a valid host name")
        ans = answers.get(h) or []
        if any(a.cname for a in ans):
            c.fail("ns_cname", f"Nameserver {h} is an alias (CNAME to {next(a.cname for a in ans if a.cname)})",
                   "RFC 2181 10.3: NS records must name the server's canonical name; some resolvers fail.")
        ips = ns_ips.get(h) or []
        if not ips and any(a.failed for a in ans):
            c.error("ns_lookup", f"Could not resolve nameserver {h} (lookup failed)")
        elif not ips:
            c.fail("ns_no_address", f"Nameserver {h} does not resolve to an address")
        for ip in ips:
            if not is_public_ip(ip):
                c.fail("ns_private_ip", f"Nameserver {h} has non-public address {ip}")

    # IPv6.
    v6_hosts = [h for h in hosts if any(":" in ip for ip in ns_ips.get(h) or [])]
    c.data["ipv6_hosts"] = v6_hosts
    if not v6_hosts:
        c.warn("no_ipv6", "No nameserver has an IPv6 address; IPv6-only resolvers cannot reach the zone")
    elif len(v6_hosts) < 2 and len(hosts) >= 2:
        c.warn("ipv6_single", f"Only one nameserver ({v6_hosts[0]}) has an IPv6 address; at least two are "
               "recommended")

    # Network diversity.
    v4 = sorted({ip for h in hosts for ip in ns_ips.get(h) or [] if ":" not in ip and is_public_ip(ip)})
    v6 = sorted({ip for h in hosts for ip in ns_ips.get(h) or [] if ":" in ip and is_public_ip(ip)})
    nets4 = {ipaddress.ip_network(f"{ip}/24", strict=False) for ip in v4}
    if len(v4) > 1 and len(nets4) == 1:
        c.warn("same_subnet", f"All nameserver IPv4 addresses are in one /24 ({next(iter(nets4))}); "
               "one network problem takes the zone offline")
    nets6 = {ipaddress.ip_network(f"{ip}/48", strict=False) for ip in v6}
    if len(v6) > 1 and len(nets6) == 1:
        c.info("same_subnet6", f"All nameserver IPv6 addresses are in one /48 ({next(iter(nets6))})")
    if len(set(v4)) == 1 and len(hosts) > 1:
        c.warn("shared_address", f"All nameservers share one IPv4 address ({v4[0]}); they are one server")

    origins = await asyncio.gather(*(origin_as(ctx.run, ip) for ip in v4 + v6))
    by_ip = {ip: o for ip, o in zip(v4 + v6, origins) if o}
    c.data["asns"] = {ip: f"AS{o['asn']} {o['name']}".strip() for ip, o in by_ip.items()}
    asns = {o["asn"] for o in by_ip.values()}
    self_hosted = all(org_domain(h) == org_domain(zone) for h in hosts)
    if by_ip and len(asns) == 1 and len(hosts) > 1:
        o = next(iter(by_ip.values()))
        asn = f"AS{o['asn']} {o['name']}".strip()
        if self_hosted:
            c.warn("single_asn", f"All nameservers are in one autonomous system ({asn})",
                   "A routing incident or outage of that network takes the zone offline; a secondary DNS "
                   "provider on another network removes the single point of failure.")
        else:
            c.info("single_asn", f"All nameservers are in one autonomous system ({asn}), that of the DNS provider",
                   "Normal for a single anycast DNS provider. A secondary provider on another network protects "
                   "against that provider's outages.")
    elif len(asns) > 1:
        c.ok("asn_diverse", f"Nameservers are spread over {len(asns)} autonomous systems")
    providers = sorted({dns_provider(h) for h in hosts})
    c.data["providers"] = providers
    if len(providers) == 1 and not all(in_domain(h, zone) for h in hosts) and not (
            by_ip and len(asns) == 1 and not self_hosted):
        c.info("single_provider", f"All nameservers belong to one DNS provider ({providers[0]})",
               "Common, but an outage or account compromise at that provider affects the whole zone.")

    # Nameserver domains must be registered: anyone who registers a lapsed one
    # controls resolution of this zone.
    outside = sorted({org_domain(h) for h in hosts if not in_domain(h, zone)})
    states = await asyncio.gather(*(registration_state(ctx.run, d) for d in outside))
    for d, (state, how) in zip(outside, states):
        users = [h for h in hosts if org_domain(h) == d]
        if state == "unregistered":
            c.fail("ns_domain_unregistered", f"Nameserver domain {d} is not registered ({', '.join(users)})",
                   f"{how}. Anyone can register it and answer for {zone}: a full hijack of the zone.")
        elif state == "probably_unregistered":
            c.fail("ns_domain_unregistered", f"Nameserver domain {d} does not exist ({', '.join(users)}); it may be "
                   "unregistered", f"{how}. If it can be registered, whoever does controls {zone}.")
    if not c.problems():
        c.ok("valid", f"{len(hosts)} nameservers with valid names and public addresses")
    return c
