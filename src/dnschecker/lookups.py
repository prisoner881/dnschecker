"""Lookups shared by several checks: zone apex, registration state of a
domain, IP origin AS."""

from __future__ import annotations

import ipaddress

from . import rdap
from .context import Ctx, RunState
from .dns import reverse_nibbles
from .domains import org_domain


async def find_zone(ctx: Ctx, name: str) -> str:
    """The zone apex that contains ``name``: the closest enclosing name with an SOA."""
    labels = name.split(".")
    for i in range(len(labels)):
        cand = ".".join(labels[i:])
        soa = await ctx.dns.query(cand, "SOA")
        if soa.ok and not soa.cname:
            return cand
        if soa.failed and await _raw_soa(ctx, cand):
            return cand
    return name


async def _raw_soa(ctx: Ctx, name: str) -> bool:
    import dns.rdatatype

    from .dns import norm_name

    msg = await ctx.dns.raw(name, "SOA")
    return msg is not None and any(x.rdtype == dns.rdatatype.SOA and norm_name(x.name) == name for x in msg.answer)


# Special-use names (RFC 6761, RFC 6762, RFC 9476): nobody can register them.
RESERVED_TLDS = {"invalid", "test", "example", "localhost", "local", "alt", "onion", "home", "corp", "lan",
                 "internal", "localdomain", "intranet", "private"}


async def registration_state(run: RunState, name: str, owner: str = "") -> tuple[str, str]:
    """Is the registrable domain of ``name`` registered?

    Returns (state, how): state is "registered", "unregistered",
    "probably_unregistered" (NXDOMAIN at the registry, RDAP unavailable),
    "reserved" (a special-use name), "internal" (a TLD that doesn't exist, so
    the name can't be registered by anyone), "own_tld" (the organization's
    own brand TLD, given ``owner``) or "unknown" (lookups failed)."""
    tld = name.rstrip(".").rsplit(".", 1)[-1].lower()
    if tld in RESERVED_TLDS:
        return "reserved", f".{tld} is a special-use name that cannot be registered"
    if owner and tld == org_domain(owner).split(".")[0]:
        return "own_tld", f".{tld} is the organization's own top-level domain"
    key = "tld:" + tld
    if key not in run.registered:
        t = await run.dns.query(tld, "NS")
        run.registered[key] = "missing" if t.nxdomain else "exists"
    if run.registered[key] == "missing":
        return "internal", f".{tld} is not a top-level domain in the public DNS, so nobody can register the name"
    reg = org_domain(name)
    if reg == name.rstrip(".").lower() and name.count(".") > 1:
        reg = ".".join(name.rstrip(".").split(".")[-2:])  # TLD missing from the bundled suffix list
    if reg in run.registered:
        return run.registered[reg]
    ns = await run.dns.query(reg, "NS")
    if ns.ok or (ns.rcode == "NOERROR" and not ns.cname):
        res = ("registered", "delegated in DNS")
    elif ns.nxdomain:
        res = ("probably_unregistered", f"{reg} does not exist in DNS")
        if run.settings.rdap:
            obj, status = await rdap.fetch_status(run.http, f"domain/{reg}")
            if status == "not_found":
                res = ("unregistered", f"{reg} does not exist in DNS and the registry's RDAP has no record of it")
            elif obj:
                res = ("registered", "registered (RDAP) but not delegated in DNS")
    else:
        res = ("unknown", ns.describe_failure())
    run.registered[reg] = res
    return res


async def origin_as(run: RunState, ip: str) -> dict | None:
    """Origin AS of an address (DNS-based IP-to-ASN mapping service)."""
    if ip in run.asn:
        return run.asn[ip]
    try:
        v6 = ipaddress.ip_address(ip).version == 6
    except ValueError:
        return None
    zone = "origin6.asn.cymru.com" if v6 else "origin.asn.cymru.com"
    ans = await run.dns.query(f"{reverse_nibbles(ip)}.{zone}", "TXT")
    out = None
    if ans.ok:
        parts = [p.strip() for p in ans.records[0].split("|")]
        if parts and parts[0]:
            asn = parts[0].split()[0]
            out = {"asn": asn, "prefix": parts[1] if len(parts) > 1 else "",
                   "cc": parts[2] if len(parts) > 2 else "", "name": await as_name(run, asn)}
    run.asn[ip] = out
    return out


async def as_name(run: RunState, asn: str) -> str:
    if asn in run.asn_names:
        return run.asn_names[asn]
    ans = await run.dns.query(f"AS{asn}.asn.cymru.com", "TXT")
    name = ""
    if ans.ok:
        parts = [p.strip() for p in ans.records[0].split("|")]
        if len(parts) >= 5:
            name = parts[4].strip()
    run.asn_names[asn] = name
    return name
