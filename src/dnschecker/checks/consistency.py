"""Agreement between the authoritative servers: SOA serial and fields, the
NS set they serve, and the apex records they hand out."""

from __future__ import annotations

import asyncio

from ..context import Ctx
from ..dns import norm_name, rr_text
from ..models import CheckResult
from .nameservers import dns_provider

APEX_TYPES = ("NS", "MX", "TXT", "A", "AAAA", "CAA", "DS")


def _by_provider(rows: list[dict], key) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for r in rows:
        v = key(r)
        if v is not None:
            out.setdefault(dns_provider(r["host"]), {}).setdefault(v, []).append(r["host"])
    return out


async def run(ctx: Ctx) -> CheckResult:
    c = ctx.check("consistency")
    zone = ctx.facts["zone"]
    good: list[dict] = ctx.facts.get("good_probes") or []
    if not ctx.active:
        return c.skip(f"needs direct queries ({ctx.direct_unavailable_reason()})")
    if len(good) < 2:
        return c.skip("fewer than two authoritative server addresses answered")

    # Serials only have to agree among one provider's servers; independent
    # providers (multi-provider DNS) keep separate serials for the same zone.
    serials = _by_provider(good, lambda r: r.get("serial"))
    split = {p: v for p, v in serials.items() if len(v) > 1}
    for prov, vals in split.items():
        c.warn("serial_mismatch", f"SOA serials differ between {prov} servers: "
               + "; ".join(f"{s} on {', '.join(sorted(set(h)))}" for s, h in sorted(vals.items())),
               "The zone copies are out of sync: secondaries are not picking up changes from the primary.")
    c.data["serials"] = sorted({r.get("serial") for r in good if r.get("serial") is not None})
    if not split and len(serials) > 1 and len({next(iter(v)) for v in serials.values()}) > 1:
        c.info("serials_per_provider", f"{len(serials)} DNS providers ({', '.join(sorted(serials))}) keep separate "
               "SOA serials, as is normal for multi-provider DNS; each provider's copies agree")

    def soa_fields(r, idx):
        return " ".join(r["soa"].split()[i] for i in idx) if r.get("soa") else None

    for label, idx, fid in (("MNAME/RNAME", (0, 1), "soa_names"), ("timers", (3, 4, 5, 6), "soa_timers")):
        groups = _by_provider(good, lambda r, i=idx: soa_fields(r, i))
        for prov, vals in groups.items():
            if len(vals) > 1:
                c.warn(fid, f"SOA {label} differ between {prov} servers",
                       "; ".join(f"{v} on {', '.join(sorted(set(h)))}" for v, h in vals.items()))

    nssets = {}
    for r in good:
        if r.get("ns"):
            nssets.setdefault(tuple(r["ns"]), []).append(f"{r['host']} ({r['ip']})")
    if len(nssets) > 1:
        c.warn("ns_mismatch", "The authoritative servers serve different NS sets for the zone",
               "; ".join(f"{', '.join(k)} from {', '.join(v[:3])}" for k, v in nssets.items()))

    # Apex records as each server answers them.
    async def apex(r: dict) -> dict:
        out = {}
        for t in APEX_TYPES:
            if t == "DS":
                continue
            rep = await ctx.dns.ask(r["ip"], zone, t)
            if rep.ok and rep.msg.rcode() == 0:
                import dns.rdatatype

                want = dns.rdatatype.from_text(t)
                out[t] = tuple(sorted(rr_text(t, x) for rs in rep.msg.answer
                                      if rs.rdtype == want and norm_name(rs.name) == zone for x in rs))
        return out

    views = await asyncio.gather(*(apex(r) for r in good))
    diffs = []
    for t in APEX_TYPES:
        vals: dict[tuple, list[str]] = {}
        for r, v in zip(good, views):
            if t in v:
                vals.setdefault(v[t], []).append(r["host"])
        if len(vals) > 1:
            diffs.append(t)
            detail = "; ".join(f"[{' '.join(k)[:120] or 'none'}] from {', '.join(sorted(set(h))[:3])}"
                               for k, h in vals.items())
            if t in ("A", "AAAA"):
                c.info("apex_differs_" + t.lower(), f"Servers answer differently for {zone} {t}", detail
                       + " (expected with geographic or load-balancing DNS)")
            else:
                c.warn("apex_differs_" + t.lower(), f"Servers answer differently for {zone} {t}", detail)
    c.data["apex_differs"] = diffs
    if not c.problems():
        c.ok("consistent", f"{len(good)} server addresses agree on the SOA, the NS set and the apex records")
    return c
