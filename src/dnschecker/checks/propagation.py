"""What public resolvers around the world answer for the domain, compared
with the authoritative data: failures (including DNSSEC failures seen only
by validating resolvers), stale or divergent records, and blocking by
threat-intelligence resolvers."""

from __future__ import annotations

import asyncio

from ..context import Ctx
from ..data.resolvers import BOGUS_TEST_DOMAIN, LIVENESS_NAME, RESOLVERS, Resolver
from ..dns import answer_from_message
from ..models import CheckResult

TYPES = ("NS", "SOA", "A", "AAAA", "MX", "TXT")
BLOCK_ADDRESSES = {"0.0.0.0", "::", "127.0.0.1", "::1"}


def _rd(name: str, rdtype: str):
    import dns.flags
    import dns.message

    q = dns.message.make_query(name, rdtype, use_edns=0, payload=1232)
    q.flags |= dns.flags.RD
    return q


async def _ask(ctx: Ctx, ip: str, name: str, rdtype: str):
    r = await ctx.dns.send(ip, _rd(name, rdtype), timeout=4)
    if not r.ok:
        r = await ctx.dns.send(ip, _rd(name, rdtype), timeout=4)
    if not r.ok:
        return None
    return answer_from_message(name, rdtype, r.msg)


async def healthy_resolvers(ctx: Ctx) -> dict[str, tuple[Resolver, bool | None]]:
    """Resolvers that answer, each with whether it validates DNSSEC (once per run)."""
    run = ctx.run
    async with run.propagation_lock:
        if run.propagation_health is not None:
            return run.propagation_health
        pool = [Resolver(ip, ip, "") for ip in ctx.settings.propagation_resolvers] or list(RESOLVERS)

        async def check(r: Resolver):
            live = await _ask(ctx, r.ip, LIVENESS_NAME or ".", "NS")
            if live is None or not live.ok:
                return r, None, False
            bogus = await _ask(ctx, r.ip, BOGUS_TEST_DOMAIN, "A")
            validating = None if bogus is None else (bogus.rcode == "SERVFAIL")
            return r, validating, True

        res = await asyncio.gather(*(check(r) for r in pool))
        run.propagation_health = {r.ip: (r, v) for r, v, ok in res if ok}
        return run.propagation_health


async def _truth(ctx: Ctx, zone: str, d: str) -> dict[str, set]:
    """Authoritative answers (direct when possible, else the local resolver)."""
    out: dict[str, set] = {}
    good = ctx.facts.get("good_probes") or []
    for t in TYPES:
        name = zone if t in ("NS", "SOA") else d
        if good:
            vals: set = set()
            for r in good[:4]:
                rep = await ctx.dns.ask(r["ip"], name, t)
                if rep.ok and rep.msg.rcode() == 0:
                    a = answer_from_message(name, t, rep.msg)
                    vals |= set(a.records)
            out[t] = vals
        else:
            a = await ctx.dns.query(name, t)
            out[t] = set(a.records)
    return out


def _serial(records) -> int | None:
    for r in records:
        parts = r.split()
        if len(parts) == 7 and parts[2].isdigit():
            return int(parts[2])
    return None


async def run(ctx: Ctx) -> CheckResult:
    c = ctx.check("propagation")
    if not ctx.settings.propagation:
        return c.skip("switched off (--no-propagation)")
    net = ctx.run.network or {}
    if ctx.settings.direct == "off" or (net.get("udp") != "ok" and ctx.settings.direct != "on"):
        return c.skip(f"needs direct queries to public resolvers ({ctx.direct_unavailable_reason()})")
    zone, d = ctx.facts["zone"], ctx.domain
    health = await healthy_resolvers(ctx)
    if not health:
        c.error("no_resolvers", "None of the public resolvers answered from this host")
        return c
    truth = await _truth(ctx, zone, d)
    plain = {ip: rv for ip, rv in health.items() if not rv[0].filtered_peer}

    async def view(ip: str) -> dict:
        res = await asyncio.gather(*(_ask(ctx, ip, zone if t in ("NS", "SOA") else d, t) for t in TYPES))
        return dict(zip(TYPES, res))

    views = dict(zip(health, await asyncio.gather(*(view(ip) for ip in health))))
    rows = []
    for ip, v in views.items():
        r, validating = health[ip]
        rows.append({"ip": ip, "operator": r.operator, "location": r.location, "validating": validating,
                     "answers": {t: ({"rcode": a.rcode, "records": sorted(a.records)} if a else {"rcode": "TIMEOUT"})
                                 for t, a in v.items()}})
    c.data["resolvers"] = rows
    c.data["authoritative"] = {t: sorted(v) for t, v in truth.items()}

    # Failures.
    fails = {ip: [t for t, a in views[ip].items() if a is None or a.rcode in ("SERVFAIL", "REFUSED")]
             for ip in plain}
    failing = [ip for ip, ts in fails.items() if ts]
    validators = [ip for ip in plain if plain[ip][1]]
    val_fail = [ip for ip in failing if plain[ip][1]]
    nonval_ok = [ip for ip in plain if plain[ip][1] is False and not fails[ip]]
    few = max(2, len(plain) // 3)  # fewer failing resolvers than this is a resolver-side problem
    c.data["failing"] = {plain[ip][0].operator: fails[ip] for ip in failing}
    if failing and len(failing) == len(plain):
        c.fail("all_fail", f"All {len(plain)} public resolvers fail to resolve {d} (SERVFAIL or no answer)")
    elif (ctx.report.signed and len(val_fail) >= 2 and len(val_fail) * 2 > len(validators) and nonval_ok
          and set(failing) <= set(val_fail)):
        c.fail("validation_failure", f"{len(val_fail)} of {len(validators)} DNSSEC-validating resolvers fail for "
               f"{d} while non-validating ones succeed: the zone's DNSSEC is broken "
               f"({', '.join(plain[ip][0].operator for ip in val_fail[:6])})",
               "Users of validating resolvers (a large share of the internet) cannot reach the domain.")
    elif failing:
        text = (f"{len(failing)} of {len(plain)} resolvers fail some lookups: "
                + "; ".join(f"{plain[ip][0].operator} ({', '.join(fails[ip])})" for ip in failing[:6]))
        if len(failing) >= few:
            c.warn("some_fail", text, "Resolution fails from a sizeable part of the internet.")
        else:
            c.info("some_fail", text, "A few resolvers failing is usually their own problem (rate limits, "
                   "unreachable from this host), or the domain's DNS refusing queries from some countries.")

    nx = [ip for ip in plain if any(a is not None and a.nxdomain for a in views[ip].values())]
    if nx and truth.get("SOA"):
        c.fail("nxdomain", f"{len(nx)} resolver(s) answer NXDOMAIN although the domain exists: "
               + ", ".join(f"{plain[ip][0].operator} ({plain[ip][0].location})" for ip in nx[:6]),
               "A stale negative answer, a broken delegation seen from some networks, or filtering.")

    # Divergent data.
    for t in ("NS", "MX", "TXT", "A", "AAAA"):
        want = truth.get(t) or set()
        if not want:
            continue
        diff = [ip for ip in plain if views[ip][t] is not None and views[ip][t].rcode == "NOERROR"
                and set(views[ip][t].records) != want and ip not in nx]
        if t not in ("A", "AAAA"):
            # Only some of the records and nothing else: the resolver truncated
            # a large answer (some never retry over TCP). Not stale data.
            partial = [ip for ip in diff if views[ip][t].records and set(views[ip][t].records) < want]
            if partial:
                c.data.setdefault("partial_answers", {})[t] = sorted(plain[ip][0].operator for ip in partial)
            diff = [ip for ip in diff if ip not in partial]
        if not diff:
            continue
        c.data.setdefault("differences", {})[t] = {
            plain[ip][0].operator: {"missing": sorted(want - set(views[ip][t].records))[:10],
                                    "extra": sorted(set(views[ip][t].records) - want)[:10]} for ip in diff}
        who = ", ".join(plain[ip][0].operator for ip in diff[:6]) + (" …" if len(diff) > 6 else "")
        if t in ("A", "AAAA"):
            c.info(f"{t.lower()}_varies", f"{t} answers for {d} differ between resolvers ({len(diff)} of {len(plain)}: "
                   f"{who})", "Expected with geographic or load-balanced DNS (CDNs).")
        else:
            sample = c.data["differences"][t][plain[diff[0]][0].operator]
            how = (f"{plain[diff[0]][0].operator}: {len(sample['missing'])} missing, {len(sample['extra'])} extra")
            text = (f"{len(diff)} of {len(plain)} resolvers return a different {t} set than the authoritative "
                    f"servers ({who}; {how})")
            if len(diff) >= few:
                c.warn(f"{t.lower()}_differs", text, "Cached data from before a change (wait one TTL), or servers "
                       "that still serve old data.")
            else:
                c.info(f"{t.lower()}_differs", text, "Only a few resolvers: usually their own caching or "
                       "truncation of large answers, not a problem with the zone.")
    auth_serial = _serial(truth.get("SOA") or [])
    behind = [ip for ip in plain if views[ip]["SOA"] is not None and (s := _serial(views[ip]["SOA"].records))
              and auth_serial and s < auth_serial]
    if behind:
        c.info("serial_behind", f"{len(behind)} resolver(s) have an older SOA serial cached (normal for up to "
               "the SOA TTL after a change)")

    # Threat-intelligence blocking: a filtering resolver refusing what its
    # operator's unfiltered service resolves.
    blocked = []
    for ip, (r, _) in health.items():
        if not r.filtered_peer or r.filtered_peer not in views:
            continue
        a, ref = views[ip]["A"], views[r.filtered_peer]["A"]
        if a is None or ref is None or not ref.ok:
            continue
        if a.nxdomain or (a.ok and set(a.records) & BLOCK_ADDRESSES):
            blocked.append(r.operator)
    c.data["blocked_by"] = blocked
    if blocked:
        c.fail("blocked", f"{d} is blocked by threat-intelligence resolvers: {', '.join(blocked)}",
               "Those services list the domain as malicious (malware, phishing, or a compromised host); "
               "their users cannot reach it. Check each provider's lookup page and request review.")
    validators = sum(1 for _, v in plain.values() if v)
    c.data["summary"] = {"resolvers": len(plain), "validating": validators}
    if not c.problems():
        c.ok("consistent", f"{len(plain)} public resolvers ({validators} validating) resolve {d} consistently "
             "with the authoritative servers")
    return c
