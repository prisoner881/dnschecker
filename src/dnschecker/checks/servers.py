"""Behaviour of each authoritative server address, queried directly.

For every address of every nameserver (from the zone and from the parent):
reachability over UDP and TCP, authority, lame delegation, protocol
compliance (plain DNS, EDNS0, EDNS version negotiation, unknown options and
flags, unknown record types, case preservation, negative answers), and
security (open recursion, open zone transfer, software version disclosure,
DNS cookies, ANY handling, honouring the EDNS buffer size).
"""

from __future__ import annotations

import asyncio
import secrets

from ..context import Ctx
from ..dns import norm_name, rr_text
from ..models import CheckResult

RECURSION_PROBE = "a.root-servers.net"
PROBE_TIMEOUT = 3.0
MAX_AXFR_RECORDS = 50_000


def _q(name: str, rdtype: str, *, edns: int | bool = 0, payload: int = 1232, do: bool = False,
       options=None, ednsflags: int = 0, rdclass: str = "IN"):
    import dns.flags
    import dns.message

    if edns is False:
        q = dns.message.make_query(name, rdtype, rdclass, use_edns=False)
    else:
        q = dns.message.make_query(name, rdtype, rdclass, use_edns=edns, payload=payload, want_dnssec=do,
                                   options=options or [], ednsflags=ednsflags)
    q.flags &= ~dns.flags.RD
    return q


async def _send(ctx: Ctx, ip: str, q, tcp: bool = False, follow_tc: bool = True):
    """One query, retried once after a timeout (servers rate-limit)."""
    r = await ctx.dns.send(ip, q, tcp=tcp, timeout=PROBE_TIMEOUT, follow_tc=follow_tc)
    if not r.ok and r.error == "timeout":
        await asyncio.sleep(0.3)
        r = await ctx.dns.send(ip, q, tcp=tcp, timeout=PROBE_TIMEOUT, follow_tc=follow_tc)
    return r


def _rcode(msg) -> str:
    import dns.rcode

    return dns.rcode.to_text(msg.rcode())


async def probe(ctx: Ctx, zone: str, host: str, ip: str) -> dict:
    import dns.edns
    import dns.flags
    import dns.rdataclass
    import dns.rdatatype

    out: dict = {"host": host, "ip": ip}
    r = await _send(ctx, ip, _q(zone, "SOA"))
    out["responding"] = r.ok
    out["error"] = r.error
    if not r.ok:
        # Maybe it only answers TCP, or only plain DNS.
        if ctx.tcp:
            rt = await _send(ctx, ip, _q(zone, "SOA"), tcp=True)
            out["tcp"] = rt.ok
            out["tcp_only"] = rt.ok
        return out
    m = r.msg
    out["latency_ms"] = r.elapsed_ms
    out["rcode"] = _rcode(m)
    out["aa"] = bool(m.flags & dns.flags.AA)
    soa = next((x for x in m.answer if x.rdtype == dns.rdatatype.SOA and norm_name(x.name) == zone), None)
    out["soa"] = rr_text("SOA", soa[0]) if soa else None
    out["serial"] = soa[0].serial if soa else None
    out["soa_ttl"] = soa.ttl if soa else None
    out["edns"] = m.edns >= 0
    if out["rcode"] != "NOERROR" or not out["aa"] or soa is None:
        return out  # lame: the remaining tests would only repeat that

    rn = await _send(ctx, ip, _q(zone, "NS"))
    if rn.ok:
        out["ns"] = sorted({norm_name(r_.target) for x in rn.msg.answer if x.rdtype == dns.rdatatype.NS
                            for r_ in x})

    if ctx.tcp:
        rt = await _send(ctx, ip, _q(zone, "SOA"), tcp=True)
        out["tcp"] = rt.ok and _rcode(rt.msg) == "NOERROR"
        out["tcp_error"] = rt.error

    # Plain DNS (no EDNS).
    rp = await _send(ctx, ip, _q(zone, "SOA", edns=False))
    out["plain"] = rp.ok and _rcode(rp.msg) == "NOERROR"
    # EDNS0 must be answered with an OPT record (or FORMERR from a server
    # without EDNS, which resolvers handle).
    out["edns0"] = "ok" if m.edns == 0 else ("no_opt" if m.edns < 0 else f"version {m.edns}")
    # EDNS version 1: BADVERS with an OPT of version 0 (RFC 6891 6.1.3).
    r1 = await _send(ctx, ip, _q(zone, "SOA", edns=1))
    if not r1.ok:
        out["edns1"] = "timeout" if r1.error == "timeout" else r1.error
    else:
        rc = _rcode(r1.msg)
        out["edns1"] = "ok" if rc == "BADVERS" and r1.msg.edns == 0 and not r1.msg.answer else \
            f"{rc}, OPT version {r1.msg.edns}"
    # Unknown EDNS option: ignored, not echoed (RFC 6891 6.1.2).
    ro = await _send(ctx, ip, _q(zone, "SOA", options=[dns.edns.GenericOption(100, b"")]))
    if not ro.ok:
        out["edns_opt"] = "timeout" if ro.error == "timeout" else ro.error
    else:
        echoed = any(o.otype == 100 for o in ro.msg.options)
        rc = _rcode(ro.msg)
        out["edns_opt"] = "ok" if rc == "NOERROR" and not echoed else (f"{rc}" + (", option echoed" if echoed else ""))
    # Unknown EDNS flag: ignored and cleared in the response.
    rf = await _send(ctx, ip, _q(zone, "SOA", ednsflags=0x40))
    if not rf.ok:
        out["edns_flag"] = "timeout" if rf.error == "timeout" else rf.error
    else:
        rc = _rcode(rf.msg)
        out["edns_flag"] = "ok" if rc == "NOERROR" and not rf.msg.ednsflags & 0x40 else \
            (f"{rc}" + (", flag echoed" if rf.msg.ednsflags & 0x40 else ""))
    # DO bit: RRSIGs when signed.
    rd = await _send(ctx, ip, _q(zone, "SOA", do=True))
    if rd.ok:
        out["do"] = "ok" if _rcode(rd.msg) == "NOERROR" else _rcode(rd.msg)
        out["rrsig"] = any(x.rdtype == dns.rdatatype.RRSIG for x in rd.msg.answer)
    else:
        out["do"] = "timeout" if rd.error == "timeout" else rd.error

    # Unknown record type (a private-use type): NOERROR with no data.
    ru = await _send(ctx, ip, _q(zone, "TYPE65280"))
    out["unknown_type"] = (_rcode(ru.msg) if ru.ok else ("timeout" if ru.error == "timeout" else ru.error))

    # A name that does not exist: NXDOMAIN with the SOA (RFC 2308), or a
    # compact denial (NOERROR + NSEC), or a wildcard answer.
    nx = f"dc-nx-{secrets.token_hex(5)}.{zone}"
    rx = await _send(ctx, ip, _q(nx, "A", do=True))
    if rx.ok:
        auth_soa = any(x.rdtype == dns.rdatatype.SOA for x in rx.msg.authority)
        out["nxdomain"] = {"rcode": _rcode(rx.msg), "soa": auth_soa, "answer": bool(rx.msg.answer),
                           "aa": bool(rx.msg.flags & dns.flags.AA)}
    else:
        out["nxdomain"] = {"rcode": "timeout" if rx.error == "timeout" else rx.error}

    # Case preservation (resolvers using 0x20 randomization compare it).
    mixed = "".join(ch.upper() if i % 2 else ch.lower() for i, ch in enumerate(zone))
    rcase = await _send(ctx, ip, _q(mixed, "SOA"))
    if rcase.ok and rcase.msg.question:
        out["case_preserved"] = rcase.msg.question[0].name.to_text().rstrip(".") == mixed
    # Advertised buffer honoured: ask for DNSKEY with DO and a 512-byte buffer.
    rb = await _send(ctx, ip, _q(zone, "DNSKEY", do=True, payload=512), follow_tc=False)
    if rb.ok:
        out["buffer_honoured"] = rb.size <= 512 or bool(rb.msg.flags & dns.flags.TC)
        out["dnskey_udp_size"] = rb.size
    rbig = await _send(ctx, ip, _q(zone, "DNSKEY", do=True, payload=1232), follow_tc=False)
    if rbig.ok:
        out["dnskey_truncated_1232"] = bool(rbig.msg.flags & dns.flags.TC)
        out["dnskey_size"] = rbig.size
        if rbig.size > 1232:
            out["buffer_honoured"] = False

    # ANY (RFC 8482 allows a minimal answer).
    ra = await _send(ctx, ip, _q(zone, "ANY", payload=4096), follow_tc=False)
    if ra.ok:
        out["any"] = {"rcode": _rcode(ra.msg), "size": ra.size, "rrsets": len(ra.msg.answer),
                      "truncated": bool(ra.msg.flags & dns.flags.TC)}

    # Open recursion.
    rr = await ctx.dns.send(ip, _rd_query(RECURSION_PROBE), timeout=PROBE_TIMEOUT)
    out["recursion"] = bool(rr.ok and rr.msg.flags & dns.flags.RA and rr.msg.answer
                            and not rr.msg.flags & dns.flags.AA)
    out["ra_flag"] = bool(rr.ok and rr.msg.flags & dns.flags.RA)

    # Identity disclosure (CHAOS class) and NSID.
    for qname in ("version.bind", "hostname.bind", "id.server"):
        rc_ = await ctx.dns.send(ip, _q(qname, "TXT", rdclass="CH"), timeout=PROBE_TIMEOUT)
        if rc_.ok and _rcode(rc_.msg) == "NOERROR":
            txt = [rr_text("TXT", r_) for x in rc_.msg.answer if x.rdtype == dns.rdatatype.TXT for r_ in x]
            if txt and txt[0].strip():
                out[qname.replace(".", "_")] = txt[0][:120]
    rnsid = await ctx.dns.send(ip, _q(zone, "SOA", options=[dns.edns.GenericOption(3, b"")]),
                               timeout=PROBE_TIMEOUT)
    if rnsid.ok:
        nsid = next((o for o in rnsid.msg.options if o.otype == 3), None)
        if nsid is not None:
            data = getattr(nsid, "data", None) or getattr(nsid, "nsid", b"") or b""
            out["nsid"] = data.decode("ascii", "replace") if data.isascii() else data.hex()
    # DNS cookies (RFC 7873): a client cookie gets a server cookie back.
    rck = await ctx.dns.send(ip, _q(zone, "SOA", options=[dns.edns.GenericOption(10, secrets.token_bytes(8))]),
                             timeout=PROBE_TIMEOUT)
    if rck.ok:
        ck = next((o for o in rck.msg.options if o.otype == 10), None)
        if ck is None:
            out["cookies"] = False
        elif getattr(ck, "server", None) is not None:
            out["cookies"] = bool(ck.server)
        else:
            out["cookies"] = len(getattr(ck, "data", b"") or b"") > 8
    return out


def _rd_query(name: str):
    import dns.flags
    import dns.message

    q = dns.message.make_query(name, "A", use_edns=0, payload=1232)
    q.flags |= dns.flags.RD
    return q


async def axfr(ctx: Ctx, zone: str, ip: str) -> list[tuple[str, str, str]] | None:
    """Attempt a zone transfer; the zone's records when it is allowed."""
    import dns.query
    import dns.rdatatype
    import dns.zone

    def do() -> list[tuple[str, str, str]] | None:
        recs: list[tuple[str, str, str]] = []
        try:
            for msg in dns.query.xfr(ip, zone, timeout=6, lifetime=25, port=ctx.settings.dns_port,
                                     relativize=False):
                for rrset in msg.answer:
                    for rr in rrset:
                        recs.append((norm_name(rrset.name.to_text()), dns.rdatatype.to_text(rrset.rdtype),
                                     rr.to_text()))
                        if len(recs) >= MAX_AXFR_RECORDS:
                            return recs
        except Exception:  # noqa: BLE001 - refused, reset, timeout, malformed: not allowed
            return recs if len(recs) > 1 else None
        return recs

    recs = await asyncio.to_thread(do)
    # A real transfer carries records beyond the SOA.
    if recs and any(t != "SOA" for _, t, _ in recs):
        return recs
    return None


def _group(rows: list[dict], pred) -> list[str]:
    return [f"{r['host']} ({r['ip']})" for r in rows if pred(r)]


async def run(ctx: Ctx) -> CheckResult:
    c = ctx.check("servers")
    zone = ctx.facts["zone"]
    if not ctx.active:
        c.info("direct_skipped", f"Direct server tests skipped ({ctx.direct_unavailable_reason()}): reachability, "
               "authority, TCP, EDNS, recursion, zone transfer and version disclosure not tested")
        c.confidence = "low"
        return c
    hosts = sorted(set(ctx.facts.get("child_ns") or []) | set(ctx.facts.get("parent_ns") or []))
    ns_ips = ctx.facts.get("ns_ips") or {}
    targets = [(h, ip) for h in hosts for ip in ns_ips.get(h) or [] if ctx.ipv6 or ":" not in ip]
    if not targets:
        c.error("no_targets", "No nameserver address to test")
        return c
    if not ctx.ipv6:
        c.info("ipv6_skipped", "IPv6 addresses not tested: this host has no IPv6 connectivity")
    results = await asyncio.gather(*(probe(ctx, zone, h, ip) for h, ip in targets))
    ctx.facts["probes"] = results
    c.data["servers"] = results
    live = [r for r in results if r["responding"]]
    if not live and not any(r.get("tcp_only") for r in results):
        c.fail("unreachable_all", f"No nameserver address answered queries for {zone}",
               "If other domains' servers answer from this host, the zone is unreachable.")
        return c

    for r in results:
        if not r["responding"]:
            if r.get("tcp_only"):
                c.fail("udp_unreachable", f"{r['host']} ({r['ip']}) answers over TCP but not UDP")
            else:
                c.fail("unreachable", f"{r['host']} ({r['ip']}) did not answer ({r['error']})")
    lame = [r for r in live if r.get("rcode") != "NOERROR" or not r.get("aa") or not r.get("soa")]
    for r in lame:
        why = f"rcode {r.get('rcode')}" + ("" if r.get("aa") else ", not authoritative")
        c.fail("lame", f"{r['host']} ({r['ip']}) is not authoritative for {zone} ({why}): lame delegation")
    good = [r for r in live if r not in lame]
    ctx.facts["good_probes"] = good

    bad = _group(good, lambda r: r.get("tcp") is False)
    if bad:
        c.fail("no_tcp", f"No answer over TCP from: {', '.join(bad)}",
               "RFC 7766 requires DNS over TCP; large answers (DNSSEC) and truncated UDP answers fail.")
    bad = _group(good, lambda r: r.get("plain") is False)
    if bad:
        c.fail("no_plain_dns", f"No answer to plain DNS queries (without EDNS) from: {', '.join(bad)}")
    bad = _group(good, lambda r: r.get("edns0") not in (None, "ok"))
    if bad:
        c.warn("edns0", f"EDNS0 not supported properly by: {', '.join(bad)}",
               "Answers to EDNS queries lack an OPT record or carry the wrong version; DNSSEC and large "
               "answers depend on EDNS.")
    for key, label, why in (
        ("edns1", "EDNS version 1 queries", "should get BADVERS with an EDNS0 OPT (RFC 6891)"),
        ("edns_opt", "queries with an unknown EDNS option", "should be answered, ignoring the option"),
        ("edns_flag", "queries with an unknown EDNS flag", "should be answered, ignoring the flag"),
        ("do", "queries with the DNSSEC OK bit", "should be answered normally"),
    ):
        drop = _group(good, lambda r, k=key: r.get(k) == "timeout")
        wrong = _group(good, lambda r, k=key: r.get(k) not in (None, "ok", "timeout"))
        if drop:
            c.fail(f"{key}_dropped", f"{label.capitalize()} get no answer from: {', '.join(drop)}",
                   f"These {why}. Resolvers no longer work around servers that drop them (DNS Flag Day 2019); "
                   "the server will appear down to some of them.")
        if wrong:
            c.warn(f"{key}_wrong", f"Non-compliant answer to {label} from: {', '.join(wrong)}",
                   f"These {why}; " + "; ".join(f"{r['host']}: {r.get(key)}" for r in good
                                                 if r.get(key) not in (None, 'ok', 'timeout'))[:300])
    bad = [r for r in good if r.get("unknown_type") not in (None, "NOERROR")]
    if bad:
        c.warn("unknown_type", f"Queries for an unknown record type are not answered NOERROR by: "
               f"{', '.join(r['host'] + ' (' + str(r['unknown_type']) + ')' for r in bad)}",
               "RFC 3597: servers must answer for types they don't know; new record types break otherwise.")
    for r in good:
        nx = r.get("nxdomain") or {}
        rc = nx.get("rcode")
        if rc in ("timeout", "SERVFAIL", "REFUSED") or (rc and rc not in ("NXDOMAIN", "NOERROR")):
            c.warn("nxdomain_broken", f"{r['host']} ({r['ip']}) answers {rc} for a name that does not exist "
                   "(expected NXDOMAIN)", "Lookups of absent names time out or fail instead of being cached as "
                   "absent; optional records (mail policies, verification names) become slow to look up.")
        elif rc == "NXDOMAIN" and not nx.get("soa"):
            c.warn("nxdomain_no_soa", f"{r['host']} ({r['ip']}) gives NXDOMAIN without an SOA record",
                   "RFC 2308: the SOA tells resolvers how long to cache the negative answer.")
    bad = _group(good, lambda r: r.get("case_preserved") is False)
    if bad:
        c.warn("case_not_preserved", f"Query name case is not preserved by: {', '.join(bad)}",
               "Resolvers using 0x20 case randomization against spoofing discard these answers.")
    bad = _group(good, lambda r: r.get("buffer_honoured") is False)
    if bad:
        c.warn("buffer_ignored", f"The advertised EDNS buffer size is ignored by: {', '.join(bad)}",
               "Answers larger than the requester's buffer get fragmented or dropped.")
    big = [r for r in good if r.get("dnskey_truncated_1232")]
    if big:
        c.info("dnskey_large", f"The DNSKEY answer ({max(r.get('dnskey_size') or 0 for r in big)} bytes with "
               "signatures) does not fit in 1232 bytes and needs TCP",
               "Fine when TCP works; smaller keys (ECDSA P-256) avoid it.")
    full_any = [r for r in good if (r.get("any") or {}).get("rrsets", 0) > 2
                and not (r.get("any") or {}).get("truncated") and (r.get("any") or {}).get("size", 0) > 1232]
    if full_any:
        c.info("any_full", f"ANY queries over UDP get a full answer of up to "
               f"{max(r['any']['size'] for r in full_any)} bytes",
               "RFC 8482 allows a minimal answer; large ANY answers over UDP are used for amplification attacks.")

    rec = _group(good, lambda r: r.get("recursion"))
    if rec:
        c.fail("open_recursion", f"Open recursive resolver: {', '.join(rec)}",
               "Authoritative servers should not recurse for anyone; open resolvers are used for amplification "
               "attacks and are exposed to cache poisoning.")
    ver = [r for r in good if r.get("version_bind")]
    import re as _re

    software = r"bind|knot|powerdns|pdns|nsd|unbound|microsoft|windows|dnsmasq|yadifa|simple dns|bluecat|infoblox"
    # A software name, or a BIND-style x.y.z version (not a date-like build tag).
    leaks = [r for r in ver if _re.search(software, r["version_bind"], _re.IGNORECASE)
             or _re.match(r"^\d{1,2}\.\d+\.\d+", r["version_bind"])]
    opaque = [r for r in ver if r not in leaks]
    if opaque:
        c.info("version_answered", "version.bind answered with an opaque string (no software identified): "
               + "; ".join(f"{r['host']}: {r['version_bind']}" for r in opaque[:3]))
    if leaks:
        c.warn("version_disclosed", "Nameserver software version disclosed (version.bind): " + "; ".join(
            f"{r['host']}: {r['version_bind']}" for r in leaks[:4]),
               "Lets attackers match the server against known vulnerabilities; hide it in the server config.")
    ids = [r for r in good if r.get("hostname_bind") or r.get("id_server")]
    if ids:
        c.info("identity_disclosed", "Server identity answered (hostname.bind / id.server): " + "; ".join(
            f"{r['host']}: {r.get('hostname_bind') or r.get('id_server')}" for r in ids[:4]),
               "Useful for operators of anycast fleets; it reveals internal host naming.")
    no_ck = [r for r in good if r.get("cookies") is False]
    if no_ck and len(no_ck) == len(good):
        c.info("no_cookies", "No nameserver supports DNS cookies (RFC 7873)",
               "Cookies help resolvers detect spoofed answers and let servers rate-limit forged sources.")

    # Zone transfer, once per server address.
    transfers = await asyncio.gather(*(axfr(ctx, zone, r["ip"]) for r in good))
    open_ = [(r, t) for r, t in zip(good, transfers) if t]
    for r, t in open_:
        c.fail("zone_transfer", f"{r['host']} ({r['ip']}) allows zone transfer (AXFR) of {zone} to anyone "
               f"({len(t)} records)", "The whole zone, including internal host names, can be downloaded.")
    if open_:
        ctx.facts["axfr_records"] = open_[0][1]
    c.data["axfr_open"] = [f"{r['host']} ({r['ip']})" for r, _ in open_]
    lat = sorted(r.get("latency_ms") or 0 for r in good)
    if lat:
        c.data["median_latency_ms"] = lat[len(lat) // 2]
    if not c.problems():
        c.ok("valid", f"{len(good)} server addresses answer authoritatively over UDP"
             + (" and TCP" if ctx.tcp else "") + " and handle EDNS correctly")
    return c
