"""The zone's SOA record: primary server name, contact mailbox, timers."""

from __future__ import annotations

import re

from ..context import Ctx
from ..dns import is_public_ip
from ..domains import is_hostname
from ..models import CheckResult

INTERNAL_SUFFIXES = (".local", ".localdomain", ".internal", ".intranet", ".lan", ".corp", ".home", ".private",
                     ".localhost", ".home.arpa", ".invalid", ".test")


def parse_soa(text: str) -> dict | None:
    parts = text.split()
    if len(parts) != 7:
        return None
    try:
        return {"mname": parts[0], "rname": parts[1], "serial": int(parts[2]), "refresh": int(parts[3]),
                "retry": int(parts[4]), "expire": int(parts[5]), "minimum": int(parts[6])}
    except ValueError:
        return None


def rname_to_email(rname: str) -> str:
    """hostmaster.example.com -> hostmaster@example.com (an escaped dot stays in the local part)."""
    m = re.match(r"^((?:[^.\\]|\\.)+)\.(.+)$", rname)
    if not m:
        return rname
    return m.group(1).replace("\\.", ".") + "@" + m.group(2)


async def internal_name(ctx: Ctx, host: str) -> str:
    """Why a host name looks internal or non-public ("" if it doesn't)."""
    if "." not in host:
        return "is a single-label name"
    if host.endswith(INTERNAL_SUFFIXES):
        return f"uses the private-use suffix .{host.rsplit('.', 1)[1]}"
    ips, answers = await ctx.dns.addresses(host)
    if all(a.nxdomain for a in answers):
        return "does not exist in public DNS"
    if ips and not any(is_public_ip(i) for i in ips):
        return f"resolves only to private addresses ({', '.join(ips[:3])})"
    return ""


def timer_findings(c: CheckResult, soa: dict) -> None:
    if not re.fullmatch(r"(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{2}", str(soa["serial"])):
        c.info("serial_format", f"SOA serial {soa['serial']} is not in the YYYYMMDDnn format (a convention)")
    if not 1200 <= soa["refresh"] <= 86400:
        c.info("refresh", f"SOA refresh {soa['refresh']}s is outside the usual 1200-86400s")
    if soa["retry"] >= soa["refresh"]:
        c.warn("retry", f"SOA retry {soa['retry']}s is not less than refresh {soa['refresh']}s")
    elif not 120 <= soa["retry"] <= 7200:
        c.info("retry", f"SOA retry {soa['retry']}s is outside the usual 120-7200s")
    if soa["expire"] < 604800:
        c.warn("expire", f"SOA expire {soa['expire']}s is under a week; secondaries drop the zone quickly if the "
               "primary is unreachable")
    elif soa["expire"] > 2419200 * 2:
        c.info("expire", f"SOA expire {soa['expire']}s is over 8 weeks; secondaries keep serving stale data for long")
    if soa["expire"] < soa["refresh"] + soa["retry"]:
        c.warn("expire_short", "SOA expire is shorter than refresh plus retry; secondaries can expire the zone "
               "before they even retry")
    if soa["minimum"] > 86400:
        c.warn("minimum", f"SOA negative-caching TTL {soa['minimum']}s is over a day; new records stay invisible "
               "to resolvers that cached their absence")
    elif soa["minimum"] < 300:
        c.info("minimum", f"SOA negative-caching TTL {soa['minimum']}s is under 5 minutes; absent names are "
               "looked up again often")


async def run(ctx: Ctx) -> CheckResult:
    c = ctx.check("soa")
    zone = ctx.facts["zone"]
    ans = await ctx.dns.query(zone, "SOA")
    if ans.failed:
        c.error("lookup_failed", f"SOA lookup for {zone} failed: {ans.describe_failure()}")
        return c
    if not ans.ok:
        c.fail("missing", f"No SOA record for {zone}")
        return c
    if len(ans.records) > 1:
        c.fail("multiple", f"{zone} has {len(ans.records)} SOA records; a zone has exactly one")
    soa = parse_soa(ans.records[0])
    if not soa:
        c.fail("malformed", f"SOA record could not be parsed: {ans.records[0]}")
        return c
    c.data.update(soa, record=ans.records[0], ttl=ans.ttl, contact=rname_to_email(soa["rname"]))

    mname = soa["mname"]
    if not is_hostname(mname):
        c.warn("mname_syntax", f"SOA primary name {mname!r} is not a valid host name")
    else:
        why = await internal_name(ctx, mname)
        c.data["mname_internal"] = bool(why)
        if why:
            c.info("mname_internal", f"The SOA names an internal primary nameserver, {mname}, which {why}",
                   "Harmless for resolution (a hidden primary is common), but it exposes internal host naming.")
        elif mname not in (ctx.facts.get("child_ns") or []):
            c.info("hidden_primary", f"Primary nameserver {mname} (SOA MNAME) is not among the NS records "
                   "(a hidden primary)", "Common and harmless when deliberate; DNS UPDATE and NOTIFY go to it.")

    rname = soa["rname"]
    email = rname_to_email(rname)
    if "@" in rname:
        c.warn("rname_at", f"SOA contact {rname!r} contains '@'; the first dot stands for '@' in this field")
    elif not re.match(r"^[^@\s]+@[a-z0-9.-]+\.[a-z0-9-]+$", email, re.IGNORECASE):
        c.warn("rname_syntax", f"SOA contact {rname!r} is not a valid mailbox")
    else:
        mdom = email.split("@", 1)[1]
        mx, a = await ctx.dns.query(mdom, "MX"), await ctx.dns.query(mdom, "A")
        null_mx = mx.ok and all(r.endswith(" .") for r in mx.records)
        if null_mx or (not mx.ok and not a.ok and not mx.failed and not a.failed):
            c.warn("rname_undeliverable", f"The SOA contact address {email} cannot receive mail "
                   f"({'null MX' if null_mx else 'its domain has no MX or address record'})")
        c.data["contact_domain_mx"] = mx.ok
    timer_findings(c, soa)
    if ans.ttl is not None and ans.ttl < soa["minimum"]:
        c.data["negative_ttl"] = ans.ttl
    if not c.problems():
        c.ok("valid", f"SOA is well-formed (primary {mname}, contact {email})")
    return c
