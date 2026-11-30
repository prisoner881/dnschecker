"""Mail-related DNS: MX hosts as DNS objects (existence, aliases, addresses,
reverse DNS, registration of their domains), and the presence and basic
soundness of SPF and DMARC. Full email-security analysis (SPF lookup
limits, DKIM, MTA-STS policies, SMTP) is a separate tool's job."""

from __future__ import annotations

import asyncio
import re

from ..context import Ctx
from ..dns import is_ip
from ..domains import in_domain, is_hostname, org_domain
from ..lookups import RESERVED_TLDS, registration_state
from ..models import CheckResult
from .records import bad_address


async def run(ctx: Ctx) -> CheckResult:
    c = ctx.check("mail")
    d = ctx.domain
    mx, txt, dmarc = await asyncio.gather(ctx.dns.query(d, "MX"), ctx.dns.query(d, "TXT"),
                                          ctx.dns.query(f"_dmarc.{d}", "TXT"))
    if mx.failed:
        c.error("mx_lookup", f"MX lookup failed: {mx.describe_failure()}")
    recs = sorted(mx.records, key=lambda r: int(r.split()[0]) if r.split()[0].isdigit() else 0)
    c.data["mx"] = recs
    hosts = [r.split()[1] for r in recs if len(r.split()) == 2]
    null_mx = hosts == ["."]
    sends = False
    spf = [t for t in txt.records if t.lower().startswith("v=spf1")]
    c.data["spf"] = spf
    if spf:
        sends = not re.match(r"^v=spf1\s+-all\s*$", spf[0].strip(), re.IGNORECASE)

    if null_mx:
        c.ok("null_mx", f"{d} publishes a null MX (RFC 7505): it accepts no mail")
    elif "." in hosts:
        c.fail("null_mx_mixed", "A null MX (\".\") is mixed with other MX records; RFC 7505 forbids that")
    elif not hosts and not mx.failed:
        c.info("no_mx", f"{d} has no MX record" + (" (mail falls back to its address record)"
                                                   if (await ctx.dns.query(d, "A")).ok else ""))

    real = [h for h in hosts if h != "."]
    resolved = await asyncio.gather(*(ctx.dns.addresses(h) for h in real))
    c.data["mx_ips"] = {}
    for h, (ips, answers) in zip(real, resolved):
        c.data["mx_ips"][h] = ips
        if h.rsplit(".", 1)[-1] in RESERVED_TLDS:
            c.warn("mx_reserved", f"MX {h} is a special-use name that never resolves (often a leftover "
                   "domain-verification record)", "Senders try it and fail before moving on to the next MX; "
                   "remove it once verification is done.")
            continue
        if is_ip(h):
            c.fail("mx_ip_literal", f"MX {h} is an IP address; MX records must name a host")
            continue
        if not is_hostname(h):
            c.fail("mx_bad_name", f"MX host {h!r} is not a valid host name")
        if any(a.cname for a in answers):
            c.warn("mx_cname", f"MX host {h} is an alias (CNAME); RFC 2181 and RFC 5321 require the canonical name")
        if not ips:
            if any(a.failed for a in answers):
                c.error("mx_lookup_failed", f"MX host {h} could not be resolved (lookup failed)")
            else:
                c.fail("mx_no_address", f"MX host {h} has no address record: mail to {d} cannot be delivered "
                       "there")
        for ip in ips:
            why = bad_address(ip)
            if why:
                c.fail("mx_private_ip", f"MX host {h} resolves to {ip}, which {why}")
    ptrs = await asyncio.gather(*(ctx.dns.ptr(ip) for ips, _ in resolved for ip in ips if not bad_address(ip)))
    no_ptr = [a.name for a in ptrs if not a.ok and not a.failed]
    if no_ptr:
        c.info("mx_no_ptr", f"{len(no_ptr)} MX address(es) have no reverse DNS (PTR)",
               "Matters mostly for servers that also send mail; receivers distrust senders without PTR.")
    outside = sorted({org_domain(h) for h in real if not in_domain(h, ctx.facts.get("zone", d))
                      and h.rsplit(".", 1)[-1] not in RESERVED_TLDS})
    states = await asyncio.gather(*(registration_state(ctx.run, o, owner=d) for o in outside))
    for o, (state, how) in zip(outside, states):
        if state in ("unregistered", "probably_unregistered"):
            c.fail("mx_domain_unregistered", f"MX host domain {o} is not registered",
                   f"{how}. Whoever registers it receives {d}'s mail.")

    # SPF and DMARC basics.
    if len(spf) > 1:
        c.fail("spf_multiple", f"{d} has {len(spf)} SPF records; receivers treat that as an error (permerror)")
    elif not spf:
        if real:
            c.warn("spf_missing", f"{d} receives mail but publishes no SPF record")
        else:
            c.warn("spf_missing", f"{d} has no SPF record; a domain that sends no mail should publish "
                   "\"v=spf1 -all\" so it cannot be spoofed")
    else:
        rec = spf[0].strip()
        if re.search(r"(^|\s)\+?all(\s|$)", rec) and not re.search(r"[-~?]all", rec):
            c.fail("spf_pass_all", "SPF ends in +all: every server on the internet may send as the domain")
        elif re.search(r"\?all", rec) or not re.search(r"all(\s|$)", rec) and "redirect=" not in rec:
            c.warn("spf_neutral", "SPF does not end in -all or ~all: it says nothing about other senders")
    dm = [t for t in dmarc.records if t.lower().startswith("v=dmarc1")]
    c.data["dmarc"] = dm
    if dmarc.failed:
        c.error("dmarc_lookup", f"DMARC lookup failed: {dmarc.describe_failure()}")
    elif not dm:
        c.warn("dmarc_missing", f"{d} publishes no DMARC record", "Without DMARC, receivers have no policy for "
               "mail that fails SPF and DKIM; the domain is easier to spoof.")
    elif len(dm) > 1:
        c.fail("dmarc_multiple", f"{d} has {len(dm)} DMARC records; receivers ignore them all")
    else:
        m = re.search(r"(?:^|;)\s*p\s*=\s*(\w+)", dm[0], re.IGNORECASE)
        pol = m.group(1).lower() if m else ""
        c.data["dmarc_policy"] = pol
        if pol == "none":
            c.warn("dmarc_none", "DMARC policy is p=none (monitoring only): spoofed mail is not rejected")
        elif pol in ("quarantine", "reject"):
            c.ok("dmarc_enforced", f"DMARC policy is p={pol}")
        else:
            c.fail("dmarc_bad_policy", f"DMARC record has no valid p= tag: {dm[0][:80]}")
    sts, tlsrpt = await asyncio.gather(ctx.dns.query(f"_mta-sts.{d}", "TXT"), ctx.dns.query(f"_smtp._tls.{d}", "TXT"))
    c.data["mta_sts"] = [t for t in sts.records if t.lower().startswith("v=stsv1")]
    c.data["tls_rpt"] = [t for t in tlsrpt.records if t.lower().startswith("v=tlsrptv1")]
    c.data["sends_mail"] = sends
    if not c.problems() and real:
        c.ok("valid", f"{len(real)} MX host(s) resolve to public addresses; SPF and DMARC published")
    return c
