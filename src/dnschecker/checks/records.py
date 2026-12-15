"""Records at the zone apex and other names that matter: address records,
CNAME misuse, wildcards, TXT inventory, deprecated types, TTLs."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import secrets

from ..context import Ctx
from ..dns import is_ip
from ..domains import org_domain
from ..models import CheckResult

# TXT prefixes that reveal a third-party service (domain-ownership proofs).
VERIFICATION = [
    (r"^google-site-verification=", "Google"), (r"^MS=ms\d+", "Microsoft 365"),
    (r"^facebook-domain-verification=", "Facebook"), (r"^apple-domain-verification=", "Apple"),
    (r"^atlassian-domain-verification=", "Atlassian"), (r"^docusign=", "DocuSign"),
    (r"^adobe-idp-site-verification=", "Adobe"), (r"^adobe-sign-verification=", "Adobe Sign"),
    (r"^globalsign-domain-verification=", "GlobalSign"), (r"^stripe-verification=", "Stripe"),
    (r"^zoom-domain-verification", "Zoom"), (r"^slack-domain-verification=", "Slack"),
    (r"^amazonses:", "Amazon SES"), (r"^_?amazon", "Amazon"), (r"^dropbox-domain-verification=", "Dropbox"),
    (r"^cisco-ci-domain-verification=", "Cisco"), (r"^webexdomainverification", "Webex"),
    (r"^hubspot-developer-verification=", "HubSpot"), (r"^mailru-verification", "Mail.ru"),
    (r"^yandex-verification", "Yandex"), (r"^miro-verification=", "Miro"),
    (r"^onetrust-domain-verification=", "OneTrust"), (r"^knowbe4-site-verification=", "KnowBe4"),
    (r"^citrix-verification-code=", "Citrix"), (r"^teamviewer-sso-verification=", "TeamViewer"),
    (r"^openai-domain-verification=", "OpenAI"), (r"^anthropic-domain-verification", "Anthropic"),
    (r"^canva-site-verification=", "Canva"), (r"^notion-domain-verification", "Notion"),
    (r"^wiz-domain-verification", "Wiz"), (r"^duo_sso_verification", "Duo"),
    (r"^okta-verification", "Okta"), (r"^pardot", "Pardot"), (r"^status-page-domain-verification", "Statuspage"),
    (r"^ahrefs-site-verification", "Ahrefs"), (r"^brave-ledger-verification", "Brave"),
    (r"^_globalsign-domain-verification", "GlobalSign"), (r"^sophos-domain-verification", "Sophos"),
    (r"^v=verifydomain", "domain verification (generic)"),
]


def sinkhole(ip: str) -> bool:
    """0.0.0.0, :: and the IPv6 discard prefix (RFC 6666): deliberate black-holing."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_unspecified or (a.version == 6 and a in ipaddress.ip_network("100::/64"))


def bad_address(ip: str) -> str:
    """Why an address doesn't belong in public DNS ("" if it does)."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "is not an address"
    if a.is_loopback:
        return "is a loopback address"
    if a.is_unspecified:
        return "is the unspecified address"
    if a.is_link_local:
        return "is link-local"
    if a.is_multicast:
        return "is multicast"
    if a.is_private or a.is_reserved or not a.is_global:
        return "is a private or reserved address"
    return ""


async def wildcard_probe(ctx: Ctx, zone: str) -> dict:
    """What a random name in the zone resolves to, per type."""
    name = f"dc-wc-{secrets.token_hex(5)}.{zone}"
    types = ("A", "AAAA", "CNAME", "TXT", "MX")
    answers = await asyncio.gather(*(ctx.dns.query(name, t) for t in types))
    out = {}
    for t, a in zip(types, answers):
        if a.cname and t != "CNAME":
            out["CNAME"] = a.cname
        if a.ok:
            out[t] = sorted(a.records)
    return out


async def authoritative_ttls(ctx: Ctx, wanted: list[tuple[str, str]]) -> dict[tuple[str, str], int]:
    """{(name, type): TTL} from the zone's own nameservers (the first that answers with authority)."""
    import dns.flags
    import dns.rcode
    import dns.rdatatype

    ips = [ip for addrs in (ctx.facts.get("ns_ips") or {}).values() for ip in addrs if ":" not in ip][:3]
    out: dict[tuple[str, str], int] = {}

    async def one(name: str, rdtype: str) -> None:
        for ip in ips:
            rep = await ctx.dns.ask(ip, name, rdtype)
            msg = rep.msg
            if msg is None or msg.rcode() != dns.rcode.NOERROR or not msg.flags & dns.flags.AA:
                continue
            for rrset in msg.answer:
                if rrset.rdtype == dns.rdatatype.from_text(rdtype) and rrset.name.to_text(True).lower() == name.lower():
                    out[(name, rdtype)] = int(rrset.ttl)
                    return
            return  # authoritative, but no such records here
    await asyncio.gather(*(one(n, t) for n, t in wanted))
    return out


async def run(ctx: Ctx) -> CheckResult:
    c = ctx.check("records")
    zone = ctx.facts["zone"]
    d = ctx.domain
    types = ("A", "AAAA", "MX", "TXT", "CAA", "HTTPS", "SVCB", "SPF", "HINFO", "DNAME", "LOC", "RP")
    answers = dict(zip(types, await asyncio.gather(*(ctx.dns.query(d, t) for t in types))))
    inventory = {t: a.records for t, a in answers.items() if a.ok}
    c.data["apex"] = inventory
    c.data["ttls"] = {t: a.ttl for t, a in answers.items() if a.ok}

    cname = next((a.cname for a in answers.values() if a.cname), "")
    if cname:
        if d == org_domain(d) or d == zone:
            c.fail("apex_cname", f"{d} is a CNAME (to {cname}); a zone apex cannot be an alias, since its SOA "
                   "and NS records must live there", "Resolvers return the CNAME or the apex records "
                   "unpredictably; mail and DNSSEC break.")
        else:
            c.info("alias", f"{d} is an alias (CNAME to {cname})")
        c.data["cname"] = cname

    # Address records.
    ips = inventory.get("A", []) + inventory.get("AAAA", [])
    if not ips:
        c.info("no_address", f"{d} has no A or AAAA record (no website at the bare domain)")
    elif not inventory.get("AAAA"):
        c.info("no_ipv6", f"{d} has no AAAA record; it is not reachable over IPv6")
    for ip in ips:
        why = bad_address(ip)
        if why:
            c.warn("apex_private_ip", f"{d} resolves to {ip}, which {why}",
                   "Public DNS should not hand out non-routable addresses: it exposes internal addressing "
                   "and sends visitors' traffic to their own network.")
    www = await ctx.dns.query(f"www.{d}", "A")
    www6 = await ctx.dns.query(f"www.{d}", "AAAA")
    c.data["www"] = {"cname": www.cname, "a": www.records, "aaaa": www6.records}
    if www.nxdomain:
        c.info("no_www", f"www.{d} does not exist")
    for ip in www.records + www6.records:
        why = bad_address(ip)
        if why:
            c.warn("www_private_ip", f"www.{d} resolves to {ip}, which {why}")
    lh = await ctx.dns.query(f"localhost.{d}", "A")
    if lh.ok and any(ipaddress.ip_address(x).is_loopback for x in lh.records if is_ip(x)):
        c.warn("localhost", f"localhost.{d} resolves to {lh.records[0]}",
               "A 'localhost' entry in a public zone enables same-site scripting attacks against users of "
               "shared machines; remove it.")

    # Wildcards.
    wc = await wildcard_probe(ctx, zone)
    ctx.facts["wildcard"] = wc
    c.data["wildcard"] = wc
    if wc:
        what = ", ".join(f"{t} {' '.join(v) if isinstance(v, list) else v}"[:80] for t, v in wc.items())
        c.info("wildcard", f"{zone} has a wildcard: names that don't exist still get records ({what})",
               "Mistyped names resolve instead of failing, and certificates or services for the wildcard target "
               "answer for them.")

    # TXT records.
    txt = inventory.get("TXT", [])
    services = []
    for t in txt:
        for pat, svc in VERIFICATION:
            if re.search(pat, t, re.IGNORECASE):
                services.append(svc)
                break
    c.data["txt_services"] = sorted(set(services))
    if services:
        c.info("verification_txt", f"{len(services)} domain-verification TXT record(s) reveal services in use: "
               f"{', '.join(sorted(set(services)))}",
               "Verification records can usually be removed once ownership is confirmed; stale ones list "
               "past vendors to anyone who looks.")
    size = sum(len(t) + 12 for t in txt)
    if size > 1232:
        c.info("txt_large", f"The TXT records at {d} total about {size} bytes ({len(txt)} records); the answer "
               "needs TCP", "Large TXT sets slow every TXT lookup (including SPF); remove stale ones.")

    # Deprecated or revealing types.
    if inventory.get("SPF"):
        c.warn("spf_rrtype", f"{d} publishes the SPF record type (99), deprecated by RFC 7208; only TXT is used")
    if inventory.get("HINFO") and not any("RFC8482" in h.upper() for h in inventory["HINFO"]):
        c.info("hinfo", f"{d} publishes HINFO ({inventory['HINFO'][0]}), which reveals host details")
    if inventory.get("RP"):
        c.info("rp", f"{d} publishes an RP record naming a responsible person ({inventory['RP'][0]})")
    if inventory.get("HTTPS") or inventory.get("SVCB"):
        c.info("https_rr", f"{d} publishes HTTPS/SVCB records (RFC 9460)")

    # TTLs. A resolver gives the time left in its cache, not the zone's TTL: when the domain's own
    # nameservers may be asked, their authoritative answers decide.
    ns_ttl = ctx.facts.get("ns_ttl")
    c.data["ttl_source"] = "resolver"
    if ctx.active:
        auth = await authoritative_ttls(ctx, [(zone, "NS")] + [(d, t) for t in ("A", "AAAA", "MX") if t in c.data["ttls"]])
        if auth:
            c.data["ttl_source"] = "authoritative"
            ns_ttl = auth.pop((zone, "NS"), ns_ttl)
            c.data["ttls"].update({t: ttl for (_, t), ttl in auth.items()})
    if ns_ttl is not None and ns_ttl < 3600:
        c.info("ns_ttl_short", f"NS TTL is {ns_ttl}s; under an hour makes resolution depend on the nameservers "
               "being reachable more often")
    for t in ("A", "AAAA", "MX"):
        ttl = c.data["ttls"].get(t)
        if ttl is not None and ttl < 60:
            c.info(f"{t.lower()}_ttl_short", f"{d} {t} TTL is {ttl}s; very short TTLs increase load and "
                   "dependence on the nameservers")
        elif ttl is not None and ttl > 86400 * 2:
            c.info(f"{t.lower()}_ttl_long", f"{d} {t} TTL is {ttl}s; changes take days to reach everyone")
    if not c.problems():
        c.ok("valid", f"Apex records are well-formed ({', '.join(sorted(inventory)) or 'none'})")
    return c
