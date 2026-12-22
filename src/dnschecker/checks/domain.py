"""Domain existence and registration (RDAP, WHOIS fallback): expiry, holds,
locks, registrar, and the registry's view of nameservers and DNSSEC."""

from __future__ import annotations

import datetime as dt

from .. import rdap
from ..context import Ctx
from ..domains import org_domain
from ..models import CheckResult

BAD_STATUSES = {
    "client hold": "the registrar has suspended the domain (clientHold); it does not resolve",
    "server hold": "the registry has suspended the domain (serverHold); it does not resolve",
    "redemption period": "the domain has expired and is in its redemption period",
    "pending delete": "the domain is pending deletion",
}
LOCKS = {
    "client transfer prohibited": "transfer",
    "client update prohibited": "update",
    "client delete prohibited": "delete",
}
REGISTRY_LOCKS = ("server transfer prohibited", "server update prohibited", "server delete prohibited")


def _norm_status(s: str) -> str:
    """RDAP uses "client transfer prohibited"; EPP/WHOIS "clientTransferProhibited"."""
    import re

    s = s.strip().split(" http")[0].strip()  # WHOIS appends an explanatory URL
    if " " not in s:
        s = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", s)
    return s.lower()


async def exists(ctx: Ctx) -> CheckResult:
    c = ctx.check("domain")
    soa, ns = await ctx.dns.query(ctx.domain, "SOA"), await ctx.dns.query(ctx.domain, "NS")
    if soa.nxdomain and ns.nxdomain:
        c.fail("nxdomain", f"{ctx.domain} does not exist in DNS (NXDOMAIN)")
        ctx.report.exists = False
        return c
    if soa.failed and ns.failed:
        c.error("lookup_failed", f"DNS lookups for {ctx.domain} fail ({soa.rcode}); the domain may be broken "
                "(for example a DNSSEC failure or unreachable nameservers)", soa.error)
        c.confidence = "low"
        ctx.report.exists = None
        return c
    ctx.report.exists = True
    c.ok("exists", f"{ctx.domain} resolves")
    if org_domain(ctx.domain) != ctx.domain:
        c.info("not_registrable", f"{ctx.domain} is not a registrable domain; its organizational domain is "
               f"{org_domain(ctx.domain)}")
    return c


def _parse_date(s: str) -> dt.datetime | None:
    try:
        d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)
    except (ValueError, AttributeError):
        return None


def _registrar(obj: dict) -> str:
    for ent in obj.get("entities") or []:
        if isinstance(ent, dict) and "registrar" in (ent.get("roles") or []):
            return rdap._vcard_fn(ent)
    return ""


async def registration(ctx: Ctx) -> None:
    c = ctx.check("domain")
    if not ctx.settings.rdap and not ctx.settings.whois:
        return
    reg = org_domain(ctx.domain)
    statuses: list[str] = []
    expires = created = None
    source = ""
    rdap_ns: list[str] = []
    delegation_signed = None
    obj, rdap_status = await rdap.fetch_status(ctx.http, f"domain/{reg}") if ctx.settings.rdap else (None, "off")
    if obj:
        source = "rdap"
        statuses = [_norm_status(s) for s in obj.get("status") or []]
        for ev in obj.get("events") or []:
            if ev.get("eventAction") == "expiration":
                expires = _parse_date(ev.get("eventDate", ""))
            elif ev.get("eventAction") == "registration":
                created = _parse_date(ev.get("eventDate", ""))
        rdap_ns = sorted({(n.get("ldhName") or "").lower().rstrip(".") for n in obj.get("nameservers") or []
                          if isinstance(n, dict) and n.get("ldhName")})
        sd = obj.get("secureDNS")
        if isinstance(sd, dict) and "delegationSigned" in sd:
            delegation_signed = bool(sd.get("delegationSigned"))
        registrar = _registrar(obj)
        if registrar:
            c.data["registrar"] = registrar
    elif ctx.settings.whois:
        from ..whois import Whois

        if ctx.run.whois is None:
            ctx.run.whois = Whois(port=ctx.settings.whois_port, proxy=ctx.settings.source_proxy,
                                  fresh_after=ctx.settings.fresh_after)
        info = await ctx.run.whois.lookup(reg)
        if info and info.get("not_found"):
            c.fail("not_registered", f"WHOIS ({info['server']}) reports {reg} as not registered")
            c.data.update(registered_domain=reg, registration_source="whois")
            return
        if info and (info.get("expires") or info.get("statuses")):
            source = f"whois ({info['server']})"
            statuses = [_norm_status(s) for s in info.get("statuses") or []]
            expires = info.get("expires")
    if not source and rdap_status.startswith("error"):
        c.error("registration_lookup", f"Registration data for {reg} could not be retrieved: the RDAP lookup failed "
                f"after a retry ({rdap_status[7:-1]})" + (" and WHOIS gave nothing" if ctx.settings.whois else ""),
                "Expiry, holds and locks were not checked.")
        return
    if not source:
        how = "RDAP or WHOIS" if ctx.settings.whois else "RDAP"
        c.info("rdap_unavailable", f"No registration data for {reg} from {how}",
               "The registry may offer neither, publish no expiry date, or port 43 may be blocked here.")
        return
    c.data.update(registered_domain=reg, registry_status=statuses, registration_source=source,
                  expires=expires.isoformat() if expires else None,
                  created=created.isoformat() if created else None, rdap_nameservers=rdap_ns,
                  delegation_signed=delegation_signed)
    for key, msg in BAD_STATUSES.items():
        if key in statuses:
            c.fail("status_" + key.replace(" ", "_"), f"{reg}: {msg}")
    via = "" if source == "rdap" else f" (from {source})"
    if expires:
        days = (expires - dt.datetime.now(dt.timezone.utc)).days
        c.data["days_to_expiry"] = days
        if days < 0:
            c.fail("expired", f"Registration of {reg} expired {-days} days ago ({expires.date()}){via}")
        elif days < 30:
            c.warn("expiring", f"Registration of {reg} expires in {days} days ({expires.date()}){via}",
                   "An expired domain stops resolving, and once released anyone can register it.")
        else:
            c.ok("expiry", f"Registration of {reg} valid until {expires.date()} ({days} days){via}")
    else:
        c.info("no_expiry", f"Registration data for {reg} ({source}) has no expiry date")
    if created and (dt.datetime.now(dt.timezone.utc) - created).days < 30:
        c.info("recent", f"{reg} was registered recently ({created.date()})")
    if statuses:
        missing = [what for key, what in LOCKS.items()
                   if key not in statuses and key.replace("client", "server") not in statuses]
        cctld = len(reg.rsplit(".", 1)[-1]) == 2
        if "transfer" in missing:
            (c.info if cctld else c.warn)(
                "no_transfer_lock", f"{reg} has no transfer lock (clientTransferProhibited)",
                "Without it, a transfer request to another registrar can go through without the owner's explicit "
                "unlock, a common step in domain hijacking." + (" Many country-code registries protect transfers "
                                                                "with an authorization code instead." if cctld else ""))
        elif missing:
            c.info("partial_locks", f"{reg} is transfer-locked but not {' or '.join(missing)}-locked "
                   f"({', '.join('client' + m.title() + 'Prohibited' for m in missing)})",
                   "Update and delete locks stop nameserver changes or deletion through a compromised "
                   "registrar account.")
        else:
            c.ok("locks", f"{reg} has registrar transfer, update and delete locks")
        if all(k in statuses for k in REGISTRY_LOCKS):
            c.ok("registry_lock", f"{reg} has a registry lock (server*Prohibited): changes need the registry's "
                 "manual verification")
    if rdap_ns:
        c.data["rdap_nameservers"] = rdap_ns
