"""CAA (RFC 8659): which certificate authorities may issue for the domain."""

from __future__ import annotations

import re

from ..context import Ctx
from ..domains import is_hostname, org_domain, parent_of
from ..models import CheckResult

KNOWN_TAGS = {"issue", "issuewild", "iodef", "contactemail", "contactphone", "issuemail", "issuevmc"}


def parse_caa(text: str) -> tuple[int, str, str] | None:
    m = re.match(r'^\s*(\d+)\s+(\S+)\s+"?(.*?)"?\s*$', text)
    if not m:
        return None
    return int(m.group(1)), m.group(2).lower(), m.group(3)


def parse_issue(value: str) -> tuple[str, dict[str, str], str]:
    """'ca.example; accounturi=...' -> (ca, params, error)."""
    parts = [p.strip() for p in value.split(";")]
    ca = parts[0]
    params: dict[str, str] = {}
    err = ""
    if ca and not is_hostname(ca):
        err = f"issuer {ca!r} is not a domain name"
    for p in parts[1:]:
        if not p:
            continue
        if "=" not in p:
            err = err or f"parameter {p!r} is not key=value"
            continue
        k, v = p.split("=", 1)
        params[k.strip().lower()] = v.strip()
    return ca, params, err


async def run(ctx: Ctx) -> CheckResult:
    c = ctx.check("caa")
    # Tree climbing: the closest name (from the domain up) with a CAA set applies.
    name = ctx.domain
    stop = parent_of(org_domain(ctx.domain)) or ""
    found_at, ans = None, None
    while name and name != stop:
        a = await ctx.dns.query(name, "CAA")
        if a.failed:
            c.fail("lookup_failed", f"CAA lookup for {name} fails ({a.rcode})",
                   "RFC 8659: a CA must not issue when the CAA lookup fails, so certificates for the domain "
                   "cannot be renewed. Fix the nameservers' handling of CAA queries.")
            return c
        if a.ok:
            found_at, ans = name, a
            break
        name = parent_of(name)
    if not ans:
        c.warn("missing", f"No CAA record for {ctx.domain}: any certificate authority may issue certificates "
               "for it", "A CAA record limiting issuance to the CAs in use reduces the risk of mis-issued "
               "certificates.")
        return c
    c.data["found_at"] = found_at
    c.data["records"] = ans.records
    if found_at != ctx.domain:
        c.info("inherited", f"CAA records inherited from {found_at}")
    issue, issuewild, iodef = [], [], []
    for rec in ans.records:
        p = parse_caa(rec)
        if not p:
            c.warn("malformed", f"CAA record could not be parsed: {rec}")
            continue
        flags, tag, value = p
        if tag not in KNOWN_TAGS:
            if flags & 128:
                c.fail("critical_unknown", f"CAA record with an unknown critical tag {tag!r}: no CA may issue",
                       "RFC 8659: a CA that doesn't understand a critical property must refuse to issue.")
            else:
                c.warn("unknown_tag", f"CAA record with an unknown tag {tag!r} (ignored by CAs)")
            continue
        if flags not in (0, 128):
            c.info("flags", f"CAA record {rec!r} uses reserved flag bits")
        if tag in ("issue", "issuewild", "issuemail", "issuevmc"):
            ca, params, err = parse_issue(value)
            if err:
                c.warn("bad_value", f"CAA {tag} value {value!r}: {err}")
            (issue if tag == "issue" else issuewild if tag == "issuewild" else []).append(ca)
            if "accounturi" in params:
                c.data.setdefault("account_bound", []).append(ca)
        elif tag == "iodef":
            iodef.append(value)
            if not re.match(r"^(mailto:[^@\s]+@[^@\s]+|https?://\S+)$", value):
                c.warn("bad_iodef", f"CAA iodef {value!r} is not a mailto: or http(s): URL")
    c.data.update(issue=issue, issuewild=issuewild, iodef=iodef)
    allowed = sorted({x for x in issue if x})
    if issue and not allowed:
        c.ok("no_issuance", "CAA forbids all certificate issuance (issue \";\")")
    elif allowed:
        c.ok("restricted", f"Certificate issuance restricted to: {', '.join(allowed)}")
    elif not issue and not issuewild:
        c.warn("no_issue_tag", "CAA records exist but none has an issue or issuewild tag: issuance is not "
               "restricted")
    if issue and not issuewild:
        c.info("no_issuewild", "No issuewild tag: wildcard certificates follow the issue list")
    elif issuewild and not any(issuewild):
        c.ok("no_wildcard", "CAA forbids wildcard certificates (issuewild \";\")")
    if not iodef:
        c.info("no_iodef", "No iodef tag: CAs have no address to report refused requests to")
    return c
