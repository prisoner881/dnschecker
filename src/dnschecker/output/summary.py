"""One-line summaries of each check's key data, shared by console and CSV."""

from __future__ import annotations

from ..models import DomainReport


def chain(rep: DomainReport) -> str:
    d = rep.checks["dnssec"].data if "dnssec" in rep.checks else {}
    links = d.get("chain") or []
    return " > ".join(f"{x['zone']} ({x['status']})" for x in links)


def line(rep: DomainReport, name: str) -> str:
    c = rep.checks.get(name)
    if not c:
        return ""
    d = c.data
    if c.skipped and not c.findings:
        return c.skipped
    if name == "domain":
        parts = []
        if d.get("registrar"):
            parts.append(d["registrar"])
        if d.get("expires"):
            parts.append(f"expires {d['expires'][:10]}")
        return ", ".join(parts)
    if name == "delegation":
        if d.get("parent_ns"):
            return f"parent {d.get('parent_zone') or '.'}: {', '.join(d['parent_ns'])}"
        return f"parent {d.get('parent_zone', '')}" if d.get("parent_zone") else ""
    if name == "nameservers":
        hosts = ", ".join(d.get("hosts") or [])
        asns = sorted(set((d.get("asns") or {}).values()))
        return hosts + (f"  [{'; '.join(asns[:3])}{' …' if len(asns) > 3 else ''}]" if asns else "")
    if name == "servers":
        rows = d.get("servers") or []
        if not rows:
            return ""
        ok = sum(1 for r in rows if r.get("aa") and r.get("rcode") == "NOERROR")
        return f"{ok}/{len(rows)} addresses authoritative" + (
            f", median {d['median_latency_ms']} ms" if d.get("median_latency_ms") is not None else "")
    if name == "consistency":
        serials = d.get("serials") or []
        return f"serial {', '.join(map(str, serials))}" if serials else ""
    if name == "soa":
        if "serial" not in d:
            return ""
        return f"{d.get('mname')} {d.get('contact')} serial {d['serial']}"
    if name == "dnssec":
        st = d.get("status", "")
        algs = ", ".join(d.get("algorithms") or [])
        return f"{st}" + (f" ({algs})" if algs else "") + (f"; {chain(rep)}" if d.get("chain") else "")
    if name == "records":
        apex = d.get("apex") or {}
        return ", ".join(f"{t} {len(v)}" for t, v in apex.items())
    if name == "caa":
        allowed = d.get("issue") or []
        return ("issue: " + ", ".join(x or ";" for x in allowed)) if allowed else ""
    if name == "mail":
        mx = d.get("mx") or []
        pol = d.get("dmarc_policy")
        return (", ".join(mx[:4]) + (" …" if len(mx) > 4 else "")) + (f"  [DMARC p={pol}]" if pol else "")
    if name == "hostnames":
        if "count" not in d:
            return ""
        return f"{d['count']} found, {d.get('resolving', 0)} resolve"
    if name == "takeover":
        return f"{d.get('cnames_checked', 0)} CNAMEs checked" if "cnames_checked" in d else ""
    if name == "propagation":
        s = d.get("summary") or {}
        return f"{s.get('resolvers', 0)} resolvers, {s.get('validating', 0)} validating" if s else ""
    return ""
