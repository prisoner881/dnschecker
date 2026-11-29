"""CSV: one row per domain."""

from __future__ import annotations

import csv
from typing import TextIO

from ..models import CHECK_ORDER, DomainReport, Status
from . import summary

BASE = ["input_index", "domain", "zone", "evaluated_utc", "overall_status", "confidence", "fail_count",
        "warn_count", "error_count", "info_count"]
DATA = [
    "registrar", "registration_expires", "registry_status", "parent_zone", "parent_ns", "ns_hosts", "ns_ips",
    "ns_asns", "dnssec_state", "dnssec_chain", "dnssec_algorithms", "ds_records", "soa_mname", "soa_contact",
    "soa_serial", "caa_issue", "mx_records", "spf_record", "dmarc_policy", "apex_a", "apex_aaaa", "wildcard",
    "hostnames_found", "hostnames_resolving", "axfr_open", "takeover_risks", "blocked_by", "notes",
]


def fieldnames() -> list[str]:
    checks = []
    for name, _ in CHECK_ORDER:
        checks += [f"{name}_status", f"{name}_findings"]
    return BASE + checks + DATA


def _findings(rep: DomainReport, name: str) -> str:
    c = rep.checks.get(name)
    if not c:
        return ""
    return " | ".join(f"[{f.status.value}] {f.message}" for f in c.findings if f.status not in (Status.PASS,
                                                                                               Status.SKIP))


def row(rep: DomainReport) -> dict:
    counts = rep.counts()
    r = {
        "input_index": rep.input_index, "domain": rep.domain, "zone": rep.zone,
        "evaluated_utc": rep.evaluated_utc, "overall_status": rep.overall_status.value,
        "confidence": rep.confidence, "fail_count": counts["FAIL"], "warn_count": counts["WARN"],
        "error_count": counts["ERROR"], "info_count": counts["INFO"],
    }
    for name, _ in CHECK_ORDER:
        c = rep.checks.get(name)
        r[f"{name}_status"] = c.status.value if c else ""
        r[f"{name}_findings"] = _findings(rep, name)

    def d(name):
        return rep.checks[name].data if name in rep.checks else {}

    chain = (d("dnssec").get("chain") or [])
    target = chain[-1] if chain else {}
    ns_ips = d("nameservers").get("host_ips") or {}
    r.update({
        "registrar": d("domain").get("registrar", ""),
        "registration_expires": (d("domain").get("expires") or "")[:10],
        "registry_status": " | ".join(d("domain").get("registry_status") or []),
        "parent_zone": d("delegation").get("parent_zone", ""),
        "parent_ns": " ".join(d("delegation").get("parent_ns") or []),
        "ns_hosts": " ".join(d("nameservers").get("hosts") or []),
        "ns_ips": " ".join(ip for ips in ns_ips.values() for ip in ips),
        "ns_asns": " | ".join(sorted(set((d("nameservers").get("asns") or {}).values()))),
        "dnssec_state": d("dnssec").get("status", ""),
        "dnssec_chain": summary.chain(rep),
        "dnssec_algorithms": " ".join(d("dnssec").get("algorithms") or []),
        "ds_records": " | ".join(f"{x['tag']} {x['algorithm']} {x['digest_type']}" for x in target.get("ds") or []),
        "soa_mname": d("soa").get("mname", ""),
        "soa_contact": d("soa").get("contact", ""),
        "soa_serial": d("soa").get("serial", ""),
        "caa_issue": " ".join(x or ";" for x in d("caa").get("issue") or []),
        "mx_records": " | ".join(d("mail").get("mx") or []),
        "spf_record": " | ".join(d("mail").get("spf") or []),
        "dmarc_policy": d("mail").get("dmarc_policy", ""),
        "apex_a": " ".join((d("records").get("apex") or {}).get("A") or []),
        "apex_aaaa": " ".join((d("records").get("apex") or {}).get("AAAA") or []),
        "wildcard": "yes" if d("records").get("wildcard") else ("no" if "wildcard" in d("records") else ""),
        "hostnames_found": d("hostnames").get("count", ""),
        "hostnames_resolving": d("hostnames").get("resolving", ""),
        "axfr_open": " | ".join(d("servers").get("axfr_open") or []),
        "takeover_risks": " | ".join(f"{x['name']} -> {x['target']} ({x.get('risk', '')})"
                                     for x in d("takeover").get("findings") or []),
        "blocked_by": " | ".join(d("propagation").get("blocked_by") or []),
        "notes": " | ".join(rep.notes),
    })
    return r


def write(fh: TextIO, reports: list[DomainReport]) -> None:
    w = csv.DictWriter(fh, fieldnames=fieldnames(), extrasaction="ignore")
    w.writeheader()
    for rep in reports:
        w.writerow(row(rep))
