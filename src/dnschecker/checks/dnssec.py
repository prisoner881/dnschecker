"""DNSSEC, validated by the tool itself from the root trust anchors down.

For every zone from the root to the domain's zone: the DNSKEY set, the
parent's DS set (and its signatures), which DS matches which key, which keys
sign the key set, and every RRSIG checked cryptographically and for its
validity window. In the domain's zone the SOA, NS and apex records are
validated too, and a name that does not exist is looked up to check the
denial-of-existence proof (NSEC, NSEC3, compact denial). Algorithms, key
sizes, DS digest types, NSEC3 parameters (RFC 9276) and CDS/CDNSKEY are
graded. When direct queries are possible, every authoritative server
address is asked for its own signed DNSKEY and SOA, so one server serving
stale signatures is caught.
"""

from __future__ import annotations

import asyncio
import base64
import secrets
import time
from dataclasses import dataclass, field

from ..context import Ctx
from ..dns import norm_name
from ..models import CheckResult

# IANA root trust anchors (root-anchors.xml): KSK-2017 and KSK-2024.
ROOT_ANCHORS = [
    ". IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
    ". IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
]

ALG_NAMES = {1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1", 8: "RSASHA256",
             10: "RSASHA512", 12: "ECC-GOST", 13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384", 15: "ED25519",
             16: "ED448"}
ALG_FORBIDDEN = {1, 3, 6, 12}  # MUST NOT (RFC 8624)
ALG_DEPRECATED = {5, 7, 10}  # SHA-1 based or not recommended
DIGEST_NAMES = {1: "SHA-1", 2: "SHA-256", 3: "GOST R 34.11-94", 4: "SHA-384"}
CLOCK_SKEW = 300


def alg_name(a: int) -> str:
    return ALG_NAMES.get(int(a), f"algorithm {int(a)}")


def key_bits(key) -> int | None:
    """Public key size in bits (RSA modulus; fixed for the curve algorithms)."""
    a = int(key.algorithm)
    if a in (13, 15):
        return 256
    if a == 14:
        return 384
    if a == 16:
        return 456
    if a in (1, 5, 7, 8, 10):
        k = key.key
        if not k:
            return None
        if k[0] == 0:
            elen = int.from_bytes(k[1:3], "big")
            mod = k[3 + elen:]
        else:
            elen = k[0]
            mod = k[1 + elen:]
        mod = mod.lstrip(b"\x00")
        return len(mod) * 8 - (8 - mod[0].bit_length()) if mod else None
    return None


@dataclass
class ZoneState:
    zone: str
    status: str = "indeterminate"  # secure | insecure | bogus | indeterminate
    keys: list[dict] = field(default_factory=list)
    ds: list[dict] = field(default_factory=list)
    dnskey_rrset: object | None = None
    trusted_keys: object | None = None  # the DNSKEY RRset, once validated
    reason: str = ""

    def to_dict(self) -> dict:
        return {"zone": self.zone or ".", "status": self.status, "reason": self.reason, "keys": self.keys,
                "ds": self.ds}


def _rrsets(msg, section: str, name: str, rdtype: str):
    import dns.rdatatype

    t = dns.rdatatype.from_text(rdtype)
    want = norm_name(name)
    rr, sig = None, None
    for x in getattr(msg, section):
        if norm_name(x.name) != want:
            continue
        if x.rdtype == t:
            rr = x
        elif x.rdtype == dns.rdatatype.RRSIG and x.covers == t:
            sig = x
    return rr, sig


def _dn(name: str):
    import dns.name

    return dns.name.from_text(name or ".")


class SigCheck:
    """Validation of one RRset's signatures against a DNSKEY set."""

    def __init__(self, rrset, sigs, keys_rrset, zone: str, now: float, authoritative: bool = False):
        self.rrset, self.sigs, self.keys, self.zone, self.now = rrset, sigs, keys_rrset, zone, now
        # TTLs from a recursive resolver are decremented or clamped, so the
        # TTL-against-original-TTL test only means something on authoritative data.
        self.authoritative = authoritative
        self.valid: list = []  # RRSIGs that validate and are within their window
        self.problems: list[tuple[str, str, str]] = []  # (severity, id, message)
        self.algs_valid: set[int] = set()
        self.signers: set[int] = set()
        self.unknown = 0

    def run(self) -> "SigCheck":
        import dns.dnssec

        label = f"{norm_name(self.rrset.name) or '.'} {_type(self.rrset)}"
        if self.sigs is None or not len(self.sigs):
            self.problems.append(("fail", "rrsig_missing", f"{label} has no signature"))
            return self
        keymap = {_dn(self.zone): self.keys}
        for sig in self.sigs:
            tag = f"key {sig.key_tag}/{alg_name(sig.algorithm)}"
            if norm_name(sig.signer) != norm_name(self.zone):
                self.problems.append(("fail", "rrsig_signer", f"{label}: signature by {sig.signer} instead of the zone"))
                continue
            if not any(k.algorithm == sig.algorithm and dns.dnssec.key_id(k) == sig.key_tag for k in self.keys):
                self.problems.append(("info", "rrsig_unknown_key",
                                      f"{label}: signature by {tag}, which is not in the DNSKEY set"))
                self.unknown += 1
                continue
            try:
                dns.dnssec.validate_rrsig(self.rrset, sig, keymap, now=sig.inception + 1,
                                          policy=dns.dnssec.allow_all_policy)
            except dns.dnssec.UnsupportedAlgorithm:
                self.problems.append(("info", "rrsig_unsupported", f"{label}: {alg_name(sig.algorithm)} cannot be "
                                      "validated by this tool"))
                continue
            except Exception as e:  # noqa: BLE001 - ValidationFailure and malformed data
                self.problems.append(("fail", "rrsig_invalid", f"{label}: signature by {tag} does not validate "
                                      f"({e})"))
                continue
            self.signers.add(sig.key_tag)
            if sig.expiration < self.now - CLOCK_SKEW:
                days = int((self.now - sig.expiration) / 86400)
                self.problems.append(("fail", "rrsig_expired", f"{label}: signature by {tag} expired "
                                      f"{_ago(self.now - sig.expiration)} ago" + (f" ({days} days)" if days else "")))
                continue
            if sig.inception > self.now + CLOCK_SKEW:
                self.problems.append(("fail", "rrsig_not_yet_valid", f"{label}: signature by {tag} is not valid "
                                      f"until {_ago(sig.inception - self.now)} from now"))
                continue
            self.valid.append(sig)
            self.algs_valid.add(int(sig.algorithm))
            remaining = sig.expiration - self.now
            if remaining < self.rrset.ttl:
                self.problems.append(("warn", "rrsig_expires_before_ttl", f"{label}: signature expires in "
                                      f"{_ago(remaining)}, sooner than the record's TTL ({self.rrset.ttl}s)"))
            if self.authoritative and self.rrset.ttl > sig.original_ttl:
                self.problems.append(("warn", "ttl_over_original", f"{label}: TTL {self.rrset.ttl}s exceeds the "
                                      f"signature's original TTL {sig.original_ttl}s"))
        if not self.valid and self.unknown:
            # Only signatures by keys that aren't published: nothing validates.
            self.problems = [("fail", p[1], p[2]) if p[1] == "rrsig_unknown_key" else p for p in self.problems]
        return self

    @property
    def ok(self) -> bool:
        return bool(self.valid)


def _type(rrset) -> str:
    import dns.rdatatype

    return dns.rdatatype.to_text(rrset.rdtype)


def _ago(seconds: float) -> str:
    s = abs(int(seconds))
    if s >= 86400:
        return f"{s // 86400}d {s % 86400 // 3600}h"
    if s >= 3600:
        return f"{s // 3600}h {s % 3600 // 60}m"
    return f"{s // 60}m"


def load_anchors(path: str = ""):
    """Trust anchors as a list of DS rdata (and DNSKEY rdata, accepted in the file too)."""
    import dns.rdata
    import dns.rdataclass
    import dns.rdatatype

    lines = ROOT_ANCHORS
    if path:
        with open(path, encoding="utf-8") as fh:
            lines = [ln.strip() for ln in fh if ln.strip() and not ln.startswith((";", "#"))]
    out = []
    for ln in lines:
        parts = ln.split()
        i = next(i for i, p in enumerate(parts) if p in ("DS", "DNSKEY"))
        out.append(dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.from_text(parts[i]), " ".join(parts[i + 1:])))
    return out


def ds_matches(zone: str, ds, key) -> bool:
    import dns.dnssec

    if int(ds.algorithm) != int(key.algorithm) or ds.key_tag != dns.dnssec.key_id(key):
        return False
    try:
        made = dns.dnssec.make_ds(_dn(zone), key, ds.digest_type, policy=dns.dnssec.allow_all_policy)
    except Exception:  # noqa: BLE001 - unsupported digest type
        return False
    return made.digest == ds.digest


async def zone_cuts(ctx: Ctx, zone: str) -> list[str]:
    """The zones from the root down to ``zone``: ["", "com", "example.com"]."""
    labels = zone.split(".") if zone else []
    cuts = [""]
    for i in range(len(labels) - 1, 0, -1):
        cand = ".".join(labels[i:])
        soa = await ctx.dns.query(cand, "SOA")
        if soa.ok and not soa.cname:
            cuts.append(cand)
    if zone:
        cuts.append(zone)
    return cuts


def _report(c: CheckResult, problems: list[tuple[str, str, str]], where: str = "", detail: str = "") -> None:
    seen = set()
    for sev, fid, msg in problems:
        if (fid, msg) in seen:
            continue
        seen.add((fid, msg))
        text = f"{msg}{where}"
        getattr(c, {"fail": "fail", "warn": "warn", "info": "info"}[sev])(fid, text, detail)


async def run(ctx: Ctx) -> CheckResult:
    c = ctx.check("dnssec")
    zone = ctx.facts["zone"]
    probe = await ctx.dns.raw("", "DNSKEY")
    _, root_sig = _rrsets(probe, "answer", "", "DNSKEY") if probe is not None else (None, None)
    if root_sig is None:
        c.error("no_source", "No source of DNSSEC data: the resolver strips signatures and DNS-over-HTTPS is "
                "unavailable; DNSSEC could not be evaluated")
        c.confidence = "low"
        return c
    c.data["source"] = ctx.run.dnssec_source or "resolver"
    now = time.time()
    anchors = load_anchors(ctx.settings.trust_anchors)
    cuts = await zone_cuts(ctx, zone)
    states: list[ZoneState] = []
    parent: ZoneState | None = None
    for z in cuts:
        st = await _zone(ctx, c, z, parent, anchors, now, is_target=(z == zone))
        states.append(st)
        parent = st
        if st.status in ("insecure", "bogus", "indeterminate") and z != zone:
            # Below an insecure or broken zone nothing can be secure.
            for rest in cuts[cuts.index(z) + 1:]:
                states.append(ZoneState(rest, "insecure" if st.status == "insecure" else st.status,
                                        reason=f"below {z or 'the root'}"))
            break
    c.data["chain"] = [s.to_dict() for s in states]
    target = states[-1]
    c.data["status"] = target.status
    ctx.report.signed = target.status in ("secure", "bogus") or bool(target.ds)
    ctx.facts["dnssec_status"] = target.status
    if target.status == "secure":
        broken = await _zone_data(ctx, c, zone, target, now)
        if broken:
            target.status = "bogus"
            target.reason = f"records fail validation: {', '.join(broken[:4])}"
            c.data["status"] = "bogus"
            c.data["chain"][-1] = target.to_dict()
            ctx.facts["dnssec_status"] = "bogus"
        await _denial(ctx, c, zone, target, now)
        await _cds(ctx, c, zone, target)
        if ctx.active:
            await _per_server(ctx, c, zone, target, now)
        if target.status == "secure" and not c.problems():
            c.ok("secure", f"{zone} is DNSSEC-signed and validates from the root ("
                 + " > ".join((s.zone or ".") for s in states) + ")")
    elif target.status == "insecure":
        if target.reason.startswith("below"):
            c.info("insecure_parent", f"{zone} cannot be validated: a zone above it is unsigned ({target.reason})")
        elif target.dnskey_rrset is not None:
            c.warn("unanchored", f"{zone} is signed (DNSKEY) but the parent has no DS record, so nothing validates "
                   "it", "Publish the DS record at the registrar to complete the chain of trust.")
            await _denial(ctx, c, zone, target, now, informational=True)
        else:
            c.warn("unsigned", f"{zone} is not DNSSEC-signed",
                   "Without DNSSEC, resolvers cannot detect forged answers (cache poisoning, on-path tampering), "
                   "and DANE cannot be used.")
        await _cds(ctx, c, zone, target)
    return c


async def _zone(ctx: Ctx, c: CheckResult, z: str, parent: ZoneState | None, anchors, now: float,
                is_target: bool) -> ZoneState:
    import dns.dnssec
    import dns.rdatatype

    st = ZoneState(z)
    where = "" if is_target else f" (in the {'root zone' if not z else 'parent zone ' + z})"
    km = await ctx.dns.raw(z, "DNSKEY")
    keys, ksig = _rrsets(km, "answer", z, "DNSKEY") if km is not None else (None, None)
    st.dnskey_rrset = keys
    if keys is not None:
        st.keys = [_key_info(k) for k in keys]

    # The DS set (from the parent) or the trust anchors (for the root).
    if parent is None:
        ds_list = [a for a in anchors if a.rdtype == dns.rdatatype.DS]
        anchor_keys = [a for a in anchors if a.rdtype == dns.rdatatype.DNSKEY]
    else:
        dm = await ctx.dns.raw(z, "DS")
        if dm is None:
            st.reason = "DS lookup failed"
            c.error("ds_lookup", f"DS lookup for {z} failed{where}")
            return st
        ds_rr, ds_sig = _rrsets(dm, "answer", z, "DS")
        if ds_rr is None:
            st.status = "insecure"
            st.reason = "no DS at the parent"
            if parent.status == "secure" and parent.trusted_keys is not None:
                _check_ds_denial(c, dm, z, parent, now, where)
            return st
        sc = SigCheck(ds_rr, ds_sig, parent.trusted_keys, parent.zone, now).run()
        if not sc.ok:
            st.status = "bogus"
            st.reason = "the DS set's signature does not validate"
            _report(c, sc.problems, f" (DS for {z}, signed by the parent)")
            return st
        _report(c, [p for p in sc.problems if p[0] != "fail"], f" (DS for {z})")
        ds_list = list(ds_rr)
        anchor_keys = []

    for ds in ds_list:
        st.ds.append({"tag": ds.key_tag, "algorithm": int(ds.algorithm), "digest_type": int(ds.digest_type),
                      "digest_name": DIGEST_NAMES.get(int(ds.digest_type), str(int(ds.digest_type))),
                      "matches_key": False})
    if keys is None:
        # A FAIL this serious is confirmed first: over DNS-over-HTTPS and, when
        # possible, straight from the zone's own servers.
        keys, ksig = await _confirm_dnskey(ctx, z)
        if keys is not None:
            st.dnskey_rrset = keys
            st.keys = [_key_info(k) for k in keys]
    if keys is None:
        st.status = "bogus"
        st.reason = "DS at the parent but no DNSKEY in the zone"
        c.fail("no_dnskey", f"{z or 'The root'} has a DS record at the parent but publishes no DNSKEY{where}",
               "Validating resolvers fail every lookup in the zone (SERVFAIL).")
        return st

    # Which keys does the DS set (or anchor) point at?
    sep_keys = []
    for i, ds in enumerate(ds_list):
        for k in keys:
            if ds_matches(z, ds, k):
                st.ds[i]["matches_key"] = True
                sep_keys.append(k)
    for k in keys:
        for a in anchor_keys:
            if k.to_text() == a.to_text():
                sep_keys.append(k)
    if parent is not None:
        unmatched = [d for d in st.ds if not d["matches_key"]]
        if unmatched and len(unmatched) < len(st.ds):
            c.info("ds_stale", f"DS record(s) for {z} point to no DNSKEY (key "
                   f"{', '.join(str(d['tag']) for d in unmatched)}){where}",
                   "Harmless while another DS matches; usually left over from a key rollover.")
        _grade_ds(c, z, st.ds, where)
    if not sep_keys:
        st.status = "bogus"
        st.reason = "no DS record matches a DNSKEY"
        c.fail("ds_mismatch", f"No DS record for {z or 'the root'} matches any of its DNSKEYs{where}",
               f"DS key tags {', '.join(str(d['tag']) for d in st.ds)}; DNSKEY tags "
               f"{', '.join(str(k['tag']) for k in st.keys)}. Validating resolvers fail every lookup in the "
               "zone. The DS at the registrar must be updated to the current key.")
        return st

    # The key set must be signed by a DS-matched key.
    import dns.rrset

    sc = SigCheck(keys, ksig, keys, z, now).run()
    by_sep = [s for s in sc.valid if any(dns.dnssec.key_id(k) == s.key_tag and k.algorithm == s.algorithm
                                         for k in sep_keys)]
    if not by_sep:
        st.status = "bogus"
        st.reason = "the DNSKEY set is not validly signed by a key the DS points to"
        _report(c, [p for p in sc.problems if p[0] == "fail"] or
                [("fail", "dnskey_not_signed_by_ds_key", f"The DNSKEY set of {z or 'the root'} is not signed by "
                  "the key the DS record points to")], where,
                "Validating resolvers fail every lookup in the zone.")
        return st
    _report(c, [p for p in sc.problems if p[0] != "fail" or p[1] != "rrsig_unknown_key"], where)
    st.trusted_keys = keys
    st.status = "secure"
    if is_target:
        _grade_keys(c, z, keys, st)
    return st


def _key_info(k) -> dict:
    import dns.dnssec

    return {"tag": dns.dnssec.key_id(k), "algorithm": int(k.algorithm), "algorithm_name": alg_name(k.algorithm),
            "flags": k.flags, "sep": bool(k.flags & 1), "revoked": bool(k.flags & 0x80),
            "zone_key": bool(k.flags & 0x100), "bits": key_bits(k)}


async def _confirm_dnskey(ctx: Ctx, z: str):
    msgs = []
    fb = ctx.dns.dnssec_fallback
    msgs.append(await (ctx.dns._raw_from(fb, z, "DNSKEY") if fb is not None else ctx.dns.raw(z, "DNSKEY", fresh=True)))
    if ctx.active and z == ctx.facts.get("zone"):
        for r in (ctx.facts.get("good_probes") or [])[:2]:
            rep = await ctx.dns.ask(r["ip"], z, "DNSKEY", dnssec=True)
            msgs.append(rep.msg if rep.ok else None)
    for m in msgs:
        if m is not None:
            rr, sig = _rrsets(m, "answer", z, "DNSKEY")
            if rr is not None:
                return rr, sig
    return None, None


def _grade_ds(c: CheckResult, z: str, ds: list[dict], where: str) -> None:
    types = {d["digest_type"] for d in ds if d["matches_key"]}
    if types == {1}:
        c.warn("ds_sha1", f"The DS record for {z} uses only a SHA-1 digest{where}",
               "SHA-1 DS digests are deprecated (RFC 8624); publish a SHA-256 DS.")
    if 3 in {d["digest_type"] for d in ds}:
        c.warn("ds_gost", f"The DS record for {z} uses the GOST digest, which most validators do not support{where}")


def _grade_keys(c: CheckResult, z: str, keys, st: ZoneState) -> None:
    algs = sorted({int(k.algorithm) for k in keys})
    c.data["algorithms"] = [alg_name(a) for a in algs]
    for a in algs:
        if a in ALG_FORBIDDEN:
            c.fail("algorithm_forbidden", f"{z} is signed with {alg_name(a)}, which must not be used (RFC 8624)",
                   "Validators treat the zone as unsigned or fail it; re-sign with ECDSAP256SHA256 or ED25519.")
        elif a in ALG_DEPRECATED:
            c.warn("algorithm_deprecated", f"{z} is signed with {alg_name(a)}, a deprecated algorithm",
                   "SHA-1 based algorithms are no longer recommended (RFC 8624 and its update); some validators "
                   "already treat such zones as unsigned. Roll to ECDSAP256SHA256 or ED25519.")
    for k in st.keys:
        if k["revoked"]:
            c.info("key_revoked", f"DNSKEY {k['tag']} in {z} has the REVOKE flag (RFC 5011 rollover)")
        if k["algorithm"] in (5, 7, 8, 10) and k["bits"]:
            if k["bits"] < 1024:
                c.fail("rsa_weak", f"DNSKEY {k['tag']} in {z} is RSA {k['bits']} bits; under 1024 bits is breakable")
            elif k["bits"] < 2048:
                c.warn("rsa_short", f"DNSKEY {k['tag']} in {z} is RSA {k['bits']} bits; 2048 bits is the "
                       "current minimum recommendation")
    if len(st.keys) > 6:
        c.info("many_keys", f"{z} publishes {len(st.keys)} DNSKEYs, which enlarges every DNSKEY answer")


def _check_ds_denial(c: CheckResult, msg, z: str, parent: ZoneState, now: float, where: str) -> None:
    """The parent must prove the DS doesn't exist (NSEC/NSEC3, signed)."""
    import dns.rdatatype

    proofs = [x for x in msg.authority if x.rdtype in (dns.rdatatype.NSEC, dns.rdatatype.NSEC3)]
    if not proofs:
        c.info("ds_denial_missing", f"The parent zone {parent.zone or '.'} gave no signed proof that {z} has no DS")
        return
    bad = []
    for p in proofs:
        _, sig = _rrsets(msg, "authority", norm_name(p.name), _type(p))
        sc = SigCheck(p, sig, parent.trusted_keys, parent.zone, now).run()
        if not sc.ok:
            bad += sc.problems
    if bad:
        _report(c, bad, f" (proof that {z} has no DS, from {parent.zone or 'the root'})")


async def _zone_data(ctx: Ctx, c: CheckResult, zone: str, st: ZoneState, now: float) -> list[str]:
    """Signatures over the zone's own records, and the algorithm-coverage rule."""
    names = [(zone, t) for t in ("SOA", "NS", "A", "AAAA", "MX", "TXT", "CAA", "NSEC3PARAM", "HTTPS")]
    if ctx.domain != zone:
        names += [(ctx.domain, t) for t in ("A", "AAAA", "MX", "TXT")]
    msgs = await asyncio.gather(*(ctx.dns.raw(n, t) for n, t in names))
    problems: list = []
    algs_needed = {int(k.algorithm) for k in st.trusted_keys if k.flags & 0x100 and not k.flags & 0x80}
    checked, broken = [], []
    for (n, t), m in zip(names, msgs):
        if m is None:
            continue
        rr, sig = _rrsets(m, "answer", n, t)
        if rr is None:
            continue
        sc = SigCheck(rr, sig, st.trusted_keys, zone, now).run()
        problems += sc.problems
        checked.append(f"{n} {t}")
        if not sc.ok and any(p[0] == "fail" for p in sc.problems):
            broken.append(f"{n} {t}")
        missing = algs_needed - {int(s.algorithm) for s in (sig or [])}
        if sc.ok and missing:
            problems.append(("warn", "algorithm_not_covering", f"{n} {t} is not signed with every algorithm in "
                             f"the DNSKEY set (missing {', '.join(alg_name(a) for a in sorted(missing))})"))
    c.data["rrsets_validated"] = checked
    _report(c, problems)
    p3 = msgs[[t for _, t in names].index("NSEC3PARAM")]
    if p3 is not None:
        rr, _ = _rrsets(p3, "answer", zone, "NSEC3PARAM")
        if rr is not None:
            _grade_nsec3(c, zone, rr[0].iterations, rr[0].salt, None)
    return broken


def _grade_nsec3(c: CheckResult, zone: str, iterations: int, salt: bytes, opt_out: bool | None) -> None:
    c.data["nsec3"] = {"iterations": iterations, "salt": salt.hex() if salt else "", "opt_out": opt_out}
    if iterations > 100:
        c.fail("nsec3_iterations", f"NSEC3 uses {iterations} extra iterations",
               "RFC 9276: validators may treat zones with high iteration counts as insecure or fail them; "
               "use 0 iterations.")
    elif iterations > 0:
        c.warn("nsec3_iterations", f"NSEC3 uses {iterations} extra iterations; RFC 9276 recommends 0",
               "Extra iterations add load on resolvers and no real protection against zone enumeration.")
    if salt:
        c.info("nsec3_salt", f"NSEC3 uses a salt ({salt.hex()}); RFC 9276 recommends none")
    if opt_out:
        c.info("nsec3_opt_out", "NSEC3 opt-out is set; unsigned delegations are not individually proven",
               "RFC 9276 recommends against opt-out except for very large delegation-only zones.")


def _b32hex(data: bytes) -> str:
    return base64.b32hexencode(data).decode().rstrip("=").lower()


def _covers_hash(owner_hash: str, next_hash: str, h: str) -> bool:
    if owner_hash < next_hash:
        return owner_hash < h < next_hash
    return h > owner_hash or h < next_hash  # last record wraps around


async def _denial(ctx: Ctx, c: CheckResult, zone: str, st: ZoneState, now: float, informational: bool = False):
    """Look up a name that doesn't exist and check the proof."""
    import dns.dnssec
    import dns.name
    import dns.rdatatype

    qname = f"dc-nx-{secrets.token_hex(4)}.{zone}"
    m = await ctx.dns.raw(qname, "A")
    if m is None or st.dnskey_rrset is None:
        return
    keys = st.trusted_keys or st.dnskey_rrset
    nsec = [x for x in m.authority if x.rdtype == dns.rdatatype.NSEC]
    nsec3 = [x for x in m.authority if x.rdtype == dns.rdatatype.NSEC3]
    rcode = m.rcode()
    if m.answer and not nsec and not nsec3:
        ctx.facts["denial"] = "wildcard"
        c.info("wildcard", f"Names that don't exist in {zone} are answered by a wildcard")
        return
    problems = []
    for p in nsec + nsec3:
        _, sig = _rrsets(m, "authority", norm_name(p.name), _type(p))
        problems += SigCheck(p, sig, keys, zone, now).run().problems
    if nsec3:
        n3 = nsec3[0][0]
        ctx.facts["denial"] = "nsec3"
        _grade_nsec3(c, zone, n3.iterations, n3.salt, bool(n3.flags & 1))
        if rcode == 3:  # NXDOMAIN: the next closer name must be covered
            try:
                h = dns.dnssec.nsec3_hash(qname, n3.salt, n3.iterations, n3.algorithm).lower()
            except Exception:  # noqa: BLE001
                h = ""
            covered = any(_covers_hash(x.name.labels[0].decode().lower(), _b32hex(r.next), h)
                          for x in nsec3 for r in x) if h else True
            if not covered:
                problems.append(("fail", "nsec3_no_cover", f"The NSEC3 records returned for {qname} do not cover "
                                 "its hash: the NXDOMAIN proof is invalid"))
    elif nsec:
        q = dns.name.from_text(qname)
        owners = [(x.name, r.next) for x in nsec for r in x]
        if rcode == 0 and any(norm_name(o) == norm_name(qname) for o, _ in owners):
            ctx.facts["denial"] = "compact"
            c.info("compact_denial", f"{zone} uses compact denial of existence (NOERROR with a synthesized NSEC "
                   "instead of NXDOMAIN, RFC 9824); the zone cannot be enumerated")
        elif any(n.labels and n.labels[0] == b"\x00" for _, n in owners):
            ctx.facts["denial"] = "minimal"
            c.info("minimal_nsec", f"{zone} uses minimally covering NSEC records (online signing); the zone "
                   "cannot be enumerated")
        else:
            ctx.facts["denial"] = "nsec"
            covered = any((o < q < n) or (n <= o and (q > o or q < n)) for o, n in owners)
            if not covered and rcode == 3:
                problems.append(("fail", "nsec_no_cover", f"The NSEC records returned for {qname} do not cover "
                                 "it: the NXDOMAIN proof is invalid"))
            c.info("nsec_walkable", f"{zone} uses plain NSEC: its full contents can be listed by following the "
                   "NSEC chain (zone walking)", "Switch to NSEC3 without opt-out, or online signing with minimal "
                   "or compact denial, if the list of names should not be public.")
    else:
        if not informational:
            problems.append(("fail", "denial_missing", f"The answer for a name that doesn't exist ({qname}) has no "
                             "NSEC or NSEC3 proof: validating resolvers reject it"))
    if not informational:
        _report(c, problems, " (denial of existence)")


async def _cds(ctx: Ctx, c: CheckResult, zone: str, st: ZoneState) -> None:
    """CDS/CDNSKEY (RFC 7344, RFC 8078): what the zone asks the parent to publish."""
    import dns.dnssec

    cds, cdnskey = await asyncio.gather(ctx.dns.raw(zone, "CDS"), ctx.dns.raw(zone, "CDNSKEY"))
    cds_rr, _ = _rrsets(cds, "answer", zone, "CDS") if cds is not None else (None, None)
    cdk_rr, _ = _rrsets(cdnskey, "answer", zone, "CDNSKEY") if cdnskey is not None else (None, None)
    if cds_rr is None and cdk_rr is None:
        return
    c.data["cds"] = [r.to_text() for r in cds_rr] if cds_rr is not None else []
    c.data["cdnskey"] = [r.to_text() for r in cdk_rr] if cdk_rr is not None else []
    if cds_rr is not None and any(int(r.algorithm) == 0 for r in cds_rr):
        c.info("cds_delete", f"{zone} publishes a CDS delete request: it asks the parent to remove its DS "
               "(going unsigned)")
        return
    if st.status == "secure" and cds_rr is not None:
        current = {(d["tag"], d["algorithm"], d["digest_type"]) for d in st.ds}
        wanted = {(r.key_tag, int(r.algorithm), int(r.digest_type)) for r in cds_rr}
        if wanted != current:
            c.info("cds_differs", f"The CDS records of {zone} differ from the DS at the parent (a key rollover "
                   "in progress, or a parent that does not scan CDS)")
        keys = st.dnskey_rrset
        if keys is not None and not any(dns.dnssec.key_id(k) == r.key_tag for r in cds_rr for k in keys):
            c.warn("cds_no_key", f"The CDS records of {zone} point to no published DNSKEY",
                   "A parent that acts on them would break the chain of trust.")
    elif st.status == "insecure" and cds_rr is not None:
        c.info("cds_bootstrap", f"{zone} publishes CDS records although the parent has no DS: a parent that "
               "supports automated DNSSEC bootstrapping (RFC 9615) can pick them up")


async def _per_server(ctx: Ctx, c: CheckResult, zone: str, st: ZoneState, now: float) -> None:
    import dns.dnssec

    good = ctx.facts.get("good_probes") or []
    results = []

    async def one(r: dict) -> None:
        row = {"host": r["host"], "ip": r["ip"]}
        problems = []
        for t in ("DNSKEY", "SOA"):
            rep = await ctx.dns.ask(r["ip"], zone, t, dnssec=True)
            if not rep.ok:
                row[t] = rep.error
                continue
            rr, sig = _rrsets(rep.msg, "answer", zone, t)
            if rr is None:
                problems.append(("fail", "no_data", f"{t} missing"))
                continue
            if t == "DNSKEY":
                row["dnskey_tags"] = sorted(dns.dnssec.key_id(k) for k in rr)
            sc = SigCheck(rr, sig, st.trusted_keys, zone, now, authoritative=True).run()
            problems += sc.problems
            row[t] = "valid" if sc.ok else "invalid"
        row["problems"] = [p[2] for p in problems]
        results.append((row, problems))

    await asyncio.gather(*(one(r) for r in good))
    c.data["servers"] = [r for r, _ in results]
    for row, problems in results:
        for sev, fid, msg in problems:
            if sev == "fail":
                c.fail("server_" + fid, f"{row['host']} ({row['ip']}): {msg}",
                       "Resolvers that reach this server get answers that fail validation.")
            elif fid == "ttl_over_original":
                c.warn("server_" + fid, f"{row['host']} ({row['ip']}): {msg}")
    tagsets = {tuple(r.get("dnskey_tags") or ()) for r, _ in results if r.get("dnskey_tags")}
    if len(tagsets) > 1:
        c.warn("dnskey_inconsistent", "The authoritative servers serve different DNSKEY sets",
               "; ".join(", ".join(map(str, t)) for t in tagsets) + ". Normal for a moment during a key "
               "rollover; otherwise a server is serving a stale copy of the zone.")
