"""DNS lookups.

Three ways of asking:

* **Recursive lookups** (:meth:`DNS.query`) through the system resolver, the
  resolvers given with ``--resolver``, or DNS-over-HTTPS (RFC 8484, wire
  format) with ``--dns doh``. Every lookup returns an :class:`Answer` carrying
  the response code, so callers can tell "no such name" (NXDOMAIN) from "name
  exists, no records of that type" (NOERROR/NODATA) from a failure.
* **Raw DNSSEC lookups** (:meth:`DNS.raw`): the whole response message with
  RRSIG/NSEC/NSEC3 records (DO and CD bits set, so a validating resolver hands
  over bogus data instead of SERVFAIL and the tool can diagnose it). When the
  recursive resolver strips DNSSEC records, these go over DNS-over-HTTPS.
* **Direct queries** (:meth:`DNS.send`) to one server, used for every test of
  the authoritative servers and the parent's referrals. They need outbound
  port 53; the run probes for that once (:func:`probe_network`).

Identical in-flight and completed lookups are shared through a per-run cache;
failures are never cached.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import time
from dataclasses import dataclass, field

log = logging.getLogger(__name__)

NOERROR = "NOERROR"
NXDOMAIN = "NXDOMAIN"
SERVFAIL = "SERVFAIL"
REFUSED = "REFUSED"
TIMEOUT = "TIMEOUT"
ERROR = "ERROR"

# a.root-servers.net, b..., c... (IPv4) and a.root-servers.net (IPv6): used to
# find out whether this host can query authoritative servers directly.
ROOT_V4 = ["198.41.0.4", "170.247.170.2", "192.33.4.12", "199.7.91.13"]
ROOT_V6 = ["2001:503:ba3e::2:30", "2801:1b8:10::b", "2001:500:2::c"]


@dataclass
class Answer:
    name: str
    rdtype: str
    rcode: str = NOERROR
    records: list[str] = field(default_factory=list)
    cname: str = ""  # final target when the name is (a chain of) CNAME(s)
    chain: list[str] = field(default_factory=list)  # every CNAME hop, in order
    ttl: int | None = None
    ad: bool = False  # resolver says the answer is DNSSEC-validated
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.rcode == NOERROR and bool(self.records)

    @property
    def nodata(self) -> bool:
        return self.rcode == NOERROR and not self.records

    @property
    def nxdomain(self) -> bool:
        return self.rcode == NXDOMAIN

    @property
    def failed(self) -> bool:
        """The lookup itself failed: the answer says nothing about the name."""
        return self.rcode not in (NOERROR, NXDOMAIN)

    def describe_failure(self) -> str:
        return f"{self.rcode}{': ' + self.error if self.error else ''}"


def norm_name(name: str) -> str:
    return str(name).strip().rstrip(".").lower()


def rr_text(rdtype: str, rr) -> str:
    """Presentation form of one rdata, normalized for comparison."""
    import dns.rdatatype

    t = dns.rdatatype.from_text(rdtype) if isinstance(rdtype, str) else rdtype
    if t in (dns.rdatatype.TXT, dns.rdatatype.SPF):
        return b"".join(rr.strings).decode("utf-8", "replace")
    if t in (dns.rdatatype.NS, dns.rdatatype.CNAME, dns.rdatatype.PTR, dns.rdatatype.DNAME):
        return norm_name(rr.target.to_text())
    if t == dns.rdatatype.MX:
        ex = rr.exchange.to_text()
        return f"{rr.preference} {'.' if ex == '.' else norm_name(ex)}"
    if t == dns.rdatatype.SOA:
        return (f"{norm_name(rr.mname.to_text())} {norm_name(rr.rname.to_text())} {rr.serial} {rr.refresh} "
                f"{rr.retry} {rr.expire} {rr.minimum}")
    if t == dns.rdatatype.SRV:
        return f"{rr.priority} {rr.weight} {rr.port} {norm_name(rr.target.to_text())}"
    return rr.to_text()


def answer_from_message(name: str, rdtype: str, msg) -> Answer:
    """Interpret a recursive response: follow the CNAME chain in the answer."""
    import dns.rcode
    import dns.rdatatype

    rcode = dns.rcode.to_text(msg.rcode())
    want = dns.rdatatype.from_text(rdtype)
    cur = norm_name(name)
    chain: list[str] = []
    seen = set()
    while cur not in seen:
        seen.add(cur)
        cn = next((r for r in msg.answer if norm_name(r.name.to_text()) == cur
                   and r.rdtype == dns.rdatatype.CNAME and want != dns.rdatatype.CNAME), None)
        if cn is None:
            break
        cur = norm_name(cn[0].target.to_text())
        chain.append(cur)
    records, ttl = [], None
    for r in msg.answer:
        if norm_name(r.name.to_text()) == cur and r.rdtype == want:
            records += [rr_text(rdtype, rr) for rr in r]
            ttl = r.ttl
    import dns.flags

    if rcode not in (NOERROR, NXDOMAIN):
        return Answer(name, rdtype, rcode if rcode in (SERVFAIL, REFUSED) else ERROR, error=rcode)
    return Answer(name, rdtype, rcode, records, cname=chain[-1] if chain else "", chain=chain, ttl=ttl,
                  ad=bool(msg.flags & dns.flags.AD))


class DnsBackend:
    name = "base"

    async def exchange(self, q, timeout: float):  # pragma: no cover - interface
        """Send one query message to the recursive service; return the response message."""
        raise NotImplementedError


class SystemBackend(DnsBackend):
    """The system resolver's servers (from resolv.conf), or the ones given."""

    name = "system"

    def __init__(self, nameservers: list[str] | None = None, port: int = 53):
        import dns.resolver

        if nameservers:
            self.nameservers = list(nameservers)
        else:
            try:
                self.nameservers = [str(n) for n in dns.resolver.Resolver().nameservers]
            except Exception:  # noqa: BLE001 - no resolv.conf
                self.nameservers = []
            if not self.nameservers:
                self.nameservers = ["127.0.0.1"]
        self.port = port

    async def exchange(self, q, timeout: float):
        import dns.asyncquery
        import dns.flags

        last: Exception | None = None
        for ns in self.nameservers[:3]:
            try:
                resp = await dns.asyncquery.udp(q, ns, timeout=timeout, port=self.port, ignore_unexpected=True)
                if resp.flags & dns.flags.TC:
                    resp = await dns.asyncquery.tcp(q, ns, timeout=timeout, port=self.port)
                return resp
            except Exception as e:  # noqa: BLE001 - try the next server
                last = e
        raise last or OSError("no resolver")


class DohBackend(DnsBackend):
    """DNS-over-HTTPS, RFC 8484 wire format (POST application/dns-message)."""

    name = "doh"

    def __init__(self, http, url: str):
        self.http = http
        self.url = url
        self.nameservers = [url]

    async def exchange(self, q, timeout: float):
        import dns.message

        q.id = 0  # RFC 8484 4.1: cache-friendly
        r = await self.http.source_post(self.url, content=q.to_wire(), timeout=timeout,
                                        headers={"content-type": "application/dns-message",
                                                 "accept": "application/dns-message"})
        if r.status_code != 200:
            raise OSError(f"DoH HTTP {r.status_code}")
        return dns.message.from_wire(r.content)


@dataclass
class Reply:
    """Outcome of one direct query."""

    msg: object | None  # dns.message.Message
    error: str = ""
    elapsed_ms: int = 0
    size: int = 0  # wire size of the response
    tcp: bool = False

    @property
    def ok(self) -> bool:
        return self.msg is not None


class DNS:
    """Caching, concurrency-limited front end."""

    retry_delays: tuple[float, ...] = (0.5, 1.5)

    def __init__(self, backend: DnsBackend, concurrency: int = 64, timeout: float = 5.0, port: int = 53,
                 dnssec_backend: DnsBackend | None = None, fresh_after: float | None = None):
        self.backend = backend
        self.fresh_after = fresh_after  # --fresh: marks recursive questions (the source cache's DNS listener)
        self.dnssec_backend = dnssec_backend or backend  # replaced when the resolver strips DNSSEC
        self.dnssec_fallback: DnsBackend | None = None  # DoH, consulted when an answer lacks signatures
        self.dnssec_note = ""
        self.timeout = timeout
        self.port = port
        self._sem = asyncio.Semaphore(concurrency)
        self._direct_sem = asyncio.Semaphore(48)
        self._cache: dict[tuple, asyncio.Future] = {}
        self.queries = 0
        self.direct_queries = 0

    @property
    def mode(self) -> str:
        return self.backend.name

    @property
    def nameservers(self) -> list[str]:
        return list(getattr(self.backend, "nameservers", []))

    # Recursive ---------------------------------------------------------------

    async def query(self, name: str, rdtype: str, fresh: bool = False) -> Answer:
        key = ("q", norm_name(name), rdtype.upper())
        return await self._cached(key, lambda: self._resolve(key[1], key[2]), fresh,
                                  lambda a: a.failed)

    async def raw(self, name: str, rdtype: str, fresh: bool = False):
        """Full recursive response with DNSSEC records (DO+CD). Returns a
        Message or None when the lookup failed."""
        key = ("raw", norm_name(name), rdtype.upper())
        return await self._cached(key, lambda: self._raw(key[1], key[2]), fresh, lambda m: m is None)

    async def _cached(self, key, make, fresh, is_failure):
        fut = None if fresh else self._cache.get(key)
        if fut is None:
            fut = asyncio.ensure_future(make())
            self._cache[key] = fut
        res = await asyncio.shield(fut)
        if is_failure(res) and self._cache.get(key) is fut:
            del self._cache[key]
        return res

    def _make_query(self, name: str, rdtype: str, dnssec: bool):
        import dns.flags
        import dns.message

        options = []
        if self.fresh_after:
            from .sharedcache import fresh_dns_option

            options = [fresh_dns_option(self.fresh_after)]
        q = dns.message.make_query(name or ".", rdtype, want_dnssec=dnssec, use_edns=0, payload=1232,
                                   options=options)
        # CD on every lookup: a validating resolver then hands over the data of
        # a zone with broken DNSSEC instead of SERVFAIL, so the rest of the
        # analysis can proceed; the DNSSEC check does its own validation.
        q.flags |= dns.flags.RD | dns.flags.CD
        return q

    async def _resolve(self, name: str, rdtype: str) -> Answer:
        delays = (0.0,) + tuple(self.retry_delays)
        ans = Answer(name, rdtype, ERROR)
        for d in delays:
            if d:
                await asyncio.sleep(d)
            async with self._sem:
                self.queries += 1
                try:
                    msg = await self.backend.exchange(self._make_query(name, rdtype, False), self.timeout)
                    ans = answer_from_message(name, rdtype, msg)
                except Exception as e:  # noqa: BLE001
                    n = type(e).__name__
                    ans = Answer(name, rdtype, TIMEOUT if "imeout" in n else ERROR, error=f"{n}: {e}"[:200])
            if ans.rcode not in (TIMEOUT, SERVFAIL, ERROR):
                break
        return ans

    async def _raw(self, name: str, rdtype: str):
        msg = await self._raw_from(self.dnssec_backend, name, rdtype)
        # A caching stub resolver can hand over records without the
        # signatures it holds them with. When an answer carries no RRSIG,
        # ask the DNS-over-HTTPS service too; if that one has signatures,
        # the local resolver can't be trusted for DNSSEC data at all.
        fb = self.dnssec_fallback
        if msg is not None and fb is not None and self.dnssec_backend is not fb and unsigned_response(msg):
            alt = await self._raw_from(fb, name, rdtype)
            if alt is not None and not unsigned_response(alt):
                self.dnssec_backend = fb
                self.dnssec_note = (f"The local resolver returned DNSSEC records without their signatures "
                                    f"({name or '.'} {rdtype}); DNSSEC data was fetched over DNS-over-HTTPS instead.")
                return alt
        return msg

    async def _raw_from(self, backend: DnsBackend, name: str, rdtype: str):
        import dns.rcode

        for d in (0.0,) + tuple(self.retry_delays):
            if d:
                await asyncio.sleep(d)
            async with self._sem:
                self.queries += 1
                try:
                    msg = await backend.exchange(self._make_query(name, rdtype, True), self.timeout)
                    if msg.rcode() in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
                        return msg
                except Exception as e:  # noqa: BLE001
                    log.debug("raw %s %s failed: %s", name, rdtype, e)
        return None

    async def addresses(self, host: str) -> tuple[list[str], list[Answer]]:
        a, aaaa = await asyncio.gather(self.query(host, "A"), self.query(host, "AAAA"))
        ips = [r for r in a.records if is_ip(r)] + [r for r in aaaa.records if is_ip(r)]
        return ips, [a, aaaa]

    async def ptr(self, ip: str) -> Answer:
        import dns.reversename

        return await self.query(dns.reversename.from_address(ip).to_text(), "PTR")

    # Direct ------------------------------------------------------------------

    async def send(self, server: str, q, *, tcp: bool = False, timeout: float | None = None,
                   follow_tc: bool = True, port: int | None = None) -> Reply:
        """Send a prepared query straight to ``server``."""
        import dns.asyncquery
        import dns.flags

        t = timeout or self.timeout
        p = port or self.port
        start = time.monotonic()
        try:
            async with self._direct_sem:
                self.direct_queries += 1
                if tcp:
                    resp = await dns.asyncquery.tcp(q, server, timeout=t, port=p)
                    used_tcp = True
                else:
                    resp = await dns.asyncquery.udp(q, server, timeout=t, port=p, ignore_unexpected=True)
                    used_tcp = False
                    if follow_tc and resp.flags & dns.flags.TC:
                        resp = await dns.asyncquery.tcp(q, server, timeout=t, port=p)
                        used_tcp = True
            ms = int((time.monotonic() - start) * 1000)
            try:
                size = len(resp.to_wire())
            except Exception:  # noqa: BLE001
                size = 0
            return Reply(resp, "", ms, size, used_tcp)
        except Exception as e:  # noqa: BLE001
            n = type(e).__name__
            err = "timeout" if "Timeout" in n else f"{n}: {e}"[:160]
            return Reply(None, err, int((time.monotonic() - start) * 1000))

    async def ask(self, server: str, name: str, rdtype: str, *, dnssec: bool = False, tcp: bool = False,
                  rd: bool = False, timeout: float | None = None, rdclass: str = "IN") -> Reply:
        """Direct query with the usual settings: EDNS0, 1232-byte buffer, no RD."""
        import dns.flags
        import dns.message

        q = dns.message.make_query(name, rdtype, rdclass, use_edns=0, payload=1232, want_dnssec=dnssec)
        if not rd:
            q.flags &= ~dns.flags.RD
        return await self.send(server, q, tcp=tcp, timeout=timeout)


def unsigned_response(msg) -> bool:
    """No RRSIG anywhere in the answer and authority sections. That includes
    an answer with no records and no SOA at all, which no authoritative
    server gives: a stub resolver that dropped what it got."""
    import dns.rdatatype

    sections = list(msg.answer) + list(msg.authority)
    return not any(x.rdtype == dns.rdatatype.RRSIG for x in sections)


def is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def is_public_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def reverse_nibbles(ip: str) -> str:
    addr = ipaddress.ip_address(ip)
    if addr.version == 4:
        return ".".join(reversed(str(addr).split(".")))
    return ".".join(reversed(addr.packed.hex()))


async def probe_network(dns_: DNS, roots_v4: list[str], roots_v6: list[str], timeout: float = 4.0) -> dict:
    """Can this host talk to authoritative servers directly?

    A root server must answer ". SOA" (no recursion) authoritatively. A
    network that blocks port 53 gives timeouts; one that intercepts it
    (transparent DNS proxies) answers without the AA bit or with nothing.
    """
    import dns.flags
    import dns.rdatatype

    async def one(ip: str, tcp: bool) -> str:
        r = await dns_.ask(ip, ".", "SOA", tcp=tcp, timeout=timeout)
        if not r.ok:
            return "blocked"
        if r.msg.flags & dns.flags.AA and any(x.rdtype == dns.rdatatype.SOA for x in r.msg.answer):
            return "ok"
        return "intercepted"

    async def family(ips: list[str], tcp: bool) -> str:
        results = []
        for ip in ips[:3]:
            res = await one(ip, tcp)
            if res == "ok":
                return "ok"
            results.append(res)
        return "intercepted" if "intercepted" in results else "blocked"

    udp4, tcp4, udp6 = await asyncio.gather(family(roots_v4, False), family(roots_v4, True),
                                            family(roots_v6, False))
    return {"udp": udp4, "tcp": tcp4, "ipv6": udp6}


# Well-known public recursive resolvers (the local resolver being one of them
# matters for nothing here except being noted in the output).
PUBLIC_RESOLVERS = {
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220",
}
