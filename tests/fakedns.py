"""A small DNS universe on loopback addresses, for tests that need direct
queries: authoritative servers (UDP and TCP) serving signed zones, with
switchable misbehaviour, and a recursive resolver that iterates from the
fake root.

Every server listens on the same port at a different 127.0.0.x address,
which is what the tool's ``dns_port`` setting expects.
"""

from __future__ import annotations

import datetime as dt
import socket
import socketserver
import struct
import threading
from dataclasses import dataclass, field

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset
import dns.zone
from cryptography.hazmat.primitives.asymmetric import ec


def free_port() -> int:
    for _ in range(50):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        try:
            t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            t.bind(("127.0.0.1", port))
            t.close()
            return port
        except OSError:
            continue
    raise RuntimeError("no free port")


def make_zone(origin: str, text: str) -> dns.zone.Zone:
    return dns.zone.from_text(text, origin=origin, relativize=False, check_origin=True)


def gen_keys():
    ksk_priv = ec.generate_private_key(ec.SECP256R1())
    zsk_priv = ec.generate_private_key(ec.SECP256R1())
    ksk = dns.dnssec.make_dnskey(ksk_priv.public_key(), dns.dnssec.Algorithm.ECDSAP256SHA256, flags=257)
    zsk = dns.dnssec.make_dnskey(zsk_priv.public_key(), dns.dnssec.Algorithm.ECDSAP256SHA256, flags=256)
    return [(ksk_priv, ksk), (zsk_priv, zsk)]


def sign(zone: dns.zone.Zone, keys, inception=None, expiration=None) -> None:
    now = dt.datetime.now(dt.timezone.utc)
    with zone.writer() as txn:
        dns.dnssec.sign_zone(zone, txn, keys=keys, inception=inception or now - dt.timedelta(days=1),
                             expiration=expiration or now + dt.timedelta(days=14))


def ds_for(origin: str, keys) -> str:
    ksk = keys[0][1]
    return dns.dnssec.make_ds(origin, ksk, "SHA256").to_text()


@dataclass
class Behaviour:
    refuse: bool = False  # answer REFUSED to everything (lame)
    open_recursion: bool = False
    axfr: bool = False
    version: str = ""  # version.bind answer
    drop_edns1: bool = False
    edns1_noerror: bool = False  # answer EDNS version 1 normally (non-compliant)
    no_tcp: bool = False
    serial_offset: int = 0
    drop_nxdomain: bool = False


@dataclass
class Universe:
    port: int
    zones: dict[str, dns.zone.Zone] = field(default_factory=dict)  # served by ip
    servers: dict[str, list[str]] = field(default_factory=dict)  # ip -> zone origins
    behaviour: dict[str, Behaviour] = field(default_factory=dict)
    _threads: list = field(default_factory=list)
    _servers: list = field(default_factory=list)

    def serve(self, ip: str, *origins: str, behaviour: Behaviour | None = None) -> None:
        self.servers[ip] = list(origins)
        self.behaviour[ip] = behaviour or Behaviour()

    # Answering --------------------------------------------------------------

    def answer(self, ip: str, wire: bytes, tcp: bool) -> list[bytes]:
        try:
            q = dns.message.from_wire(wire)
        except Exception:  # noqa: BLE001
            return []
        b = self.behaviour.get(ip, Behaviour())
        if ip == RESOLVER_IP:
            return [self.recurse(q).to_wire(max_size=65535 if tcp else self._limit(q))]
        if tcp and b.no_tcp:
            return []
        if q.edns > 0:
            if b.drop_edns1:
                return []
            if not b.edns1_noerror:
                r = dns.message.make_response(q)
                r.use_edns(0, 0, 1232)
                r.set_rcode(dns.rcode.BADVERS)
                return [r.to_wire()]
        qn, qt = q.question[0].name, q.question[0].rdtype
        if q.question[0].rdclass == dns.rdataclass.CH:
            r = dns.message.make_response(q)
            if b.version and qn.to_text().lower() == "version.bind.":
                r.answer.append(dns.rrset.from_text(qn, 0, "CH", "TXT", f'"{b.version}"'))
            else:
                r.set_rcode(dns.rcode.REFUSED)
            return [r.to_wire()]
        if b.refuse:
            r = dns.message.make_response(q)
            r.set_rcode(dns.rcode.REFUSED)
            return [r.to_wire()]
        if qt == dns.rdatatype.AXFR:
            return self.axfr(ip, q, b)
        r = self.authoritative(ip, q, b)
        if r is None:
            return []
        try:
            return [r.to_wire(max_size=65535 if tcp else self._limit(q))]
        except dns.exception.TooBig:
            r2 = dns.message.make_response(q)
            r2.flags |= dns.flags.TC
            return [r2.to_wire()]

    @staticmethod
    def _limit(q) -> int:
        return max(512, q.payload) if q.edns >= 0 else 512

    def _zone_for(self, ip: str, qn: dns.name.Name):
        best = None
        for o in self.servers.get(ip, []):
            on = dns.name.from_text(o)
            if qn.is_subdomain(on) and (best is None or len(on) > len(best)):
                best = on
        return best

    def authoritative(self, ip: str, q, b: Behaviour):
        qn, qt = q.question[0].name, q.question[0].rdtype
        r = dns.message.make_response(q)
        r.flags &= ~dns.flags.RA
        do = q.ednsflags & dns.flags.DO
        if q.edns >= 0:
            r.use_edns(0, do, 1232)
        origin = self._zone_for(ip, qn)
        if origin is None:
            if b.open_recursion and q.flags & dns.flags.RD:
                r.flags |= dns.flags.RA
                r.answer.append(dns.rrset.from_text(qn, 300, "IN", "A", "192.0.2.1"))
                return r
            r.set_rcode(dns.rcode.REFUSED)
            return r
        zone = self.zones[origin.to_text()]
        # Delegations below the apex.
        n = qn
        while n != origin:
            node = zone.get_node(n)
            if node and node.get_rdataset(dns.rdataclass.IN, dns.rdatatype.NS) and not (
                    n == qn and qt == dns.rdatatype.DS):
                ns = node.get_rdataset(dns.rdataclass.IN, dns.rdatatype.NS)
                r.authority.append(dns.rrset.from_rdata_list(n, ns.ttl, list(ns)))
                if do:
                    self._add(r.authority, zone, n, dns.rdatatype.DS, sigs=True)
                for rd in ns:
                    self._glue(r, zone, rd.target)
                return r
            n = n.parent()
        r.flags |= dns.flags.AA
        node = zone.get_node(qn)
        if node is None and qn.parent() != dns.name.root:
            wc = zone.get_node(dns.name.Name((b"*",) + qn.parent().labels))
            if wc is not None:  # wildcard synthesis (one level)
                rds = wc.get_rdataset(dns.rdataclass.IN, qt)
                if rds is not None:
                    r.answer.append(dns.rrset.from_rdata_list(qn, rds.ttl, list(rds)))
                    return r
                self._soa(r, zone, origin, do, b)
                return r
        if node is None:
            if b.drop_nxdomain:
                return None
            r.set_rcode(dns.rcode.NXDOMAIN)
            self._soa(r, zone, origin, do, b)
            if do:
                self._cover(r, zone, qn)
            return r
        cname = node.get_rdataset(dns.rdataclass.IN, dns.rdatatype.CNAME)
        if cname and qt not in (dns.rdatatype.CNAME, dns.rdatatype.NSEC, dns.rdatatype.RRSIG):
            r.answer.append(dns.rrset.from_rdata_list(qn, cname.ttl, list(cname)))
            if do:
                self._add(r.answer, zone, qn, dns.rdatatype.CNAME, only_sigs=True)
            return r
        if qt == dns.rdatatype.ANY:
            for rds in node:
                r.answer.append(dns.rrset.from_rdata_list(qn, rds.ttl, list(rds)))
            return r
        rds = node.get_rdataset(dns.rdataclass.IN, qt)
        if rds is None:
            self._soa(r, zone, origin, do, b)
            if do:
                self._add(r.authority, zone, qn, dns.rdatatype.NSEC, sigs=True)
            return r
        rrset = dns.rrset.from_rdata_list(qn, rds.ttl, list(rds))
        if qt == dns.rdatatype.SOA and b.serial_offset:
            rrset = dns.rrset.from_rdata_list(qn, rds.ttl, [rds[0].replace(serial=rds[0].serial + b.serial_offset)])
        r.answer.append(rrset)
        if do:
            self._add(r.answer, zone, qn, qt, only_sigs=True)
        return r

    def _add(self, section, zone, name, rdtype, sigs=False, only_sigs=False):
        node = zone.get_node(name)
        if node is None:
            return
        if not only_sigs:
            rds = node.get_rdataset(dns.rdataclass.IN, rdtype)
            if rds is None:
                return
            section.append(dns.rrset.from_rdata_list(name, rds.ttl, list(rds)))
        if sigs or only_sigs:
            sig = node.get_rdataset(dns.rdataclass.IN, dns.rdatatype.RRSIG, rdtype)
            if sig is not None:
                rr = dns.rrset.RRset(name, dns.rdataclass.IN, dns.rdatatype.RRSIG, rdtype)
                rr.update(sig)
                section.append(rr)

    def _soa(self, r, zone, origin, do, b):
        soa = zone.get_node(origin).get_rdataset(dns.rdataclass.IN, dns.rdatatype.SOA)
        r.authority.append(dns.rrset.from_rdata_list(origin, soa.ttl, list(soa)))
        if do:
            self._add(r.authority, zone, origin, dns.rdatatype.SOA, only_sigs=True)

    def _cover(self, r, zone, qn):
        names = sorted(n for n, node in zone.items() if node.get_rdataset(dns.rdataclass.IN, dns.rdatatype.NSEC))
        prev = names[-1]
        for n in names:
            if n < qn:
                prev = n
        self._add(r.authority, zone, prev, dns.rdatatype.NSEC, sigs=True)

    def _glue(self, r, zone, target):
        node = zone.get_node(target)
        if node is None:
            return
        for t in (dns.rdatatype.A, dns.rdatatype.AAAA):
            rds = node.get_rdataset(dns.rdataclass.IN, t)
            if rds is not None:
                r.additional.append(dns.rrset.from_rdata_list(target, rds.ttl, list(rds)))

    def axfr(self, ip, q, b):
        r = dns.message.make_response(q)
        origin = self._zone_for(ip, q.question[0].name)
        if not b.axfr or origin is None or origin != q.question[0].name:
            r.set_rcode(dns.rcode.REFUSED)
            return [r.to_wire()]
        zone = self.zones[origin.to_text()]
        soa = zone.get_node(origin).get_rdataset(dns.rdataclass.IN, dns.rdatatype.SOA)
        r.flags |= dns.flags.AA
        r.answer.append(dns.rrset.from_rdata_list(origin, soa.ttl, list(soa)))
        for name, node in zone.items():
            for rds in node:
                if rds.rdtype in (dns.rdatatype.SOA, dns.rdatatype.RRSIG, dns.rdatatype.NSEC):
                    continue
                r.answer.append(dns.rrset.from_rdata_list(name, rds.ttl, list(rds)))
        r.answer.append(dns.rrset.from_rdata_list(origin, soa.ttl, list(soa)))
        return [r.to_wire(max_size=65535)]

    # A tiny iterative resolver ---------------------------------------------

    def recurse(self, q, depth: int = 0):
        qn, qt = q.question[0].name, q.question[0].rdtype
        do = bool(q.ednsflags & dns.flags.DO)
        resp = dns.message.make_response(q)
        resp.flags |= dns.flags.RA
        resp.flags &= ~dns.flags.AA
        if q.edns >= 0:
            resp.use_edns(0, dns.flags.DO if do else 0, 1232)
        answers, rcode, authority = [], dns.rcode.NOERROR, []
        name = qn
        for _ in range(8):
            r = self._iterate(name, qt, do, depth)
            if r is None:
                resp.set_rcode(dns.rcode.SERVFAIL)
                return resp
            answers += list(r.answer)
            rcode, authority = r.rcode(), list(r.authority)
            cn = next((x for x in r.answer if x.name == name and x.rdtype == dns.rdatatype.CNAME), None)
            if cn is None or qt == dns.rdatatype.CNAME or any(x.rdtype == qt for x in r.answer):
                break
            name = cn[0].target
        resp.answer = answers
        resp.authority = authority
        resp.set_rcode(rcode)
        return resp

    def _ask(self, ip, name, qt, do):
        q = dns.message.make_query(name, qt, use_edns=0, payload=4096, want_dnssec=do)
        q.flags &= ~dns.flags.RD
        out = self.answer(ip, q.to_wire(), True)
        if not out:
            return None
        return dns.message.from_wire(out[0])

    def _iterate(self, name, qt, do, depth):
        servers = [ROOT_IP]
        for _ in range(10):
            r = None
            for ip in servers:
                r = self._ask(ip, name, qt, do)
                if r is not None and r.rcode() != dns.rcode.REFUSED:
                    break
            if r is None or r.rcode() == dns.rcode.REFUSED:
                return None
            if r.flags & dns.flags.AA or r.rcode() == dns.rcode.NXDOMAIN or r.answer:
                return r
            ns = next((x for x in r.authority if x.rdtype == dns.rdatatype.NS), None)
            if ns is None:
                return r
            glue = [rd.address for x in r.additional if x.rdtype == dns.rdatatype.A for rd in x]
            if not glue and depth < 3:
                for rd in ns:
                    g = self.recurse(dns.message.make_query(rd.target, "A"), depth + 1)
                    glue += [a.address for x in g.answer if x.rdtype == dns.rdatatype.A for a in x]
            if not glue:
                return None
            servers = glue
        return None

    # Running ------------------------------------------------------------------

    def start(self) -> None:
        universe = self

        class UDP(socketserver.BaseRequestHandler):
            def handle(self):
                data, sock = self.request
                ip = self.server.server_address[0]
                for out in universe.answer(ip, data, False):
                    sock.sendto(out, self.client_address)

        class TCP(socketserver.BaseRequestHandler):
            def handle(self):
                ip = self.server.server_address[0]
                try:
                    while True:
                        hdr = self.request.recv(2)
                        if len(hdr) < 2:
                            return
                        (ln,) = struct.unpack("!H", hdr)
                        data = b""
                        while len(data) < ln:
                            chunk = self.request.recv(ln - len(data))
                            if not chunk:
                                return
                            data += chunk
                        outs = universe.answer(ip, data, True)
                        if not outs:
                            return
                        for out in outs:
                            self.request.sendall(struct.pack("!H", len(out)) + out)
                except OSError:
                    return

        socketserver.ThreadingUDPServer.allow_reuse_address = True
        socketserver.ThreadingTCPServer.allow_reuse_address = True
        for ip in list(self.servers) + [RESOLVER_IP]:
            u = socketserver.ThreadingUDPServer((ip, self.port), UDP)
            t = socketserver.ThreadingTCPServer((ip, self.port), TCP)
            for srv in (u, t):
                srv.daemon_threads = True
                th = threading.Thread(target=srv.serve_forever, daemon=True)
                th.start()
                self._threads.append(th)
                self._servers.append(srv)

    def stop(self) -> None:
        for s in self._servers:
            s.shutdown()
            s.server_close()


ROOT_IP = "127.0.0.2"
RESOLVER_IP = "127.0.0.1"
