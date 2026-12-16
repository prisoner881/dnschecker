"""The optional source cache: public sources go through it, the domain's own servers never do."""
import asyncio

import httpx
import pytest

from dnschecker.config import Settings
from dnschecker.http import Http, source_cache_problem
from dnschecker.whois import Whois


def wired(through_cache):
    http = Http(source_proxy="http://127.0.0.1:3128")
    seen = []

    def client(name, answer):
        def handle(request):
            seen.append((name, request.url.host))
            return answer(request)
        return httpx.AsyncClient(transport=httpx.MockTransport(handle))

    http.source, http.client = client("cache", through_cache), client("direct", lambda r: httpx.Response(200, text="d"))
    return http, seen


def test_sources_go_through_the_cache_and_the_domains_servers_never():
    async def t():
        http, seen = wired(lambda r: httpx.Response(200, text="c"))
        assert (await http.source_get("https://rdap.org/domain/example.com")).text == "c"
        assert (await http.client.get("https://mta-sts.example.com/.well-known/mta-sts.txt")).text == "d"
        assert seen == [("cache", "rdap.org"), ("direct", "mta-sts.example.com")]
    asyncio.run(t())


def test_a_host_the_cache_refuses_is_asked_directly_from_then_on():
    def refuse(r):
        raise httpx.ProxyError("403 Forbidden")

    async def t():
        http, seen = wired(refuse)
        for _ in range(2):
            assert (await http.source_get("https://rdap.keyed.example/x")).text == "d"
        assert seen == [("cache", "rdap.keyed.example"), ("direct", "rdap.keyed.example"), ("direct", "rdap.keyed.example")]
    asyncio.run(t())


def test_a_cache_that_is_down_is_a_failure_not_a_way_around_it():
    def down(r):
        raise httpx.ConnectError("refused")

    async def t():
        http, seen = wired(down)
        with pytest.raises(httpx.ConnectError):
            await http.source_get("https://rdap.org/domain/example.com")
        assert seen == [("cache", "rdap.org")]
    asyncio.run(t())


def test_without_the_setting_nothing_changes():
    assert Http().source is None
    assert (Settings().source_proxy, Settings().source_ca) == ("", "")


class Writer:
    def __init__(self):
        self.sent, self.closed = b"", False

    def write(self, data):
        self.sent += data

    async def drain(self):
        pass

    def close(self):
        self.closed = True


@pytest.mark.parametrize("status, works", [(b"200 Connection Established", True), (b"403 Forbidden", False)])
def test_whois_goes_through_the_cache(monkeypatch, status, works):
    asked, writer = [], Writer()

    async def connect(host, port):
        asked.append((host, port))
        reader = asyncio.StreamReader()
        reader.feed_data(b"HTTP/1.1 " + status + b"\r\n\r\nDomain Name: EXAMPLE.COM\r\n")
        reader.feed_eof()
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", connect)
    monkeypatch.setattr("dnschecker.whois.SPACING", 0)
    text = asyncio.run(Whois(proxy="http://127.0.0.1:3128").query("whois.registry.example", "example.com"))
    assert asked == [("127.0.0.1", 3128)] and writer.sent.startswith(b"CONNECT whois.registry.example:43 ")
    assert text == ("Domain Name: EXAMPLE.COM\r\n" if works else None)


def test_problems_are_found_before_a_run(tmp_path, monkeypatch):
    import socket

    def refused(*a, **k):
        raise ConnectionRefusedError

    monkeypatch.setattr(socket, "create_connection", refused)
    assert "not an address" in source_cache_problem("127.0.0.1:3128")
    assert "no such file" in source_cache_problem("http://127.0.0.1:3128", str(tmp_path / "none.pem"))
    assert "does not answer" in source_cache_problem("http://127.0.0.1:3128")


def test_ttls_come_from_the_zones_own_servers():
    """A cache (sourcecache, or the system's) reports the time left, not the zone's TTL."""
    import dns.flags
    import dns.message
    import dns.rrset

    from dnschecker.checks.records import authoritative_ttls
    from dnschecker.dns import Reply

    class FakeDNS:
        async def ask(self, ip, name, rdtype, **kw):
            q = dns.message.make_query(name, rdtype)
            r = dns.message.make_response(q)
            if ip == "192.0.2.1":  # a lame server first
                return Reply(r)
            r.flags |= dns.flags.AA
            if rdtype == "NS":
                r.answer.append(dns.rrset.from_text(name, 86400, "IN", "NS", "ns1.example.com."))
            elif rdtype == "A":
                r.answer.append(dns.rrset.from_text(name, 300, "IN", "A", "192.0.2.80"))
            return Reply(r)

    class Ctx:
        facts = {"ns_ips": {"ns1.example.com": ["192.0.2.1", "192.0.2.2"]}}
        dns = FakeDNS()

    got = asyncio.run(authoritative_ttls(Ctx(), [("example.com", "NS"), ("example.com", "A"), ("example.com", "MX")]))
    assert got == {("example.com", "NS"): 86400, ("example.com", "A"): 300}


def test_takeover_pages_go_through_the_web_port_when_set():
    async def t():
        http = Http(source_proxy="http://127.0.0.1:3128", web_proxy="http://127.0.0.1:3129")
        seen = []

        def web(request):
            seen.append((request.url.host, request.url.path))
            if request.url.host == "dead.example":
                return httpx.Response(502, text="no connection", headers={"X-Source-Cache": "ERROR"})
            if request.url.path == "/":
                return httpx.Response(302, headers={"Location": "/home"})
            return httpx.Response(200, text="There isn't a GitHub Pages site here.")

        http.web = httpx.AsyncClient(transport=httpx.MockTransport(web))
        r = await http.web_get("https://x.example/", follow_redirects=True)
        assert "GitHub Pages" in r.text and seen == [("x.example", "/"), ("x.example", "/home")]
        with pytest.raises(httpx.ConnectError):  # the cache's error is no answer, not the site's 502
            await http.web_get("https://dead.example/")
    asyncio.run(t())
