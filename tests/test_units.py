"""Unit tests that need no network."""

import io
import json

import dns.rdata
import dns.rdataclass
import dns.rdatatype
import pytest

from dnschecker import BANNER
from dnschecker.checks import caa, dnssec, soa
from dnschecker.checks.domain import _norm_status
from dnschecker.checks.records import bad_address
from dnschecker.cli import build_parser, main, output_format
from dnschecker.data.takeover import match_dns_provider, match_service
from dnschecker.dns import answer_from_message
from dnschecker.domains import in_domain, is_hostname, normalize, org_domain, prepare
from dnschecker.models import CheckResult, DomainReport, Status, new_check, worst
from dnschecker.output import console, csvout, jsonout


def test_domain_handling():
    assert normalize("https://WWW.Example.COM/path") == "www.example.com"
    assert normalize("user@example.org") == "example.org"
    good, bad = prepare(["example.com", "bad..name", "example.com", "a.b.example.co.uk"])
    assert good == ["example.com", "a.b.example.co.uk"] and bad == ["bad..name"]
    assert org_domain("a.b.example.co.uk") == "example.co.uk"
    assert in_domain("a.example.com", "example.com") and not in_domain("aexample.com", "example.com")
    assert is_hostname("ns1.example.com") and not is_hostname("_dmarc.example.com")
    assert is_hostname("_dmarc.example.com", allow_underscore=True)


def test_status_order():
    assert worst([Status.PASS, Status.INFO, Status.WARN]) == Status.WARN
    assert worst([Status.ERROR, Status.INFO]) == Status.ERROR
    assert worst([Status.FAIL, Status.ERROR]) == Status.FAIL
    c = new_check("dnssec")
    c.info("x", "y")
    assert c.status == Status.INFO
    assert c.findings[0].id == "dnssec.x"


def test_registry_status_normalization():
    assert _norm_status("clientTransferProhibited https://icann.org/epp#clientTransferProhibited") == \
        "client transfer prohibited"
    assert _norm_status("client transfer prohibited") == "client transfer prohibited"
    assert _norm_status("serverHold") == "server hold"


def test_caa_parsing():
    assert caa.parse_caa('0 issue "letsencrypt.org"') == (0, "issue", "letsencrypt.org")
    assert caa.parse_caa('128 tbs "x"') == (128, "tbs", "x")
    ca, params, err = caa.parse_issue("ca.example; accounturi=https://ca.example/acct/1")
    assert ca == "ca.example" and params == {"accounturi": "https://ca.example/acct/1"} and not err
    assert caa.parse_issue(";")[0] == ""
    assert caa.parse_issue("not a domain!")[2]


def test_soa_helpers():
    assert soa.rname_to_email("hostmaster.example.com") == "hostmaster@example.com"
    assert soa.rname_to_email(r"john\.doe.example.com") == "john.doe@example.com"
    c = CheckResult("soa", "SOA")
    soa.timer_findings(c, {"serial": 1, "refresh": 900, "retry": 900, "expire": 1800, "minimum": 60})
    ids = {f.id.split(".", 1)[1] for f in c.findings}
    assert {"retry", "expire", "serial_format", "minimum", "refresh"} <= ids


def test_bad_address():
    assert bad_address("10.1.2.3") and bad_address("127.0.0.1") and bad_address("fe80::1")
    assert bad_address("192.0.2.1")  # documentation range
    assert not bad_address("8.8.8.8")


def test_takeover_fingerprints():
    assert match_service("bucket.s3.amazonaws.com").name == "AWS S3"
    assert match_service("bucket.s3-website-eu-west-1.amazonaws.com").name == "AWS S3"
    assert match_service("myapp.azurewebsites.net").nxdomain
    assert match_service("user.github.io").fingerprint
    assert match_service("example.com") is None
    assert match_service("ec2-1-2-3-4.compute.amazonaws.com") is None
    assert match_dns_provider("ns-123.awsdns-45.com") == "AWS Route 53"
    assert match_dns_provider("ns1-01.azure-dns.com") == "Azure DNS"
    assert match_dns_provider("ns1.example.com") == ""


def test_nsec3_grading():
    c = CheckResult("dnssec", "DNSSEC")
    dnssec._grade_nsec3(c, "example.com", 150, b"\xab", True)
    st = {f.id.split(".", 1)[1]: f.status for f in c.findings}
    assert st["nsec3_iterations"] == Status.FAIL and st["nsec3_salt"] == Status.INFO
    assert st["nsec3_opt_out"] == Status.INFO
    c = CheckResult("dnssec", "DNSSEC")
    dnssec._grade_nsec3(c, "example.com", 0, b"", False)
    assert not c.findings


def test_nsec3_cover():
    assert dnssec._covers_hash("a", "c", "b")
    assert not dnssec._covers_hash("a", "c", "d")
    assert dnssec._covers_hash("x", "b", "z")  # wraps
    assert dnssec._covers_hash("x", "b", "a")


def test_key_bits_and_anchors():
    from cryptography.hazmat.primitives.asymmetric import rsa

    import dns.dnssec

    k = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    dk = dns.dnssec.make_dnskey(k.public_key(), dns.dnssec.Algorithm.RSASHA256)
    assert dnssec.key_bits(dk) == 1024
    anchors = dnssec.load_anchors()
    assert {a.key_tag for a in anchors} == {20326, 38696}


def test_ds_matching():
    from cryptography.hazmat.primitives.asymmetric import ec

    import dns.dnssec

    priv = ec.generate_private_key(ec.SECP256R1())
    key = dns.dnssec.make_dnskey(priv.public_key(), dns.dnssec.Algorithm.ECDSAP256SHA256, flags=257)
    ds = dns.dnssec.make_ds("example.com.", key, "SHA256")
    assert dnssec.ds_matches("example.com", ds, key)
    assert not dnssec.ds_matches("example.net", ds, key)


def test_answer_from_message_follows_cname():
    import dns.message

    q = dns.message.make_query("www.example.com", "A")
    r = dns.message.make_response(q)
    r.answer.append(dns.rrset.from_text("www.example.com.", 300, "IN", "CNAME", "edge.cdn.test."))
    r.answer.append(dns.rrset.from_text("edge.cdn.test.", 60, "IN", "A", "192.0.2.7"))
    a = answer_from_message("www.example.com", "A", r)
    assert a.ok and a.records == ["192.0.2.7"] and a.chain == ["edge.cdn.test"] and a.ttl == 60


def _report() -> DomainReport:
    rep = DomainReport(domain="example.com", evaluated_utc="2026-11-29T00:00:00+00:00", zone="example.com")
    c = new_check("dnssec")
    c.fail("ds_mismatch", "No DS record matches")
    c.data.update(status="bogus", chain=[{"zone": ".", "status": "secure", "ds": []},
                                          {"zone": "example.com", "status": "bogus", "ds": [
                                              {"tag": 1, "algorithm": 13, "digest_type": 2}]}])
    rep.checks["dnssec"] = c
    n = new_check("nameservers")
    n.ok("valid", "fine")
    n.data["hosts"] = ["ns1.example.com", "ns2.example.com"]
    rep.checks["nameservers"] = n
    return rep


def test_csv_json_console_outputs():
    rep = _report()
    buf = io.StringIO()
    csvout.write(buf, [rep])
    lines = buf.getvalue().splitlines()
    assert lines[0].startswith("input_index,domain,zone")
    assert "dnssec_state" in lines[0] and "bogus" in lines[1] and "ns1.example.com ns2.example.com" in lines[1]
    buf = io.StringIO()
    jsonout.write(buf, [rep], network={"udp": "ok"})
    doc = json.loads(buf.getvalue())
    assert doc["tool"] == BANNER and doc["domains"][0]["overall_status"] == "FAIL"
    assert doc["domains"][0]["checks"]["dnssec"]["findings"][0]["id"] == "dnssec.ds_mismatch"
    from rich.console import Console

    out = Console(file=io.StringIO(), width=120, force_terminal=False)
    console.render(out, [rep, rep])
    text = out.file.getvalue()
    assert "example.com" in text and "Summary" in text and "No DS record matches" in text


def test_cli_parsing_and_exit_codes(capsys):
    args = build_parser().parse_args(["example.com", "-o", "out.json"])
    assert output_format(args) == "json"
    assert main([]) == 2
    with pytest.raises(SystemExit):
        main(["--version"])
    assert BANNER in capsys.readouterr().out


def test_banner_plain_when_not_terminal():
    from rich.console import Console

    from dnschecker import banner

    buf = io.StringIO()
    banner.render(Console(file=buf, force_terminal=False))
    assert buf.getvalue().strip() == BANNER


def test_rdata_imports():
    rd = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.CAA, '0 issue "ca.test"')
    assert rd.tag == b"issue"


def test_dnssec_fallback_when_resolver_drops_signatures():
    import asyncio

    import dns.message
    import dns.rrset

    from dnschecker.dns import DNS, DnsBackend, unsigned_response

    def answer(q, signed):
        r = dns.message.make_response(q)
        r.answer.append(dns.rrset.from_text("com.", 86400, "IN", "DS", "19718 13 2 " + "AB" * 32))
        if signed:
            r.answer.append(dns.rrset.from_text("com.", 86400, "IN", "RRSIG",
                                                "DS 8 1 86400 20261212000000 20261129000000 20326 . AAAA"))
        return r

    class Stub(DnsBackend):
        name = "system"

        def __init__(self, signed):
            self.signed = signed
            self.asked = 0

        async def exchange(self, q, timeout):
            self.asked += 1
            return answer(q, self.signed)

    stripping, doh = Stub(False), Stub(True)
    doh.name = "doh"
    d = DNS(stripping)
    d.dnssec_fallback = doh
    msg = asyncio.run(d.raw("com", "DS"))
    assert not unsigned_response(msg)
    assert d.dnssec_backend is doh and "without their signatures" in d.dnssec_note
    # An empty answer (no records, no SOA) is re-asked too.
    class Empty(DnsBackend):
        name = "system"

        async def exchange(self, q, timeout):
            return dns.message.make_response(q)

    e = DNS(Empty())
    e.dnssec_fallback = doh
    assert not unsigned_response(asyncio.run(e.raw("com", "DS")))
    # A genuinely unsigned answer stays with the resolver.
    plain = DNS(Stub(False))
    plain.dnssec_fallback = Stub(False)
    asyncio.run(plain.raw("example.com", "A"))
    assert plain.dnssec_backend is plain.backend and not plain.dnssec_note


def test_registration_state_special_names():
    import asyncio

    from dnschecker.config import Settings
    from dnschecker.context import RunState
    from dnschecker.dns import DNS, NXDOMAIN, Answer, DnsBackend
    from dnschecker.lookups import registration_state

    class NoTld(DnsBackend):
        name = "system"

    d = DNS(NoTld())

    async def fake_query(name, rdtype, fresh=False):
        return Answer(name, rdtype, NXDOMAIN)

    d.query = fake_query
    s = Settings()
    s.rdap = False
    run = RunState(settings=s, dns=d, http=None)
    assert asyncio.run(registration_state(run, "ms123.msv1.invalid"))[0] == "reserved"
    assert asyncio.run(registration_state(run, "x.marketplace.aws.acme", owner="acme.com"))[0] == "own_tld"
    assert asyncio.run(registration_state(run, "dorms-1.sunet"))[0] == "internal"


def test_claimability_by_name_shape():
    from dnschecker.data.takeover import claimability

    def st(t):
        return claimability(t)[1]

    assert st("myapp.azurewebsites.net") == "vulnerable"
    assert st("app.my-ase.p.azurewebsites.net") == "edge"  # needs a whole App Service Environment
    assert st("app-fhg7esd2etdvf2dt.eastus2-01.azurewebsites.net") == "none"  # random hash
    assert st("label.eastus.cloudapp.azure.com") == "vulnerable"
    assert st("020d249c-1ab9-4585-b2cd-abd373eb016c.cloudapp.net") == "none"  # generated GUID
    assert st("prof.trafficmanager.net") == "vulnerable"
    assert st("a.b.trafficmanager.net") == "none"
    assert st("env.us-east-1.elasticbeanstalk.com") == "vulnerable"
    assert st("env.abc123xyz.us-east-1.elasticbeanstalk.com") == "none"  # random ID
    assert st("endpoint.azureedge.net") == "none"  # retired service
    assert st("example.com") == "none"
