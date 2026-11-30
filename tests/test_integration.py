"""End-to-end runs against the fake DNS universe, direct queries enabled."""

import pytest
import universe as U
from fakedns import Behaviour


@pytest.fixture(scope="module")
def healthy():
    u, anchors = U.build(extra="old IN CNAME gone.nothere.test.\nintranet IN A 10.0.0.5\n"
                               "_ldap._tcp.dc._msdcs IN SRV 0 100 389 dc1.example.test.\n"
                               "lan1 IN CNAME printer.sunet.\nlan2 IN CNAME scanner.sunet.\n"
                               "stale IN CNAME gone.example.test.\n"
                               "portal IN CNAME https\\://vendor.example/logon.html.")
    rep, run = U.check(u, anchors)
    yield rep, run
    u.stop()


def test_network_probe(healthy):
    _, run = healthy
    assert run.network["udp"] == "ok" and run.network["tcp"] == "ok"
    assert run.dnssec_source == "resolver"


def test_dnssec_chain_secure(healthy):
    rep, _ = healthy
    d = rep.checks["dnssec"]
    assert d.data["status"] == "secure"
    assert [z["zone"] for z in d.data["chain"]] == [".", "test", "example.test"]
    assert "secure" in U.ids(d)
    assert "nsec_walkable" in U.ids(d)
    assert rep.signed is True


def test_delegation_and_servers(healthy):
    rep, _ = healthy
    assert U.status_of(rep.checks["delegation"], "match") == "PASS"
    assert rep.checks["delegation"].data["parent_ns"] == ["ns1.example.test", "ns2.example.test"]
    s = rep.checks["servers"]
    assert "valid" in U.ids(s)
    rows = s.data["servers"]
    assert all(r["aa"] and r["tcp"] and r["edns1"] == "ok" and r["edns_opt"] == "ok" for r in rows)
    assert all(r["nxdomain"]["rcode"] == "NXDOMAIN" and r["nxdomain"]["soa"] for r in rows)
    assert U.status_of(rep.checks["consistency"], "consistent") == "PASS"


def test_hostnames_and_takeover(healthy):
    rep, _ = healthy
    h = rep.checks["hostnames"]
    names = {x["name"] for x in h.data["hosts"]}
    assert {"intranet.example.test", "old.example.test", "www.example.test"} <= names
    assert h.data["by_source"].get("NSEC walk", 0) >= 5
    assert "private_addresses" in U.ids(h)
    assert U.status_of(h, "internal_srv") == "WARN"
    t = rep.checks["takeover"]
    assert U.status_of(t, "unregistered_target") == "FAIL"
    risks = {f["name"]: f["risk"] for f in t.data["findings"]}
    assert risks["old.example.test"] == "unregistered_target"
    assert risks["lan1.example.test"] == risks["lan2.example.test"] == "internal_target"
    assert risks["stale.example.test"] == "dangling"
    internal = [f for f in t.findings if f.id == "takeover.internal_target"]
    assert len(internal) == 1 and internal[0].status.value == "INFO" and internal[0].message.startswith("2 CNAMEs")
    assert U.status_of(t, "dangling_cname") == "INFO"
    assert U.status_of(t, "invalid_target") == "WARN"


def test_records_mail_caa(healthy):
    rep, _ = healthy
    assert U.status_of(rep.checks["caa"], "restricted") == "PASS"
    assert rep.checks["mail"].data["dmarc_policy"] == "reject"
    assert rep.checks["soa"].data["contact"] == "hostmaster@example.test"


def test_ds_mismatch_is_bogus():
    u, anchors = U.build(ds_mismatch=True)
    try:
        rep, _ = U.check(u, anchors, wordlist=False)
    finally:
        u.stop()
    d = rep.checks["dnssec"]
    assert d.data["status"] == "bogus"
    assert U.status_of(d, "ds_mismatch") == "FAIL"


def test_expired_signatures():
    u, anchors = U.build(expired_child=True)
    try:
        rep, _ = U.check(u, anchors, wordlist=False)
    finally:
        u.stop()
    d = rep.checks["dnssec"]
    assert d.data["status"] == "bogus"
    assert "rrsig_expired" in U.ids(d)


def test_unsigned_child():
    u, anchors = U.build(unsigned_child=True)
    try:
        rep, _ = U.check(u, anchors, wordlist=False)
    finally:
        u.stop()
    d = rep.checks["dnssec"]
    assert d.data["status"] == "insecure"
    assert U.status_of(d, "unsigned") == "WARN"


def test_misbehaving_servers():
    u, anchors = U.build(ns1=Behaviour(axfr=True, open_recursion=True, version="9.18.24-1-Debian"),
                         ns2=Behaviour(serial_offset=5, edns1_noerror=True))
    try:
        rep, _ = U.check(u, anchors, wordlist=False)
    finally:
        u.stop()
    s = rep.checks["servers"]
    assert U.status_of(s, "zone_transfer") == "FAIL"
    assert U.status_of(s, "open_recursion") == "FAIL"
    assert U.status_of(s, "version_disclosed") == "WARN"
    assert U.status_of(s, "edns1_wrong") == "WARN"
    assert U.status_of(rep.checks["consistency"], "serial_mismatch") == "WARN"
    assert "zone transfer" in rep.checks["hostnames"].data["by_source"]


def test_lame_and_dropping_servers():
    u, anchors = U.build(ns2=Behaviour(refuse=True), ns1=Behaviour(drop_nxdomain=True))
    try:
        rep, _ = U.check(u, anchors, wordlist=False)
    finally:
        u.stop()
    s = rep.checks["servers"]
    assert U.status_of(s, "lame") == "FAIL"
    assert U.status_of(s, "nxdomain_broken") == "WARN"


def test_no_tcp_and_edns1_dropped():
    u, anchors = U.build(ns1=Behaviour(no_tcp=True), ns2=Behaviour(drop_edns1=True))
    try:
        rep, _ = U.check(u, anchors, wordlist=False)
    finally:
        u.stop()
    s = rep.checks["servers"]
    assert U.status_of(s, "no_tcp") == "FAIL"
    assert U.status_of(s, "edns1_dropped") == "FAIL"


def test_bad_glue():
    u, anchors = U.build(glue1="127.0.0.9")
    try:
        rep, _ = U.check(u, anchors, wordlist=False)
    finally:
        u.stop()
    assert U.status_of(rep.checks["delegation"], "bad_glue") == "FAIL"


def test_passive_skips_direct():
    u, anchors = U.build()
    try:
        rep, _ = U.check(u, anchors, wordlist=False, passive=True)
    finally:
        u.stop()
    assert "direct_skipped" in U.ids(rep.checks["servers"])
    assert rep.checks["consistency"].status.value == "SKIP"
    assert rep.checks["dnssec"].data["status"] == "secure"


def test_nonexistent_domain():
    u, anchors = U.build()
    try:
        rep, _ = U.check(u, anchors, domain="nothere.test", wordlist=False)
    finally:
        u.stop()
    assert rep.exists is False
    assert U.status_of(rep.checks["domain"], "nxdomain") == "FAIL"
    assert list(rep.checks) == ["domain"]


def test_wildcard_and_propagation():
    u, anchors = U.build(extra="* IN A 192.0.2.99")
    try:
        rep, _ = U.check(u, anchors, propagation=True, propagation_resolvers=["127.0.0.1"])
    finally:
        u.stop()
    r = rep.checks["records"]
    assert "wildcard" in U.ids(r) and r.data["wildcard"]["A"] == ["192.0.2.99"]
    names = {h["name"] for h in rep.checks["hostnames"].data["hosts"]}
    assert "vpn.example.test" not in names  # wordlist guesses answered by the wildcard are dropped
    p = rep.checks["propagation"]
    assert U.status_of(p, "consistent") == "PASS", [f.message for f in p.findings]
    assert p.data["summary"]["resolvers"] == 1


def test_outputs_from_full_report(healthy):
    import io
    import json

    from dnschecker.output import csvout, jsonout

    rep, _ = healthy
    buf = io.StringIO()
    csvout.write(buf, [rep])
    import csv

    row = next(csv.DictReader(io.StringIO(buf.getvalue())))
    assert row["dnssec_state"] == "secure" and row["dnssec_status"] in ("PASS", "INFO") and row["parent_zone"] == "test"
    assert row["dnssec_chain"] == ". (secure) > test (secure) > example.test (secure)"
    assert "old.example.test -> gone.nothere.test" in row["takeover_risks"]
    doc = json.loads(json.dumps(jsonout.document([rep]), default=str))
    assert doc["domains"][0]["checks"]["servers"]["data"]["servers"][0]["edns1"] == "ok"
