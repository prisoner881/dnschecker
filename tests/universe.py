"""The standard fake DNS universe: a signed root, the TLD ``test`` and the
zone ``example.test`` (two nameservers), plus helpers to run the tool
against it with direct queries enabled."""

from __future__ import annotations

import asyncio
import datetime as dt
import os
import tempfile

from fakedns import ROOT_IP, Behaviour, Universe, ds_for, free_port, gen_keys, make_zone, sign

from dnschecker.config import Settings
from dnschecker.http import Http
from dnschecker.runner import build_run, evaluate, prepare

EXAMPLE = """
$TTL 3600
@        IN SOA ns1.example.test. hostmaster.example.test. 2026112901 7200 900 1209600 3600
@        IN NS  ns1.example.test.
@        IN NS  ns2.example.test.
@        IN A   192.0.2.10
@        IN AAAA 2001:db8::10
@        IN MX  10 mail.example.test.
@        IN TXT "v=spf1 mx -all"
@        IN CAA 0 issue "ca.test"
ns1      IN A   127.0.0.4
ns2      IN A   127.0.0.5
mail     IN A   192.0.2.25
www      IN A   192.0.2.10
_dmarc   IN TXT "v=DMARC1; p=reject"
{extra}
"""

TLD = """
$TTL 86400
@        IN SOA ns1.nic.test. hostmaster.nic.test. 1 7200 900 1209600 3600
@        IN NS  ns1.nic.test.
ns1.nic  IN A   127.0.0.3
example  IN NS  ns1.example.test.
example  IN NS  ns2.example.test.
ns1.example IN A {glue1}
ns2.example IN A 127.0.0.5
{ds}
"""

ROOT = """
$TTL 86400
@        IN SOA a.root-server. hostmaster.root-server. 1 1800 900 604800 86400
@        IN NS  a.root-server.
a.root-server. IN A 127.0.0.2
test     IN NS  ns1.nic.test.
ns1.nic.test. IN A 127.0.0.3
test     IN DS  {ds}
"""


def build(extra: str = "", glue1: str = "127.0.0.4", ds_mismatch: bool = False, unsigned_child: bool = False,
          expired_child: bool = False, ns1: Behaviour | None = None, ns2: Behaviour | None = None) -> tuple:
    port = free_port()
    u = Universe(port)
    k_root, k_tld, k_child = gen_keys(), gen_keys(), gen_keys()
    child = make_zone("example.test.", EXAMPLE.format(extra=extra))
    if not unsigned_child:
        now = dt.datetime.now(dt.timezone.utc)
        if expired_child:
            sign(child, k_child, inception=now - dt.timedelta(days=30), expiration=now - dt.timedelta(days=2))
        else:
            sign(child, k_child)
    ds = ""
    if not unsigned_child:
        ds = "example IN DS " + ds_for("example.test.", gen_keys() if ds_mismatch else k_child)
    tld = make_zone("test.", TLD.format(ds=ds, glue1=glue1))
    sign(tld, k_tld)
    root = make_zone(".", ROOT.format(ds=ds_for("test.", k_tld)))
    sign(root, k_root)
    u.zones = {".": root, "test.": tld, "example.test.": child}
    u.serve(ROOT_IP, ".")
    u.serve("127.0.0.3", "test.")
    u.serve("127.0.0.4", "example.test.", behaviour=ns1)
    u.serve("127.0.0.5", "example.test.", behaviour=ns2)
    fd, anchors = tempfile.mkstemp(suffix=".anchors")
    with os.fdopen(fd, "w") as fh:
        fh.write(". IN DS " + ds_for(".", k_root) + "\n")
    u.start()
    return u, anchors


def settings(u: Universe, anchors: str, **kw) -> Settings:
    s = Settings()
    s.resolvers = ["127.0.0.1"]
    s.dns_port = u.port
    s.root_servers = [ROOT_IP]
    s.trust_anchors = anchors
    s.rdap = s.whois = s.ct = s.passive_sources = False
    s.http_fingerprints = False
    s.propagation = False
    s.dns_timeout = 2.0
    s.doh_url = ""  # never fall back to the real DNS-over-HTTPS service
    for k, v in kw.items():
        setattr(s, k, v)
    return s


def check(u: Universe, anchors: str, domain: str = "example.test", **kw):
    async def go():
        http = Http()
        run = build_run(settings(u, anchors, **kw), http)
        run.dns.retry_delays = (0.1,)
        try:
            await prepare(run)
            return await evaluate(run, domain, 1), run
        finally:
            await http.close()

    return asyncio.run(go())


def ids(check) -> set[str]:
    return {f.id.split(".", 1)[1] for f in check.findings}


def status_of(check, id_: str):
    for f in check.findings:
        if f.id.split(".", 1)[1] == id_:
            return f.status.value
    return None
