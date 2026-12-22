"""Run settings, from the command line and the environment (.env supported)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _env_bool(name: str, default: bool) -> bool:
    v = os.environ.get(name)
    if v is None or v == "":
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "") or default)
    except ValueError:
        return default


def _env_list(name: str) -> list[str]:
    return [x.strip() for x in os.environ.get(name, "").replace(";", ",").split(",") if x.strip()]


@dataclass
class Settings:
    # DNS
    dns_mode: str = "system"  # system | doh
    resolvers: list[str] = field(default_factory=list)  # empty = system resolver
    doh_url: str = "https://dns.google/dns-query"  # RFC 8484 (wire format)
    dns_timeout: float = 5.0
    # Direct queries to authoritative servers: "auto" probes the network once
    # per run (a root server must answer authoritatively); "on" / "off" force it.
    direct: str = "auto"
    ipv6: str = "auto"  # auto | on | off: query nameservers over IPv6

    # Scheduling
    workers: int = 4  # domains evaluated in parallel

    # What runs
    passive: bool = False  # no contact with the domain's own servers (DNS or HTTP)
    rdap: bool = True
    whois: bool = True
    ct: bool = True  # Certificate Transparency search for hostnames
    certspotter_key: str = ""  # optional API key: more Certificate Transparency results per hour
    passive_sources: bool = True  # free subdomain-aggregation service
    wordlist: bool = True  # try common hostnames
    wordlist_file: str = ""  # extra names, one per line
    nsec_walk: bool = True  # enumerate NSEC-signed zones (proves enumerability)
    max_walk: int = 500  # NSEC records followed at most
    max_hostnames: int = 3000  # hostnames analysed per domain
    http_fingerprints: bool = True  # fetch takeover-prone hosts over HTTP(S)
    propagation: bool = True
    propagation_resolvers: list[str] = field(default_factory=list)  # empty = built-in list
    trust_anchors: str = ""  # file of root DS/DNSKEY records replacing the built-in ones

    # Tests only
    dns_port: int = 53
    source_proxy: str = ""  # shared cache for public sources (sourcecache); never the domain's own servers
    source_ca: str = ""  # its CA certificate
    web_proxy: str = ""  # its web port: the pages of subdomain-takeover checks
    fresh_after: float | None = None  # --fresh: the source cache refetches anything it stored before this
    whois_port: int = 43
    root_servers: list[str] = field(default_factory=list)  # empty = the real root servers

    @classmethod
    def from_env(cls) -> "Settings":
        try:
            from dotenv import load_dotenv

            load_dotenv()
        except ImportError:  # pragma: no cover
            pass
        s = cls()
        s.source_proxy = os.environ.get("DNSCHECKER_SOURCE_PROXY", "").strip()
        s.source_ca = os.environ.get("DNSCHECKER_SOURCE_CA", "").strip()
        s.web_proxy = os.environ.get("DNSCHECKER_WEB_PROXY", "").strip()
        s.dns_mode = os.environ.get("DNSCHECKER_DNS_MODE", s.dns_mode) or s.dns_mode
        s.resolvers = _env_list("DNSCHECKER_RESOLVERS")
        s.doh_url = os.environ.get("DNSCHECKER_DOH_URL", s.doh_url) or s.doh_url
        s.direct = os.environ.get("DNSCHECKER_DIRECT", s.direct) or s.direct
        s.ipv6 = os.environ.get("DNSCHECKER_IPV6", s.ipv6) or s.ipv6
        s.workers = _env_int("DNSCHECKER_WORKERS", s.workers)
        s.rdap = _env_bool("DNSCHECKER_RDAP", s.rdap)
        s.whois = _env_bool("DNSCHECKER_WHOIS", s.whois)
        s.ct = _env_bool("DNSCHECKER_CT", s.ct)
        s.certspotter_key = os.environ.get("DNSCHECKER_CERTSPOTTER_KEY", "").strip()
        s.passive_sources = _env_bool("DNSCHECKER_PASSIVE_SOURCES", s.passive_sources)
        s.wordlist = _env_bool("DNSCHECKER_WORDLIST", s.wordlist)
        s.wordlist_file = os.environ.get("DNSCHECKER_WORDLIST_FILE", "").strip()
        s.max_hostnames = _env_int("DNSCHECKER_MAX_HOSTNAMES", s.max_hostnames)
        s.http_fingerprints = _env_bool("DNSCHECKER_HTTP_FINGERPRINTS", s.http_fingerprints)
        s.propagation = _env_bool("DNSCHECKER_PROPAGATION", s.propagation)
        s.propagation_resolvers = _env_list("DNSCHECKER_PROPAGATION_RESOLVERS")
        s.trust_anchors = os.environ.get("DNSCHECKER_TRUST_ANCHORS", "").strip()
        return s
