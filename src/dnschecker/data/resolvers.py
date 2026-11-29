"""Public recursive resolvers used for the propagation check.

Each entry: address, operator, location, and (for resolvers that block
domains on threat-intelligence lists) the address of the same operator's
unfiltered service. Resolvers are health-checked once per run; any that
don't answer are dropped. Whether a resolver validates DNSSEC is measured,
not assumed.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Resolver:
    ip: str
    operator: str
    location: str
    filtered_peer: str = ""  # set on a threat-blocking resolver: its operator's unfiltered address


RESOLVERS: tuple[Resolver, ...] = (
    Resolver("8.8.8.8", "Google Public DNS", "anycast (US)"),
    Resolver("1.1.1.1", "Cloudflare", "anycast (global)"),
    Resolver("9.9.9.10", "Quad9 (unfiltered)", "anycast (CH)"),
    Resolver("208.67.222.222", "OpenDNS", "anycast (US)"),
    Resolver("4.2.2.2", "Level 3", "US"),
    Resolver("74.82.42.42", "Hurricane Electric", "US"),
    Resolver("64.6.64.6", "UltraDNS Public", "US"),
    Resolver("149.112.121.10", "CIRA Canadian Shield (private)", "CA"),
    Resolver("94.140.14.140", "AdGuard (unfiltered)", "CY"),
    Resolver("86.54.11.100", "DNS4EU (unfiltered)", "EU"),
    Resolver("95.85.95.85", "Gcore", "LU"),
    Resolver("77.88.8.8", "Yandex", "RU"),
    Resolver("223.5.5.5", "AliDNS", "CN"),
    Resolver("119.29.29.29", "DNSPod", "CN"),
    Resolver("114.114.114.114", "114DNS", "CN"),
    Resolver("101.101.101.101", "Quad101 (TWNIC)", "TW"),
    Resolver("168.126.63.1", "KT", "KR"),
    Resolver("76.76.2.0", "Control D (unfiltered)", "anycast (CA)"),
    # Threat-blocking services, compared with their operator's unfiltered one.
    Resolver("9.9.9.9", "Quad9 (threat blocking)", "anycast (CH)", filtered_peer="9.9.9.10"),
    Resolver("1.1.1.2", "Cloudflare (malware blocking)", "anycast (global)", filtered_peer="1.1.1.1"),
    Resolver("94.140.14.14", "AdGuard (blocking)", "CY", filtered_peer="94.140.14.140"),
    Resolver("76.76.2.1", "Control D (malware blocking)", "anycast (CA)", filtered_peer="76.76.2.0"),
)

# A domain kept deliberately DNSSEC-broken: validating resolvers must fail it.
BOGUS_TEST_DOMAIN = "dnssec-failed.org"
LIVENESS_NAME = ""  # the root: every working resolver answers its NS set
