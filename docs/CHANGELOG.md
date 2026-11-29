# Changelog

All notable changes to dnschecker.

Versioning: bug fixes and severity or wording corrections bump the last
number (0.1.1, …). New checks and features bump the middle number (0.2.0,
…). From 1.0.0, changes that break the CSV or JSON layout or rename finding
identifiers bump the first number.

## 0.1.0 — 2026-11-29

First release.

### Added
- **Input**: one or more root domains on the command line or from a file
  (CSV first column or one per line, `-` for stdin). URLs and email addresses
  are reduced to their domain, and IDNs are converted to punycode.
- **Thirteen checks**: Domain (existence, RDAP/WHOIS registration, expiry,
  holds, locks), Delegation (parent servers' referrals, glue, agreement,
  referral size), Nameservers (count, names, addresses, IPv6, /24 and AS
  diversity, unregistered nameserver domains), Server tests (per address:
  UDP, TCP, authority, EDNS compliance, unknown types, negative answers, case,
  buffer size, ANY, cookies, open recursion, AXFR, version disclosure),
  Consistency (serials per provider, SOA fields, NS sets, apex records), SOA,
  DNSSEC, Records, CAA, Mail DNS, Hostnames, Takeover and Propagation.
- **DNSSEC validated by the tool itself** from the bundled IANA root trust
  anchors (KSK-2017 and KSK-2024). It checks DS-to-DNSKEY digest matching,
  every RRSIG (cryptographically, and separately for its validity window),
  algorithm coverage, and algorithm, key-size and digest grading. It also
  checks NSEC/NSEC3 denial proofs, NSEC3 parameters (RFC 9276), compact and
  minimal denial, CDS/CDNSKEY, and per-server signatures.
- **Hostname discovery** from zone transfers, NSEC walking, Certificate
  Transparency (two services), SRV records, the zone's own record targets and
  a list of about 270 common names, with wildcard filtering.
- **Takeover detection**: dangling CNAMEs, unregistered CNAME targets, about
  50 claimable hosting services (by DNS state and HTTP fingerprint), subdomain
  delegations to DNS providers that no longer serve them, and unregistered
  SPF include domains.
- **Propagation** across about 20 public resolvers on several continents. It
  measures which resolvers validate DNSSEC, attributes validator-only
  failures to DNSSEC, and detects blocking by threat-intelligence resolvers.
- **Host capability detection**, once per run: direct queries over UDP, TCP
  and IPv6 to root servers (blocked versus intercepted), a resolver that
  can't resolve the root NS set (all lookups switch to DNS-over-HTTPS), and a
  resolver that strips DNSSEC (DNSSEC data switches to DNS-over-HTTPS).
  Lookups set the CD bit, so DNSSEC-broken domains are still analysed in
  full.
- **Output** to the console (a framed start-of-run banner on stderr, one panel
  per domain, a summary table for several domains), CSV (one row per domain)
  and JSON (everything). Statuses are PASS, INFO, WARN, FAIL, ERROR and SKIP,
  each finding has a stable identifier, and each check has a confidence.
- `--passive`, `--dns doh`, `--no-direct`, `--force-direct`, `--fail-on`, and
  switches for each data source.
- `start-venv.sh` creates and activates the virtual environment.
- **Tests** against a fake DNS universe on loopback addresses: signed root,
  TLD and domain zones with real keys, misbehaving servers and a small
  recursive resolver. No network is needed.
