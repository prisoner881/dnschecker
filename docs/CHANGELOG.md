# Changelog

All notable changes to dnschecker.

Versioning (from 1.0.0): bug fixes and severity or wording corrections bump
the last number (1.0.1, …). New checks and features bump the middle number
(1.1.0, …). Changes that break the CSV or JSON layout, or rename finding
identifiers, bump the first number (2.0.0).

## Unreleased (sourcecache branch feature/one-cache)

### Added
- **The shared source cache by default.** With no addresses given, dnschecker asks sourcecache's
  `/discover` (sourcecache 0.17.1) and uses its proxy, web port, DNS listener (unless `--resolver`)
  and CA certificate; when it is not running, everything is asked directly. `--no-source-cache` /
  `DNSCHECKER_SOURCE_CACHE=off` turns it off.
- **`--fresh`** (`DNSCHECKER_FRESH=1`): sourcecache fetches again every answer the run needs, even
  unexpired ones (header `X-Source-Cache-Fresh-After`, also on WHOIS's CONNECT; EDNS option 65432 on
  recursive DNS questions), for a domain that has just changed hands, registrar or DNS provider.
- **Subdomain-takeover pages through the shared cache's web port** (sourcecache 0.12.0), off unless
  set: `--web-proxy` / `DNSCHECKER_WEB_PROXY`. Redirects are followed hop by hop through it; its
  error for a site it could not reach counts as no answer.

## 1.1.0 — 2026-12-15

### Added
- **Public sources through a shared cache** ([sourcecache](https://github.com/prisoner881/sourcecache)), off unless set: `--source-proxy` / `DNSCHECKER_SOURCE_PROXY` and `--source-ca` / `DNSCHECKER_SOURCE_CA`. RDAP, WHOIS, Certificate Transparency and DNS over HTTPS then go through it; hosts it does not serve are asked directly. The domain's own servers never go through it: the takeover fingerprints over HTTP(S), and the questions put to the domain's own nameservers and those of its parent zone. Point `--resolver` at its DNS listener for recursive lookups. A run stops at the start if the cache does not answer.

### Fixed
- **TTLs are read from the zone's own nameservers** when they may be asked (not with `--passive` or when port 53 is blocked). A caching resolver reports the time left in its cache, not the TTL the zone sets, so "NS TTL is 1987s; under an hour…" could appear for a zone whose TTL is a day. The JSON field `checks.records.data.ttl_source` says which was used.

## 1.0.0 — 2026-12-01

First stable release: 0.1.5 validated across six 100-domain runs (five
companies per NAICS sector). The last run produced no tool-caused false
positives; the results that still differ between runs come from which
hostnames the external discovery sources return, and from the domains'
own configuration changes.

From this release the CSV columns, the JSON layout and the finding
identifiers (listed in [CHECKS.md](CHECKS.md)) are stable: changing them
needs a new major version.

No functional changes from 0.1.5.

## 0.1.5 — 2026-12-01

Fixes from the fifth 100-domain validation run, on 0.1.4.

### Fixed
- **A signed domain was reported bogus** ("DS record at the parent but no
  DNSKEY"). The local caching resolver returned an empty answer, with no
  records and no SOA, for a large DNSKEY set. Such an answer is now treated
  as unsigned and asked again over DNS-over-HTTPS. A missing DNSKEY set is
  also confirmed over DNS-over-HTTPS and from the zone's own servers before
  it is reported.
- **Azure App Service names with a random hash**
  (`<name>-<hash>.<region>-01.azurewebsites.net`) were WARN as possibly
  claimable. They can't be chosen, so they are no longer claimable. App
  Service Environment names stay WARN.
- **A CNAME to the DNS root** was shown as `''`; it now reads "the DNS root
  (.)".

## 0.1.4 — 2026-11-30

Fixes from the fourth 100-domain validation run, on 0.1.3.

### Fixed
- **A CNAME holding a URL** (a web address typed where a host name belongs)
  was reported as a name in a non-public top-level domain. It is now
  `takeover.invalid_target` (WARN): the record can never resolve.

### Changed
- **More hostnames checked per domain, at lower cost.** Run-to-run
  differences in takeover findings came from discovery: which sources
  answered, and the 1000-name cap (hit on 45 of 100 domains). A name whose
  A lookup returns NXDOMAIN doesn't exist, so its AAAA lookup is now skipped.
  Most names from certificates and passive data are in that state, which
  roughly halves the queries. `--max-hostnames` defaults to 3000.

## 0.1.3 — 2026-11-30

Fixes from the third 100-domain validation run, on 0.1.2. The passive
hostname source found many more live dangling records; checking each one
showed a few that nobody could actually claim.

### Fixed
- **Every dangling CNAME at a takeover-prone service counted as claimable,
  whatever the shape of the name.** Claimability now follows how the service
  names resources.
  - A name with a generated GUID label, or an environment name with a random
    ID, can't be chosen by anyone, so it isn't claimable.
  - A Traffic Manager or similar name with more labels than the service
    allows isn't claimable either.
  - An App Service Environment name needs that whole environment re-created,
    so it is WARN.
  - A retired service, where no new endpoints can be created, isn't
    claimable.
- **A subdomain delegation could be called claimable on timeouts alone,**
  which could be the checking host's network. At least one delegated server
  must now answer with a refusal. Providers that assign each account its own
  nameservers are WARN, since a claimant must be given the same ones.
- An unregistered CNAME target's finding now notes that registering it
  depends on the registry's rules.

## 0.1.2 — 2026-11-30

Fixes from the second 100-domain validation run, on 0.1.1.

### Fixed
- **Resolvers that truncate large answers were reported as returning
  different data.** Three resolvers returned only part of the TXT set on
  most domains. An answer holding only some of the records, and nothing else,
  is now recorded in the JSON (`partial_answers`) and no longer counts as a
  difference.
- **"TTL exceeds the signature's original TTL" was tested on TTLs from the
  recursive resolver**, which decrements and clamps them. The test now runs
  only on answers straight from the authoritative servers
  (`dnssec.server_ttl_over_original`).
- **Certificate Transparency mostly failed.** One service rate-limited most
  domains once its results were read page by page, and the other's web front
  end answered with errors. Without an API key, one page is now read per
  domain; `DNSCHECKER_CERTSPOTTER_KEY` enables up to 10 pages, and a rate
  limit is reported as such. crt.sh is tried three times with backoff.
- **Glue with an address family the nameserver doesn't publish** (IPv6 glue
  for a host with no AAAA record) now says exactly that.

### Added
- **A passive hostname source**: a free subdomain-aggregation service
  (`--no-passive-sources` turns it off), so discovery doesn't depend on the
  CT services being up.

### Changed
- Hostnames from certificates or passive data that no longer exist in DNS are
  counted ("no longer exist") but not listed, unless they still have a CNAME
  or their lookups fail.

## 0.1.1 — 2026-11-30

Fixes from the first 100-domain validation run (five companies per NAICS
sector).

### Fixed
- **34 domains were reported DNSSEC-bogus** ("com DS has no signature"). The
  local resolver (a caching stub resolver) returned some records without
  their signatures, and only the root key set was tested at startup. Every
  unsigned answer is now asked again over DNS-over-HTTPS. When that copy is
  signed, the rest of the run takes DNSSEC data from DNS-over-HTTPS, and the
  report says so.
- **One flaky resolver could make a DNSSEC failure** (`propagation.
  validation_failure`), even for unsigned zones. It now needs a signed zone
  and most validating resolvers failing.
- **Propagation warned on 90 of 100 domains.** Failures and differing NS, MX
  or TXT sets at only a few resolvers are now INFO and name the resolvers. The
  JSON records what each resolver returned differently.
- **CNAME targets that nobody can register were reported as takeovers.**
  Affected: names in a top-level domain that doesn't exist publicly, the
  organization's own brand top-level domain, and special-use names
  (`.invalid`). They are now
  `takeover.internal_target` (INFO). A top-level domain missing from the
  bundled public suffix list no longer makes the whole name count as the
  registrable domain.
- **An MX pointing at a `.invalid` verification name gave two FAILs.** It is
  now one WARN, `mail.mx_reserved`.
- **Opaque version.bind answers counted as version disclosure** (DNS
  providers' numeric build identifiers and date-style release tags).
  `servers.version_disclosed` now needs a software name or a
  BIND-style version; other answers are `servers.version_answered` (INFO).
- The summary table no longer drops columns at 80 characters.

### Changed
- **Takeover findings are grouped:** one finding per kind of risk and
  service, with a count and the first names (one domain had 127 separate
  findings). The JSON keeps every name.
- **Stale CNAMEs whose targets nobody else can create** (for example retired
  provider names) are INFO instead of WARN, as is a dangling CNAME on a
  service-label name anywhere in the name.
- `nameservers.single_asn` is INFO when the nameservers belong to a DNS
  provider (normal for anycast providers), and WARN only for self-hosted
  nameservers. The separate single-provider note is not repeated then.
- The second Certificate Transparency service is now read page by page (up
  to 10 pages); one domain went from 170 to 398 names found. When one CT
  source fails, `hostnames.ct_partial` says so.
- `--max-hostnames` defaults to 1000 (was 400).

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
