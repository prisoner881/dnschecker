# dnschecker

Give it an organization's root domain. It works out the rest: the parent zone and its delegation, the nameservers and how each one behaves, the DNSSEC chain of trust from the root down, the zone's records, the hostnames that exist under the domain, the records that could be taken over, and what resolvers around the world see. Every misconfiguration and weakness is reported with a severity.

```
dnschecker example.com
```

It combines the kinds of tests run by the popular online DNS analysis tools: chain-of-trust visualizers, delegation and zone testers, EDNS compliance testers, global propagation checkers and subdomain-takeover scanners. It improves on them in several ways:

* **DNSSEC validated by the tool itself**, from the IANA root trust anchors down. Every DS, DNSKEY and RRSIG is checked cryptographically. A signature that has expired is told apart from one that never validated. Each authoritative server is also asked for its own signed data, so one server handing out stale signatures is named. DNSSEC-broken zones are still analysed in full: lookups set the CD bit, so a validating resolver hands over the data instead of failing.
* **Every server address tested individually**, over UDP and TCP, for authority, lame delegation and EDNS compliance. Also tested: unknown record types, case preservation, negative answers, buffer sizes, open recursion, open zone transfer and version disclosure.
* **The parent's view compared with the zone's own**: NS sets, glue, whether the parent's servers agree with each other, and referral size.
* **Hostnames discovered, not just guessed.** Sources: zone transfer (when a server allows it), NSEC zone walking (when the zone allows it), Certificate Transparency logs, SRV records, the zone's own record targets, and a list of common names. Answers that only come from a wildcard are recognized and dropped.
* **Takeover risks checked on every hostname**: CNAMEs to names that don't exist, targets whose domain is unregistered, about 50 hosting services where an abandoned name can be claimed (checked over DNS and by HTTP fingerprint), and subdomains delegated to DNS hosting providers that no longer serve them. Also checked: nameserver, MX and SPF-include domains that aren't registered.
* **Propagation that explains itself.** Answers from public resolvers on several continents are compared with the authoritative data. SERVFAIL from validating resolvers only, while non-validating ones answer, is reported as a DNSSEC failure. Differing address records are reported as geographic DNS, not as an error. Threat-blocking resolvers that refuse the domain are flagged.
* **No false alarms from the checking host.** Before anything else, the tool finds out whether this host can reach authoritative servers directly, over UDP, TCP and IPv6. It also checks whether the local resolver is usable and passes DNSSEC records. Tests that can't run are skipped and say why; they are never blamed on the domain.

Current version: **1.1.0** (see [CHANGELOG.md](CHANGELOG.md)). Every run starts with a small framed banner naming the tool and its version. It is printed on stderr, so CSV and JSON output on stdout stays clean. When stderr isn't a terminal (logs, pipes, CI), the banner is the plain line `dnschecker 1.1.0`. `dnschecker --version` prints that line too.

## Install

Python 3.12 or later. It is built for the Python 3 that ships with Ubuntu 26.04 LTS.

The simplest route is `start-venv.sh`. It activates the project's virtual environment (`.venv`). The first time, it creates the environment and installs dnschecker with its test extras. Source the script rather than running it, so the environment stays active in your shell. If you run it as `./start-venv.sh`, it just tells you to source it.

```bash
source start-venv.sh        # from anywhere: source ~/dnschecker/start-venv.sh
deactivate                  # to leave the venv
```

On a fresh Ubuntu install, the venv module may need installing first (`sudo apt install python3-venv`). To install by hand instead:

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e .            # or: pip install -e '.[dev]' for the tests
cp .env.example .env        # optional settings
```

Dependencies: `dnspython`, `httpx`, `cryptography`, `rich`, `tldextract`, `python-dotenv`.

## Usage

```
dnschecker example.com                         # console report
dnschecker example.com example.org             # several domains, then a summary table
dnschecker -i domains.csv                      # domains from a file (CSV first column, or one per line)
dnschecker example.com -o results.csv          # CSV, one row per domain
dnschecker example.com -o results.json         # JSON, everything
dnschecker example.com --format json           # JSON on stdout
dnschecker example.com -v                      # also show passing results and details
dnschecker -i domains.csv -q                   # summary table only
dnschecker example.com --passive               # don't contact the domain's own servers
dnschecker example.com --dns doh               # for networks that block outbound DNS
dnschecker example.com --no-ct --no-wordlist   # faster: skip hostname discovery from CT and guessing
dnschecker -i domains.csv --fail-on fail       # exit code 3 if any domain has a FAIL
```

Input files may be CSV (the first column is used, and a `Domain` or `Domain Name` header is skipped) or plain text with one domain per line. `#` starts a comment. Use `-` to read from stdin. URLs and email addresses are reduced to their domain, and internationalized names are converted to ASCII (punycode). Invalid entries are reported and skipped.

`dnschecker --help` lists every option.

## What it checks

Every finding has a stable identifier. [CHECKS.md](CHECKS.md) lists them all with their severities.

| Check | What is tested |
|---|---|
| **Domain** | Exists in DNS. Registration data from RDAP, or from port-43 WHOIS when the registry has no RDAP service. Expiry (warns under 30 days), suspension holds (`clientHold`, `serverHold`), redemption and pending delete, registrar transfer, update and delete locks, registry lock, recently registered. |
| **Delegation** | Finds the parent zone and asks each of its server addresses for the delegation. NXDOMAIN at the parent (not delegated). Parent servers that disagree. Parent NS set against the zone's own NS set (stale entries at the parent, servers the parent doesn't list). Glue missing for in-zone nameservers, glue that differs from the nameserver's address, missing IPv4 or IPv6 glue. Referrals that don't fit in a 512-byte UDP answer. Without direct queries, the registry's nameserver list (RDAP) is compared instead. |
| **Nameservers** | At least two. Valid host names, not aliases (CNAME), resolving to public addresses. IPv6 on at least two. Not all in one IPv4 /24, not all on one address. Spread over more than one autonomous system (origin AS of every address). Provider diversity. The domains the nameservers live in must be registered: a lapsed nameserver domain hands the zone to whoever registers it. |
| **Server tests** | For every address of every nameserver, from the zone and from the parent: answers over UDP and TCP, authoritative (AA) with an SOA (otherwise lame), plain DNS without EDNS, EDNS0, EDNS version 1 (must get BADVERS), unknown EDNS option and flag (must be ignored), the DNSSEC OK bit, an unknown record type (must get NOERROR), a non-existent name (must get NXDOMAIN with an SOA), query-name case preserved, the requester's EDNS buffer size honoured. ANY handling, DNSKEY answer size, DNS cookies. Open recursion. Zone transfer (AXFR) open to anyone. Software version (`version.bind`) and server identity (`hostname.bind`, `id.server`) disclosure. A server that drops a kind of query fails; one that answers it wrongly warns. |
| **Consistency** | Across the servers: SOA serial (compared within each DNS provider, since independent providers in a multi-provider setup keep separate serials), SOA MNAME/RNAME and timers, the NS set each serves, and the apex NS, MX, TXT, CAA, A and AAAA records each hands out (address differences are expected with geographic DNS and are INFO). |
| **SOA** | One well-formed SOA. Primary name valid; an internal-looking primary (private-use suffix, missing from public DNS, private addresses) and a hidden primary are reported. Contact mailbox valid and able to receive mail. Refresh, retry, expire and negative-caching values against common recommendations. |
| **DNSSEC** | See [DNSSEC validation](#dnssec-validation). |
| **Records** | Apex records: CNAME at the apex, address records pointing at private, loopback or reserved addresses (also for `www`), a `localhost` entry, IPv6 presence, wildcards, domain-verification TXT records that reveal services in use, oversized TXT sets, the deprecated SPF record type, HINFO and RP disclosure, HTTPS/SVCB records, very short or very long TTLs. |
| **CAA** | CAA found by climbing the tree as certificate authorities do (RFC 8659). Missing CAA, a CAA lookup that fails (CAs must then refuse to issue), unknown critical tags (no CA may issue), malformed issuer values and parameters, iodef URLs, wildcard policy, account binding. |
| **Mail DNS** | MX records as DNS objects: null MX (RFC 7505) and null MX mixed with others, IP literals, aliases, hosts without addresses or with private addresses, reverse DNS, and MX host domains that aren't registered. Presence and basic soundness of SPF and DMARC. A full email-security analysis (SPF lookup limits, DKIM, MTA-STS policies, the mail servers themselves) is out of scope; a dedicated email checker covers it. |
| **Hostnames** | See [Hostname discovery](#hostname-discovery). Hostnames that resolve to private or reserved addresses, directory-service SRV records published in public DNS, and names whose lookups fail (often a broken subdomain delegation). |
| **Takeover** | See [Takeover detection](#takeover-detection). |
| **Propagation** | See [Propagation](#propagation). |

### DNSSEC validation

The tool validates DNSSEC itself instead of trusting a resolver's verdict.

1. **The chain.** Starting at the root, it finds every zone cut down to the domain's zone (for example `.` > `org` > `example.org`). For each zone it fetches the DNSKEY set and the parent's DS set with their signatures. Then it checks that the DS set is validly signed by the parent's key set, that a DS record matches a DNSKEY (digest computed, not just the key tag compared), and that a key the DS points to validly signs the DNSKEY set. The root is anchored on the IANA trust anchors (KSK-2017 and KSK-2024, bundled). `--trust-anchors FILE` replaces them.
2. **Each zone gets a status**: `secure`, `insecure` (no DS at the parent, with the parent's signed proof of that checked), `bogus`, or `indeterminate`. Below an insecure or broken zone nothing can be secure, and the report says which zone broke the chain.
3. **Every signature** is checked cryptographically with its validity window ignored, then for its window. That tells an expired or not-yet-valid signature apart from a bad one. Also flagged: a signature that expires before the record's TTL runs out, a TTL above the signature's original TTL, signatures by keys that aren't published, and records not signed with every algorithm in the key set.
4. **The zone's own records** are validated: SOA, NS, apex A, AAAA, MX, TXT, CAA, HTTPS and NSEC3PARAM, and the input domain's records when it is below the zone apex. Any that fail make the zone `bogus`.
5. **Denial of existence.** A random name that doesn't exist is looked up. The proof is checked: NSEC coverage, NSEC3 hash coverage of the next-closer name, signatures. Its kind is reported: plain NSEC (the zone can be walked, and the hostname check does so), NSEC3 (iterations, salt and opt-out graded against RFC 9276), compact denial (RFC 9824), or minimally covering NSEC from online signers.
6. **Grading.** Algorithms that must not be used (RSAMD5, DSA, ECC-GOST) fail; SHA-1 based algorithms warn. RSA keys under 1024 bits fail, under 2048 warn. SHA-1-only and GOST DS digests warn. Also reported: revoked keys, oversized key sets, stale DS records left over from a rollover, and CDS/CDNSKEY records (delete requests, pending rollovers, CDS pointing at no key, bootstrapping a zone the parent doesn't anchor yet).
7. **Per server.** With direct queries, every authoritative server address is asked for its signed DNSKEY and SOA. Invalid or missing signatures are reported per server, and differing key sets between servers are flagged.

DNSSEC data comes from the recursive resolver with the DO and CD bits set. Every answer that comes back without signatures (including an empty answer with no SOA, which no authoritative server gives) is asked again over DNS-over-HTTPS. A missing DNSKEY set, which would make the zone bogus, is also confirmed over DNS-over-HTTPS and, when possible, from the zone's own servers before it is reported. If that copy is signed, the local resolver is dropping signatures (caching stub resolvers do this), and the rest of the run takes DNSSEC data from DNS-over-HTTPS. The report says so.

### Hostname discovery

DNS offers no way to list a zone's names, so the tool collects them from every source it can:

* **Zone transfer.** If any server allows AXFR, the whole zone is read (and the open transfer is a FAIL).
* **NSEC walking.** If the zone uses plain NSEC, the NSEC chain is followed from the apex (up to 500 records, `--no-nsec-walk` to turn off). Online signers that use minimal or compact denial can't be walked, and the tool recognizes them.
* **Certificate Transparency.** Two independent CT search services (`--no-ct` to turn off). One of them limits anonymous use to a small hourly allowance, so without a key it reads one page of results per domain. A free API key (`DNSCHECKER_CERTSPOTTER_KEY`) raises the allowance, and up to 10 pages are then read. A source that fails or is rate-limited is reported.
* **Passive sources.** A free subdomain-aggregation service that collects names from passive DNS and other public data (`--no-passive-sources` to turn off).
* **SRV records** for about 30 common services.
* **The zone's own records**: nameserver, MX, SOA primary and SRV targets inside the domain.
* **Common names**: about 270 (`--no-wordlist` to turn off, `--wordlist FILE` to add your own). When the zone has a wildcard, guessed names that only resolve through it are dropped.

Up to 3000 names are resolved (`--max-hostnames`), with sources ranked by reliability. Every name keeps a record of the sources that found it. Names from certificates or passive data that no longer exist in DNS are counted but not listed, unless they still have a CNAME (which the takeover check needs) or their lookups fail.

### Takeover detection

For every discovered hostname, plus the domain itself, `www` and the wildcard (if any):

* **A CNAME chain that ends in a name that doesn't exist.**
  * If the target's registrable domain is not registered, anyone can register it and take over the name: FAIL. When RDAP confirms the domain is unregistered, the finding says so; otherwise it says the domain doesn't exist in DNS.
  * If the target belongs to a hosting service where the resource can be claimed again: FAIL, or WARN for services where that is only possible in some configurations. The shape of the name counts. A name the customer chose (`<app>.azurewebsites.net`, `<label>.<region>.cloudapp.azure.com`, `<name>.<region>.elasticbeanstalk.com`) can be claimed. A name the service generated (a GUID label, a random environment ID) can't be, nor can a name at a retired service. A name that needs special setup to re-create (an App Service Environment) is WARN.
  * If the target can't be registered by anyone (a special-use name such as `.invalid`, a top-level domain that doesn't exist in public DNS, or the organization's own brand top-level domain): INFO. It isn't a takeover risk, but it exposes internal naming.
  * Otherwise it is a stale alias whose target nobody else can create, as far as can be told: INFO.

  Findings of one kind are grouped into a single finding that gives the count and the first names; the JSON lists every name.
* **A CNAME to a takeover-prone service whose target still resolves.** The host is fetched over HTTPS and HTTP, and the body is compared with the service's "unclaimed resource" page. `--no-http` or `--passive` turns this off.
* **A subdomain that fails to resolve** is traced to its delegation. If none of the delegated nameservers serve it, the delegation is broken. When those servers belong to a DNS hosting provider where anyone can create a zone, and at least one of them answers with a refusal (timeouts alone could be the checking host's network), it can be claimed: FAIL, or WARN for providers that assign each account its own nameservers.
* **SPF `include:` and `redirect=` domains** that aren't registered.

The service fingerprints come from public community research on takeover-prone services (`src/dnschecker/data/takeover.py`).

### Propagation

The tool queries about 20 public resolvers on several continents (`src/dnschecker/data/resolvers.py`; `--propagation-resolver IP` replaces the list). Each resolver is health-checked once per run. Whether it validates DNSSEC is measured with a deliberately broken test domain, not assumed. For the domain's NS, SOA, A, AAAA, MX and TXT records it reports:

* every resolver failing (FAIL), or most validating resolvers failing for a signed zone while non-validating ones answer (a DNSSEC failure, FAIL);
* resolvers answering NXDOMAIN for a domain that exists (FAIL);
* resolvers failing some lookups, or returning NS, MX or TXT sets that differ from the authoritative servers' (WARN when a third or more of them do; INFO, naming them, when only a few do, since that is usually the resolvers' own problem or geographic blocking by the domain's DNS);
* address records that vary between resolvers (INFO: expected with geographic DNS);
* SOA serials behind the current one (INFO, normal for one TTL after a change);
* threat-blocking resolvers that refuse the domain while the same operator's unfiltered service resolves it (FAIL: the domain is on a threat-intelligence list).

## Output

### Statuses

Each check is made of findings, and each finding has a status. A check takes the status of its worst finding, and the domain takes the status of its worst check.

| Status | Meaning |
|---|---|
| `PASS` | Configured well. |
| `INFO` | Worth knowing; not a problem. |
| `WARN` | A weakness or a deviation from best practice. |
| `FAIL` | A misconfiguration or security problem. |
| `ERROR` | The check could not be completed (lookup failure, host unreachable). Says nothing about the domain. |
| `SKIP` | Not applicable, or switched off. |

### Confidence

Each check has a confidence (`high`, `medium`, `low`) saying how sure the result is. For example, the server tests are `low` when direct queries were impossible, and the delegation check is `medium` when the registry's RDAP data stood in for the parent's servers. The domain's confidence is the lowest among its checks.

### Formats

* **Console** (default): one panel per domain, titled with the domain and its overall status. The subtitle gives the zone, DNSSEC status, counts and confidence. Each check shows its status, a one-line summary of its key data (nameservers and their networks, the DNSSEC chain, serials, CAA issuers, hostname counts, …) and its findings. Notes at the bottom explain anything the host couldn't test. `-v` adds passing findings and details. With several domains, a summary table follows.
* **CSV**: one row per domain. Columns: identity and counts; `<check>_status` and `<check>_findings` for every check (findings other than PASS, as `[STATUS] message`, separated by ` | `); then the key data (registrar and expiry, parent zone and its NS set, nameservers with addresses and AS numbers, DNSSEC state (`dnssec_state`: secure, insecure, bogus), chain, algorithms and DS records, SOA fields, CAA issuers, MX, SPF, DMARC policy, apex addresses, wildcard, hostname counts, open zone transfers, takeover risks, blocking resolvers, notes).
* **JSON**: everything. Every finding with its identifier and detail, every check's full data, the settings used, the network capabilities found, and the DNSSEC data source. The data includes per-server test results, the DNSSEC chain with every key and DS, every hostname with its sources and CNAME chain, and every resolver's answers.

### Exit codes

`0` when the run completed, `2` for bad input (no valid domains, unreadable file), and `3` when `--fail-on warn|fail` is given and a domain reached that level.

## Network requirements and what touches the domain

| Traffic | Used for | When blocked |
|---|---|---|
| DNS to your resolver | All recursive lookups. | If the resolver gives no usable answer for the root NS set (some networks intercept DNS), every lookup moves to DNS-over-HTTPS and the report says so. If it strips DNSSEC records, only DNSSEC data moves to DNS-over-HTTPS. |
| DNS to any server (port 53, UDP and TCP; IPv6 when available) | Server tests, the parent's referrals, consistency, per-server DNSSEC, zone transfer, propagation. | Probed once per run by asking root servers for the root SOA: a timeout means blocked, an answer without authority means intercepted. The affected tests are skipped with the reason. TCP and IPv6 are probed separately. `--force-direct` overrides the probe, `--no-direct` turns it all off. |
| HTTPS (443) | RDAP, Certificate Transparency, DNS-over-HTTPS, HTTP fingerprints of takeover-prone hosts. | The affected check reports that it could not look (an INFO or ERROR), never a finding about the domain. |
| WHOIS (port 43) | Registration data when a registry has no RDAP. | `--no-whois`; the report then says no registration data was found. |

**What touches the domain's own servers:**
* Direct queries to its nameservers, about 30 per server address. These include one zone-transfer attempt and one recursion test.
* HTTP(S) requests to hostnames that point at takeover-prone services.

`--passive` turns both off. The parent zone's servers, public resolvers, RDAP and CT are still queried.

## Shared source cache (used by default)

When [sourcecache](https://github.com/prisoner881/sourcecache) is running, dnschecker uses it with no settings: at start-up it asks sourcecache's admin port (`http://127.0.0.1:8099/discover`) for its proxy, web port, DNS listener and CA certificate. Lookups at public sources then go through its proxy, subdomain-takeover pages through its web port, and recursive lookups through its DNS listener (unless `--resolver` is given); questions to a domain's own nameservers stay direct. When it is not running, everything is asked directly. The run's first line says which (`source cache: ...`). `--no-source-cache` or `DNSCHECKER_SOURCE_CACHE=off` turns it off; `DNSCHECKER_SOURCE_CACHE=<url>` names another discovery address; addresses given by hand (below) win.

**`--fresh`** (`DNSCHECKER_FRESH=1`): for a domain that has just changed hands, registrar or DNS provider. sourcecache fetches again every answer this run needs, even unexpired ones, keeps the new ones and serves them (the run's start time goes with every request through it, and with recursive DNS questions to its listener). Repeats later in the run, and other tools, get the new copies.

By hand, for example with sourcecache elsewhere:

```
dnschecker example.com --source-proxy http://127.0.0.1:3128 --source-ca /path/to/sourcecache-ca.pem --resolver 127.0.0.2
```

RDAP, WHOIS, Certificate Transparency and DNS over HTTPS go through its proxy (`DNSCHECKER_SOURCE_PROXY`, `DNSCHECKER_SOURCE_CA`), and `--resolver` points recursive lookups at its DNS listener. With `--web-proxy http://127.0.0.1:3129` (`DNSCHECKER_WEB_PROXY`), the takeover fingerprints over HTTP(S) are fetched through its web port, which keeps the pages (for 30 days: a takeover verdict can then rest on a page up to that old). The questions put to the domain's own nameservers and those of its parent zone never go through it. Don't use `HTTPS_PROXY` for this: it would apply to those requests too.

## Data sources

* **DNS**: your system resolver, the resolvers you name, or DNS-over-HTTPS in wire format (RFC 8484; default `https://dns.google/dns-query`). A lookup that times out or fails is retried twice, and failures are never cached.
* **The IANA root trust anchors** (KSK-2017, key tag 20326, and KSK-2024, key tag 38696), bundled.
* **The root servers**, for the once-per-run check that direct queries work.
* **RDAP** via the `rdap.org` bootstrap service: registration data, and confirmation that a domain is unregistered. **WHOIS** through IANA's WHOIS service when a registry has no RDAP.
* **An IP-to-ASN mapping service over DNS** (`origin.asn.cymru.com` and `origin6.asn.cymru.com`): the networks the nameservers are in.
* **Certificate Transparency**: `crt.sh` and the Cert Spotter API (optional key in `DNSCHECKER_CERTSPOTTER_KEY`).
* **Passive hostname data**: the `api.subdomain.center` aggregation service.
* **Public resolvers** for the propagation check, and the deliberately broken domain `dnssec-failed.org` to tell which of them validate.
* **The public suffix list** (snapshot bundled with `tldextract`; no download at run time), for registrable domains.

## Limitations

* Hostname discovery can't be complete. Names that appear in no certificate, aren't guessable, and sit in a zone that allows neither transfer nor walking stay unknown.
* Takeover detection covers CNAMEs, delegations and SPF includes. It can't tell whether an address record points at a released cloud IP address that someone else now holds.
* HTTP fingerprints reflect each service's error page at the time the list was compiled; services change them.
* Propagation shows what public resolvers answer from their locations, not what every network sees.
* Without direct queries (blocked or intercepted port 53, `--dns doh`, `--passive`), the server, consistency and propagation tests, and the per-server DNSSEC test, are skipped.
* Rate limiting by authoritative servers can make a server look unresponsive. Timeouts are retried once before a server is reported.

## Development

Maintainers: [HANDOFF.md](HANDOFF.md) covers the architecture, design decisions, test harness, validation history, backlog and release procedure.

```bash
source start-venv.sh
pytest
```

The tests need no network. `tests/fakedns.py` builds a small DNS universe on loopback addresses: a signed root, a TLD and a domain with two nameservers. The servers answer over UDP and TCP and can be told to misbehave: lame, no TCP, dropping or mishandling EDNS, open recursion, open zone transfer, version disclosure, out-of-sync serials, wrong glue, broken negative answers. A small recursive resolver iterates from the fake root. The tool runs against it end to end with direct queries enabled. Signatures are made with real keys, so the chain-of-trust code is tested against valid, expired and mismatched DNSSEC.

Versioning (from 1.0.0): bug fixes and severity or wording corrections bump the last number (1.0.1, …). New checks and features bump the middle number (1.1.0, …). Changes that break the CSV or JSON layout, or rename finding identifiers, bump the first number (2.0.0).
