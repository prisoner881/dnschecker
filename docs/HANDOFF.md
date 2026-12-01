# dnschecker handoff

Everything someone taking over this project needs: what the tool is, how it is built, why it is built that way, how it was validated, what is known to be imperfect, and how to change and release it.

* **What it is.** A command-line tool that evaluates the DNS configuration and security of an organization from its root domain. Findings are PASS/INFO/WARN/FAIL (plus ERROR and SKIP). Output goes to the console, CSV or JSON.
* **State.** Version **1.0.0**, released 2026-12-01: stable. The CSV columns, the JSON layout and the finding identifiers (listed in [CHECKS.md](CHECKS.md)) are now a contract.
* **Repository.** `prisoner881/dnschecker`, branch `main`. Every change so far has gone straight to `main`.
* **Companion docs.** [README.md](README.md) (user guide), [CHECKS.md](CHECKS.md) (every finding identifier and its severity), [CHANGELOG.md](CHANGELOG.md) (every release, with the reason for each fix).
* **Sibling project.** `mailchecker` (same author, same conventions) covers email security in depth. dnschecker deliberately covers mail only at the DNS level, and the two share their structure, banner, output style and versioning rules.

---

## 1. Quick start

```bash
git clone https://github.com/prisoner881/dnschecker.git ~/dnschecker
cd ~/dnschecker
source start-venv.sh          # creates .venv on first use, installs with test extras
dnschecker example.com        # console report
dnschecker example.com -o out.json
pytest                        # 35 tests, no network needed, about a minute
```

The install is editable (`pip install -e`), so code changes take effect without reinstalling. Requirements: Python 3.12 or later (built for the Python 3 in Ubuntu 26.04 LTS). The dependencies are `dnspython`, `httpx`, `cryptography`, `rich`, `tldextract` and `python-dotenv`. The test extras are `pytest` and `respx`.

**Where to run it.** On a host with open outbound DNS (UDP and TCP port 53), ideally with IPv6. Without direct DNS, the server, consistency, propagation and per-server DNSSEC tests are skipped (the report says why), and confidence drops to low.

---

## 2. Repository layout

```
start-venv.sh             source it: creates/activates .venv
pyproject.toml            packaging; version read from dnschecker.__version__
.env.example              every DNSCHECKER_* setting, documented
.github/workflows/        pytest on Python 3.12, 3.13, 3.14
docs/                     README, CHECKS, CHANGELOG, this file
src/dnschecker/
  __init__.py             __version__, NAME, BANNER, TAGLINE, METHOD, USER_AGENT
  __main__.py, cli.py     argument parsing, output selection, progress, exit codes
  banner.py               framed banner on stderr (plain line when not a terminal)
  config.py               Settings dataclass; from_env() reads DNSCHECKER_* and .env
  models.py               Status, Finding, CheckResult, DomainReport, CHECK_ORDER
  context.py              RunState (per run) and Ctx (per domain, with ctx.facts)
  dns.py                  all DNS: recursive, raw DNSSEC, direct; backends; network probe
  lookups.py              zone apex, registration state, origin AS
  domains.py              input parsing/normalization, registrable domain, host-name syntax
  http.py, rdap.py, whois.py   HTTPS client, RDAP, port-43 WHOIS (reused from mailchecker)
  runner.py               run preparation and the per-domain check order
  checks/                 one module per check (section 4)
  data/                   takeover fingerprints, public resolvers, common host names
  output/                 console, CSV, JSON, shared one-line summaries
tests/
  fakedns.py              fake DNS universe: authoritative servers + recursive resolver
  universe.py             the standard signed universe and helpers to run the tool on it
  test_integration.py     end-to-end runs with direct queries (16 tests)
  test_units.py           unit tests (19 tests)
  conftest.py             puts tests/ on sys.path; un-reserves .test (see 6.3)
```

`reports/` and `dnschecker-*.tar.gz` are git-ignored: local corpus results live there (section 7).

---

## 3. Architecture

### 3.1 Data model (`models.py`)

* `Status`: PASS, INFO, WARN, FAIL, ERROR, SKIP. A check takes its worst finding's status by rank (SKIP < PASS < INFO < ERROR < WARN < FAIL), and a domain takes its worst check's.
* `Finding(id, status, message, detail)`. The `id` is `<check>.<name>`, and since 1.0.0 it is a public contract. `message` is the one line users see; `detail` is the explanation shown with `-v` and kept in JSON.
* `CheckResult`: findings plus a free-form `data` dict (all of it lands in JSON), `confidence` (high/medium/low) and `skipped`. Its helpers `ok/info/warn/fail/error` add findings.
* `DomainReport`: one per input domain. It holds the checks in `CHECK_ORDER`, `notes` (explanations of what the host couldn't test), `zone` and `signed`.

### 3.2 State (`context.py`)

* `RunState` is shared by every domain in a run: settings, the `DNS` object, the HTTP client, the network probe result, caches (origin AS, registration state, propagation resolver health) and notes about the resolver.
* `Ctx` is per domain. `ctx.facts` is how checks pass data forward: `zone`, `child_ns`, `ns_ips`, `parent_ns`, `glue`, `probes`/`good_probes` (server test results), `axfr_records`, `denial` (the kind of NSEC/NSEC3), `wildcard`, `hostnames`, `failing_hosts`, `dnssec_status`.
* `ctx.direct`, `ctx.tcp` and `ctx.ipv6` say what the host can do. `ctx.active` is `direct and not passive`, and gates any contact with the domain's own servers.

### 3.3 The DNS layer (`dns.py`): three ways of asking

1. **Recursive** `DNS.query(name, type)`. Returns an `Answer` with the rcode, records, CNAME chain, TTL and AD flag. Callers must distinguish NXDOMAIN, NODATA and failure (`Answer.failed`); failures are never cached. Two retries (0.5 s and 1.5 s). **Every query sets CD**, so a validating resolver hands over a DNSSEC-broken zone's data instead of SERVFAIL. The rest of the analysis then still runs, and the DNSSEC check does its own validation.
2. **Raw DNSSEC** `DNS.raw(name, type)`. The whole response message with DO and CD set. Used only by the DNSSEC check and the NSEC walk. See 3.4 for the fallback logic.
3. **Direct** `DNS.send(server, message)` and `DNS.ask(server, name, type)`. One query to one server; follows TC to TCP unless told not to. Every server test, parent referral, consistency comparison, zone transfer and propagation query uses this.

Backends: `SystemBackend` (resolv.conf, or `--resolver`) and `DohBackend` (RFC 8484 wire format over HTTPS, default `https://dns.google/dns-query`). Wire-format DoH matters: unlike the JSON APIs, it carries RRSIG/NSEC records.

### 3.4 Run preparation (`runner.prepare`): trust nothing about the checking host

Done once per run, before any domain:

1. **Network probe** (`dns.probe_network`). A root server is asked for `. SOA` with no recursion, over UDP, over TCP and over IPv6. The result per path is `ok`, `blocked` (timeout) or `intercepted` (an answer without the AA bit: transparent DNS proxies). Direct tests run only where the result is `ok`. `--force-direct` and `--no-direct` override it.
2. **Resolver sanity.** The root NS set must resolve. If it doesn't, all lookups move to DoH and a note says so. This exists because some networks intercept DNS and answer only address queries.
3. **DNSSEC source.** If the resolver returns the root DNSKEY without signatures, DNSSEC data moves to DoH. On top of that, *every* raw answer without any RRSIG is asked again over DoH (`DNS.dnssec_fallback`). That includes an empty answer with no SOA. If the DoH copy is signed, the resolver is dropping signatures, and the rest of the run uses DoH (`DNS.dnssec_note`). This was the biggest source of false positives in validation (section 7): caching stub resolvers return records without the signatures they hold. The test universe sets `doh_url = ""` to disable the fallback so tests stay offline.

### 3.5 Check order (`runner.evaluate`)

```
domain.exists                     stop here if NXDOMAIN
nameservers.discover              facts: zone, child NS, NS addresses
gather: domain.registration, soa, records, caa, mail
gather: delegation, nameservers.run      then resolve_extra(parent-only NS)
servers                           facts: probes, good_probes, axfr_records
consistency
dnssec                            facts: denial, dnssec_status
hostnames                         facts: hostnames, failing_hosts (needs AXFR, denial, MX)
gather: takeover, propagation
```

Each check runs under `_guard`: an unexpected exception becomes an `<check>.internal` ERROR finding, never a crash. Domains run in parallel (`--workers`, default 4).

### 3.6 Outputs (`output/`)

* `summary.line(report, check)` gives one line of key data per check; the console and CSV both use it.
* **Console:** one panel per domain, then a summary table with several domains. The table is sized for 80 columns, with short headers and four-letter statuses. INFO findings are hidden without `-v` unless their name is in `console._KEY_INFO`.
* **CSV:** one row per domain. Columns: `<check>_status` and `<check>_findings` for every check, then the data columns in `csvout.DATA`. Watch out for collisions: `dnssec_status` is the check's status, and the DNSSEC state is `dnssec_state` (a 0.1.0 bug).
* **JSON:** everything, including every check's `data`, the settings, the network probe result and the DNSSEC source.

---

## 4. The checks: logic and design decisions

Severity guideline, as in mailchecker: FAIL is a misconfiguration or security problem; WARN a weakness or deviation from best practice; INFO worth knowing. Never blame the domain for something the checking host caused; that is what ERROR, SKIP and notes are for.

| Check | Module | Key logic |
|---|---|---|
| Domain | `domain.py` | RDAP through the `rdap.org` bootstrap, WHOIS fallback. Registry statuses are normalized (`clientTransferProhibited` and `client transfer prohibited` read the same). A missing transfer lock is WARN for generic TLDs and INFO for two-letter ccTLDs (many use authorization codes instead). |
| Delegation | `delegation.py` | Asks every address of every parent-zone server for `zone NS`: the referral, its glue, parent-server agreement, and the referral size without EDNS (512 bytes). Without direct queries, the RDAP nameserver list stands in. When glue has an address family the host doesn't publish, the message says exactly that. |
| Nameservers | `nameservers.py` | Count, syntax, CNAMEs, public addresses, IPv6, /24 and /48 diversity, origin AS (DNS-based IP-to-ASN mapping), provider key (`dns_provider()`), and the registration of nameserver domains. A single AS is WARN only for self-hosted nameservers; at a DNS provider it is INFO. |
| Server tests | `servers.py` | About 30 queries per server address. The EDNS tests follow the public EDNS-compliance methodology: version 1 must get BADVERS, unknown options and flags must be ignored. A dropped query is FAIL, a wrong answer WARN. AXFR uses `dns.query.xfr` with `relativize=False` (a 0.1.0 bug made names relative). `version.bind` is WARN only when it names software or gives a BIND-style version; opaque build tags are INFO. |
| Consistency | `consistency.py` | Serials compared per DNS provider (multi-provider setups keep separate serials). SOA fields, NS sets and apex records are compared across servers. Differing A/AAAA answers are INFO (geographic DNS). |
| SOA | `soa.py` | MNAME (internal/hidden), RNAME as a mailbox (escaped dots handled, deliverability checked), timers against common recommendations. |
| DNSSEC | `dnssec.py` | See 4.1. |
| Records | `records.py` | Apex CNAME, private/loopback/reserved addresses (`bad_address`), sinkholes (0.0.0.0, ::, 100::/64) treated as deliberate, `localhost.<domain>`, wildcards (`wildcard_probe`), verification-TXT inventory, deprecated types, TTLs. |
| CAA | `caa.py` | Tree climbing as CAs do it. A failed CAA lookup is FAIL, since CAs must then refuse to issue. So is an unknown critical tag. Issuer and parameter syntax, iodef. |
| Mail DNS | `mail.py` | MX hosts as DNS objects; MX on a special-use name (a `.invalid` leftover verification record) is one WARN. SPF and DMARC presence and basics only. Full analysis is mailchecker's job. |
| Hostnames | `hostnames.py` | See 4.2. |
| Takeover | `takeover.py` | See 4.3. |
| Propagation | `propagation.py` | See 4.4. |

### 4.1 DNSSEC

* **Chain.** `zone_cuts()` finds every zone from the root down, then `_zone()` validates each link: the DS set's RRSIG under the parent's trusted keys, DS-to-DNSKEY digest match (`ds_matches` computes the digest; key tags alone are not trusted), and the DNSKEY set signed by a DS-matched key. Statuses are secure, insecure, bogus or indeterminate. Below an insecure or broken zone, everything inherits that status.
* **Trust anchors.** `ROOT_ANCHORS` holds the IANA root KSK-2017 (tag 20326) and KSK-2024 (tag 38696) as DS records. `--trust-anchors FILE` replaces them; tests use their own. **When IANA rolls the root key again**, add the new DS from `https://data.iana.org/root-anchors/root-anchors.xml`, and remove an old one only after its revocation.
* **`SigCheck`** validates each RRSIG twice. First cryptographically, with `now` set inside its window, so "expired" and "invalid" can be told apart. Then for its window, with 300 s of skew allowed. The TTL-over-original-TTL test runs only on authoritative data (`authoritative=True`), because resolver TTLs are decremented and clamped (a 0.1.2 fix).
* **Zone data.** SOA, NS, apex records and NSEC3PARAM. Any RRset with no valid signature turns the zone bogus. The algorithm-coverage rule is checked too.
* **Denial.** A random non-existent name. NSEC coverage uses dnspython's canonical name ordering; NSEC3 coverage uses `nsec3_hash` and base32hex comparison of the next-closer name. The proof's kind is classified as `nsec` (walkable), `nsec3`, `compact` (RFC 9824) or `minimal` (white lies).
* **Missing DNSKEY.** Before reporting "DS at the parent but no DNSKEY", `_confirm_dnskey` asks over DoH and from the zone's own servers (a 0.1.5 fix).
* **Grading.** Algorithms per RFC 8624: 1, 3, 6 and 12 are FAIL; SHA-1 based (5, 7) and 10 are WARN. RSA under 1024 bits FAIL, under 2048 WARN. NSEC3 iterations over 100 FAIL, over 0 WARN (RFC 9276). Also CDS/CDNSKEY, and per-server signature validation.
* Validation uses `dns.dnssec.allow_all_policy`, so weak algorithms can still be validated and then graded by this tool's own rules.

### 4.2 Hostname discovery

Sources, in priority order (lower number first when the cap applies):

| Priority | Source |
|---|---|
| 0 | zone transfer |
| 1 | NSEC walk (direct when possible; up to `max_walk` = 500) |
| 2 | SRV names |
| 3 | the zone's own record targets, and SRV targets |
| 4 | Certificate Transparency: crt.sh (3 tries with backoff; its web front end is flaky) and Cert Spotter (one page without a key; up to 10 pages with `DNSCHECKER_CERTSPOTTER_KEY`) |
| 5 | passive sources (`api.subdomain.center`) |
| 9 | the built-in list of common names (`data/subdomains.txt`) |

* **Cap.** At most `max_hostnames` names are resolved, 3000 by default.
* **Resolution** (`resolve_host`): the A record first. AAAA is asked only when A isn't NXDOMAIN, which halves the cost of the many stale names from certificates and passive data.
* **What is kept.** Names that exist, have a CNAME, fail to resolve, or came from a trusted source. Other names that no longer exist are only counted (`no_longer_exist`). Guessed names that only resolve through the zone's wildcard are dropped.
* **Findings:** private addresses, directory-service SRV records in public DNS, names whose lookups fail.

### 4.3 Takeover

* **Dangling CNAMEs** (chain ending in NXDOMAIN) are classified by `_dangling` into one of:

  | Risk | Meaning | Status |
  |---|---|---|
  | `unregistered_target` | The target's registrable domain doesn't exist; RDAP confirms where possible | FAIL |
  | `internal_target` | Special-use TLD, a TLD missing from the public root, or the organization's own brand TLD (`lookups.registration_state`) | INFO |
  | `invalid_target` | Not a host name: a URL typed into a CNAME, or the root `.` | WARN |
  | `claimable` | `data.takeover.claimability()` says someone else can create that exact name | FAIL, or WARN for edge cases |
  | `dangling` | None of the above: a stale alias | INFO |
* **Claimability follows the shape of the name.** Each `Service` entry in `data/takeover.py` has `labels` (how many labels a customer-chosen name has before the suffix) and `otherwise` (the status for other shapes). Other rules:
  * Names containing a GUID label are never claimable (generated by the service).
  * Retired services are marked `nxdomain=False`, so they are never claimable.

  This came from validation: generated names with a random hash or ID, multi-label names at single-label services, environment-style names and retired CDN names had all been reported as claimable.
* **Live targets at fingerprinted services** are fetched over HTTPS and HTTP and matched against the service's "unclaimed" page (`unclaimed`). Fingerprint services marked `edge` give WARN with "confirm by hand".
* **Subdomain delegations.** A failing hostname is traced to its delegation (`_delegation`). It is claimable only if every delegated server fails, at least one of them **explicitly refuses** (timeouts alone could be the checking host), and the servers belong to a provider in `DNS_PROVIDERS`. Providers in `EDGE_DNS_PROVIDERS` (per-account nameserver sets) give WARN.
* **SPF** `include:`/`redirect=` domains that aren't registered.
* **Grouping.** `_report` emits one finding per (risk, service, edge) group, with a count and the first five names. The JSON keeps every row. One domain once produced 127 separate findings.

### 4.4 Propagation

* About 20 public resolvers (`data/resolvers.py`), health-checked once per run. Each is asked for the root NS set; whether it validates is *measured* with the deliberately broken `dnssec-failed.org`.
* Answers are compared with the authoritative data, gathered by direct queries when possible.
* Thresholds come from validation:
  * Failures or differences at fewer than a third of the resolvers are INFO, naming them.
  * `validation_failure` (FAIL) needs a signed zone, at least two validating resolvers failing, a majority of the validators failing, and non-validating resolvers answering.
  * An answer holding only some of the records and nothing else is truncation, not stale data. It is recorded in `partial_answers`, not reported. Three resolvers did this on most domains.
* Threat-blocking resolvers are compared with their operator's unfiltered service. NXDOMAIN or a null address there means the domain is blocked (FAIL).

---

## 5. Data files

* **`data/takeover.py`**: `SERVICES` (about 50 entries; fields `name`, `suffixes`, `nxdomain`, `fingerprint`, `status`, `regex`, `labels`, `otherwise`), `DNS_PROVIDERS` and `EDGE_DNS_PROVIDERS`.
  * **Maintenance:** service error pages and naming schemes change. Review against current public research on takeover-prone services every few months, and add a unit test in `test_claimability_by_name_shape` for every name-shape rule.
* **`data/resolvers.py`**: the propagation resolvers, with `filtered_peer` for threat-blocking pairs. Dead resolvers drop out by health check, but check the list yearly.
* **`data/subdomains.txt`**: about 270 common labels. `--wordlist FILE` adds more.
* **Root trust anchors**: in `checks/dnssec.py` (see 4.1).
* **Public suffix list**: the snapshot bundled with `tldextract`; there is no download at run time. Brand and new TLDs can be missing from it. `registration_state` then falls back to the last two labels and checks that the TLD exists in the root.

---

## 6. Testing

### 6.1 The fake DNS universe (`tests/fakedns.py`, `tests/universe.py`)

The development sandbox could not reach authoritative servers (port 53 was intercepted). So direct-query behaviour is tested against a local universe on loopback addresses, all sharing one free port (`settings.dns_port`):

| Address | Role |
|---|---|
| 127.0.0.1 | Recursive resolver: iterates from the fake root and follows CNAMEs |
| 127.0.0.2 | Root zone (`.`), signed |
| 127.0.0.3 | TLD `test`, signed, delegating `example.test` with glue and DS |
| 127.0.0.4, 127.0.0.5 | `example.test` (ns1, ns2), signed |

* Zones are signed with real ECDSA P-256 keys (`dns.dnssec.sign_zone`), so the chain-of-trust code is exercised for real. A temporary anchors file holds the root DS.
* The servers support UDP and TCP, EDNS, NSEC proofs, one-level wildcards, AXFR and CHAOS.
* `Behaviour` flags make a server misbehave: `refuse`, `open_recursion`, `axfr`, `version`, `drop_edns1`, `edns1_noerror`, `no_tcp`, `serial_offset`, `drop_nxdomain`.
* `universe.build(...)` options: `extra` (zone-file lines for `example.test`), `glue1`, `ds_mismatch`, `unsigned_child`, `expired_child`, `ns1`/`ns2` behaviours.
* `universe.check(u, anchors, **settings)` runs `prepare` and `evaluate` and returns `(report, run)`.

### 6.2 Adding a test

* **Integration:** build a universe with the misconfiguration, run `U.check(..., wordlist=False)` for speed, and assert with `U.status_of(check, "id")`. Always call `u.stop()` in a `finally`.
* **Unit:** pure functions (parsers, graders, claimability) go in `test_units.py`.

### 6.3 Gotchas

* `.test` is a special-use TLD, so `lookups.RESERVED_TLDS` would make every name in the universe "reserved". `conftest.py` removes `test` from that set for the test session.
* The universe must stay offline: `universe.settings()` disables RDAP, WHOIS, CT, passive sources, HTTP fingerprints and propagation, and sets `doh_url = ""`. Any new external source must also be switched off there.
* The fake server answers NSEC and RRSIG queries at a CNAME owner with the NSEC (an early test bug cut the NSEC walk short).
* CI (`.github/workflows/tests.yml`) runs on GitHub-hosted Ubuntu, where all of 127.0.0.0/8 is usable.

---

## 7. Validation history and lessons

### 7.1 Method

* **Corpus.** Five organizations from each of the 20 NAICS sectors, 100 root domains in all, run sequentially, one CSV per domain, compressed into one archive. Six full runs were made on the maintainer's host, which has real outbound DNS.
* **Analysis.** Each run was compared with the previous one. Findings were grouped by normalized message, and every new FAIL was checked by hand, and over DoH from a second host where possible.
* **Keep the corpus out of the repository**, so the docs stay free of company names. Keep a file of `sector:domain` lines under `~/dnschecker/reports/` (git-ignored) and run:

```bash
cd ~/dnschecker && git pull -q && source start-venv.sh && run=naics-$(date +%Y%m%d-%H%M) && out=~/dnschecker/reports/$run && mkdir -p "$out" && while IFS=: read -r s d; do [ -z "$d" ] && continue; echo "[$(date +%H:%M:%S)] $s $d"; dnschecker "$d" -o "$out/${s}_${d}.csv" 2>>"$out/run.log"; done < ~/dnschecker/reports/corpus.txt; tar -czf ~/dnschecker/dnschecker-$run.tar.gz -C ~/dnschecker/reports "$run" && echo "Done: ~/dnschecker/dnschecker-$run.tar.gz"
```

* **Sanity check of a run:** `run.log` should contain only banner lines and "Wrote 1 result(s)" lines. Anything else is a crash or an error worth reading.

### 7.2 What validation found (all fixed; details in CHANGELOG)

| Version | Problem found in the corpus | Root cause and fix |
|---|---|---|
| 0.1.1 | 34 of 100 domains reported DNSSEC-bogus | The local caching resolver returned records without signatures. Every unsigned answer is now re-asked over DoH. |
| 0.1.1 | Propagation WARN on 90 domains; "validation failure" from one flaky resolver | INFO below a third of the resolvers; validation failure needs a signed zone and most validators failing. |
| 0.1.1 | CNAMEs into brand or non-public TLDs called takeovers | `registration_state` learned reserved, internal and own-TLD states. |
| 0.1.1 | 127 findings for one domain | Takeover findings grouped. |
| 0.1.2 | TXT "differences" at three resolvers on most domains | They truncate large answers; strict subsets are ignored. |
| 0.1.2 | CT failed on most domains | Rate limit made worse by pagination; one page without a key, a passive source added. |
| 0.1.3 | Generated or retired cloud names reported claimable | Claimability by name shape (`labels`, GUIDs, retired services). |
| 0.1.3 | Delegations claimable on timeouts | An explicit refusal is required. |
| 0.1.4 | A URL inside a CNAME described as an internal name | `invalid_target`. |
| 0.1.4 | Takeover findings varying between runs | Discovery variance and the cap; cheaper resolution, cap 3000. |
| 0.1.5 | A signed domain reported bogus | The resolver returned an empty DNSKEY answer; missing DNSKEY confirmed over DoH and direct. |
| 0.1.5 | Hashed cloud app names WARN | Not claimable. |

### 7.3 Lessons worth keeping

* **Never trust the checking host's resolver for DNSSEC.** Stub resolvers drop signatures, return empty answers for large RRsets, and behave differently depending on their cache. Anything that would produce a FAIL from resolver data should be confirmed another way.
* **A single public resolver failing means nothing.** Several resolvers rate-limit, geo-block, or truncate large answers without retrying over TCP.
* **Claimability depends on how the service names resources**, not just on its domain suffix.
* **Discovery is the main source of run-to-run variance.** The checks are deterministic; which hostnames the external sources return is not.

---

## 8. Known limitations and backlog

Limitations (also in the README):
* Hostname discovery can't be complete. With CT rate-limited (Cert Spotter without a key allows few full-domain queries per hour) and crt.sh down, coverage drops. The largest domains exceed the 3000-name cap (some have about 6000 candidates).
* There is no detection of released cloud IP addresses behind address records.
* HTTP fingerprints drift as services change their error pages.
* Propagation shows what public resolvers see, not what every network sees.
* Rate-limited authoritative servers can look unresponsive; timeouts are retried once.

Candidate work, roughly by value:
1. **A run-level CT summary.** Today every domain gets its own INFO when Cert Spotter is rate-limited. One note per run, plus a startup hint to set the key, would be cleaner. This is a new feature (1.1.0); it must not change existing finding identifiers.
2. **Adaptive hostname cap**, or resolving candidates in batches until a time budget runs out, so very large domains are covered fully.
3. **Unknown-record-type test.** Some large provider fleets time out intermittently on the private-use type `TYPE65280`, a different server each run. Consider a second unknown type, or requiring two failures before warning.
4. **Corpus tooling.** A small script that compares two run directories (statuses per check, new and gone findings). The analysis in section 7 was done ad hoc each time.
5. **More passive and CT sources with optional API keys**, behind switches, each disabled in `universe.settings()`.
6. **Fingerprint and resolver list refresh**, on a schedule (section 5).

---

## 9. Conventions

* **Severities:** see section 4. Prefer INFO and naming the cause over WARN when something is usually not the domain's fault.
* **Finding identifiers** are stable since 1.0.0. Renaming one, removing one, or changing the CSV columns or JSON layout needs a major version (2.0.0). Adding new identifiers or data keys is a minor version.
* **Versioning:** bug fixes and severity or wording corrections bump the last number (1.0.1); new checks and features bump the middle number (1.1.0); breaking output changes bump the first number. The version lives only in `src/dnschecker/__init__.py`; the README's "Current version" line and the banner examples must match it.
* **Documentation** lives in `docs/`. It must not name specific companies, except sources the tool needs to function: the RDAP bootstrap, IANA, the CT services, the passive source, the IP-to-ASN service, the default DoH endpoint and the DNSSEC test domain. Service and resolver names belong in the data files, not the docs. Every release gets a CHANGELOG entry explaining *why*, in the style of the existing entries.
* **Code style:** small check modules with `async def run(ctx) -> CheckResult`; expensive or shared work goes through `ctx.facts` and the `DNS` cache; lines up to 120 characters; no new runtime dependency without a good reason.
* **Commits** go to `main`, ending with the attribution lines used throughout the history.

---

## 10. Release procedure

1. Change the code, add or adjust tests, run `pytest` (all green).
2. Bump `__version__` in `src/dnschecker/__init__.py`, then the README's "Current version" line and its two banner examples.
3. Add a CHANGELOG entry (date, the source of the fix, Fixed/Added/Changed). Update CHECKS.md for any new identifier.
4. Commit and push to `main`.
5. Tag from a machine with a GitHub token. Cloud agent sessions can push branches but not tags; the session's git proxy drops tag pushes:

```bash
cd ~/dnschecker && git pull -q && read -rsp 'GitHub token: ' GH_TOKEN && echo && git tag -a vX.Y.Z <commit> -m "dnschecker X.Y.Z" && git push "https://prisoner881:${GH_TOKEN}@github.com/prisoner881/dnschecker.git" vX.Y.Z; unset GH_TOKEN
```

The token needs Contents: read and write (fine-grained) or the `repo` scope (classic). Existing tags at the time of writing: whichever of `v0.1.0` to `v1.0.0` the maintainer has pushed; `git ls-remote --tags origin` shows them.

---

## 11. Notes for AI-assisted sessions

* Cloud sandboxes may intercept DNS on port 53 and strip DNSSEC records. The tool detects this and uses DoH automatically, but direct-query tests then can't be checked live. Use the fake universe (section 6), and validate on a real host with the corpus run (section 7).
* crt.sh may be down from the sandbox (502); that is the service, not the code.
* Corpus results arrive as a tar.gz archive. Extract it into a fresh directory and compare it with the previous run before changing anything. Confirm every suspected false positive over DoH before fixing it.
* The maintainer's host runs a caching stub resolver. Expect the "returned DNSSEC records without their signatures" note on most domains; it is working as intended.
