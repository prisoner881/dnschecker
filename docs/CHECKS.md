# Finding reference

Every finding has a stable identifier, `<check>.<id>`, and a status. Findings of one kind can be grouped: one finding then covers several names and gives the count. This page lists them by check. Where a finding can carry more than one status, the condition is given. `ERROR` findings mean a lookup failed and say nothing about the domain; the internal-error finding `<check>.internal` can appear on any check.

## domain

| Identifier | Status | Meaning |
|---|---|---|
| `domain.exists` | PASS | The domain resolves. |
| `domain.nxdomain` | FAIL | The domain does not exist; nothing else is checked. |
| `domain.lookup_failed` | ERROR | SOA and NS lookups both fail. |
| `domain.not_registrable` | INFO | The input is below its registrable (organizational) domain. |
| `domain.expiry` / `domain.expiring` / `domain.expired` | PASS / WARN (under 30 days) / FAIL | Registration expiry. |
| `domain.no_expiry` | INFO | Registration data has no expiry date. |
| `domain.recent` | INFO | Registered in the last 30 days. |
| `domain.status_client_hold`, `status_server_hold`, `status_redemption_period`, `status_pending_delete` | FAIL | Suspended, expired or being deleted. |
| `domain.not_registered` | FAIL | WHOIS reports the domain as not registered. |
| `domain.no_transfer_lock` | WARN (INFO for two-letter country-code TLDs) | No transfer lock. |
| `domain.partial_locks` | INFO | Transfer-locked, but not update- or delete-locked. |
| `domain.locks` / `domain.registry_lock` | PASS | Registrar locks; registry lock. |
| `domain.rdap_unavailable` | INFO | No registration data from RDAP or WHOIS. |
| `domain.registration_lookup` | ERROR | RDAP failed after a retry. |

## delegation

| Identifier | Status | Meaning |
|---|---|---|
| `delegation.valid`, `delegation.match` | PASS | Consistent delegation matching the zone's NS set. |
| `delegation.not_delegated` | FAIL | The parent answers NXDOMAIN. |
| `delegation.no_referral` | FAIL | The parent gives no NS records. |
| `delegation.partial_nxdomain` | WARN | Some parent servers answer NXDOMAIN. |
| `delegation.parent_inconsistent` | WARN | Parent servers disagree on the NS set. |
| `delegation.only_at_parent` / `delegation.only_in_zone` | WARN | NS sets of the parent and the zone differ. |
| `delegation.missing_glue` | FAIL | An in-zone nameserver has no glue. |
| `delegation.bad_glue` | FAIL (in-zone) / WARN | Glue differs from the nameserver's address. |
| `delegation.no_ipv4_glue` | WARN | In-zone nameserver without IPv4 glue. |
| `delegation.no_ipv6_glue` | INFO | Nameserver has IPv6 but no IPv6 glue. |
| `delegation.referral_truncated` | WARN | The referral exceeds 512 bytes without EDNS. |
| `delegation.parent_also_child` | INFO | Parent servers also host the zone. |
| `delegation.parent_server_unreachable` | INFO | Some parent-zone servers didn't answer. |
| `delegation.direct_skipped` | INFO | No direct queries; RDAP used instead. |
| `delegation.parent_ns_lookup`, `parent_unresolved`, `parent_unreachable` | ERROR | The parent zone's servers couldn't be found or reached. |

## nameservers

| Identifier | Status | Meaning |
|---|---|---|
| `nameservers.valid`, `nameservers.asn_diverse` | PASS | Valid names and public addresses; several autonomous systems. |
| `nameservers.no_ns` / `nameservers.single_ns` | FAIL | No NS records / only one. |
| `nameservers.many_ns` | INFO | More than 8 nameservers. |
| `nameservers.bad_name` | FAIL | Not a valid host name. |
| `nameservers.ns_cname` | FAIL | A nameserver is an alias. |
| `nameservers.ns_no_address` / `ns_private_ip` | FAIL | No address / a non-public address. |
| `nameservers.ns_lookup`, `lookup_failed` | ERROR | Lookup failed. |
| `nameservers.no_ipv6` / `ipv6_single` | WARN | No nameserver / only one with IPv6. |
| `nameservers.same_subnet` / `shared_address` | WARN | All in one /24 / all on one address. |
| `nameservers.same_subnet6` | INFO | All IPv6 addresses in one /48. |
| `nameservers.single_asn` | WARN (self-hosted nameservers) / INFO (a DNS provider's) | All in one autonomous system. |
| `nameservers.single_provider` | INFO | All at one DNS provider. |
| `nameservers.ns_domain_unregistered` | FAIL | A nameserver's domain is not registered (zone hijack). |
| `nameservers.zone` | INFO | The domain is part of a larger zone. |

## servers

| Identifier | Status | Meaning |
|---|---|---|
| `servers.valid` | PASS | All addresses authoritative and compliant. |
| `servers.unreachable` / `udp_unreachable` / `unreachable_all` | FAIL | No answer / TCP only / no address answered. |
| `servers.lame` | FAIL | Not authoritative for the zone. |
| `servers.no_tcp` | FAIL | No answer over TCP. |
| `servers.no_plain_dns` | FAIL | No answer without EDNS. |
| `servers.edns0` | WARN | EDNS0 answered without a proper OPT record. |
| `servers.edns1_dropped`, `edns_opt_dropped`, `edns_flag_dropped`, `do_dropped` | FAIL | Drops EDNS version 1 / unknown-option / unknown-flag / DO queries. |
| `servers.edns1_wrong`, `edns_opt_wrong`, `edns_flag_wrong`, `do_wrong` | WARN | Answers them non-compliantly. |
| `servers.unknown_type` | WARN | Unknown record types not answered NOERROR. |
| `servers.nxdomain_broken` / `nxdomain_no_soa` | WARN | Non-existent names not answered NXDOMAIN / NXDOMAIN without SOA. |
| `servers.case_not_preserved` | WARN | Query-name case changed. |
| `servers.buffer_ignored` | WARN | Answers larger than the advertised buffer. |
| `servers.dnskey_large` | INFO | The DNSKEY answer needs TCP. |
| `servers.any_full` | INFO | Full ANY answers over 1232 bytes. |
| `servers.open_recursion` | FAIL | Open recursive resolver. |
| `servers.zone_transfer` | FAIL | AXFR open to anyone. |
| `servers.version_disclosed` | WARN | Software or its version disclosed (version.bind). |
| `servers.version_answered` | INFO | version.bind answered with an opaque string. |
| `servers.identity_disclosed` | INFO | Server identity answered. |
| `servers.no_cookies` | INFO | No server supports DNS cookies. |
| `servers.direct_skipped`, `ipv6_skipped` | INFO | Tests not run from this host. |
| `servers.no_targets` | ERROR | No address to test. |

## consistency

| Identifier | Status | Meaning |
|---|---|---|
| `consistency.consistent` | PASS | Servers agree. |
| `consistency.serial_mismatch` | WARN | SOA serials differ within one provider. |
| `consistency.serials_per_provider` | INFO | Separate serials per provider (multi-provider DNS). |
| `consistency.soa_names` / `soa_timers` | WARN | SOA MNAME/RNAME or timers differ. |
| `consistency.ns_mismatch` | WARN | Servers serve different NS sets. |
| `consistency.apex_differs_ns`, `_mx`, `_txt`, `_caa` | WARN | Apex records differ between servers. |
| `consistency.apex_differs_a`, `_aaaa` | INFO | Address records differ (geographic DNS). |

## soa

| Identifier | Status | Meaning |
|---|---|---|
| `soa.valid` | PASS | Well-formed SOA. |
| `soa.missing`, `multiple`, `malformed` | FAIL | No SOA, several, or unparsable. |
| `soa.mname_syntax` | WARN | Primary name invalid. |
| `soa.mname_internal`, `hidden_primary` | INFO | Internal or hidden primary. |
| `soa.rname_at`, `rname_syntax`, `rname_undeliverable` | WARN | Contact mailbox invalid or undeliverable. |
| `soa.retry`, `expire`, `minimum` | WARN or INFO | Timer values against recommendations. |
| `soa.expire_short` | WARN | Expire shorter than refresh plus retry. |
| `soa.refresh`, `serial_format` | INFO | Unusual refresh; serial not YYYYMMDDnn. |
| `soa.lookup_failed` | ERROR | Lookup failed. |

## dnssec

| Identifier | Status | Meaning |
|---|---|---|
| `dnssec.secure` | PASS | Signed and validates from the root. |
| `dnssec.unsigned` | WARN | Not signed. |
| `dnssec.unanchored` | WARN | Signed, but no DS at the parent. |
| `dnssec.insecure_parent` | INFO | A zone above is unsigned. |
| `dnssec.ds_mismatch` | FAIL | No DS matches a DNSKEY (bogus). |
| `dnssec.no_dnskey` | FAIL | DS at the parent, no DNSKEY (bogus). |
| `dnssec.dnskey_not_signed_by_ds_key` | FAIL | The key set isn't signed by the key the DS points to. |
| `dnssec.rrsig_missing`, `rrsig_invalid`, `rrsig_expired`, `rrsig_not_yet_valid`, `rrsig_signer` | FAIL | Signature missing, invalid, expired, not yet valid, or by the wrong signer. |
| `dnssec.rrsig_unknown_key` | INFO (FAIL when no other signature validates) | Signature by an unpublished key. |
| `dnssec.rrsig_unsupported` | INFO | Algorithm this tool can't validate. |
| `dnssec.rrsig_expires_before_ttl` | WARN | A signature expires before the record's TTL runs out. |
| `dnssec.algorithm_not_covering` | WARN | Records not signed with every algorithm in the key set. |
| `dnssec.algorithm_forbidden` | FAIL | RSAMD5, DSA or ECC-GOST. |
| `dnssec.algorithm_deprecated` | WARN | SHA-1 based or not-recommended algorithm. |
| `dnssec.rsa_weak` / `rsa_short` | FAIL / WARN | RSA under 1024 / under 2048 bits. |
| `dnssec.ds_sha1`, `ds_gost` | WARN | Weak or unsupported DS digest. |
| `dnssec.ds_stale` | INFO | A DS points to no key while another matches. |
| `dnssec.ds_denial_missing` | INFO | The parent gave no proof that the DS is absent. |
| `dnssec.key_revoked`, `many_keys` | INFO | Revoked key; large key set. |
| `dnssec.nsec_walkable` | INFO | Plain NSEC: the zone can be enumerated. |
| `dnssec.compact_denial`, `minimal_nsec`, `wildcard` | INFO | Kind of denial of existence. |
| `dnssec.nsec_no_cover`, `nsec3_no_cover`, `denial_missing` | FAIL | Invalid or missing NXDOMAIN proof. |
| `dnssec.nsec3_iterations` | FAIL (over 100) / WARN (over 0) | NSEC3 extra iterations (RFC 9276). |
| `dnssec.nsec3_salt`, `nsec3_opt_out` | INFO | NSEC3 salt; opt-out. |
| `dnssec.cds_delete`, `cds_differs`, `cds_bootstrap` | INFO | CDS/CDNSKEY state. |
| `dnssec.cds_no_key` | WARN | CDS points to no published key. |
| `dnssec.server_rrsig_*`, `server_no_data` | FAIL | One server's signatures are missing or invalid. |
| `dnssec.server_ttl_over_original` | WARN | A server hands out a TTL above its signature's original TTL. |
| `dnssec.dnskey_inconsistent` | WARN | Servers serve different key sets. |
| `dnssec.no_source`, `ds_lookup` | ERROR | No DNSSEC data available; DS lookup failed. |

## records

| Identifier | Status | Meaning |
|---|---|---|
| `records.valid` | PASS | Apex records well-formed. |
| `records.apex_cname` | FAIL | CNAME at the zone apex. |
| `records.alias` | INFO | The (non-apex) domain is an alias. |
| `records.apex_private_ip`, `www_private_ip` | WARN | Private, loopback or reserved addresses. |
| `records.localhost` | WARN | `localhost.<domain>` resolves to loopback. |
| `records.no_address`, `no_ipv6`, `no_www` | INFO | No address, no IPv6, no `www`. |
| `records.wildcard` | INFO | The zone has a wildcard. |
| `records.verification_txt`, `txt_large` | INFO | Verification TXT records; oversized TXT set. |
| `records.spf_rrtype` | WARN | Deprecated SPF record type. |
| `records.hinfo`, `rp`, `https_rr` | INFO | HINFO, RP, HTTPS/SVCB records. |
| `records.ns_ttl_short`, `a_ttl_short`, `a_ttl_long` (and AAAA, MX) | INFO | Unusual TTLs. |

## caa

| Identifier | Status | Meaning |
|---|---|---|
| `caa.restricted`, `no_issuance`, `no_wildcard` | PASS | Issuance restricted / forbidden / no wildcards. |
| `caa.missing` | WARN | No CAA. |
| `caa.lookup_failed` | FAIL | CAA lookups fail (issuance blocked). |
| `caa.critical_unknown` | FAIL | Unknown critical tag (issuance blocked). |
| `caa.unknown_tag`, `malformed`, `bad_value`, `bad_iodef`, `no_issue_tag` | WARN | Record problems. |
| `caa.inherited`, `no_issuewild`, `no_iodef`, `flags` | INFO | Informational. |

## mail

| Identifier | Status | Meaning |
|---|---|---|
| `mail.valid`, `null_mx`, `dmarc_enforced` | PASS | MX healthy; null MX; DMARC enforcing. |
| `mail.null_mx_mixed`, `mx_ip_literal`, `mx_bad_name`, `mx_no_address`, `mx_private_ip` | FAIL | MX record problems. |
| `mail.mx_domain_unregistered` | FAIL | An MX host's domain is not registered. |
| `mail.mx_cname` | WARN | MX host is an alias. |
| `mail.mx_reserved` | WARN | MX names a special-use host such as `.invalid` (a leftover verification record). |
| `mail.no_mx`, `mx_no_ptr` | INFO | No MX; MX addresses without reverse DNS. |
| `mail.spf_multiple`, `spf_pass_all` | FAIL | Several SPF records; `+all`. |
| `mail.spf_missing`, `spf_neutral` | WARN | No SPF; no `-all`/`~all`. |
| `mail.dmarc_multiple`, `dmarc_bad_policy` | FAIL | Several DMARC records; no valid policy. |
| `mail.dmarc_missing`, `dmarc_none` | WARN | No DMARC; `p=none`. |
| `mail.mx_lookup`, `mx_lookup_failed`, `dmarc_lookup` | ERROR | Lookup failed. |

## hostnames

| Identifier | Status | Meaning |
|---|---|---|
| `hostnames.discovered` | PASS | Summary of what was found, by source. |
| `hostnames.private_addresses` | WARN | Public names resolving to private or reserved addresses. |
| `hostnames.internal_srv` | WARN | Directory-service SRV records in public DNS. |
| `hostnames.lookup_failures` | WARN | Names whose lookups fail. |
| `hostnames.nsec_enumerated`, `sinkholed`, `truncated`, `ct_unavailable`, `ct_partial` | INFO | Informational. |

## takeover

| Identifier | Status | Meaning |
|---|---|---|
| `takeover.none` | PASS | No dangling records. |
| `takeover.unregistered_target` | FAIL | CNAME targets whose domain is not registered. |
| `takeover.claimable` | FAIL / WARN (edge-case services) | Dangling CNAMEs to a service where the names can be claimed. |
| `takeover.unclaimed` | FAIL / WARN (edge-case services) | The service answers that the resources are unclaimed. |
| `takeover.invalid_target` | WARN | A CNAME holds something that is not a host name (often a URL). |
| `takeover.internal_target` | INFO | CNAMEs to names nobody can register (special-use, non-public or own brand TLD). |
| `takeover.dangling_cname` | INFO | Stale CNAMEs to names that don't exist and that nobody else can create. |
| `takeover.claimable_delegation` | FAIL / WARN (providers that assign nameservers per account) | Subdomain delegated to a DNS provider that doesn't serve it. |
| `takeover.lame_subdelegation` | WARN | Broken subdomain delegation. |
| `takeover.ns_unregistered` | FAIL | Subdomain delegated to a nameserver whose domain is unregistered. |
| `takeover.spf_include_unregistered` | FAIL | SPF include/redirect domain not registered. |

## propagation

| Identifier | Status | Meaning |
|---|---|---|
| `propagation.consistent` | PASS | Resolvers agree with the authoritative servers. |
| `propagation.all_fail` | FAIL | Every resolver fails. |
| `propagation.validation_failure` | FAIL | Most validating resolvers fail for a signed zone while non-validating ones answer (DNSSEC broken). |
| `propagation.some_fail` | WARN (a third or more) / INFO (a few) | Resolvers fail some lookups. |
| `propagation.nxdomain` | FAIL | Resolvers answer NXDOMAIN for an existing domain. |
| `propagation.ns_differs`, `mx_differs`, `txt_differs` | WARN (a third or more) / INFO (a few) | Records differ from the authoritative data; the message names the resolvers. |
| `propagation.a_varies`, `aaaa_varies` | INFO | Address records vary (geographic DNS). |
| `propagation.serial_behind` | INFO | Older SOA serials cached. |
| `propagation.blocked` | FAIL | Threat-blocking resolvers refuse the domain. |
| `propagation.no_resolvers` | ERROR | No public resolver answered. |
