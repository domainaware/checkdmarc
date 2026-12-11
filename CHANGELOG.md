# Changelog

## Unreleased

### Added

- DKIM: check the key record for one or more selectors with `-s`/`--dkim`
  on the CLI or `dkim_selectors` in `check_domains()`, covering syntax, key
  type and size, revoked keys, and testing mode (RFC 6376 section 3.6.1,
  RFC 8301, RFC 8463). Results appear under `dkim` in JSON output and as
  `dkim_*` columns in CSV output.
- DKIM2: each valid key gets separate DKIM2 readiness notes, including
  `mldsa44` keys, deprecated tags, and the required RSA exponent
  (draft-ietf-dkim-dkim2-dns-03, draft-ietf-dkim-dkim2-spec-09).

## 6.0.4

### Fixed

- SPF: concatenate TXT character-strings without removing literal quotes or
  backslashes before selecting records, so a split within or immediately after
  `v=spf1` is accepted in top-level, `include:`, and `redirect=` lookups as
  required by RFC 7208 section 3.3 (#286)
- DNS: escape literal quotes and backslashes in quoted TXT output so payload
  characters remain distinct from string boundaries (RFC 1035 section 5.1)
- DNS: preserve UTF-8 sequences split across TXT byte boundaries, retaining
  the original string lengths for SPF size warnings (RFC 1035 section 3.3)
- DNS: escape linefeeds in quoted TXT output so dnspython can parse it back
  into the original byte strings
- SPF: decode non-digit DNS escapes in quoted input to `parse_spf_record()`
  so escaped mechanism names and values can be assessed (RFC 1035 section 5.1)
- SPF: accept surrounding spaces, tabs, and line endings in quoted parser
  input without stripping payload whitespace or discarding Unicode and control
  characters between quoted strings

## 6.0.3

### Fixed

- SPF: a record split into several quoted strings was reported as one
  oversized string ("appears to be a single N-byte string") whenever it was
  reached through an `include:` or `redirect=`, or looked up with
  `get_spf_record()`. Only `check_spf()` asked the resolver to keep the
  boundaries between a TXT record's character-strings, so every other caller
  measured the whole record as one string. The lookup now always keeps them
  (#281)

### Changed

- SPF: the `quoted_txt_segments` argument of `query_spf_record()` is deprecated
  and ignored; passing it raises a `DeprecationWarning`. It never changed the
  returned record, which always has the quotes stripped
- SPF: the record size warnings cite RFC 1035 section 3.3 for the 255-byte
  limit on a single TXT character-string, which is where that limit is defined;
  RFC 7208 section 3.3 only says the strings are joined together

## 6.0.2

### Added

- DMARC, SPF, MTA-STS, SMTP TLS Reporting, and BIMI: warn when the record's name has both a TXT record and a CNAME record. A name with a CNAME record must have no other records (RFC 1034 section 3.6.2), so which record a receiver uses depends on its resolver: the local TXT record, the one at the CNAME target, or none at all. A CNAME whose target holds exactly the record that was found is not a conflict; more than one CNAME record always is (RFC 2181 section 10.1) (#276)
- SPF: `SPFError` exceptions carry a `warnings` list of what was noticed before the error; `SPFRecordNotFound` now also has the `data` attribute the other `SPFError` exceptions have

### Fixed

- DMARC: `check_dmarc()` dropped the warnings gathered while looking up the record (a record at the apex, a `psd=y` parent, and now the TXT-plus-CNAME conflict) whenever the record then failed to parse. Error results now carry a `warnings` list, and the CSV output fills `dmarc_warnings` for those rows too
- DNS: a nameserver that fails to answer (a timeout or other transport error) is now tried after the other configured nameservers for the next 60 seconds (`DNS_NAMESERVER_FAILURE_COOLDOWN_SECONDS` environment variable), in both the resolver-based lookups and the direct DNSSEC/TLSA queries. Failover between nameservers already happened within each query, but nothing remembered the failure, so checking many domains with an unreachable first nameserver paid its full timeout on every query
- SPF: warnings from looking up an `include:` or `redirect=` target's record (a TXT-plus-CNAME conflict, deprecated SPF-type records, oversized records) were dropped, also when that target's record then failed to parse; they are now part of the results next to the parser's warnings for the target, or of the error result when the check fails, including when the DNS lookup limit is exceeded or the lookup finds no usable record
- MTA-STS, SMTP TLS Reporting, and BIMI: `check_mta_sts()`, `check_smtp_tls_reporting()`, and `check_bimi()` dropped the warnings gathered before a failure (from the record lookup, and for MTA-STS also from the record parse and policy download); their error results now carry a `warnings` list, and the CSV output fills the warnings columns for error rows
- CSV: the `smtp_tls_reporting_warnings` column was written as a Python list instead of being `|`-joined like the other warning columns
- MX: the A/AAAA lookup of each reverse DNS hostname used the system resolver instead of the configured nameservers
- DNS: a retried query (`retries`) dropped `quoted_txt_segments` and the caller's cache
- CLI: repeating `-n`/`--nameserver` (or `--ns`, `--mx`) adds to the list instead of silently replacing the earlier values

## 6.0.1

### Fixed

- SPF: the RFC 6652 reporting modifiers `ra=`, `rp=`, and `rr=`, added in 5.8.0 and removed later, are recognized again; their values are validated against RFC 6652 §3 (`rp=` per erratum 6579) and surfaced in the parsed result as `ra`, `rp`, and `rr` next to `exp`, and a malformed value is warned about and ignored instead of failing the record. Warnings also cover the two RFC 6652 §3 semantic rules — `rp=` and `rr=` do nothing without `ra=`, and `ra=` is ignored in a record reached through an `include` — and `exp=` and these modifiers are now honored after `all` in any order

## 6.0.0

An RFC conformance audit compared every module line-by-line against its
governing specification (SPF: RFC 7208; DMARC: RFC 9989/9990; TLSRPT:
RFC 8460; MTA-STS: RFC 8461; SMTP/MX: RFC 5321/7505/2181; DNSSEC:
RFC 4033-4035; SOA: RFC 1035/2181; BIMI: draft-brand-indicators-14) and
found 81 discrepancies, most confirmed by executing the old code. This
release fixes all of them. Many fixes change validation verdicts —
records the specs call valid are no longer rejected, and records they
call invalid are no longer accepted — hence the major version.
This release also contains everything staged for 5.18.0, which
was never released.

### Breaking changes

- MX STARTTLS/TLS testing is now opt-in: pass `--check-mx-tls` on the CLI or `check_mx_tls=True` to `check_domains()`, `check_mx()`, or `get_mx_hosts()`. The `--skip-tls` flag and `skip_tls` parameter are still accepted but do nothing, and passing `skip_tls` emits a `DeprecationWarning`. As a result, MX host results no longer carry the `tls` and `starttls` keys, and the CSV `tls`/`starttls` columns are empty, unless TLS testing is turned on
- `check_dnssec()` performs a real chain-of-trust check anchored at the parent zone's DS record instead of verifying a zone's DNSKEY against itself. A zone with no DS at its parent (including "island of security" zones) is insecure per RFC 4033 §4.3 and returns `False`; a broken zone such as dnssec-failed.org returns `False` through any resolver, where it previously returned `True` through non-validating resolvers. Bogus (SERVFAIL with DS present) is now warned about distinctly from unsigned
- Unknown and extension tags/fields now parse with a warning instead of failing validation, as each spec requires: SPF unknown modifiers (RFC 7208 §6), DMARC unknown tags (RFC 9989 §4.7), TLSRPT extension fields (RFC 8460 §3), MTA-STS extension fields and policy keys (RFC 8461 §3.2), and BIMI unknown tags (draft §4.3). An unknown field is ignored only when it fits the spec's own extension grammar; a malformed extension name or value still fails the record or policy
- A TXT record unrelated to the record type being queried is now discarded instead of failing validation, per each spec's discard rule: TLSRPT (RFC 8460 §3.1), MTA-STS (RFC 8461 §3.1), BIMI (draft §7.2), and DMARC report authorization records (RFC 9990 §4). Each query also now returns the record carrying the version tag rather than whichever TXT record the resolver listed first. When a real record sits beside the unrelated one, the unrelated record is reported as a warning; when it is the only record present, the check reports that no record exists. DMARC authorization records are discarded silently, and a wildcard authorization record that is unrelated is still an error. Callers catching `UnrelatedTXTRecordFoundAtTLSRPT` or `UnrelatedTXTRecordFoundAtBIMI` should note that those queries now raise `SMTPTLSReportingRecordNotFound` and `BIMIRecordNotFound` instead
- Records the old code wrongly accepted are now invalid: SPF records exceeding the 10-DNS-lookup limit through `a`, `ptr`, or macro-valued terms (RFC 7208 §4.6.4 — the limit was previously only enforced for some mechanism types), SPF `include` of a domain with no SPF record (permerror per RFC 7208 §5.2), MTA-STS policies missing a required key (RFC 8461 §3.2 — the check was dead code), BIMI records missing the required `l=` tag (draft §4.3), lowercase `v=dmarc1` (RFC 9989 §4.8), and an SPF qualifier on a modifier or a value on the `all` mechanism (RFC 7208 §12)
- MTA-STS and TLSRPT records are now matched case-sensitively, with no whitespace allowed around the version tag's `=`, because RFC 8461 §3.1 and RFC 8460 §3 spell those literals with the case-sensitive `%s` notation of RFC 7405. Records such as `V=STSv1; id=…`, `v = STSv1; id=…`, `v=STSv1; ID=…`, and `v=TLSRPTv1; RUA=…` parsed before and are now syntax errors. DMARC is unaffected: RFC 9989 §4.8 makes its tag names case-insensitive and allows whitespace around `=`, which this release starts honoring
- The DMARC tree walk now applies RFC 9989 §4.10.2 Organizational Domain selection (`psd=n` wins; a `psd=y` record hands off to the record one label below it, warning when none is published there; otherwise the record with the fewest labels applies) instead of stopping at the closest parent record, which selected the opposite policy in the RFC's own worked example

### Added

- `--check-mx-tls` CLI flag and `check_mx_tls` API parameter (see breaking changes)
- `get_mx_record_set()` in `checkdmarc.utils`, returning MX hosts, warnings, null MX status, and the number of MX records in the answer (the new `MXRecordSet` type), parsed from dnspython rdata instead of text splitting. The record count is what separates "no MX records at all" from "MX records that produced no usable host"
- Null MX (RFC 7505) handling: a lone `0 .` record yields an explicit "does not accept mail" warning distinct from having no MX records (which now notes the RFC 5321 §5.1 implicit MX rule); a null MX coexisting with other MX records is flagged as an RFC 7505 §3 violation instead of producing an empty-hostname host entry; a root (`.`) target with a non-zero preference, such as `10 .`, is warned about as malformed instead of becoming an empty-hostname host entry
- MX target sanity warnings: IP-address literals (RFC 5321 §5.1), hostnames failing RFC 5321 §2.3.5 label syntax, and targets that are CNAME aliases (RFC 2181 §10.3)
- DNS over HTTPS (DoH) and DNS over TLS (DoT) support through the existing `nameservers` option, matching parsedmarc ([parsedmarc PR #886](https://github.com/domainaware/parsedmarc/pull/886)). Each entry picks its own transport: an IP address means plain DNS on port 53 exactly as before, an `https://` URL means DoH, and `tls://ip[:port][#hostname]` means DoT, where the port defaults to 853 and the optional `#hostname` names the server's TLS certificate identity, matching systemd-resolved's syntax. DoH queries go through a shared `httpx` client that honors the `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` and `SSL_CERT_FILE`/`SSL_CERT_DIR` environment variables, so checks can run on networks that block outbound DNS but provide an HTTP proxy. The DNSSEC, DNSKEY, and TLSA checks use the configured transports too. The `dnspython` requirement is now `dnspython[doh]>=2.7.0`, and `httpx>=0.26.0` is a new direct dependency for the shared DoH client

### Changed

- Update the GitHub Actions used by the workflows to their latest major versions: `checkout` v7, `setup-python` v7, `codecov-action` v7, `upload-artifact` v7, `download-artifact` v8, `configure-pages` v6, `upload-pages-artifact` v5, and `deploy-pages` v5. Most now run on Node.js 24 (`upload-pages-artifact` and `codecov-action` are composite actions). The deprecated `codecov/test-results-action` is replaced by `codecov/codecov-action@v7` with `report_type: test_results`, which is the same upload it performed before; no other workflow behavior changes
- Renamed identifiers whose names misdescribed what they hold, keeping the old names as deprecated aliases where they were public API:
  - `checkdmarc.dnssec.check_dnssec()` replaces `test_dnssec()`, matching every other module's `check_*()` entry point; `test_dnssec()` remains as a deprecated alias that warns
  - `get_mx_hosts()` takes `approved_mx_hostnames`, matching `check_mx()` and `check_domains()`; the old `approved_hostnames` keyword remains as a deprecated alias that warns
  - The CLI accepts `--nameservers` as an alias for `-n/--nameserver`, and `--approved-ns`/`--approved-mx` as clearer aliases for `--ns`/`--mx`
  - `MTASTSQueryResult`, `MTASTSCheckResult`, `SMTPTLSReportingQueryResult`, and `SMTPTLSReportingResult` replace their plural forms, matching the singular BIMI result types; the plural names remain as aliases
  - `MTA_STS_TAGS` and `SMTP_TLS_REPORTING_TAGS` replace the lowercase `mta_sts_tags` and `smtp_rpt_tags` constants, matching `BIMI_TAGS`; the lowercase names remain as aliases
- The `MXHost` type now declares the fields MX host dicts actually carry (`addresses`, `dnssec`, `tlsa`, `tls`, `starttls` as optional keys, with `hostname` and `preference` required in a new `MXRecord` base); the declared `ip_addresses` field never existed in any produced data
- Removed unused module-level copies of the DMARC grammar internals (`checkdmarc.dmarc.version_tag`, `tag_value`, and `START`), which duplicated the private grammar class and shadow-collided with unrelated locals
- Many internal variables renamed so a name no longer changes type or meaning mid-function (split results, parse results, pyleri grammar results, joined display strings); no behavior changes

### Removed

- The `pyopenssl` dependency, as planned in 5.17.5. checkdmarc stopped importing pyOpenSSL in that release; the floor was kept for one release only so upgrades would also move any leftover pyOpenSSL to a version compatible with `cryptography` 50

### Fixed

- SPF: the 10-lookup and 2-void-lookup limits are enforced after every counted term rather than in some branches only; `redirect` is ignored when an `all` mechanism is present (RFC 7208 §6.1); a `v=spf10`-style sibling TXT record is discarded instead of hiding a valid record (§4.5); multiple `all` mechanisms are valid with first-match semantics (§4.6.2); terms after `all` are no longer processed or counted; duplicate includes count their lookups like real evaluation; the term-value charset matches the §12 ABNF (so `%{ir=}` and `!` parse); exp-only macro letters `c`/`r`/`t` are rejected outside exp text (§7.2); the uppercase `R` transformer is accepted; `exp` is honored anywhere in the record and its name is matched case-insensitively after `all` (§4.6.1); `mx` CIDR suffixes are stripped before the DNS query instead of being sent as part of the name; dual-CIDR lengths and leading-zero CIDRs are validated; empty `a:`/`mx:`/`ptr:` domain-specs are rejected; an MX host with no A/AAAA records is a warning rather than a void DNS lookup, because §4.6.4 counts void lookups per term query, so records that used to fail the 2-void limit for that reason now pass; and a domain-spec that is not a fully qualified domain name (such as `exists:localhost`) is warned about, since receivers may treat it as a no-match (§4.8)
- DMARC: the grammar matches the §4.8 ABNF (any-length tag names, full value charset — mandatory percent-encoding like `%2C` in report URIs now parses, and bare `v=DMARC1` is valid); non-mailto report URIs are kept with a warning instead of invalidating the record (§4.7) and are validated against the RFC 3986 URI structure (scheme, authority with a real IP-literal when bracketed, path, query, and at most one fragment); `rua`/`ruf` values keep the case they were published with instead of being lowercased along with other tag values, since RFC 3986 makes only the scheme and host case-insensitive; invalid `adkim`/`aspf` values fall back to `r` with a warning; `fo=0:1` is reported as invalid (mutually exclusive), not "redundant", and a repeated value such as `fo=1:1` is invalid too; both fall back to `fo=0` with a warning; the record-detection filter tolerates ABNF-legal whitespace and case around `v=`; an unrelated TXT record no longer causes a false "authorization record not found"; an NXDOMAIN on the courtesy apex query no longer discards an already-found record; two citations to nonexistent RFC sections corrected
- BIMI: the organizational-domain fallback keeps the caller's selector instead of reverting to `default` (draft §7.2 step 6); the SVG-vs-certificate logotype hash check is tag-order-independent and hashes the raw bytes; SVG file size is measured in actual bytes instead of `sys.getsizeof` of a decoded string; the raw SVG bytes are handed to the XML parser instead of a lossy `errors="ignore"` decode, so malformed bytes fail validation rather than being silently dropped, and non-UTF-8 encodings declared in the XML declaration parse correctly; the `pct` warning fires only for `p=quarantine` per §7.1 step 9; empty `lps=` parses to an empty list; `l=`/`a=` URIs are validated against the `bimi-uri` ABNF (no raw spaces or unencoded commas, at most one `#` per RFC 3986); an IP-literal host is rejected in `a=`, whose prose requires an FQDN, but allowed in `l=`, which imports the URI grammar with no FQDN rule; unknown tags are ignored only when they fit the DKIM tag-value grammar the draft imports (RFC 6376 §3.2: no `.` or `-` in tag names, no control characters in values); the PEM-bytes certificate path reads the leaf certificate
- MTA-STS: the policy fetch no longer follows redirects and requires HTTP 200 exactly (RFC 8461 §3.3); MX pattern matching is anchored with `*` matching a single label, so `*.example.com` no longer matches `mail.example.com.evil.com` (§4.1); a TXT record without `id` returns `valid: False` instead of crashing; duplicate fields are first-wins with a warning (§3.2); mixed LF/CRLF policies parse; `mx` values are validated against the `["*."] Domain` ABNF with each label capped at 63 octets (RFC 1035 §2.3.4); record detection keys on `v=STSv1;` including the semicolon, while the grammar-legal `v=STSv1 ;` form is accepted with a warning that senders applying the §3.1 discard rule literally will ignore the record; a policy field value may contain colons, since §3.2 separates the name from the value at the first colon; the query raises `SPFRecordFoundWhereMTASTSRecordShouldBe` when an SPF record sits at the MTA-STS name; `id` is capped at 32 alphanumerics; `max_age` accepts only plain digits; a CR that is not part of a CRLF line ending (such as `\r\r\n`) is a policy syntax error instead of being silently stripped (§3.2); whitespace before a policy field name or between the name and the colon is a syntax error, since the §3.2 delimiter is `":" *WSP`
- TLSRPT: whitespace around commas between `rua` URIs is accepted per the §3 ABNF; repeated `rua` fields merge their destinations, since §3 supports declaring more than one rua (other repeated tags still warn with first-wins); record detection keys on `v=TLSRPTv1;` per §3.1, while the grammar-legal `v=TLSRPTv1 ;` form is accepted with a warning that senders applying the discard rule literally will ignore the record; URI validation is anchored so garbage-prefixed schemes are rejected; a bracketed https authority must be a real IPv6 address (RFC 4291) and `#` may appear only once, as the RFC 3986 fragment delimiter; a mailto local part follows the RFC 5322 dot-atom rules (no leading, trailing, or doubled dots); the parser returns the matching TLSRPT record instead of whichever TXT record sorted first
- SMTP: negative STARTTLS results are cached like positive ones; the port-465 fallback failure warning names the implicit-TLS probe instead of reading as a port 25 failure
- SOA: `check_soa()` walks from the domain up through each ancestor to the base domain and reports the first SOA it finds, so a delegated child zone reports its own SOA and contact rather than the base domain's (RFC 2181 §7); `soa_rname_to_email()` handles RFC 1035 §5.1 escapes, including an escaped backslash before a real label separator, and quotes a decoded local part that is not a plain dot-atom (RFC 5322 §3.2.4) so the returned address is always syntactically valid; escapes in the domain labels are decoded too, with each label validated on its own before joining so an escaped dot (one DNS label holding a literal dot) is an error rather than silently moving the label boundary to a different mailbox domain
- DNSSEC: caller-supplied caches are forwarded to `get_dnskey()`; the `dnssec` result-key documentation states what the boolean actually means; a nameserver answering REFUSED, FORMERR, or the like is treated as a failed attempt and the next nameserver is tried, instead of the error being mistaken for a clean empty answer that means "no records". This applies to the chain check, `get_dnskey()`, and `get_tlsa_records()` alike: previously the first server's error ended the lookup, so a second nameserver holding the answer was never asked, and `get_dnskey()` cached the failure as though the zone were unsigned. A lookup that could not complete is no longer cached at all. In the chain check a SERVFAIL is still reported as bogus when the parent publishes a DS record, while a SERVFAIL on the DS query itself is reported as a check that could not complete. TLSA records whose signature does not verify are now reported as such rather than being logged as a query error; the record types consulted below a zone apex now include AAAA and TXT, so a name whose only signed record set is one of those is no longer reported as uncovered
- An SPF `a` mechanism's CIDR suffix now applies to the returned addresses. A split result was reassigned over the same variable, so the length check inspected the hostname string: `a:example.com/24` silently lost its suffix, a two-character hostname had its second character used as one, and `a/24` failed to default to the current domain
- The `DNS_CACHE_MAX_AGE_SECONDS` environment variable now actually configures the DNS cache, which was wired to the DNSSEC constant, so the documented variable had no effect and `DNSSEC_CACHE_MAX_AGE_SECONDS` silently controlled both caches
- The `domains` field of BIMI certificate metadata now stays a list when the checked domain does not match the certificate; building the error message rebound the list to a joined string. That message now separates the domains with commas rather than periods
- MTA-STS policy `mx` values are now validated against the whole value instead of any substring; an unanchored search accepted any value containing a single legal character, so `mx: not a hostname!` passed as an MX entry, and the "Invalid mx value" error was nearly unreachable
- `parse_mta_sts_record()`'s docstring no longer claims tag values carry descriptions; MTA-STS tag values are plain strings and `include_tag_descriptions` currently adds none
- An SPF `exp` modifier with an empty value (`exp=`) now raises `SPFSyntaxError` as intended; the check compared the value to the integer 0, which never matches a string, so the empty modifier was silently accepted
- A BIMI record with an empty `l` tag no longer warns about DMARC policy requirements that only apply when a logo is published; the check compared the tag's dict to an empty string, which is always unequal. (A record with no `l` tag at all is now rejected outright — see the breaking changes above — where it previously crashed with a `KeyError` on this comparison)
- `check_bimi()` no longer discards the warnings raised while locating the record — an unrelated TXT record beside it, or a record published at the root of the domain — by overwriting them with the parser's warnings. `check_mta_sts()` already merged both sets
- A certificate's wordMark attribute is now labeled `wordMark` in BIMI certificate metadata instead of its raw dotted OID string; a trailing comma made the label table's key a one-element tuple
- `check_mta_sts()` no longer passes its DNS timeout as the HTTP timeout for the policy download; the download uses `DEFAULT_HTTP_TIMEOUT`, as the BIMI check already did
- `DMARCRecordNotFound` now calls its parent constructor, so its message is carried explicitly rather than through a CPython quirk and its `data` attribute exists like other DMARC errors
- SOA range and type errors now name the field that failed (`retry`, `expire`, or `minimum`) instead of always naming `refresh`
- The BIMI check's DMARC policy warning stated the opposite of the requirement; it now reads "The DMARC policy (p tag) must be set to quarantine or reject"
- The certificate metadata field for the X.509 subjectAlternativeName extension was misspelled `serviceAlternativeName`; code reading that key from BIMI certificate results should update
- The `User-Agent` header sent on HTTP requests had doubled parentheses around the OS name
- The example authorization record in the "does not indicate that it accepts DMARC reports" error contained a stray quote and a run of spaces from a misplaced line continuation
- SPF TXT length warnings now report sizes in bytes, matching what is measured and what RFC 7208 § 3.3 limits, instead of calling them characters
- Cleaned up user-facing messages across the package: corrected articles ("Found an SPF record…"), IPv4/IPv6 capitalization, double spaces, missing periods, inconsistent RFC citation punctuation, the garbled DMARC fo tag redundancy warning, and the parked-domain MX warning, which now reads "MX records found on a parked domain"
- Corrected inaccurate docstrings throughout: copy-paste artifacts ("MTA-HTS", "SIS-MTA", "Tne", the wrong TLSRPT record location), missing parameters and return keys, the stale claim that BIMI file content is not analyzed, and wrong exception cross-references
- Fixed documentation drift: the CLI usage block in the docs was missing `--retries` and is now generated from the real `--help` output, the docs index pointed at a nonexistent CI workflow badge, and README/docs typos are corrected

## 5.17.5

### Security

- Require `cryptography>=50.0.0` and remove the `<49.0` cap so installs get the fix for the PKCS#7 decryption padding oracle ([GHSA-g6cj-pr64-35w5](https://github.com/advisories/GHSA-g6cj-pr64-35w5)). checkdmarc does not use PKCS#7 decryption, but the old range could never resolve a patched version

### Changed

- Automate releases and docs deployment: pushing a version tag now runs the full CI suite (lint, type check, and a Python 3.10–3.14 test matrix), builds the package, publishes it to PyPI via Trusted Publishing, creates the GitHub Release with the tag's changelog section as its notes, and deploys the Sphinx docs to GitHub Pages. This replaces the manual `build.sh` script and the hand-copied `gh-pages` branch
- Fix the Changelog link in the package metadata, which pointed at the nonexistent `master` branch
- Raise the `pyopenssl` floor to `>=26.4.0`. checkdmarc no longer imports pyOpenSSL — certificate handling uses `cryptography.x509` directly — but the dependency is kept for one release so upgrades also move any leftover pyOpenSSL to a version compatible with `cryptography` 50. It will be removed in the next release

### Fixed

- Update the network variant of the missing-include-domain SPF test to expect the `Error when processing` warning prefix introduced in 5.17.2; only the mocked variant was updated at the time, so the network test failed on every run

## 5.17.4

### Fixed

- Stop crashing with `AttributeError: 'NoneType' object has no attribute 'name'` when checking a domain whose DNS answer contains a chain of names, such as `aws.amazon.com`. The DNSSEC check assumed a two-record answer was always a record plus its signature, so it passed a missing signature to the validator; it now selects the record and signature by name and type ([issue #265](https://github.com/domainaware/checkdmarc/issues/265))
- Stop treating the first record in a DNSKEY answer as a key regardless of its type, which made a domain that answers with a chain of names appear to have a key it does not have. The base domain is now checked instead, as it already was for an empty answer
- Apply the same record selection to the TLSA lookup, which could crash the same way for a mail host whose name points at another name
- Honor a caller-supplied `cache` in `get_dnskey()` when it falls back to the base domain; the fallback previously wrote to the module-level cache instead, leaving the caller's cache empty and leaking results between callers
- Read TLSA results from the caller-supplied `cache` in `get_tlsa_records()`, which previously wrote to that cache but always read from the module-level one, so a caller's own cached entries were never used
- Remove an unreachable `dns.resolver.NoAnswer` handler in the DMARC lookup; an earlier handler in the same `try` block already caught it
- Report the CSV `tls` column from each MX host's `tls` field instead of its `starttls` field, and make both columns fail when any host lacks support. Both columns were built by formatting `starttls` into a string, so the "one host failed" check compared a string to `False`, never matched, and left each column holding whichever value the last host happened to have. `results_to_csv_rows()` now returns real booleans for these columns; the text written to a CSV file is unchanged

### Changed

- Log through a per-module logger (`checkdmarc.spf`, `checkdmarc.dnssec`, and so on) rather than the root logger, so an application embedding this library can filter or re-level its output separately from its own. The CLI's `--debug` output is unchanged
- Narrow the handler around the obsolete SPF type record lookup to DNS and socket errors instead of catching every exception, so unexpected errors surface instead of being silently discarded, and record the skipped lookup at debug level
- Apply the current ruff rule set across the package and tests — import order, comprehensions in place of `map()` with a lambda, combined `with` statements, and bare `raise` when re-raising a caught exception. These are all behavior-preserving

## 5.17.3

### Changed

- Narrow the advisory SPF record size check to catch only `UnicodeError` (raised when a record can't be encoded to UTF-8) instead of swallowing every exception, and log the skip at debug level
- Replace the remaining broad `except Exception` handlers across the package with the specific exception types each block can recover from, so unexpected programming errors surface instead of being masked. As a result, intentional record-validation errors (e.g. `MultipleSPFRTXTRecords`, `MTASTSRecordInWrongLocation`) now propagate as their own types rather than being converted to a generic "record not found" error
- Modernize type annotations to PEP 604 syntax (`X | None` and `X | Y` instead of `Optional[X]` and `Union[X, Y]`) throughout the package

### Fixed

- Declare the supported Python floor with the correct `requires-python` key (the previous `python_requires` key is not recognized in a PEP 621 `[project]` table, so the published metadata advertised no minimum and pip would install on end-of-life Python versions where the modern type-alias syntax fails). Also add per-version Python classifiers for 3.10–3.14

## 5.17.2

### Fixed

- Discard TXT records with leading whitespace instead of treating them as valid SPF records, since RFC 7208 section 4.5 requires a record to begin with exactly `v=spf1` ([issue #258](https://github.com/domainaware/checkdmarc/issues/258))

### Security

- Require `cryptography>=48.0.1` to avoid the vulnerable OpenSSL bundled in earlier `cryptography` wheels ([GHSA-537c-gmf6-5ccf](https://github.com/advisories/GHSA-537c-gmf6-5ccf))

## 5.17.1

### Fixed

- Accept uppercase SPF macro letters (e.g. `%{S}`), which are valid per RFC 7208 section 7.3 ([PR #257](https://github.com/domainaware/checkdmarc/pull/257))

## 5.17.0

### Added

- Warnings for deprecated Sender ID TXT records ([PR #255](https://github.com/domainaware/checkdmarc/pull/255))

### Changed

- `NXDOMAIN` errors are more detailed ([PR #256](https://github.com/domainaware/checkdmarc/pull/256))

## 5.16.2

### Changes

- BIMI: forbidden `x`/`y` attributes on the root `<svg>` element are now
  actually rejected. `get_svg_metadata` was reading the wrong xmltodict
  keys, so the existing rejection in `check_svg_requirements` never fired
  on real SVGs. The metadata also lost the `y` value to a typo that
  clobbered `metadata["x"]`.
- DNSSEC: narrowed three broad `except Exception` clauses to specific
  exception types (`dns.exception.DNSException`, `OSError`, `EOFError`)
  so programming errors propagate instead of being silently swallowed.

## 5.16.1

### Changes

- Simplify the warning emitted for `pct`/`rf`/`ri` to just "Support for
  the {tag} tag was removed in RFC 9989".

## 5.16.0

### Changes

- Rename DMARCbis references to RFC 9989
- In compliance with RFC 9989, treat a DMARC `p` tag as `p=none`, instead of requiring it
  - Instead, a warning is raised that older versions of DMARC require it
- DMARC: the `pct`, `rf`, and `ri` tags are removed in RFC 9989. They are no
  longer implicitly added to parsed results, are no longer strictly validated
  (invalid values that previously raised now just warn), and explicit use
  emits a "removed in RFC 9989" warning. Pre-9989 readers may still honor
  them, so the value is left intact for those consumers.
- DMARC: unknown tags are now ignored with a warning instead of raising
  `InvalidDMARCTag`, per RFC 9989 ("Unknown tags MUST be ignored").
- DMARC: the order constraint that `p` must immediately follow `v` is now a
  warning rather than a hard syntax error. RFC 9989 permits any tag ordering
  after `v`; older RFC 7489 readers may still expect `p` second.
- DMARC: the `!size` suffix on `rua`/`ruf` URIs is now flagged as obsolete
  syntax (RFC 9989 says reporters MUST ignore it). The warning still fires
  because pre-9989 readers may still honor it.
- DMARC: the RFC 9989 tree walk now continues all the way to single-label
  parents (TLDs). PSD operators publish their policy at e.g. `_dmarc.gov`
  with `psd=y`, and the previous "don't query TLDs" short-circuit prevented
  PSD discovery (the main reason RFC 9989 added the tree walk).
- DMARC: during the tree walk, parent queries no longer trigger the
  apex-fallback "wrong-location" check. A stray `v=DMARC1` at a parent
  domain's apex used to spuriously abort the walk with
  `DMARCRecordInWrongLocation`; that check is now only applied to the
  originally requested name.

## 5.15.5

### Fixes

- BIMI: stop masking `MultipleBIMIRecords`, `UnrelatedTXTRecordFoundAtBIMI`,
  and `BIMIRecordInWrongLocation` behind `BIMIRecordNotFound`. The
  apex-fallback handler also had a missing `raise`, so a record placed at
  the apex (instead of the `_bimi` selector) was silently treated as
  "not found" (#246).
- BIMI: extend the grammar to accept the canonical `lps=` value
  format — a comma-separated list of local-part selectors per
  [draft-bimi-14 § 4.3.14](https://www.ietf.org/archive/id/draft-brand-indicators-for-message-identification-14.html).
  The grammar previously only accepted values matching one of
  `bimi1`, an HTTPS URL, `personal`, or `brand`, so the canonical
  comma-separated form raised `BIMISyntaxError`. Also fix the parser
  to write the parsed selector list back to the tag value (#246).
- DMARC: stop masking `DMARCRecordInWrongLocation` behind
  `DMARCRecordNotFound` in `_query_dmarc_record`'s apex-fallback path (#248).
- SMTP: the cache-write paths in `test_tls` and `test_starttls` used
  `if cache:`, which is falsy for an empty `ExpiringDict`. The first
  cache entry was silently dropped, so subsequent SMTP probes kept
  hitting the network (#244).
- SPF: `parse_spf_record`'s redirect handler used `except DNSException as
  error:`, shadowing the function-level `error` accumulator. Python
  deletes the name on except-block exit, so the trailing `if error:`
  raised `UnboundLocalError` (#247).

### Changes

- Test suite reorganized from a single `tests.py` into per-module
  files under `tests/`. Network-dependent tests are paired with
  fully-mocked counterparts; CI runs the mocked branch, local runs
  the real-network branch.
- Project test coverage raised from 67% to 96%; every module is now
  at ≥ 90%. Coverage and test results are uploaded to Codecov on
  each CI run.

## 5.15.4

### Fixes

- Stop reporting `jurisdictionOfIncorporationStateOrProvinceName` /
  `jurisdictionOfIncorporationLocalityName` as required when both are absent.
  Per VMC Requirements §7.1.4.2.2(j), entities incorporated at the country
  level (e.g. `bbc.co.uk`) MUST include only `jurisdictionCountryName` —
  state/province and locality MUST NOT be present. The same correction
  applies to the parallel `statute*` fields for Government Marks
  (§7.1.4.2.2(s)). The locality-level form is still validated:
  `jurisdictionOfIncorporationLocalityName` (and `statuteLocalityName`)
  now imply that their state/province counterpart must also be present
  (#242).
- Deduplicate the bidirectional "either A or B" error so the
  `localityName` / `stateOrProvinceName` rule is reported once instead
  of twice when both fields are absent.

### Changes

- Warn when a BIMI SVG `<title>` element is a generator/template
  placeholder (e.g. `bimi-svg-tiny-12-ps`, `Untitled`). The title should
  be a descriptive name for the brand or mark.
- Document that BIMI mark certificates are validated against the
  AuthIndicators Working Group's
  [Minimum Security Requirements for Issuance of Mark Certificates](https://bimigroup.org/resources/VMC_Requirements_latest.pdf).

## 5.15.3

### Fixes

- Display a warning is a BIMI image is provided without a VMC/CMC

## 5.15.2

### Changes

- Cap the per-query UDP timeout at `min(1.0, timeout)` for single-nameserver
  configurations as well as multi-nameserver ones. Previously, when only one
  nameserver was configured (or the system default list had a single entry),
  `resolver.timeout` and `resolver.lifetime` were both set to the full
  `timeout` budget, which collapses dnspython's UDP retry loop to a single
  attempt — a single dropped UDP datagram then consumed the whole lifetime
  and raised `LifetimeTimeout`, while `dig` (which defaults to `+tries=3`)
  would mask the same blip by retrying. dnspython now retries UDP within
  the lifetime window (~2 attempts at the default 2s budget), matching
  `dig`'s behavior in spirit and eliminating spurious single-NS timeouts
  on paths with occasional packet loss.

## 5.15.1

### Changes

- Revert the 5.15.0 default of auto-configuring public nameservers
  (`1.1.1.1`, `8.8.8.8`) when no `nameservers` are passed. When `nameservers`
  is `None`, `checkdmarc` now falls back to the system-configured resolvers
  again (`/etc/resolv.conf` on Linux/macOS, the OS resolver on Windows),
  matching the 5.14.x and earlier behavior. The auto-configured default would
  surprise users running split-horizon or internal DNS and broke workflows
  that previously relied on the system resolver.
- Rename the exposed constant from `DEFAULT_DNS_NAMESERVERS` to
  `RECOMMENDED_DNS_NAMESERVERS` to reflect that it is an opt-in
  recommendation, not an automatic default. It is re-exported from the
  package root as `checkdmarc.RECOMMENDED_DNS_NAMESERVERS` so callers can
  easily opt in with
  `check_domains(..., nameservers=RECOMMENDED_DNS_NAMESERVERS)`.
- Documentation now calls out mixing public resolvers from different
  providers as a best practice for public-internet checks.

## 5.15.0

### Changes (breaking)

- Rename the `timeout_retries` kwarg to `retries` across all public APIs, and
  rename the CLI flag `--timeout-retries` to `--retries`. The retry logic now
  covers transient failures beyond timeouts — `dns.resolver.LifetimeTimeout`,
  `dns.resolver.NoNameservers` (typically a SERVFAIL from upstream), and
  `OSError` during TCP fallback. `NXDOMAIN` and `NoAnswer` remain
  non-retryable (definitive negative answers).
- Change the default retry count from `2` to `0`. The retry loop tripled
  worst-case query time without helping when stalls were caused by
  misbehaving authoritative nameservers. Callers that want retries can pass
  `retries=2` or use `--retries 2` on the CLI.
- Cap the per-nameserver query budget at `min(1.0, timeout)` seconds, with
  an overall `lifetime = timeout * len(nameservers)`. When multiple
  nameservers are configured, dnspython now falls through to the next one
  after at most 1s instead of letting a single slow or broken nameserver
  consume the whole lifetime before any fallback is attempted. Failover
  across the configured list happens inside each attempt; `retries` retries
  the whole attempt after all configured nameservers have been tried.
- Default to a mix of public DNS providers (`1.1.1.1`, `8.8.8.8`) when no
  nameservers are passed, instead of falling back to `/etc/resolv.conf`.
  Combined with the per-nameserver cap above, this gives cross-provider
  failover out of the box — a slow or broken path at one resolver falls
  through to the other within ~1s. Exposed as
  `checkdmarc._constants.DEFAULT_DNS_NAMESERVERS`. Users that need
  system-configured or internal resolvers can still pass them explicitly
  via `nameservers=...` or `--nameserver`.
- Centralize default timeouts and retry counts as constants in
  `checkdmarc._constants` (`DEFAULT_DNS_TIMEOUT`, `DEFAULT_DNS_MAX_RETRIES`,
  `DEFAULT_SMTP_TIMEOUT`), matching the existing `DEFAULT_HTTP_TIMEOUT`
  pattern. Function defaults now reference these constants so tuning is a
  one-file change.

## 5.14.3

### Fixes

- Fix type of `approved_mx_hostnames` parameter in `check_domains` (closes #238)
- Resolve Pyright/Pylance type errors and warnings across the project:
  - Use `Literal[True]`/`Literal[False]` for `valid` in `DMARCResults` /
    `DMARCErrorResults` to enable discriminated union narrowing
  - Make `nameservers` parameter `Optional` in `check_mx`, `get_mx_hosts`, and
    `get_tlsa_records` to match call sites and the underlying `query_dns`
  - Type `get_nameservers` return as `NameserverResultOk`; type the error path
    in `check_ns` as `NameserverResultError`
  - Type `parsed_dmarc_record` in `parse_bimi_record` / `check_bimi` as
    `Optional[Union[DMARCResults, DMARCErrorResults]]`
  - Type `results_to_json`, `results_to_csv`, and `results_to_csv_rows` inputs
    as `DomainCheckResult | list[DomainCheckResult]`
  - Remove stray tuple wrapper around an `add_argument` call in the CLI

## 5.14.2

### Fixes

- Fix unclosed socket `ResourceWarning` in `test_tls` and `test_starttls` by
  using SMTP context managers and replacing `timeout-decorator` with smtplib's
  built-in `timeout` parameter
- Remove `timeout-decorator` dependency

## 5.14.1

### Fixes

- Make the DMARC `p` tag required again until DMARCbis is released with an RFC number.

## 5.14.0

### DMARCbis changes

- **New tags**: `np` (non-existent subdomain policy), `psd` (PSD flag), `t` (test mode) with descriptions, defaults, and validation
- **Removed tag warnings**: `pct`, `rf`, `ri` descriptions appended with "Removed in DMARCbis." and emit warnings when explicitly present in a record
- **Optional `p` tag**: Missing `p` now produces a warning and defaults to `none` instead of raising an error

  ```text
  "The p tag is optional in DMARCbis, but is required in older versions of DMARC."
  ```

- **DNS tree walk**: `query_dmarc_record` replaces PSL-based `get_base_domain` lookup with the DMARCbis tree walk algorithm (walks parent domains one label at a time, with 8-label query limit optimization)

### Bug fixes

- **`dmarc.py` — `get_dmarc_tag_description`**: `allowed_values` was always `{}` — never populated from `dmarc_tags[tag]["values"]`, making value-specific descriptions dead code
- **`dmarc.py` — `_query_dmarc_record`**: `f"The domain {0} does not exist.".format(domain)` mixed f-string with `.format()`, producing `"The domain 0 does not exist."` regardless of input
- **`mta_sts.py` — `parse_mta_sts_policy`**: 4 missing `raise` keywords — exceptions for duplicate keys, invalid version, invalid mode, and non-integer max_age were instantiated but never raised, silently accepting invalid policies. Also fixed the duplicate key detection which incorrectly used the pre-populated `parsed_policy` dict (where defaults like `max_age: 0` were already present), replaced with a `seen_keys` set.
- **`smtp_tls_reporting.py` — `parse_smtp_tls_reporting_record`**: Missing `raise` keyword — `SMTPTLSReportingSyntaxError` for a missing required `rua` tag was instantiated but never raised, silently allowing records without the required tag.

### Tests

92 new unit tests (153 total, up from 61) providing comprehensive coverage across all modules. Overall project test coverage improved from 45% to 58%.

- **`dmarc.py`** (60% → 82%): Tag descriptions, syntax errors, duplicate/invalid tags, pct edge cases, parked domain warnings, fo/rf/sp tag warnings, report URI parsing, record queries, DNS tree walk, `check_dmarc`
- **`mta_sts.py`** (32% → 71%): Record/policy parsing, duplicate keys, invalid version/mode/max_age, missing keys, mx pattern matching
- **`smtp_tls_reporting.py`** (38% → 69%): Record parsing, tag descriptions, invalid/duplicate tags, missing rua, HTTPS URIs
- **`soa.py`** (43% → 89%): `soa_rname_to_email`, `parse_soa_string`, `check_soa`
- **`__init__.py`** (21% → 54%): `results_to_json`, `results_to_csv_rows`, `check_ns`
- **`spf.py`** (73% → 77%): `query_spf_record`, `check_spf`, parked domains, redirect macros, all mechanism variants
- **`dnssec.py`** (16% → 28%): `test_dnssec` (mocked), DNSKEY cache

## 5.13.4

### Improvements

- More lax SPF record verification for parked domains. (PR #325)

### Fixes

- Fix regression in `1b19d14` that caused DMARC record output to be `None` if a syntax error was found (Close [#234](https://github.com/domainaware/checkdmarc/issues/234))

## 5.13.3

### Fixes

- Refactor `extract_logo_from_certificate()` to improve logo extraction from certificate data (Fixes #233)

## 5.13.2

### Fixes

- Skip undecodable TXT records instead of raising exception during SPF lookup (PR #232 fixes issue #231)

## 5.13.1

### Fixes

- Fix check_domains return type annotation (PR # 229 fixed issue #228)
- Fix Dockerfile COPY destination path (PR #230 fixed issue #227)

## 5.13.0

### Improvements

- Proper validation of SPF macros (PR #218)
- More detailed API typing

## Changes

- Invalid  DMARC `pct` tag values no raise an error instead of a warning

### Fixes

- Missing values in some SPF warnings

## 5.12.27

### Fixes

- Tighter validation of DNS records ([#213](https://github.com/domainaware/checkdmarc/issues/213))
  - Do not allow duplicate tags in DMARC, BIMI, MTA-STS, or TLSRPT DNS records
  - Do not allow multiple multiple `redirect` modifiers in an SPF record
  - Require values for `include` and `exists` SPF mechanisms
  - Proper validation of the SPF `ptr` mechanism
  - Proper validation of SPF macros
  - Only permit one `all` SPF mechanism
- Honor `timeout_retries` in `bimi.check_bimi`

### Enhancements

- More detailed type hints added across the library

## 5.12.26

### Fixed

- SPF void miscount (PR #212 closes issue #211)
- Reject SPF records with an `all` mechanism that is not preceded by whitespace (PR #210)

## 5.12.25

- Remove quotes from SPF record output (Closes #202)

## 5.12.24

- Properly detect SPF records split with quotes (Closes #200)
- Always show the related domain in SPF warnings (Closes #199)
- Fix typo in the DMARC record does not exist error message (Closes #195)
- Use `timeout_retries` when querying for MX records

## 5.12.23

- Restore constant warning messages without breaking anything

## 5.12.22

- Restore `SPFRecordNotFound.__init__()` that was accidentally deleted in 5.12.19 (closes #189)

## 5.12.21

- Fix typo in the DMARC record does not exist error message (Closes #195)

## 5.12.20

- Don't overcount lookups caused by the `mx` mechanism (Closes #197)

## 5.12.19

- Make warning text consistent

## 5.12.18

- Fix void `a` SPF mechanism lookup output

## 5.12.17

- Fix crash on DNS retry

## 5.12.16

- Fix crash on DNS retry

## 5.12.15

- Fix bug in MX TLSA detection introduced in `5.12.13`

## 5.12.14

- Fix bug in MX DNSSEC detection introduced in `5.12.13`

## 5.12.13

- Add timeout retry options to the CLI and API (Closes #90 and #180)
- Rename caught exception value in SPF parsing parsing (PR #192 closes #191)

## 5.12.12

- Do not attempt to include an SMTP error code when none is provided (Close #189)

## 5.12.11

- Remove unneeded `finally` blocks in `smtp.py` that were causing warnings in Python 3.14 (Close #178)

## 5.12.10

- Always use the base domain when querying for the SOA record

## 5.12.9

- Fix bug in counting SPF DNS lookups involving the `a` mechanism

## 5.12.8

- Add support for the `lps` (Local-Part Selectors) BIMI assertion record tag

## 5.12.7

- Fix parsing of SPF exp mechanism

## 5.12.6

- More improvements to the SPF warning messages

## 5.12.5

- Update another SPF TXT length warning language to match the RFC

## 5.12.4

- Update the SPF TXT length warning language to match the RFC

## 5.12.3

- Standardize SPF error and warning messages

## 5.12.2

- Fix DNS lookup counts for redirects

## 5.12.1

- Fix crash when parsing SPF redirect

## 5.12.0

### ⚠️ Breaking Changes

#### 1. SPF Record Parsing Structure

- **Before**: The `parse_spf_record()` function returned a `parsed` dictionary with top-level keys like `"pass"`, `"neutral"`, `"softfail"`, `"fail"`, along with `"include"`, `"redirect"`, `"exp"`, and `"all"`.
- **After**: The `parsed` structure now contains a list of dictionaries under the `"mechanisms"` key. Each entry describes a mechanism (e.g., `mx`, `a`, `include`), and includes additional data such as DNS lookup counts and associated addresses. `"redirect"`, `"exp"`, and `"all"` remain unchanged.

   **Example:**

- Before:

     ```json
     "pass": [...]
     ```

- After:

     ```json
     "mechanisms": [
       {
         "mechanism": "mx",
         "value": "example.com",
         "dns_lookups": 3,
         "void_dns_lookups": 0,
         "action": "pass",
         "hosts": {
           "mx1.example.com": ["203.0.113.10"]
         }
       },
       {
         "mechanism": "a",
         "value": "example.com",
         "dns_lookups": 1,
         "void_dns_lookups": 0,
         "action", "pass",
         "addresses": [
          "23.192.228.80",
          "2600:1406:5e00:6::17ce:bc12"
        ]
       }
     ]
     ```

#### 2. DNS Lookup Counting Changes

- DNS lookup counts are now tracked per mechanism and globally. The total number of DNS lookups is counted and limited (including `mx` lookups).
- An exception is raised for DNS lookups if more than **9 MX records** are found (reduced from **10** in `5.11.0`), ensuring that the overall limit of 10 DNS queries per SPF evaluation is respected.

#### 3. DNS void fields

- The field for void DNS lookups in exceptions is now `void_dns_lookups`, as opposed to `dns_void_lookups` in the master branch. Code reading exception data should be updated to reflect this change.

   **Example:**

- Before:

     ```python
     e.data["dns_void_lookups"]
     ```

- After:

     ```python
     e.data["void_dns_lookups"]
     ```

#### 4. Redirect Handling

- The `redirect` mechanism now propagates the terminal policy (i.e., `all`) from the redirected SPF record. The effective `all` policy is now available directly under `parsed["all"]` after resolving redirects.

---

### 🛠️ Improvements

#### Enhanced Output Data for Mechanisms

- Each mechanism entry that uses DNS lookups now includes detailed information such as DNS lookup counts (`dns_lookups`), void DNS lookups (`void_dns_lookups`), and resolved addresses (`hosts` for `mx` mechanisms).

---

### 🧰 Migration Notes

#### 1. Handling SPF Parsing Results

- Update how you iterate over SPF record results. Previously, you could directly access the `"pass"`, `"neutral"`, etc., keys. In the new structure, you must filter the `"mechanisms"` list based on the `action` key.

**Before**:

 ```python
 for item in parsed["pass"]:
     ...
 ```

**After**:

 ```python
 for m in parsed["mechanisms"]:
     if m["action"] == "pass":
         ...
 ```

#### 2. Error Payload Field Updates

- Code that references `e.data["dns_void_lookups"]` must update to `e.data["void_dns_lookups"]`.

---

### 🚨 Potential Compatibility Breaks for Consumers

- If you are consuming SPF evaluation results in JSON format (via `--json` flag or other means), note that the structure of the output has changed. The old format with top-level `pass`, `fail`, and other categories has been replaced with a list of mechanisms.
- Consumers should update to handle the new format, which organizes data by individual mechanisms and includes detailed DNS lookup statistics.
  
---

### 🧑‍💻 For CLI Users

- **SPF Record Parsing**: The output format has changed. You will now see a list of mechanisms under `mechanisms`, each containing information like DNS lookups, void lookups, and resolved addresses.
- **Lookup Limits**: If your SPF record exceeds the DNS lookup limit (especially with MX records), you'll see an error message when more than **9 MX records** are found.
- **Warnings**: Expect warnings for oversized TXT records or overly large SPF records (exceeding RFC limits).

---

### ✨ Summary of Changes

- The **SPF parsing structure** has been overhauled for more detailed reporting.
- **DNS lookup counting** has been improved with more granular tracking of DNS queries per mechanism.
- **Exceptions** and error data formats have been streamlined.
- **Redirect handling** has been enhanced, making the terminal policy easier to trace after redirects.
  
This release introduces significant changes that improve the clarity, flexibility, and robustness of SPF record evaluation. Please ensure your codebase is compatible with these new structures and exception formats.

## 5.11.6

- Remove inaccurate warning about SMTP-STS policy line endings
- Clarify DMARC `none` policy warnings

## 5.11.5

- Allow for matching subdomain or base domain when validating VMCs

## 5.11.4

Fix bug where including a domain that did not would act as if the whole domain didn't exist

**Scope:** `checkdmarc/spf.py`

**Example:**: `npr.org` includes `c9eb27a2d7.berenice.eoidentity.com`

## 5.11.3

- Fix reading environment variables

## 5.11.2

- Add warnings if an SPF record is too long or too large (Close #70)

## 5.11.1

### 🧩 SPF Parser Fixes and Improvements

#### Fixed

- **SPF modifier parsing (`exp=`)** — corrected grammar and regex to accept the valid `exp=` syntax (previously `exp:` caused false-positive syntax errors for valid records such as `service.govdelivery.com`).
- **Incorrect `all:` allowance** — disallowed `all:` (colon form), which is invalid per RFC 7208.
- **Macro value parsing** — added `}` to the allowed character class so macros like `%{d2}` parse correctly.
- **Anchor handling after `all`** — fixed `AFTER_ALL_REGEX` to properly detect and trim trailing mechanisms after `all` (previously `^` inside a character class was treated as a literal).
- **Resolver handling for `exp`** — now threads `nameservers`, `resolver`, and `timeout` into `get_txt_records()` when resolving the `exp` modifier, ensuring consistent behavior with other lookups.
- **Error message typo** — corrected “ra tag value” → “rp tag value” in syntax-error messages.
- **Quoted TXT concatenation** — replaced overly aggressive quote/space stripping with a safer RFC-style join of split TXT strings (`re.sub(r'"\s+"', ' ', record)`).
- The `mx` mechanism properly counts the total DNS queries performed for A/AAAA resolution per RFC 7208 §4.6.4

#### Improved

- **Parsing robustness** — unified `SPF_MECHANISM_REGEX_STRING` and `_SPFGrammar` so both recognize the corrected `exp=` and reject invalid forms.
- **Void-lookup accounting** — improved consistency when counting void DNS lookups (e.g., `exp` now included).
- **Documentation and comments** — added inline explanations for grammar decisions and spec references for maintainability.

---

**Scope:** `checkdmarc/spf.py`
**Impact:** Fixes false positives in valid SPF records (e.g., `ssa.gov` / `service.govdelivery.com`) and improves spec compliance and resolver consistency.

## 5.11.0

Allow cache sizes amd timeouts to be controlled via environment variables.

All caches have the default length of `200000` and the the default max age of `1800` seconds. These defaults can be overridden using the environment variables `CACHE_MAX_LEN` and `CACHE_MAX_AGE_SECONDS` respectively.

Values for specific caches can be set using:

- `DNS_CACHE_MAX_LEN`
- `DNS_CACHE_MAX_AGE_SECONDS`
- `DNSSEC_CACHE_MAX_LEN`
- `DNSSEC_CACHE_MAX_AGE_SECONDS`
- `SMTP_CACHE_MAX_LEN`
- `SMTP_CACHE_MAX_AGE_SECONDS`

## 5.10.16

- Ensure `valid` is set to `False` if a mark validation certificate was not issues by a recognized Mark Verifying Authority (MVA)

## 5.10.15

- Rename `Validation_errors` key to `validation_errors` in BIMI results

## 5.10.14

- Include lookup counts under `include` SPF mechanisms that use SPF macros

## 5.10.13

- Fix macOS multiprocessing compatibility with timeout decorators (PR #186 closes #185)
- Updated dependencies to allow cryptography 46 to be used (PR #187)
- Make error messages consistent

## 5.10.12

- Proper checking for the start of an SPF record (PR #184)
- Improve error messages and fix typos (Close issue #182)
- Remove warning when no MX records are found

## 5.10.11

- Make BIMI error messages clearer

## 5.10.10

- Add missing periods at the end of BIMI error messages and warnings

## 5.10.9

- Add periods at the end of error messages to make them nicer for web apps

## 5.10.8

- Return the proper error message when checking an SOA record for a domain that exist

## 5.10.7

- Set `use_signals=False` when using timeout decorator to allow it to be used in multithreaded applications such as web applications

## 5.10.6

- Fix BIMI certificate validation error generation, close #177
- Add support for the avp bimi tag, closes  #179

## 5.10.5

- Switch from DNS over UDP to DNS over TCP for DNSSEC and TLSA queries (Close #176)

## 5.10.4

- Provide a clearer description of SPF void lookup warnings #173

## 5.10.3

- Fix: SPF includes are not displayed beyond the 10 lookup limit (#172)
- Add a warning when a size limit is added to a DMARC report destination

## 5.10.2

- Fix BIMI cert expiration time display

## 5.10.1

- Update the `cryptography` requirement to work with the BIMI module rewrite

## 5.10.0

- Migrate BIMI certificate checks from pyOpenSSL to pyca/cryptography (PR #175 closes issues #171 and #174
- Add SOA record parsing

## 5.9.5

- Better error message formatting for BIMI certificate domain mismatch errors

## 5.9.4

- Only parse the PSL once

## 5.9.3

- Clarify warnings for DMARC `p=none` and `sp=none`
- Use a different warning if DMARC `pct` is set to `0`
- Add `location` to the JSON output for BIMI

## 5.9.2

- Treat square aspect ratio as a recommendation rather than a requirement for BIMI SVG files (Close [#168](https://github.com/domainaware/checkdmarc/issues/168))

## 5.9.1

- Fix BIMI record parsing error introduced in `5.9.0`

## 5.9.0

Bug fixes:

- Remove zero-width characters from domain inputs (Close #157)
- Add a warning when the DMARC record `p` or `sp` value is `none` (Close #163)
- Evaluate DMARC when checking BIMI
- Do lot show a BIMI certificate warning when the `l` tag is set to `""`
- Include warnings if a domain is using BIMI, but does not have an enforced DMARC policy

New features:

Parsed SPF record details are now provided even if it uses too many DNS lookups

Having all of the details of a SPF record that is over the DNS lookup limit can help administrators see what portions of the SPF record are using the most lookups. The parsed record data can be found in the `parsed` key. In the event that a domain is over the lookup limit, `valid` will still be set to `false` and a helpful message describing the problem can be found in the `error` key. (Close #129)

API changes:

- Require keyword arguments to be passed as `keyword=value` pairs instead of positional arguments
- Add the option `ignore_too_many_lookups` to `checkdmarc.spf.parse_spf_record()`
  - This option will stop `checkdmarc.spf.parse_spf_record()` from raising exceptions related to too many DNS lookups, in support of the new feature
  - `False` by default to maintain backwards compatibility
  - `checkdmarc.spf.check_spf()` uses this functionality to support the new feature

## 5.8.9

- Fix error message grammar

## 5.8.8

- Provide an easier to understand error message when a mark certificate is not is not issued by a recognized Mark Verifying Authority (MVA)
- Bug fix: failure to download a BIMI image is noted in the `certificate` section instead of the `image` section

## 5.8.7

- Fix downloading of mta-sts policies (PR #166 closes #165)
- Fix DMARC policy checks for parked domains/subdomains (PR #167)

## 5.8.6

- Ignore unhandled critical extensions for mark certificates (PR #162 closes issue #161)

## 5.8.5

- Remove Entrust VMC root
- Add GlobalSign VMC root

## 5.8.4

- Update JSON output for BIMI
  - Rename the `expires` field to `not_valid_after`
  - Add `not_valid_before` field
  - Add `expired` boolean field

## 5.8.3

- Use timeout values for HTTP client timeouts

## 5.8.2

- Add SSL.com root VMC CA certificates to `MVCCAs.pem`
- Replace deprecated `importlib.resources.path` call with `importlib.resources.file`
  - Use `importlib-resources` to support older versions of Python

## 5.8.1

- Fix incomplete fix for issue [#159](https://github.com/domainaware/checkdmarc/issues/159)

## 5.8.0

- Support `ra=`, `rp=` and `rr=` tags from [RFC 6652](https://www.rfc-editor.org/rfc/rfc6652) (PR [#158](https://github.com/domainaware/checkdmarc/pull/158))
- Do not use static answer positions when checking DNSSEC and TLSA (Fixes [#159](https://github.com/domainaware/checkdmarc/issues/159))

## 5.7.11

- Do not replace subdomains with base domains in SPF `a` mechanisms (Close [#151](https://github.com/domainaware/checkdmarc/issues/155))

## 5.7.10

- Raise a warning instead of a `UnicodeDecodeError` when encountering a `TXT` record that is not decodable (Close issue [#124](https://github.com/domainaware/checkdmarc/issues/124))
- Allow CIDR notation on SPF `a` mechanisms (Close [#128](https://github.com/domainaware/checkdmarc/issues/128))
- Fix documentation for `check_smtp_tls_reporting` (Close [#133](https://github.com/domainaware/checkdmarc/issues/133))
- Fix SVG verification checks for BIMI SVG files (Close [#150](https://github.com/domainaware/checkdmarc/issues/150))
- Allow BIMI Mark Verification Certificates to be used for subdomains (Close [#151](https://github.com/domainaware/checkdmarc/issues/151))
- Fix crash on CSV output for a domain with BIMI errors (Close issue [#153](https://github.com/domainaware/checkdmarc/issues/153))
- Fix generation of API documentation

## 5.7.9

- Add an error message to `["bimi"]["image]["error"]` instead of `["bimi"]["warnings"]` when a BIMI image download fails
- Add an error message to `["bimi"]["certificate]["error"]` instead of `["bimi"]["warnings"]` when a BIMI certificate download fails

## 5.7.8

- Move SVG validation errors from `["bimi"]["warnings"]` to `["bimi"]["image"]["validation_errors"]` (#150)

## 5.7.7

- Fix VMC validation errors not appearing (close #149)

## 5.7.6

- Fix crash when trying to output to CSV format

## 5.7.5

- Fix BIMI lookup for subdomains that do not have a BIMI record (fixes #148)

## 5.7.4

- Add additional checks for `tiny-ps` SVG requirements

## 5.7.3

- BIMI images and mark certificates
  - Better error handling
  - Simplified warning messages
  - `sha256_hash` output fields renamed to `sha256`

## 5.7.2

- Account for float SVG sizes

## 5.7.1

- Properly parse a certificate SAN
- Certificate warnings fire properly
- Make the `expires` timestamp more readable

## 5.7.0

`checkdmarc` will now validate Verified Mark Certificates (VMCs) and Common Mark Certificates (CMC),
snd will verify that SHA256 hash of the logo embedded in the certificate matches the SHA256 hash
logo at the URL at the BIMI `l` tag.

Additionally, SVG and certificate metadata is now included in the `checkdmarc.bimi.parse_bimi_record()` API and
JSON CLI output.

## 5.6.2

- Add a warning when BIMI records do not provide a mark certificate
- Ude the correct dependency (`xmltodict`, not `xml2dict`)

## 5.6.1

- Fix SVG base profile detection

## 5.6.0

- Automatically check for a BIMI DNS record at the `default` selector when using the CLI
- Fix parsing of BIMI record tags when they are separated by a `;` without a space
- Validate the file at the URL in the BIMI `l` tag value
  - Must be an SVG file
  - The SVG version must be `1.2`
  - The SVG base profile must be `tiny-ps`
  - The SVG dimensions must be square
  - The file size must not exceed 32 KB

**Note**: This does not currently include certificate validation.

## 5.5.1

- SPF record validation fixes (PR #147)
  - Accept mechanisms with domains that start with `all` (Fixes #145)
  - Ignore multiple trailing mechanisms and random text with spaces

## 5.5.0

- Support `redirect` in SPF (PR #144)

## 5.4.0

- Fix TLS/STARTTLS check (Fixes issue #138)
- Consider `tls: true` if `starttls: true`
- Handle records not existing if ignoring unrelated records (PR #131 fixes #130)
- Query the base domain if a DMARC record is not found at the subdomain (PR #132)
- Do not accept `include=` in the SPF record (PR #134 fixes issue #134)
- Fix DNSSEC cache (PR #136 Fixes issue #137)
- Fixed checking whether there is some text after `all` SPF directive (PR #139)

## 5.3.1

- Ignore `UnicodeDecodeError` exceptions when querying for `TXT` records (close #124)

## 5.3.0

- Check DNSSEC on MX hostnames
- USE DNSSEC when requesting `DNSKEY` records

## 5.2.7

- Do not require an `RRSIG` answer when querying for `DNSKEY` records
  - On Windows and macOS, querying for a `DNSKEY` record on `proton.ch` will return a `RRSET` and `RRSIG`. However,
    running the same query on Debian-based Linux will only return a `RRSET`
- Pass in `nameservers` and `timeout` when running `get_dnskey` recursively

## 5.2.6

- Revert change introduced in 5.2.4 that caused the DNSSEC test to always return `True`
- Test for multiple RDATA types when testing DNSSEC
- Properly cache DNSSEC test results

## 5.2.5

- Properly cache DNSKEY answers

## 5.2.4

- Workaround DNSSEC testing bug in Debian for some domains
  - On Windows, querying for a `DNSKEY` record on `proton.ch` will return a `RRSET` and `RRSIG`. However, running the same query on
    Linux will only return a `RRSET`, but will return a `RRSET` and `RRSIG` if another record type is requested, such
    as `A`

## 5.2.3

- Fix exception handling for `query_mta_sts_record`
- Fix exception handling for `query_smtp_tls_reporting_record`

## 5.2.2

- Better exception handling for `query_mta_sts_record`
- More verbose debug logging

## 5.2.1

- Fix bug where TLSA records would not be checked in some cases
- Improved debug logging

## 5.2.0

- Check for TLSA records

## 5.1.0

- Add support for parsing SMTP TLS Reporting ([RFC8460](https://www.rfc-editor.org/rfc/rfc8460.html)) DNS records

## 5.0.2

- Fix DNSSEC test
  - Add missing `import dns.dnssec`
  - Always use the actual subdomain or domain provided (close #114)

## 5.0.1

- Include MTA-STS and BIMI results in CSV output
- Renamed `include_dmarc_tag_descriptions` parameter in `checkdmarc.check_domains()` to `include_tag_descriptions`
- Added the `include_tag_descriptions` parameter to `checkdmarc.bimi.check_bimi()`
- Ignore encoding value when checking the `Content-Type` header during the MTA-STS policy download
- Added the exception class `MTASTSPolicyDownloadError`
- Update documentation

## 5.0.0

- Major refactoring: Change from a single module to a package of modules, with each checked standard as its own package
- Add support for MTA-STS [RFC 8461](https://www.rfc-editor.org/rfc/rfc8461)
- Add support for [BIMI](https://www.ietf.org/archive/id/draft-brand-indicators-for-message-identification-04.html)
  - Specify a BIMI selector using the `--bimi-selector`/`-b` option
- Various bug fixes

## 4.8.5

- Fix SPF query error and warning messages
- More clear `fo` tag warning (PR #106)
- Do not raise a `DMARCRecordNotFound` exception when the `MultipleDMARCRecordsException` is raised (PR #108)
- Add support for null MX records - [RFC 7505](https://www.rfc-editor.org/rfc/rfc7505.html) (PR #109)

## 4.8.4

- Make DMARC retorting URI error messages more clear (PR #104)

## 4.8.3

- Fix compatibility with Python 3.8

## 4.8.2

- `SPFRecordNotFound` exception now includes a `domain` argument (PR #103)
- The DMARC missing authorization error message now includes the full expected DNS record
- Lots of code cleanup
- Added missing docstrings

## 4.8.1

- `get_base_domain()` will return the input string instead of `None` if it can't parse a domain
- Always use the base domain when testing DNSSEC

## 4.8.0

- Fix DNSSEC test
- Do not treat `include` mechanisms with macros as domains (Close issue #81)
- Add `DMARCRecordStartsWithWhitespace` exception (PR #97)
- Properly parse DMARC and BIMI records for domains that do not have an identified base domain (PR #98)
- Add `ignore_unrelated_records` argument to `query_dmarc_record()` (Slight modification of PR #99 - Close issue #91)
- Mark syntax error positions (Slight modification of PR #100)

## 4.7.0

- Break up code into smaller methods (PR #93)

## 4.6.0

- Replace publicsuffix2 with publicsuffixlist (PR #92)

## 4.5.2

- Maintain the original character case of the DMARC record
- Always treat tag names as lowercase
- Always treat the DMARC `v` tag value as if it was uppercase
- Always treat the DMARC `p`, and `fo` tag values as if they were lowercase
- Always treat URI schemes as lowercase, but maintain the case of the address
- Remove inaccurate `testInvalidDMARCfo` test

## 4.5.1

- Ignore case and whitespace when parsing DMARC and BIMI key=value pairs (Closes [#75](https://github.com/domainaware/checkdmarc/issues/75))
- Handle missing `PTR` records more gracefully (Closes [#64](https://github.com/domainaware/checkdmarc/issues/64))
- Redundant DMARC `fo` tag values now result in a warning instead of a syntax error (Closes [#71](https://github.com/domainaware/checkdmarc/issues/71))

## 4.5.0

- Detect non-trivial loops (PR [#88](https://github.com/domainaware/checkdmarc/pull/88))
- Raise a `SPFSyntaxError` exception when an IP address and IP version do not match (PR [#87](https://github.com/domainaware/checkdmarc/pull/87))
- Fix raising the `DMARCRecordNotFound` exception when a DMARC record does not exist (PR [#86](https://github.com/domainaware/checkdmarc/pull/86) closes issue [#72](https://github.com/domainaware/checkdmarc/issues/72))
- Add void lookup limit (PR [#85](https://github.com/domainaware/checkdmarc/pull/85))
- Add Support for User Defined DNS Resolver Object (PR [#83](https://github.com/domainaware/checkdmarc/pull/83))

## 4.4.4

- Fix DNS caching (issue [#79](https://github.com/domainaware/checkdmarc/issues/79) PR [#80](https://github.com/domainaware/checkdmarc/pull/80))

## 4.4.3

- Fix tarball build (#78)

## 4.4.2

- Fix CSV output
- Always parse RUA and RUF fields, even if other parts of the record are invalid (PR #74)
- Convert documentation to markdown
- Migrate build from setuptools to hatch
- Migrate automated testing from Travis CI to GitHub Actions

## 4.4.1

- Pass in `nameserver` and `timeout` parameters when calling `get_reverse_dns()` (Actually close issue #59)

## 4.4.0

- Use the system's DNS resolvers by default
- Make DMARC report destination errors warnings instead of fatal errors (Closes issue #54)
- Honor nameserver and DNS timeout settings when querying for PTR records (Closes issue #59)
- Separate `TLS` and `STARTTLS` checks (Closes issue #56)
- Fix false positive SPF redirect loop error (Closes issue #55)
- Require the p tag to immediately follow the v tag (Closes issue #57)

## 4.3.1

- Loosen IP address checks (PR # 53)

## 4.3.0

- Include `nameservers` in call to `check_wildcard_dmarc_report_authorization` (PR #51)
- Fix `ipv4` validation and add `ipv6` validation (PR #52)
- Fix `User-Agent` string

## 4.2.4

- Fix `publicsuffix2` minimum version

## 4.2.3

- Fix Python 3.4 support

## 4.2.2

- Fix warning introduced in newer versions of `publicsuffix2` (closes issue #46)
- Set minimum dependency requirements (closes issue #47)

## 4.2.1

- Fix typo in Office 365 MX record verification warning

## 4.2.0

- Add test for DNSSEC (closes issue #44)
- Ignore SPF record content after the `all` mechanism (closes issue #45)
- Use UDP instead of TCP for DNS queries
- Reduce default DNS timeout from `6.0` seconds to `2.0` seconds
- Require `dnspython>=1.16.0`

## 4.1.10

- Make SPF mechanisms and modifiers case-insensitive, in compliance with
  RFC 7208, sections 4.6.1 and 12 (#42)
- Raise a warning instead of an error when an MX hostname does not exist
- Raise a specific warning when an Office 365 MX domain validation record is
  detected

## 4.1.9

- Fix typo in DMARC authorization record warning (#38)
- Add support for validating wildcard DMARC report authorization records
- Support reserved TLDs in `get_base_domain()` (#39)

## 4.1.8

- Still check STARTTLS when reverse DNS lookup fails
- Disable STARTTLS/TLS checks when running on Windows to avoid `timeout_decorator` [Windows incompatibility](https://github.com/pnpnpn/timeout-decorator/issues/1)

## 4.1.7

- Better DNS exception handling
- Show errors instead of warnings when checking NS and MX records for
  non-existent domains

## 4.1.6

- Fix TLS/STARTTLS failure output

## 4.1.5

- Add warning if MX hosts are missing A or AAAA records

## 4.1.4

- Timeout SMTP TLS check after 5 seconds

## 4.1.3

- Debug output fixes

## 4.1.2

- Fix `--skip-tls` option
- Replace `publicsuffix` with `publicsuffix2`

## 4.1.1

- Fix `tls` and `starttls` CSV fields

## 4.1.0

- Test for SSL/TLS over port 465 if `STARTTLS` is not supported
- Fix display of SSL/TLS errors

## 4.0.2

- Improve `STARTTLS` test

## 4.0.1

- Add option to CLI and API to skip STARTTLS testing
- Fix CSV output
- Fix debug logging
- Documentation fixes

## 4.0.0

- Refactor API and CLI

## 3.1.2

- Save `public_suffix_list.dat` to a temporary folder instead of the current
  working directory (CWD)
- Emulate a browser HTTP `User-Agent` string when downloading
`public_suffix_list.dat`
- Add requirement `requests`
- Change list separator within CSV fields from `,` to `|`

## 3.1.1

- Fix returning `STARTTLS` results upon exception

## 3.1.0

- Fix debug output
- Fix crash when checking domains with more than 10 MX records
- Cache `STARTTLS` failures
- Add warning for duplicate hostnames in MX records
- Increase cache sizes
- Disable check for SPF records on MX hostnames - too noisy

## 3.0.3

- Catch `BlockingIOError` exception when testing `STARTTLS`
- Add warning if PTR records for MX do not match the hostname's A/AAAA records

## 3.0.2

- Use output path file extension to set output format

## 3.0.1

- Use substrings for matching approved 'MX' and 'NS' records, rather than the
full string

## 3.0.0

- Add `get_nameservers()` to the API
- Add `NS` record lookup to output as `ns`
- Add `--ns` option to CLI for listing approved nameservers

## 2.9.2

- Fix `--mx` CLI option

## 2.9.1

- Bugfix: STARTTLS caching
- Add MX warnings for parked domains
- Increase default DNS timeout from 2.0 seconds to 6.0 seconds

## 2.9.0

- Bugfix: CSV format `-f csv` for starttls header
- Bugfix: Always properly close an SMTP connection
- Cache DNS and STARTTLS results in memory
- Use python3 in docs Makefile for Sphinx build
- Add `--debug` option
- Make warning about proper SPF records for MX hosts an only show with `--debug`
 (Very noisy - Many hosts use DKIM without SPF to DMARC align bouncebacks)

## 2.8.0

- Bugfix: Always raise warning when SPF type DNS records are found
- Add check for proper SPF records for MX hosts
- Add check for STARTTLS
- Add option `-p/--parked` to check for best practices for parked domains
- Add option `--mx` to provide a list of approved MX hostnames
- Add `query_bimi_record()` to the API

## 2.7.3

- Fix parsing of TXT records over multiple lines (PR #36)

## 2.7.2

- Fix false-negative SPF validation of `ipv4` mechanisms with a single digit
  CIDR notation (PR #35)

## 2.7.1

- Fix false-negative SPF and DMARC validations

## 2.7.0

- Fix report destination verification

## 2.6.3

- Reduce default DNS timeout to 2.0 seconds
- Always use `\n` as the newline when generating output

## 2.6.2

- Properly concatenate multi-line TXT records

## 2.6.1

- Fix exception generation

## 2.6.0

- Refactored  `DMARCError` and `SPFError` exceptions to support adding data to the results (seanthegeek)
- Close #18 - include `dns_lookups` in `spf`  results when number of SPF lookups are exceeded (seanthegeek)
- Added timeout rounding to the Exception classes (malvidin)
- Refactored  `DMARCError` and `SPFError` exceptions to support adding data to the results (seanthegeek)
- Close #18 - include `dns_lookups` in `spf`  results when number of SPF lookups are exceeded (seanthegeek)
- Added timeout rounding to the Exception classes (malvidin)

## 2.5.1

- PEP 8 fixes

## 2.5.0

- Close #32 - Raise `SPFSyntaxError` when an invalid value is encountered for an `ip4`SPF mechanism
- Close #33 - Add `python3 setup.py sdist` to `build.sh`, and publish source distribution to PyPI

## 2.4.0

- Close #31 - Public Suffix List checked before list is available (malvidin)
- Decrease precision of DNS timeout (malvidin)
- Close #15 - Add sorting of A/AAAA records (malvidin)
- Add basic logging of runtime warnings (seanthegeek)

## 2.3.0

- Use Cloudflare's DNS resolvers by default

## 2.2.0

- Fix DMARC record location when subdomain is missing record
- Fix typos

## 2.1.15

- prefix `.` to `public_suffix_list.dat`

## 2.1.14

- Fix typo in help

## 2.1.13

- Treat `pct` < 1 as invalid
- Issue warning if there are more than two URIs for `rua` or `ruf` (separate count)

## 2.1.12

- Allow whitespace in DMARC values

## 2.1.11

- Actually fix DMARC `rua` and `ruf` CSV output

## 2.1.10

- Fix DMARC `rua` and `ruf` CSV output

## 2.1.9

- More exception handling fixes

## 2.1.8

- Fix DNS report destination verification error message

## 2.1.7

- Yet more DNS error handling

## 2.1.6

- More DNS `SERVFAIL` handling
- More descriptive warning if DMARC `pct` < 100

## 2.1.5

- Handle DNS failures better

## 2.1.4

- Properly handle a useless DMARC record at the root of a domain

## 2.1.3

- Use correct example output in documentation
  - Replace `accenture.com` output from debugging with `fbi.gov` output
  - That's what I get for copy/pasting without reading :(

## 2.1.2

- Raise an error when multiple `spf1` `TXT` records are found

## 2.1.1

- Fix external DMARC report destination validation
- Update sample output in documentation

## 2.1.0

- Improve DMARC regex for edge cases
- Use Organizational Domain when checking DMARC URI destination
- Simplify exceptions
- Refactor dome method return values
- Add more unit tests
- Many documentation improvements and fixes
- PEP 8 compliant

## 2.0.0

- Check for misplaced DMARC records
- Update documentation
- Write unit tests and deploy CI (#12)

## 1.8.1

- Fix a bug that causes all DMARC lookups to fail
- First unit tests

## 1.8.0

- Fix SPF loop false-positives (#20)
- Use the base/organizational domain name when validating DMARC report destinations (#21)
- Add more granular exception classes in preparation for unit tests in 2.0.0

## 1.7.10

- Fix SPF regex regression

## 1.7.9

- Make DMARC `p` required, as specified in the RFC
- Improve SPF regex and syntax error details

## 1.7.8

- Update `mailto` regex to accept single char mailbox names
- Clarify DMARC tag and value descriptions
- Pass in nameservers and timeout when querying for `MX` records

## 1.7.7

- Fix sample command in documentation

## 1.7.6

- Raise an error instead of a warning when DMARC reporting URIs cannot receive reports about a domain

## 1.7.5

- Fix JSON output structure or included/redirected SPF records

## 1.7.4

- Fix typo in error message

## 1.7.3

- Detect Requests for `_dmarc` records that actually return SPF records
- Correct documentation for `get_mx_hosts(domain, nameservers=None, timeout=6.0)`

## 1.7.2

- Update output sample in documentation

## 1.7.1

- Change in JSON structure - Separate DMARC URI scheme and address to better support potential future URI schemes

## 1.7.0

- Change in JSON structure - Parse `mailto:` DMARC URIs, including size limits (if any)
- More granular Exception classes
- Updated documentation

## 1.6.1

- Refactor and simplify DNS queries

## 1.6.0

- Properly look for DMARC records in base/organizational domains
- Properly count DNS lookups for SPF
- Update sample output in the documentation

## 1.5.4

- Remove faulty `ruf` tag warning

## 1.5.3

- Fix another show-stopping bug :(

## 1.5.1

- Fix show-stopping bug

## 1.5.0

- Turn `rua` and `ruf` tag values in to lists
- Fix conversion of lists to strings in CSVs
- Raise `DMARCWarning` if the value of the `pct` tag is  less than 100
- Raise `DMARCError` if the value of the `pct` tag is less than 0 or greater than 100

## 1.4.0

- Proper parsing of DMARC tags `fo` and `rf`

## 1.3.8

- Improve regex for the DMARC `mailto:` URI
- `__version__` only needs to be updated in one place now
- Fix docstring formatting

## 1.3.7

- Properly handle DMARC records that are made up of multiple strings

## 1.3.6

- Allow input file to be a CSV where the domain is the first field; all other fields are ignored
- Better handling of invalid DMARC values

## 1.3.5

- Rearrange the order of the CSV fields to that the longest entries are to the right
- Documentation improvements
- Fix external DMARC report destination validation
- Count each MX resource record once

## 1.3.3 and 1.3.4

- Clarify warning messages

## 1.3.2

- Pass timeout in for SPF queries when outputting in CSV format
- Raise default timeout to 6 seconds

## 1.3.1

- Only include hostname in mx SPF mechanism results

## 1.3.0

- Show MX preference in output
- Sort MX records by preference
- Mark package as supporting Python 3 only (Python 2 was never actually supported because Pyleri does not support it)
- Removed all previous versions from PyPI so someone doesn't think Python 2 was supported when it never was

## 1.2.1

- Change default timeout to 4 seconds
- Use ; to delimit warnings and MX records in CSV format

## 1.2.0

- Add MX warnings to output

## 1.1.1

- Fix DMARC warning CSV output

## 1.1.0

- Separate SPF MX record limit from SPF DNS mechanism limit
- Fix DMARC CSV output

## 1.0.12

- Fix more SPF exceptions

## 1.0.11

- Fix SPF exceptions

## 1.0.10

- Fix DMARC record discovery
- Rename mx domain key to hostname
- Add example output to README

## 1.0.9

- Fix PyPI readme display

## 1.0.8

- Fix typos
- Add MX records to output

## 1.0.7

- Fix `--timeout/-t` option
- Add `--wait/-w` option

## 1.0.6

- Make SPF loops errors instead of warnings
- Check SPF records for `redirect` loops

## 1.0.5

- Ignore blank lines/domains in input

## 1.0.4

- Include the DMARC organizational domain in JSON and CSV output
- Change CSV field order for readability
- Make JSON output order consistent
- Resolve SPF `redirect`
- Put include results in a JSON list
- Count `exists` SPF mechanisms in the overall SPF query limit
- Make `a` SPF mechanisms count as one lookup instead of two
  - `checkdmarc` actually makes two queries per `a` mechanism, one for `A` records, and one for `AAAA` records.
  However, [RFC 7208, Section 1.6.4][1] only mentions counting the mechanisms that use lookups
  (i.e. `mx`, `a`, `exists`, `include`, and `redirect`), and including each `MX` record returned in the overall count,
    (since those in turn will need to be resolved). This aligns `checkdmarc` with 3rd party SPF validators at
    [MxToolbox][2] and [DMARC Analyzer][3]

## 1.0.3

- Removed from PyPI due to bugs
- Subdomains inherit the DMARC record of the organizational domain

## 1.0.2

- Removed from PyPI due to bugs
- Validate existence of MX amd A/AAAA records
- Add a `--timeout/-t` option
- Improve DMARC record syntax validation
- Check for SPF include loops
- Validate `rua` and `ruf` URIs
- Fail SPF validation if query limit reached [RFC 7208, Section 1.6.4][1]

## 1.0.1

- First release on PyPi (since removed due to bugs)

## 1.0.0

- Initial commit to GitHub

[1]: https://tools.ietf.org/html/rfc7208#section-1.6.4
[2]: https://mxtoolbox.com/spf.aspx
[3]: https://app.dmarcanalyzer.com/dns/spf
