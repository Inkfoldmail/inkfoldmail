# Library check for T10: `mail-auth` 0.17.5 over `hickory-resolver` 0.26.4

Date: 2026-12-28. Card read: `plan/tasks/T10.md` at 128d0c6. Toolchain 1.100.1, aarch64-apple-darwin.
**Measured** = a program or tool was run here. **Read** = seen in the registry copy of the source, the changelog or an RFC. **Not determined** = neither.
Test programs were run with a sandbox profile that blocks every non-loopback network (except the memory runs, which use a resolver with no name servers). DNS came from a loopback responder or from the library's cache trait.
Backend A = features `arc` + `aws-lc-rs`. Backend B = `arc` + `rust-crypto` + `dns-hickory`. Both with `default-features = false`.

## Verdict

**Buildable over this library, with changes to the card; not as written.** The tree walk is the RFC 9989 one, for policy and for alignment, never sent more than 8 queries, and has no suffix list. SPF, DKIM, DMARC and ARC verification work, and every lookup can be served by our own code without a socket. But there is no resolver trait: the seam is the library's cache trait, driven by a "run, collect what was missing, resolve it, run again" loop that this crate must write. The clock cannot be passed in. The walk cannot be called alone. Two `From` fields of one domain can pass DMARC. 27 to 29 SPF suite cases and 10 ARC suite cases do not give the expected result, and some of them give `pass`. The CTO must rule on those, and on the crypto backend (I recommend A), before release.

### Changes the card needs

1. **DNS seam**: say it is `DnsCache` plus a resolver with an empty name-server list plus the replay loop (finding 4). Our loop owns the count, the cap and the time.
2. **A cap must override the library's result.** On a cap the library sees `temperror` in most places, but a failed `ptr` or `np` existence lookup is silently "no match" or "exists", so `-ptr +all` could still end in `pass` (inferred from the reading, not run). The crate must replace the result whenever its own "stopped" flag is set.
3. **Clock**: strike "the current time as a value", or accept it for our own pre-check only (finding 6).
4. **Walk "callable alone"**: strike. Test the bound through DMARC evaluation, or write a second walk.
5. **`From`**: this crate must count `From` fields and addresses itself (finding 8).
6. **SPF**: this crate must reject more than one SPF record. Accept the other 27 suite cases by name, or add a strict syntax check on the record text in the seam.
7. **ARC**: map `neutral`, `permerror` and `temperror` to `fail`. Accept by name, or pre-check, the six cases that pass wrongly.
8. **Table of deliverable 5**: ARC keys leave the DKIM column (finding 11, OP-8).
9. **Vectors**: strike the RFC 6376 example as printed. Convert the two YAML suites.
10. **Backend A** needs a `deny.toml` skip for `untrusted`. **Backend B** needs our own 1024-bit RSA minimum.

## Findings

### 1. Versions, features, crates
- **Measured (crates.io).** `mail-auth` 0.17.5 is the newest. Published 2026-12-27, one day before this check. Crate first published 2022-12-01. Apache-2.0 OR MIT. One owner, login `mdecimus`. 14 releases since 2026-09-13, seven of them (0.16.0 to 0.17.5) since 2026-11-22: it moves fast. It declares no minimum Rust version.
- **Measured.** `hickory-resolver` 0.26.4 (2026-11-24), first published 2023-09-26, MIT OR Apache-2.0, owner login `bluejekyll`, minimum Rust 1.88.
- **Read.** A DNS backend is mandatory (compile error without one). The only alternative to hickory-resolver is `dns-doh`, which brings `reqwest` and still `hickory-proto`. **Hickory cannot be left out.** DKIM2, ATPS, DKIM report lookups and MTA-STS code cannot be switched off. `arc` is off by default and must be named. The `ring` feature no longer exists.
- **Measured (`cargo tree`, normal and build dependencies, `mail-auth` included).**

| | x86_64 musl | aarch64 musl | macOS | Crypto |
|---|---|---|---|---|
| A | 127 | 125 | 129 | aws-lc-rs 1.20.0, aws-lc-sys 0.48.0; no RustCrypto; also builds rustls 0.23.49 and tokio-rustls 0.26.6 |
| B | 138 | 135 | 140 | RustCrypto new generation: sha2 0.11.3, sha1 0.11.0, digest 0.11.3, rsa 0.10.0, ed25519-dalek 3.0.0, curve25519-dalek 5.1.1, ml-dsa 0.1.3 |

  Neither builds `ring`. Both use mail-parser 1.1.2, tokio 1.55.1, rand 0.10.5, getrandom 0.4.4. The x86_64 lists with licences are in the appendix of `report.md`.
- **Measured.** Both backends built and ran on macOS arm64. **Not determined: the musl builds**; neither target is installed. A compiles C (`cc`, `cmake`), so a musl cross build needs a C cross toolchain. That is the main risk of A.

### 2. Duplicates, licences, advisories (measured, `cargo deny` with the project's file)
- **A**: bans FAILED on one pair, `untrusted` 0.7.1 (aws-lc-rs) and 0.9.0 (rustls-webpki). Needs a skip entry. No clash with the lock files of `main`, T21, T06 or T09.
- **B**: bans ok alone (`syn` 2 and 3 is already skipped). No clash with `main`, T06 or T09. Against T21 ten clash: base16ct, block-buffer, const-oid, crypto-bigint, crypto-common, curve25519-dalek, der, digest, hmac, sha2. (base16ct is in the lock file only, not in the musl build.) T21 and T06 already differ from each other this way.
- `mail-parser` 1.1.2 is the version T09 uses; no second one.
- Licences: none outside the allow list, for either. (B's run says "licenses FAILED" only because an allowed licence was not encountered in the small test project.) Advisories and sources ok for both.

### 3. DMARC tree walk
- **Measured**, no record anywhere, queries counted at the loopback responder:

| Labels in the `From` domain | 1 | 2 | 3 | 7 | 8 | 9 | 12 | 30 | 100 | 127 (253 bytes) |
|---|---|---|---|---|---|---|---|---|---|---|
| Queries | 0 | 2 | 3 | 7 | 8 | 8 | 8 | 8 | 8 | 7 |

  For 12 labels it asked the full name, then 7, 6, 5, 4, 3, 2 and 1 labels. A record only at the top was found with 8 queries. At 253 bytes `_dmarc.` + name is too long to ask, so that step is skipped.
- **RFC 9989, 4.10 step 4**: "If x < 8, remove the left-most (highest-numbered) label from the subject domain. If x >= 8, remove the left-most (highest-numbered) labels from the subject domain until 7 labels remain." The measurement matches it.
- **There is no "past 8"**: the shortcut makes a ninth query impossible. The library has no cap parameter. Our seam can cap: with caps of 0 and 3, exactly 0 and 3 were asked, and the library then said `temperror` (measured).
- **Policy and organisational domain both use the walk** (read and measured: same organisation, `psd=n` cut, `psd=y` at the parent, strict mode). No suffix list code or data (text search).
- `np`, `sp` and `t=y` acted as RFC 9989 says; `pct`, `rf` and `ri` were ignored; two records at one name, a repeated tag or junk gave no policy (measured).
- **One DMARC check can be several walks.** Measured: 24 queries for 16 passing signers in the author's organisation; **127** for 16 passing signers plus SPF that do not align. 127 is the worst I built, not a proven maximum.
- **Consequence of the RFC rule (measured):** if a parent such as `co.uk` publishes a DMARC record without `psd=y`, `evil.co.uk` aligns with `bank.co.uk`. The library follows the RFC here. Whether any real registry publishes such a record: not determined.

### 4. Resolver seam
- **Read.** `MessageAuthenticator` holds hickory's concrete Tokio resolver; no resolver trait. Each `verify_*` call accepts a `DnsCache` with TXT, MX, A, AAAA and PTR caches. All lookups consult it first.
- **A miss does go to the resolver** (queries logged by the loopback responder). With a resolver built from an *empty name-server list* a miss fails at once, with no socket, as a temporary error (measured, about 17 microseconds).
- **Measured: that is a full seam.** Loop: run, collect missed names, resolve them with our code, run again until nothing is missing. Both suites ran this way with the network blocked and no async runtime; every future was ready on the first poll. A 10-label walk took 9 passes over the message (each pass repeats the hashing of the headers and any signature check).
- **Weak points.** (a) The cache trait receives the key only as `Hash + Eq`, not as a name. I recovered the name with a capturing `Hasher`, which relies on how std hashes a `str`, a detail std does not promise. It needs a self-test that fails closed. (b) A, AAAA, MX and PTR caches can hold records or "none", not an error; a temporary failure is expressed by leaving the miss. (c) The seam receives parsed records, so it must parse TXT itself with the library's public parsers. (d) SPF `exp=` text is lost; results are unaffected.
- **Error classes (measured).** Timeout, SERVFAIL and REFUSED are one class: temporary. NXDOMAIN and NODATA are one class: not found.

| DNS says | SPF own record | SPF `a`, `mx` | SPF `include` | SPF `ptr` | DKIM key | DMARC walk |
|---|---|---|---|---|---|---|
| timeout, SERVFAIL, REFUSED | temperror | temperror | temperror | no match | temperror | temperror, stops |
| NXDOMAIN, NODATA | none | no match | permerror | no match | permerror | goes on |
| junk text | none | no match | permerror | no match | permerror | goes on |

  Exception: if the existence lookup for `np` fails temporarily, the library assumes the name exists and applies `sp` (measured). A temporary failure can so give the weaker policy.
- **Through a real resolver**, names hickory refuses (for example containing `:` or an over-long label) become `temperror`; that is why the loopback run fails 11 more SPF cases than the seam.

### 5. Limits

| Bound | Library | At the bound | Configurable |
|---|---|---|---|
| DKIM signatures | 16 (measured) | later ones ignored silently: a good 17th after 16 bad gives no pass | lower only, with `retain_dkim_signatures` (2 of 5 kept: 2 queries) |
| Unreadable DKIM headers | none: 100,000 gave 100,000 results in about 0.1 s, debug build (measured) | | our cap on headers |
| SPF lookup terms | 10 (measured: 10 pass, 11 `permerror`; self and mutual include `permerror` after 11 queries) | `permerror` | no |
| SPF void lookups | 2 (measured: third is `permerror`) | `permerror` | no |
| SPF hosts in one `mx` | 10 (measured: 11 is `permerror`) | `permerror` | no |
| SPF time | 20 s (read) | `temperror` | no |
| ARC sets | 50 (measured: 51 gives `neutral`, 0 queries) | must be mapped to `fail` | no |
| DNS queries for a message | none | | our seam |
| Time for one query | hickory's timeout and attempts (read) | `temperror` | yes; with the seam it is ours |
| Time for a message | none for DKIM, ARC, DMARC (read) | | ours |

- **Worst cases for the query cap (OP-2).** SPF: 112 measured (ten `mx` terms of ten hosts, plus `exp`). DKIM: up to 3 for each of 16 signatures, so 48 (read; normally 1 each). ARC: up to 51 (read). DMARC: 127 measured. Sum about 340.
- **RSA key size (measured).** A: 512, 768 and 1016 bits `fail`; 1024, 2048 and 4096 pass. **B: 512, 768 and 1016 bits all PASS.** RFC 8301, 3.2: "Verifiers MUST NOT consider signatures using RSA keys of less than 1024 bits as valid." The length of the decoded signature gives the modulus size for our own check.
- **`rsa-sha1` (measured):** never verified; `neutral`, 0 queries. No switch turns it on.
- **Other DKIM results (measured, both backends):**
  - `neutral`: expired; body changed; `From` not signed; `l=` present.
  - `fail`: signed header changed; key of another type; `i=` outside the domain.
  - `permerror`: revoked, junk or unknown-type key.
  - **`pass`, against RFC 6376:** signature without `a=` (3.5 requires it); key record with `h=sha1` only, or `s=` naming another service (6.1.2 and 3.6.1).
  - `pass`: `t=` in the future; key flagged `t=y`; a second `From` added in front when `From` was signed once. DMARC then gives `none` if the two domains differ.
  - No result at all: signature without `v=` or without `b=`.

### 6. Async and clock
- **Measured.** The functions are async. Through the seam no runtime is needed. A real hickory query needs Tokio.
- **Read.** DKIM and ARC read the system clock; SPF reads the monotonic clock. The variant that takes a time is private. **Time cannot be passed in.** Signature `t` and `x` are readable, so we can judge expiry against our own clock as well, but not make the library accept a signature it thinks expired.
- **Read.** The futures can be dropped; no drop test was run.

### 7. Memory for 50 MB with one DKIM signature (measured, release build, shared loaded machine, one 2048-bit key)

| | Peak footprint | Time |
|---|---|---|
| Reading the file only | 52.1 MB | 4 to 5 ms |
| One slice (`AuthenticatedMessage::parse`) | 52.1 MB (nothing on top of the message) | 32 to 34 ms, verification 29 to 30 ms |
| In 64 KiB pieces (`stream::MessageStream`) | **2.2 MB** | 22 ms |

B is similar (52.0 MB and 2.1 MB; 28 and 22 ms). **One slice is not needed**, so OP-12 can be answered now. The stream buffers the header section with no limit until it ends (read), so our budget must cap header bytes.

### 8. `Authentication-Results` and `From`
- **Writes it (measured).** Line breaks, `;` and quotes in the sender, `HELO`, selector and identity did not add a line or a second result. **The edge's own identifier is not cleaned**: a CRLF in it reaches the output. The SPF comment holds the client's full IP address and the sender; fine in a header, not in a log.
- **Does not parse existing fields (read).** It gives raw header names and values, with no public position. Operation 4 is ours to write.
- **`From` domain: yes**, without using `mail-parser` directly (`from_addresses()`, `DmarcOutput::domain()`; U-labels become A-labels).
- **Measured, contradicts the card:** two `From` fields with the same domain, two addresses in one field with the same domain, and a second `From` field that is empty or has no address all gave DMARC **`pass`**. Two different domains gave `none`. RFC 9989, 4.4: alignment "cannot occur with a message that is not valid per [RFC5322], particularly one with a malformed, absent, or repeated RFC5322.From header field".

### 9. Known answers (measured)

| Set | Result |
|---|---|
| RFC 8463 example | Ed25519 pass, RSA pass |
| RFC 6376 example, as printed | **does not verify** (body hash). Verifies only after changing the spacing: one space in "game. Are", continuation lines indented by six |
| SPF suite, 203 cases, through the seam | 174 pass, 29 differ; with our own check for duplicate records 176 and 27 |
| SPF suite, through a real resolver on loopback | 163 pass, 40 differ |
| ARC validation suite, 171 cases (3 have no expected value) | A: 158 pass, 10 differ. B: 157 and 11 |

SPF results are the same with A and B. `neutral`, `permerror` and `temperror` were counted as `Fail` for ARC.

**The 29 SPF cases** all want `permerror` (a syntax error, RFC 7208 4.6, or two records, 4.5):
- library says `pass`: `control-char-policy`, `badip4`, `a-dual-cidr-ip4-err`, `cidr4-33`, `cidr4-032`
- library says `fail`: `non-ascii-policy`, `multitxt1`, `multitxt2`, `invalid-domain`, `a-bad-cidr4`, `a-bad-cidr6`, `mx-bad-cidr4`, `mx-bad-cidr6`
- library says `neutral`: `a-bad-domain`, `a-null`, `a-numeric`, `a-numeric-toplabel`, `a-bad-toplabel`, `a-only-toplabel`, `a-only-toplabel-trailing-dot`, `mx-bad-domain`, `mx-null`, `mx-numeric-top-label`, `mx-bad-toplab`, `cidr6-129`, `redirect-syntax-error`, `invalid-modifier`, `empty-modifier-name`, `exp-syntax-error`
- `multitxt1` and `multitxt2` are the two our duplicate check fixes.

**Eleven more differ only through the real resolver** (`temperror`): `null-text` (probably my responder's empty record), `invalid-domain-empty-label`, `invalid-domain-long`, `invalid-domain-long-via-macro`, `a-colon-domain`, `a-colon-domain-ip4mapped`, `mx-colon-domain`, `mx-colon-domain-ip4mapped`, `macro-mania-in-domain`, `invalid-hello-macro`, `hello-domain-literal`.

Of the 22 SPF explanation texts, 6 differ: `exp-multiple-txt`, `non-ascii-exp`, `two-exp-records`, `domain-name-truncation`, `v-macro-ip6`, `upper-macro`. We do not use that text.

**The ARC cases:**
- `pass`, want `Fail`: `ams_fields_a_na`, `as_fields_a_na`, `ams_fields_h_includes_as`, `as_format_inv_tag_key`, `as_format_tags_key_case`, `as_format_tags_sc`; with B also `as_fields_b_512` (the 512-bit key)
- `none`, want `Fail`: `cv_fail_i1_ams_na`, `ams_struct_missing`
- not passing, want `Pass`: `ams_fields_c_na` (the suite signed it relaxed without saying so; by the default of simple the library is right), `ams_fields_h_empty`
- no expected value: `cv_fail_i1_as_cv_fail`, `cv_fail_i2_as2_fail`, `cv_fail_i2_as1_fail` (library: fail)

**Files an offline engineer needs** (fetched 2026-12-28, about 21:29 UTC):

| File and source | Bytes | SHA-256 | Copying |
|---|---|---|---|
| `rfc9989.txt`, rfc-editor.org/rfc/ | 186641 | cdd78e2918a210ca0f1bcd167dfd9e5555a9331506bcea988432793b71fd0c1e | IETF Trust provisions; terms not checked in detail |
| `rfc8463.txt`, same | 14152 | 0075de8a5f839be6df2db4588922ca3781ad2c43b1d5a9d9eca2f0443981c36b | same |
| `rfc7208-tests.yml`, raw.githubusercontent.com/sdgathman/pyspf/master/test/ | 78946 | 901f561a6e2b1c1590a40a61b1ac7601226fd7045a7aae591a4d25421358d6f9 | BSD 3-clause style |
| `rfc7208-tests.LICENSE`, same folder | 1559 | 5f0966386999bf30ee03e02ee9caab8752ae1aefad317bd6e0646ba636f3e111 | must go with it |
| `arc-draft-validation-tests.yml`, raw.githubusercontent.com/ValiMail/arc_test_suite/master/tests/ | 378340 | 629d8a36f685602d2cee08126fae9f00d357141f79c95ecb9d1a61bc5b0c40e4 | MIT |
| `LICENSE.txt`, same repository | 1055 | 67342cd6f00816a82da19bd0cf97eab8783b6accd6130ed7448fb9f8fa68ca80 | must go with it |

  The SPF suite's own home, www.openspf.org, refused the connection, so I used the copy kept in the pyspf project. It is release 2014.04 with later additions.

  My converted copies, usable without a YAML crate, are under `vectors/`:

| Converted file | Bytes | SHA-256 |
|---|---|---|
| `spf.json` | 51534 | 185221568b78e9f9772013fac57feb749ba004e9cd09f4cd38eef3496047c3de |
| `arc.json` | 323921 | aa616b2f4dce12a2298f9bb3755e5067a0e988ac99e6e37da1badcc4dff54ccd |
| `rfc8463-message.txt` | 1062 | 58338a3adf9699e56a3dc7cec8bd7d19796d96255f77fc8ed15ada6475cd6fbd |

  Other RFC texts read: 6376, 7208, 8301, 8601, 8617, in `dl/`.

### 10. Release notes (read; before 0.14 not read)
- **0.17.5** fixed SPF `exists`: with an IPv6 client it matched a name that has only AAAA records, giving `pass` where `fail` was right (RFC 7208, 5.7: always an A lookup). **Regression case:** client `2001:db8::9`, record `v=spf1 exists:h.x.test -all`, `h.x.test` with only an AAAA record: expect `fail`. Measured: `fail`.
- **Security-type fixes in the last year:**
  - 0.17.4: a nested `include` could pass instead of fail; `ip6` matched IPv4 clients; void-lookup limit added; DMARC took the first of several records; ARC `l=` CPU cost.
  - 0.17.2: malformed `From` domain.
  - 0.17.1: quadratic cost of `h=`; the cap of 16 signatures.
  - 0.17.0: `rsa-sha1` refused; signatures not covering `From` refused.
  - 0.16.1: `ptr` counting.
  - 0.16.0: a cache mix-up that could bypass `p=reject`.
- Pin 0.17.5 or later exactly, and re-run the suites at each update.

### 11. The card's open points and the failure table
- **OP-1 (cap).** Library: `permerror` at its SPF limits, silence after 16 signatures, `fail`/`neutral` for ARC. RFC 7208 4.6.4: over 10 terms or the void limit is `permerror`; over the time limit is `temperror`. RFC 6376 6.1 lets a verifier limit the signatures it tries. No RFC defines a total cap. The recommended `permerror` plus "stopped at a cap" is free to choose, and must be set by our code.
- **OP-3 (time).** RFC 7208 4.6.4: an overall SPF limit SHOULD allow at least 20 seconds. The library has that and hickory's per-query timeout, nothing else. With the seam both limits are ours, as the card recommends.
- **OP-6 (empty sender).** Recollection confirmed: RFC 7208 2.4 uses `postmaster` at the `HELO` name. RFC 9989 4.4.2: DMARC uses only the MAIL FROM identity, which for an empty sender carries the `HELO` domain, so that domain counts. The library does this (measured). "Check `HELO` in no other case" is allowed, but RFC 7208 2.3 RECOMMENDS the `HELO` check as well. Use `SpfParameters::mail_from`, since the combined call can return the `HELO` result.
- **OP-8 (table and walk).** Recollection on the walk confirmed: a ninth query is a defect. Cell by cell:
  - No answer or server failure. SPF `temperror`: agrees (2.6.6, 4.4), except `ptr`, which is "no match" (5.5). DKIM `temperror`: agrees (RFC 6376 6.1.2). **ARC `temperror`: contradicted** by RFC 8617 5.2.1: "All errors, including DNS failures, become unrecoverable and are considered permanent", giving `fail`. DMARC `temperror`: RFC 9989 leaves DNS errors to the receiver; the library does it.
  - Does not exist. SPF `none` for the own record: agrees. An `include` or `redirect` target gives `permerror`; `a`, `mx` and `exists` give no match and count as void. DKIM `permerror`: agrees. **ARC: `fail`, not `permerror`.** DMARC: agrees.
  - Cannot be read. SPF `permerror`: right for a bad `v=spf1` record, but text that is not SPF at all is `none`, and the library is lax on 27 cases. DKIM: agrees. **ARC: `fail`.** DMARC: such a record is discarded and the walk goes on; a bad `p` with a valid `rua` counts as `p=none` (4.7, 4.10.1; measured).
- **OP-11 (weak signatures).** RFC 8301: `rsa-sha1` MUST NOT be used (3.1); RSA below 1024 bits is never valid, and 1024 to 4096 must be supported (3.2). RFC 7208 4.6.4: void lookups SHOULD be limited to two. RFC 8617 5.2: more than 50 ARC sets is `fail`. The library meets all of these except the RSA minimum with B and the word used for ARC.

**Statements in the card that are contradicted:**

| Card | Found |
|---|---|
| Operation 2 and deliverable 3: time passed in | library reads the clock |
| Deliverable 1: walk callable alone | private; the organisational domain is not returned either |
| Deliverable 4: two `From` fields never pass | they pass when the domain is the same |
| Deliverable 5: ARC key `temperror` / `permerror` | RFC 8617: `fail` |
| Shape: seam is "a thin layer over hickory" | only through the cache trait and the replay loop |
| "Nothing incomplete is a pass" | not guaranteed by the library for `ptr`; must be enforced by us |
| Acceptance: "Every vector passes" | false for the cases named in finding 9 |
| Vectors: RFC 6376 example | does not verify as printed |

Confirmed: seven SPF results; an eleventh lookup is `permerror`; an IPv4-mapped address is checked as IPv4 (measured); `pct`, `rf`, `ri` have no effect; ARC changes no other result.
Dependencies: the seam needed only `mail-auth`, which re-exports hickory. No direct `mail-parser` use. Tokio is needed only where real queries are made.

## Not determined
- Any musl build, and binary size.
- Whether the capturing-`Hasher` trick holds on other Rust versions. The public interface offered no other way to get the name; I did not look further.
- Safety of dropping a call half way: read, not run.
- The highest possible number of DNS queries for one message: the figures are cases built or read, not a proof. ARC at 50 *valid* seals was not run.
- Fuzzing, and constant-time or memory-wiping behaviour.
- Licence terms for copying RFC text, in detail.
- Release notes before 0.14. Behaviour against real DNS servers (none was contacted, by rule).
- An independent review: the advisor tool timed out early and was not used again.

## Traces left
Scratch folder only: sources, vectors, downloads, outputs (`out-*.txt`). All `target` folders are deleted. Cargo's shared registry cache and the advisory database were filled by the runs. The repository was only read.

## Appendix: crates built for x86_64-unknown-linux-musl, by licence

### Backend A: 127 crates

- **(Apache-2.0 OR MIT) AND BSD-3-Clause**: encoding_rs 0.8.44
- **(MIT OR Apache-2.0) AND Apache-2.0**: moka 0.12.16
- **(MIT OR Apache-2.0) AND Unicode-3.0**: unicode-ident 1.0.27
- **Apache-2.0**: similar 3.3.0
- **Apache-2.0 OR ISC OR MIT**: rustls 0.23.49
- **Apache-2.0 OR MIT**: autocfg 1.5.2, encodify 1.0.4, equivalent 1.0.3, hashify 0.3.3, idna_adapter 1.2.2, mail-auth 0.17.5, mail-parser 1.1.2, multiversion_no_op 1.0.0, pin-project-lite 0.2.19, portable-atomic 1.15.0, utf8_iter 1.1.0, utf_types 1.0.0, uuid 1.30.0, zeroize 1.9.2
- **BSD-3-Clause**: subtle 2.6.1
- **CC0-1.0 OR MIT-0 OR Apache-2.0**: dunce 1.0.5
- **ISC**: rustls-webpki 0.103.17, untrusted 0.7.1, untrusted 0.9.0
- **ISC AND (Apache-2.0 OR ISC)**: aws-lc-rs 1.20.0
- **ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0)**: aws-lc-sys 0.48.0
- **MIT**: bytes 1.12.2, data-encoding 2.12.0, mio 1.2.6, slab 0.4.12, synstructure 0.14.0, tokio 1.55.1, tokio-macros 2.7.2, tracing 0.1.45, tracing-core 0.1.37, zmij 1.0.23
- **MIT OR Apache-2.0**: async-trait 0.1.95, bitflags 2.13.2, cc 1.16.0, cfg-if 1.0.5, chacha20 0.10.2, cmake 0.1.58, cpufeatures 0.3.2, critical-section 1.2.0, crossbeam-channel 0.5.17, crossbeam-epoch 0.9.21, crossbeam-utils 0.8.23, deranged 0.5.9, displaydoc 0.2.7, either 1.19.0, find-msvc-tools 0.1.18, form_urlencoded 1.2.3, futures-channel 0.3.34, futures-core 0.3.34, futures-io 0.3.34, futures-macro 0.3.34, futures-task 0.3.34, futures-util 0.3.34, getrandom 0.4.4, hickory-net 0.26.4, hickory-proto 0.26.4, hickory-resolver 0.26.4, idna 1.1.0, ipnet 2.12.3, itoa 1.0.19, jobserver 0.1.36, libc 0.2.192, lock_api 0.4.14, log 0.4.35, num-conv 0.2.2, num-traits 0.2.19, once_cell 1.21.4, parking_lot 0.12.5, parking_lot_core 0.9.12, percent-encoding 2.3.2, pkg-config 0.3.34, powerfmt 0.2.1, prefix-trie 0.10.2, proc-macro2 1.0.113, quote 1.0.47, rand 0.10.5, rand_core 0.10.1, resolv-conf 0.7.6, rustls-pki-types 1.16.0, rustversion 1.0.23, scopeguard 1.2.0, serde 1.0.230, serde_core 1.0.230, serde_derive 1.0.230, serde_json 1.0.157, shlex 2.0.1, simdutf8 0.1.5, smallvec 1.16.7, socket2 0.6.7, stable_deref_trait 1.2.1, syn 3.0.12, thiserror 2.0.27, thiserror-impl 2.0.27, time 0.3.55, time-core 0.1.9, tokio-rustls 0.26.6, url 2.5.9
- **MIT/Apache-2.0**: array-const-fn-init 0.1.1, core_detect 1.0.0, linked-hash-map 0.5.6, lru-cache 0.1.2, tagptr 0.2.0
- **Unicode-3.0**: icu_collections 2.4.0, icu_locale_core 2.4.0, icu_normalizer 2.4.0, icu_normalizer_data 2.4.0, icu_properties 2.4.0, icu_properties_data 2.4.0, icu_provider 2.4.0, litemap 0.8.3, potential_utf 0.1.6, tinystr 0.8.5, writeable 0.6.4, yoke 0.8.4, yoke-derive 0.8.4, zerofrom 0.1.8, zerofrom-derive 0.1.8, zerotrie 0.2.5, zerovec 0.11.9, zerovec-derive 0.11.7
- **Unlicense OR MIT**: memchr 2.8.4
- **Zlib OR Apache-2.0 OR MIT**: tinyvec 1.13.3

### Backend B: 138 crates

- **(Apache-2.0 OR MIT) AND BSD-3-Clause**: encoding_rs 0.8.44
- **(MIT OR Apache-2.0) AND Apache-2.0**: moka 0.12.16
- **(MIT OR Apache-2.0) AND Unicode-3.0**: unicode-ident 1.0.27
- **Apache-2.0**: similar 3.3.0
- **Apache-2.0 OR MIT**: autocfg 1.5.2, base64ct 1.8.3, cmov 0.5.4, const-oid 0.10.3, crypto-bigint 0.7.12, crypto-primes 0.7.2, ctutils 0.4.9, der 0.8.3, ed25519 3.0.0, encodify 1.0.4, equivalent 1.0.3, hashify 0.3.3, idna_adapter 1.2.2, keccak 0.2.4, mail-auth 0.17.5, mail-parser 1.1.2, ml-dsa 0.1.3, module-lattice 0.2.7, multiversion_no_op 1.0.0, pem-rfc7468 1.0.0, pin-project-lite 0.2.19, pkcs1 0.8.0, pkcs8 0.11.0, portable-atomic 1.15.0, signature 3.0.0, spki 0.8.1, utf8_iter 1.1.0, utf_types 1.0.0, uuid 1.30.0, zeroize 1.9.2
- **BSD-3-Clause**: curve25519-dalek 5.1.1, ed25519-dalek 3.0.0, subtle 2.6.1
- **MIT**: bytes 1.12.2, data-encoding 2.12.0, mio 1.2.6, slab 0.4.12, synstructure 0.14.0, tokio 1.55.1, tokio-macros 2.7.2, tracing 0.1.45, tracing-core 0.1.37, zmij 1.0.23
- **MIT OR Apache-2.0**: async-trait 0.1.95, block-buffer 0.12.3, cfg-if 1.0.5, chacha20 0.10.2, cpubits 0.1.1, cpufeatures 0.3.2, critical-section 1.2.0, crossbeam-channel 0.5.17, crossbeam-epoch 0.9.21, crossbeam-utils 0.8.23, crypto-common 0.2.2, digest 0.11.3, displaydoc 0.2.7, either 1.19.0, form_urlencoded 1.2.3, futures-channel 0.3.34, futures-core 0.3.34, futures-io 0.3.34, futures-macro 0.3.34, futures-task 0.3.34, futures-util 0.3.34, getrandom 0.4.4, hickory-net 0.26.4, hickory-proto 0.26.4, hickory-resolver 0.26.4, hmac 0.13.0, hybrid-array 0.4.16, idna 1.1.0, ipnet 2.12.3, itoa 1.0.19, libc 0.2.192, lock_api 0.4.14, num-traits 0.2.19, once_cell 1.21.4, parking_lot 0.12.5, parking_lot_core 0.9.12, percent-encoding 2.3.2, prefix-trie 0.10.2, proc-macro2 1.0.113, quote 1.0.47, rand 0.10.5, rand_core 0.10.1, resolv-conf 0.7.6, rsa 0.10.0, rustc_version 0.4.1, rustls-pki-types 1.16.0, rustversion 1.0.23, scopeguard 1.2.0, semver 1.0.28, serde 1.0.230, serde_core 1.0.230, serde_derive 1.0.230, serde_json 1.0.157, sha1 0.11.0, sha2 0.11.3, shake 0.1.0, simdutf8 0.1.5, smallvec 1.16.7, socket2 0.6.7, sponge-cursor 0.1.0, stable_deref_trait 1.2.1, syn 2.0.119, syn 3.0.12, thiserror 2.0.27, thiserror-impl 2.0.27, typenum 1.20.1, url 2.5.9
- **MIT/Apache-2.0**: array-const-fn-init 0.1.1, core_detect 1.0.0, curve25519-dalek-derive 0.1.1, tagptr 0.2.0
- **Unicode-3.0**: icu_collections 2.4.0, icu_locale_core 2.4.0, icu_normalizer 2.4.0, icu_normalizer_data 2.4.0, icu_properties 2.4.0, icu_properties_data 2.4.0, icu_provider 2.4.0, litemap 0.8.3, potential_utf 0.1.6, tinystr 0.8.5, writeable 0.6.4, yoke 0.8.4, yoke-derive 0.8.4, zerofrom 0.1.8, zerofrom-derive 0.1.8, zerotrie 0.2.5, zerovec 0.11.9, zerovec-derive 0.11.7
- **Unlicense OR MIT**: memchr 2.8.4
- **Zlib OR Apache-2.0 OR MIT**: tinyvec 1.13.3

## Follow-up: the `mail-parser` 1.1.2 memory flaw (2026-12-28)

**Not reachable through `mail-auth` 0.17.5 on any path we would use. It is reachable through the MIME guard (T09) itself.**

### 1. What `mail-auth` calls (read, all of `src` searched)
- It splits header fields with its own code. The only `mail-parser` call on our paths is `HeaderForm::Addresses.parse(value)` on each `From` field. `Content-Type`, `Content-Disposition` and `Content-Transfer-Encoding` are kept as raw bytes and never parsed. No `MessageParser` is built, so there are no settings to choose.
- `MessageStream` uses the same code, and runs the header parse twice: once at the end of the headers, once in `message()`.
- Two places do use or accept a full default `MessageParser`, and we must not use them: `AuthenticatedMessage::from_parsed` (the caller has already parsed the message) and the DKIM2 bounce reader (`dkim2/dsn.rs`). DKIM2 verification also calls the address parser.

### 2. Measured (release build, backend A, one process a row)
Message: 240 KB, 24 fields, each a 3,900-byte name with `*=x'y'` and 1,000 times `;=a'b'`, lines up to 3,940 bytes, with a valid DKIM signature and a valid ARC set that both sign one of those fields. "Above" is peak footprint minus the 2.3 MB of a process that only reads the file.

| Path | Plain, 239 KB | `Content-Type` | `Content-Disposition` | `Content-Transfer-Encoding` |
|---|---|---|---|---|
| `AuthenticatedMessage::parse` with `From` | 0 MB | 0 MB | 0 MB | 0 MB |
| DKIM verify (pass) | 0 | 0 | 0 | 0 |
| ARC verify (pass) | 0 | 0.1 | 0.1 | 0 |
| DMARC (pass) | 0 | 0 | 0.1 | 0 |
| `MessageStream`, then each of the four | 0.1 to 0.2 | 0.3 | 0.3 | 0.3 to 0.4 |
| *Control:* `MessageParser::new().parse` | 0 | **96** | **96** | 0.3 |
| *Control:* the same with the three fields set to `HeaderForm::Raw` | 0 | **96** | **96** | 0.4 |
| `from_parsed` after a default parse | 0 | **96** | **96** | 0.4 |
| **MIME guard, copy of 9fea780, default limits** | 0 | **96, accepted** | **96, accepted** | 0.4, accepted |

The controls show that the message does trigger the flaw. I did not reproduce it with `Content-Transfer-Encoding` in this shape.

### 3. Prevention
- `mail-auth` needs none for this flaw. It has no header allow-list, but a caller does not need one here.
- **"Guard first, then `mail-auth`" does not close anything: the guard is the exposed step.** It accepted both messages after taking the 96 MB. Setting the fields to `HeaderForm::Raw` does not help (measured). The guard needs its own check on the raw bytes before it calls the library, for example a cap on the length of these fields or on `'` and `=` in them, for every part and not only the top block. I did not build or test such a check.
- Its reserved memory figure assumes growth linear in the message, so it does not cover this.
- **Next to this, on our path:** a `From` field of many short addresses costs memory in proportion. 60,000 addresses in 240 KB took 4 MB above the read-only process; 1,000,000 in 4 MB took 62 MB, and 111 MB through `MessageStream`. The guard accepted both. T10 should cap the total bytes of `From` fields before calling `mail-auth`.

### Not determined
- Other field shapes, and backend B (the parsing code is the same; not run).
- The worst case the guard's limits allow. I did not run larger messages on the shared machine.
- Whether a later `mail-parser` release fixes it.
