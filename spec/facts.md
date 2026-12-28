# Facts checked for the step-0 review

Spec B11.3 step 0 asks for one line per unverified fact in Appendix D, with a URL and the date checked.
Every item below was checked on **2026-12-28**.

**How they were checked.** Items D1 to D18, X1 and X2 were researched by six Opus 5.6 agents, each told
to fetch primary sources and to report "could not verify" instead of answering from memory. The URLs are
the pages those agents reported fetching. The architect did not fetch them again, so treat each row as
one reader's report, and re-check it before the decision that depends on it is frozen. D19 was checked
directly by the architect. D20 was added in the design phase and researched the same way, by one Opus
5.6 agent. Words such as "inferred" and "excerpt only" mark what a source did not state
outright.

**Status:** *Confirmed*: the spec's statement holds. *Partly*: it holds with a correction. *Contradicted*:
the spec is wrong. *Open*: could not be settled from sources.

## Appendix D items

| # | The spec's statement | Status | What was found | Sources |
|---|---|---|---|---|
| D1 | Whether CVE-2026-81036 is fixed in Stalwart 1.x is unknown; no upstream fix statement | Partly | The flaw, the affected range (through 0.16.19) and the scores (8.1 and 8.5) are right. No upstream text names the CVE as fixed. The 1.x documentation says a redirect URI must match one registered for the client, and the 0.16-to-1 schema notes list the setting behind the bypass as removed. Wording to use: "documented as closed by design in 1.x; no explicit upstream fix statement". Not tested. | https://api.osv.dev/v1/vulns/CVE-2026-81036 · https://stalw.art/docs/auth/oauth/authorization/ · https://github.com/stalwartlabs/stalwart-migrate/blob/main/SCHEMA_CHANGES.md |
| D2 | v1.3.2 is current; six releases are withdrawn, no reason given | **Contradicted** | v1.4.0 was published on 2026-12-28. **Seven** releases are withdrawn: the spec's six plus v1.2.1. No reason is given anywhere. 30 published advisories affect at least one withdrawn release (8 high, 17 medium, 5 low). Two advisories published the same day affect v1.3.2 and are fixed in 1.4.0; one is high: DANE deliveries did not verify the TLS handshake signature (GHSA-v5rf-93jj-pxw5). | https://api.github.com/repos/stalwartlabs/stalwart/releases · https://github.com/stalwartlabs/stalwart/blob/main/CHANGELOG.md · https://api.github.com/repos/stalwartlabs/stalwart/security-advisories |
| D3 | The latest rPGP version is uncertain (0.21.1 or 0.23) | Partly | The latest `pgp` release is 0.23.1 (2026-12-23). The feature is `pqc`, and it is not on by default. It implements RFC 9980 algorithm 35, v6 keys and SEIPDv2 with OCB. Licence MIT OR Apache-2.0. Releases 0.22.0 and 0.23.0 both break compatibility, and 0.23.0 needs Rust 1.89. | https://crates.io/api/v1/crates/pgp · https://static.crates.io/crates/pgp/pgp-0.23.1.crate · https://www.rfc-editor.org/rfc/rfc9980.txt |
| D4 | Whether `hpke-rs` on libcrux supports X-Wing | Confirmed: it does | `hpke-rs-libcrux` has X-Wing (named `XWingDraft06`) since 0.3.0; the latest is 0.8.3 (2026-12-17), licence **MPL-2.0**. It uses code point 0x647A. Use `hpke-rs` 0.5.0 or later; earlier versions used a wrong code point. It tracks X-Wing draft 06, while the current drafts are X-Wing 11 and hpke-pq 05; whether those are byte-compatible was not tested. The fallback, RustCrypto `x-wing` 0.1.1, also tracks draft 06 and says it has never been audited. | https://static.crates.io/crates/hpke-rs/hpke-rs-0.8.3.crate · https://static.crates.io/crates/hpke-rs-libcrux/hpke-rs-libcrux-0.8.3.crate · https://static.crates.io/crates/x-wing/x-wing-0.1.1.crate |
| D5 | The licence of `opaque-ke` | Confirmed | Apache-2.0 OR MIT. 4.0.1 (2025-11-03) is the latest stable release. It supports the ristretto255-SHA512 suite with 3DH. Argon2 needs the `argon2` feature, which is off by default. The 2021 NCC Group audit does not cover 4.x. | https://crates.io/api/v1/crates/opaque-ke · https://static.crates.io/crates/opaque-ke/opaque-ke-4.0.1.crate **Measured 2026-12-28** (`spec/review/checks/opaque-ke/report.md`, aarch64 macOS only): 4.0.1 reproduces the RFC 9807 ristretto255-SHA512 vectors byte for byte through its public interface, real and fake (86 checks, 0 failures); wasm32 and iOS compile. Limits found: the Argon2id settings must be passed at both registration and login, and if both leave them out login succeeds on the library default (19 MiB, 2 passes) with no error; no RFC vector covers the Argon2id path; the constructor that takes a separate seed and key makes a new dummy public key on every call; server timing for an unknown user was not tested. |
| D6 | WebAuthn PRF support across platforms, and the iOS 18.4 requirement | Partly | Support is uneven, as the spec says. The iOS 18.4 floor could not be confirmed from a page the agent could open: Safari 18.0 added PRF, and Safari 26.4 added it for security keys. Developer reports, seen as search excerpts only, describe different PRF output for the same passkey across devices and OS versions well after 18.4. The W3C text says an authenticator may not evaluate PRF at creation. The spec's rule, PRF is never the sole factor, is necessary. | https://developer.apple.com/tutorials/data/documentation/safari-release-notes/safari-26_4-release-notes.json · https://www.w3.org/TR/webauthn-3/ · https://raw.githubusercontent.com/mdn/browser-compat-data/main/api/CredentialsContainer.json |
| D7 | SEV-SNP VPS prices and whether those hosts allow port 25 | Confirmed, with prices | Small providers: VPSBG from EUR 12.50 a month with tenant attestation and port 25 open on the main address; Servury from USD 4.99. Large clouds: about USD 61 to 76 a month, with outbound port 25 blocked by default. Vendor claims are self-descriptions and were not tested. | https://www.vpsbg.eu/confidential-computing · https://servury.com/servers/sev-snp-vps/ · https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/sev-snp.html |
| D8 | Whether Kani, turmoil and cargo-mutants work as planned | Partly | **Kani** 0.69.0 fits in principle, but its own tutorial says it scales poorly on parsing; no figure exists for 32 symbolic bytes. It cannot handle `await`, so the framer must be a plain synchronous function. It pins a beta toolchain. **turmoil** 0.7.2 simulates time, TCP, UDP and DNS, not the filesystem. It does not retransmit, so test reconnects, not stream survival. Nothing documents TLS over it. A multi-day run needs a larger tick, and an open bug leaks a port on each failed connect. **cargo-mutants** 27.1.0 supports workspaces and nextest but has **no score threshold**; an 85% gate must be scripted from its output file. | https://github.com/model-checking/kani/releases/tag/kani-0.69.0 · https://github.com/tokio-rs/turmoil/issues/316 · https://raw.githubusercontent.com/sourcefrog/cargo-mutants/v27.1.0/book/src/exit-codes.md |
| D9 | Versions and licences of `mail-parser` and `mail-auth` | Confirmed | Both are Apache-2.0 OR MIT. `mail-parser` 1.1.2 is the latest and needs Rust 1.98; 1.0.6 exists and is the release that added default header limits. `mail-auth` 0.17.5 is the latest; it implements the RFC 9989 tree walk and Ed25519 DKIM; ARC is behind the `arc` feature. 0.17.5 fixes an SPF bug that could give `pass` instead of `fail`. | https://crates.io/api/v1/crates/mail-parser · https://static.crates.io/crates/mail-auth/mail-auth-0.17.5.crate |
| D10 | RFC 9846 and RFC 10024 as the TLS 1.3 and hybrid-group references | Confirmed | RFC 9846 (July 2026) is TLS 1.3 and obsoletes RFC 8446. RFC 10024 (August 2026) defines X25519MLKEM768. The general hybrid design is a separate document, RFC 9954. | https://www.rfc-editor.org/rfc/rfc9846.json · https://www.rfc-editor.org/rfc/rfc10024.txt |
| D11 | Which Sequoia release added RFC 9980 | Partly | sequoia-openpgp 2.4.0 and `sq` 1.4.0 (July 2026) are the first. So "`sq` 1.4 or later" is right, **but the version is not enough**: the default Nettle build reports the algorithm as unsupported. Decryption needs `sq` built with the OpenSSL backend (OpenSSL 3.5 or later) or the pure-Rust backend. Inferred from source; not run. Prefer `sq` 1.5.1 or later. | https://gitlab.com/sequoia-pgp/sequoia/-/raw/main/openpgp/NEWS · https://static.crates.io/crates/sequoia-sq/sequoia-sq-1.5.1.crate **Measured 2026-12-28** (`spec/review/checks/rpgp/report.md`, aarch64 macOS only): `pgp` 0.23.1 with `pqc` passes RFC 9980 A.1 (fingerprints, decryption, signature), makes and uses a v6 Ed25519 key with an ML-KEM-768+X25519 subkey, splits and joins the PKESK and SEIPD packets without re-encoding, pads to an exact size at packet level only (the message builder has no padding option, and padding with streaming was not run), and streams 50 MiB in about 6 MB of memory. Cross-checked both ways with Sequoia `sqop` 0.38.0, not `sq` (it needs the `capnp` program to build); Sequoia and rPGP both use the `ml-kem` crate, so that check is not fully independent. wasm32 needs the `wasm` feature. 155 crates, three of them pre-releases (`ed448-goldilocks`, `x448`, `sha1-checked`); one licence outside the usual list (`bzip2-1.0.6`). |
| D12 | Details of the Radically Open Security audits | Confirmed, with corrections | Two audits: 2023 (4 days; 2 moderate, 2 low) and 2025 (version 0.13.2; 2 high, 5 low). The finding IDs in spec B9 match the 2025 report. Only STL-003 is unresolved. NF-002 is a "non-finding", not a vulnerability. Both high findings are unbounded memory use. The 2025 report embeds short excerpts of Stalwart source. | https://stalw.art/blog/security-audit-2025/ros-report.pdf · https://stalw.art/blog/security-audit/ros-report.pdf |
| D13 | Recovery designs at Tuta, 1Password and Matrix | Confirmed | Tuta: a recovery code; an account admin can reset a member's password without the member's secret (read from client source, not a vendor statement). 1Password: a Recovery Group that cryptographically holds every vault key, released by server policy only after the user re-creates their account. Matrix: server-side encrypted key backup, unlocked by a key in secret storage. | https://tuta.com/blog/secure-password-reset · https://1passwordstatic.com/files/security/1password-white-paper.pdf · https://spec.matrix.org/latest/client-server-api/ |
| D14 | Push designs of ntfy, UnifiedPush and Signal | Confirmed | ntfy, Bitwarden and Nextcloud all send iOS pushes through a relay run by the app's publisher, for the reason the spec gives. ntfy sends only a message id and a hash; Signal sends no content; Nextcloud encrypts to the device key; no device-key encryption was seen in Bitwarden's relay. UnifiedPush does not work on iOS. | https://docs.ntfy.sh/config/ · https://unifiedpush.org/developers/spec/android/ · https://bitwarden.com/help/configure-push-relay/ |
| D15 | Per-account database precedents (Dovecot, Cyrus, mox) | Partly | True of mox: one database per account, with message bodies as files, plus a few server-wide databases. Not accurate for Dovecot or Cyrus, which keep state per user and per mailbox but not as one database. | https://raw.githubusercontent.com/mjl-/mox/main/store/account.go · https://raw.githubusercontent.com/cyrusimap/cyrus-imapd/master/docsrc/concepts/deployment/databases.rst |
| D16 | Licences of Bitwarden, Vaultwarden, Nextcloud, Immich, Proton and Tuta clients | Confirmed | Bitwarden server AGPL-3.0, with a source-available directory; Bitwarden clients GPL-3.0; Vaultwarden AGPL-3.0-only; Nextcloud server AGPL-3.0-or-later; Nextcloud iOS GPL-3.0-or-later, with a note about App Store terms; Immich AGPL-3.0; Proton web and Android GPL-3.0; Proton iOS GPL-3.0-or-later from file headers, with no licence file; Tuta GPL-3.0. | https://raw.githubusercontent.com/bitwarden/server/HEAD/LICENSE.txt · https://raw.githubusercontent.com/nextcloud/ios/HEAD/COPYING.iOS |
| D17 | App Store export-compliance answers | Partly | An app that bundles standard cryptography needs a French encryption declaration if it is distributed in France, and nothing else from Apple. In the US it is either mass-market (self-classified) or outside the rules if its source is published. The regulation text says a mass-market app needs no annual report; a BIS web page says otherwise. French detail could not be read. **An export lawyer should confirm before release.** | https://developer.apple.com/help/app-store-connect/reference/app-information/export-compliance-documentation-for-encryption · https://www.law.cornell.edu/cfr/text/15/740.17 |
| D18 | VPS providers' port-25 and reverse-DNS policies | Confirmed: they vary | Of ten providers, only OVHcloud VPS and dedicated servers are documented as open by default. Scaleway is self-service after identity checks. Hetzner allows a request after one month and a paid invoice. DigitalOcean documents no way to unblock. Azure is open only on enterprise agreements. All but Azure (IPv6) and DigitalOcean let the customer set reverse DNS. | https://docs.hetzner.com/cloud/servers/faq/ · https://docs.digitalocean.com/support/why-is-smtp-blocked/ · https://learn.microsoft.com/en-us/azure/virtual-network/troubleshoot-outbound-smtp-connectivity |
| D19 | Whether the renamed crate names are unclaimed on crates.io (added with M-18) | Confirmed | All 29 names returned "does not exist": `inkfoldmail`, `inkfold`, `inkfold-relay` and the 26 library names of B4. A control request for `serde` returned 200. Checked by the architect. Unclaimed is not reserved. | https://crates.io/api/v1/crates/inkfoldmail (same pattern for each name) |

## Extra items checked because a decision depends on them

| # | The spec's statement | Status | What was found | Sources |
|---|---|---|---|---|
| X1 | B0.8 D2: the HPKE post-quantum drafts and their dates | Partly | hpke-pq is at revision 05 (6 July 2026) and **expires on 7 January 2027**. X-Wing is at revision 11. IANA still lists 0x647A as "X-Wing", citing revision 06. The document that obsoletes RFC 9180 entered the RFC Editor queue on **3 November 2026**, not 9 December, and adds no post-quantum KEMs. | https://www.iana.org/assignments/hpke/hpke.xhtml · https://datatracker.ietf.org/doc/draft-ietf-hpke-hpke/history/ · https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.txt |
| X2 | B5.8: the APNs payload limit and token refresh rule | Confirmed | 4,096 bytes for a regular notification. Refresh the provider token no more than once every 20 minutes and no less than once every 60. | https://developer.apple.com/tutorials/data/documentation/usernotifications/sending-notification-requests-to-apns.json |

## Added in the design phase

| # | The question | Status | What was found | Sources |
|---|---|---|---|---|
| D20 | ADR-015: which hosts offer port 25, reverse DNS and a TPM 2.0 the guest can use, and at what price | Open: none without a request or a caveat, and none free | From documentation only; nothing was run on a real machine. **AWS EC2** is the best documented: a virtual TPM with measured boot and sealing, its state kept out of disk snapshots and exports, and self-service reverse DNS. Outbound port 25 is blocked until a request is approved, and the request can be refused. About 41 USD a month with 4 GB of memory, 80 GB of disk and an IPv4 address (the agent's arithmetic, before tax). **Exoscale** has a virtual TPM and reverse DNS, with outbound SMTP on request. Its measured boot and its snapshot behaviour are not documented. About 42 EUR a month at that size, about 12 EUR at the smallest. **OVHcloud dedicated servers** have port 25 open by default and reverse DNS. A physical TPM 2.0 is reported in a forum post only. From about 65 EUR a month. **Oracle's** paid shielded instances qualify on paper after two requests; the price was not read, and its free shapes are not on the shielded list. Hetzner Cloud and netcup state that they have no virtual TPM. Google blocks port 25 with no request route. Azure opens it only on enterprise agreements and keeps virtual TPM state with the OS disk, which fails ADR-015 point 4. **On Linux**, the documented way to survive kernel updates is a seal bound to a signing key over the measurement of the kernel image (PCR 11), with the Secure Boot state (PCR 7), and not to the firmware measurements (PCRs 0 and 2). **Every virtual TPM is held by the provider.** Vendors advise keeping a recovery key outside the machine, because a rebuilt or migrated machine loses what the TPM held. The full report is `spec/review/d20-edge-hosting-report.md`. | https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/nitrotpm.html · https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-resource-limits.html · https://changelog.exoscale.com/tpm-20-support-for-virtual-machines/ · https://www.exoscale.com/pricing/ · https://docs.ovhcloud.com/en/guides/bare-metal-cloud/dedicated-servers/mail-sending-optimization · https://community.ovhcloud.com/t/which-servers-have-tpm-v2/1278 · https://docs.hetzner.com/cloud/servers/faq · https://learn.microsoft.com/en-us/azure/virtual-machines/trusted-launch-faq · https://docs.oracle.com/en-us/iaas/Content/Compute/References/shielded-instances.htm · https://www.freedesktop.org/software/systemd/man/latest/systemd-cryptenroll.html |

## Corrections the spec text needs

These are recorded here and not yet applied to `spec/SPEC.md`, so that the diff of that file in this
change is the rename alone.

1. **B0.8 D1 and Appendix G:** Stalwart v1.4.0 is current, and seven releases are withdrawn. The interop
   harness (B10.3) should target 1.4.0.
2. **B0.8 D2:** the RFC Editor queue date is 3 November 2026.
3. **B9:** add the lesson from GHSA-v5rf-93jj-pxw5. Our DANE path must verify the TLS handshake signature
   against the key the TLSA record matched, and a test must prove that a handshake with a bad signature
   fails. Describe NF-002 as a non-finding.
4. **B6.8:** "decrypts with `sq` 1.4 or later" must name the build: the OpenSSL or pure-Rust backend. The
   CI oracle has to be built that way.
5. **B4 and Appendix B:** pin `pgp` 0.23.x with `pqc` enabled; `hpke-rs` 0.5 or later with the libcrux
   provider; `mail-auth` 0.17.5 or later with `arc` enabled; `opaque-ke` 4.0.1 with `argon2` enabled.
6. **Licence policy (H1):** `hpke-rs` is MPL-2.0, which is neither of the two licences H1 names for
   client-linked crates. cargo-deny must allow it explicitly, or the fallback is used.
7. **Toolchain:** `mail-parser` 1.1.2 needs Rust 1.98 and Kani pins a beta toolchain. The workspace needs
   a stated minimum Rust version and a separate toolchain for proofs.
8. **B10.3:** the 85% mutation score needs a script; Kani's bound of 32 bytes needs a prototype at 8, 16
   and 32 before it is promised; turmoil tests should assert reconnection, not stream survival.
9. **B5.5 and Appendix D item 15:** cite mox as the precedent; drop Dovecot and Cyrus or reword.
10. **B5.12:** `init` can name OVHcloud and Scaleway as hosts where port 25 is reachable without a
    support ticket, and should warn about DigitalOcean and non-enterprise Azure. `doctor` still tests.
11. **B9 clean-room rule:** the 2025 audit report and one cited issue embed Stalwart source excerpts. See
    finding AF-26.

## Which decisions depend on which facts

| Decision | Depends on |
|---|---|
| ADR-005 push payload sizes | X2 |
| ADR-010 preview signature | X2 |
| B12 H3, OpenPGP library | D3, D11 |
| B12 H4, metadata HPKE | D4, X1 |
| B12 H1, licence | D4, D9, D16 |
| B12 H5, edge host | D7, D18, D20 |
| ADR-015 edge keys at rest | D20 |
| B10.3 test plan | D8 |
| B5.7 passkey unlock | D6 |
| B5.8 App Store | D17 |

## Still open after this check

- D6: the exact iOS version from which PRF output is stable across devices.
- D17: French filing detail and the mass-market classification, for a lawyer.
- D4 and X1: closed for the vectors that exist, on 2026-12-28 (*measured*,
  `spec/review/checks/hpke-xwing/report.md`). `hpke-rs` 0.8.3 with `hpke-rs-libcrux` 0.8.3 reproduces
  section A.5 of draft-ietf-hpke-pq-05 byte for byte, as receiver and as sender, key derivation
  included, and the three vectors of the X-Wing draft's Appendix C. The limits of that measurement:
  - it ran on one machine, aarch64 macOS. The library has separate x86-64 code, and the edge runs on
    x86-64 or aarch64 Linux: rerun it there before the edge relies on it;
  - Appendix C is the same text in X-Wing drafts 06 to 11 (compared by the CTO, hash not
    recorded), so it cannot tell those drafts apart;
  - the library's deprecated feature `draft-connolly-cfrg-hpke-mlkem` must stay off: with it on, key
    derivation gives other keys. Any crate in a build can turn a feature on, so a test must pin this;
  - the library and the fallback crate `x-wing` 0.1.1 disagree on one input no vector covers, an
    all-zero X25519 share: the first refuses it, the second returns a secret. Which one the draft
    requires was not checked;
  - the builds for wasm32 and iOS compile and were never run. wasm32 needs a deliberate choice of
    random source;
  - `hpke-rs` is under MPL-2.0 (decision H1). 96 crates in the lock file, 37 in the dependency tree.
- D8: whether Kani completes at 32 bytes on the real framer. T08 settles it.
- D11: confirm by running `sq` built with each backend against an RFC 9980 vector. T06 settles it.
- D20: no host is confirmed on all three needs. Before a host is chosen: ask OVHcloud whether the chosen
  server model has a TPM 2.0 and what happens to it when a board is replaced; ask Exoscale whether boot
  is measured into the virtual TPM and whether a snapshot carries its state; and prove seal and unseal
  across a reboot on the machine itself. Any of these hosts costs money, so the choice is the CEO's.
