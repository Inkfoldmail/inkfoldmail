# ADR-000: The decisions that belong to the CEO

- Status: Mixed; each row says where it stands. The CEO decided some rows. The CTO decided others
  under the CEO's instruction of 2026-12-28, as the working basis, and the CEO reviews those after.
  Nothing here is accepted text until the CEO says so.
- Date: 2026-12-28
- Resolves: design artefact 1 of spec B11.3, which turns the list in spec B12 into a record.

This file lists every decision that belongs to the CEO, and where each one stands today. H1 to H14 come from section B12 of
`spec/SPEC.md`. H15 onward were created later by the CEO's architecture decision, the fact check or the decision records. Where
a decision is already made, this file says who made it and where it was recorded.

## How to read this file

**Sources, by short name.** *The directive* is `docs/company/directives/2026-12-28-architecture-decision.md`. *The log* is
`docs/company/decisions.md`. *Facts* D1 to D20, X1 and X2 are rows of `spec/facts.md`. *ADR-nnn* is a decision record in `adr/`;
all of them are proposals. *SCR* is a spec change request in `scr/`. AF-nn and R-nn are findings in
`spec/review/step-0-findings.md`.

**The † mark.** B12 puts † on defaults that the review or the assistant proposed and the human never confirmed. B12 does not say
that the unmarked defaults *were* confirmed, and the log has no entry for them. So this file treats an unmarked default as open
unless the directive or the log settles it.

**Recommendations** are marked *observed* (they rest on a cited fact row) or *judgment*, with a confidence.

**The gates** are the spec's human checkpoints (B11.2): G1 threat model and invariants; G2 cryptography; G3 each new dependency;
G4 the freeze of the contracts between components; G5 DNS, hosts, secrets, production and signing keys; G6 release and audit.
The CEO decided on 2026-12-28 that a gate does not hold up a merge: the CTO may merge on evidence, and the CEO reviews
afterwards (H31). Spending, accounts, anything public and the G5 items themselves stay with the CEO (`CLAUDE.md`).

**What the CTO decides.** On 2026-12-28, after this file was first written, the CEO asked the CTO to
take the best decision on every review finding and to start the build as soon as possible (the log).
Decisions that answer a review finding are therefore made by the CTO and listed here as **Decided by
the CTO**, from H32 onward, with H18. The CEO reviews them after the fact and may overturn any of
them. Two rows go beyond that instruction and await the CEO: H14, which answers no review finding,
and H41, which is an exception to the directive. Not covered by that instruction, and still the
CEO's: money, accounts, DNS and hosts, live signing keys, and the approval to carry primary mail.

**Words used throughout.** The *edge* is the rented server that speaks to the internet. The *vault* is the machine at home or in
an office that stores the mail. *V1* is the first version. The *pilot* is the first controlled install, planned for 2027-06-28.
*Primary mail* is the mail a household or office really depends on.

## Summary

| Id | Decision | Where it stands | What it waits for |
|---|---|---|---|
| H1 | Licence † | **Partly decided** 2026-12-28: MPL-2.0 is allowed for the `hpke-rs` library by name (the log). The licence of our own code is open | A yes or no on the licence of the project's own code |
| H2 | Storage | **Open: the CEO decides** | A confirmation, before the database layouts are frozen (G4) |
| H3 | OpenPGP library | **Decided by the CTO, 2026-12-28: rPGP (`pgp` 0.23.1 with `pqc`).** The test is done and passed (`spec/review/checks/rpgp/report.md`). For the CEO to see at G3: three pre-release crates in its tree, and the cross-check used `sqop`, not `sq` | The CEO's answer on the licence `bzip2-1.0.6`, by crate name (`libbz2-rs-sys`); card T06 |
| H4 | Encryption of message metadata | **Open: the CEO decides.** The test is done: the library matches the vectors as supplied from the current draft. The licence exception is given (H1) | A confirmation of the default, and a rerun of the test on x86-64 |
| H5 | Edge host, the kind of machine | **Changed by the CEO's architecture decision**: it must have a TPM | The choice of host, which is H15 |
| H6 | How devices reach the vault | **Open: the CEO decides** | A confirmation, and whether the pilot uses the private network only |
| H7 | Vault platform | **Open: the CEO decides** | The choice of the pilot's vault machine |
| H8 | Content encryption | **Open: the CEO decides** | A confirmation, before the cryptographic design is approved (G2) |
| H9 | Account ceiling † | **Open: the CEO decides** | A confirmation of the two numbers |
| H10 | Organisation recovery key † | **Decided** 2026-12-28: not in V1 (directive, R-36; the log) | Nothing |
| H11 | Relay sign-up | **Open: the CEO decides** | A confirmation, before the relay's protocol is frozen (G4) |
| H12 | Opening the repository | **Open: the CEO decides** | A confirmation; it is tied to paying for the audit (H20) |
| H13 | Name | **Decided** 2026-12-28: inkfoldmail (the log; spec M-18) | Two checks remain: domain and trademark |
| H14 | Edge and vault on one server | **Proposed by the CTO, working basis, awaits the CEO**: not in V1 | The CEO's yes or no |
| H15 | Which host runs the edge, and paying for it (new) | **Open: the CEO decides** | Answers from two hosts, a port 25 approval, and money |
| H16 | Whether the spec permits the pilot before the audit (new) | **Open: the CEO decides** | The wording in SCR-010 |
| H17 | The pilot's domain and its two accounts (new) | **Open: the CEO decides** | The CEO's choice |
| H18 | Passkey login and passkey unlock (new) | **Decided by the CTO** 2026-12-28: not in V1 | Nothing. The CEO reviews after the fact |
| H19 | The goal line in `CLAUDE.md` (new) | **Open: the CEO decides** | The CEO's yes or no; the CTO then writes it into the file |
| H20 | The audit and the cryptographer: who, when, at what cost (new) | **Open: the CEO decides** | Quotes, then money |
| H21 | The device that holds the owner key (new) | **Open: the CEO decides** | The CEO's choice of device; key type needs expert review |
| H22 | Accepting the 20 records and the ten SCRs (new) | **Open: the CEO decides.** Meanwhile the CTO uses them as the working basis for the build, except the three mechanisms that are being designed again | The three redesigns, then the text of the SCRs and the CTO's review at the protocol freeze |
| H23 | Carrying primary mail (new) | **Open: waits for tests** | The audit, retests and a proved recovery; the CEO holds approval |
| H24 to H31 | Eight further decisions (new) | **Decided** 2026-12-28 | Nothing. Listed near the end |
| H32 to H38, H40, H42 to H44 | Eleven decisions on review findings (new) | **Decided by the CTO** 2026-12-28. H40's first sentence was replaced on 2026-12-29 | Nothing. The CEO reviews after the fact. Listed near the end |
| H41 | No bounce for mail that waits on the edge when its TPM is lost (new) | **Proposed by the CTO, working basis, awaits the CEO's yes**: an exception to the directive | The CEO's yes or no. Listed near the end |
| H39 | Who holds the live key that signs releases (new) | **Open: the CEO decides** | The CEO's choice; the build uses disposable test keys meanwhile |

**What needs only a yes or a no now:** H1, H2, H6, H8, H9, H11, H12, H14, H19 and H41, and the
licence `bzip2-1.0.6` in H3. **What needs money:** H15 and H20, and perhaps H17 and H21. The
project's cap on paid services is 0 dollars a month (`CLAUDE.md`), so each of these needs the CEO
first.

## The fourteen decisions of B12

### H1. Licence †
- **Question.** Under which licences is the code published?
- **The spec's default and alternative.** Default: AGPL-3.0-or-later for the server programs, a licence that makes anyone who
  runs a changed version as a service share the changes. Apache-2.0 or MIT, which ask for very little, for the code that client
  apps include. Contributors sign off each change (a "DCO"). Alternatives: permissive licences everywhere, which allows closed
  hosted copies; or a second licence beside the first, which needs a signed agreement from every contributor (a "CLA"). Marked
  †.
- **Decided or changed since.** In part. On 2026-12-28 the CEO allowed MPL-2.0 for `hpke-rs`,
  `hpke-rs-crypto` and `hpke-rs-libcrux` only (the log). The licence of the project's own code is
  open.
- **Facts.** D16: comparable self-hosted servers use the AGPL (Bitwarden, Vaultwarden, Nextcloud, Immich). D9, D5 and D3: the
  mail parsing, sender-check, login and OpenPGP libraries are all under Apache-2.0 or MIT. D4 corrects the picture: `hpke-rs`,
  the first choice for H4, is under MPL-2.0, which is neither of the two licences named here for client code.
- **Recommendation.** Accept the default for the project's own code. *Observed* (D16), medium
  confidence. What would change it: legal advice that MPL-2.0 code cannot go into an App Store app.
  That is not settled in the files; a lawyer would settle it. Nor do the files say which licence
  covers the new command-line client (H26).
- **Gate.** G3 for the MPL-2.0 exception, which is given. The licence itself has no gate.

### H2. Storage
- **Question.** How does the vault store mail and its index?
- **The spec's default and alternative.** Default: one small SQLite database file per account, with message bodies as separate
  files. The database is not encrypted a second time, because message content is already encrypted and the host's disk
  encryption is meant to cover the rest. Alternatives: one database for everyone, or `redb`, another database library.
- **Decided or changed since.** Nothing. The spec treats one database per account as settled (design history, B0.8), and
  `CLAUDE.md` lists it as the stack, but the log has no dated decision by the CEO.
- **Facts.** D15: the mail server mox uses this same layout. D15 also corrects the spec: Dovecot and Cyrus do not.
- **Recommendation.** Confirm the default. *Observed* (D15), high confidence. One addition, *judgment*, medium confidence: the
  default leans on disk encryption, yet no other line of the spec requires it and the checks listed for `doctor`, the set-up
  checker (B5.12), do not include it. `doctor` should at least warn. What would change the recommendation: the load test at 250
  accounts failing its limits.
- **Gate.** G4, because the database layouts are frozen there.

### H3. OpenPGP library
- **Question.** Which library encrypts message content in the OpenPGP format?
- **The spec's default and alternative.** Default: rPGP at one fixed version, with its post-quantum option on, and Sequoia's
  `sq` tool as an independent check in the automated tests. "Post-quantum" means designed to resist a future quantum computer.
  Alternative: Sequoia itself, which is under the LGPL and heavier for browsers.
- **Decided or changed since.** Decided by the CTO on 2026-12-28: rPGP, `pgp` 0.23.1 with `pqc`. One
  point awaits the CEO: the licence `bzip2-1.0.6`, by crate name. The crate is `libbz2-rs-sys`,
  which rPGP pulls in.
- **Facts.** D3: the latest rPGP is 0.23.1, under MIT or Apache-2.0, and it implements what the
  design needs. The option is off by default, and versions 0.22.0 and 0.23.0 each broke
  compatibility. D11 corrects the spec: "`sq` 1.4 or later" is not enough. The default build of `sq`
  cannot do the job; it must be built with the OpenSSL or the pure-Rust backend. That was inferred
  from source. *Measured* on 2026-12-28, on aarch64 macOS only
  (`spec/review/checks/rpgp/report.md`): rPGP passes the RFC 9980 sample and every layer the design
  needs. `sq` did not build there, so the cross-check used Sequoia's `sqop`.
- **Reason.** Keep rPGP, fixed at 0.23.1. *Measured*, medium confidence. The cross-check with `sq`
  itself is still owed. Using Sequoia as the library would cost the independent check (*judgment*).
  What would change it: rPGP failing the test vectors in card T06, or the cryptographer's review
  (B6.9).
- **Gate.** G3 (a dependency) and G2 (cryptography).

### H4. Encryption of message metadata
- **Question.** Which method encrypts subject lines, senders and other metadata: a newer post-quantum one that is still a draft,
  or a classical one that is finished?
- **The spec's default and alternative.** Default: X-Wing, a draft method that combines a classical and a post-quantum key, with
  a plan to encrypt stored metadata again ("re-wrap") when the final standard appears. Alternative: the classical X25519 method
  until then.
- **Decided or changed since.** The method is still open. The CEO allowed the MPL-2.0 exception for
  the library on 2026-12-28 (H1), and card T04 is being built on the default.
- **Facts.** D4: `hpke-rs` does support X-Wing, from version 0.5.0 with the right identifier, but it
  follows draft 06. X-Wing itself is at draft 11. X1: the wider draft is at revision 05 and expires
  on 7 January 2027. The fallback library says it has never been audited (D4). *Measured* on
  2026-12-28 (`spec/review/checks/hpke-xwing/report.md`): the newest `hpke-rs` (0.8.3) matches the
  vectors as supplied from the current draft, as sender and as receiver. Run on aarch64 macOS only;
  the rerun on x86-64 is owed. One deprecated feature of the library must stay off, and the library
  and the fallback disagree on one malformed input that no test vector covers (`spec/facts.md`,
  "Still open").
- **Recommendation.** Keep X-Wing, and name the exact draft in `spec/crypto.md`. *Observed* (D4, X1), medium confidence. One
  condition: finding R-21 shows that re-wrapping breaks the edge's signature on the message, so the re-wrap plan does not work
  as written and must be fixed first. What would change it: the x86-64 rerun showing a mismatch, or the cryptographer
  advising against a draft.
- **Gate.** G2 and G3. Moving to the alternative would also need an SCR, since B6.6 is settled design (B0.9).

### H5. Edge host, the kind of machine
- **Question.** What kind of rented server may run the edge?
- **The spec's default and alternative.** Default: an ordinary rented server that allows port 25 (the port mail servers use
  between themselves) and reverse DNS (the record that ties an address back to a name), or one with SEV-SNP if it allows port
  25. SEV-SNP encrypts a virtual machine's memory against its host. Alternative: SEV-SNP at a large cloud.
- **Decided or changed since.** Changed by the directive (AF-06, R-14). The edge must have a TPM, a chip that releases keys only
  when the machine has started with approved software, or a virtual TPM that qualifies. An ordinary server without one is no
  longer allowed. ADR-015 proposes what "qualifies" means and leaves SEV-SNP for later, as spec B8 does.
- **Facts.** D20: Hetzner Cloud and netcup state that they have no virtual TPM. D18: port 25 rules differ by provider. D7: one
  vendor offers SEV-SNP with port 25 open from 12.50 EUR a month (its own claim, not tested), but the long report behind D20
  found none with both a documented virtual TPM and usable port 25, so the spec's preferred option does not meet the new rule.
  Correction 10 in `spec/facts.md` names hosts for the set-up tool to suggest. It looks at port 25 only, so it needs a TPM check
  too.
- **Recommendation.** None on the kind of machine: that part is decided. The choice of host is H15.
- **Gate.** G5.

### H6. How devices reach the vault
- **Question.** Do phones and computers reach the vault over a private network or over the open internet?
- **The spec's default and alternative.** Default: a private network between the members' own devices (a "tailnet"), so that
  there is no public login page. Public access is a setting the owner may turn on. The alternative B12 weighs is a public web
  client, which would expose a web service to anyone before they have logged in.
- **Decided or changed since.** Nothing. The directive does not mention access, and ADR-020 does not list public access among
  the deferred features. ADR-009 proposes how a new device joins in each mode with nothing but the first encrypted handshake
  exposed in public mode.
- **Facts.** No row of `spec/facts.md` covers this. The files do not name the private-network product or its cost; a choice by
  the CTO would settle that.
- **Recommendation.** Confirm the default, and run the pilot on the private network only. *Judgment*, high confidence: it leaves
  less exposed, and the directive says to cut optional features first. What would change it: a pilot member who cannot join the
  private network.
- **Gate.** G1, because public access adds an adversary to the threat model (A11).

### H7. Vault platform
- **Question.** What does the vault run on?
- **The spec's default and alternative.** Default: a container (a packaged program) on a platform from the test list in B5.12:
  Synology, TrueNAS, Unraid, QNAP, Debian or Ubuntu. B12 gives no alternative.
- **Decided or changed since.** Nothing on the platform. The directive requires the five demonstrations "on the selected
  hardware", so one machine must be chosen for the pilot. No file names it.
- **Facts.** No row of `spec/facts.md` covers this.
- **Recommendation.** Confirm the list. For the pilot, use a machine that runs Debian or Ubuntu, one the CEO already owns if
  possible. *Judgment*, medium confidence: automated tests cover only those two, while a person tests the others once per minor
  release (B5.12). What would change it: the CEO only having one of the other platforms.
- **Check first.** B5.7 has a login secret on the vault unlocked "by the owner key or a TPM". ADR-014 keeps the owner key off
  the vault. So a vault that restarts with nobody present may need a TPM too. This is not settled in the files; SCR-007 should
  settle it before a machine is chosen.
- **Gate.** G5.

### H8. Content encryption
- **Question.** Is each message encrypted only to a post-quantum key, or also to a classical one for older software?
- **The spec's default and alternative.** Default: the post-quantum key only. That key already combines a post-quantum and a
  classical method (B5.2). Alternative: also a classical X25519 key. Without it, people who use GnuPG on exported mail need
  version 2.5.23 or later with a special option.
- **Decided or changed since.** Nothing.
- **Facts.** D3 and D11: rPGP can write this format, and `sq` can read it when built the right way. The GnuPG version comes from
  the spec (B6.8, Appendix G). `spec/facts.md` has no row for it, so it was not checked again.
- **Recommendation.** Confirm the default. Keep the per-account compatibility setting that B5.2 already has, switched off.
  *Judgment*, medium confidence: a second, classical-only key means a message is only as strong as that key. What would change
  it: a member who must open exported mail in older software.
- **Gate.** G2.

### H9. Account ceiling †
- **Question.** How many accounts is one install designed for, and how many is it tested to?
- **The spec's default and alternative.** Default: tested to 250, designed around 50. Alternative: 500, which needs a new load
  test and doubles the resource budgets. Marked †.
- **Decided or changed since.** Nothing dated. `CLAUDE.md` describes the product as "tested to 250 accounts", but the log has no
  decision on it. The directive's prototype and pilot have two accounts.
- **Facts.** No row of `spec/facts.md` covers this. ADR-008 estimates that 14 days of mail at 250 accounts needs about 171 GiB
  on the edge, and proposes a limit of 250 GiB. Its message size is a planning figure, not a measurement.
- **Recommendation.** Confirm 250 and 50, and do not raise them. *Judgment*, medium confidence. What would change it: the M5
  load test, or the storage cost at the ceiling.
- **Also not settled in the files:** the "published load" at which the directive's first demonstration must run. The only
  published load is the 250-account ceiling (B0.3). The CTO should publish a figure for the two-account pilot.
- **Gate.** None directly.

### H10. Organisation recovery key †
- **Question.** Can an organisation hold a key that opens a member's mailbox if the member loses access?
- **The spec's default and alternative.** Default: off, with two settings an owner could turn on, `optin` and `required`, always
  shown to members. Alternative: `required` from the start, which weakens the promise that owners cannot read members' mail.
  Marked †.
- **Decided or changed since.** Decided on 2026-12-28 (directive, R-36; the log). This replaces the default: V1 has no such key
  in any setting. No administrator holds a copy of a member's recovery key. An administrator may suspend an account, and may not
  read its mail, add devices to it or send as its owner. ADR-017 proposes the text. The log records the architect's dissent:
  keep it, off by default and only with each member's consent.
- **Facts.** D13 describes recovery at Tuta, 1Password and Matrix.
- **Recommendation.** Decided. The cost, to be told to members in plain words: losing every device and the recovery secret can
  mean losing the mailbox for good. Spec text that still describes the key (FR-19, INV-12, B5.10, card T36) changes only through
  SCRs.
- **Gate.** G1 and G2, because an invariant and the key design change.

### H11. Relay sign-up
- **Question.** What must an install provide to use the project's push relay, the small server that passes "new message" signals
  on to Apple?
- **The spec's default and alternative.** Default: a small computing puzzle ("proof of work") and no email address. Alternative:
  an email address, which makes abuse easier to handle but links the install to an identity.
- **Decided or changed since.** Nothing on sign-up. The directive deferred push previews, so in V1 a push carries no content
  (ADR-020). The relay itself stays in the design.
- **Facts.** D14: ntfy, Bitwarden and Nextcloud also send iPhone notifications through a relay run by the app's publisher. No
  row covers how installs sign up. Finding R-31 adds a gap: the puzzle protects the sign-up of an install but not of each
  device, so the relay's table can grow without limit.
- **Recommendation.** Confirm the default, and have `spec/relay.md` tie each device to an install, with an expiry, as R-31 asks.
  *Judgment*, medium confidence. The pilot uses a command-line client, so it should not need the relay, its server or the Apple
  developer fee. What would change it: abuse that the puzzle does not stop.
- **Gate.** G4 for the relay's protocol. G5 for its Apple key.

### H12. Opening the repository
- **Question.** When does the code become public?
- **The spec's default and alternative.** Default: when the external audit report and its fixes are published. Alternative:
  earlier, which brings more outside review but shows cryptography that nobody has audited.
- **Decided or changed since.** Nothing. Making anything public stays the CEO's decision (`CLAUDE.md`).
- **Facts.** D17: publishing the source also affects which United States export rules apply. An export lawyer should confirm
  before release.
- **Recommendation.** Confirm the default. *Judgment*, medium confidence. Note the link to H20: if the audit is never paid for,
  this default means the code never opens. What would change it: the audit being put off for long.
- **Gate.** G6.

### H13. Name
- **Question.** What is the product called?
- **The spec's default and alternative.** B12 records it as decided: inkfoldmail. It leaves two checks to do: whether the domain
  is available, and whether the name is free as a trademark.
- **Decided or changed since.** Decided on 2026-12-28 (the log; spec B0.7 and M-18). The product and every identifier were
  renamed from infoldmail.
- **Facts.** D19: all 29 package names were unclaimed on crates.io, the public library of Rust code. Unclaimed is not reserved.
- **Recommendation.** Decided. The two checks are still open, and no file records a result for either. Do them before anything
  public carries the name. Buying a domain is spending, and publishing a package to hold a name is a public act, so both are the
  CEO's.
- **Gate.** G5 for the domain.

### H14. Edge and vault on one server
- **Question.** Does the product support running both halves on one rented server?
- **The spec's default and alternative.** Default: supported, with a warning. Alternative: leave it out, which loses small
  organisations that have no machine of their own.
- **Decided or changed since.** Proposed by the CTO, working basis, awaits the CEO (2026-12-28):
  this shape is not in V1. No review finding is behind it, so the CEO's instruction that the CTO
  decide review findings does not cover it. The directive says to keep the edge and vault split and
  to support "one restart-capable deployment in V1"; it does not name this shape. ADR-012 and
  ADR-020 mark it as deferred.
- **Facts.** D20: every virtual TPM is held by the hosting provider. On one server the provider becomes a party to the vault's
  data as well as the edge's (ADR-012).
- **Reason.** Out of V1, with ADR-012 kept as the later design. *Judgment*, high confidence: one break-in would expose both
  halves, and it is a second shape to build and test before the pilot. What would change it: evidence that the first real users
  have no machine for a vault. It can be added later without changing a format.
- **Gate.** G1, because it decides how the invariants are read.

## Decisions added since the spec was written

### H15. Which host runs the edge, and paying for it (new, not in B12)
- **Question.** Which company's server runs the pilot's edge, and does the CEO approve its cost?
- **Why it exists.** The directive requires a TPM (H25). The cap on paid services is 0 dollars a month, and `CLAUDE.md` makes
  the edge server a CEO decision. On the evidence so far the two rules cannot both hold: D20 found no free host that qualifies.
  Until one of them moves, the pilot has no edge.
- **Facts.** All from D20, which rests on documentation only; nothing was run on a real machine.

  | Host | Port 25 | TPM | Price a month, before tax |
  |---|---|---|---|
  | AWS EC2 | Blocked until a request is approved; it can be refused | Virtual, the best documented | About 41 USD with 4 GB of memory and 80 GB of disk |
  | Exoscale | On request | Virtual; measured start-up and snapshot behaviour not documented | About 42 EUR at that size, about 12 EUR at the smallest |
  | OVHcloud dedicated | Open by default | Physical; reported in a forum post only | From about 65 EUR |
  | Oracle, paid | On request | Virtual, qualifies on paper | Not read |

- **Recommendation.** Take AWS EC2 as the first candidate: it is the only priced host found whose documents cover what ADR-015
  asks of a virtual TPM. *Observed* (D20), medium confidence. In this order: (1) ask OVHcloud and Exoscale the questions listed
  at the end of `spec/facts.md`; (2) the CEO decides on a monthly amount and opens the account; (3) request port 25; (4) prove
  on the machine that keys survive a restart, before relying on it. What would change it: AWS refusing port 25, or OVHcloud
  confirming the TPM in writing.
- **Not settled in the files:** how large the pilot's edge must be. The prices above use the researcher's size, not a figure
  from the spec, and a two-account pilot may need less. A measurement would settle it.
- **Gate.** G5.

### H16. Whether the spec permits the pilot before the audit (new, not in B12)
- **Question.** May the pilot carry mail before the external audit and the cryptographer's review?
- **Why it exists.** The directive asks for confirmation that the spec permits it, and says the pilot otherwise stays in the
  lab. The spec requires the audit and the human cryptographer's review "before production use" (Summary, B6.9). It never
  mentions a pilot and never defines "production". The audit falls in weeks 27 to 34, after the pilot date (AF-07).
- **Facts.** No row of `spec/facts.md` covers this.
- **Recommendation.** Permit it by an explicit change (SCR-010): define production use as carrying primary or sensitive mail,
  and allow the pilot only under the directive's conditions (H17), with the five demonstrations passed. *Judgment*, medium
  confidence. What would change it: a critical or high finding still open when the pilot is due.
- **Gate.** G6, and G5 for the pilot itself.

### H17. The pilot's domain and its two accounts (new, not in B12)
- **Question.** Which domain does the pilot use, and who holds the two accounts?
- **Why it exists.** The directive requires a separate domain, two controlled accounts and non-sensitive messages, with primary
  family mail left where it is. No file names the domain or the account holders.
- **Facts.** No row covers this. B5.12 lists the DNS records the domain needs.
- **Recommendation.** Use a domain that carries no other mail, not a part of the primary domain. An unused one the CEO already
  owns, if there is one, avoids new spending. Both account holders should know that the demonstrations will revoke devices, fill
  a mailbox and restore an old backup. *Judgment*, high confidence. What would change it: no spare domain, in which case buying
  one is a spending decision.
- **Gate.** G5.

### H18. Passkey login and passkey unlock (new, not in B12)
- **Question.** In V1, can a passkey (a login key kept by a phone or computer) also unlock a member's stored mail?
- **Why it exists.** The spec includes it as a first-release feature (FR-6, B8). The directive says unlocking takes "an existing
  trusted device or the member's independently held recovery secret", and does not mention passkeys. The architect reads that as
  leaving them out (ADR-017). Decided by the CTO on 2026-12-28, under the CEO's instruction that the CTO decide review findings:
  passkey unlock and passkey login are both out of V1. The CEO reviews after the fact.
- **Facts.** D6: support is uneven across platforms. Developer reports, seen only as search excerpts, describe the same passkey
  giving different results on different devices. The iOS version the spec names could not be confirmed.
- **Reason.** Out of V1. ADR-017 keeps room to add it later. *Observed* (D6), medium confidence. What would change it: proof
  that results are stable across devices, or pilot members losing access often.
- **Gate.** G2.

### H19. The goal line in `CLAUDE.md` (new, not in B12)
- **Question.** Should the project's stated goal be changed to match the directive?
- **Why it exists.** `CLAUDE.md` says the goal is one real install "sending and receiving real mail
  by 2027-06-28". The directive calls that date a controlled pilot on a separate domain, and says
  the date moves if safety tests still fail. Every leader ranks work by the goal line. Only the CEO
  decides what that file says; the CTO writes the CEO's logged decisions into it.
- **Facts.** None needed: the two texts can be compared directly.
- **Recommendation.** Change it, for example to: "one controlled pilot install, on a separate domain with two controlled
  accounts and non-sensitive mail, by 2027-06-28; the date moves if the five demonstrations fail; primary mail is a later
  decision". *Judgment*, high confidence. What would change it: the CEO wanting to keep the wider goal as well.
- **Gate.** None.

### H20. The audit and the cryptographer: who, when, at what cost (new, not in B12)
- **Question.** Who does the external audit and the cryptographic review, when, and does the CEO approve the cost?
- **Why it exists.** The directive makes both a condition for primary mail. `CLAUDE.md` names the audit as a paid item that
  needs the CEO first. The spec gives the audit's length, 15 to 20 days (B10.6), and no price. No file names a reviewer.
- **Facts.** D12 describes two audits of another mail server, one of them 4 days long. It gives no price.
- **Recommendation.** Ask for quotes early, and have the cryptographer read the design before the contracts are frozen, not only
  before primary mail. *Judgment*, medium confidence: many records already ask for this review, and a change after the freeze
  costs more. What would change it: quotes the CEO will not fund. Primary mail then stays on hold.
- **Also not settled in the files:** whether the "independent second review" the directive wants before the freeze is done by a
  person or by an agent. The CTO should propose, and the CEO confirm.
- **Gate.** G2 for the review, G6 for the audit.

### H21. The device that holds the owner key (new, not in B12)
- **Question.** On which device is the owner key made and kept, and where is its offline recovery sheet stored?
- **Why it exists.** The owner key approves new accounts and changes of address (ADR-013). The directive requires a dedicated
  device that the owner controls and a separate offline recovery procedure. ADR-014 proposes a hardware security key, or a spare
  phone or computer not used for daily mail. No file says which one the CEO will use.
- **Facts.** No row covers this. ADR-014 notes that Apple's secure chip cannot hold the proposed type of key, and leaves the key
  type to the cryptographer and to test card T41.
- **Recommendation.** A spare computer for the pilot, with the recovery sheet kept somewhere else. The key file is kept under
  a passphrase that the owner's tool asks for at every signing, so that a stolen computer is not an unlocked key (ruling X-28
  point 8 in `spec/review/second-review/resolutions.md`). A hardware security key with a PIN does the same, and has to be
  bought. *Judgment*, low confidence:
  the first client is a command-line one, and it needs no purchase if a spare exists. What would change it: the review of the
  key type, or proof that a hardware key works with the owner's tool. Use only disposable keys until then.
- **Gate.** G5.

### H22. Accepting the 20 records and the ten change requests (new, not in B12)
- **Question.** Does the CEO accept the text that turns the directive into design?
- **Why it exists.** The directive selects a direction and says it does not accept record text it
  has not seen. All 20 records are Proposed; four of them (004, 005, 010, 012) are marked deferred
  from V1. Parts of the spec that are settled, and the invariants, change only through an SCR that
  the CEO accepts (`scr/README.md`). That index lists ten. None is written: they wait for the three
  redesigns named in `spec/review/second-review/resolutions.md`. The review of the fixes reopened
  eight findings, and three mechanisms are being designed again: the edge rebuild, how owner-signed
  material reaches the edge and comes into force, and the restricted vault.
- **Facts.** ADR-005 rests on X2 and ADR-015 on D20. Both rows must be checked again before those records are frozen.
- **Recommendation.** Accept them together, after the independent second review and before the
  freeze, as the directive asks. *Judgment*, high confidence: several were found unsound when first
  reviewed, and the review of the fixes found some still unsound. The directive speaks of 14
  records; there are now 20, and the review should cover all of them. What would change it: a record
  that blocks design work and has to be settled sooner.
- **Gate.** G1, G2 and G4.

### H23. Carrying primary mail (new, not in B12)
- **Question.** When may the product carry a household's or an office's real mail?
- **Why it exists.** The directive holds production approval and asks for an explicit production decision later. It names the
  CTO and the owner as responsible.
- **Facts.** None yet.
- **What it waits for** (directive): the audit and the cryptographic review; blockers fixed and tested again; recovery proved
  after losing the edge's storage. That last one needs a second, independent store for accepted mail, which the pilot does not
  have (ADR-019). It roughly doubles storage (ADR-008), and its cost is not settled in the files.
- **Recommendation.** Keep it on hold, and do not set a date before the pilot's results. *Judgment*, high confidence. What would
  change it: all of the evidence above.
- **Gate.** G5 and G6.

### Already decided (new, not in B12)

All were decided by the CEO on 2026-12-28 and are recorded in the log. H24 to H30 are also in the directive. The decision
stands; the text of the records that write it down is still proposed (H22).

| Id | What was decided | Finding | Proposed text |
|---|---|---|---|
| H24 | The edge keeps receiving for 14 days while the vault is away, on a signed, receive-only routing list refreshed daily and valid for 16 days | AF-01, R-08 | ADR-016 |
| H25 | The edge's keys are locked to a TPM. The edge restarts without the vault. No plain-key fallback. Dissent logged; D20's evidence came after the decision | AF-06, R-14 | ADR-015 |
| H26 | 2027-06-28 is a controlled pilot, not production. A command-line client is built in milestone M2 | AF-07 | ADR-020 |
| H27 | A clean-room process for reading reports about Stalwart, another mail server, so that none of its code is copied | AF-26 | `docs/company/clean-room-log.md` |
| H28 | The owner key stays under the owner's control, on a dedicated device, with separate offline recovery. A new owner gains no access to members' mail | R-04, R-05 | ADR-014, ADR-001 |
| H29 | A password logs in and does nothing more. Unlocking old mail or adding a device takes a trusted device or the member's recovery secret. Dissent logged | R-06 | ADR-017, ADR-009 |
| H30 | Rules for identity, outages, delivery, durability and scope. Password-protected outside mail, push previews, remote images and content-based spam feedback to the edge are deferred | Several | ADR-016, 018, 019, 020 |
| H31 | Gates G1 to G6 do not hold up a merge. The CTO may merge on evidence, and the CEO reviews afterwards. Dissent logged | None | `CLAUDE.md` |

The log also holds working rules for the project: money, models, effort and folder layout. They are not repeated here.

### Decided by the CTO on review findings (new, not in B12)

The second review of the records (`spec/review/second-review/`) found 91 problems, and applying the
fixes turned up 60 more. Most have one right answer and were fixed. The twelve below change what the
product promises, so they are listed for the CEO. Each was decided by the CTO on 2026-12-28 under
the CEO's instruction, and each can be overturned. H41 is the exception: it departs from the
directive, which that instruction does not cover, so it is the working basis and awaits the CEO's
yes. "Door" says how cheaply: a two-way door can be reversed later without changing a format that
others depend on.

| Id | What was decided | Finding | Rejected | Door | Text |
|---|---|---|---|---|---|
| H32 | An address moved to another account is receive-only there. It may send again only if the address's `send_holder` also signs: the first account the address was given to, unless a release has passed the say on. Only an owner key may move an address; a delegated administrator cannot | RC-01, SG-01, RT-01 (critical) | Letting an owner key allow sending from a moved address. In a two-account pilot the administrator is the owner, so the administrator could then send as the other member | Two-way | ADR-013, ADR-018 |
| H33 | Suspending an account blocks its sessions and its sending. Mail for it keeps arriving and is stored, sealed to the member's keys | RC-14 | Refusing its mail. A suspension can be undone; bounced mail cannot | Two-way | ADR-017 |
| H34 | V1 cannot replace a member's recovery words once they are lost. A member in that position moves to a new account, and the onboarding text says so | RC-05, SG-06 | A replacement signed by a device, which a stolen device could use to take the account | Two-way | ADR-017, ADR-001 |
| H35 | With a single owner, a stolen and unlocked owner device cannot be removed by the paper sheet. The remedy is to found the install again. The same holds for a stolen sheet: the owner key and the sheet can each cancel the other's change, so neither can remove the other | RC-04, SG-03, FX-13 | Letting the sheet win, which makes a stolen sheet the stronger threat, since paper has no lock | Two-way | ADR-014 |
| H36 | A forgotten password is replaced only with the member's recovery words. An administrator cannot reset it | RC-12 | Reset by a trusted device alone, or by an administrator | Two-way | ADR-017 |
| H37 | "Primary mail" durability is a setting. With it on, the edge accepts a message only after a second, separate store confirms it holds a copy. The pilot runs with it off. The second store is designed and built before primary mail | ST-12, RS-09 | Leaving the rule as two sentences that cannot be built or tested | Two-way | ADR-019, ADR-020 |
| H38 | Mail that the vault confirmed after its last backup is lost if the vault is restored from that backup. This is accepted for the pilot and stated; the restore lists what is missing. A rule that closes it is designed before primary mail | ST-13, RS-07 | Holding every message on the edge until a backup covers it, now | Two-way | ADR-019, ADR-007 |
| H40 | The web client is not in V1. The pilot uses the command-line client. **First sentence replaced** on 2026-12-29 by the CEO's words: "UI is for a browser and a native app for mac/windows/ios/android"; the second stands. Whether V1 has a browser client was not said. The same day the CEO's words were "no user needs to login using web app everytime the way we do for gmail or other email providers" and, asked whether to stay signed in like Gmail or to log in each time, "stay signed in like gmail". The CTO reads them as a page and not an extension, in a browser that stays signed in. How it works is SCR-066 and SCR-082 (both accepted by the CTO on 2026-12-29; nothing is built) | RC-19 | A web page served by the vault or the edge, which could take a member's key. That stays true of the page that the vault is now to serve: SCR-082 has the changed words of INV-3 and INV-12. The edge serves none | Two-way | ADR-017, ADR-020, SCR-066, SCR-082 |
| H41 | If the edge's TPM is lost, a message still waiting on the edge can no longer be bounced to its sender if delivery later fails for good. Accepted for the pilot as a stated exception to the CEO's rule on return-path data. **Awaits the CEO's yes** | RS-09 | Changing the sealing format now so that the vault holds the return path | Two-way | ADR-015, ADR-019 |
| H42 | An address whose `send_holder` (the first account it was given to, unless a release has passed the say on) can no longer sign (every device and the recovery words lost, or a member who has left and will not sign) can be given to another account to receive mail, and can never send again in V1. The onboarding text and the operator guide say so | FX-03, which follows from H32 | A release that takes effect after a delay unless the earlier holder objects. It covers the member who lost everything, but lets an owner key send as a member who is away for that long | Two-way | ADR-013, ADR-017 |
| H43 | Revoking a device as stolen asks for the recovery words and resets the account's keys in the same step. Without the words, the revocation depends on the vault being honest, and the member is told that the sure remedy is a new account | FX-34 | A signing key for each device, certified by a key no device holds. It would cut off one device without the words, but changes the identity design while it is being frozen | Two-way | ADR-003, ADR-018 |
| H44 | In a domain that has, or ever had, a catch-all, a member cannot make an alias alone: each needs an owner key. Hide-my-email aliases (FR-8) therefore work without the owner only in domains with no catch-all | FX-51 | Letting members claim under a catch-all, which lets a member take any address whose mail the catch-all's account was receiving; or a reserved prefix for member aliases, which adds a rule to the routing format while it is being frozen | Two-way | ADR-013 |

### H39. Who holds the live key that signs releases (new, not in B12)
- **Question.** Who holds the long-lived key that signs each edge image's start-up measurements, and where is it kept?
- **Why it exists.** ADR-015 locks the edge's keys to the edge's approved start-up state. "Approved" means signed by a release
  key. The second review found that no record says who holds that key (SG-14). It is a live signing key, so it falls under gate
  G5 and stays with the CEO.
- **Facts.** The spec's release process signs without a long-lived key (B10.5), so this key is new.
- **Recommendation.** One key, kept on the same kind of dedicated device as the owner key (H21), with a written procedure for
  replacing it. *Judgment*, medium confidence. Until it exists, the build and every test use disposable keys.
- **Gate.** G5.

## The risks of B12

| # | The risk, and the spec's answer | Does the directive or a record change it? |
|---|---|---|
| 1 | Hidden errors in cryptography written by AI. Answer: gate G2 and the audit | Yes. The directive adds an independent second review before the freeze. Against that, G2 no longer holds a merge (H31), and the new records add cryptography to review |
| 2 | Key bundles and first-contact trust are a new critical path. Answer: a dedicated review | Yes. ADR-001, 013 and 014 move the root of trust from the vault to the owner key. The invite link must still reach the right person |
| 3 | The X-Wing draft changes. Answer: fixed test vectors and replaceable methods | Not by the directive. X1 shows the drafts have moved on, and R-21 shows the re-wrap plan needs a fix (H4) |
| 4 | The relay is a single point of failure and a legal target. Answer: fallbacks and self-hosting | In part. A V1 push has no content, so less passes through it. It is still a single point of failure |
| 5 | Mail from new installs is not trusted by others. Answer: `doctor`, sending caps, test runs with large providers | Yes. Caps move to the edge (ADR-018). The TPM rule narrows the choice of hosts with port 25 (D20) |
| 6 | Operators who are not experts. Answer: `doctor` blocks unsafe starts; snapshots | Yes, both ways. ADR-015 has set-up refuse a host with no TPM. The owner's device, the recovery sheets and edge re-keying add steps to get right |
| 7 | rPGP differs from the standard. Answer: check against `sq` | Not by the directive. D11 shows the check works only with the right build of `sq` (H3) |
| 8 | Too much depends on one person. Answer: runbooks and a shared root key for updates | In part. ADR-014 adds offline recovery for the owner key, and one more secret that must not be lost |
| 9 | Schedule, review load and agent cost. Answer: at most 6 agents and budget caps | Yes. The directive cuts optional features first, then moves the date. The new records also add work that has not been costed (AF-07) |

## When to revisit this file

When the CEO answers any open row or overturns a CTO decision; when card T04 or T06 reports; when a host answers the questions
behind H15; when the CTO's review at the protocol freeze is done.
