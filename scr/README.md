# Spec change requests

`spec/SPEC.md` is the contract. Some of it may be changed only through a spec change request (SCR):

- the parts that "stand as written" (B0.9): the SMTP rules, the sealing format, the spool and EVP, the
  outbound TLS table, the commit ordering, the JSON and error model, and the cryptographic design;
- the invariants INV-1 to INV-16 (B1.2), which are absolute;
- the design history (B0.8);
- anything under `spec/wire`, `spec/*.sql`, `spec/jmap` or `vectors/` once the contracts are frozen
  (B11.4).

An SCR is a proposal. **It changes nothing until it is accepted.** Since 2026-12-28 the CTO accepts
SCRs under the CEO's delegation (`CLAUDE.md`, the SCR rule; the decisions log); this replaces "the CEO
accepts" and "needs the CEO's yes through an SCR" wherever an older SCR or ADR says so. Money, accounts,
anything public, the G5 items, new licences and approval to carry real mail stay the CEO's. Still, a change to cryptography or
to a wire format also needs the human review of B6.9. Nobody edits `spec/SPEC.md` to apply one: the CEO
owns `spec/`. An agent that finds the spec ambiguous or wrong while building stops, writes an SCR and
says what is blocked.

## The first ten

The step-0 review and the CEO's architecture decision of 2026-12-28 change many parts of the spec at
once. They are grouped by spec section, so that each section has one request and one author, and no two
requests rewrite the same paragraph.

Only a first part of 003, of 004, of 005, of 006 and of 007 is written. The other five are not, so their links lead nowhere for now. They wait for the three
redesigns named in `spec/review/second-review/resolutions.md`: the edge rebuild, how owner-signed
material reaches the edge and comes into force, and the restricted vault.

| SCR | Spec sections | What it carries | Status |
|---|---|---|---|
| [001](001-requirements-and-invariants.md) | B0.6, B1.1, B1.2, B1.3 | FR-3, FR-5, FR-6, FR-7, FR-9, FR-19; INV-1, 3, 4, 10, 11, 12, 14, 16; the memory and size budgets; what `doctor` must prove | Not written |
| [002](002-threat-model-and-architecture.md) | B0.4, B2, B3 | Adversaries and residual risks restated; the processes, their keys and what each may hold; the routing snapshot in the architecture; TPM-sealed edge keys | Not written |
| [003](003-domains-and-addresses.md) | B5.1; part a: B5.5, B5.9, B5.10, B2.3, B4; part b: B5.4, B5.3, B5.1, B2.3, B3.1 | Part a: how a domain and an address are made. Part b: who may send from which address. Later parts: recipient rules from grants; `451` and `552` cases; IPv6 units; streaming receive; receiving while the vault is away | Part a written (domains, primary addresses, the login is the full address) and accepted by the CTO under the CEO's delegation on 2026-12-30, for disposable test keys and test installs only; not reviewed by a cryptographer. Its sentence for INV-11 is open with the CEO. Part b written (who may send from which address: the envelope sender and `From` against the Directory, at the edge) and **proposed**, 2026-12-30: nothing in it is in force, and two questions in it are the CEO's. The later parts are outlined in its appendix and not written |
| [004](004-sealing-spool-and-evp.md) | B5.2, B5.3; part a also B5.1; part b: B3.1, B5.1, B5.9 | Where authentication results sit; delivery ids; chunked delivery; one commit per message; new frames (pins, receipts, grants, snapshot; `Submit` is in 005); the protected return path | Part a written (the plaintext of the envelope) and accepted by the CTO under the CEO's delegation on 2026-12-30, for building with disposable test keys only; not reviewed by a cryptographer. It adds no frame; it also says where authentication results sit and how a delivery id is made. Its Appendix A says what later requests have taken out of 004 and what is left. Part b written (an account's KeyBundle and its pin at the edge) and accepted by the CTO under the CEO's delegation on 2026-12-30, for test installs and disposable test keys only; not reviewed by a cryptographer. K-O2 was ruled on 2027-01-01 under the CEO's delegation. SCR-195 is accepted, and WB-09 blocks use with real mail |
| [005](005-outbound.md) | B5.4 | Device-signed submissions; the edge's checks before the domain signature; limits on the edge; replay and progress that survive a restart | Part 1 written (the queue, the hand-over to the edge, an unknown outcome) and accepted by the CTO under the CEO's delegation on 2026-12-29; not reviewed by a cryptographer. The signature of a device and the edge's checks are not in it |
| [006](006-storage-and-jmap.md) | B5.5, B5.6 | Message origin; shredding; restore and the restricted state; a member's view of their own routes | Part on shredding accepted by the CTO under the CEO's delegation, 2026-12-31, with twelve amendments; not reviewed by a human cryptographer; the other parts not written |
| [007](007-auth-keys-and-crypto.md) | B5.7, B6 | Login separate from decryption; the recovery secret; labels and length prefixes; key replacement after a theft; the TPM seal; removal of organisation recovery | Part 1 written (the ARK and what it wraps) and accepted by the CTO under the CEO's delegation on 2026-12-28, for building with test keys only; not reviewed by a cryptographer |
| [008](008-push-and-feature-table.md) | B5.8, B8 | Push without content; the V1 feature table and what is deferred | Not written |
| [009](009-admin-owner-enrolment-tooling.md) | B5.9 to B5.13 | Administrator powers; the owner key and roster; enrolment, device links and recovery; `init` and `doctor` | Not written |
| [010](010-facts-plan-and-housekeeping.md) | B0.8, B9, B10, B11, B12, appendices | The corrections of `spec/facts.md`; the clean-room process; the pilot before the audit; the command-line client in M2; the five demonstrations as tests | Not written |

The later requests have no list here; their files are in this folder. Two of them take points out of 004. Both are accepted by the CTO under the CEO's delegation on 2026-12-29, for building with test keys only, not reviewed by a cryptographer:

| Request | Sections | What | Status |
|---|---|---|---|
| [088](088-directory-bytes.md) | B5.1, B5.3, B2.3, B3.1, B6.2 | The bytes of the Directory, the lookup of an address, versions, the file on the edge; no catch-all and no sender filter (O-27) | Accepted, 2026-12-29 |
| [089](089-edge-seal-bytes.md) | B5.2, B4, B6.2, B5.5, B5.1 | The bytes under the edge seal, who checks it, and the crate `inkfold-signed` (O-13) | Accepted, 2026-12-29 |
| [094](094-t03d-moved-tests.md) | none | The 44 tests that move from `inkfold-crypto` to `inkfold-signed` with card T03d, named for the gate `test-deletion` | Accepted, 2026-12-29 |

Both examples come from [088-directory-bytes.py](088-directory-bytes.py).

[SCR-049](049-keybundle-format.md) (B5.1, B6.2, B6.10: the bytes of a KeyBundle and its signature) is accepted by the CTO under the CEO's delegation on 2026-12-29, for building with test keys only, and takes one point of O-15 and the KeyBundle's part of B5.3 out of 004; not reviewed by a cryptographer. [SCR-076](076-relay-protocol.md) (B5.8 and rows of B2: the relay's protocol, taken out of 008) and [SCR-077](077-push-in-the-vault.md) (B5.5, B5.8: what wakes a device) are accepted in the same way on 2026-12-29, for building with test keys only and not reviewed by a cryptographer: the first but for its `fcm` row, the second with its decision 3(a) by the CEO's answer of 2026-12-29. [SCR-066](066-browser-client.md) (B1.1, B5.8: the web page) and [SCR-082](082-web-login-and-public-access.md) (B1.2, B2, B3, B5.7, B5.11, B6.2: login on the web and access from the Internet) are accepted by the CTO under the CEO's delegation on 2026-12-29; what that does not settle stands under the status of SCR-082, and no card is released by it; not reviewed by a cryptographer, and nothing is built. [SCR-067](067-client-library.md) (B4, B0.7: the shared client library `inkfold-client` and the command-line client `inkfoldmail-client`; not reviewed by a cryptographer) and [SCR-068](068-client-build-targets.md) (B4, B10.4: the shared crates are also compiled for the iOS simulator, Android and Windows) are accepted by the CTO under the CEO's delegation on 2026-12-29, after the Fable 5.2 check of head 59a29fc.

[SCR-083](083-link-pins-and-certificate-dates.md) (B4, B5.3, B3.3, B5.12: the home of the link's pins, and an EVP certificate judged by its key alone) and [SCR-084](084-link-client-signature.md) (B2.4, B3, B3.4, B5.3: the client's handshake signature between `edge-spool` and `edge-keyd`) are accepted by the CTO under the CEO's delegation on 2026-12-29; not reviewed by a cryptographer.

[SCR-072](072-system-db-intents-migrations.md) (B5.5, B5.9, B3.2, B1.3: `system.db` version 2, orders between databases, the audit chain, the start) is accepted by the CTO under the CEO's delegation on 2026-12-29; change 6 for account databases and change 7 (question A) by the CEO's answer of 2026-12-29. Not reviewed by a cryptographer.

[SCR-073](073-admin-methods.md) (B5.10, B5.6, B2.1, INV-11: the administration methods) is accepted by the CTO under the CEO's delegation on 2026-12-29. It replaces the key of the authorisation table in SCR-061, section 15. What rests on question B (revoking another account's devices, stopping its addresses) is accepted: the CEO's answer of 2026-12-29.

[SCR-090](090-spool-sync-tmp-for-one-record.md) (B5.3: a message with one record syncs `tmp` too before `250`) is accepted by the CTO under the CEO's delegation on 2026-12-29.

[SCR-091](091-logout-and-proof-cache.md) (B5.7: a logout keeps the spent refresh tokens, and each device has its own `jti` cache) is accepted by the CTO under the CEO's delegation on 2026-12-29, for building with disposable test keys only; not reviewed by a cryptographer. Amended on 2026-12-30, accepted by the CTO under the CEO's delegation on 2026-12-31 after a Fable 5.2 check, with the changes of that check; not reviewed by a human cryptographer: one `jti` cache of the account for callers without a device.

[SCR-092](092-memory-of-one-api-request.md) (B5.6: the memory that one API request may hold while its JSON is read, 704 bytes for each item that its body can have, and row 15a of SCR-060 before row 15) is accepted by the CTO under the CEO's delegation on 2026-12-29. Not reviewed by a human.

A request may say "no change needed here" for a section, so that the reader knows the section was
checked.

Three requests on how a daemon starts, accepted by the CTO under the CEO's delegation on 2026-12-29, for building with disposable test keys only, not reviewed by a cryptographer:

| Request | Sections | What | Status |
|---|---|---|---|
| [033](033-signed-configuration.md) | B3.1, B3.2, B4, B5.9, B6.2, B6.9 | The signed configuration: its bytes, signature, version mark and working list of fields. Its example comes from [033-signed-configuration.py](033-signed-configuration.py) | Accepted, 2026-12-29 |
| [074](074-start-order-and-test-keys.md) | B3.2, B4, B10.4 | The order of every start, and how a test build gets disposable keys | Accepted, 2026-12-29; amended on 2026-12-31 for card T13c2 (the seal key as an item) |
| [075](075-sandbox.md) | B3.1, B4 | The sandbox: its crates, the views, a kernel without Landlock | Accepted, 2026-12-29 |

[SCR-193](193-disposable-bootstrap-runtime-join.md) is accepted by the CTO under the CEO’s delegation after independent review for T44e1a2. The shared public descriptor fixture checks restart and HTTP compatibility. Same-store runtime startup remains held.

[SCR-202](202-disposable-offline-founding-handoff.md) is accepted by the CTO under the CEO’s delegation after independent review for T44e1a3. It joins the existing offline parser and first-owner fixture with one reserved public ID.

[SCR-204](204-disposable-founded-store-adoption.md) is accepted by the CTO under the CEO’s delegation for the rootless T44e1a4 fixture only. Ordinary installed startup remains held.

## Numbering

Three digits, in order of filing: `scr/NNN-short-name.md`. Numbers are never reused.

## Template

```markdown
# SCR-NNN: <title>

- Status: Draft | Submitted | accepted by the CEO | accepted by the CTO under the CEO's delegation | Rejected | Withdrawn
- Date: YYYY-MM-DD
- Author: <role and model>
- Spec sections changed: <B-numbers>
- Protected parts touched: <B0.9 part, invariant or design-history entry, or "none">
- Human review needed: <none beyond the CTO | B6.9 cryptographer | CEO (money, public, G5, licence)>
- Sources: <findings (AF-nn, R-nn), decision records, CEO decisions, facts>

## Summary
Two or three sentences: what changes and why.

## Changes
One numbered change per paragraph of the spec that changes.

### Change N: <section and what>
- **Now** (spec line or paragraph, quoted exactly):
- **Proposed** (replacement text, complete, ready to paste):
- **Why** (finding or decision):
- **Invariants and tests**: which invariant or requirement this affects and how it will be tested.

## What this does not change
Parts of these sections that were checked and stay as written.

## Effects elsewhere
Other SCRs, decision records, task cards and artefacts that must agree with this one.

## Open questions
Anything the author could not settle, each with a recommendation.
```

[SCR-097](097-edge-out-store-bytes.md) (B5.3, B5.4, B7, B2.3, B3.1, B4: the store of `edge-out` on disk, its bytes and the order of its syncs) is accepted by the CTO under the CEO's delegation on 2026-12-29. Its point O2, a delivery id for recipients inside the install, is not part of that and stays open. Not reviewed by a cryptographer.

[SCR-098](098-smtp-client-dialogue.md) (B5.4, B4, Appendix A: one SMTP dialogue as a client, what each reply means and what the client never does) is accepted by the CTO under the CEO's delegation on 2026-12-29. Plain text after a refused `STARTTLS` or a failed handshake is the CEO's question, is not part of that and stays open. Not reviewed by a human.

[SCR-099](099-landlock-floor-for-renames.md) (B3.1; corrects SCR-075, decision 7: `edge-spool`, `edge-out` and `vault-core` rename files across directories, so they need Landlock ABI 2, Linux 5.19, or do not start) is accepted by the CTO under the CEO's delegation on 2026-12-30, for building with disposable test keys only. How `doctor` learns the ABI stays open, for a ruling with T44. Not reviewed by a human.

[SCR-100](100-t18b2a-renamed-test.md) (no spec text: the test that card T18b2a renames, for the gate `test-deletion`) is accepted by the CTO under the CEO's delegation on 2026-12-30.

[SCR-101](101-enrolment-wire-forms.md) (an addendum to SCR-070 and SCR-071: the wire forms of enrolment, links and recovery that they leave open, with an example of each body; it withdraws one sentence of SCR-070 on public mode) is accepted by the CTO under the CEO's delegation on 2026-12-30, for building with disposable test keys only. Not reviewed by a cryptographer or any other human.

[SCR-137](137-t25b3-renamed-test.md) (no spec text: the test that card T25b3 renames, for the gate `test-deletion`) is accepted by the CTO under the CEO's delegation on 2026-12-30.

[SCR-140](140-t25c1-turned-test.md) (no spec text: the test that card T25c1 renames, for the gate `test-deletion`) is accepted by the CTO under the CEO's delegation on 2026-12-31.

[SCR-069](069-device-list-bytes.md) (B5.7, B6.2, B6.10, B5.1: the bytes of the signed device list) is accepted by the CTO under the CEO's delegation on 2026-12-29, after a Fable 5.2 check and two delta reads (the last of 849fb84) and the CTO's whole read of 849fb84; for building with disposable test keys only. Not reviewed by a cryptographer. Amended on 2026-12-30, proposed; working reading of the CTO: of 256 and 16, 16 is ruled.

[SCR-070](070-invites-and-enrolment.md) (B1.2, B5.5, B5.7, B5.10, B6.2, B6.10: invites, the first owner, and the call that makes an account) is accepted by the CTO under the CEO's delegation on 2026-12-29, after a Fable 5.2 check and two delta reads (the last of 849fb84) and the CTO's whole read of 849fb84; for building with disposable test keys only. Not reviewed by a cryptographer. Read with [SCR-101](101-enrolment-wire-forms.md), 2026-12-30, which adds the wire forms and withdraws one sentence of decision 8.

[SCR-071](071-device-link-and-recovery.md) (B5.7, B6.2, B6.10, B3.4: linking a further device, recovery with the words, and a device that was blocked) is accepted by the CTO under the CEO's delegation on 2026-12-29, after a Fable 5.2 check and two delta reads (the last of 849fb84) and the CTO's whole read of 849fb84; for building with disposable test keys only. Not reviewed by a cryptographer. Read with [SCR-101](101-enrolment-wire-forms.md), 2026-12-30, which adds the wire forms.

[SCR-102](102-sandbox-corrections.md) (B3.1, B4; corrects SCR-075: `edge-smtpd` opens files for reading with `open` too, a row for UDP ports, `/data/auth` held by owner and mode alone in test installs and no start of a release until it moves, the directory of the health socket, and the calls that only the test over the list holds) is **accepted by the CTO under the CEO's delegation**, 2026-12-30, after a Fable 5.2 check and its delta check (pull request 201). T28c and T28e1 no longer wait for it. Two conditions before real mail come with it: `/data/auth` moves out of `/data`, and the edge gets a firewall rule for what it sends.

[SCR-103](103-guess-limits-of-the-login-service.md) (B5.7, B2.4, B3.4; corrects SCR-060, 062, 064, 070 and 071: a taken-over `vault-core` can get around the wait before a password try in three ways, and `vault-auth` gets a budget of tries for each account: 22 at each start of the process, and one back each 450 s) is **accepted by the CTO under the CEO's delegation**, 2026-12-30, after reading the text whole and after an independent Fable 5.2 check and its delta check (pull request 224). Not reviewed by a cryptographer.

[SCR-104](104-the-login-records-leave-data.md) (B3.1, B5.5, B4 and the first line of `spec/auth.sql`; changes SCR-064, 074, 075, 078, 086 and 102: the login records, and every copy of them, leave `/data`, so that `vault-core`'s sandbox does not reach them; it answers O3 of SCR-102, a condition before real mail) is **accepted by the CTO under the CEO's delegation**, 2026-12-30, after reading the text whole and after an independent Fable 5.2 check and its delta check (pull request 226). For building with disposable test keys only. Not reviewed by a human cryptographer. Nothing is built; as a condition before real mail it is met only when the cards of change 6 are merged with it.

[SCR-105](105-amendments-from-the-store-and-member-cards.md) (B5.5; amends SCR-038, 061, 064, 070 and 072: six points that the CTO ruled as working readings while cards were built, among them that the sweep takes expired uploads away and says when an account is damaged): **B to F accepted by the CTO under the CEO's delegation**, 2026-12-30, after reading the text whole and after an independent Fable 5.2 check and its delta check (pull request 225). Item A stands as the CTO's working reading and is open with the CEO: it is not in force as the CEO's. Asked about it on 2026-12-30, he answered "not sure". Not reviewed by a cryptographer.

[SCR-106](106-the-end-of-a-used-invite.md) (B1.2, one sentence of INV-11; amends SCR-070, decisions 4, 8 and 10, and SCR-101, point 6: `destroy` of `Invite/set` also ends an account whose invite was used and that was never activated) is **proposed**, 2026-12-30. The sentence of INV-11 needs the CEO's yes: he was asked on 2026-12-30 and has not answered, and card T32c7 waits for it. Not reviewed by a cryptographer.

[SCR-107](107-staging-a-received-message.md) (B1.2, B1.3, B2.3, B3.1, B5.1, B5.2, B5.3; adds to SCR-029, 051, 059, 075 and 102: how the edge holds a received message between `DATA` and sealing, as ciphertext in a file without a name under a key that only `edge-smtpd` has in memory, one message at a time back in memory for the content check, and the replies to refused content) is **accepted by the CTO under the CEO's delegation, 2026-12-30, for test installs only; not reviewed by a human cryptographer; real mail waits for the owner's answer on INV-2** (effective when pull request 274 merges). Its reading of INV-2 is a working reading until then.

[SCR-108](108-opening-a-submission.md) is **accepted by the CTO under the CEO's delegation for T24e1 only**, 2027-01-01, after independent Astra whole-text protected approval. The statement format, label, strict reader and writer, and the submission-only structural lookup exception are released for disposable test keys. The scoped primary-only Directory ruling is recorded in [SCR-003 part b](003-domains-and-addresses.md#for-the-ceo-two-questions). The remainder stays proposed. Whole-memory locking with startup refusal and a measured limit is required before any future opening. Not reviewed by a cryptographer.

[SCR-109](109-outgoing-tls.md) (B3.1, B5.4, Appendix A, FR-5: who fetches an MTA-STS policy and with which limits, the TLS versions and certificate checks of outgoing mail, DANE and TLS reports after the first install) is **accepted by the CTO under the CEO's delegation**, 2026-12-31, with amendments A1 to A19 of a Fable 5.2 check and the CTO's rulings. The CEO answered its questions 1 and 2, and on 2026-12-31 its questions 3 and 4: yes. Not reviewed by a human cryptographer.

[SCR-110](110-the-source-of-random-bytes.md) (no spec section; the source of the random bytes of `vault-core`: the kernel's `getrandom` through the feature `rand` of `rustix`, for blob names and the reserve file, all the bytes or none, and no source for keys) is **accepted by the CTO under the CEO's delegation, 2026-12-30; not reviewed by a human cryptographer**, effective when the pull request that carries it merges. It answers OP-28 of card T20.

[SCR-111](111-the-certificate-file-of-port-25.md) (B5.1; adds to SCR-033: where the certificate chain of port 25 lies, its form, owner and mode, when it is read, and that without a good file `edge-smtpd` does not start) is **accepted by the CTO under the CEO's delegation, 2026-12-31**, with the nine amendments of its Fable 5.2 check; not reviewed by a human cryptographer. Owed before real mail: `doctor`'s handshake check of the certificate (T44d4e). Card T12c2b builds it.

[SCR-112](112-the-key-of-the-client-listener.md) (B3.1, B5.11; changes SCR-033, SCR-074 and SCR-088: the key of the listener of `vault-core` for clients in a test install, a second item on standard input with its certificate in the signed configuration, TLS 1.3 only, and the port) is **accepted by the CTO under the CEO's delegation, 2026-12-30, for test installs only; not reviewed by a human cryptographer**. For disposable test keys only. One thing is left open, to be settled when ADR-020 is accepted: once the fixed test key is on ADR-020's list of keys that clients refuse to pin, the pin test of this request cannot pass as written.

The requests that came with the combined card text of 2026-12-30:

| Request | Sections | What | Status |
|---|---|---|---|
| [087](087-the-edge-remembers-the-vaults-head.md) | B5.3, B5.9, B3.1, B5.5 | The edge remembers how far the vault had come | Proposed; not accepted, not reviewed by a human cryptographer |
| 093 | — | The admin socket of `vault-core` (reserved by the CTO, 2026-12-29) | Not written |
| [113](113-spool-shares.md) | B5.1 | The share of a sender network in the spool: its size, its unit and when the count begins | Proposed; the count after a restart is open with the CEO |
| [114](114-classifier-v1.md) | B11.6, B5.1, B2.3 | The classifier in V1: the precision line on the project's own messages, and plain tokens | Proposed (working reading of the CTO, 2026-12-30) |
| [115](115-invites-of-a-maker-who-may-no-longer-invite.md) | B5.7, B5.10 (through SCR-070) | What happens to the invites of an account that is offboarded or suspended | Proposed; waits for the CEO's answer on one question |
| [116](116-doctor-and-the-caa-set-above-the-web-name.md) | B5.12 (through SCR-079 and SCR-086) | `doctor` and the CAA set that governs a wildcard above the web name | Proposed |
| [118](118-smtp-replies-for-the-directory.md) | B5.1 | Amends SCR-029 (rows 42 to 45) and one parenthesis of SCR-088: `451 4.7.0` for an expired Directory, an unreadable clock, a lookup past its deadline and `postmaster@` our domain when nothing has a row | Accepted by the CTO under the CEO's delegation, 2026-12-31, as written |
| [122](122-directory-signer-and-seal-key-in.md) | B5.5, B5.1 | `system.db` version 5 gains `signer`; how the Directory key comes in, in a test install | Accepted with amendments, 2026-12-31; a check that refuses a returned Directory key is owed before real mail |
| [126](126-a-send-names-its-submit.md) | B5.3 | Amends SCR-005 and SCR-096: `Submit` carries a number, `ask`, which `Send` echoes, and the edge answers in the order in which it read, so that a member is not told `refused` while the message goes out. A protected part: read whole by the CTO; its Fable 5.2 check is back. Nothing in it is cryptographic | Accepted by the CTO under the CEO's delegation, 2026-12-30, to take effect when its file is on `main` |
| [127](127-a-5yz-at-rcpt-waits-for-a-better-host.md) | none | Amends SCR-098, decision 2: a 5yz at `RCPT` counts as for good only if no better host failed for now in the attempt. Not a protected part; nothing in it is cryptographic | Accepted by the CTO under the CEO's delegation, 2026-12-30, to take effect when its file is on `main` |
| [130](130-doctor-asks-the-landlock-abi.md) | B4 | `doctor` asks the kernel for its Landlock ABI | Proposed (working reading of the CTO, 2026-12-30) |
| [138](138-padding-rule.md) | B5.2, B4, B11.6 | How a message is padded to its size bucket | Accepted by the CTO under the CEO's delegation, 2026-12-30; not reviewed by a cryptographer |
| [139](139-a-planned-stop-of-edge-smtpd.md) | B5.1 | A planned stop of `edge-smtpd`: a test install treats a stop as a crash; for real mail, options for how it hears a signal, what a sender gets (one new row of SCR-029, 46) and how long it waits | Proposed |
| [141](141-t15k-turned-test.md) | none | Card T15k turns `a_directory_ends_the_link_as_an_unknown_type` of `edge-spool` round: the link now takes the `Directory` and stays up. No spec text | Accepted by the CTO under the CEO's delegation, 2026-12-31 |
| [142](142-t20d2-changed-tests.md) | B10.4 | Card T20d2: three merged tests of the start change what they assert, and one is renamed; the line "a database is older than this version" can no longer be reached | Accepted by the CTO under the CEO's delegation, 2026-12-31 |
| [143](143-the-door-keeps-room-for-a-full-answer.md) | B5.6 (through SCR-060) | The door runs no later call once the answers so far are above 7,339,008 bytes, so that a full answer always fits its share; and what an answer takes of memory against that share. A protected part | Accepted by the CTO under the CEO's delegation, 2026-12-31, with amendments A1 to A7 of its Fable 5.2 check |
| [144](144-t25a-changed-test.md) | none | Card T25a: the test `a_closed_list_has_its_names_and_no_other` of `inkfold-wire` takes `unknown` as a state of a submission and no longer refuses it; two more tests gain a line. No spec text | Accepted by the CTO under the CEO's delegation, 2026-12-31 |
| [145](145-t47a-changed-tests.md) | none | Card T47a: a merged test of `vault-core` picks its unbuilt method by search, and a test of `inkfold-jmap` reads one file more. No assert removed. No spec text | Accepted by the CTO under the CEO's delegation, 2026-12-31 |
| [146](146-t33c-changed-tests.md) | none | Card T33c: three sandbox tests of `edge-smtpd` gain cases for the folder of the key bundles. No assert removed. No spec text | Accepted by the CTO under the CEO's delegation, 2026-12-31 |
| [147](147-the-watch-of-the-started-vault-in-tests.md) | none | The vault that the start tests of `vault-core` run looks at its upkeep every 60 s and not every second, so that a slow disk adds no line to a log that a test compares whole. No assert changed. No spec text | Accepted by the CTO under the CEO's delegation, 2026-12-31 |
| [148](148-the-kill-test-counts-lives.md) | none | The kill test of `inkfold-ingest` ends with "no progress" after 200 lives of the vault and not after 300 s, which a slow disk spent on the copies that the test itself checks. No check of what is stored changed. No spec text | Accepted by the CTO under the CEO's delegation, 2026-12-31 |
| [149](149-the-signed-record-of-a-submission-key.md) | B5.4; B6.2 (the label) | The signed record of a submission key, taken out of SCR-108 for card T25f: the label `inkfoldmail/v1/sig/submission-key`, five fields and the signature, 1,407 bytes; the key id is SHA-256 of the 1,216 bytes of the key; a key ends 1,814,400 s after `not_before`; and the order in which the vault reads it. A protected part | Accepted by the CTO under the CEO's delegation, 2026-12-31, with the changes of its Fable 5.2 check; for building with disposable test keys only; not reviewed by a human cryptographer |
| [150](150-t37e3-changed-test.md) | none | Card T37e3 takes `Invite/set` out of the list of unknown names in a merged test of `inkfold-admin-api`. No spec text | Accepted by the CTO under the CEO's delegation, 2026-12-31 |
| [151](151-t22d4d-changed-test.md) | none | Card T22d4d adds three files of `vault-core` to the list of one merged test of `inkfold-authsvc`: their lines name `login_start` and evaluate nothing. No spec text | Accepted by the CTO under the CEO's delegation, 2026-12-31 |
| [152](152-train20-changed-tests.md) | none | The merged tests that train 20 changes: the joins of T22d4c and T22d4d with T32c8, the operator's group 47205 (T31a2), version 5 of `system.db` (T32c8) and the files that the INV-11 guard reads (T19b1, T19a2), and the one line of the start test joined with pull request 370. No spec text | Accepted by the CTO under the CEO's delegation, 2026-12-31 |
| [153](153-train19-changed-tests.md) | none | Cards T22d4c and T44d1c: merged tests of `vault-core` and `inkfoldmail` follow what is now built, and the guard of the handlers of `inkfold-jmap` reads one file more. One test of `vault-core` asks three routes less. No spec text | Accepted by the CTO under the CEO's delegation, 2026-12-31 |
| [155](155-two-flaky-tests-of-vault-core.md) | none | Two tests of `vault-core` no longer depend on the speed of the machine: the download deadline test asks until the place is free, and a build without `test-install` may refuse before the keys are written. No spec text | Accepted by the CTO under the CEO's delegation, 2027-01-01, with amendments A1 to A3 of its Fable 5.2 check |
| [156](156-t12c2b-changed-test.md) | none | Card T12c2b: `two_installs_share_no_key` of `inkfold-testkit` counts the new key of port 25: 10 in place of 8; the test of `edge-smtpd`'s files gains the case without the certificate | Accepted by the CTO under the CEO's delegation, 2027-01-01 |
| [157](157-t28e1-changed-tests.md) | none | Card T28e1: the start tests of `vault-core` run confined, so merged tests of the start and of the program follow; in one test of card T30g the test, not the program, swaps the mark. No test renamed or removed. No spec text | Accepted by the CTO under the CEO's delegation, 2027-01-01 |
| [158](158-t28d-changed-test-lines.md) | none | Card T28d: the merged start tests of `vault-auth` print the log through one filter, in a passing and in a failing run; one `assert_eq!` is `assert!` of the same equality. No assertion is removed | Recorded by the CTO under the CEO's delegation, 2027-01-01 |
| [159](159-pushsubscription-set-in-up-to-three-transactions.md) | B5.6 (through SCR-061) | Card T26c2b: `PushSubscription/set` runs in up to three transactions of the account's database, not in the one of SCR-061, 1.5. A call of `inkfold-store` that does both writes in one is to follow, before the methods are joined to a route. A protected part | Accepted by the CTO under the CEO's delegation, 2027-01-01, with amendments E1 and E2 of its Fable 5.2 check |
| [160](160-t22b6-changed-tests.md) | none | Card T22b6: merged tests of `inkfold-authsvc` follow a logout that keeps the spent tokens and a `jti` cache for each device. One test accepts two verdicts where it demanded one, as the card orders. No spec text | Recorded by the CTO under the CEO's delegation, 2027-01-01 |
| [161](161-t17d2-changed-tests.md) | none | Card T17d2: merged tests of `vault-core` get the second item of step 6 and `vault.directory_key`, and the fake edge of the link passes over a Directory. No test removed or renamed. No spec text | Accepted by the CTO under the CEO's delegation, 2027-01-01 |
| [163](163-train22-changed-tests.md) | none | The merged tests that train 22 changes: the fixture of the push tests of `vault-core` follows T32c8 (join of T26c2b and T32c8). No assert changes. No spec text | Accepted by the CTO under the CEO's delegation, 2027-01-01 |
| [165](165-t17b3c-changed-test-helper.md) | none | Card T17b3c: the helper `idle` of the link tests of `inkfold-ingest` waits until the outcome is told. No assertion changed. No spec text | Accepted by the CTO under the CEO's delegation, 2027-01-01 |
| [166](166-t20d3-changed-tests.md) | none | Card T20d3: merged tests of `vault-core` follow the join of the clients: a link that cannot listen no longer ends the start, the WebSocket path is not known, `connect` is on the sandbox's list, and the host tests feed the key for clients. No test renamed or removed. No spec text | Accepted by the CTO under the CEO's delegation, 2027-01-01 |
| [168](168-t12c4e-changed-tests.md) | none | Card T12c4e: merged test fakes and constants follow four changed signatures and the new `commit_by`. No test removed or renamed, no assert changed. No spec text | Accepted by the CTO under the CEO's delegation, 2027-01-01 |
| [169](169-t37e2-changed-tests.md) | none | Card T37e2: `Listener::accept` gives the address, and `Checks` has one more supertrait, so merged test listeners, stubs and two fixtures of `vault-core` follow; five targets more in `any_other_target_is_unknown`. No assert is removed. No spec text | Accepted by the CTO under the CEO's delegation, 2027-01-01 |
| [170](170-t23b4a-fetch-changed-tests.md) | none | Card T23b4a, the fetch half: `connect::policy_by` gives a stream type of its own, so one line of one merged test of `edge-out` changes. No assert changes. No spec text | Accepted by the CTO under the CEO's delegation, 2027-01-01; the change is granted in the task of 2027-01-01 |
| [171](171-t15i-changed-tests.md) | none | Card T15i: the merged tests that it changes. One test of the link is replaced by one that asserts more. The others set up and verify both listeners, including their startup order and the real peer UIDs. No spec text | Accepted by the CTO under the CEO's delegation, 2027-01-01 |
| [172](172-t24f2a-changed-tests.md) | none | Card T24f2a: `connect::mail_by` takes the settled state and gives `MailStream`, so lines of three merged tests of `edge-out` change. No assert changes. No spec text | Accepted by the CTO under the CEO's delegation, 2027-01-01; the change is granted in the task |
| [174](174-t20d3-join-changed-tests.md) | none | T20d3 join: three key inputs, degraded health until restart after route confirmation, and separate enrolment and device checks. No test removed or renamed | Accepted by the CTO under the CEO's delegation, 2027-01-01 |
| [175](175-t25g-changed-tests.md) | none | Card T25g uses checked disposable submission key records in three merged sender tests of `vault-core`. Test names and assertions are preserved. No spec text | Accepted by the CTO under the CEO's delegation, 2027-01-01 |
| [176](176-t15n-changed-test.md) | none | T15n passes the existing edge-spool start test an unused channel for the stand-in vault. All assertions still run. | Accepted by the CTO under the CEO's delegation, 2027-01-01 |
| [177](177-t18b2d-changed-test.md) | none | Card T18b2d requires at least one unbuilt method in a merged test of `vault-core` and keeps every existing assertion | Accepted by the CTO under the CEO's delegation, 2027-01-01 |
| [178](178-t44d1d-changed-tests.md) | none | The T44d1d fixtures and report assertions account for the additional `folders above` line. No assertions removed. No spec text | Accepted by the CTO under the CEO's delegation, 2027-01-01 |
| [179](179-t26c2d-changed-tests.md) | none | Card T26c2d adds the new push store call to the 28-entry account-method matrix and extends the test that keeps one account's row out of another's view | Accepted by the CTO under the CEO's delegation, 2027-01-01 |
| [180](180-init-round-one-test.md) | none | Card T44e2a changes the output fixtures of `init_is_not_built_yet` for the first DNS round. It keeps the name, exit code and byte-level stream checks and adds an empty working-directory check. | Accepted by the CTO under the CEO's delegation, 2027-01-01 |
| [181](181-t47b1a-changed-tests.md) | none | Card T47b1a: three startup test cases cover the shared database reference, authenticated reads and account isolation for `Key/get`. `Key/set` is the unknown-method witness | Accepted by the CTO under the CEO's delegation, 2027-01-01 |
| [182](182-t20d3c-idle-measurement.md) | none | T20d3c adds Linux idle CPU and RSS samples to the existing ignored 250-account test. Existing assertions stay | Accepted by the CTO under the CEO's delegation, 2027-01-01 |
| [183](183-t26c2e-changed-test.md) | none | Card T26c2e changes the combined create/destroy test to observe the final absent row at bind; it retains the reply, handle, order and final row assertions | Accepted by the CTO under the CEO's delegation, 2027-01-01 |
| [184](184-disposable-first-foundation.md) | none | T44e1a runs initial owner founding on a disposable vault through a test-only host fixture | Accepted by the CTO under the CEO’s delegation, 2027-01-01, following independent design review |
| [185](185-invite-set-test-install-join.md) | B5.6 staging through SCR-073 | Serve only `Invite/set` under the admin capability on the native private test listener, and record the changed startup tests | Accepted by the CTO under the CEO's delegation, 2027-01-01 |
| [187](187-device-get-test-install.md) | B5.6 through SCR-061 | Read-only Device/get on the private test install, complete answer size refusal, and a separately staged doctor count | Accepted by the CTO under the CEO's delegation, 2027-01-01 |
| [188](188-t24d-pin-dsn-texts.md) | none | Pin the original RFC 3464 and RFC 6522 texts and their provenance README for T24d. Three new `contracts.lock` entries | Accepted by the CTO under the CEO's delegation, 2027-01-01, after independent Astra review |
| [192](192-t37g-recovery-server.md) | B5.5, B5.6, B5.7 | Authorized member recovery, the system transaction’s completion flag, and the shared HTTP state-mismatch response. One boolean selected under the CEO’s narrow delegation. | Flag, version 6 migration, own-account completion predicate and OP-4 tenancy confirmation accepted by the CTO under the CEO’s delegation, 2027-01-01. The cache consumer and other rulings remain proposed |
| [194](194-t24d-report-format.md) | B5.4 | T24d B3: delay and bounce format, with a plain-text exception for any terminal report containing an uncertain outcome | Accepted by the CTO under the CEO's delegation, 2027-01-01, after independent review |
| [196](196-t31a4-running-vault-login.md) | none | T31a4 adds one disposable login, Session and Inbox test using the real vault daemons. A1 protects its transient buffers and keeps existing test witnesses | Accepted by the CTO under the CEO's delegation, 2027-01-01, with A1 |
| [197](197-t24d-pin-more-dsn-texts.md) | none | Pin the original RFC 2045, 2046, 3461, 6532 and 6533 texts for T24d and refresh the provenance README pin | Accepted by the CTO under the CEO's delegation, 2027-01-01, after independent Astra review |
| [198](198-t24d-report-reservation-and-handoff.md) | B2.4, B3.1, B5.4 | T24d B1: report reservation and durable handoff; proposed disposable transport authority extends the seal and spool caller roles | §1 accepted by the CTO under the CEO's delegation after independent Astra review, 2027-01-01. §3 T24d3 queue caller accepted after CTO and Astra review. §4 current-role disposable fixtures accepted by the CTO following review. §2 transport remains proposed |
| [200](200-device-set-test-install.md) | B5.5, B5.6 through SCR-061 | Account-scoped Device/set batch on the private test install and its changed tests | Accepted by the CTO under the CEO's delegation, 2027-01-01 |
| [201](201-account-query-test-install.md) | B5.6 staging through SCR-185 | Add the existing read-only `Account/query` to the native private test listener and name the startup test extension | Accepted by the CTO under the CEO’s delegation, 2027-01-01 |
| [203](203-key-set-test-install-join.md) | none | Test-only T47b5 dispatch and reserved T17e2 activation witness | Accepted by the CTO under the CEO's delegation for T47b5 test-only dispatch after independent Astra review. T17e2 activation remains proposed |
| [205](205-joining-state-mismatch-response.md) | B5.6 through SCR-071 | Define one standalone HTTP 409 response for the signed-list precondition in linking and recovery | Accepted by the CTO under the CEO’s delegation, 2027-01-01 |
| [206](206-device-revoke-confirmed-eviction.md) | B5.6 through SCR-060 and SCR-061 | Test-only Device/revoke ownership, commit-gated eviction and push cleanup | Accepted by the CTO under the CEO's delegation, 2027-01-01 |
| [207](207-t17e2-completion-test-seams.md) | none | T17e2a retains the original checked caller and records the completion/eviction fixture scope | Accepted by the CTO under the CEO's delegation, 2027-01-01 |
| [210](210-t24e-verified-device-pair.md) | B5.4 through SCR-108 decision 8 | T24e4a validates a supplied KeyBundle and signed DeviceList under one trusted pin for fixture use | Accepted by the CTO under the CEO's delegation, 2027-01-01, after independent Astra review |
| [211](211-private-device-linking.md) | B5.6 and B5.7 through SCR-071 | Remaining device-link admission, authorization, lifetime and refusal decisions for the disposable private server flow | OP-11 concurrency admission accepted by the CTO under delegation; other decisions remain proposed |
| [213](213-t17e2-first-access.md) | none | Test-only T17e2 first-access route, reservation and read witnesses | Accepted by the CTO under the CEO's delegation for the test-only proof after Astra review. Passwords are eligibility-only. Live activation remains held |
| [215](215-t24e-device-list-flight.md) | B5.3 and SCR-004 K2 | T24e3a: one DeviceList EVP frame and one adjacent, deadline-bounded flight with its KeyBundle | Accepted by the CTO under the CEO's delegation after independent Astra review, 2027-01-01, for disposable connected fixtures |
| [237](237-t31a4-fixture-and-repository-checks.md) | none | T31a4 declares its existing login fixture as an ordinary Rust module and reads the bare Cargo feature list in the existing repository check | Accepted by the CTO under the CEO's delegation, 2027-01-01 |
| [247](247-t24e3a-independent-frame-inventory.md) | none | Add the accepted DeviceList row to the independent EVP frame test inventory | Accepted and released by the CTO under the CEO's delegation, 2027-01-01 |

Where a request of an earlier date names T11b, T12c5b, T17d, T24f, T25c, T26c2, T44d4 or T44e2, the parts in `docs/plan.md` are meant.
