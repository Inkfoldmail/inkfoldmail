# Requirements

- Status: draft of design artefact 2 (spec B11.3), for the CTO's review.
- Date: 2026-12-28.

## What this file is

This is the list of what the product must do, with an id for each item, so that tests can be traced to it. It decides nothing.
Every row says where it comes from. If a row and its source differ, the source is right and the row is a mistake.

**Every id in this file must be named by a test before the product is done.** The check `cargo xtask spec-trace` reads the ids
here and looks for them in the names of the tests. An id that has no test yet stands in `spec/requirements-pending.txt`, with the
cards that will cover it.

**How ids are formed.** Functional requirements and invariants keep the ids of the spec (B1.1 and B1.2). Budgets (B1.3) and
requirements added by later decisions have a prefix, a short area name and a number. Ids are stable: they are numbered once and
never reused. An id is always written out in full, never as a range.

**Sources, by short name.**

- *Spec*, or B followed by a number: `spec/SPEC.md`.
- *Directive*: the CEO's decision, `docs/company/directives/2026-12-28-architecture-decision.md`.
- *H* and a number: a decision in `adr/000-decisions.md`. Only decisions marked Decided there are used.
- *X* and a number: a ruling of the CTO in `spec/review/second-review/resolutions.md`. "X-15.3" is ruling X-15, point 3. A finding
  such as ST-08 is a row in the tables of the same file. Rulings X-8, X-9, X-16, X-20, X-23 and X-29 were reopened by a later
  review, so no row rests on them. See "Not yet requirements".
- *ADR* and a number: a decision record in `adr/`. The records are still proposals (H22). They are cited for detail, beside the
  decision that a row rests on.

**Cards.** The numbers are those of spec B11.6. Most cards were written before the decisions below. A card is named when it owns the
part of the code that a requirement changes, so its text may have to grow. "No card yet" means that no card owns the work.

**"Number not set"** means that a test needs a figure and the sources give none.

## Words used

| Word | Meaning |
|---|---|
| Edge | The rented server that speaks to the internet |
| Vault | The machine at home or in an office that stores the mail, encrypted |
| V1 | The first version |
| Pilot | The first controlled install, with two accounts and non-sensitive mail |
| Primary mail | The mail a household or office really depends on |
| Account key | The key that wraps every other secret of an account (ARK in the spec) |
| Identity key | The signing key of an account, held only on its devices (AIK in the spec) |
| Metadata key | The key that opens a message's encrypted subject, sender and similar fields (MEK in the spec) |
| Key bundle | The set of public keys the edge encrypts an account's mail to, signed by its identity key (KeyBundle in the spec) |
| Pin | The edge's stored record of which identity key belongs to an account |
| Pin chain | The signed history of an account's pin: the first link, then each change |
| Recovery words | The 24 words a member writes down. No server and no device stores them |
| Reset | Replacing an account's keys, signed by a key made from the recovery words |
| Owner key | The signing key of an owner of the install, on a device kept for that |
| Roster | The signed list of current owner keys |
| Configuration | The settings of the install, signed by an owner key |
| Delegation | A signed statement by which an owner lets an administrator do some things |
| Grant | A signed statement that gives an address to an account |
| Holder | The account that an address was last given to |
| Sending holder | The account that holds the say over sending from an address (`send_holder`) |
| Release | A statement by which the sending holder lets another account send from an address |
| Catch-all | A setting that sends mail for unknown addresses of a domain to one account |
| Stop | An order from the vault to refuse mail for an address, or to refuse a device |
| Routing snapshot | The signed daily copy of the routing data that the vault sends to the edge |
| Receipt | A statement, signed by the edge, of what it holds for an account |
| Seal key, seal epoch | The key with which the edge signs what it processed, and the period in which one such key is used |
| Spool | The edge's disk queue of encrypted mail that waits for the vault |
| Staging | The place on the edge's disk for an encrypted message that is still arriving |
| Commit record | The small file that makes a message count as accepted, for all its recipients at once |
| TPM | A chip, real or virtual, that releases keys only when the machine started with approved software |
| Rebuild | The time after the edge lost its disk or its TPM, while its records are restored |
| Restricted | The state of a vault that was restored from a backup, until an owner lifts it |

Reply codes such as `250` (accepted), `451` and `452` (try again later), `550` and `552` (refused for good) are those of SMTP, the
protocol that mail servers speak.

## Functional requirements

The twenty requirements of spec B1.1. The text is the spec's. The third column says what later decisions did to it.

| Id | Requirement | First version | How it is verified | Cards |
|---|---|---|---|---|
| FR-1 | The edge receives mail by SMTP on port 25, with STARTTLS encryption, for domains, aliases, catch-all addresses and `+tag` addresses. | V1, changed: an address that has a holder never falls through to the catch-all (H30, X-2). | The swaks test suite (B11.6), the mail-server test harness and the smuggling corpus (B10.3) | T08, T12 |
| FR-2 | The edge seals each message and delivers it to the vault at least once. The vault removes duplicates. | V1, changed: the vault recognises a repeat however late it comes (H30, X-13.1). | turmoil tests with partitions and duplicates; property tests with a spool crash at every step (B10.3) | T14, T15, T17 |
| FR-3 | The edge keeps encrypted mail in its spool for at least 14 days while the vault is down. | V1, changed: 14 days is how long the edge goes on receiving, under stated conditions. Accepted mail has no age limit (H24, H30, X-4). | A turmoil test of a 3-day vault outage (B10.3); demonstration 1 of the directive | T14, T15 |
| FR-4 | The vault serves a subset of JMAP, a mail-access protocol, plus the private capability `urn:x-inkfoldmail:crypto`. | V1, changed: spam feedback to the edge and remote image fetching are deferred (H30). | RFC 8620 tests, schema tests, and negative authorisation tests (B11.6) | T18, T19, T20, T47 |
| FR-5 | Members send mail to the outside through `EmailSubmission`, with two DKIM signatures, MTA-STS and DANE checks, a queue, and delivery failure notices. | V1, changed: the edge checks who is sending before it signs for the domain, and it holds the limits (H30). | Table-driven tests of the TLS decision; Postfix and OpenSMTPD peers; a human-run test with large providers (B10.3) | T13, T23, T24, T25 |
| FR-6 | Members log in with OPAQUE, a password protocol that never shows the password to the server, and with a passkey (PRF). They enrol by invite, and each account has a signed device list. | V1, changed: no passkey login or unlock (H18). The password only logs in (H29). | RFC 9807 vectors; replay and rollback tests; RFC 9449 examples (B11.6) | T21, T22, T37 |
| FR-7 | New-mail notices reach devices through the relay to Apple's push service, through Web Push and through WebSocket, with sealed previews. | V1, changed: no previews. A push carries no content (H30). The web client is not in V1 (H40). | A mock relay; the push queue is drained, or expired at 24 hours (B11.6) | T20, T26 |
| FR-8 | Members can make hide-my-email aliases and switch each one off. | V1, changed: in a domain that has, or ever had, a catch-all, each alias needs an owner key (H44). | Schema tests and negative authorisation tests (B11.6) | T47 |
| FR-9 | Members can send password-protected mail to people outside the install. | **Not in V1** (directive, "Scope"; H30). | The spec names no test for it beyond "static; no server-side decryption" (B11.6) | T29 |
| FR-10 | A member can export mail as standard OpenPGP. Mail can be imported from Stalwart, another mail server. | V1 | `sq`, an independent OpenPGP tool, decrypts an export; a fixture mailbox is imported (B11.5, B11.6) | T06, T49 |
| FR-11 | There is an administration command-line tool. The configuration is signed by the owners' config-signing key. | V1, changed: the owner signing key is made and kept on a device the owner controls (H28). | A test that an unsigned or invalid configuration prevents start-up (B1.2); the restore drill (B11.6) | T27, T30 |
| FR-12 | There is an audit log in which later tampering shows. | V1 | The spec names no test for the log as such. It is a hash chain, and the vault alerts when two versions of it exist (B5.9) | T27 |
| FR-13 | The install has accounts, domains and roles. | V1, changed: only an owner key can move an address to another account (H32). Suspension leaves incoming mail alone (H33). | Role by method negative tests (B11.6); the cross-account matrix (B10.3) | T32, T34 |
| FR-14 | There is an administration API, `urn:x-inkfoldmail:admin`. | V1, changed: nothing for organisation recovery (H10). No reset of a member's password by an administrator (H36). | Role by method negative tests (B11.6) | T34, T35 |
| FR-15 | Devices reach the vault over a private network (tailnet mode) or over the open internet (public mode). | V1. Which mode the pilot uses is open (H6). | The gate never ends the encryption, and its rate limits hold; a revoked certificate is refused (B11.6) | T38, T39 |
| FR-16 | The project runs a push relay, and clients have fallbacks for when it is down. | V1, changed: what passes through it has no content (H30). How an install signs up is open (H11). | A mock of Apple's service (B11.6); a relay outage test (B10.3) | T26, T40 |
| FR-17 | There are the set-up commands `init` and `doctor`, and an edge image. | V1, changed: `init` never sees a private owner key (H28), and set-up refuses a host without a TPM (H25). | One passing and one failing fixture for each check of `doctor` (B11.6) | T44 |
| FR-18 | Updates are signed. A failed upgrade can be rolled back to a snapshot. | V1 | Rollback and freeze tests (B11.6); a crash at every migration step (B10.3) | T30, T32, T45 |
| FR-19 | An organisation may hold a recovery key for its members' mailboxes. It is optional and off by default. | **Not in V1** in any setting (directive, R-36; H10). | SLIP-39 vectors; the disclosure to members is required (B11.6) | T36 |
| FR-20 | Each account can be exported and deleted on its own. | V1 | `sq` decrypts an export (B11.5); offboarding steps are audited (B11.6) | T16, T35 |

## Invariants

The sixteen rules of spec B1.2 that must always hold. They change only through a spec change request that the CEO accepts. None has
been accepted yet, so the text is the spec's. Where a decision limits what applies in V1, the row says so.

| Id | Invariant | What enforces it | What verifies it | Cards |
|---|---|---|---|---|
| INV-1 | Plaintext message bytes must never reach any filesystem or swap on the edge. | No plaintext working directory; the kernel filter (seccomp) denies `memfd_create` and `O_CREAT` in `edge-smtpd`; swap off; `RLIMIT_CORE=0`; `PR_SET_DUMPABLE=0` | A marker in 1,000 messages, then a search of every disk, tmpfs, journal and core path | T12, T28, T31 |
| INV-2 | The edge holds no user private key. Its own keys (TLS, DKIM, edge seal, weekly submission) live only in the process `edge-keyd`. | The schemas of the Directory (routing data) and the key bundle have no field for a private key | Schema and type tests | T02, T13, T33 |
| INV-3 | The vault never holds an unwrapped private key, account key, identity key or metadata key. | Only `WrappedArk` types; the code that unwraps is not linked into vault programs | `xtask check-layers` | T01, T03 |
| INV-4 | Every call that changes state is bound to a registered device key that is not revoked. | A check of the proof of possession (DPoP, RFC 9449) before the call is routed | A negative test for each method | T18, T22 |
| INV-5 | Every parser of untrusted input is bounded in bytes, items, depth and time. | A `Budget` charged on every growth | Property tests, fuzzing, mutation tests | T02, T05, T06, T08, T09, T10, T12, T14, T15, T18, T21, T22, T27, T33, T34, T37, T39, T40, T45 |
| INV-6 | A missing or expired key never leads to plaintext storage. | `SealError::NoKey` leads to the reply `451 4.7.0` | A fixture with an expired Directory | T12, T33 |
| INV-7 | Logs never contain addresses, subjects, bodies, tokens or full IP addresses. | Only `Redacted<T>` fields | A search of the logs for planted values | T27, T30 |
| INV-8 | An unsigned or invalid configuration prevents start-up. | `inkfold-config::load()` returns `Err` | A CI test | T27 |
| INV-9 | The two ends of the edge-to-vault link (EVP) are pinned both ways. | A rustls verifier that compares the pinned public key | A wrong-certificate test | T15 |
| INV-10 | The edge cannot read stored mail. | The vault sends only submissions that a client sealed | Review of the protocol | T15, T25 |
| INV-11 | No member or administrator can read, list or change another account's mail, keys, devices or metadata. | One database for each account, opened only through `MessageStore::account(auth)`; administration code has no account-database type in scope | A cross-account matrix (every method, with own, other and administrator ids); fuzzing with swapped ids | T16, T18, T32, T34 |
| INV-12 | Without an enabled and disclosed organisation recovery key, no role can obtain another account's account key. When it is enabled, it is shown permanently to every member, and each use is audited and notified. V1 has no such key (H10), so in V1 only the first sentence applies. | The wrap for that key is created only by the member's client, after the disclosure | User-interface and audit tests | T34, T36 |
| INV-13 | The edge never terminates client TLS. | `edge-gate` links no TLS server (`check-layers`) | A layer test and a packet capture | T01, T39 |
| INV-14 | The relay receives only `{handle, ct, prio, ttl}`, where `ct`, the sealed content, has a fixed size (B5.8). In V1 a push has no content (H30). | The `inkfold-relay-proto` type | A schema test | T40 |
| INV-15 | Updates install only after metadata verified by a threshold of signers. | The TUF (update framework) client | Rollback and freeze tests | T45 |
| INV-16 | The edge seals only to key bundles signed by the pinned identity key. | The verifier on the edge | A forged bundle gets `451` | T33 |

## Budgets

One row for each measurable item of spec B1.3. The spec's load test runs for 24 hours at 250 accounts, 10 messages per second and 750
devices, and a 72-hour soak checks the memory figures (B10.3).

| Id | Requirement | Source | How it is verified | Cards |
|---|---|---|---|---|
| REQ-BUD-1 | The vault uses at most 120 MB of memory plus 1.5 MB for each open account. | B1.3, Vault | The 72-hour soak | T20, T31 |
| REQ-BUD-2 | The vault uses at most 500 MB of memory at 250 accounts. | B1.3, Vault | The load test and the 72-hour soak | T20, T31 |
| REQ-BUD-3 | An idle vault uses less than 1% of the processor. | B1.3, Vault | Measurement on an idle install | T20 |
| REQ-BUD-4 | A JMAP `/get` of 50 items takes less than 50 ms for 95% of calls, at the tested ceiling, on hard disks. | B1.3, Vault | The load test | T18, T20 |
| REQ-BUD-5 | The vault starts in less than 5 seconds. Databases are opened only when needed. | B1.3, Vault | A timed start with 250 accounts | T20, T32 |
| REQ-BUD-6 | The edge uses at most 96 MB of memory plus 1.5 MB for each session. | B1.3, Edge; kept by X-5.1 | The 72-hour soak | T12, T31 |
| REQ-BUD-7 | The edge serves at most `min(300, 20 + accounts)` sessions at once. | B1.3, Edge; kept by X-5.1 | A test that opens one session too many | T12 |
| REQ-BUD-8 | Sealing works as a stream: the peak memory for one message is about one message plus 1 MB. The directive is stricter: see the first row under "Limits on receiving". | B1.3, Edge | A memory measurement with a 50 MB message | T12 |
| REQ-BUD-9 | Each program is a static musl binary of less than 25 MB. | B1.3, Binaries | A size and linkage check on the release build | T45 |
| REQ-BUD-10 | The container images are built for x86-64 and aarch64. They run without root, with a read-only root filesystem and with every capability dropped (`cap_drop: ALL`). | B1.3, Images | Inspection of the images and a start of each one | T45 |

## Requirements added by decisions

### Receiving while the vault is away

| Id | Requirement | Source | How it could be verified | Cards |
|---|---|---|---|---|
| REQ-RECV-1 | The vault sends the edge a signed routing snapshot at most 24 hours after the last one. It is valid for 16 days from its issue. | Directive AF-01; H24; X-4.4, X-24.5; ADR-016 | A test with a controlled clock | T15 |
| REQ-RECV-2 | A snapshot lets the edge receive mail and nothing else. It gives no authority to send, to enrol a device or to change a route. | Directive AF-01; H24; ADR-016 | Try each of the three with only a snapshot | T15 |
| REQ-RECV-3 | The edge refuses a snapshot that expires more than 16 days ahead, or whose version is not higher than the one it holds. | X-12.2; ADR-016 | One fixture for each case | T15 |
| REQ-RECV-4 | The edge acknowledges a snapshot only after it is safely on disk. A power cut at any step leaves one whole snapshot in force. | Directive AF-01; ST-14; ADR-016 | A crash at every step | T15 |
| REQ-RECV-5 | One bad item does not cost the whole snapshot. The edge leaves that item out, names it in the acknowledgement and installs the rest. | H24; ADR-016 | A snapshot with one bad grant | T15 |
| REQ-RECV-6 | For each account the edge computes the date until which it can receive, at least hourly. It is the earliest of: the expiry of the snapshot, of the key bundle and of the edge's TLS certificate; the day the spool or the account's share of it would fill; and now, if the mailbox is full. | Directive AF-01; H24; X-4.1, X-4.2; ADR-016 | One case for each term being the earliest | T15 |
| REQ-RECV-7 | The edge goes on receiving for at least 14 days after contact with the vault is lost, if the last refresh was no more than 48 hours old and no other term of that date comes sooner. | Directive AF-01; H24; X-4.4 | A 14-day outage in simulated time | T12, T15 |
| REQ-RECV-8 | `doctor` reports the largest sender network's share of the spool over the last 7 days, against the cap for one network. | X-4.3; ADR-016 | A pass and a warning fixture | T44 |
| REQ-RECV-9 | When the snapshot has expired, the edge keeps listening and answers `451` for every recipient, after a restart as well. | X-2.4; H24; ADR-016 | An expired snapshot, with a restart | T12 |
| REQ-RECV-10 | While the vault is away, the edge accepts mail only for destinations authorised before contact was lost. It never answers `550` because it is unsure. | Directive, "During an outage"; H30; ADR-016 | An outage with known, unknown and uncertain recipients | T12 |
| REQ-RECV-11 | The edge's answer to each kind of recipient is the one in the table of ADR-016 point 11, for a fresh snapshot, for a vault that is away and for an expired snapshot. Two cells are still open. The table's rebuild column is not part of this requirement. | X-2.4; H24; ADR-016 | One test for each filled cell of the three columns | T12 |
| REQ-RECV-12 | During an outage the edge can restart and go on receiving, without the vault. | Directive AF-01, AF-06; H24, H25; ADR-016 | A restart on day three of an outage | T13, T15 |
| REQ-RECV-13 | An address that a snapshot leaves out keeps its route. | X-12.1 | A snapshot without one address | T15 |
| REQ-RECV-14 | A stop on an address is lifted only by an explicit lift. If a snapshot leaves out such a stop, the edge keeps it and reports the difference. | X-12.3 | A snapshot without one stop | T15 |
| REQ-RECV-15 | The edge applies every revocation and stop it knows at once, and keeps applying them through an outage and a restart. | Directive, "During an outage"; H30; ADR-016 | A stop, then an outage and a restart | T12, T15 |
| REQ-RECV-16 | A revocation that could not reach the edge leaves the old route working only until its authority expires, at most 16 days. | Directive, "During an outage"; H24; ADR-016 | A revocation made during an outage, in simulated time | T15 |
| REQ-RECV-17 | The edge itself warns the operator, by a route that does not pass through the vault, when: the vault has been unreachable for 6 hours; an account's reception date is under 14 days away; the snapshot has expired; the spool passes 70% and 90%; its keys cannot be unsealed; the vault is restricted; or a snapshot leaves out a stop. The notice has a fixed text and names no account. | Directive, "During an outage"; H24, H30; ADR-016 points 4 and 5 | One test for each trigger, with the vault off where that applies | T24 |
| REQ-RECV-18 | The edge sends at most 4 of these notices a day. A failure to unseal its keys and an expired snapshot come first among them. | H24; ADR-016 point 5 | More than 4 triggers in one day | T24 |
| REQ-RECV-19 | A full mailbox has its own notice, to the member and the operator. It does not count toward the daily limit and does not raise the notice about a short reception date. | X-28.4 | Fill a mailbox on a day with 4 other notices | T24, T26 |
| REQ-RECV-20 | When the edge cannot unseal its keys, the notice to the operator goes out unsigned. | RT-13; H24; ADR-016 | An unsealing failure | T24 |
| REQ-RECV-21 | The vault alerts the administrators when it has seen no acknowledgement of a snapshot for 36 hours. The edge alerts the operator when it has received no snapshot for 36 hours. | H24; ADR-016 | Each end cut off for 36 hours | T15, T24 |
| REQ-RECV-22 | After more than 36 hours without contact, the edge first installs every stop, revocation and grant that moves no address. It then moves an address only when no older mail for its previous account is left in the spool, or that mail has failed for good. It reports the moves it holds back. | Directive, "During an outage"; H30; X-15.9 | One case for each kind of move | T15 |
| REQ-RECV-23 | Mail in the spool goes only to the account it was accepted for, never to a new holder of the address. | Directive, "During an outage"; H30; ADR-016 | Move an address while its mail is in the spool | T14, T15 |

### Authority to send and to change things

| Id | Requirement | Source | How it could be verified | Cards |
|---|---|---|---|---|
| REQ-AUTH-1 | The edge has authority for the install only when it installed and acknowledged a snapshot issued in the last 36 hours and the vault has not declared itself restricted. | Directive, "During an outage"; X-3, X-24.1 | One case for each condition that fails | T15 |
| REQ-AUTH-2 | The edge sends a member's mail only when it has authority for the install and an unexpired key bundle for the account. Otherwise it defers, and the message stays on the vault. | Directive, "During an outage"; X-3, X-24.1; ADR-018 | A submission in each state | T24 |
| REQ-AUTH-3 | While the vault has no acknowledgement younger than 36 hours, it refuses route changes, enrolment, device links and recovery, and holds submissions. | Directive, "During an outage"; X-3, X-24.3 | Try each one with an old and a fresh acknowledgement | T25, T34, T37, T47 |
| REQ-AUTH-4 | A new account, which has no key bundle yet, can enrol when the edge has authority for the install. | X-24.1 | Enrol a new account | T37 |
| REQ-AUTH-5 | A route change counts as done only when the edge has acknowledged it. Until then the vault reports it as pending and the client shows it so. | X-24.4 | Make an alias while the edge is out of reach | T47 |

### Addresses and who holds them

| Id | Requirement | Source | How it could be verified | Cards |
|---|---|---|---|---|
| REQ-ROUTE-1 | The edge accepts a route only with a grant signed by a key that may sign it. The vault's word alone never gives an address to an account. | H32; X-1, X-18; ADR-013 | A route with no grant, and one signed by the vault | no card yet |
| REQ-ROUTE-2 | An address that has a holder is never delivered through the catch-all. If it is switched off or stopped, the reply is `550 5.1.1`. If its grant or key bundle is expired or cannot be verified, the reply is `451`. | X-2.2 | One test for each state, in a domain with a catch-all | T12 |
| REQ-ROUTE-3 | Mail delivered through a catch-all makes nobody the holder of the address. | X-2.1 | Deliver, then look at the records | T12 |
| REQ-ROUTE-4 | Only an owner key can give an address to an account other than its last holder. An administrator under a delegation cannot. | H32; X-1.1 | A move signed by each kind of key | no card yet |
| REQ-ROUTE-5 | The sending holder of an address is the first account it was given to. That changes only when the edge accepts a grant that carries a release. | H32; X-17.1 | Move, switch off and revive an address, then read the record | no card yet |
| REQ-ROUTE-6 | The edge accepts permission to send from an address only for its sending holder, or with a release from the sending holder. This holds for a grant that moves an address and for any later grant. | H32; X-1.2, X-1.3, X-17.2, X-17.4 | A move, a second owner-signed grant, and a move away and back | no card yet |
| REQ-ROUTE-7 | A release serves one grant only. It is refused for another address, another account or another serial number, and when another key signed it. | H32; X-17.3 | One case for each | no card yet |
| REQ-ROUTE-8 | Permission to send can be turned on only by an owner key; by a member for an alias the member claimed, if the configuration allows it; or by an administrator under a delegation, for the first address of a new account that never had a holder. If the configuration says nothing, a member may not. | Directive, "Identity"; H32; X-1.4, X-18.1 | A grant from each kind of signer, in each case | no card yet |
| REQ-ROUTE-9 | Permission to send can be turned off only by the holder or by an owner key. | X-1.4 | A grant from each kind of signer | no card yet |
| REQ-ROUTE-10 | An address whose sending holder can no longer sign can be given to another account to receive mail. It can never send again in V1. The onboarding text and the operator guide say so. | H42; X-17.6 | Move such an address, then try to send; read the two texts | no card yet |
| REQ-ROUTE-11 | In a domain that has, or ever had, a catch-all, only an owner key can claim an address. | H44; X-2.3, X-18.2 | A member's claim before, during and after a catch-all | T47 |
| REQ-ROUTE-12 | A grant is judged when the edge first verifies it. It stays valid if the delegation it was made under later ends. | X-18.3 | Let a delegation expire, then use the address | no card yet |
| REQ-ROUTE-13 | The edge refuses a grant with a lower serial number than the one it holds, one with the same number and other content, and one more than 1,000 higher. The refusal names the highest number it holds. | RT-10; X-5.1, X-15.8 | One case for each | no card yet |
| REQ-ROUTE-14 | A grant for an address is refused unless its domain is active. | RT-10; ADR-013 | A claim in an unknown and in a retired domain | no card yet |
| REQ-ROUTE-15 | An install holds at most 5,000 aliases. Deleted ones count. | X-5.1; ST-18 | Claim one alias too many | T47 |
| REQ-ROUTE-16 | One account holds at most a set number of aliases, deleted ones included. Number not set. | RT-10; FX-11; ADR-013 | Claim one alias too many | T47 |
| REQ-ROUTE-17 | The edge keeps a record of who holds an address after the address is stopped. Stopping an address and then claiming it for another account fails. | H32; X-1.1, X-12.3; ADR-013 | Stop, then claim | no card yet |
| REQ-ROUTE-18 | With its receipt a member's client gets the list of its own addresses and their state. It warns about every difference the member did not sign, also when an address was moved away and back. | X-1.7, X-19 | Change each field between two checks | no card yet |

### Sending

| Id | Requirement | Source | How it could be verified | Cards |
|---|---|---|---|---|
| REQ-SEND-1 | The sending device signs every outgoing message. The signature covers the account, the device, the submission id, the earliest sending time, the sender, every recipient with blind copies included, and the content. | Directive, "Identity"; H30; ADR-018 | Change each field after signing | T24, T25 |
| REQ-SEND-2 | The edge makes all its checks before it signs for the domain, and also before it delivers to another member of the same install. | Directive, "Identity"; H30; X-11 | Every refused case below, for an outside and for a local recipient | T24 |
| REQ-SEND-3 | The edge refuses a message whose device is not in the account's current device list, or is stopped, or whose account is suspended or is not the one named with the message. | Directive, "Identity"; H30, H33; ADR-018 | One case for each | T24 |
| REQ-SEND-4 | Permission to send is explicit for each address, aliases included. Being allowed to receive on an address gives no permission to send from it. | Directive, "Identity"; H30; ADR-018 | Send from a receive-only alias | T24 |
| REQ-SEND-5 | A catch-all gives reception only. Sending from an address under it needs a grant for that address. | Directive, "Identity"; H30; ADR-018 | Send from an address under one's own catch-all | T24 |
| REQ-SEND-6 | Both the envelope sender and the visible author must be addresses the account may send from. A message has exactly one `From` field with one address, and a `Sender` field that is absent or equal to it. | Directive, "Identity"; H30; ADR-018 | Two `From` fields, two addresses, another `Sender` | T24 |
| REQ-SEND-7 | The edge delivers to exactly the signed list of recipients, at most 100. It refuses a message that still carries a `Bcc` field. | Directive, "Identity"; H30; ADR-018 | A changed list; a `Bcc` field | T24 |
| REQ-SEND-8 | The edge refuses a message whose content differs from what was signed, or that was opened with another key than the signed one. | Directive, "Identity"; H30; ADR-018 | A changed body; another submission key | T13, T24 |
| REQ-SEND-9 | The edge never sends before the signed earliest sending time. | H30; ADR-018 | A vault that passes a held message on early | T24 |
| REQ-SEND-10 | A submission id the edge already holds is answered from its record, before any other check. Nothing is sent again. | Directive, "Identity"; X-26.2 | Repeat a sent message, also after its device was stopped | T24 |
| REQ-SEND-11 | The edge enforces the limits on outgoing mail for each account and for the install, and keeps the counters through a restart. The vault keeps no such counter. | Directive, "Identity"; H30; ADR-018 | Reach a limit, restart, try again | T42 |
| REQ-SEND-12 | A message over the outgoing size limit is refused. Number not set. | X-5.2, X-26.3; ADR-018 | A message one byte too large | T24 |
| REQ-SEND-13 | When the outgoing queue on the edge is full, the edge defers and the message stays on the vault. Number not set. | X-5.2, X-26.3; ADR-018 | Fill the queue | T23, T24 |
| REQ-SEND-14 | The edge records each recipient's outcome on disk before it goes on to the next. After a restart it does not send again to a recipient whose success is recorded. | Directive, "Identity"; H30; ADR-018 | Kill the program at each step | T24 |
| REQ-SEND-15 | When a seal epoch ends, the vault marks each message that the edge had accepted and that has no final outcome as "outcome unknown". None is sent again unless the sender asks. | X-26.1 | End an epoch with messages in each state | T25 |
| REQ-SEND-16 | A message that no edge had accepted, sealed to a key the edge no longer holds, fails with `key-expired`. The client seals it again to the new key. | X-26.1; SG-13 | Hold a message until its key is destroyed | T13, T25 |
| REQ-SEND-17 | When the edge starts without its record of outgoing mail, it destroys all submission keys and issues a new one. | SG-10; ADR-006 | Remove the record and start | T13, T24 |
| REQ-SEND-18 | Only a device of the member can send as that member. No signature of an administrator or an owner is accepted for a message. | Directive, R-36 and "Identity"; H10, H30; ADR-018 | A message signed by each of them | T24 |
| REQ-SEND-19 | Notices that the system itself writes use a fixed text, come from `mailer-daemon` at the domain and are signed as the install, except the one sent when the keys cannot be unsealed. No grant can give that address permission to send. | SG-15; ADR-018 | A grant for that address; the text of each notice | T24 |
| REQ-SEND-20 | Each refused message is written to the edge's audit log with the check that failed. Entries are limited for each account and hour, and further refusals are counted in one entry. Number not set. | X-5.2; H30; ADR-018 | A flood of refused messages | T24 |

### Devices

| Id | Requirement | Source | How it could be verified | Cards |
|---|---|---|---|---|
| REQ-DEVICE-1 | A stop on a device goes to the edge at once, and again in every snapshot. The edge then refuses the device's messages and ends those still in its queue. | Directive, "During an outage"; X-12.4 | Stop a device that has queued mail | T15, T24 |
| REQ-DEVICE-2 | The edge ends a stop on a device only when a newer device list, signed with the account's identity key, lists the device as active. The vault's word is not enough. | X-12.4 | A lift by the vault, and a newer list | T15 |
| REQ-DEVICE-3 | When a member revokes a device as stolen, the client asks for the recovery words and makes a reset in the same step. A member without the words is told that the revocation depends on an honest vault, and that the sure remedy is a new account. | H43; X-22.3 | Revoke with and without the words | no card yet |
| REQ-DEVICE-4 | After a reset, the edge refuses key bundles, device lists and messages signed under the old identity key, even when the vault passes them on. | H43; X-7.1, X-22.4 | Replay each of them | T24, T33 |
| REQ-DEVICE-5 | The server never restores a device that it revoked. The device returns only through a device link or recovery. | X-6 | Try to undo a revocation | T22, T34 |

### Administrators and suspension

| Id | Requirement | Source | How it could be verified | Cards |
|---|---|---|---|---|
| REQ-ADMIN-1 | An administrator may suspend an account. The role gives no authority to read its mail, add a device to it or send as its member. | Directive, R-36; H10; ADR-017 | Try each with the widest delegation | T34 |
| REQ-ADMIN-2 | Suspension blocks the account's sessions on the vault and its sending on the edge. Its incoming mail is still accepted, sealed and stored. | H33; X-6 | Suspend, then log in, send and receive | T24, T34 |
| REQ-ADMIN-3 | Lifting a suspension restores the same state as before. | H33; X-6 | Compare before and after | T34 |
| REQ-ADMIN-4 | A suspension goes to the edge at once and in every snapshot. It ends only by an explicit lift. | X-25.3 | A snapshot that leaves it out | T15 |
| REQ-ADMIN-5 | Messages of a suspended account that are queued on the edge are held. They go out when the suspension is lifted, or fail when the queue's ordinary time limit runs out. | X-25.3 | Suspend with mail in the queue | T24 |
| REQ-ADMIN-6 | An administrator can create a member's account under a delegation, with a first address that never had a holder and that may send. | X-18.1 | Create one, then send from it | T34 |

### Accepting, keeping and delivering mail

| Id | Requirement | Source | How it could be verified | Cards |
|---|---|---|---|---|
| REQ-DELIVER-1 | While a message arrives, the edge writes it to disk only in encrypted form. The key is made for that message, exists only in the locked memory of `edge-smtpd`, and never goes to another process. | Directive, "Delivery"; H30; ST-07; ADR-019 | Search disks, journals and core files for the key and the text | T12, T14, T31 |
| REQ-DELIVER-2 | Staged bytes are removed when the message is committed, rejected or abandoned, and when `edge-spool` or `edge-smtpd` starts. A session whose staged bytes were removed gets `451`. | ST-08; ADR-019 | Each case, and a kill during `DATA` | T12, T14 |
| REQ-DELIVER-3 | The edge answers `250` only after one durable commit record covers every accepted recipient. | Directive, "Delivery"; H30; ADR-019 | A crash at every step with two recipients | T12, T14 |
| REQ-DELIVER-4 | A definite rejection leaves nothing to deliver. A half-written commit record counts as absent. | Directive, demonstration 2; ST-04; ADR-019 | A cut inside the commit record | T14 |
| REQ-DELIVER-5 | Delivery to the vault reads only committed mail. | Directive, "Delivery"; H30; ADR-019 | Pieces on disk with no commit record | T14, T15 |
| REQ-DELIVER-6 | A record that the commit record lists, and that is gone without a mark that it left, is reported as lost. It is never assumed to be delivered. | ST-04; ADR-019 | Delete one record from the disk | T14 |
| REQ-DELIVER-7 | The vault keeps the id of every delivery, also after the message is deleted, with no age limit. A known id is acknowledged before any quota check, and nothing is stored again. How long an id must be kept is a number not set. Until it is, none is removed. | X-13.1, X-28.1; ADR-019 | Lose an acknowledgement, then an outage of more than 30 days; a full mailbox; a deleted message | T16, T17 |
| REQ-DELIVER-8 | Accepted mail is never deleted because of its age. It leaves the spool only when the vault acknowledges it or when delivery fails for good. | Directive, "Delivery"; H30; X-13.3 | Mail older than 14 days | T14 |
| REQ-DELIVER-9 | Delivery fails for good only when the account no longer exists or the record is damaged on the edge's disk. A full mailbox or a suspended account is never a reason. | X-13.3 | One test for each case | T14, T17 |
| REQ-DELIVER-10 | When delivery fails for good, the sender gets a notice, unless the return path is empty or can no longer be opened. The removal is always written to the audit log. | Directive, "Delivery"; H30; X-13.3 | Each of the three cases | T14, T24 |
| REQ-DELIVER-11 | The return path of each message in the spool is stored sealed to a key of the edge. | Directive, "Delivery"; H30; ADR-019 | Search the spool for the address | T13, T14 |
| REQ-DELIVER-12 | Failure notices to one return path are limited. At the limit further notices wait, and none is dropped. Number not set. | X-5.2, X-26.4; ADR-019 | Many failures with one return path | T24 |
| REQ-DELIVER-13 | Every accepted message can be accounted for as delivered, still in the spool, returned to its sender, or removed with an audit entry and no notice. | Directive, demonstration 1; X-28.2 | Count after an outage | T14, T31 |
| REQ-DELIVER-14 | The edge keeps the id, account and time of every record it handed to the vault. For how long is a number not set. The starting value is 35 days. | X-15.6; ADR-019 | Read the list after deliveries | T15 |
| REQ-DELIVER-15 | A message travels to the vault in body pieces of at most 256 KiB, and no frame is larger than 1 MiB. | X-5.1; ADR-019 | A frame that is too large | T15 |
| REQ-DELIVER-16 | The vault accepts or refuses a record before any part of its body is sent. A refusal delays only that account's mail. | ST-15; ADR-019 | A full mailbox beside another account | T15, T17 |
| REQ-DELIVER-17 | At most 4 records are on their way to the vault at once, and at most one for any one account. | ST-15; X-5.1; ADR-019 | Many records waiting for two accounts | T15 |

### Limits on receiving

| Id | Requirement | Source | How it could be verified | Cards |
|---|---|---|---|---|
| REQ-LIMIT-1 | The edge never holds a whole message in memory. | Directive, "Delivery"; H30; ADR-019 | Memory while large messages arrive | T12 |
| REQ-LIMIT-2 | The sealed copies of one message hold at most 512 MiB. The edge refuses each recipient beyond what fits at the announced size, with `452 4.5.3`. With no announced size it reckons with 50 MB, so eight recipients fit. | X-5.1, X-5.3, X-28.3 | Nine recipients, with and without an announced size | T12 |
| REQ-LIMIT-3 | The edge gives the permanent refusal `552 5.3.4` for size only when the sealed copy for one recipient exceeds a cap that does not change. | X-5.3; ST-16 | A message too large for one recipient, and one that may fit later | T12 |
| REQ-LIMIT-4 | One sender network may hold at most 5% of the spool or 512 MiB, whichever is larger. Above that the reply is `452 4.3.1`. | X-5.1; ADR-008 | Fill one network's part | T12, T14 |
| REQ-LIMIT-5 | Staging has a limit in bytes. When it is used up, the edge reads to the end of the message, discards it and answers `452 4.3.1`. Number not set. The starting value is one eighth of the spool limit. | Directive, "Delivery"; X-5.2, X-5.3 | Fill staging | T12, T14 |
| REQ-LIMIT-6 | One sender network may use only part of staging. Number not set. The starting value is a quarter. | X-5.2; ADR-019 | One network against a second one | T12, T14 |
| REQ-LIMIT-7 | Each account has a share of the spool, and the shares add up to at most the spool limit. An account over its share gets `452 4.2.2`. Number not set. The starting value is the limit divided by the number of accounts. | Directive, "Delivery"; X-5.2, X-5.3; ADR-019 | Fill one account's share | T12, T14 |
| REQ-LIMIT-8 | A message that would take one of its recipients over the share is refused whole with `452 4.2.2`. The share counts sealed bytes with their padding, and bytes still being written. | ST-06; ADR-019 | Two recipients, one nearly at its share | T12, T14 |
| REQ-LIMIT-9 | Mail for a mailbox flagged as full gets `452 4.2.2` when the recipient is named. The edge also sets the flag when the vault refuses a record as over quota. | ST-06; ADR-019 | Fill a mailbox between two snapshots | T12, T15 |
| REQ-LIMIT-10 | The edge verifies at most a set number of signatures for each message. Number not set, and what happens at the limit is not decided. | Directive, "Delivery"; X-5.2; FX-25 | A message with many signatures | T10 |
| REQ-LIMIT-11 | The edge makes at most a set number of DNS queries for each message. Number not set, and what happens at the limit is not decided. | Directive, "Delivery"; X-5.2; FX-25 | A message that asks for many lookups | T10 |
| REQ-LIMIT-12 | The default spool limit is 1 GiB for each account and at least 8 GiB. | X-5.1; ADR-008 | The configuration that `init` writes for 2, 8 and 50 accounts | T14, T44 |
| REQ-LIMIT-13 | The spool has its own filesystem, which survives a new edge image. A full spool cannot block a snapshot or a pin change. If a write fails for lack of space before the commit, the reply is `452 4.3.1`. | ST-09; ADR-008 | Fill the filesystem; install a new image | T14 |
| REQ-LIMIT-14 | `init` refuses a spool limit that leaves no room for staging, the outgoing queue and a fixed reserve. The size of the reserve is a number not set. | ST-09; ADR-008 | A limit that is too large | T44 |

### Durability

| Id | Requirement | Source | How it could be verified | Cards |
|---|---|---|---|---|
| REQ-DURABLE-1 | The owner-signed configuration says which durability an install has, `pilot` or `primary`. The pilot runs as `pilot`. | H37; X-13.4 | Read the pilot's configuration | T27 |
| REQ-DURABLE-2 | Under `primary` the edge answers `250` only after a second store has confirmed that it holds the sealed records and the commit record. Without that in time it answers `451`. The time limit is a number not set. | Directive, "Durability"; H37; X-13.4 | Stop the second store | no card yet |
| REQ-DURABLE-3 | The second store shares no disk, host or provider account with the edge's volume. | H37; X-13.4 | Inspection of the set-up | no card yet |
| REQ-DURABLE-4 | Under `primary`, accepted mail survives the loss of the edge's volume, even while the vault is away. | Directive, "Durability"; H37 | Destroy the volume after `250`, with the vault off | no card yet |
| REQ-DURABLE-5 | Inbound mail in the spool can still be read by its recipient after the edge loses its TPM. A commit record holds no address. | X-13.2 | Open a spooled record without any key of the edge; search a commit record | T14 |
| REQ-DURABLE-6 | The edge's record of outgoing mail is encrypted under a key in the TPM-sealed key file. | X-13.2; ADR-018 | Search the disk for a recipient's address | T13, T24 |
| REQ-DURABLE-7 | If the TPM is lost and a message in the spool later fails for good, no notice is sent, and the removal is written to the audit log. This exception is accepted for the pilot only. | H41; X-13.3; ADR-015 | Lose the TPM, then delete the account | T14, T24 |

### The edge's own keys

| Id | Requirement | Source | How it could be verified | Cards |
|---|---|---|---|---|
| REQ-KEYS-1 | The edge's private keys are sealed to a TPM, tied to the approved start-up state. A copy of the disk alone cannot unlock them. | Directive AF-06; H25; ADR-015 | Start a copy of the disk on another machine | T13 |
| REQ-KEYS-2 | The edge restarts with nobody present and without the vault. | Directive AF-06; H25; ADR-015 | A reboot with the vault off | T13 |
| REQ-KEYS-3 | There is no other way to unlock the keys: none kept in plain form, none released by the vault. If unsealing fails, the edge answers nothing on port 25 and alerts the operator. | Directive AF-06; H25; ADR-015 | A changed start-up state | T13 |
| REQ-KEYS-4 | A signed update keeps the keys usable, and an older signed release still unlocks them. Any other change to the start-up software does not. | H25; X-13.6; ADR-015 | A signed update, an older release, an unsigned change | T13, T45 |
| REQ-KEYS-5 | `init` refuses a host that has no TPM. `doctor` proves that keys can be sealed and unsealed across a reboot before the edge goes live. | H25; ADR-015 | A host without a TPM; a real reboot | T44 |
| REQ-KEYS-6 | A power cut while the key file is replaced leaves a file that still unseals. | ST-17; ADR-015 | A cut at each step | T13 |
| REQ-KEYS-7 | After the edge's hardware is replaced, the operator can bring the edge back. The rules for how are open. | Directive AF-06; H25 | Replace the hardware under a running install | T13, T44 |
| REQ-KEYS-8 | The key service does key operations only. Reading messages and sorting spam happen in other processes. | Directive, "Scope"; H30; ADR-020 | `check-layers` on `edge-keyd` | T01, T13 |

### Owners

| Id | Requirement | Source | How it could be verified | Cards |
|---|---|---|---|---|
| REQ-OWNER-1 | An owner key is made on a device that the owner controls and keeps for this. It is never on the vault or the edge. `init` takes only the public key. | Directive, R-04 and R-05; H28; ADR-014 | Search the vault and the edge after set-up | T44 |
| REQ-OWNER-2 | The owner verifies the fingerprint of the edge through an independently authenticated channel, not through the vault. | Directive, R-04 and R-05; H28 | A vault that shows another fingerprint | no card yet |
| REQ-OWNER-3 | There is a separate, offline procedure to recover the owner role. Its rules are open. | Directive, R-04 and R-05; H28 | Lose the owner's device and follow the procedure | no card yet |
| REQ-OWNER-4 | A new owner gains no access to members' mailbox keys. | Directive, R-04 and R-05; H28 | Change the owner, then try to open a member's mail | T34 |
| REQ-OWNER-5 | The edge refuses a configuration whose version is more than 1,000 above the one it holds. | X-5.1 | A version that is too high | T27 |
| REQ-OWNER-6 | When an install is founded again, a member keeps every key through a special invite, and the client says that the root of the install is changing. A reset with new words follows, and a member without the old words is told that recovery no longer works. | X-7.6, X-28.6 | Found an install again with an existing member | T37 |

### Pins and receipts

| Id | Requirement | Source | How it could be verified | Cards |
|---|---|---|---|---|
| REQ-PIN-1 | The edge pins a new account's identity key only with two things: a grant that creates the account, and a statement signed with the key of its invite. It accepts one such statement for each grant. | H28; X-7.1; ADR-001 | Either one missing; a second statement | T33, T37 |
| REQ-PIN-2 | The edge refuses a grant that creates an account which already has, or ever had, a pin. | X-7.6 | A second grant for one account | T33 |
| REQ-PIN-3 | Each later link of a pin chain names the one before it, and the edge accepts one link for each position. | X-7.1 | A second link for one position; a wrong hash | T33 |
| REQ-PIN-4 | Only the key made from the member's recovery words can sign a reset. An owner, an administrator, the vault and the current identity key cannot. | H34; X-7.1, X-7.2 | A reset signed by each of them | T33 |
| REQ-PIN-5 | A device that enrols checks the edge's receipt, and that the first link of the pin chain is its own. It does not finish otherwise. | H28; X-7.5; ADR-001 | A receipt for another key | T33, T37 |
| REQ-PIN-6 | A client warns when its pin chain has grown and it did not make the change, and when it sees a seal epoch it has not seen before. | X-7.5 | Both cases | no card yet |
| REQ-PIN-7 | A key bundle lives at least 60 days. A client renews it when it is older than one third of its lifetime. | SG-13; ADR-002 | A shorter lifetime in the configuration; a renewal | T33 |
| REQ-PIN-8 | The edge refuses a key bundle whose version is more than 1,000 above the one it holds. | X-5.1; ADR-002 | A version that is too high | T33 |
| REQ-PIN-9 | When the vault reports that the edge is out of reach, the client shows "edge unreachable" with the date of its last receipt, until a fresh receipt arrives. | X-28.9; SG-18; ADR-001 | A vault that only claims the edge is back | no card yet |

### Signatures

| Id | Requirement | Source | How it could be verified | Cards |
|---|---|---|---|---|
| REQ-SIG-1 | Every signature whose form this project defines covers a label for its purpose, the id of the install and every field, each with its length. A signature made for one purpose or one install is refused for another. | X-14, X-27.1, X-27.2, X-27.4; ADR-003 | Known-answer vectors for each label; swapped labels and installs | T03 |
| REQ-SIG-2 | When one object names another by its hash, the hash leaves the signatures out, so that signing again does not change it. | X-27.3 | Sign an object twice | T03 |

### Login and recovery

| Id | Requirement | Source | How it could be verified | Cards |
|---|---|---|---|---|
| REQ-LOGIN-1 | A password alone opens no stored mail and adds no device. | Directive, R-06; H29; ADR-017 | Log in with the password and nothing else | T21, T22 |
| REQ-LOGIN-2 | The vault holds exactly one wrapped copy of an account key, the one under the member's recovery words. | H10, H29; ADR-017 | Count the copies after enrolment | T03, T22 |
| REQ-LOGIN-3 | A new device is admitted only by a device the member already trusts, or by the recovery words. | Directive, R-06; H29; ADR-017 | Every other way is refused | T22, T37 |
| REQ-LOGIN-4 | A device link is refused unless the same connection has completed a password login. | X-10.1 | A link without a login | T22, T37 |
| REQ-LOGIN-5 | In a device link the trusted device checks that the new device's keys are signed with the link's own key, before it hands over anything. | X-10.1 | A vault that swaps a key | T22, T37 |
| REQ-LOGIN-6 | A new or recovering device takes the install's root of trust from the trusted device or from its recovery data, never from what the vault says. | X-10.1, X-10.2, X-10.3 | A vault that names another roster | T22, T37 |
| REQ-LOGIN-7 | A forgotten password is replaced only with the recovery words. An administrator cannot reset it. | H36; X-10.4 | A reset by an administrator | T21, T34 |
| REQ-RECOVERY-1 | Recovery needs only the member's recovery words. The recovered device then sets a new password. | Directive, R-06; H29, H36; X-10.4 | Recover with a forgotten password | T22 |
| REQ-RECOVERY-2 | Enrolment is complete only when the member has entered the recovery words again and they gave the same keys. Until then nothing leaves the device and the invite stays unused. | Directive, R-06; H29; RC-06; ADR-017 | Skip the step; enter a wrong word | T37 |
| REQ-RECOVERY-3 | The vault marks an account active only after one call signed with the recovery identity key. | RC-06; X-27.8 | A call signed with another key | T22, T37 |
| REQ-RECOVERY-4 | Recovery words are replaced only by a reset, which needs the old words. A member who has lost them moves to a new account. | H34; X-7.3, X-7.4 | Try to replace them with a device alone | T22, T33 |
| REQ-RECOVERY-5 | After recovery from a loss, the client makes a reset while it still has the words. | X-7.3 | Recover after losing every device | no card yet |
| REQ-RECOVERY-6 | Every other device of the account shows a notice when a device is added through recovery or a reset is made. | X-7.4 | Do both and look at another device | no card yet |
| REQ-RECOVERY-7 | The onboarding text says in plain words that losing every device and the recovery words can mean losing the mailbox for good. | Directive, R-06; H29; ADR-017 | Check the text | no card yet |
| REQ-RECOVERY-8 | The onboarding text also says that lost words cannot be replaced, and that a member who has a device but neither words nor password can add no other device. | H34; X-7.4, X-28.7 | Check the text | no card yet |
| REQ-RECOVERY-9 | No organisation recovery key exists in V1, and no administrator holds a copy of a member's recovery key. | Directive, R-36; H10; ADR-017 | Search the database layouts and the methods | T22, T32, T34 |

### Restoring the vault from a backup

| Id | Requirement | Source | How it could be verified | Cards |
|---|---|---|---|---|
| REQ-RESTORE-1 | A restored vault always starts restricted. | Directive, demonstration 4; X-15.1; ADR-007 | Restore the newest backup | T30 |
| REQ-RESTORE-2 | A restricted vault serves no account to any device. It sends the edge only acknowledgements, reconciliation data, a later expiry for the snapshot, and the lift. | X-15.2, X-25.1 | Try every other call and frame | T15, T20, T30 |
| REQ-RESTORE-3 | While the vault is restricted it refuses no delivery for good, and the edge treats no refusal as final. | X-15.2 | Mail for an account made after the backup | T15, T17 |
| REQ-RESTORE-4 | Until the lift the edge keeps its own records. It accepts nothing from the vault that lowers a number or a version or removes a stop. A renewed snapshot changes no route. | X-15.3, X-25.2 | An old snapshot from a restored vault | T15 |
| REQ-RESTORE-5 | The edge sends the restored vault the signed records, stops and suspensions it holds. The vault checks the signed ones and takes those newer than its own. | X-15.3, X-25.4 | A grant and a stop made after the backup | T15, T30 |
| REQ-RESTORE-6 | Until the lift the edge answers `451` for every address on which its records and the vault's differ. | Directive, demonstration 4; X-15.3 | A retired and a moved address | T12, T15 |
| REQ-RESTORE-7 | Only a statement signed by an owner key ends the restriction. The vault and the edge both check it, and the vault refuses one made under an older roster. | X-15.4 | A removed owner key; an old roster | T15, T30 |
| REQ-RESTORE-8 | The owner's tool shows how the vault's records and the edge's differ, stops and suspensions included. | X-15.4, X-25.4 | A stop and a suspension on one side only | no card yet |
| REQ-RESTORE-9 | The number and hash of the newest backup are kept outside the backup, on the edge and in the owners' clients. A restore names the gap when it is given an older backup. | Directive, demonstration 4; X-15.5; ADR-007 | Restore the backup before the newest | T15, T30 |
| REQ-RESTORE-10 | A device revoked after the backup gets no session on the restored vault. The vault takes device lists and stops from the edge before it admits any device. | Directive, demonstration 4; X-12.5, X-15.2 | Revoke, then restore | T22, T30 |
| REQ-RESTORE-11 | An account stays suspended until the lift if either side holds it suspended. | X-25.4 | A suspension on one side only | T15, T30 |
| REQ-RESTORE-12 | A restored vault sends nothing from its restored queue of outgoing mail. | X-15.7 | A message that was held at the backup and cancelled later | T25, T30 |
| REQ-RESTORE-13 | Mail that the vault confirmed after its last backup is lost in a restore. The restore reports the time span and lists what is missing. This is accepted for the pilot only. | H38; X-13.5, X-15.6 | Deliver after a backup, then restore | T30 |
| REQ-RESTORE-14 | After a lifted restore the next backup has a number above the recorded one, and says which backup the vault was restored from. | X-15.5; ADR-007 | The first backup after a restore | T30 |
| REQ-RESTORE-15 | The signature on the list of one account's backup is refused on the list of the whole install, and the reverse. | X-27.5; ADR-007 | Swap the two | T30 |

### Scope of the first version

| Id | Requirement | Source | How it could be verified | Cards |
|---|---|---|---|---|
| REQ-SCOPE-1 | A push carries no content: no sender and no subject, sealed or not. The device shows "New message" and fetches. | Directive, "Scope"; H30; ADR-020 | Capture a push at a mock relay | T26, T40 |
| REQ-SCOPE-2 | Neither the vault nor a client fetches remote images. | Directive, "Scope"; H30; ADR-020 | Open a message with a remote image | T46 |
| REQ-SCOPE-3 | When a member marks mail as junk, only the message moves. Nothing about its content goes to the edge. | Directive, "Scope"; H30; ADR-020 | Watch the link while marking junk | T11, T43 |
| REQ-SCOPE-4 | V1 offers no passkey, neither to log in nor to unlock mail. | H18; X-10.4 | Search the login methods | T22 |
| REQ-SCOPE-5 | V1 has no web client. | H40 | Nothing serves one, on the vault or the edge | T20, T29 |
| REQ-SCOPE-6 | V1 does not support the edge and the vault on one server. | H14; ADR-020 | `init` offers no such set-up | T44 |
| REQ-SCOPE-7 | V1 has a command-line client. It is built in milestone M2, and the pilot uses it. | Directive AF-07; H26, H40; ADR-020 | Enrol, receive and send with it | no card yet |
| REQ-SCOPE-8 | The documentation says that the running edge handles ordinary mail in plaintext and that the vault keeps some metadata. Nothing advertises universal end-to-end encryption. | Directive, "Scope"; H30; ADR-020 | Check the published texts | no card yet |
| REQ-SCOPE-9 | Test keys are disposable. `init`, the edge and the clients refuse to pin a key from the public list of test keys, and CI checks that the list is complete. | Directive, "Design starts now"; H26; ADR-020 | Use a listed key in each; add an unlisted one | T01, T33, T44 |

### The five demonstrations

The directive requires these before the pilot, on the selected hardware.

| Id | Requirement | Source | How it could be verified | Cards |
|---|---|---|---|---|
| REQ-DEMO-1 | The vault is disconnected just before the daily refresh, and the edge is rebooted on day three. The edge receives through hour 336 at the published load. After reconnection it empties its spool while new mail arrives, and every accepted message is accounted for. The published load is a number not set. | Directive, demonstration 1; X-4.5, X-28.2 | The demonstration itself | T31 |
| REQ-DEMO-2 | A write for two recipients is interrupted at every commit boundary. A definite rejection leaves no delivery work. An acknowledged message recovers both recipients. A lost vault acknowledgement creates no duplicate. | Directive, demonstration 2 | The demonstration itself | T14, T15, T17 |
| REQ-DEMO-3 | With two accounts and a catch-all, no receive-only alias, revoked device, administrator or owner key can send as another member. The revoked device is tried three ways: with an honest vault, with a vault that passes its messages on, and after a reset. | Directive, demonstration 3; X-1.6, X-22.4 | The demonstration itself | T24 |
| REQ-DEMO-4 | An old backup is restored after a device was revoked and an address retired. The older state is detected from an independent record. If freshness cannot be shown, sensitive actions are restricted and uncertain routes deferred until trust is restored. | Directive, demonstration 4; X-15 | The demonstration itself | T30 |
| REQ-DEMO-5 | One mailbox is filled while slow, large messages arrive. The other account still receives within measured limits. After a restart during partial outgoing delivery, the recorded successes are still there. The limits are numbers not set. | Directive, demonstration 5; ADR-019 | The demonstration itself | T14, T24, T31 |

## Not yet requirements

These are open, so they have no id.

**Reopened by the review of the fixes:**

- edge rebuild: rules reopened by the review of the fixes (VA-01, VA-02, VA-03, VA-06);
- delayed owner roster and first setup: rules reopened (VA-04, VA-05);
- other rules left out because they rest only on the reopened rulings: when a delegation or a configuration ends after its signer
  is removed (X-8); the owner's sheet, and the outcome when a stolen owner key and the sheet cancel each other (H35, X-8); which
  keys the vault pins an edge by (X-16); the password login before a release, a reset that waits for the edge, linking devices again
  after a reset, and how messages of a restored queue are marked (X-29).

**Open decisions** (`adr/000-decisions.md`): H1 licence of the project's own code; H2 storage; H3 OpenPGP library; H4 encryption of
metadata; H6 how devices reach the vault; H7 vault platform; H8 content encryption; H9 account ceiling; H11 relay sign-up; H12
opening the repository; H15 the edge's host; H16 whether the spec permits the pilot before the audit; H17 the pilot's domain and
accounts; H19 the goal line; H20 the audit and the cryptographer; H21 the device for the owner key; H22 accepting the decision
records and the change requests; H23 carrying primary mail; H39 who holds the key that signs releases.

**Open questions of the second review** (`spec/review/second-review/resolutions.md`):

- the published load of demonstration 1;
- the design of the second store for primary mail, which must also keep the return path (H37, H41);
- a rule by which the edge keeps mail until a signed backup covers it, before primary mail (H38);
- what unlocks the login service's secret (`ServerSetup`) on the vault;
- the order of recovery when the vault and the edge are both lost;
- what the edge does at the limits on signatures and on DNS queries;
- the reply for an address with a holder in a retired domain, and the enhanced codes of two `451` replies;
- the names of the vault's handshake frame, the suspension frame and its lift;
- a signing key for each device (after V1);
- a delayed release for an address whose sending holder cannot sign (before primary mail).

**Defaults that only a proposed record gives.** No decided row and no ruling states them, so they wait for H22:

- the 90-day lifetime of a key bundle, its upper limit and its warnings before expiry (ADR-002);
- the 7-day limit on a held message and the 21 days a submission key is kept (ADR-006);
- the fields of a backup's list, the key that signs it, and the sealed backup of the vault's identity key (ADR-007);
- the thresholds at which `doctor` warns about spool cover (ADR-008);
- one-time client certificates for invites, links and recovery in public mode, and their limits (ADR-009);
- the "local submission" mark on mail between members (ADR-011);
- the reserved address names, the 90-day limit on a delegation, and the salted form of addresses in grants (ADR-013);
- the number of owners who must sign a roster (ADR-014);
- at most 16 devices for each account (ADR-017).
