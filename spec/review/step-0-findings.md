# Step 0: review findings

Spec B11.3 step 0, point 5: the architect critiques the spec, then one fresh reviewer hunts for
contradictions, unbounded inputs, crypto misuse, cross-account leaks and untestable requirements. Each
finding is resolved or recorded.

- **Part 1** is the architect's own critique (AF-nn), written before the reviewer reported.
- **Part 2** is the independent reviewer's findings (R-nn) and what was done with each. The reviewer's
  full report is `step-0-reviewer-report.md`.

**Numbering.** AF-nn (architect's finding) and R-nn (reviewer's finding) are this review's own lists.
The spec already uses S-nn, F-nn and I-nn for the findings of its earlier reviews, which are different
lists. Part 1 was first numbered S-nn and was renumbered to AF-nn to avoid that clash. The reviewer's
report was written before the change and still says S-nn for Part 1's findings.

**Status words.** *ADR*: a proposed record answers it, pending the CEO's acceptance. *Artefact*: recorded;
the named design artefact must fix it. *CEO*: needs a decision that is the CEO's.

## Part 1: the architect's critique

### Summary

| Severity | Count | Findings |
|---|---|---|
| Critical | 1 | AF-05 (raised from high after the independent review) |
| High | 7 | AF-01 to AF-04, AF-06, AF-07, AF-11 (AF-11 raised from medium) |
| Medium | 19 | AF-08 to AF-10, AF-12 to AF-22, AF-26, AF-27, AF-29, AF-30, AF-32 |
| Low | 6 | AF-23, AF-24, AF-25, AF-28, AF-31, AF-33 |

Where the reviewer widened one of these findings, Part 2 says so, and the wider version is the one the
design artefact must fix.

Decisions only the CEO can make, each with a recommendation in its entry: **AF-01** (how long the edge
accepts mail during a vault outage), **AF-06** (how the edge's keys are protected at rest), **AF-07**
(the goal needs a client, and falls before the audit) and **AF-26** (a clean-room rule for source
excerpts inside reports). Part 2 adds three more.

### Critical and high

#### AF-01 · Contradiction · FR-3, B3.3, B5.1
**Problem.** FR-3 promises that the edge spools mail for at least 14 days while the vault is down. But a
Directory may be valid for at most 7 days (B5.1), only the vault can issue one, and without a valid
Directory the edge answers `451` (B3.2, B3.3). So during an outage the edge stops accepting new mail
after at most 7 days. Senders give up after about 5 more. A home vault that dies at the start of a
two-week holiday loses mail from about day 12.
**Proposed resolution.** Let a Directory be valid for the spool age plus 2 days (16 days), re-signed by
the vault daily. The cost is that a stale route can live that long during an outage, which matters less
if routes need grants (ADR-013). The reviewer (R-08) adds a second way: once grants decide routing, the
Directory's expiry need not gate acceptance at all. The alternative to both is to lower FR-3 to 6 days.
**Status.** CEO. ADR-008 is sized on the assumption that FR-3 stands.

#### AF-02 · Unbounded input · B1.3, B5.1
**Problem.** The edge must hold a whole message in memory before sealing it, because the DKIM and DMARC
verdict goes in a header at the front of the sealed text, and INV-1 forbids disk. B1.3 says as much: the
peak is "about one message plus 1 MB". Yet the budget is 96 MB plus 1.5 MB per session. With 270 sessions
at the ceiling, each allowed a 50 MB message, the worst case is about 13.5 GB against a budget of about
500 MB, with swap off. A few hundred slow senders can exhaust the edge's memory. This is the class of bug
the spec's own summary says to avoid.
**Proposed resolution.** One global budget for message bytes held in memory (for example 256 MiB,
configurable), charged as bytes arrive. When it is exhausted the edge stops reading from sockets and
answers `452 4.3.1` to a message that cannot get budget within a set time. No sender network may hold
more than a share of it. Restate the memory budget to include it. Test: 270 concurrent 50 MB messages,
resident memory stays inside the budget. The reviewer (R-07) proposes the better structural fix: move
the authentication results out of the front of the sealed text, into the envelope or a trailer, so that
the edge can seal as bytes arrive and never holds a whole message. It also asks for caps on the work
one message can cause: signatures verified, DNS queries, and seals per recipient (up to 1,700 signatures
for one message to 100 recipients).
**Status.** Artefact: `spec/requirements.md`, `spec/crypto.md`, task card T12. The change to the sealed
layout is for the B6.9 review.

#### AF-03 · Contradiction · B5.3, B1.3
**Problem.** A sealed record travels as one postcard frame of up to 72 MiB, with the body as an in-memory
byte vector, and four frames may be in flight. That is up to 288 MiB on the vault before a byte reaches
disk. The vault's whole budget is 120 MB plus 1.5 MB per open account. The spec marks the body
"streamed", which one frame cannot be.
**Proposed resolution.** Split delivery into a header frame, body chunks of at most 256 KiB, and an end
frame carrying the hash. Cap any frame at 1 MiB. The vault streams chunks straight into the temporary
blob.
**Status.** Artefact: `spec/evp.md`, `spec/wire/`. Replaces part of M-5.

#### AF-04 · Crypto · B5.2 step 7, B5.4, B6.11
**Problem.** Clients check the weekly submission key, the seal on every message and the sender
authentication results against the edge seal key. The spec says that key is "pinned through the signed
device list" but not how a client first learns it or who may announce a new one after a rotation. If the
vault delivers it, a compromised vault can hand out its own seal key, then its own submission key, and
read every message members send from then on.
**Proposed resolution.** The edge seal key of each epoch is listed in the owner-signed configuration, and
clients accept it only from there, with the owner key's fingerprint carried in the invite link.
**Status.** ADR-001, point 1, and ADR-014, point 5 (how the owner learns the true seal key, R-05).

#### AF-05 · Cross-account · B5.3, B5.4 · critical
**Problem.** The `Submit` frame carries a submission id and an opaque blob. Nothing tells the edge which
account is sending, and nothing ties the envelope sender or the `From` header to that account. A member
can send as a colleague, DKIM-signed by the organisation's key. Separately, anyone can seal to the public
submission key, so a compromised vault can originate mail as any member.
**Proposed resolution.** (1) `Submit` names the account, and `edge-out` refuses a message whose envelope
sender or `From` address is not routed to that account. (2) The sealed submission carries a signature by
a device key from the account's AIK-signed device list, which the vault relays and the edge checks
against the pinned AIK. Tests: a member sending as another is refused; a submission with no valid device
signature is refused.
**Status.** Artefact: `spec/evp.md`, `spec/crypto.md`. Point (2) is for the B6.9 review. The reviewer
rated this critical (R-01), and it is the one finding at that level. ADR-004, ADR-006 and ADR-011 now
depend on point (2). Outbound limits must move to the edge for the same reason (R-11).

#### AF-06 · Crypto, secrets at rest · B2.1 A3, B2.3, B3.1, B5.1
**Problem.** The Directory carries `dir_key` and `model_key`, and `edge-smtpd` reads the Directory from
disk. B2.3 says the keyed hash hides addresses "from disk and spool readers", but a disk reader gets the
key with the table. More widely, `edge-keyd` reads "the sealed key file", and nothing says what it is
sealed to. On a plain VPS, if the unsealing secret is on the same disk, the TLS, DKIM, edge-seal and
submission keys are all readable from a disk snapshot, and the mitigation claimed against adversary A3,
"no keys at rest on the edge", is not true.
**Proposed resolution.** (a) Keys never go in the Directory file. `edge-keyd` holds them and passes them
to the processes that need them, in memory. (b) Choose how the key file is unsealed. Either the vault
releases the unsealing key over EVP when the edge starts, which means an edge that restarts during a
vault outage cannot receive mail until the vault returns; or a virtual TPM where the host offers one; or
accept keys on disk and correct the threat model.
The reviewer (R-14) adds one more thing at rest on the edge: password-protected mail for outside
recipients (FR-9, B8) is served by `edge-public` for up to 30 days. That ciphertext is open to offline
guessing, and a static page cannot enforce the promised view limit.
**Status.** (a) Artefact: `spec/evp.md`, ADR-004, ADR-013. (b) CEO. Password-protected mail: Artefact,
`spec/threat-model.md`; move the ciphertext off the edge or correct A3.
**Recommendation for (b)** (judgment, medium confidence): the vault releases the unsealing key when the
edge starts, and a TPM is used where the host has one. It is the only choice that makes the spec's
claim against A3 true on an ordinary VPS. Its cost is real: an edge that reboots while the vault is down
accepts no mail until the vault is back. An operator who would rather keep mail flowing may choose keys
on disk in the signed configuration, with the warning shown. What would change this: evidence that edge
reboots during vault outages are common.

#### AF-07 · Gap in the plan · B0.1, B11.5, B6.9, B10.6
**Problem.** The goal is one real install, with at least two accounts, sending and receiving real mail by
2027-06-28. Two things stand between the plan and that goal. First, client applications are outside this
spec, and no task card builds anything that can enrol a device, read mail or send it. Second, the date
falls in week 26. The external audit is in weeks 27 to 34, and the spec requires both the audit and a
cryptographer's review before production use.
**Proposed resolution.** (1) Add a reference command-line client, built on the shared crates, as a task
card in M2. It is also the missing test driver for every client obligation in the spec, and T49 already
needs most of it. (2) Decide whether the first install is a pilot on a domain that carries nothing
critical, or whether the date moves behind the audit.
**Status.** CEO. Recorded for the CPO, since scope is theirs.
**Recommendation** (judgment, medium confidence): keep the date and call the first install what it is, a
pilot. It runs on the CEO's own household, on a domain that carries nothing critical, and is labelled
"before audit". The product is not called ready for others until the audit and the cryptographer's
review are done. And add the command-line client to M2, since nothing can be accepted without one. What
would change this: the amended decision records add work to M0 and to every client (pin chains, the
owner roster, typed grants, device links, daily receipt checks). That work has not been costed against
the date. If the design phase shows it does not fit, the date moves or scope is cut, and that is a
decision for the CEO with the CPO.

### Medium

#### AF-08 · Gap · B5.5 schema, B5.4, B5.6
**Problem.** Every row of `email` must have an edge signature and a seal epoch. But sent copies, drafts
and imported mail are sealed by the client and never pass the edge.
**Proposed resolution.** Give each stored message an origin, edge or client. Edge-origin rows need the
edge signature. Client-origin rows need a signature by a device key in the device list, under its own
label. `fsck` checks whichever applies.
**Status.** Artefact: `spec/account.sql`, `spec/crypto.md`. ADR-007 and ADR-011 rely on it.

#### AF-09 · Cross-account, metadata · B5.2 step 4, B5.3
**Problem.** One `delivery_id` is shared by every recipient of a message and stored in each account's
routing record. The vault, or a thief of its disks, can join accounts on it and learn who received the
same message, including blind copies. B2.3 does not list this.
**Proposed resolution.** Derive a separate id per account from the message id and the account, under an
edge key. State in the threat model that equal hour and size bucket still link messages loosely.
**Status.** Artefact: `spec/wire/`, `spec/threat-model.md`.

#### AF-10 · Gap · B5.3
**Problem.** The edge writes one spool file per recipient and answers `250` only when all are durable. If
it fails after some are in `ready`, it answers with a temporary error, the sender retries, and the
recipients already spooled receive the message twice. Deduplication uses the delivery id, which is new
on each attempt.
**Proposed resolution.** Commit the whole message's files together: write all to `tmp`, record an intent
that lists them, then rename. On restart an unfinished intent removes its files. Add the case to the
crash test in T14.
**Status.** Artefact: `spec/evp.md`, T14.

#### AF-11 · Unbounded input · B5.5, B5.3 · high
**Problem.** When an account is over quota, ingest fails and the vault sends `Nack`. The edge keeps the
mail and keeps accepting more for that account, for up to 14 days. One full mailbox can fill the spool
for everyone. The 5% cap is per sender network, not per recipient.
**Proposed resolution.** The vault tells the edge which accounts are over quota, and the edge answers
`452 4.2.2` at `RCPT`. Cap the share of the spool one recipient may hold. Give `Nack` distinct codes for
over quota, disk full and migration. The reviewer (R-12) adds the missing end state: a file that is
still undeliverable at 14 days cannot be bounced, because the sender's address is inside the envelope
sealed to the member. Either the spool header carries a return path sealed to the edge, so that a
bounce can be sent, or the loss is stated. Padding also lets a sender fill a quota with up to four
times fewer bytes than the vault stores.
**Status.** Artefact: `spec/evp.md`, error registry, `spec/requirements.md`.

#### AF-12 · Unbounded input · B5.2 step 6
**Problem.** Nothing limits devices per account, so the previews in one sealed record, and the
signatures `edge-keyd` makes for them, are unbounded.
**Status.** ADR-005: at most 16.

#### AF-13 · Unbounded input, gap · B5.1, FR-1
**Problem.** Several recipient rules are missing. No cap on rejected recipients per session, so
`550 5.1.1` is an address oracle that can be polled quickly. `+tag` addresses are required by FR-1 but
absent from the normalisation rule. The order of lookup for a catch-all is not given. Case-folding is
defined for ASCII only. `allowlist_hmac` is one blob with no stated meaning or size. The Directory has a
tested size but no hard limit.
**Proposed resolution.** Specify each. Suggested: after 5 unknown recipients in a session, `421` and
close; strip `+tag` before hashing; exact address, then catch-all; at most 64 allowed senders per alias;
at most 8,192 routes.
**Status.** Artefact: `spec/requirements.md`, T12.

#### AF-14 · Crypto · B6.1, B6.2
**Problem.** The ARK wrap's associated data joins fields with no length prefixes, and `factor_id` has no
fixed length, so two different inputs can produce the same bytes. Apart from the edge seal, no signature
has a stated context string, although the install identity key, the owner key, the AIK and the edge seal
key each sign several kinds of object. The label registry has no entry for the token hash of the spam
model.
**Proposed resolution.** Every MAC, KDF and signature input is a label followed by length-prefixed
fields. The registry lists every label, and a test fails if one is used twice or not at all.
**Status.** ADR-003 for the AIK; Artefact: `spec/crypto.md` for the rest. For the B6.9 review.

#### AF-15 · Gap · B5.3
**Problem.** The spec says the edge raises a "vault alert" in several places, but the protocol has no
frame for one. Nor is there a way for a new signed configuration to reach the edge, or for the edge's
audit entries, as opposed to the chain head, to reach the vault.
**Proposed resolution.** Add a bounded, rate-limited `Event` frame from edge to vault, a `Config` frame
from vault to edge, and the frames ADR-001, ADR-004 and ADR-013 need.
**Status.** Artefact: `spec/evp.md`.

#### AF-16 · Contradiction · INV-14, B5.8
**Problem.** INV-14 says the relay receives only `{handle, ct, prio, ttl}`. The protocol also sends the
install id and a signature with every push, and the device token and bundle id at registration. The
invariant is false as written and its schema test would fail. `prio` and `ttl` have no stated range, so
they could carry information.
**Proposed resolution.** Reword INV-14 to list what the relay does receive and what it never does:
account, address, message identifiers, content. Fix `prio` and `ttl` to short enumerations.
**Status.** Artefact: `spec/requirements.md`, `spec/relay.md`.

#### AF-17 · Contradiction, gap · INV-3, B5.5
**Problem.** INV-3 says the vault never holds an unwrapped private key. It holds several of its own: the
install identity key, the device CA key, its TLS key, the OPAQUE server setup, the relay install key.
The intent is user keys. Separately, nothing says where the install identity private key is stored or how
it is backed up. Losing it breaks every client's pin and the check of every backup (ADR-007).
**Proposed resolution.** Reword INV-3 to "user private key, ARK, AIK or MEK". Add a key inventory: for
each key, who holds it, where, how it is backed up, how it is rotated, and what breaks if it is lost.
**Status.** Artefact: `spec/requirements.md`, `spec/crypto.md`.

#### AF-18 · Contradiction · INV-4, B5.7, B5.10
**Problem.** INV-4 binds every state-changing call to a registered device key. Enrolment, OPAQUE login,
recovery with the 24 words, token refresh and certificate renewal all happen before or without one. The
required test, a negative test per method, cannot be written until the exceptions are listed.
**Proposed resolution.** List the exact endpoints that are authenticated another way, and how.
**Status.** ADR-009 for enrolment; Artefact: `spec/jmap.md`, `spec/invite.md` for the rest.

#### AF-19 · Contradiction · B5.1, B5.2 step 5
**Problem.** A message is padded up to a bucket per recipient, and one message may occupy at most 512 MiB
sealed. A message of 16 to 50 MB pads to 64 MiB, so it can reach at most 8 local accounts; one of 4 to
16 MB, at most 32. Past that the edge answers `452`, a temporary code, although no retry can succeed.
**Proposed resolution.** Use the declared `SIZE` to refuse the excess recipients at `RCPT` with
`452 4.5.3`, so the sender delivers to the rest in a second transaction. State the recipient limit per
bucket and test each.
**Status.** Artefact: `spec/requirements.md`, T12.

#### AF-20 · Metadata · B8, T46
**Problem.** `KeyLookup` tells the vault whom a member is about to write to. The remote-content proxy
tells it every image URL in their mail, which identifies senders and newsletters. Neither is in B2.3, and
both sit badly with a vault that "sees only ciphertext".
**Proposed resolution.** Make the proxy a blind tunnel: the client opens TLS through it, so the vault
sees host names and sizes, not URLs. The SSRF guard applies to the tunnel target. State the `KeyLookup`
leak, and let clients cache.
**Status.** Artefact: `spec/threat-model.md`, T46.

#### AF-21 · Gap · B5.7, B5.11
**Problem.** In public mode every client connection reaches the vault, and `edge-public`, from the edge's
address. Limits "per IP address" then count one address for the whole Internet.
**Proposed resolution.** `edge-gate` prepends a PROXY protocol header, which needs no TLS library. The
vault accepts it only from the edge.
**Status.** Artefact: `spec/device-cert.md`, T39.

#### AF-22 · Untestable · B1.2, B1.3, B11.6
**Problem.** Several criteria cannot fail as written. T11's "precision ≥ 0.95" names no corpus or
threshold. "Idle CPU < 1%", "p95 < 50 ms on HDDs" and "start-up < 5 s" name no hardware. INV-10 is
verified by "protocol review", and INV-12 by tests of a client UI that is outside this repository, yet
`xtask spec-trace` demands a test for every invariant.
**Proposed resolution.** Name a reference machine and a corpus. Give INV-10 a type-level test: no frame
from vault to edge can carry stored mail. Split INV-12 into the part the server can enforce and test,
and a stated client obligation.
**Status.** Artefact: `spec/requirements.md`.

#### AF-26 · Process · B9 clean-room rules
**Problem.** Agents may read Stalwart's audit reports and issue tracker but never its source. The 2025
audit report and a cited issue embed short excerpts of that source (`spec/facts.md`, D12). A fact-check
agent met them while reading.
**Proposed resolution.** Say in the rules that excerpts inside reports and advisories are skipped and
never copied, and that only the architect and the CTO open those documents. Engineers work from the
lesson table.
**Status.** CEO, since the rules file is theirs. No excerpt was copied into this repository.

#### AF-27 · Gap · B5.11
**Problem.** A device offline for more than 90 days holds an expired certificate and has no way back in
public mode.
**Status.** ADR-009, point 7.

#### AF-29 · Lesson · B9, B5.4
**Problem.** On 2026-12-28 Stalwart published a high-severity advisory: its DANE deliveries did not
verify the TLS handshake signature (`spec/facts.md`, D2). Our TLS decision table says which certificates
to accept, not that the handshake signature is checked, and a custom verifier is where this goes wrong.
**Proposed resolution.** Add the lesson to B9. T23 gains a test in which the peer presents the right
certificate and a bad handshake signature, for the DANE and the pinned-key paths.
**Status.** Artefact: T23, `spec/requirements.md`.

#### AF-30 · Cross-account · M-4, B5.5, INV-11
**Problem.** Account data is reached only through `MessageStore::account(id, auth)`. Ingest runs inside
`vault-core` with no user and no `AuthContext`, and the spec does not say how it gets a handle. Whatever
is invented here is a second way into every account.
**Proposed resolution.** A separate capability that ingest alone can construct, which allows inserting a
delivery and nothing else. The cross-account test matrix includes it.
**Status.** Artefact: `spec/wire/`, T16, T17.

#### AF-32 · Unbounded input · B5.2 step 3, B5.1
**Problem.** The envelope has a limit on the snippet only. Its address lists and `references` are
bounded just by the header limits, which allow about 4 MB of headers. A message with thousands of
recipients yields an envelope of megabytes, and a `get` of 256 such messages a response of a gigabyte.
The OpenPGP certificate inside a KeyBundle has no size limit either.
**Proposed resolution.** Cap the envelope at 64 KiB, cutting lists and marking them cut. Cap a KeyBundle
at 16 KiB.
**Status.** Artefact: `spec/wire/`, T05, T33.

### Low

#### AF-23 · Contradiction · B5.5
Crypto-shredding is to clear the key packet and delete the blob "in one transaction", but a file deletion
is not part of a database transaction. State the order: clear and commit, then delete; the garbage
collector removes a blob left behind. **Status.** Artefact: `spec/requirements.md`.

#### AF-24 · Gap · B5.10, B6.1, B8, B5.12
Undefined terms: the "index key" wrapped under the ARK; the fields of the install descriptor; the "seed
mailbox" of the canary; "the project's opt-in probe" in `doctor`, which is a service someone must run;
the baseline for auto-hold when an account has no history; and the offboarding "auto-reply", which would
be a new way for the edge to send mail for an account with no devices. **Status.** Artefact: each in its
design artefact. The auto-reply should be dropped from v1 unless specified.

#### AF-25 · Crypto · B5.7, B5.11
The key that signs every request is Ed25519, which Apple's Secure Enclave cannot hold, while the
certificate key is P-256, which it can. The key INV-4 rests on is therefore protected by software on
iOS. **Status.** For the B6.9 review of the DPoP profile; T41 should report on it.

#### AF-28 · Contradiction · B5.4
The install's daily cap is at most 4,000, so the separate cap of 4,000 to each large provider can never
bind. For a small install the install cap (90 a day for two accounts) is below one account's limit of
300. Which domains count as Gmail, Yahoo or Microsoft consumer mail is not defined. **Status.** Artefact:
`spec/requirements.md`, T42.

#### AF-31 · Crypto · B5.2 step 6
The suite and key type of a device's push key are not stated. ADR-005 assumes the default HPKE suite.
**Status.** Artefact: `spec/crypto.md`.

#### AF-33 · Cross-account · B5.6, B5.10
`Device/revoke` appears under two capabilities with different rules, own devices and other accounts'
devices, while the authorisation table is keyed by method name. One row cannot express both. **Status.**
Artefact: `spec/jmap.md`: key the table on capability and method.

## Part 2: the independent review

One fresh reviewer, as B11.3 step 0 asks: a Fable 5.2 subagent with read-only access, no network, and no
sight of Part 1. It read the spec, the 13 decision records as first drafted, and the facts file. Its
full report is `step-0-reviewer-report.md`.

### Summary

It reported 45 findings: 1 critical, 13 high, 26 medium and 5 low.

| What was done | Count | Findings |
|---|---|---|
| Decision record amended, or a new record written | 19 | R-02 to R-05, R-09, R-10, R-13, R-15 to R-18, R-22, R-23, R-29, R-34, R-35, R-38, R-42, R-43 |
| Repeats or widens a Part 1 finding (several of these also changed a record) | 15 | R-01, R-07, R-08, R-12, R-14, R-19, R-20, R-24, R-27, R-28, R-33, R-37, R-39, R-40, R-44 |
| New finding about the spec, recorded for a design artefact | 10 | R-06, R-11, R-21, R-25, R-26, R-30, R-31, R-32, R-36, R-41 |
| Already resolved | 1 | R-45 |

**What the review changed.**

- All 13 decision records were amended, and one was added: ADR-014, on the owner key. The reviewer
  judged seven records unsound as first written. The two that mattered most were ADR-013, whose reroute
  protection could be walked around by removing a route and then claiming the address (R-02), and
  ADR-001, whose root of trust had no defined origin and could be fed a false seal key by the vault
  (R-04, R-05).
- AF-05 was raised to critical and AF-11 to high.
- **The amendments have had no second review.** They were written after the reviewer reported, by the
  same author as the first drafts. The design phase's own adversarial review (B11.3) and the B6.9
  cryptographer review both come after this.

**How the reviewer's claims were checked.** Every finding against a decision record was checked against
that record. Claims about the spec were spot-checked against its text, not all re-read: the IPv6 /64 and
/48 units (B5.1, B5.11, B5.13), the relay's daily cap (B5.8), the wording of INV-10 and INV-11, the
crypto-shredding steps and `secure_delete` (B5.5), the `ServerSetup` residual (B5.7), `init` generating
keys (B5.12), the config key being "hardware-backed … with a printed recovery sheet" (B5.9), `edge-out`
dropping its state on reboot (B5.4), `doctor` blocking start on a failed check (B0.6), password-protected
mail on `edge-public` (B8), and the length prefix with no byte order (B5.2). All of those matched.

**Three more decisions for the CEO,** besides AF-01, AF-06 and AF-07 in Part 1:

- **R-04, R-05 → ADR-014.** Where the owner key is born, who holds it, and how it is replaced. Signing
  keys fall under gate G5.
- **R-06.** Whoever has root on the vault's host can guess passwords offline. The spec says stored mail
  is safe from that party. Either the claim is narrowed or the password factor is strengthened.
- **R-36.** The safeguards on organisation recovery cannot be checked by members.

### What was done with each finding

| # | Severity | Finding, in one line | What was done |
|---|---|---|---|
| R-01 | Critical | Outbound mail has no authenticated sender | Same as AF-05, now critical. ADR-011 point 3 amended: the edge marks mail "local" only on a verified device signature. Artefact: `spec/evp.md`, `spec/crypto.md`. B6.9. |
| R-02 | High | ADR-013 bypassed by remove-then-claim | ADR-013 amended, point 5: the edge never forgets who held an address; a stop is not a release. |
| R-03 | High | Alias claims can capture `+tag`, catch-all and role addresses | ADR-013 amended, point 3: resolution order, reserved local parts, no unclaimed address under a catch-all. Also AF-13. |
| R-04 | High | The owner key has no defined origin, custody or rotation | New record ADR-014. CEO, B6.9, G5. |
| R-05 | High | The owner learns each edge seal key through the vault | ADR-014 point 5 and ADR-001 point 1: the owner reads the key from the edge directly. |
| R-06 | High | Root on the vault host can guess passwords offline; INV-12, A9 and B2.3 say otherwise | New. CEO and B6.9. Artefact: `spec/threat-model.md`, `spec/requirements.md` (INV-12), `spec/crypto.md`. ADR-012 and ADR-009 now state it. Recommended: say so plainly, require strong passwords or generated passphrases, raise the cost of the wrap key, and let an install turn the password factor off. |
| R-07 | High | The edge memory budget cannot hold | Same as AF-02, widened: streamed sealing, and caps on work per message. ADR-010 amended. |
| R-08 | High | FR-3's 14 days cannot be reached | Same as AF-01, widened. CEO. |
| R-09 | High | No path for a second device or for recovery in public mode | ADR-009 amended, point 8: device links. |
| R-10 | High | An edge re-key hard-bounces every address | ADR-013 amended, points 2 and 9: commitments survive a re-key; `451`, never `550`, during a rebuild. |
| R-11 | High | Outbound limits sit in the vault, which cannot see what they count | New. Artefact: `spec/requirements.md`, `spec/evp.md`, T42. Enforce every outbound limit in `edge-out`, per authenticated account (AF-05). Widens AF-28. |
| R-12 | High | Accepted mail that can never be committed | Same as AF-11, now high, widened: the end state of an undeliverable file, and a share of the spool per account. |
| R-13 | High | Feedback is unauthenticated and sends content to the edge | ADR-004 amended: signed feedback with a counter, the whole operation inside `edge-keyd`, the exception to INV-10 stated. Now also B6.9. |
| R-14 | High | Keys and mail are at rest on the edge | Same as AF-06, widened: password-protected mail on `edge-public`. CEO. |
| R-15 | Medium | ADR-003 point 4 blocks admin and automatic revocation | ADR-003 amended: adding a device needs a signature, denying one does not. |
| R-16 | Medium | A lost device keeps the AIK; rotation cannot recover from that | ADR-002 amended, points 6 and 7; ADR-001 point 5. The key-replacement procedure: Artefact, `spec/crypto.md`, `spec/keybundle.md`. B6.9. |
| R-17 | Medium | Receipts and configuration have no freshness | ADR-001 amended, point 4: nonce, issue time, edge id, configuration version, roster serial. |
| R-18 | Medium | Pin restore uses stale data; the rollback test cannot pass | ADR-001 amended, points 6 and 7: pin chains, owner-signed heads. The test is withdrawn and replaced. |
| R-19 | Medium | One edge seal key signs four kinds of object; `edge-keyd` is a loose oracle | Widens AF-14. ADR-003 (byte order of `LP`) and ADR-004 amended. The rest: Artefact, `spec/crypto.md`. B6.9. |
| R-20 | Medium | Client-sealed mail has no authenticated origin | Same as AF-08. |
| R-21 | Medium | Re-wrapping an envelope breaks the edge seal | New. Artefact: `spec/crypto.md`, `spec/wire/`. B6.9. Sign a hash of the envelope's plaintext, or define a client re-wrap signature that chains to the original. |
| R-22 | Medium | ADR-011's key check does not bind an address; sender-supplied result headers are not removed | ADR-011 amended, points 3 and 4. Removing the headers: Artefact, `spec/requirements.md`, T10. |
| R-23 | Medium | Submissions can be replayed and duplicated; outbound sizes are unbounded | ADR-006 amended, point 8. Still open: durable progress per recipient in `edge-out`, and limits on outbound size and queue depth. Artefact: `spec/evp.md`, `spec/requirements.md`. |
| R-24 | Medium | The envelope is uncapped and unpadded | Same as AF-32, widened: pad the envelope, and cap `pkesk` and `routing`. |
| R-25 | Medium | JMAP has no request-size limit and many unbounded stored fields | New. Artefact: `spec/jmap.md`, `spec/account.sql`. A size limit enforced on the stream, a byte cap per stored field, counts per member, database bytes charged to quota. |
| R-26 | Medium | Counting an IPv6 /64 as one network defeats the SMTP limits | New. Artefact: `spec/requirements.md`, T12. Count by /48, set a minimum transfer rate, reserve sessions for known senders. |
| R-27 | Medium | Size caps contradict the padding buckets and the advertised `SIZE` | Same as AF-19. ADR-008 amended, points 5 and 6. |
| R-28 | Medium | `edge-gate` limits rates but not open connections | Same as AF-21, widened: a cap on open connections and a handshake deadline. |
| R-29 | Medium | ADR-007's rollback claim is false; the signing key's backup is circular | ADR-007 amended, points 4, 6 and 7. |
| R-30 | Medium | The vault's audit chain is anchored nowhere | New. Artefact: `spec/requirements.md` (INV-12 wording), `spec/evp.md`, `spec/threat-model.md`. Send the vault's chain head to the edge and to clients, which alert on a fork. |
| R-31 | Medium | The relay cap is far below the tested load; handle registration is open | INV-14 part: same as AF-16. The rest is new. Artefact: `spec/relay.md`. Size the cap from the tested load; bind each handle to an install, with an expiry. |
| R-32 | Medium | The Web Push endpoint is an unguarded server-side request | New. Artefact: `spec/relay.md`, `spec/jmap.md`. Apply the SSRF guard and an allowlist of push services. |
| R-33 | Medium | The lookup and remote-content proxies show the vault what D4 hid | Same as AF-20, widened: the home IP address is exposed to every image host. |
| R-34 | Medium | The grant cannot express its own table; delegation has no limits | ADR-013 amended, points 1, 6 and 7: typed grants, bounded delegation, signer rotation. |
| R-35 | Medium | The invite secret is exposed to the server; SAS and enrolment states undefined | ADR-001 (points 2, 3, 9) and ADR-009 (point 5) amended: no secret in an `https` URL, one binding per grant, a defined state when the edge is down. The SAS: Artefact, `spec/invite.md`. |
| R-36 | Medium | Organisation-recovery safeguards cannot be verified | New. CEO, B6.9. Artefact: `spec/requirements.md`, `spec/threat-model.md`. ADR-014 requires the roster threshold to turn the policy on. Recommended (judgment, medium confidence): the policy is off by default; turning it on wraps nothing until each existing member accepts on their own device; and the product says plainly that with one owner, that owner alone can recover a member's mail. A verifiable threshold ceremony is left out of v1. |
| R-37 | Medium | Crypto-shredding leaves the envelope; snapshots are unbounded | Widens AF-23. Artefact: `spec/account.sql`, `spec/requirements.md`. Shred the envelope too, bound snapshot retention, state the copy-on-write caveat. |
| R-38 | Medium | ADR-005 and ADR-010 disagree on the preview; the replay list is too short | Both amended: `seal_epoch` in the preview, a list of 1,024. |
| R-39 | Medium | `rcpt_to` may disclose blind copies; `delivery_id` links accounts | `delivery_id`: same as AF-09. `rcpt_to` is new: Artefact, `spec/wire/`. It must hold only this account's own addresses. |
| R-40 | Medium | INV-3, INV-10 and INV-11 cannot be tested as worded | Same as AF-17, AF-22 and AF-33, widened: INV-11 needs its admin exceptions listed, and the key-unwrap code belongs in a crate the vault does not link. |
| R-41 | Low | Exact arrival times are stored beside the coarse ones | New. Artefact: `spec/threat-model.md`, `spec/account.sql`. Round stored times, or drop the claim. |
| R-42 | Low | ADR-012 overstates what survives root on one host | ADR-012 amended. |
| R-43 | Low | The spool cover check lets a sender block start-up | ADR-008 amended, point 4: a warning, never a failed check. |
| R-44 | Low | Several acceptance criteria cannot fail | Same as AF-22 and AF-28, widened: triggers for new accounts, a time zone, units for the outbound caps, and the open-account count behind the vault's memory budget. |
| R-45 | Low | Five records cite a findings file that is not in the tree | Resolved. This file was committed after the reviewer started (commit `36b1335`). |

## What needs a spec change request

Nothing in this review changes the spec's text, apart from the rename the CEO ordered. A decision record
here is a proposal. The spec says some parts "stand as written" and may be reopened only through a spec
change request (B0.9), and the invariants are absolute (B1.2). So where a finding or a record changes
one of those parts, the change takes effect only through `scr/NNN-*.md`, accepted by the CEO. The design
phase should write these first, grouped as below. This list is the architect's reading and may be
incomplete.

| Part of the spec | Findings and records that change it |
|---|---|
| Invariant wording (B1.2) | INV-3: AF-17, R-40. INV-4: AF-18, ADR-009. INV-10: AF-22, ADR-004. INV-11: R-40, AF-33. INV-12: R-06, R-30, R-36. INV-14: AF-16. |
| The sealing format (B5.2) | AF-02 and R-07 (where the authentication results sit); AF-09 and R-39 (delivery id, `rcpt_to`); AF-32 and R-24 (envelope limits and padding); R-21 (what the edge seal signs); ADR-005 and ADR-010 (the preview). |
| Spool write order and EVP (B5.3) | AF-03 (chunked delivery); AF-05 and R-01 (`Submit`); AF-10 (one commit per message); AF-11 and R-12 (quota state, `Nack` codes); AF-15 (new frames); ADR-001 (`AikPin`, `PinReceipt`); ADR-004 (`Feedback`); ADR-013 (grants). |
| SMTP rules (B5.1) | AF-13 (recipient rules); AF-19 and R-27 (`552` for a message that can never fit); R-26 (IPv6 units). |
| Outbound (B5.4) | AF-05 and R-01 (signed submissions); R-11 (limits enforced on the edge); ADR-006 and R-23 (replay, holds). |
| Commit ordering and schema (B5.5) | AF-08 and R-20 (message origin); AF-23 and R-37 (shredding). |
| The cryptographic design (B6.1 to B6.8) | ADR-003 (one key, labels); AF-14 and R-19 (labels and length prefixes); R-06 (the password wrap); R-16 (replacing keys after a theft). |
| Design history (B0.8) | D4: AF-20 and R-33 (what the vault learns from the proxies). D8: ADR-013 and ADR-014 (routing and the root of trust). |
| Functional requirements (B1.1) | FR-3: AF-01. FR-9: AF-06 and R-14. |
