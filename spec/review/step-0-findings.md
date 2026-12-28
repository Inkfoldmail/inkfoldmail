# Step 0: review findings

Spec B11.3 step 0, point 5: the architect critiques the spec, then one fresh reviewer hunts for
contradictions, unbounded inputs, crypto misuse, cross-account leaks and untestable requirements. Each
finding is resolved or recorded.

- **Part 1** is the architect's own critique (S-nn), written before the reviewer reported.
- **Part 2** is the independent reviewer's report (R-nn) and what was done with each finding.

Nothing here changes `spec/SPEC.md`. A finding is either answered by a proposed decision record in
`adr/`, or recorded with the design artefact that must fix it, or passed to the CEO.

**Status words.** *ADR*: a proposed record answers it, pending the CEO's acceptance. *Artefact*: recorded;
the named design artefact must fix it. *CEO*: needs a decision that is the CEO's.

## Part 1: the architect's critique

### Summary

| Severity | Count | Findings |
|---|---|---|
| High | 7 | S-01 to S-07 |
| Medium | 20 | S-08 to S-22, S-26, S-27, S-29, S-30, S-32 |
| Low | 6 | S-23, S-24, S-25, S-28, S-31, S-33 |

Decisions only the CEO can make: **S-01** (how long the edge accepts mail during a vault outage),
**S-06** (how the edge's keys are protected at rest), **S-07** (the goal needs a client, and falls before
the audit).

### High

#### S-01 · Contradiction · FR-3, B3.3, B5.1
**Problem.** FR-3 promises that the edge spools mail for at least 14 days while the vault is down. But a
Directory may be valid for at most 7 days (B5.1), only the vault can issue one, and without a valid
Directory the edge answers `451` (B3.2, B3.3). So during an outage the edge stops accepting new mail
after at most 7 days. Senders give up after about 5 more. A home vault that dies at the start of a
two-week holiday loses mail from about day 12.
**Proposed resolution.** Let a Directory be valid for the spool age plus 2 days (16 days), re-signed by
the vault daily. The cost is that a stale route can live that long during an outage, which matters less
if routes need grants (ADR-013). The alternative is to lower FR-3 to 6 days.
**Status.** CEO. ADR-008 is sized on the assumption that FR-3 stands.

#### S-02 · Unbounded input · B1.3, B5.1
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
resident memory stays inside the budget.
**Status.** Artefact: `spec/requirements.md`, task card T12.

#### S-03 · Contradiction · B5.3, B1.3
**Problem.** A sealed record travels as one postcard frame of up to 72 MiB, with the body as an in-memory
byte vector, and four frames may be in flight. That is up to 288 MiB on the vault before a byte reaches
disk. The vault's whole budget is 120 MB plus 1.5 MB per open account. The spec marks the body
"streamed", which one frame cannot be.
**Proposed resolution.** Split delivery into a header frame, body chunks of at most 256 KiB, and an end
frame carrying the hash. Cap any frame at 1 MiB. The vault streams chunks straight into the temporary
blob.
**Status.** Artefact: `spec/evp.md`, `spec/wire/`. Replaces part of M-5.

#### S-04 · Crypto · B5.2 step 7, B5.4, B6.11
**Problem.** Clients check the weekly submission key, the seal on every message and the sender
authentication results against the edge seal key. The spec says that key is "pinned through the signed
device list" but not how a client first learns it or who may announce a new one after a rotation. If the
vault delivers it, a compromised vault can hand out its own seal key, then its own submission key, and
read every message members send from then on.
**Proposed resolution.** The edge seal key of each epoch is listed in the owner-signed configuration, and
clients accept it only from there, with the owner key's fingerprint carried in the invite link.
**Status.** ADR-001, point 1.

#### S-05 · Cross-account · B5.3, B5.4
**Problem.** The `Submit` frame carries a submission id and an opaque blob. Nothing tells the edge which
account is sending, and nothing ties the envelope sender or the `From` header to that account. A member
can send as a colleague, DKIM-signed by the organisation's key. Separately, anyone can seal to the public
submission key, so a compromised vault can originate mail as any member.
**Proposed resolution.** (1) `Submit` names the account, and `edge-out` refuses a message whose envelope
sender or `From` address is not routed to that account. (2) The sealed submission carries a signature by
a device key from the account's AIK-signed device list, which the vault relays and the edge checks
against the pinned AIK. Tests: a member sending as another is refused; a submission with no valid device
signature is refused.
**Status.** Artefact: `spec/evp.md`, `spec/crypto.md`. Point (2) is for the B6.9 review.

#### S-06 · Crypto, secrets at rest · B2.1 A3, B2.3, B3.1, B5.1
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
**Status.** (a) Artefact: `spec/evp.md`, ADR-004. (b) CEO.

#### S-07 · Gap in the plan · B0.1, B11.5, B6.9, B10.6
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

### Medium

#### S-08 · Gap · B5.5 schema, B5.4, B5.6
**Problem.** Every row of `email` must have an edge signature and a seal epoch. But sent copies, drafts
and imported mail are sealed by the client and never pass the edge.
**Proposed resolution.** Give each stored message an origin, edge or client. Edge-origin rows need the
edge signature. Client-origin rows need a signature by a device key in the device list, under its own
label. `fsck` checks whichever applies.
**Status.** Artefact: `spec/account.sql`, `spec/crypto.md`. ADR-007 and ADR-011 rely on it.

#### S-09 · Cross-account, metadata · B5.2 step 4, B5.3
**Problem.** One `delivery_id` is shared by every recipient of a message and stored in each account's
routing record. The vault, or a thief of its disks, can join accounts on it and learn who received the
same message, including blind copies. B2.3 does not list this.
**Proposed resolution.** Derive a separate id per account from the message id and the account, under an
edge key. State in the threat model that equal hour and size bucket still link messages loosely.
**Status.** Artefact: `spec/wire/`, `spec/threat-model.md`.

#### S-10 · Gap · B5.3
**Problem.** The edge writes one spool file per recipient and answers `250` only when all are durable. If
it fails after some are in `ready`, it answers with a temporary error, the sender retries, and the
recipients already spooled receive the message twice. Deduplication uses the delivery id, which is new
on each attempt.
**Proposed resolution.** Commit the whole message's files together: write all to `tmp`, record an intent
that lists them, then rename. On restart an unfinished intent removes its files. Add the case to the
crash test in T14.
**Status.** Artefact: `spec/evp.md`, T14.

#### S-11 · Unbounded input · B5.5, B5.3
**Problem.** When an account is over quota, ingest fails and the vault sends `Nack`. The edge keeps the
mail and keeps accepting more for that account, for up to 14 days. One full mailbox can fill the spool
for everyone. The 5% cap is per sender network, not per recipient.
**Proposed resolution.** The vault tells the edge which accounts are over quota, and the edge answers
`452 4.2.2` at `RCPT`. Cap the share of the spool one recipient may hold. Give `Nack` distinct codes for
over quota, disk full and migration.
**Status.** Artefact: `spec/evp.md`, error registry.

#### S-12 · Unbounded input · B5.2 step 6
**Problem.** Nothing limits devices per account, so the previews in one sealed record, and the
signatures `edge-keyd` makes for them, are unbounded.
**Status.** ADR-005: at most 16.

#### S-13 · Unbounded input, gap · B5.1, FR-1
**Problem.** Several recipient rules are missing. No cap on rejected recipients per session, so
`550 5.1.1` is an address oracle that can be polled quickly. `+tag` addresses are required by FR-1 but
absent from the normalisation rule. The order of lookup for a catch-all is not given. Case-folding is
defined for ASCII only. `allowlist_hmac` is one blob with no stated meaning or size. The Directory has a
tested size but no hard limit.
**Proposed resolution.** Specify each. Suggested: after 5 unknown recipients in a session, `421` and
close; strip `+tag` before hashing; exact address, then catch-all; at most 64 allowed senders per alias;
at most 8,192 routes.
**Status.** Artefact: `spec/requirements.md`, T12.

#### S-14 · Crypto · B6.1, B6.2
**Problem.** The ARK wrap's associated data joins fields with no length prefixes, and `factor_id` has no
fixed length, so two different inputs can produce the same bytes. Apart from the edge seal, no signature
has a stated context string, although the install identity key, the owner key, the AIK and the edge seal
key each sign several kinds of object. The label registry has no entry for the token hash of the spam
model.
**Proposed resolution.** Every MAC, KDF and signature input is a label followed by length-prefixed
fields. The registry lists every label, and a test fails if one is used twice or not at all.
**Status.** ADR-003 for the AIK; Artefact: `spec/crypto.md` for the rest. For the B6.9 review.

#### S-15 · Gap · B5.3
**Problem.** The spec says the edge raises a "vault alert" in several places, but the protocol has no
frame for one. Nor is there a way for a new signed configuration to reach the edge, or for the edge's
audit entries, as opposed to the chain head, to reach the vault.
**Proposed resolution.** Add a bounded, rate-limited `Event` frame from edge to vault, a `Config` frame
from vault to edge, and the frames ADR-001, ADR-004 and ADR-013 need.
**Status.** Artefact: `spec/evp.md`.

#### S-16 · Contradiction · INV-14, B5.8
**Problem.** INV-14 says the relay receives only `{handle, ct, prio, ttl}`. The protocol also sends the
install id and a signature with every push, and the device token and bundle id at registration. The
invariant is false as written and its schema test would fail. `prio` and `ttl` have no stated range, so
they could carry information.
**Proposed resolution.** Reword INV-14 to list what the relay does receive and what it never does:
account, address, message identifiers, content. Fix `prio` and `ttl` to short enumerations.
**Status.** Artefact: `spec/requirements.md`, `spec/relay.md`.

#### S-17 · Contradiction, gap · INV-3, B5.5
**Problem.** INV-3 says the vault never holds an unwrapped private key. It holds several of its own: the
install identity key, the device CA key, its TLS key, the OPAQUE server setup, the relay install key.
The intent is user keys. Separately, nothing says where the install identity private key is stored or how
it is backed up. Losing it breaks every client's pin and the check of every backup (ADR-007).
**Proposed resolution.** Reword INV-3 to "user private key, ARK, AIK or MEK". Add a key inventory: for
each key, who holds it, where, how it is backed up, how it is rotated, and what breaks if it is lost.
**Status.** Artefact: `spec/requirements.md`, `spec/crypto.md`.

#### S-18 · Contradiction · INV-4, B5.7, B5.10
**Problem.** INV-4 binds every state-changing call to a registered device key. Enrolment, OPAQUE login,
recovery with the 24 words, token refresh and certificate renewal all happen before or without one. The
required test, a negative test per method, cannot be written until the exceptions are listed.
**Proposed resolution.** List the exact endpoints that are authenticated another way, and how.
**Status.** ADR-009 for enrolment; Artefact: `spec/jmap.md`, `spec/invite.md` for the rest.

#### S-19 · Contradiction · B5.1, B5.2 step 5
**Problem.** A message is padded up to a bucket per recipient, and one message may occupy at most 512 MiB
sealed. A message of 16 to 50 MB pads to 64 MiB, so it can reach at most 8 local accounts; one of 4 to
16 MB, at most 32. Past that the edge answers `452`, a temporary code, although no retry can succeed.
**Proposed resolution.** Use the declared `SIZE` to refuse the excess recipients at `RCPT` with
`452 4.5.3`, so the sender delivers to the rest in a second transaction. State the recipient limit per
bucket and test each.
**Status.** Artefact: `spec/requirements.md`, T12.

#### S-20 · Metadata · B8, T46
**Problem.** `KeyLookup` tells the vault whom a member is about to write to. The remote-content proxy
tells it every image URL in their mail, which identifies senders and newsletters. Neither is in B2.3, and
both sit badly with a vault that "sees only ciphertext".
**Proposed resolution.** Make the proxy a blind tunnel: the client opens TLS through it, so the vault
sees host names and sizes, not URLs. The SSRF guard applies to the tunnel target. State the `KeyLookup`
leak, and let clients cache.
**Status.** Artefact: `spec/threat-model.md`, T46.

#### S-21 · Gap · B5.7, B5.11
**Problem.** In public mode every client connection reaches the vault, and `edge-public`, from the edge's
address. Limits "per IP address" then count one address for the whole Internet.
**Proposed resolution.** `edge-gate` prepends a PROXY protocol header, which needs no TLS library. The
vault accepts it only from the edge.
**Status.** Artefact: `spec/device-cert.md`, T39.

#### S-22 · Untestable · B1.2, B1.3, B11.6
**Problem.** Several criteria cannot fail as written. T11's "precision ≥ 0.95" names no corpus or
threshold. "Idle CPU < 1%", "p95 < 50 ms on HDDs" and "start-up < 5 s" name no hardware. INV-10 is
verified by "protocol review", and INV-12 by tests of a client UI that is outside this repository, yet
`xtask spec-trace` demands a test for every invariant.
**Proposed resolution.** Name a reference machine and a corpus. Give INV-10 a type-level test: no frame
from vault to edge can carry stored mail. Split INV-12 into the part the server can enforce and test,
and a stated client obligation.
**Status.** Artefact: `spec/requirements.md`.

#### S-26 · Process · B9 clean-room rules
**Problem.** Agents may read Stalwart's audit reports and issue tracker but never its source. The 2025
audit report and a cited issue embed short excerpts of that source (`spec/facts.md`, D12). A fact-check
agent met them while reading.
**Proposed resolution.** Say in the rules that excerpts inside reports and advisories are skipped and
never copied, and that only the architect and the CTO open those documents. Engineers work from the
lesson table.
**Status.** CEO, since the rules file is theirs. No excerpt was copied into this repository.

#### S-27 · Gap · B5.11
**Problem.** A device offline for more than 90 days holds an expired certificate and has no way back in
public mode.
**Status.** ADR-009, point 7.

#### S-29 · Lesson · B9, B5.4
**Problem.** On 2026-12-28 Stalwart published a high-severity advisory: its DANE deliveries did not
verify the TLS handshake signature (`spec/facts.md`, D2). Our TLS decision table says which certificates
to accept, not that the handshake signature is checked, and a custom verifier is where this goes wrong.
**Proposed resolution.** Add the lesson to B9. T23 gains a test in which the peer presents the right
certificate and a bad handshake signature, for the DANE and the pinned-key paths.
**Status.** Artefact: T23, `spec/requirements.md`.

#### S-30 · Cross-account · M-4, B5.5, INV-11
**Problem.** Account data is reached only through `MessageStore::account(id, auth)`. Ingest runs inside
`vault-core` with no user and no `AuthContext`, and the spec does not say how it gets a handle. Whatever
is invented here is a second way into every account.
**Proposed resolution.** A separate capability that ingest alone can construct, which allows inserting a
delivery and nothing else. The cross-account test matrix includes it.
**Status.** Artefact: `spec/wire/`, T16, T17.

#### S-32 · Unbounded input · B5.2 step 3, B5.1
**Problem.** The envelope has a limit on the snippet only. Its address lists and `references` are
bounded just by the header limits, which allow about 4 MB of headers. A message with thousands of
recipients yields an envelope of megabytes, and a `get` of 256 such messages a response of a gigabyte.
The OpenPGP certificate inside a KeyBundle has no size limit either.
**Proposed resolution.** Cap the envelope at 64 KiB, cutting lists and marking them cut. Cap a KeyBundle
at 16 KiB.
**Status.** Artefact: `spec/wire/`, T05, T33.

### Low

#### S-23 · Contradiction · B5.5
Crypto-shredding is to clear the key packet and delete the blob "in one transaction", but a file deletion
is not part of a database transaction. State the order: clear and commit, then delete; the garbage
collector removes a blob left behind. **Status.** Artefact: `spec/requirements.md`.

#### S-24 · Gap · B5.10, B6.1, B8, B5.12
Undefined terms: the "index key" wrapped under the ARK; the fields of the install descriptor; the "seed
mailbox" of the canary; "the project's opt-in probe" in `doctor`, which is a service someone must run;
the baseline for auto-hold when an account has no history; and the offboarding "auto-reply", which would
be a new way for the edge to send mail for an account with no devices. **Status.** Artefact: each in its
design artefact. The auto-reply should be dropped from v1 unless specified.

#### S-25 · Crypto · B5.7, B5.11
The key that signs every request is Ed25519, which Apple's Secure Enclave cannot hold, while the
certificate key is P-256, which it can. The key INV-4 rests on is therefore protected by software on
iOS. **Status.** For the B6.9 review of the DPoP profile; T41 should report on it.

#### S-28 · Contradiction · B5.4
The install's daily cap is at most 4,000, so the separate cap of 4,000 to each large provider can never
bind. For a small install the install cap (90 a day for two accounts) is below one account's limit of
300. Which domains count as Gmail, Yahoo or Microsoft consumer mail is not defined. **Status.** Artefact:
`spec/requirements.md`, T42.

#### S-31 · Crypto · B5.2 step 6
The suite and key type of a device's push key are not stated. ADR-005 assumes the default HPKE suite.
**Status.** Artefact: `spec/crypto.md`.

#### S-33 · Cross-account · B5.6, B5.10
`Device/revoke` appears under two capabilities with different rules, own devices and other accounts'
devices, while the authorisation table is keyed by method name. One row cannot express both. **Status.**
Artefact: `spec/jmap.md`: key the table on capability and method.
