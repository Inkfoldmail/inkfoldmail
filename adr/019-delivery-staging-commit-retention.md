# ADR-019: Delivery: staging, one commit, and retention

- Status: Proposed. It writes down the CEO's "Delivery" and "Durability" rules of 2026-12-28. The text
  here has not been accepted. Needs the B6.9 cryptographer review for point 1.
- Resolves: findings AF-02, AF-03, AF-10, AF-11, R-07, R-12. Related: ADR-008, ADR-015, ADR-016.
- Date: 2026-12-28. Amended on 2026-12-28 after the second review: RT-04, SG-15, ST-01, ST-03, ST-04,
  ST-05, ST-06, ST-07, ST-08, ST-11, ST-12, ST-13, ST-15, ST-19, RS-07, RS-09, FX-22, FX-23,
  FX-26, FX-28, FX-35, FX-48. Amended after the review of the fixes: VB-01, VB-02, VB-07.

> **Not sound yet (2026-12-28).** An independent review after the fixes
> (`spec/review/second-review/fix-review-storage.md`, findings VB-03 to VB-06 and VB-08 to VB-11) found
> that the rules for a restored vault before the lift cannot be followed to the end. Those rules are
> being designed again. Do not build on them.

## Context

Step 0 found that the edge must hold a whole message in memory before sealing it, up to about 13 GB in
the worst case against a budget of about 500 MB (AF-02); that one message to several recipients is not
committed as one unit, so a retry duplicates it (AF-10); that mail for a full mailbox piles up in the
shared spool (AF-11); and that a message still undeliverable at 14 days has no defined end.

The CEO decided: stream into private encrypted staging; bound memory, storage, work per message and
consumption per account; one durable commit covering all accepted recipients before the final SMTP
success; delivery workers consume only committed work; accepted messages are kept through recovery and
backlog clearance, and day 14 never triggers automatic deletion; protected return-path data is kept for
required failure notices, and none is sent to a null return path. A single encrypted spool volume is
accepted for the non-sensitive pilot only.

## Decision

1. **Private encrypted staging.** The edge never holds a whole message in memory. Bytes arriving in
   `DATA` are encrypted as they arrive, in chunks, under a random key made for that message and held only
   in locked memory, and written to a staging area on the spool's filesystem. No plaintext reaches the
   disk, so INV-1 keeps its meaning, with a stated reading: ciphertext whose key exists only in memory is
   not plaintext at rest. After a crash the key is gone and the staged bytes are unreadable. The sender
   had no `250` and retries.
   - *Who holds the key.* `edge-smtpd` makes and holds it, in locked memory, and never sends it to another
     process. It passes only ciphertext to `edge-spool`, which writes the staging files.
   - *When staged bytes go.* As soon as the message is committed, rejected or abandoned; and `edge-spool`
     deletes them whenever it or `edge-smtpd` starts. A session whose staging was deleted answers `451`.
2. **Sealing streams.** When `DATA` ends and the sender checks are done, the edge reads the staged
   message back through the in-memory key and seals it for each recipient. The authentication results no
   longer sit in front of the sealed message body; they travel in the envelope. The edge can then seal
   as it reads.
3. **Bounds, each with a test.** A limit with no number here is under "Numbers still to set" below.
   - *Memory:* at most `96 MB + 1.5 MB × sessions`, with `sessions_max = min(300, 20 + accounts)` (B1.3).
   - *Size and recipients:* 50 MB per message, and 100 recipients, then `452 4.5.3` (B5.1). The sealed
     records of one message hold at most 512 MiB together, and one sender network holds at most 5% of
     the spool or 512 MiB, whichever is larger (ADR-008 point 6).
   - *Staging:* one global byte budget, of which one sender network may use only a part. When either is
     used up, the edge stages no more of that message, reads and discards to the end of the data (for
     `BDAT`, to the end of the chunk) and answers `452 4.3.1`.
   - *Work per message:* a cap on signatures verified and a cap on DNS queries. What the edge does with a
     message that reaches one of these two caps is settled together with the number.
   - *Per account:* a share of the spool. The shares sum to at most the spool limit. The share
     counts sealed, padded bytes, including records being written. At `RCPT` the edge refuses, with
     `452 4.2.2`, a recipient whose remaining share cannot hold this message, padded, at its
     declared `SIZE`, or at the advertised size limit when no `SIZE` is declared. The space counts
     as being written from that moment. So a member whose share is nearly used does not cost another
     recipient the message. One case remains: a message that turns out larger than it declared, and
     would take a recipient over its share at commit, is refused whole with `452 4.2.2`, for the
     other recipients too.
   - *Mailbox full:* a flag from the routing snapshot (ADR-016 point 1), also checked at `RCPT` with
     `452 4.2.2`. The edge also sets the flag when the vault refuses a record as over quota, and clears it
     on the next snapshot or `Ack` for that account.
   - *Fit:* a recipient beyond what fits at the declared `SIZE` gets `452 4.5.3` at `RCPT`. With no
     declared `SIZE` the edge reckons with the size limit it advertises, 50 MB. Sizes count as padded, so
     eight recipients fit at that limit. `552 5.3.4` is given only when the sealed record for a single
     recipient exceeds a cap that does not change (ADR-008 point 6).
4. **One durable commit per message.** The edge writes every recipient's sealed record, syncs them, then
   writes and syncs one commit record that lists them all, and only then answers `250`. Before the commit
   record exists nothing is deliverable, and the pieces are removed at once on any failure before the
   commit, and at restart. The one exception is a damaged commit record, below. After the commit
   record exists every listed recipient is recoverable.
   - Each sealed record and the commit record is written under a temporary name, synced and renamed, and
     its directory is synced.
   - The commit record carries a hash. A commit record under a temporary name does not exist. One
     under its final name that fails its hash is damage, and nothing is removed because of it. The
     edge keeps every sealed record that no valid commit record lists, writes the damage to the edge
     audit chain, alerts the operator, and delivers those records. Each carries its own delivery id,
     account and hash (B5.3). A record delivered this way whose sender never had `250` is a
     duplicate at worst.
   - The commit record is removed only after every record it lists has left the spool. Each departure is
     recorded durably first, so a listed record that is absent without that mark is reported as lost and
     never assumed delivered.
   - A message counts as accepted once its commit record is durable. A crash after that and before `250`
     can therefore deliver a message that the sender then sends again.
5. **Delivery workers read only committed work,** and the sealed records that point 4 keeps when a
   commit record is damaged.
6. **No duplicates after a lost acknowledgement.** Each committed record has an id that stays the same
   across every attempt to deliver it, one per account (AF-09). If the vault's acknowledgement is lost,
   the edge sends the same id again and the vault recognises it. The vault keeps each delivery id with
   the stored message, and keeps the id after the message is deleted. Ids have no age limit; the 30 days
   of B5.3 goes, through `scr/004`. A recognised id is answered with `Ack`, before any quota check, and
   stores nothing. An id outlives its message, so this store grows by one id for every message ever
   received, 50,000 a day at the size B0.3 is tested to. How long an id must be kept is a number still to
   set, before primary mail. Until then no id is removed.
7. **Accepted mail is never deleted because of its age.** Fourteen days bounds how long the edge
   receives without the vault (ADR-016). It is not an expiry on stored mail. A record leaves the spool in
   two ways only: the vault acknowledges that it is durably stored, or delivery fails for good.
   - *Durably stored* means committed and synced on the vault's own storage. Mail that the vault
     acknowledged after its last backup is lost if the vault is restored from that backup, and the restore
     reports the span of time affected (ADR-007 point 8). The threat model states this loss. It is
     accepted for the non-sensitive pilot. Before primary mail, a rule is designed under which the edge
     keeps a record until a signed backup covers it.
   - *A list of what was handed over.* So that a restore can list what is missing, the edge keeps the id,
     account and time of every record it handed over. For how long is a number still to set.
   - *Fails for good* has two cases: the account no longer exists, or the record is damaged on the edge's
     disk. A record never fails for good because of its age, because a mailbox is full or because an
     account is suspended. While a restored vault is restricted, no refusal is final (ADR-007 point 8).
     The name of the `Nack` code is fixed in `spec/evp.md`.
   - *What follows a final failure.* A failure notice is sent, unless the return path is null or can no
     longer be opened (ADR-015 point 7). Either way the removal is written to the edge audit chain.
   - An address that is moving to another account waits only for the records of its previous account
     (ADR-016 point 8). These two ways out are what ends that wait.
8. **Failure notices.** Each spooled record keeps the sender's return path, sealed to an edge key, so
   that `edge-out` can send a notice if delivery fails for good, for example because the account was
   deleted. The notice contains no message content. No notice is sent to a null return path.
   - The key is a return-path key in `edge-keyd`, kept while any spooled record is sealed to it. The
     address given at `RCPT` is kept beside the return path, sealed to the same key, because a notice must
     name the recipient that failed.
   - Notices are limited per return path, so that a forged return path cannot be used to send a third
     party a stream of them. At the limit further notices to that return path wait, and none is dropped.
   - ADR-018 point 9 says how a notice is signed and what its From address is.
9. **Durability, in two classes.** The owner-signed configuration carries `durability`, either `pilot` or
   `primary`.
   - *Pilot:* one encrypted spool volume. If that volume is lost, mail accepted and not yet delivered is
     lost. Accepted for the non-sensitive pilot only. "Encrypted" means that every message on the volume
     is sealed to its recipient. The volume itself is not encrypted under an edge key, so the inbound spool
     can be read after a TPM loss. A commit record holds delivery ids, account ids and hashes, and no
     address. `edge-out`'s record of submission ids and of each recipient's outcome holds addresses. It is
     encrypted under a key in the TPM-sealed key file, and cannot be read after a TPM loss. The edge then
     reports nothing about those submissions. The vault marks each one it had relayed, and holds no
     final outcome for, "outcome unknown" and sends none of them again. One that it has never put in
     a `Submit` fails with `key-expired`, and the client seals it again. The marking is the same
     when the edge reports that it has lost this record while its seal epoch goes on (ADR-015 point
     7, ADR-018 point 6).
   - *Primary mail:* accepted mail must survive the loss of the edge volume even while the vault is away.
     Under `primary` the edge answers `250` only after a second store has confirmed that the sealed
     records and the commit record are synced. With no confirmation in time it answers `451`. The time
     limit is a number still to set. The second store shares no disk, host or provider account with the
     edge volume. A record leaves the second store after it leaves the first. At start, a record found in
     one store only is copied or delivered, never dropped. The second store is built before primary mail,
     not before the pilot. The commit path of point 4 leaves the place for it.
   - *Not designed yet, and settled before primary mail:* where the second store is; how a re-keyed edge
     is admitted to it; that delivery state is stored there too; and that it keeps the return path, so
     that a failure notice can still be sent after a TPM loss (ADR-015 point 7).
10. **EVP carries a record in bounded pieces:** a header frame, body chunks of at most 256 KiB and an end
    frame with the hash (AF-03). No frame is larger than 1 MiB. The vault accepts or refuses a record at
    its header frame, before any body chunk. A refusal delays only that account's records. At most 4
    records are in flight, and at most one of them for any one account.

### Numbers still to set

This list also covers the limits that ADR-008 and ADR-018 name. A starting value is a judgment, not a
measurement.

| Limit | Starting value, judgment | What will set it |
|---|---|---|
| Staging budget (point 3) | One eighth of the spool limit, 1 GiB in the pilot. Five sessions from one sender network at the 50 MB size limit hold 250 MiB, a quarter of 1 GiB | The most staging in use at once, in the M5 load test and demonstration 5 |
| One sender network's part of staging (point 3) | A quarter of the staging budget | The most staging one sender network uses at once in the pilot's ordinary mail |
| Per-account share of the spool (point 3) | The spool limit divided by the number of accounts, so that the shares sum to the limit | Sealed bytes per account per day, in the M5 load test |
| Signatures verified per message (point 3), and what happens at the cap | None | Signatures per message in the pilot's mail, and the processor time to verify one on the edge |
| DNS queries per message (point 3), and what happens at the cap | None | DNS queries per message in the pilot's mail, and the time they take |
| Failure notices per return path (point 8) | None | Notices per return path in the pilot, and in a test with a forged return path |
| How long the edge keeps the list of what it handed over (point 7) | 35 days | The longest gap between a backup and a finished restore in the restore drills, and the size of the list |
| How long the vault keeps a delivery id (point 6) | None; needed before primary mail | The longest time a record can wait on the edge before it is delivered again |
| Time limit for the second store's confirmation (point 9) | None; needed before primary mail | The measured time to sync a record to the second store |
| Fixed reserve on the spool filesystem (ADR-008 point 3) | None | Space used by commit records, marks and directories when T14 fills the spool |
| Outbound message size (ADR-018 point 5) | None | Sizes of the messages members send in the pilot |
| Outbound queue depth (ADR-018 point 5) | None | The queue's depth in a test with slow and unreachable remote servers |
| Refusal entries per account per hour (ADR-018 point 3) | None | Refused submissions per account per hour in the pilot, and the growth of the edge audit chain |
| Baselines for demonstration 5 (Consequences) | None | The same two times, measured on the pilot hardware with no other load |

## Alternatives

- **Hold the message in memory under a global byte budget.** The architect's first proposal in AF-02.
  Simpler, but it only moves the limit; a few large messages still stop everyone.
- **Seal directly for each recipient as bytes arrive,** with no staging. No second pass, but the edge
  must seal before it knows whether the message will be accepted, and for every recipient at once.
- **Delete undelivered mail at 14 days,** as the spool's age limit implies today. Excluded by the CEO.

## Consequences

- Each message is written twice on the edge: once to staging, once sealed. Disk writes and latency rise.
- The sealed layout changes (where the authentication results sit), which reopens a settled part of the
  spec. The change goes through `scr/004`, and INV-1's reading through `scr/001`.
- Point 4 replaces the write order of B5.3, which is also settled (B0.9), through `scr/004`.
- Staging removes the "one message plus 1 MB" of memory per message that B1.3 allows for. The correction
  goes through `scr/001`.
- The spool can grow past 14 days of mail if the vault is away longer and reception has stopped; nothing
  is discarded. ADR-008 sizes it.
- Demonstration 2 of the CEO's five tests points 4 to 6: a two-recipient write interrupted at every
  commit boundary. Demonstration 5 tests point 3: one full mailbox and slow, large messages do not stop
  the other account. It takes two measurements for the other account, each against a stated baseline: the
  time from the end of `DATA` to `250`, and the time until the message is in the mailbox.
- For demonstration 1, "account for every accepted message" means that each one was delivered, is still
  spooled, was bounced, or was removed with an audit entry and no notice (point 7). The count is made
  against the list of what the edge handed over and the edge audit chain, because a commit record is
  removed once its records have left.
- Tests:
  - *Staging:* the INV-1 scan also searches every disk, journal and core path for each staging key used in
    the run; a kill during `DATA` leaves staged files that are gone after the restart; staged files are
    gone after a rejection, a dropped session and a commit; a restart of `edge-spool` alone makes a live
    session answer `451`.
  - *Bounds:* each limit of point 3 is reached and gives the reply stated there; one sender network cannot
    use the whole staging budget; with no declared `SIZE`, the ninth recipient gets `452 4.5.3` at
    `RCPT`.
  - *One share nearly used:* with the vault away and account A's share within 10 MiB of full, a 20
    MB message to A and B gets `452 4.2.2` for A at `RCPT` and is accepted for B, with a declared
    `SIZE` and with none; two sessions at once cannot both take the last of a share; a message
    larger than it declared, which takes A over its share at commit, is refused whole.
  - *Commit:* a commit record left under a temporary name is treated as absent, and its pieces are
    removed at restart; a listed record that is absent without its mark is reported as lost.
  - *Damaged commit record:* a message for A and B is committed and answered `250` with the vault
    away, its commit record is then damaged under its final name, and the edge restarts. Both sealed
    records are kept and delivered, the damage is in the audit chain, and the operator is alerted.
  - *Duplicates:* a lost `Ack` followed by an outage longer than 30 days stores the message once; a
    recognised id gets `Ack` when the mailbox is full, and after the message was deleted.
  - *Leaving the spool:* a full mailbox, a suspended account and an old record never fail for good; a
    deleted account and a damaged record do; each removal is in the audit chain, with a null return path
    and with one that cannot be opened.
  - *Notices:* a notice names the failed recipient; at the limit further notices to one return path wait.
  - *Delivery:* an over-quota record is refused at its header frame, and the other account's records are
    not delayed; a frame over 1 MiB is refused.
  - *Primary mail, before it is allowed:* stop the second store and see `451`; destroy the edge volume
    after `250` with the vault away, start a new edge, and see both recipients of every acknowledged
    message delivered once.

## Revisit trigger

Measured write latency in the pilot; the decision to carry primary mail, which triggers point 9.
