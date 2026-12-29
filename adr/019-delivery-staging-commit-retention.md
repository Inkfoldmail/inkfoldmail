# ADR-019: Delivery: staging, one commit, and retention

- Status: Proposed. It writes down the CEO's "Delivery" and "Durability" rules of 2026-12-28. The text
  here has not been accepted. Needs the B6.9 cryptographer review for point 1.
- Resolves: findings AF-02, AF-03, AF-10, AF-11, R-07, R-12. Related: ADR-008, ADR-015, ADR-016.
- Date: 2026-12-28. Amended on 2026-12-28 after the second review: RT-04, SG-15, ST-01, ST-03, ST-04,
  ST-05, ST-06, ST-07, ST-08, ST-11, ST-12, ST-13, ST-15, ST-19, RS-07, RS-09, FX-22, FX-23,
  FX-26, FX-28, FX-35, FX-48. Amended after the review of the fixes: VB-01, VB-02, VB-07, and by rulings X-41, X-45
  and X-50. Points 5, 6, 7, 8
  and 10 amended on 2026-12-28 from designs A and C in `spec/review/second-review/redesign/`.

> **Still open (2026-12-28).** The rules for a restored vault are rewritten from design C. Do not build on them yet:
> - **whatever point 7 says about a restored vault, an edge that is HOLDING or *rebuilding*, a lift or the account
>   end,** and what point 6 takes from it, rests on questions that await the CEO: WB-09 (a placed file) and WC-11
>   (the check at every start), and for a rebuilt edge WA-10;
> - **where the hand-over list lives and when it is written (VB-12).** This blocks the restore drill;
> - point 5's exception for records kept after damage: **awaits the CEO (X-32)**. The notice that cannot be sent
>   after a TPM loss: **awaits the CEO (H41)**;
> - the table of the vault's refusals (VB-20), and a mailbox that is flagged full when contact is lost (VB-17);
> - what a loss or a rollback of the spool filesystem alone does (VB-21);
> - findings with a working reading that is not in force (VB-15 in part, VB-16), or put to the CEO (VB-15 in part,
>   VB-19, VB-22, VB-23, VB-28), and whether "10 minutes for DATA" is a total (VB-24).
>
> Points 1, 2 and 4, and the two reasons for leaving the spool in point 7, can be read as they stand.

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
   - *Work per message:* a cap on signatures verified and a cap on DNS queries. At the
     cap the edge stops verifying and records the result as stopped, never as a pass (ruling X-50). The reply
     to such a message is not ruled. Card T10 (OP-10) recommends that card T12 settles it; T12 is not written yet.
   - *Per account:* a share of the spool. The shares sum to at most the spool limit. The share
     counts sealed, padded bytes, including records being written. At `RCPT` the edge refuses, with
     `452 4.2.2`, a recipient whose remaining share cannot hold this message, padded, at its
     declared `SIZE`, or at the advertised size limit when no `SIZE` is declared. The space counts
     as being written from that moment, and is freed when the transaction ends without a commit: `RSET`, a
     new `MAIL`, `QUIT`, a dropped connection, or a session time limit of B5.1 (ruling X-41). So a member whose share is nearly used does not cost another
     recipient the message. One case remains: a message that turns out larger than it declared, and
     would take a recipient over its share at commit, is refused whole with `452 4.2.2`, for the
     other recipients too.
   - *Mailbox full:* a flag from the routing snapshot (ADR-016 point 1), also checked at `RCPT` with
     `452 4.2.2`. The edge also sets the flag when the vault refuses a record as over quota, and clears it
     on the next snapshot or `Ack` for that account.
   - *Fit:* a recipient beyond what fits at the declared `SIZE` gets `452 4.5.3` at `RCPT`. With no
     declared `SIZE` the edge reckons with the size limit it advertises, 50 MB. Sizes count as padded, so
     eight recipients fit at that limit. `552 5.3.4` is given only when the sealed record for a single
     recipient exceeds a cap that does not change (ADR-008 point 6). *Not in force.* Working reading (X-43); needs
     the CEO's yes through SCR-003: that reply goes, because `init` refuses a spool limit under which one record
     would not fit an empty share (ADR-008 point 3).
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
     audit chain and alerts the operator. Each carries its own delivery id, account and hash (B5.3).
     Whether the edge also delivers them is point 5.
   - The commit record is removed only after every record it lists has left the spool. Each departure is
     recorded durably first, so a listed record that is absent without that mark is reported as lost and
     never assumed delivered.
   - A message counts as accepted once its commit record is durable. A crash after that and before `250`
     can therefore deliver a message that the sender then sends again.
5. **Delivery workers read only committed work.** This is the CEO's rule of 2026-12-28.
   - *Awaits the CEO (X-32):* one exception, for the sealed records that point 4 keeps when a commit record is
     damaged. On a "yes", the edge delivers those records too. One whose sender never had `250` is a duplicate at
     worst. On a "no", the workers do not touch them: they stay on the spool, kept, audited and alerted, and what
     then becomes of them is not designed.
6. **No duplicates after a lost acknowledgement.** Each committed record has an id that stays the same
   across every attempt to deliver it, one per account (AF-09). If the vault's acknowledgement is lost,
   the edge sends the same id again and the vault recognises it. The vault keeps each delivery id with
   the stored message, and keeps the id after the message is deleted. Ids have no age limit; the 30 days
   of B5.3 goes, through `scr/004`. A recognised id is answered with `Ack`, before any quota check, and
   stores nothing. An id outlives its message, so this store grows by one id for every message ever
   received, 50,000 a day at the size B0.3 is tested to. How long an id must be kept is a number still to
   set, before primary mail. Until then no id is removed. Whatever the number is, the vault keeps an id at
   least as long as the edge keeps it on the hand-over list (point 7). Otherwise the start-up check of
   ADR-007 point 8 (b) would, by its (c), restrict a vault that was never rolled back.
7. **Accepted mail is never deleted because of its age.** Fourteen days bounds how long the edge
   receives without the vault (ADR-016). It is not an expiry on stored mail. A record leaves the spool in
   two ways only: the vault acknowledges that it is durably stored, or delivery fails for good.
   - *Durably stored* means committed and synced on the vault's own storage. Mail that the vault
     acknowledged after its last backup is lost if the vault is restored from that backup. The lift names the
     count, and each member then sees their own missing messages, by hour (ADR-007 point 8 (l)). The threat
     model states this loss (CTO decision H38). It is
     accepted for the non-sensitive pilot. Before primary mail, a rule is designed under which the edge
     keeps a record until a signed backup covers it.
   - *The hand-over list.* The edge keeps the id, account and time, to the hour as in `received_hour`, of
     every record it handed over (ruling X-45). For how long
     is a number still to set. The list has two uses: at each handshake the edge shows the newest id of each
     account that has not ended, and a vault that lacks one is restricted; and after a lift each member's list of
     missing mail is made from it. While the edge is HOLDING the list neither grows nor is trimmed, and that time
     does not count toward its age. **Open (VB-12):** which volume holds it, and whether the entry and the
     departure mark of point 4 are one synced write. Until that is settled, a crash between the two, or the loss
     of that volume, hides a rollback, and nobody is told of the mail that was lost.
   - *Fails for good* has two cases: the account no longer exists, or the record is damaged on the edge's
     disk. A record never fails for good because of its age, because a mailbox is full or because an
     account is suspended. The name of the `Nack` code is fixed in `spec/evp.md`.
   - *"The account no longer exists"* is not decided by the vault's answer alone. The edge treats that refusal as
     final if it holds the account's end. If it holds a pin or a line for the account and no end, or while the
     install is *rebuilding* (design A), a refusal without an end is a deferral and an alert. The designs differ on
     one case, an account of which the edge holds neither: see "Open".
   - *The account end* is the owner-signed record of design A, section 3:
     `{install_id, account_uuid, chain_head, serial}`, signed by the threshold of the roster in force. An
     offboarding goes in this order (design C, 3.7):
     1. the vault revokes the devices, suspends the account and stops its addresses. An admin may do this;
     2. the owners sign the end. Until they do, the mailbox is kept, and mail already in the spool is delivered
        to it;
     3. the vault sends the end to the edge, and the edge acknowledges it;
     4. only then does the vault delete the mailbox and set `deleted`. From here a refusal is final.
   - *Until the end record is in the contracts,* the vault's answer stays final in ordinary running, and the rule
     above applies only while the edge is HOLDING or rebuilding. The cost of that interim: a vault that was rolled
     back unseen could make a false refusal final.
   - *A vault that is CHECKING or RESTRICTED* defers every delivery, acknowledges none and refuses none for good.
     A HOLDING edge hands nothing over, and its spool stays whole (ADR-007 point 8). The limits of point 3 go on
     applying.
   - *What follows a final failure.* A failure notice is sent, unless the return path is null. Either way the
     removal is written to the edge audit chain.
     *Awaits the CEO (H41):* a second reason for sending none, a return path that can no longer be opened because
     the edge's TPM was lost (ADR-015 point 7). It is an exception to the CEO's rule on return-path data. On a
     "yes" it is accepted for the pilot, and the removal is audited without a notice. On a "no" the sealing format
     has to change now, so that the return path outlives the TPM, and no design for that exists.
   - An address that is moving to another account waits only for the records of its previous account
     (ADR-016 point 8). These two ways out are what ends that wait.
8. **Failure notices.** Each spooled record keeps the sender's return path, sealed to an edge key, so
   that `edge-out` can send a notice if delivery fails for good, for example because the account was
   ended. The notice contains no message content. No notice is sent to a null return path.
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
    its header frame, before any body chunk. A refusal delays only that account's records. Which refusals
    exist beside "over quota" and "no such account", and what the edge does after each, is open (VB-20). At most 4
    records are in flight, and at most one of them for any one account.

### Numbers still to set

This list also covers the limits that ADR-008 and ADR-018 name. A starting value is a judgment, not a
measurement.

| Limit | Starting value, judgment | What will set it |
|---|---|---|
| Staging budget (point 3) | One eighth of the spool limit, 1 GiB in the pilot. Five sessions from one sender network at the 50 MB size limit hold 250 MiB, a quarter of 1 GiB | The most staging in use at once, in the M5 load test and demonstration 5 |
| One sender network's part of staging (point 3) | A quarter of the staging budget | The most staging one sender network uses at once in the pilot's ordinary mail |
| Per-account share of the spool (point 3) | The spool limit divided by the number of accounts, so that the shares sum to the limit | Sealed bytes per account per day, in the M5 load test |
| Signatures verified per message (point 3) | None | Signatures per message in the pilot's mail, and the processor time to verify one on the edge |
| DNS queries per message (point 3) | None | DNS queries per message in the pilot's mail, and the time they take |
| Failure notices per return path (point 8) | None | Notices per return path in the pilot, and in a test with a forged return path |
| How long the edge keeps the list of what it handed over (point 7) | 35 days | The longest gap between a backup and a finished restore in the restore drills, and the size of the list |
| How long the vault keeps a delivery id (point 6) | None; needed before primary mail. Never below the life of the hand-over list above, or a serving vault restricts itself falsely (XC-08) | The longest time a record can wait on the edge before it is delivered again |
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
- The hand-over list is a record at rest on the edge of who received mail and in which hour. `scr/002` names it
  in the threat model and says whether it is encrypted (ruling X-45).
- An admin who is not an owner cannot finish a deletion alone (point 7).
- While a vault is restricted the spool goes on filling, because nothing is taken before the lift.
- For demonstration 1, "account for every accepted message" means that each one was delivered, is still
  spooled, was bounced, or was removed with an audit entry and no notice (point 7). The count is made
  against the list of what the edge handed over and the edge audit chain, because a commit record is
  removed once its records have left. VB-12 finds nothing independent to count against, and is open.
- Tests:
  - *Staging:* the INV-1 scan also searches every disk, journal and core path for each staging key used in
    the run; a kill during `DATA` leaves staged files that are gone after the restart; staged files are
    gone after a rejection, a dropped session and a commit; a restart of `edge-spool` alone makes a live
    session answer `451`.
  - *Bounds:* each limit of point 3 is reached and gives the reply stated there; one sender network cannot
    use the whole staging budget; with no declared `SIZE`, the ninth recipient gets `452 4.5.3` at
    `RCPT`; a message over the cap on signatures or on DNS queries has its result recorded as stopped, and never
    as a pass.
  - *One share nearly used:* with the vault away and account A's share within 10 MiB of full, a 20
    MB message to A and B gets `452 4.2.2` for A at `RCPT` and is accepted for B, with a declared
    `SIZE` and with none; two sessions at once cannot both take the last of a share; the space
    counted at `RCPT` is free again after `RSET`, a new `MAIL`, `QUIT`, a dropped connection and a session time
    limit; a message
    larger than it declared, which takes A over its share at commit, is refused whole.
  - *Commit:* a commit record left under a temporary name is treated as absent, and its pieces are
    removed at restart; a listed record that is absent without its mark is reported as lost.
  - *Damaged commit record:* a message for A and B is committed and answered `250` with the vault
    away, its commit record is then damaged under its final name, and the edge restarts. Both sealed
    records are kept, the damage is in the audit chain, and the operator is alerted. If the CEO says "yes" to
    X-32, both are also delivered.
  - *Duplicates:* a lost `Ack` followed by an outage longer than 30 days stores the message once; a
    recognised id gets `Ack` when the mailbox is full, and after the message was deleted.
  - *Leaving the spool:* a full mailbox, a suspended account and an old record never fail for good; an
    ended account and a damaged record do; each removal is in the audit chain, with a null return path
    and with one that cannot be opened.
  - *No such account:* while the edge is HOLDING or *rebuilding*, a vault that says so for an account with a live pin
    and no end is answered with a deferral and an alert, and the record stays. In ordinary running the same test
    holds only once the end record is in the contracts; until then the vault's answer is final there (point 7).
    With the end on the edge it is final and each sender gets a notice; an
    offboarding whose end the edge has not acknowledged keeps its mailbox.
  - *Restore:* with a restricted vault no record leaves the spool, and a wrong backup that is replaced by the right
    one before the lift loses none of it; the hand-over list is not trimmed while the edge is HOLDING.
  - *Notices:* a notice names the failed recipient; at the limit further notices to one return path wait.
  - *Delivery:* an over-quota record is refused at its header frame, and the other account's records are
    not delayed; a frame over 1 MiB is refused.
  - *Primary mail, before it is allowed:* stop the second store and see `451`; destroy the edge volume
    after `250` with the vault away, start a new edge, and see both recipients of every acknowledged
    message delivered once.

## Open

- **VB-12.** The smallest fix that the review proposes: the list is kept beside the commit records on the spool
  filesystem, the departure mark is the list entry in one synced write, the audit chain takes an entry when a commit
  becomes durable, and the `250` names the commit. Working reading (X-60); needs the CEO's yes through SCR-004; not in force: the
  same, except that the text of `250` does not change. Design C says that the one synced write would remove its crash
  case.
- **A refusal "no such account" for an account of which the edge holds neither a pin nor a line, in ordinary
  running.** Design C, 3.7: final. Design A, section 3, "The account end": "Without it the refusal is a deferral", and
  its table of records says "final only with an account end". The designs disagree.
  Working reading (X-67); needs the CEO's yes through SCR-004; not in force: design A's rule, from the moment the end record is in the
  contracts. Under it no record gives a way out for mail of such an account: it stays in the spool with no rule that
  ends it. That gap is open too.
- **ZC-02.** When the edge was rebuilt after an end, an account frame proves the end by the owners' list, and the
  mailbox is deleted with no choice of `keep as ciphertext` (ADR-007, "Open").
- **VB-17.** Its fix must read "while the vault is unreachable or restricted" (design C, section 5). Point 3 still has
  the old rule: the flag is cleared only by a snapshot or an `Ack`, and neither comes in an outage.
  Working reading (X-62); needs the CEO's yes through SCR-003; not in force.
- **VB-20.** A restricted vault gives one answer, defer. The table for ordinary running is missing.
  Working reading (X-64); needs the CEO's yes through SCR-004; not in force.
- **VB-21.** The loss, or an older state, of the spool filesystem alone is not detected, and with it the hand-over list
  is gone. After a restore the tool must then show "unknown" and not zero. The second part of VB-21: put to the CEO (`resolutions.md`, list C).
- **Opened by X-30:** when the space that was counted at `RCPT` is freed. Closed by ruling X-41, point 3.
- **Opened by X-32:** when a damaged commit record is finally removed; which operator notice the alert is; and that the
  gate on moving an address (ADR-016 point 8) does not mention the records kept this way.
  Working reading (X-59); needs the CEO's yes through SCR-004; not in force. It follows the CEO's answer on X-32.
- **VB-16.** Working reading (X-61); needs the CEO's yes through SCR-003; not in force.
- **VB-24.** No reading is given (X-66). Whether "10 minutes for DATA" (B5.1) is a total or a limit for each block is
  open, for SCR-003, and the spec's sentence stays as it is. The load of demonstration 5 (how many sender
  networks, how slow, how large) is a number to set.
- **VB-15, first part.** Working reading (X-43); needs the CEO's yes through SCR-003; not in force. Point 3, "Fit".
- **VB-15, second part** (the reply for a message over the size limit), **VB-19, VB-22, VB-23, VB-28:** put to
  the CEO (`resolutions.md`, list E).

## Findings against this record

| Finding or ruling | State |
|---|---|
| VB-01 | Answered here, point 3, "Per account", by ruling X-30 |
| VB-02 | Answered in ADR-006 points 4 and 8, by ruling X-31; repeated here in point 9 |
| VB-03 | Answered here, point 7, and ADR-007 point 8 (d) |
| VB-06 | Answered here, point 7, and ADR-007 point 8 (g). Until the end record is in the contracts, only while HOLDING or rebuilding |
| VB-07 | Answered here, point 4. Delivery of the kept records awaits the CEO (X-32). The rest: working reading X-59, not in force |
| VB-04, VB-05, VB-08 to VB-11 (named in the earlier banner) | Answered in ADR-007 point 8 and design C, as its table says |
| VB-12 | Working reading X-60, not in force. Above. It blocks the restore drill |
| VB-15, VB-16 | VB-15, first part: working reading X-43, not in force; point 3, "Fit", and ADR-008. Second part: put to the CEO. VB-16: working reading X-61, not in force |
| VB-17 | Working reading X-62, not in force. Above |
| VB-19 | Put to the CEO. Point 9: after a restart the edge cannot know what each sender network holds |
| VB-20 | In part: working reading X-64, not in force. Above |
| VB-21 | First part: working reading X-65 (ADR-006), not in force. Second part: put to the CEO. Above |
| VB-22 | Put to the CEO. Point 1: a key held in `edge-smtpd` against the letter of INV-2 |
| VB-23 | Put to the CEO. One edge is assumed |
| VB-24 | Open (X-66 gives no reading). Point 3, "Staging", and the load of demonstration 5 |
| VB-26 | Answered: each figure is marked and listed in its own record, ADR-006, ADR-008 and ADR-016 (ruling X-38) |
| VB-28 | Put to the CEO, with H41. Points 4, 7 and 8 |
| VB-29 | Answered here, point 7: the hour (ruling X-45). SCR-002 names the list |
| VB-31 | Answered in ADR-020 point 4 (ruling X-46), which names point 9 here, since the table under "Numbers still to set" lacks its undesigned parts |
| VB-36 | Answered in ADR-008 point 1 (ruling X-49); the share is in this record's table |
| VB-37, the caps on signatures and DNS queries | Answered here, point 3, for what the edge does (ruling X-50). The reply is not ruled: card T10 (OP-10) recommends that card T12, not written yet, settles it |
| WC-03, XA-03, YA-05 | Answered in designs A and C; here only in that the limits of point 3 go on applying |
| WC-04 | Answered in ADR-007 point 8 (c), only as far as VB-12 is |
| WC-05, XA-07, YA-04 | Answered here, point 7, and design A, "The account end" |
| XC-08, the life of a delivery id | Answered here, "Numbers still to set" |
| WC-15 | Answered in design C, 3.1 and 3.4 |
| ZC-02 | **Open.** Above |
| X-5, X-28 points 1 to 3 | Applied, points 3 and 6, Consequences |
| X-13 points 1 to 5 | Applied, points 6, 7 and 9 |
| X-15 point 6 | Applied, point 7 |
| X-15 point 9 | Applied in ADR-016 point 8; point 7 refers to it |
| X-16 point 6 (H41) | Awaits the CEO. Point 7 |
| X-16 point 7 | Applied; the second store is not designed (point 9) |
| X-26 points 1 and 4 | Applied, points 8 and 9 |
| X-30 | Applied, point 3. Its question: ruling X-41 |
| X-31 | Applied, point 9 |
| X-32 | Applied in point 4. The exception in point 5 awaits the CEO |

## Spec changes owed (SCR)

| Section | Words of the spec | Proposed |
|---|---|---|
| B1.2, INV-1 | "Plaintext message bytes MUST never reach any filesystem or swap on the edge" | The words stay. Add the reading of point 1: "Ciphertext whose key exists only in locked memory is not plaintext at rest." |
| B1.2, INV-2 | "Its own keys (TLS, DKIM, edge-seal, weekly submission) live only in `edge-keyd`" | Put to the CEO (VB-22). If the staging key stays in `edge-smtpd`, add: "A key made for one message and held only in locked memory is not one of them." |
| B3.3 | "keep spooling up to the spool limit or 14 days, then reply `452 4.3.1`" | "keep spooling up to the spool limit, for as long as reception is authorised (ADR-016). Accepted mail is never removed because of its age." |
| B5.2, step 1 | "`M = Authentication-Results header ‖ received message` (dot-unstuffed)." | "`M = received message` (dot-unstuffed). The authentication results travel in the envelope." |
| B5.3, Write order | "write to `tmp` → `fsync` → rename to `ready` → `fsync` the directory → only then reply `250`" | "write and sync every recipient's record this way, then write and sync one commit record that lists them, and only then reply `250`" |
| B5.3, Spool limits | "8 GB by default, configurable (E-8), or 14 days. Beyond either, reply `452 4.3.1`." | Drop "or 14 days". The size is ADR-008's |
| B5.3, EVP | "`u32 len (≤ 72 MiB) \| u8 type \| body`" and "one record per frame" | Frames of at most 1 MiB: a header frame, body chunks of at most 256 KiB, an end frame with the hash (point 10) |
| B5.3, Semantics | "the vault deduplicates on `(delivery_id, account)` for 30 days" | "the vault deduplicates on `(delivery_id, account)`; an id has no age limit until ADR-019 sets one" |
| B5.3, Semantics | "during a migration the vault withholds `Ack`, so the edge keeps the mail" | Add: "So does a vault that is CHECKING or RESTRICTED." |
| B5.5, `ingest_dedupe` | "`CREATE TABLE ingest_dedupe(delivery_id BLOB PRIMARY KEY, at INTEGER NOT NULL) WITHOUT ROWID`" | Add a mark for *missing* (ADR-007 point 8 (i), step 5) |
| B5.5, Export and delete | "Delete: set state `deleted` → remove addresses → delete the account directory → keep an audit entry." | "Delete: state `offboarding`, addresses stopped → the owners sign the account end → the edge acknowledges it → delete the account directory → set state `deleted` → keep an audit entry." |
| B5.10, Offboarding | "`Account/offboard` \| ✔ \| ✔ \| ✗" | An admin may start it. It is complete when the edge has acknowledged an account end signed by the threshold of owner keys |

## History

- 2026-12-28: point 7 no longer has the vault's refusal alone decide that an account is gone, and no longer says that
  a restored vault may acknowledge deliveries. Design C, 3.1 and 3.7, replaced both.
- 2026-12-28: point 5 had stated the exception for damaged commit records as a rule. It waits for the CEO.

## Revisit trigger

Measured write latency in the pilot; the decision to carry primary mail, which triggers point 9.
