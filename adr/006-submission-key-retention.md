# ADR-006: Submission-key retention

- Status: Proposed (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
- Resolves: spec Appendix E, item E-6. Related: ADR-004.
- Date: 2026-12-28. Amended the same day after the independent review (R-23). Revised the same day for the CEO's architecture decision.
  Amended on 2026-12-28 after the second review (SG-07, SG-10, SG-13, SG-16, ST-01, ST-10, ST-11, ST-17,
  RS-14), and after the fixes (FX-22, FX-48, FX-49, FX-56), and after the review of the fixes
  (VB-02). Points 4, 6 and 8 amended and point 9 replaced on 2026-12-28 from design C
  (`spec/review/second-review/redesign/C-restricted-vault.md`).

> **Still open (2026-12-28).** Do not build on these parts yet:
> - point 9, and what points 4, 6 and 8 say about a backup, a lift, or a vault that is CHECKING or RESTRICTED. They
>   are rewritten from design C and rest on WB-09 (the lift is a placed file) and WC-11 (the check at every start),
>   which await the CEO. A rebuilt edge (point 9, last rule) rests on WA-10 too;
> - the state "outcome unknown" in the schema, and whether it keeps the message (VB-14, first part);
> - how the edge tells a lost outbound record from a filesystem that is not mounted yet (VB-21), before the
>   automatic destruction of point 7 is built;
> - a first `Submit` that is answered `key-expired`, and a limit on the outcomes the edge keeps (both opened
>   by X-31);
> - the id in the `Submit` frame against the id in the signed body (VB-34);
> - a second edge (VB-23), and the source of the 1 day of slack (VB-26).

## Context

A client seals each outgoing message to the edge's current submission key. `edge-keyd` replaces that key
every week (B5.4). But a sealed submission can be used long after it was sealed: the vault may hold it
until `hold_until` (undo-send, scheduled send), and `edge-out` then retries delivery for up to 5 days,
opening it again on each attempt. If the private key is destroyed first, the message can never be sent.

The opposite pressure is that the weekly change exists to limit damage. If the edge is compromised, every
submission sealed to a key it still holds can be opened, provided the attacker also obtains the sealed
blobs, which the vault stores. The longer keys are kept, the larger that set.

The spec gives `hold_until` no upper limit.

## Decision

1. **Key validity.** Each submission key is published as
   `{key_id, pub, not_before, not_after}`, signed with the edge seal key under the label
   `inkfoldmail/v1/sig/submission-key`, by the rule of ADR-003 point 2, where
   `not_after = not_before + 8 days`. `key_id` is the SHA-256 of the submission public key (ADR-018
   point 1). Keys are issued weekly, so two overlap for one day. A client seals
   only to a key that is currently valid, and names the `key_id` in `EmailSubmission/set`.
2. **Cap on holds.** `hold_until` is at most 7 days after submission. The vault rejects a longer hold, or
   a `key_id` that is not valid, with `invalidArguments`.
3. **Retention.** `edge-keyd` keeps each private key until
   `not_after + 7 days (longest hold) + 5 days (queue lifetime) + 1 day (slack)`, that is 21 days after
   issue, and then destroys it. The 1 day is a starting value, judgment. At most four private keys exist at once.

   *A long outage can outlast a key.* A key is destroyed 13 to 21 days after a message is sealed to it. A
   submission that waits on the vault across a long outage can therefore meet a destroyed key. If
   the vault has never put it in a `Submit`, it fails with `key-expired` and the client offers to
   send it again (point 4).

   *What "destroys" guarantees.* The key is erased from memory and left out of the key file that replaces
   the old one (ADR-015 point 1). The blocks of the old file stay on the disk until they are overwritten,
   and the TPM would still unseal an old copy. So a destroyed key is out of reach of someone who holds only
   the disk, but someone who later controls the running edge and reads its raw disk may recover it. How
   far that goes depends on the seal design, which `spec/crypto.md` fixes.
4. **After destruction.** A `Submit` that names a destroyed or unknown key gets
   `OutStatus {failed, key-expired}`, unless the edge still holds its id and answers from the record
   (point 8). The code says that the edge cannot open the message. It does not prove that no edge
   ever accepted it.
   - *Never relayed.* The vault applies `key-expired` only to a submission it has never put in a
     `Submit`. It marks the submission `failed`, and the client, which has its own sent copy, offers
     to send again and seals the message to the new key. That is safe, because no edge ever had it.
     This case does not exist for a queue that came from a backup (point 9): the vault's record of having
     relayed a message is then as old as the backup.
   - *Relayed.* For a submission the vault has put in a `Submit`, `key-expired`, or no answer, means
     "outcome unknown", in ordinary running as well as when a seal epoch ends. The vault does not
     send it again. A final `OutStatus` that arrives later replaces "outcome unknown".

   *When a seal epoch ends,* as retired (for example after a TPM loss) or as compromised, there are two
   cases:
   - *The vault had relayed the submission,* and holds no final outcome for it. The vault marks it
     "outcome unknown" and does not send it again. The edge reports nothing about it, since it can
     no longer read its id. The client shows that the message may or may not have gone out, and the
     sender chooses whether to send again. A `Submit` that got no answer counts as relayed. It is
     never treated as `key-expired`, because sending it again could send the message twice.
   - *The vault had never put it in a `Submit`.* It is still on the vault, sealed to the old
     submission key. It fails with `key-expired`, as above.
5. **Scheduled sends beyond 7 days** stay on the client as a draft and are submitted once they are within
   the cap. If no device is online then, the message goes out when one is. The client says so when the
   user schedules.
6. **Delete what is no longer needed.** When a submission reaches `delivered`, `failed` or `canceled`,
   the vault replaces `submission.sealed` with an empty value and checkpoints. Old keys then protect
   nothing that still exists. The vault keeps the id of every submission that it has put in a `Submit`, also
   after the member deletes the submission. The start-up check of ADR-007 point 8 (b) needs it. No id is
   removed for now, and the vault must keep each at least as long as the edge does. Whether "outcome
   unknown" also empties the message is open (VB-14).
7. **Edge compromise runbook.** Destroy all submission keys at once and issue a new one. The seal epoch
   ends as compromised, so point 4 applies. The vault marks as "outcome unknown" each submission
   that it had relayed and for which it holds no final outcome, sends nothing again, and the sender
   chooses. A submission that it has never put in a `Submit` fails with `key-expired`, and its
   client seals it again to the new key.

   All submission keys are also destroyed, and a new one issued, automatically when `edge-out` starts with
   no outbound record (ADR-018 point 6). Otherwise a vault that kept the sealed messages could have them
   all sent again. The seal epoch may go on in that case, but the edge no longer knows what it had
   accepted. It reports to the vault that it has lost its outbound record, and the vault marks the
   submissions as in point 4, as if the epoch had ended.
8. **No replay, and no early send.** The sealed body carries `submission_id`, `key_id` and `hold_until`
   (the hold time), under the sending device's signature (ADR-018). `edge-out` refuses to send before
   `hold_until`. It keeps the id and the outcome of each submission it has accepted for as long as
   the key lives, 21 days, and after that until the vault has acknowledged the final outcome. It
   answers a repeat from its record (ADR-018 point 6). Without this the vault could send a stored
   message again, or send a held message early.

   A vault that is CHECKING or RESTRICTED acknowledges no outcome (ADR-007 point 8). The edge goes on
   trying what it had accepted, keeps every id and outcome, and repeats them after the lift. While it is
   HOLDING it takes nothing off this list.
9. **After a restore, nothing in the queue is sent unasked.** While the vault is CHECKING or RESTRICTED it
   accepts and relays no submission. At the lift (ADR-007 point 8 (i), step 4) every submission in the
   restored queue that has no final outcome becomes "outcome unknown". That covers `held`, `queued` and
   `sending`, whether or not the edge knows the id. "The edge does not know it" proves nothing: the edge may
   have sent the message, had the outcome acknowledged and forgotten the id (point 8). No rule uses it.
   - The vault never sends such a submission again unless the member asks. The client says that the message
     may or may not have gone out.
   - When the edge later repeats a final `OutStatus`, that replaces "outcome unknown" (point 4).
   - An id on the edge's list that the vault lacks is stored in the account's database, as "outcome unknown"
     until its outcome comes.
   - The owner sees one count for the install before signing the lift. INV-11 forbids showing an owner a
     member's submissions, so nobody but the member decides about one.
   - *The one exception* is a restriction in which nothing was lost: the cause is `edge holding`, and the vault
     knew everything that the edge showed (design C, 3.6). Queued messages then follow the ordinary rules.
   - If the edge was lost too, no outcome will ever come, and "outcome unknown" is final.

   *The cost:* a message that was only held, and never left, also shows as unknown. The vault cannot tell the
   two apart.

## Alternatives

- **Hold cap of 30 days.** Friendlier scheduling, but each key then lives 44 days and seven exist at
  once, which removes most of the benefit of weekly rotation.
- **Re-seal on the vault.** Impossible by design: the vault never holds a submission private key.
- **A fresh content key per message, wrapped to the submission key, re-wrapped by the client.** Lets a
  held message move to a newer key, but only when a client is online, which is the case point 5 already
  covers.

## Consequences

- Submission private keys must survive an edge restart and re-provisioning, so they sit in the sealed key
  file on the persistent volume (ADR-001). If that file is lost, for example with the TPM, a submission
  that the vault has never put in a `Submit` fails with `key-expired`, and its client seals it again
  to the new key. One that the vault had relayed, with no final outcome, is marked "outcome unknown"
  by the vault, because the edge's record of it cannot be read either. It is not sent again unless
  the sender asks (point 4).
- Sending again after `key-expired` is safe, because the vault had never relayed the message.
  Sending again after "outcome unknown" can duplicate it for recipients who already received it, and
  no list of outcomes can be made. "Outcome unknown" can also cover a message that never went out:
  the edge cannot both forget a submission and vouch for it, so the sender is told that nobody
  knows. In every other failure after acceptance, the failure status must list the outcome per
  recipient so the user can choose. That list is sealed to the sender's account, because the vault
  must not see recipients.
- **One thing this cannot stop:** a vault that sends a message its member cancelled during the undo
  window. The member asked the vault to cancel, and the edge never hears of it. The threat model must
  say so.
- Durable progress per recipient, and outbound limits held on the edge, are decided in ADR-018. The
  limits on outbound message size and queue depth (finding R-23) are named in ADR-018 point 5, and their
  numbers are listed there as still to set.
- One new code, `key-expired`, joins the registry. "Outcome unknown" is a state of a submission and needs a
  place in the schema. A test covers each boundary: a hold of exactly 7 days, a retry on day 5, a submit after
  destruction.
- Tests of an outcome that outlives its key, each ending with no second copy sent unasked:
  - a message is sealed on its key's last valid day, relayed and delivered; the link drops before
    the final `OutStatus`, and the vault is away for 14 days while the key is destroyed. When the
    vault returns, the edge still holds the outcome and repeats it, and the client shows the message
    as sent;
  - a message held for 7 days is sealed on its key's last valid day, and one recipient's server
    fails for the 5 days of the queue. The final outcome is reached on day 20, the vault is out of
    reach from day 20 to day 22, and the key is destroyed on day 21. The vault still gets the
    outcome for each recipient;
  - in ordinary running, a relayed submission that gets `key-expired`, or no answer, is "outcome
    unknown".
- Further tests: a submission held on the vault through a long outage, and never put in a `Submit`,
  meets a destroyed key and fails with `key-expired`; a repeat of an accepted submission is answered
  from the record while the first is still being retried; `edge-out` started with no outbound record
  destroys every old key and refuses a message sealed to one; `edge-out` started with no outbound record while the epoch goes on leads the vault to mark
  relayed submissions "outcome unknown"; a `Submit` whose answer was lost before the epoch ended is
  "outcome unknown", not `key-expired`; when a seal epoch ends, as retired and as compromised, the
  vault marks each submission it had relayed without a final outcome as "outcome unknown" and does
  not send it, while one it had never put in a `Submit` fails with `key-expired`.
- Tests of a restore (design C, section 5):
  - a submission in state `held`, one `queued` and one `sending` in the backup each become "outcome unknown"
    at the lift, and none is relayed;
  - one that went out and was acknowledged after the backup, and whose id the edge has forgotten, is "outcome
    unknown" and is not offered as safe to send again;
  - one that the edge still holds takes the edge's final outcome when it is repeated;
  - a message cancelled after the backup is not sent;
  - with the cause `edge holding` and nothing unknown, a queued message is sent after the lift; with one older
    id unknown, it is "outcome unknown". A crash after the first `intent` row does not change which.

## Open

- **VB-14.** The table of states is in ADR-018 point 6 (ruling X-42, marking). Whether "outcome unknown" becomes a state of
  the schema, and whether it keeps the sealed message, is put to the CEO (`resolutions.md`, list E).
- **VB-21.** Point 7 destroys every submission key when `edge-out` "starts with no outbound record". No record says
  how that is told from a spool filesystem that is mounted late, or from the first start.
  Working reading (X-65); needs the CEO's yes through SCR-005; not in force: no automatic destruction.
  `edge-out` runs again only after an operator's command that destroys the keys, and on a
  host that holds keys that command alone writes the empty record.
- **Opened by X-31.** A first `Submit` that the edge answers with `key-expired` has been relayed, so by the letter of
  point 4 it is "outcome unknown". Working reading (X-57); needs the CEO's yes through SCR-005; not in force: it is final and means
  "not accepted", except for a queue that came from a backup (points 4 and 9). And nothing limits the outcomes
  that the edge keeps while the vault never acknowledges them.
  Working reading (X-58); needs the CEO's yes through SCR-005; not in force: a limit for each account, number to set.
- **VB-34.** The hold time is called `hold_until` now, with the same value in the same position, and
  `not_before` is only the start of a key's validity (ruling X-48).
  No check says that the id in the `Submit` frame is the `submission_id` in the signed body.
  Working reading (X-56); needs the CEO's yes through SCR-004 and SCR-005; not in force.
- **VB-23.** A second edge does not know what the first accepted, so point 8 does not stop a second sending. This
  record assumes one edge, as design C does. Put to the CEO (`resolutions.md`, list E).

## Numbers to set

- The 1 day of slack in point 3. Starting value, judgment (ruling X-38). The 21 days depend on it. Set by
  the longest time past its limits that a held and retried submission needs its key, in a test of the full queue lifetime.
- How long the vault keeps the id of a relayed submission. Until it is set, no id is removed (point 6).

## Findings against this record

| Finding or ruling | State |
|---|---|
| VB-02 | Answered here, points 4 and 8, by ruling X-31 |
| VB-04 | Answered in ADR-007 point 8; the cancelled message of its scenario, here in point 9. Residual: a cancellation after the newest signed object, in a rollback without the tool, is not seen |
| VB-13 | Answered here, point 9 |
| VB-14 | The table: ADR-018 point 6 (ruling X-42). The new state: put to the CEO. Above |
| VB-21 | Working reading X-65, not in force. Above |
| VB-23 | Put to the CEO. Not touched by the designs |
| VB-26, the 1 day of slack | Marked in point 3 and under "Numbers to set" (ruling X-38) |
| VB-34, `not_before` and the frame id | The name: answered here, point 8 (ruling X-48). The frame id: working reading X-56, not in force. Above |
| VB-34, no change request named | Answered here, "Spec changes owed" |
| VB-03, VB-05, VB-06, VB-08 to VB-11 (named in the earlier banner) | Answered in ADR-007 point 8 and design C, as its table says |
| VA-25, submission ids and old backups | Answered here, point 9 |
| VA-25, a `Submit` with no answer | Answered here, point 4 |
| X-14, X-27 | Applied, point 1 |
| X-15 point 7 | Replaced by point 9 |
| X-26 points 1 and 2 | Applied, points 4, 7 and 8 |
| X-29 point 6 | The lost outbound record: applied, point 7. The part on a vault restore: replaced by point 9 |
| X-29 point 13 | Applied, point 4 |
| X-31 | Applied, points 4 and 8. The question it left on point 9 is answered there. Two others have working readings, not in force (X-57, X-58), above |

## Spec changes owed (SCR)

| Section | Words of the spec | Proposed |
|---|---|---|
| B5.4, Submission key | "`edge-keyd` generates a new submission key pair each week (HPKE suite 0x0002), signs the public half with the edge seal key" | Add: "Each key is valid for 8 days, and its private half is destroyed 21 days after issue (ADR-006 points 1 and 3)." |
| B5.4, Submission, step 4 | "honours `hold_until` (undo-send and scheduled send) before it sends `Submit`" | Add: "`hold_until` is at most 7 days after submission. `EmailSubmission/set` names the `key_id`." |
| B5.4, Submission, step 1 | "The client seals `{mail_from, rcpt[], mime}`" | The sealed body also carries `submission_id`, `key_id` and `hold_until`, under the sending device's signature (ADR-018) |
| B5.4, Submission states | "`held → queued → sending → delivered \| failed \| canceled`" | Add "outcome unknown", which a later final `OutStatus` replaces |
| B5.4, Delivery | "After a reboot, `edge-out` drops its local state and pulls again. The vault is authoritative until `OutStatus` arrives." | "`edge-out` keeps the id and outcome of each accepted submission across a restart, until the vault has acknowledged the final outcome and the key has been destroyed." |
| B5.5, `submission` | "`CHECK(state IN('held','queued','sending','delivered','failed','canceled'))`" | Add the state for "outcome unknown", and a place for the ids of relayed submissions that outlives the row |
| Appendix E, E-6 | "`edge-keyd` keeps the earlier keys needed to cover the longest hold plus the queue lifetime, and `hold_until` is capped." | Resolved by points 1 to 3 |

## History

- 2026-12-28: point 9 was replaced whole by design C. It had the vault mark a submission that the edge does not know
  as `failed` with the reason `restored` and offer it for sending again. The code `restored` is gone.

## Revisit trigger

Users asking for scheduling further ahead than 7 days; the cryptographer's view on the 21-day window.
