# ADR-006: Submission-key retention

- Status: Proposed (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
- Resolves: spec Appendix E, item E-6. Related: ADR-004.
- Date: 2026-12-28. Amended the same day after the independent review (R-23). Revised the same day for the CEO's architecture decision.
  Amended on 2026-12-28 after the second review (SG-07, SG-10, SG-13, SG-16, ST-01, ST-10, ST-11, ST-17,
  RS-14), and after the fixes (FX-22, FX-48, FX-49, FX-56), and after the review of the fixes
  (VB-02).

> **Not sound yet (2026-12-28).** An independent review after the fixes
> (`spec/review/second-review/fix-review-storage.md`, findings VB-03 to VB-06 and VB-08 to VB-11) found
> that the rules for a restored vault before the lift cannot be followed to the end. Those rules are
> being designed again. Do not build on them.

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
   issue, and then destroys it. At most four private keys exist at once.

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
   nothing that still exists.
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
8. **No replay, and no early send.** The sealed body carries `submission_id`, `key_id` and `not_before`
   (the hold time), under the sending device's signature (ADR-018). `edge-out` refuses to send before
   `not_before`. It keeps the id and the outcome of each submission it has accepted for as long as
   the key lives, 21 days, and after that until the vault has acknowledged the final outcome. It
   answers a repeat from its record (ADR-018 point 6). Without this the vault could send a stored
   message again, or send a held message early.
9. **A restored vault sends nothing from its old queue.** A vault restored from a backup relays no
   submission from the restored queue. The edge sends the vault the outcome of every submission id it
   holds (ADR-018 point 6), and the vault takes that outcome. Only a restored submission that the edge
   does not know is marked `failed` with the reason `restored`, and the sender's client offers to send
   again. So a message that went out after the backup is not offered for sending a second time. Without
   this rule a message that its member cancelled after the backup would be sent (ADR-007 point 8). This
   rule is for an old queue on the vault. When it is the edge's seal epoch that ends, point 4 applies.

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
- Two new codes, `key-expired` and `restored`, join the registry. A test covers each boundary: a hold of
  exactly 7 days, a retry on day 5, a submit after destruction.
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
  destroys every old key and refuses a message sealed to one; a vault restored with a held
  submission in its queue, which the edge does not know, marks it `failed` with the reason
  `restored` and never relays it, and one that went out after the backup shows the outcome the edge
  holds; `edge-out` started with no outbound record while the epoch goes on leads the vault to mark
  relayed submissions "outcome unknown"; a `Submit` whose answer was lost before the epoch ended is
  "outcome unknown", not `key-expired`; when a seal epoch ends, as retired and as compromised, the
  vault marks each submission it had relayed without a final outcome as "outcome unknown" and does
  not send it, while one it had never put in a `Submit` fails with `key-expired`.

## Revisit trigger

Users asking for scheduling further ahead than 7 days; the cryptographer's view on the 21-day window.
