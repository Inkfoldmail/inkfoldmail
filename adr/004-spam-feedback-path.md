# ADR-004: Spam feedback path

- Status: Proposed, deferred from V1 (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
- Resolves: spec Appendix E, item E-4. Related: findings AF-05 and AF-06 in
  `spec/review/step-0-findings.md`.
- Date: 2026-12-28. Amended the same day after the independent review (R-13, R-19).

## V1 (CEO decision, 2026-12-28)

This record is **deferred from V1**. The CEO deferred content-based feedback to the edge, and ruled that
message parsing and spam classification stay outside the key service. In V1:

- Nothing a member reports reaches the edge. Marking a message as junk moves it on the client.
- The edge classifies with rules and a prior that ships with the release. There are no per-account
  counts, no `model_key`, and no `Feedback` frame in use. The frame number is reserved.
- Point 3 below, which had `edge-keyd` open and hash feedback, is withdrawn for any later version too.

The text below is kept as the starting point for a later version. See ADR-020.

## Context

The classifier scores mail with naive Bayes over `HMAC(model_key, token)`, blending a global prior with
per-account counts that members train by reporting junk and not-junk (B5.1). The edge needs those counts
when mail arrives. Three things are unsettled:

- **Where the counts live.** SPEC v1 kept them only on the edge. The amended schema adds `spam_weights`
  to each account database and mirrors it to the edge, so they exist in two places.
- **Who knows `model_key`.** As written, the vault knows it (it is in the Directory), the edge knows it,
  and clients need it to hash tokens. Anyone holding the key and a table can test guessed words against
  it. The counts are derived from message content, so this is a content leak, bounded to the messages a
  member chose to report.
- **How counts survive** the monthly re-provisioning of the edge.

## Decision

1. **Counts live in one place: the edge.** `spam_weights` is removed from `account.sql`. The vault holds
   nothing derived from content.
2. **`model_key` never leaves the edge.** `edge-keyd` generates it and keeps it in the sealed key file.
   It is removed from the Directory. `edge-smtpd` receives it over its Unix socket at start, to score
   arriving mail, and holds it in locked memory. Apart from `edge-keyd` itself, no other process holds it.
3. **Clients send tokens, not hashes, and sign them.** A client builds
   `{account_uuid, counter, verdict, tokens}`, signs it with its device key under the label
   `inkfoldmail/v1/sig/feedback`, and seals the result to the current edge submission key (HPKE,
   `info = "inkfoldmail/v1/feedback"`). The vault relays the blob unchanged in the `Feedback` frame,
   which now names the account.

   `edge-keyd` does the whole operation itself: it opens the blob with that `info`, checks the signature
   against a device key in the account's AIK-signed device list (the same check finding AF-05 requires
   for submissions), checks that the account in the body is the account in the frame and that `counter`
   is higher than the last one it accepted for that account, and hashes the tokens. It returns only the
   keyed hashes and the verdict to `edge-spool`, which updates that account's table. Raw tokens exist
   only in `edge-keyd`'s memory. Clients and the vault never hold `model_key`.

   Without the signature, a feedback blob would be anonymous: any member, or the vault, could train
   another account's table, for example to mark a victim's real correspondents as junk.
   Clients send feedback only for mail that arrived through the edge, never for imported mail.
4. **Bounds** (INV-5): at most 2,000 tokens and 64 KiB per feedback blob; at most 200 reports per account
   per day; at most 50,000 tokens per account table, with the least-used dropped first.
5. **Survival.** The tables sit on the edge's persistent volume (ADR-001). After each change the edge may
   export a member's table, encrypted under a key in `edge-keyd`, and the vault stores it as one opaque
   blob in that member's account database. If the volume is lost and the key file survives, the tables
   come back from those blobs. If both are lost, each account restarts from the global prior, which the
   blending formula already handles.
6. **Erasure.** When an account leaves the route table, the edge deletes its table. Deleting the account
   directory on the vault deletes the backup blob.

**The leak, stated for B2.3:** the edge holds per-account counts of keyed token hashes for the messages
members reported. A live compromise of the edge can test guessed words against them. A reader of the
edge's disk alone cannot, provided the key file is really sealed (finding AF-06). The vault holds only
ciphertext it cannot open.

**A second statement for B2.3 and INV-10:** a feedback report sends words from a stored message back to
the edge. The edge handled that message in clear when it arrived, so no new kind of content reaches it.
What is new is that the edge sees those words a second time, later, and learns which messages a member
marked. INV-10 says the edge cannot read stored mail; the requirements must name this exception.

## Alternatives

- **Counts on the vault, mirrored to the edge** (the amended schema). Survives edge loss without a backup
  step, and erasure is file deletion. But the counts then exist in two places, under a key that three
  parties hold.
- **Personal model on the client only.** The edge applies the global prior and rules; each client
  re-sorts Inbox and Junk after decrypting. No server-side leak at all. But a junk message can raise a
  push notification before the client re-sorts it, and the edge's mailbox hint is less accurate. This is
  the better end state and fits "client-evaluated rules" in B8.
- **Clients send hashed tokens,** as the spec says today. That requires every client to hold `model_key`.

## Consequences

- `edge-keyd` gains one operation, served only to `edge-spool`'s UID: open, verify and hash a feedback
  blob. Because it adds a decryption to the key process, this record also needs the B6.9 review.
- The edge must hold each account's device list, not only its hash, to check device signatures. The
  vault relays the list with the KeyBundle, and the edge checks it against `device_list_hash`.
- The schema loses `spam_weights` and gains one opaque backup column. T43 tests isolation on the edge.
- The feedback path depends on the weekly submission key, so ADR-006's retention rule applies to it.

## Revisit trigger

Client-evaluated rules shipping (move to the client-only model); a measured gain or loss in junk accuracy
from per-account counts.
