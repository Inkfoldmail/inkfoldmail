# ADR-004: Spam feedback path

- Status: Proposed (recommended default). Needs the CEO's decision.
- Resolves: spec Appendix E, item E-4. Related: finding S-06 in `spec/review/step-0-findings.md`.
- Date: 2026-12-28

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
   It is removed from the Directory. `edge-smtpd` and `edge-spool` receive it over their Unix sockets at
   start and hold it in locked memory.
3. **Clients send tokens, not hashes.** A client seals the token list of the reported message, with the
   verdict, to the current edge submission key (HPKE, `info = "inkfoldmail/v1/feedback"`). The vault
   relays the blob unchanged in the existing `Feedback` frame. `edge-spool` asks `edge-keyd` to open it,
   hashes the tokens and updates the member's table. Clients and the vault never hold `model_key`.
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
edge's disk alone cannot, provided the key file is really sealed (finding S-06). The vault holds only
ciphertext it cannot open.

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

- `edge-keyd` gains one operation, opening feedback blobs, served only to `edge-spool`'s UID.
- The schema loses `spam_weights` and gains one opaque backup column. T43 tests isolation on the edge.
- The feedback path depends on the weekly submission key, so ADR-006's retention rule applies to it.

## Revisit trigger

Client-evaluated rules shipping (move to the client-only model); a measured gain or loss in junk accuracy
from per-account counts.
