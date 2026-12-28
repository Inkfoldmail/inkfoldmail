# ADR-019: Delivery: staging, one commit, and retention

- Status: Proposed. It writes down the CEO's "Delivery" and "Durability" rules of 2026-12-28. The text
  here has not been accepted. Needs the B6.9 cryptographer review for point 1.
- Resolves: findings AF-02, AF-03, AF-10, AF-11, R-07, R-12. Related: ADR-008, ADR-015, ADR-016.
- Date: 2026-12-28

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
   not plaintext at rest. After a crash the key is gone and the staged bytes are unreadable; the edge
   deletes them at start. The sender had no `250` and retries.
2. **Sealing streams.** When `DATA` ends and the sender checks are done, the edge reads the staged
   message back through the in-memory key and seals it for each recipient. The authentication results no
   longer sit in front of the sealed message body; they travel in the envelope. The edge can then seal
   as it reads.
3. **Bounds, each with a test.**
   - Memory per session: fixed, as the budget in B1.3 says.
   - Staging: one global byte budget. When it is used up the edge stops reading and answers `452`.
   - Work per message: caps on signatures verified, DNS queries and recipients sealed.
   - Per account: a share of the spool, and a "mailbox full" flag from the routing snapshot (ADR-016),
     both checked at `RCPT` with `452 4.2.2`.
4. **One durable commit per message.** The edge writes every recipient's sealed record, syncs them, then
   writes and syncs one commit record that lists them all, and only then answers `250`. Before the commit
   record exists nothing is deliverable, and a restart removes the pieces. After it exists every listed
   recipient is recoverable.
5. **Delivery workers read only committed work.**
6. **No duplicates after a lost acknowledgement.** Each committed record has an id that stays the same
   across every attempt to deliver it, one per account (AF-09). If the vault's acknowledgement is lost,
   the edge sends the same id again and the vault recognises it.
7. **Accepted mail is never deleted because of its age.** Fourteen days bounds how long the edge
   receives without the vault (ADR-016). It is not an expiry on stored mail. A record leaves the spool in
   two ways only: the vault acknowledges that it is durably stored, or delivery fails for good and a
   failure notice is produced.
8. **Failure notices.** Each spooled record keeps the sender's return path, sealed to an edge key, so
   that `edge-out` can send a notice if delivery fails for good, for example because the account was
   deleted. The notice contains no message content. No notice is sent to a null return path.
9. **Durability, in two classes.**
   - *Pilot:* one encrypted spool volume. If that volume is lost, mail accepted and not yet delivered is
     lost. Accepted for the non-sensitive pilot only.
   - *Primary mail:* accepted mail must survive the loss of the edge volume even while the vault is away.
     The sealed records and the commit record are written to a second, independent store before `250`.
     If the second store is unavailable the edge answers `451`. This is not built for the pilot. The
     commit path of point 4 leaves the place for it.
10. **EVP carries a record in bounded pieces:** a header frame, body chunks of at most 256 KiB and an end
    frame with the hash (AF-03).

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
- The spool can grow past 14 days of mail if the vault is away longer and reception has stopped; nothing
  is discarded. ADR-008 sizes it.
- Demonstration 2 of the CEO's five tests points 4 to 6: a two-recipient write interrupted at every
  commit boundary. Demonstration 5 tests point 3: one full mailbox and slow, large messages do not stop
  the other account.

## Revisit trigger

Measured write latency in the pilot; the decision to carry primary mail, which triggers point 9.
