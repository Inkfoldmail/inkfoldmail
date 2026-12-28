# ADR-008: Spool size

- Status: Proposed (recommended default). Needs the CEO's decision.
- Resolves: spec Appendix E, item E-8. Related: finding AF-01 in `spec/review/step-0-findings.md`.
- Date: 2026-12-28. Amended the same day after the independent review (R-27, R-43). Revised the same day for the CEO's architecture decision.
  Amended on 2026-12-28 after the second review: ST-01, ST-09, ST-16, FX-28. Amended after the
  review of the fixes: VB-01.

## Context

The edge spools sealed mail while the vault is unreachable. FR-3 requires at least 14 days. The default
limit, 8 GB, came from the two-user design. The tested ceiling is now 50,000 messages a day for 250
accounts, which is 200 messages per account per day (B0.3).

There is no measurement of sealed message size yet. The planning figure used here is **256 KiB per
sealed record**. It is a judgment, drawn from the padding buckets in B5.2 (4, 16, 64 and 256 KiB, then
1 MiB and up) and the fact that most mail is small and a little is very large. The M5 load test replaces
it with a measured figure.

On that figure:

| Install | Messages a day | Sealed bytes a day | 14 days |
|---|---|---|---|
| 5 accounts | 1,000 | 0.24 GiB | 3.4 GiB |
| 50 accounts (design point) | 10,000 | 2.4 GiB | 34 GiB |
| 250 accounts (ceiling) | 50,000 | 12.2 GiB | 171 GiB |

So 8 GB covers 14 days for a household, about 3 days at the design point, and about 16 hours at the
ceiling.

## Decision

1. **Default limit: 1 GiB per account, and the default is never less than 8 GiB.** `inkfoldmail init`
   writes `spool.max_bytes = max(8 GiB, accounts × 1 GiB)` into the signed configuration, using the account
   limit the owner chooses. That gives 50 GiB at the design point and 250 GiB at the ceiling, which is
   the 14-day figure with about 45% headroom.
2. **Fourteen days is a reception window, not an age limit.** It is how long the edge goes on receiving
   while the vault is away (ADR-016). Accepted mail is never deleted because of its age (ADR-019), so
   the spool can hold more than 14 days of mail after a long outage.
3. **The spool has its own filesystem** on the edge, so a full spool cannot fill the system disk.
   - It holds the inbound spool, staging (ADR-019 point 1) and `edge-out`'s spool (ADR-018 point 6).
   - It is persistent. Re-provisioning never replaces it.
   - It is not the filesystem of the pin store (ADR-001 point 6), so a full spool cannot block a snapshot
     or a pin change.
   - `init` refuses a limit above the volume size less the staging budget, the outbound cap (ADR-018
     point 5) and a fixed reserve.
   - A write that fails for lack of space before the commit is answered `452 4.3.1`.
4. **`doctor` checks cover, from measurement.** It divides the limit by the average sealed bytes per day
   over the last 7 days. Less than 14 days of cover is a WARN. Less than 3 days is a WARN with an alert
   to admins. It is never a FAIL: a failed check blocks start-up (B0.6), and any sender can lower this
   measure by sending a week of large mail.
5. **The limit remains configurable,** as E-8 says, between 4 GiB and the most that point 3 allows on the
   volume.
6. **Relative caps, made consistent with the padding buckets.** One message may hold at most 512 MiB
   across its recipients (B5.1), unchanged. One sender network may hold 5% of the spool or 512 MiB,
   whichever is larger, so that one message of the largest allowed size always fits. At the 4 GiB
   minimum that floor is one eighth of the spool. Above the sender network's cap the reply is
   `452 4.3.1` (B5.1).
   - *Too many recipients for the size.* The edge uses the declared `SIZE` to refuse at `RCPT`, with
     `452 4.5.3`, each recipient beyond the number that fits in 512 MiB at that size. The sender then
     delivers to the rest in a second transaction (finding AF-19). With no declared `SIZE` the edge
     reckons with the size limit it advertises, 50 MB. Sizes count as padded (B5.2). At the advertised
     limit a message pads to 64 MiB, so eight recipients fit. No message is left that no retry can
     deliver.
   - *A message that can never fit.* A permanent `552 5.3.4` is given only when the sealed record for a
     single recipient exceeds a cap that does not change: the per-message cap, the per-account share or
     the sender-network floor.
   - *Per account.* One account may hold its share of the spool. The shares sum to at most the spool
     limit. A recipient whose remaining share cannot hold the message, padded, at its declared
     `SIZE`, or at the advertised limit with none declared, gets `452 4.2.2` at `RCPT`. Only a
     message larger than it declared can still be refused whole because of one recipient's share
     (ADR-019 point 3).
   - *Staging* has a byte budget of its own on the same filesystem, and one sender network may use only a
     part of it. When it is used up the reply is `452 4.3.1` (ADR-019 point 3).

### Numbers still to set

The per-account share, the staging budget, one sender network's part of staging, the outbound limits and
the fixed reserve of point 3. ADR-019 lists each one, with its starting value if it has one and the
measurement that will set it.

## Alternatives

- **A fixed, larger default** such as 64 GB. Too large for a household's cheapest VPS and too small at
  the ceiling.
- **A share of free disk** such as 80%. Simple, but then the limit says nothing about how long an outage
  the install survives, which is the thing FR-3 promises.
- **Lower FR-3 at the ceiling** to, say, 3 days. Cheaper, but senders give up after about 5 days, so a
  two-week outage of a home vault would lose mail.

## Consequences

- At the ceiling the reference edge needs about 250 GiB of block storage. That is a recurring cost the
  operator guide must state, and under the money rules a paid volume is the CEO's decision.
- **The 14 days were not reachable in the spec as written,** because routing data expired after 7 days
  (finding AF-01). The CEO decided to keep the 14 days with a 16-day routing snapshot; ADR-016 has it.
- **A single spool volume is accepted for the pilot only.** Primary mail needs a second, independent
  store (ADR-019 point 9), which roughly doubles the storage figures above.
- T14 gains a test that fills the spool to each cap, the per-account share and the staging budget
  included, and T44 a fixture for each warning level of the cover check.
- More tests: re-provisioning keeps every record in the spool; a full spool filesystem still lets a
  snapshot and a pin change be written; `init` refuses a limit that does not leave room for staging, the
  outbound cap and the reserve; a write that fails for lack of space gives `452 4.3.1` and leaves no
  commit record; a message with a declared `SIZE` of 20 MB to nine recipients gets `452 4.5.3` for the
  ninth and is delivered to eight; a message with no declared `SIZE` gets `452 4.5.3` for the ninth
  recipient, who is served in another transaction; a 20 MB message to two accounts, one of them
  within 10 MiB of its share, gets `452 4.2.2` at `RCPT` for that one and is delivered to the other;
  a record that is too large for one recipient gets `552 5.3.4`.

## Revisit trigger

The M5 load test's measured bytes per sealed record; the decision to carry primary mail.
