# ADR-008: Spool size

- Status: Proposed (recommended default). Needs the CEO's decision.
- Resolves: spec Appendix E, item E-8. Related: finding AF-01 in `spec/review/step-0-findings.md`.
- Date: 2026-12-28. Amended the same day after the independent review (R-27, R-43).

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

1. **Default limit: 1 GiB per account, and never less than 8 GiB.** `inkfoldmail init` writes
   `spool.max_bytes = max(8 GiB, accounts × 1 GiB)` into the signed configuration, using the account
   limit the owner chooses. That gives 50 GiB at the design point and 250 GiB at the ceiling, which is
   the 14-day figure with about 45% headroom.
2. **The age limit stays 14 days.**
3. **The spool has its own filesystem** on the edge, so a full spool cannot fill the system disk. `init`
   warns if the volume is smaller than the limit.
4. **`doctor` checks cover, from measurement.** It divides the limit by the average sealed bytes per day
   over the last 7 days. Less than 14 days of cover is a WARN. Less than 3 days is a WARN with an alert
   to admins. It is never a FAIL: a failed check blocks start-up (B0.6), and any sender can lower this
   measure by sending a week of large mail.
5. **The limit remains configurable,** as E-8 says, between 4 GiB and the size of the volume.
6. **Relative caps, made consistent with the padding buckets.** One message may hold at most 512 MiB
   across its recipients (B5.1), unchanged. One sender network may hold 5% of the spool or 512 MiB,
   whichever is larger, so that one message of the largest allowed size always fits. At the 4 GiB
   minimum that floor is one eighth of the spool. A message that can never fit gets a permanent
   `552 5.3.4`, not the temporary `452` (finding AF-19).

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
- **The 14 days are not reachable today for another reason.** The Directory expires at most 7 days ahead
  (B5.1), and without a valid Directory the edge refuses mail with `451`. During a vault outage the edge
  therefore stops accepting new mail after at most 7 days, whatever the spool size. Finding AF-01 records
  this and recommends a Directory lifetime of the spool age plus 2 days. Until that is decided, the
  spool is sized for an outage the Directory rule does not allow.
- T14 gains a test that fills the spool to each cap, and T44 a fixture for each warning level of the
  cover check.

## Revisit trigger

The M5 load test's measured bytes per sealed record; the decision on finding AF-01.
