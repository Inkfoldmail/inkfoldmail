# SCR-113: the share of a sender network in the spool

- Status: proposed; working reading of the CTO, 2026-12-30, on the size and the unit. The count after a restart is open with the CEO, and nothing is built on either answer
- Date: 2026-12-30
- Author: card writer (Sonnet 5.6), for the CTO
- Spec sections changed: B5.1 (one clause)
- Protected parts touched: none found in B0.9 for the clause itself. The frame that carries the network is a change of the frames of SCR-051 and is not in this request
- Human review needed: the CEO's answer on VB-19, the count after a restart (open with the CEO, with the CTO's recommendation; see open question 3)
- Sources: B5.1; SCR-029 (row 34); SCR-042 (change 5); SCR-050 (decision 5); SCR-107 (R4); card T14, OP-11; VB-19; ADR-008, point 6 (proposed)

## Summary
B5.1 caps what one sender network holds in the spool at 5%. At the default limit that is less than one message may be, and after a restart nothing says what a network holds. This request says how large the share is, what it counts and when the count begins.

## Changes

### Change 1: B5.1, the share of a network
- **Now** (`spec/SPEC.md:396`): "- sealed size: the sum of sealed bytes for one message across its recipients ≤ 512 MiB; any one /24 or /64 may hold at most 5% of the spool; above either cap reply `452 4.3.1`."
- **Proposed**:

  > - sealed size: the sum of sealed bytes for one message across its recipients ≤ 512 MiB; any one /24 or /64 may hold at most 5% of the spool limit or the floor, whichever is larger, counted in whole files as the spool's byte limit counts them; the floor covers the whole-file overhead of one message at the size cap (figure not yet written); the count starts at zero when `edge-spool` starts (**open with the CEO**); above either cap reply `452 4.3.1`.

- **Why**:
  - *The larger of the two.* 5% of the default 8 GB is 400,000,000 bytes, less than the 512 MiB (536,870,912) one message may hold (card T14, OP-11). The floor must also cover what whole files add to such a message (open question 1).
  - *Whole files.* It is the unit of the spool's byte limit (SCR-042, change 5).
  - *From zero* (the CTO's recommendation; the CEO decides). The merged spool removes a message's list before `250`, so no commit record outlives a commit (SCR-050); keeping the prefix would add a field or a file, both at rest. A sender cannot restart `edge-spool`, short of a fault that stops the program. The gain is at most (restarts while records wait + 1) shares, only while the vault is away, always inside the spool limit, which is recounted from the files (`crates/inkfold-spool/src/lib.rs:127-137`). *Worked out.*
- **Invariants and tests**: INV-7 (no address in a log). Tests owed by card T14c2: each side of the share; two stores at once that together pass it; a restart, after which the count is what the CEO's answer says; removal of a record gives the room back; removal of a record found at a start does not take the count below zero.

## What this does not change
- The cap of 512 MiB for one message and how it counts (SCR-050, decision 5); the reply `452 4.3.1` (SCR-029, row 34, "Said at the end of the message only"); the spool limit and the 14 days (B5.3).
- No share of an account, no reservation at `RCPT` and no cap on the number of files in V1. No text of the spec asks for any of the three.
- No frame is named or changed here. No new data at rest.

## Effects elsewhere
- Card T14c2. SCR-107, R4: its bullet on the 5% is answered for the size and the unit, not for who counts. Card T12c4e no longer waits for it for test installs (SCR-107, amendment of 2026-12-30); the cap is owed before real mail.
- The threat model, if the count starts at zero: a network can hold more than its share across a restart.

## Open questions
1. **The figure of the floor.** The cap of one message counts the four `lens`, up to 536,870,912. The share counts whole files, which are larger by up to 65,573 bytes a record (SCR-050, decision 5), 6,557,300 for 100 records, plus the list. *Worked out.* Ruled by the CTO, 2026-12-30: the floor covers that overhead; this request derives the figure from accepted text and states it, and until then there is no number. **Owed.**
2. **Who counts, and how `edge-spool` learns the network.** No accepted text says (SCR-107, R4). A field or a frame is a change of SCR-051, Part 3. Recommendation (*judgment*): `edge-spool` counts, because it holds the files and sees removals.
3. **VB-19, the count after a restart: open with the CEO.** The second review's exception for the CTO reads "still inside the accounts' shares and the spool limit", and there are no accounts' shares in V1. The CTO's recommendation: count from zero. Nothing is built on either answer.
4. **The order of this refusal among the rows of SCR-029.** Recommendation (*judgment*): with the cap on a message, at the end of the data.
