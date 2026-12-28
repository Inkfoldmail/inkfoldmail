# Fixer reports, later passes: 007, 008, 015, 019, 020

Reports of the same Opus 5.6 agent after the second and third passes on 2026-12-28, in order, kept as
written with file paths shortened. The first-pass report is `fix-5-records-007-008-015-019-020.md`. The rulings that answer them are
X-17 to X-29 in `../resolutions.md`. The lists headed "design gaps" are not answered by any ruling yet.

---

## Report 2

The second pass is applied to ADR-007, 008, 015, 019 and 020, with one exception that needs your ruling: X-28 point 3's count of ten recipients is wrong. I edited only those five files. Point numbers and Status lines are unchanged, and the FX ids are on each "Amended" line.

### Needs your ruling: "ten recipients at most"

The count is 512 divided by 50, but B5.2 pads a 50 MB message to 64 MiB. Ten sealed records would take 640 MiB, over the 512 MiB cap. At that size **eight** fit, which is also the figure in AF-19.

I wrote the rule without a count: with no declared `SIZE`, the edge reckons with 50 MB, padded, and refuses the first recipient that would not fit with `452 4.5.3` at `RCPT`. If you agree, X-28 point 3 should say eight.

### What was done

| Item | Record and point | Result |
|---|---|---|
| 1. X-25 (FX-15, 21, 24) | 007 pt 8, tests | applied |
| 2. X-27 (FX-19, 29) | 007 pts 1, 3, tests | applied; pt 2 already listed `install_id` |
| 3. FX-27 | 007 pt 8 | applied |
| 4. X-28 pt 1 (FX-26) | 019 pt 6, numbers table | applied; until the number is set, no id is removed |
| 5. X-28 pt 2 (FX-23) | 015 and 019 Consequences | applied |
| 6. X-28 pt 3 (FX-28) | 008 pt 6; 019 pt 3 "Fit"; tests in both | applied, except the count of ten |
| 7. X-26 pt 1 (FX-22) | 015 pt 7, tests; 019 pt 9 | applied |
| 8. X-20 pt 5 (FX-12) | 015 pt 6, tests | applied |
| 9. X-23 (FX-18) | 015 | no change: it never says when the edge makes its keys at first setup |
| 10. H42, H43 (FX-03, FX-34) | 020 pt 1 table, Alternatives | applied |
| X-26 pt 4 (FX-35) | 019 pt 8 | already said; id added |
| FX-25 | 019 pt 3 | left as written |

### Possible contradictions in other records

- **ADR-018 and ADR-006 Consequences:** when I read them, 018 still had the edge reporting "outcome unknown" to the vault, and 006 said such a submission "is reported". X-26 point 1 says the vault marks it and the edge reports nothing. Their editors may still be working on this.
- **ADR-006's compromise runbook (point 7):** queued submissions fail with `key-expired` and clients send them again. X-26 point 1 marks everything handed to an ended epoch, with no final outcome, as "outcome unknown", and an epoch can also end as *compromised*. The runbook needs to say which rule applies to submissions the edge had already accepted.

### Numbers still to set

One is new, in ADR-019's table: how long the vault keeps a delivery id. It has no starting value and is needed before primary mail. It will be set by the longest time a record can wait on the edge before it is delivered again. The rest of the list is unchanged.

---

## Report 3

The third pass is applied to ADR-007, 008, 015, 019 and 020. One contradiction needs a ruling: when a roster's 72 hours end if the edge is lost while that roster is waiting. I edited only my five records. Point numbers and Status lines are unchanged, and the FX ids are on the "Amended" lines.

| Item | Record and point | Result |
|---|---|---|
| 1. X-28 pt 3 corrected (FX-28) | 008 pt 6; 019 pt 3 "Fit"; tests in both | applied; eight fit at the advertised limit, and the ninth gets `452 4.5.3` |
| 2. X-29 pt 6 (FX-49) | 007 pt 8, tests | applied; 019 does not mention the restored queue |
| 3. X-29 pt 6, X-26 pt 1 (FX-48, FX-22) | 015 pt 7, tests; 019 pt 9 | applied; 015 also says a `Submit` with no answer counts as accepted (X-29 pt 13, FX-56) |
| 4. X-29 pt 1 (FX-41) | 015 pt 6, tests | applied, pointing to ADR-014 |
| 5. X-29 pt 3 (FX-43, FX-53) | 007, 015 | no change: neither record says what the owner's list contains |
| 6. X-29 pt 8, H44 (FX-51) | 020 pt 1 table, Alternatives | applied |
| 7. X-29 pt 4 (FX-46) | 020 pt 1, H43 row | applied: every other device is linked again after the reset |
| Not on your list: FX-42 | 020 pt 1, H42 row | "last sender" was no longer right, so the row now says "the account that is its `send_holder`" |

### Contradiction that leaves a record wrong

**A roster still waiting when the edge is lost.** X-29 point 1 says it waits 72 hours at the rebuilt edge, counted from the hand-over. X-20 point 5 still says the re-key waits until that roster's `effective_at`. ADR-014 point 5 now carries both, and they give different end times. ADR-015 follows X-29. If that is right, the `effective_at` sentence should go from ADR-014 point 5 and X-20 point 5.

### Further gaps for the reviewers

- **`effective_at` that has passed unseen:** no rule covers a roster whose 72 hours ran out after the last receipt but before the re-key. Read literally, it waits another 72 hours.
- **Losing the outbound record:** no record names the frame in which the edge reports this, or says how the edge notices the loss.
- **The hand-over list:** no record says which edge volume holds it, so it is unclear whether it survives a TPM loss, when the pin store is discarded. "Accounted for" depends on it.

There are no new numbers to set.
