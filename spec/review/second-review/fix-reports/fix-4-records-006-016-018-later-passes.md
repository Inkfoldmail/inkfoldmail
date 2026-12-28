# Fixer reports, later passes: 006, 016, 018

Reports of the same Opus 5.6 agent after the second and third passes on 2026-12-28, in order, kept as
written with file paths shortened. The first-pass report is `fix-4-records-006-016-018.md`. The rulings that answer them are
X-17 to X-29 in `../resolutions.md`. The lists headed "design gaps" are not answered by any ruling yet.

---

## Report 2

Second pass on ADR-006, 016 and 018: all ten items are applied. I edited only those three files, renumbered nothing, left Status lines alone, and ran no git commands. The FX ids are in each "Amended" line.

| Item | Record and point | Result |
|---|---|---|
| 1. X-24 (FX-30, 32) | 016 p1 (pending changes; 48 h against 36 h), p6, p10, tests; 018 p8 | applied |
| 2. X-25 (FX-15, 21) | 016 p1, p8, p11, tests; 018 p7, tests | applied. Check 1 already refuses a suspended account's submissions |
| 3. X-26 (FX-22, 33, 35) | 006 p4, p7, p9, Consequences, tests; 018 p3, p5, p6, numbers table, tests | applied; one gap marked `[OPEN]`, see 1 below |
| 4. X-17 (FX-01, 02, 03, 38) | 018 p4, p9, Alternatives (H32 reworded, H42 added), Consequences (both residuals), demonstration 3, tests | applied |
| 5. X-18 p1 (FX-04) | 018 p4, tests | applied. 016 said nothing on this |
| 6. X-22 (FX-34, H43) | 018 p7, Alternatives, demonstration 3 (three ways) | applied |
| 7. X-27 p6 (FX-29) | 016 p3 | applied |
| 8. X-28 p4 (FX-31) | 016 p4, p5, tests | applied |
| 9. X-20 p4 (FX-08) | 016 p11, tests | applied. Neither record said that route stops depend on the vault; I added that they survive a rebuild |
| 10. FX-36 | 016 p11 | applied. The two cells stay `[OPEN]`; the plain `451` cells are unchanged |

**Two wordings of mine to check**
- **018 p3, check 7** now tests the `submission_id` in the signed body. A repeat is answered on the id in the frame, before the signature is checked. If check 7 used only the frame's id, a vault could resend an old message under a new one.
- **018 p9** defines "sending as another member" by `send_holder`. X-1 point 5 still says "last holder"; see 2 below.

**New contradictions or gaps**
1. **Outbound record lost, epoch not ended.** If `edge-out` starts with no outbound record but the key file survives, the submission keys are destroyed and the seal epoch goes on. X-26 point 1 covers only an epoch that ends. Here `key-expired` would wrongly say the edge never accepted the message. ADR-006 p7 marks what the vault then shows as `[OPEN]`.
2. **X-1 points 3 and 5 against X-17 point 2.** Take an alias that B held receive-only and that then moves to A. `send_holder` is none, so A may send with no release. By X-1's wording B was the last holder and signed nothing, so A would be "sending as another member". I followed X-17. X-1 point 5 needs the same words.
3. **Restored queue (X-15 point 7).** A submission that went out after the backup comes back from the restore as unsent. It is marked `failed`, `restored`, and the client offers to send again, so recipients can get a second copy. The edge may still hold the outcome, but no ruling has the vault ask for it.
4. **Full-mailbox notice (X-28 point 4).** It is outside the 4 a day and no limit of its own is given. Nothing says how the edge reaches the member.

**Seam in ADR-013 p9** (not my file; its editor may still be working). When I read it, it still had the 24-hour release and the "treated as newer" rule for holder records, and did not mention `send_holder`. 018 cites that point for `send_holder` after a rebuild, and 016 p11 cites it for release after a rebuild, so X-20 has to land there.

**Numbers still to set:** unchanged.
- ADR-016: the published load of demonstration 1.
- ADR-018: outbound message size, outbound queue depth, refusal entries per account per hour, and failure notices per return path.

---

## Report 3

ADR-006 and ADR-018 now follow the corrected X-26 point 1. Neither record has the edge reporting "outcome unknown" to the vault; both say the edge reports nothing and the vault does the marking. I edited only those two files and ran no git commands.

| Record and point | Result |
|---|---|
| 006 p4 | Two cases when an epoch ends, retired or compromised. Accepted with no final outcome: "outcome unknown", nothing sent again, the sender chooses. Not yet accepted: `key-expired`, sealed again to the new key, safe because no edge accepted it |
| 006 p7 | The compromise runbook uses the same split |
| 006 Consequences and tests | Same split. The bullet saying that a resend after `key-expired` can duplicate a message contradicted the ruling. It now says that resend is safe, and that a resend after "outcome unknown" can duplicate |
| 018 p6 and tests | Same split, pointing to 006 p4 |

**Two gaps remain**
1. **How the vault knows the edge had accepted a submission.** The edge syncs the id before it sends, but no record has it tell the vault at that moment. If the vault sent a `Submit` and the link dropped before any answer, the vault cannot tell which case applies. Treating it as `key-expired` could send a message twice. The safe reading is that any `Submit` sent with no answer counts as "outcome unknown". I did not write that in, because the ruling does not say it.
2. **`edge-out` starting with no outbound record while the epoch goes on.** This is still `[OPEN]` in 006 p7. `key-expired` is not safe there, because the edge may have accepted the message and forgotten it. The same reading would cover this case too.

---

## Report 4

Third pass on ADR-006, 016 and 018 is done. I edited only those three files, ran no git commands, and added the FX ids to the "Amended" lines. ADR-006 has no `[OPEN]` left. ADR-016 keeps only the two FX-36 cells.

| Item | Record and point | Result |
|---|---|---|
| 1. FX-56 | 006 p4, tests | applied |
| 2. FX-48, FX-49 | 006 p7 (`[OPEN]` removed), p9, tests; 018 p6, tests | applied. 006 p9 had every restored submission marked `failed`, `restored`; it now says only those the edge does not know |
| 3. FX-42 | 018 p4, p9, demonstration 3, tests | applied. "Or none" is gone, the receive-only alias test is added, and a move back to the `send_holder` may carry `may_send` true, as ADR-013 p4 says |
| 4. FX-55 | 018 p4 (password login, warning), Consequences (residual), tests | applied |
| 5. FX-52, FX-44 | 018 Consequences | applied. The list now has five residuals, FX-55's included, so I dropped the count from its heading |
| 6. FX-50 | 016 p5, tests | applied |
| 7. FX-54 | 016 p10, tests | applied |
| 8. FX-43 | 016 p11 | applied. The list covers domains, catch-alls and delegations; suspensions are sent again by the vault |
| 9. H44 | 016 p11 | not applicable: no row for an address under a catch-all claimed by a member |

**One contradiction as the records now stand**
- **ADR-016 p10, when a rebuild ends.** Authority for the install requires that the edge "is not in a rebuild". X-29 point 11 relays submissions account by account, as each account is released. If a rebuild lasts until every account has checked its receipt, or for 7 days, a released account still could not send. The record needs one sentence saying when a rebuild ends for the install. No ruling gives it, so I did not write one.

**For the reviewers, one line each**
- X-17 point 2 accepts `may_send` true on any grant that carries a release, while X-1 point 2 and ADR-013 p4 refuse it on the moving grant itself. It is not said whether a release can travel in the move or needs a second grant.
- The edge keeps submission ids for 21 days, so a restore from an older backup can still offer a message that already went out.
- If the vault gets no answer to a `Submit` in ordinary running and the key is destroyed before it asks again, the edge answers `key-expired`. Under X-29 point 13 the vault must override that answer, and no protocol text says so.
- After a rebuild, a suspended account can send until the vault sends the suspension again.
