# Fixer reports, later passes: 014, 017

Reports of the same Opus 5.6 agent after the second and third passes on 2026-12-28, in order, kept as
written with file paths shortened. The first-pass report is `fix-3-records-014-017.md`. The rulings that answer them are
X-17 to X-29 in `../resolutions.md`. The lists headed "design gaps" are not answered by any ruling yet.

---

## Report 2

All ten items are in ADR-014 and ADR-017, and nothing was left out. I edited no other file. Point numbers and Status lines are unchanged, and the "Amended" lines now carry the FX ids. I re-read the changed parts of both records. These are text changes only, so nothing was run.

| Item | Record and point | Result |
|---|---|---|
| 1. X-23 (FX-18) | 014 point 5, tests | applied; the first setup uses versions 1 and 2, and INV-8 holds as written |
| 2. X-21 (FX-13) | 014 points 2, 4, 7, Alternatives, Consequences, tests | applied; the roster field is now `sha256(previous link)`. Point 7 has a new case for a stolen sheet |
| 3. X-20 point 5 (FX-12) | 014 points 4, 5, tests | applied |
| 4. X-27 point 1 (FX-19) | 014 point 4, tests | applied to the cancellation; the roster already had `install_id`, and no other field list is written out in 014 |
| 5. X-28 points 5 and 8 (FX-17, FX-20) | 014 points 1, 7, Consequences | applied |
| 6. X-17 point 6, H42 (FX-03) | 017 points 4, 8, Alternatives, Consequences, tests, Revisit trigger | applied; point 8 now uses `send_holder` and the release |
| 7. X-22, H43 (FX-34) | 017 points 4, 6, 8, Alternatives, Consequences, tests, Revisit trigger | applied; demonstration 3's revoked-device case is listed three ways |
| 8. X-24 point 3 (FX-30) | 017 point 2, Consequences, tests | applied |
| 9. X-25 points 3 and 4 (FX-15) | 017 point 8, tests | applied |
| 10. X-28 points 6 and 7 (FX-14, FX-16) | 017 points 2, 4, 6, tests; 014 point 7, tests | applied |
| X-27 point 8 (FX-40) | 017 point 4 | already said; id added to the "Amended" line |

The onboarding text is now one list in ADR-017 point 4. `ServerSetup` is untouched. I added one sentence of my own to 014 point 1: "The roster counts keys, not people." It means an owner's spare key counts toward the threshold.

### New contradictions and gaps

1. **A sheet-signed roster can skip the 72 hours (the most serious).** X-20 point 5 puts the roster handed over at a re-key in force at once. The re-key waits only if the last receipt showed a waiting roster. A roster signed with the sheet after the edge was lost was never seen by an edge, so nobody counted its 72 hours. Someone with a stolen sheet and access to the edge's console would get no delay. A sole owner who lost every device and the edge gets no delay either, although 014 point 7 says 72 hours.
2. **"Sending as another member" does not match `send_holder`.** X-1 point 5 speaks of the *last holder*, while X-17 enforces the last account that held the address with `may_send` true. They differ when the last holder was receive-only. I kept the X-1 definition, which ADR-018 also quotes. I suggest changing both to `send_holder`.
3. **Revoking a stolen device while the edge is away.** H43 makes a reset in the same step, and the edge must record a reset. X-24 does not say what happens to it when the edge has been out of reach for 36 hours. I assume the vault's stop applies at once and the reset waits, but no ruling says so and the record does not cover it.
4. **An unstated cost of H43 and of founding again.** A reset restarts the device list under a new AIK. No ruling says how the member's other, honest devices get back in, or whether each must be linked again.
5. **X-21 point 4 is slightly too broad.** It says the install "can no longer change its owners". With only the sheet stolen, an owner-signed roster that leaves the recovery keys alone still takes effect at once, unless another roster is waiting. I used the ruling's wording.

### Numbers still to set

None in either record.

---

## Report 3

All the items that apply are in ADR-014 and ADR-017; item 7 did not apply. I edited no other file. Point numbers and Status lines are unchanged, and the FX ids are on the "Amended" lines. These are text changes only, so nothing was run.

| Item | Record and point | Result |
|---|---|---|
| 1. FX-41 | 014 points 4, 5, 7, tests | applied, including the test that a sheet-signed roster made after the edge was lost gets no shortcut |
| 2. FX-47 | 014 point 7, Alternatives, Consequences, tests | applied; the wording is now "cannot remove the stolen key or sheet" |
| 3. FX-42 | 017 points 4, 8, tests | applied; `send_holder` is the first account the address was given to, and "sending as another member" is defined by it |
| 4. FX-45, FX-46 | 017 points 4, 6, 8, Consequences, tests; 014 point 7 (relinking after founding again) | applied |
| 5. FX-55 | 017 points 2, 4, 8, tests | applied; the residual is in point 8 and in the onboarding list |
| 6. FX-52 | 014 point 7, tests; 017 point 6 | applied |
| 7. H44 | none | not needed; 017 does not mention aliases a member makes |

### One contradiction, settled in the text: please confirm

**A roster still waiting when the edge was lost.** X-20 point 5 says the re-key waits until that roster's `effective_at`. X-29 point 1 says it waits 72 hours at the rebuilt edge, from the hand-over. Together they would make it wait twice. I followed X-29 as the later ruling and removed the `effective_at` wait from 014 point 5 and its test. X-20 point 5 still has the old sentence and should be corrected.

### Other records that were behind when I read them

ADR-001, ADR-013 and ADR-018 still described `send_holder` as the last account that held the address with `may_send` true. That was before their editors' third pass, so check it when they finish.

### Design gaps for the reviewers

- A member with a device but neither words nor password cannot sign a release, so their address can never send again. The onboarding list does not say this for that case.
- The password check on a release is made by the client and the vault, so a compromised vault can skip it. The edge cannot tell.
- If the edge is lost while a roster waits, the edge serves nothing for 72 hours from the hand-over. A stolen sheet can cause that wait during any edge loss.
- No ruling says whether the client keeps the recovery words, or only a derived key, while a reset is pending, or for how long.

---

## Report 4

The correction is applied in ADR-014 and matches the corrected X-20 point 5 and X-29 point 1. I changed no other record, and nothing was run because this is a text change.

- **Point 5, "At a re-key":** the sentence that the re-key waits until `effective_at` is gone. A delayed roster that no receipt shows as in force now waits 72 hours at the rebuilt edge, counted from the hand-over.
    - It names the three cases: the edge was lost while the roster waited, its time ran out after the last receipt, or it was signed after the edge was lost.
    - It says the lost edge's `effective_at` is not used, so the first two cases wait again.
    - A cancellation signed meanwhile is part of the chain.
- **Tests:** a roster that was still waiting in the last receipt waits 72 hours from the hand-over, even when its old `effective_at` has passed. A cancelled roster is never in force on the new edge.
- **Points 4 and 7:** no change needed. Point 4 refers to point 5, and point 7 already counts from the hand-over.
