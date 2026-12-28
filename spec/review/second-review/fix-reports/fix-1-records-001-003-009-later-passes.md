# Fixer reports, later passes: 001, 003, 009

Reports of the same Opus 5.6 agent after the second and third passes on 2026-12-28, in order, kept as
written with file paths shortened. The first-pass report is `fix-1-records-001-003-009.md`. The rulings that answer them are
X-17 to X-29 in `../resolutions.md`. The lists headed "design gaps" are not answered by any ruling yet.

---

## Report 2

All nine items of the second pass are applied to ADR-001, 003 and 009. Only those three files changed, and I ran no git commands. Point numbers and Status lines are unchanged, and the FX ids are on each Date line.

I checked 001 against ADR-013 point 9 as it stands now, and 009 against ADR-016 point 10. They agree.

### Items

| Item | Record and point | Result |
|---|---|---|
| 1. X-17 (FX-01, 02, 03, 38) | 001 p6 (holder record, `send_holder`, release), p8 (H42 and hand-over advice), Alternatives F, Consequences (both residuals), tests | applied |
| 2. X-19 (FX-09) | 001 p4, tests | applied; the client also warns if the entries do not match `routes_head` |
| 3. X-20 (FX-06, 07, 08, 12) | 001 p7, "Numbers still to set", tests | applied; pin chains and holder records now have separate rules |
| 4. X-22 (FX-34, H43) | 003 p4, Alternatives, Consequences, tests; pointer in 001 p5 | applied, including the three-way demonstration 3 test |
| 5. X-24 (FX-30) | 009 p2, tests | applied |
| 6. X-27 (FX-19, 29, 37, 40) | 003 p1, p2, Consequences; 001 p3, p4, p5, p7, p8; 009 p3, p4, p8, p9 | applied; the label table in 003 also lists `install-manifest`, and `PinReceipt` gains `install_id` |
| 7. X-28 point 6 (FX-14) | 001 p3; 009 p1; tests in both | applied |
| 8. X-23 (FX-18) | 001 p1 | applied as a pointer to ADR-014 p5 |
| 9. X-21 (FX-13) | 001 p4 (one roster waits at a time) | applied; 001 had no "first verified" rule to align |

I could apply everything.

### New problems for the CTO

1. **Founding again clears `send_holder`.** The new install starts with an empty pin store, so every address has `send_holder` none. An owner who founds again can then give a member's address to another account with `may_send` true, and no release is needed. X-17 does not list this case. It needs a rule or a third stated residual.
2. **Old owner-signed grants after a rebuild.** X-20 point 2 installs an owner-signed grant that is not in the list "at once". The list holds addresses only, not catch-alls, domains or delegations. A vault could replay an old catch-all grant and withhold the later one that cleared it, and the edge would install the old one. The list probably needs to cover those types.
3. **Resets when the edge has no authority for the install.** X-16 and X-20 need a reset, a confirmation, re-sent chain links and new KeyBundles during a rebuild. X-24 point 2 allows one exception only, an owner-signed grant. The rulings also do not say whether the vault accepts a reset while the edge has been out of reach for 36 hours. That matters for H43, where revoking a stolen device includes a reset.
4. **A stolen device can sign a release.** A release is signed by the AIK, which every device holds. A thief with a member's device can therefore release that member's address until the reset. No record states this.
5. **KeyBundle and device list fields.** X-27 puts `install_id` in both, but the spec lists their fields without it. 003 p2 says they gain it, so a spec change request must carry that.

### Numbers still to set

- ADR-001: the maximum age of the owner's list. It now applies only to a pin chain that equals the list.
- Starting values marked as judgment in ADR-001: 24 hours for a chain missing from the list, and 7 days for a held member or delegated grant.
- None in 003 or 009.

---

## Report 3

All eight items of the third pass are applied to ADR-001, 003 and 009. I edited no other file and ran no git commands. Point numbers and Status lines are unchanged, and the FX ids are on the Date lines. 003 point 2 is unchanged, as you asked for FX-57.

### Items

| Item | Record and point | Result |
|---|---|---|
| 1. X-29 p2 (FX-42) | 001 p6, tests | applied; no old meaning left ("or none" and "last account that sent" are gone); p3 and p4 never stated it, and p8 still holds as written |
| 2. X-29 p3 (FX-43, FX-53) | 001 p7, tests | applied; suspensions are stated as not in the list |
| 3. X-29 p1 (FX-41) | 001 p7, tests | applied, with a pointer to ADR-014 p5 |
| 4. X-29 p11 (FX-54) | 001 p7, tests | applied |
| 5. X-29 p4 (FX-45, FX-46) | 003 p4 and tests; 009 p1, p9 and tests; short pointers in 001 p5, p8 | applied |
| 6. X-29 p12 (FX-55) | 001 p6, Consequences, tests; 003 p1, Consequences | applied; 001 p8 also says a member with a device left can release addresses to a new account |
| 7. X-29 p10 (FX-52) | 001 p3, Consequences, tests | applied |
| 8. X-17 p5 (FX-44) | 001 Consequences | applied |

### Contradictions that make a record wrong now

1. **A stolen sheet can still skip the 72 hours (ADR-014 p4 against p5).** Point 4, from X-8 point 2, accepts a delayed roster with no wait if it already has a successor. A thief with the sheet could sign roster n+1, then sign n+2 with the new owner key that n+1 lists. Roster n+1 then has a successor and does not wait, which defeats X-29 point 1. I removed the successor exception from 001 p7, because the rule "a receipt already showed it as in force" covers the honest case. ADR-014 p4 and X-8 point 2 still state it.
2. **X-29 point 3, read literally, refuses the listed grant itself.** It refuses a replayed grant "whose serial is not above the list's", and the grant the list states has exactly that serial. In 001 p7 I wrote "unless it is the very grant the list states". ADR-013 p9 should say the same.
3. **X-20 point 5 is out of date.** It says a re-key waits for a pending roster's `effective_at`. X-29 point 1 replaces that with 72 hours from the hand-over. The records follow X-29, but X-20 carries no "amended" note.

### Design gaps for the reviewers

- Nobody is named to check the old receipt that shows a delayed roster as in force. It was signed by the lost edge's seal key.
- Can a grant that moves an address carry `may_send` true together with a release? X-17 p2 reads as yes; X-1 p2 and ADR-013 p4 allow only a move back to `send_holder`.
- The password check on a release is enforced only by the client and the vault, so it does not hold against a compromised vault.
- It is not said whether the vault accepts a device link while a reset is still pending.
- It is not said when a rebuild ends, and "authority for the install" depends on that.

### Numbers still to set

No change from the second pass: only the maximum age of the owner's list, in ADR-001.
