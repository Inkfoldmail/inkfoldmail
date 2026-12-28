# Fixer reports, later passes: 002, 011, 013

Reports of the same Opus 5.6 agent after the second and third passes on 2026-12-28, in order, kept as
written with file paths shortened. The first-pass report is `fix-2-records-002-011-013.md`. The rulings that answer them are
X-17 to X-29 in `../resolutions.md`. The lists headed "design gaps" are not answered by any ruling yet.

---

## Report 2

Second pass is done: everything you listed is in ADR-013, plus one sentence in ADR-002. ADR-011 is unchanged, because nothing in it contradicts X-17 to X-28. Three gaps need a ruling; the first two weaken the new rebuild rules.

### What changed

| Item | Record and point | Result |
|---|---|---|
| X-17 (FX-01, 02, 03, 38) | 013 points 1, 4 and 5, Alternatives (H42), Consequences, tests; 002 Consequences | applied. The H32 "two-way door" line now matches X-1 |
| X-18 (FX-04, 05, 10) | 013 points 3, 4, 6 and 7, tests | applied. The "not settled" note is gone, and so is the right of the catch-all's own account to claim |
| X-19 (FX-09) | 013 point 11, tests | applied |
| X-20 (FX-06, 07, 08, 12) | 013 points 5, 7 and 9, tests | applied. The 24-hour release is gone, and ADR-014 is pointed to for the roster |
| X-24 (FX-30, 32) | 013 points 8 and 9, tests | applied |
| X-27 (FX-19) | 013 points 1, 4 and 6 | applied |
| FX-39 | 013 points 1 and 8 | applied. I also added "suspensions" to the snapshot list, since ADR-016 point 1 now has it |
| FX-11 | 013 "Numbers still to set" | stays open, with the reason stated |

### Gaps that need a ruling

1. **Catch-all and domain records are missing from the owner's list.** X-20 point 4 covers addresses only. After a rebuild, a malicious vault could do either of these:
   - Replay an older, genuine catch-all grant and send that domain's mail to the earlier catch-all account.
   - Hide that a domain ever had a catch-all, which reopens member claims there.
2. **`send_holder` can be lost for a recent address.** Suppose an address is created and then moved, both after the owner's last list. If the edge is then rebuilt and the vault withholds the first grant, `send_holder` comes back as none. An owner key could then allow sending. This needs no altered signing tool, so the residual in X-17 point 5 is understated.
3. **X-17 point 2 is looser than X-1 point 5.** If the earlier holder only ever received at the address, `send_holder` is none. The new account may then send without a release, although X-1 point 5 calls that sending as another member. I followed X-17.

### Readings to confirm

- **Move back:** the grant that returns an address to its `send_holder` may itself carry `may_send` true.
- **"Signed by an owner key: installed at once":** I require a key in the current roster. Otherwise a removed owner key could sign new grants during a rebuild (RC-18).
- **Listed address, but a newer grant:** X-20 has no case for this, so I kept X-9 point 4. It stays at `451` until a current key signs or confirms.
- **List age limit:** X-20 point 3 applies it to pin chains only, so I removed it from 013. It belongs in ADR-001.

### Checks on other records

- **ADR-001 point 7:** when I last looked, it still had the four-field holder record, the 24-hour release for any record, and "every record is treated as newer".
- **Suspensions:** they are not in the owner's list, so after an edge rebuild they depend on the vault sending them again.
- **Hide-my-email aliases (FR-8):** in any domain that has, or ever had, a catch-all, each new alias now needs an owner key. ADR-013 Consequences says so; the CPO should know.

### Numbers still to set

Only the per-account alias limit. The 7 days in point 9 stays marked "starting value, judgment".

The file is adr/013-rerouting-by-compromised-vault.md, and ADR-002 is in the same folder.

---

## Report 3

All eight items are done in ADR-013. ADR-002 has one sentence changed, and ADR-011 is unchanged because nothing in it contradicts the rulings. I found nothing that makes a record wrong as it now stands, but please confirm one wording in X-29 point 3 (below).

| Item | Where in ADR-013 | Result |
|---|---|---|
| 1. X-29 point 2 (FX-42) | Point 4, tests | applied. "Or none" is gone and the receive-only alias case is added. Points 1 and 5 and the table rows already fit the new meaning. ADR-002 Consequences now names `send_holder` |
| 2. X-29 point 3 (FX-43, FX-53) | Point 9, tests | applied, with the wording to confirm below |
| 3. X-17 point 5 (FX-44) | Consequences | applied |
| 4. X-29 point 8 (H44, FX-51) | Alternatives, Consequences | applied |
| 5. X-29 point 11 (FX-54) | Point 9, tests | applied |
| 6. X-29 point 12 (FX-55) | Point 4, Consequences, tests | applied |
| 7. X-29 point 10 (FX-52) | Consequences | applied |
| 8. X-29 point 1 (FX-41) | none | no change needed: point 9 only points to ADR-014 |

I also re-wrapped long lines in ADR-013. That changed no words.

**Please confirm: X-29 point 3.** It refuses a replayed grant whose serial is "not above the list's serial". Read literally, that also refuses the listed grant itself, which has an equal serial, while X-20 point 2 says to install it. I wrote "is refused, unless it is the very grant the list describes". The ruling text, and any other record that copies it, needs the same exception.

**Design gaps for the reviewers:**
- The first holder of an address keeps the say over sending for good, so an address given to the wrong account by mistake, or a role name such as `sales@` that a member claimed first, needs that account's release.
- X-29 point 12 relies on the member's other devices warning "at once", but point 11 only promises a warning within a day.
- The password login before a release is checked by the client and the vault, not the edge, so a compromised vault can skip it.
- In the owner's list, a domain has no stated field form, and neither does a delegation.
- No rule says how allowlist grants are treated after a rebuild. Members sign them, so the owner's list does not cover them.

**Numbers still to set:** the per-account alias limit, as before.
