# Fixer report: 014, 017

Report of the Opus 5.6 agent that applied the second-review findings to these records on 2026-12-28.
Kept as written, with file paths shortened. It is the agent's own account and was not checked when saved.
The rulings that answer its open points are in `../resolutions.md`.

ADR-014 and ADR-017 are amended with every finding that names them. I edited no other file. `Status: Proposed` and all point numbers are unchanged, and both headers list the applied ids. I re-read both records after editing. These are text changes only, so nothing was run.

Files:
- `adr/014-owner-key.md`
- `adr/017-login-is-separate-from-decryption.md`

## Findings

"Cons." means Consequences, "Alt." means Alternatives. Test lines were added in both records.

| Finding | Record and point | Result |
|---|---|---|
| RT-01, RC-01, SG-01 | 017 point 8, Alt. (H32), Cons. (demonstration 3) | applied |
| RC-02 | 017 point 5 | applied |
| RC-04, SG-03 | 014 points 2, 4, 7, Alt. (H35), Cons. | applied |
| RC-05 | 017 points 3, 4, Alt. (H34) | applied |
| RC-06 | 017 point 4 | applied, see choice 1 |
| RC-08 | 014 point 4 | applied |
| RC-09 | 014 points 2, 4, Cons. | applied |
| RC-10 | 014 points 5, 6 | applied, see choice 3 |
| RC-11, SG-04 | 017 points 3, 5 | applied |
| RC-12 | 017 point 2, Alt. (H36, H18) | applied |
| RC-13, SG-06 | 017 points 3, 6 | applied |
| RC-14 | 017 point 8, Alt. (H33) | applied |
| RC-16 | 014 point 7 | applied |
| RC-17, SG-07 | 014 points 5, 8, Cons.; 017 point 8 | applied |
| RC-19 | 017 Alt. (H40), Cons. | applied |
| RC-20 | 017 Cons. | applied. I also listed B5.4 (passkey re-authentication) and B5.7 (admin resets factors), which RC-12 raises |
| RC-21 | 014 points 2, 4, 7; 017 point 3 | applied; the ADR-009 part is not mine |
| SG-11 | 014 points 2, 3, 6 | applied |
| SG-12 | 014 point 3 | applied |
| SG-16 | 014 points 2, 3, 4 | applied. 017 defines no signature of its own; it quotes the `pin-reset` label |
| SG-19 | 014 points 2, 5 | applied, see choice 2 |
| RS-02 | 017 point 8 | applied |
| RS-05 | 014 points 3, 6 | applied |
| RS-06 | 014 point 1 | applied |
| RS-08 | 014 points 2, 4 | applied |
| RS-11 | 014 point 5 | applied |
| RS-12, RS-17 | 014 point 7; 014 point 4 | applied |

The `ServerSetup` open question is in ADR-017's Consequences.

## Choices I made: please confirm

1. **RC-06 against X-7 point 2.** The reviewer's fix activates the account after "one call signed with the recovery signing key". X-7 says that key does not sign calls to the vault. I wrote that `inkfoldmail/v1/recovery/sig` signs the call. ADR-009 point 3 still calls that key the "recovery signing key" and should be renamed.
2. **`ck` and roster hashes.** SG-19 asks whether the hash includes the signatures, and no ruling says. I wrote that it covers the signed bytes without the signatures.
3. **Order of the first setup.** RC-10 asks for it and X-8 does not give one. I derived it from the records. It assumes `edge-keyd` can make its keys before a signed configuration exists, which INV-8 does not plainly allow.
4. **A consequence of H32 that no ruling states.** A member who loses every device and the words cannot sign the release. The address is therefore receive-only in the new account, and I say so in 017.

## Rulings that do not fit together

- **X-14 against X-8 point 3.** X-14 says every signature includes `install_id`. The field list for a cancellation, `{label, sha256(roster), serial}`, does not. I kept the list as written. The three link bodies in X-7 have the same gap.
- **H21.** X-8 point 5 favours a hardware key with a PIN for the pilot. When I read the H21 entry in `adr/000-decisions.md`, it recommended a spare computer.

## Numbers still to set

None in either record.

## Still wrong, and no finding covers it

1. **A delayed roster with no successor yet.** X-8 point 2 skips the 72 hours only for a roster that already has a successor. If the newest roster was delayed and is already in force, a rebuilt edge waits 72 hours again. The removed key is current there meanwhile and can cancel it, and X-16 point 5 blocks the re-key.
2. **A pending roster blocks others.** "Keep the first verified" does not say how a pending or cancelled roster counts. A stolen sheet could occupy position n+1. By publishing again and again it could also keep blocking seal epochs and restore lifts.
3. **Founding again leaves the recovery wrap stale.** The wrap holds the old roster fingerprint and install identity key. Re-wrapping needs the member's words, but the re-anchor flow never asks for them. A later recovery would pin the old root.
4. **Suspension after a restore.** A suspension is unsigned, and X-15 does not list it among what the edge sends back. The lift could silently undo it.
5. **Lost words and a forgotten password.** Under H34 and H36 together, a member who still has devices cannot set a new password. The onboarding text does not mention this case.
6. **"Keep a second owner device" (X-16 point 5).** Point 1 forbids copying an owner key, so this must mean a second key in the roster. The operator guide needs to say that.

## To check when the other editors finish

- **ADR-016 point 5** must list a pending roster among the edge's direct notices, because 014 points 4 and Consequences rely on it. It was not there when I last looked.
- **ADR-001 point 8** should say that the vault changes the registered recovery identity and the wrapped account key only when shown a reset link (from SG-06's proposed fix). I left that to ADR-001's editor.
