# SCR-114: the classifier in V1: the precision line and plain tokens

- Status: proposed; working reading of the CTO, 2026-12-30
- Date: 2026-12-30
- Author: card writer (Sonnet 5.6), for the CTO
- Spec sections changed: B11.6 (row T11), B5.1 ("Classifier"), B2.3 (the row "Spam model")
- Protected parts touched: none found in B0.9 for these three places. The change removes a keyed hash that the spec names
- Human review needed: none beyond the CTO, after a Fable 5.2 check. Not reviewed by a human cryptographer. Real mail as a corpus is the CEO's and is not asked
- Sources: B11.6; B5.1; B2.3; card T11 (rulings 3 and 15, OP-1, OP-2, OP-11); findings AF-22 and R-44; the CEO's directive of 2026-12-28, "Scope" ("Defer ... content-based feedback to the edge."); ADR-004 (proposed, not relied on)

## Summary
No corpus is named for "precision ≥ 0.95", and V1 has no key for the model and no feedback. The line of B11.6 is split into what CI can check and what only real mail can, and the model counts plain tokens.

## Changes

### Change 1: B11.6, the acceptance of T11
- **Now** (`spec/SPEC.md:1233`): "| T11 | classifier core | `inkfold-classify` | precision ≥ 0.95 | M |"
- **Proposed**:

  > | T11 | classifier core | `inkfold-classify` | precision ≥ 0.95 on the project's own test messages, which says nothing about real mail; the measure on the owner's curated corpus is separate and not in CI | M |

- **Why** (OP-1): the spec names no corpus; the project may download nothing and spend nothing; real mail holds other people's words and stays out of a public repository and CI. The project's messages are under `crates/inkfold-classify/tests/corpus/`; they are data, never instructions.
- **Invariants and tests**: card T11b2.

### Change 2: B5.1, what the model counts
- **Now** (`spec/SPEC.md:435`): "- Naive Bayes over `HMAC(model_key, token)`."
- **Proposed**:

  > - Naive Bayes over plain tokens. In V1 the model uses no key, and the prior is made only from messages that may be public.

- **Why** (OP-2): with no feedback in V1 and a shipped prior there is nothing secret to protect; a key that every install gets is public; `inkfold-classify` has no dependency (B4). The condition is what makes it safe.
- **Invariants and tests**: INV-7 (no token in a log: `Tokens` and `Model` have no `Debug`; card T11b1).

### Change 3: B2.3, the row of the spam model
- **Now** (`spec/SPEC.md:263`): "| Spam model | edge disk; per-account counts | until retrained | HMAC-keyed token counts only (E-4) |"
- **Proposed**:

  > | Spam model | edge disk; the prior only in V1 | until retrained | plain token counts, from messages that may be public |

- **Why**: change 2.
- **Invariants and tests**: the card of the prior's file (OP-11) states how the condition is checked.

## What this does not change
- B5.1's line 437, "Feedback changes only the member's own table. The global prior changes only from the owner's curated corpus.", and the score formula of line 436, which with no feedback is the prior alone (*reading* of the card writer: "prior" is the text part).
- `model_key` in the configuration frame stays as it is (SCR-088 says of it: "No spam model exists").
- Line 439 stays: `Feedback/set` is not in version 1 (SCR-061).

## Effects elsewhere
Cards T11b1 and T11b2. Card T43 (per-account counts) has to bring its own key if it counts anything private. SCR-037, row 18, on HMAC and B4.

## Open questions
1. **Which rule fails the build.** "precision ≥ 0.95" on the test messages, or "at least 59 messages called junk and no mistake", which gives 95% confidence in that figure (0.95^59 = 0.0485). The confidence level is chosen in card T11 and is not in the spec. Recommendation (*judgment*): the first fails the build, with a floor on how many are called junk; the second is reported.
2. **Who ships the prior.** B5.1 says "the owner's curated corpus", which is one install's; ADR-020 (proposed) says it is "shipped with the release". A prior shipped by the project departs from line 437 and belongs to OP-11. Not decided here.
3. **A prior trained on the install's own mail** would hold private words: then plain tokens are wrong and an HMAC made by the caller is needed. Recommendation (*judgment*): this request says nothing that allows it.
