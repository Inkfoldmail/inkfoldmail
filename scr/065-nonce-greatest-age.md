# SCR-065: A nonce has a greatest age

- Status: **accepted by the CTO under the CEO's delegation**, 2026-12-29, on the independent review of pull request 97 (Opus 5.6). The Fable 5.2 read is owed. **Not reviewed by a cryptographer.** `spec/SPEC.md` is not edited here
- Date: 2026-12-29
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B5.7, "Devices and tokens": one sentence in the text that SCR-062, change 4, adds
- Protected parts touched: the cryptographic design (B0.9), in B5.7. INV-4 is applied and not changed
- Human review needed: the CTO accepts it under the CEO's delegation. The review of B6.9 stays owed before real mail
- Sources: the independent review of pull request 97 (T22b2, head `31afb53`), "The open point"; SCR-045, SCR-060, SCR-062, SCR-064

## Summary
A nonce ends today only when it has been replaced twice, and on a quiet account that can take days. This gives it a greatest age of 1,200 s.

## Changes
### Change 1: SCR-062, change 4 (B5.7)
- **Now:** "A new one is made when the present one is older than 300 s; the one before stays valid until the next."
- **Proposed**, after it:

> No nonce is valid for longer than four of these periods, 1,200 s, after it was made.

- **How it is counted:** with the account's own time (SCR-064, "`now`"), from the making of that nonce, for the present one and the one before. An age of 1,200 s
  passes, 1,201 s does not. The refusal is `FreshNonce`, line 21 of SCR-045: no new reason, no new setting, no new byte.
- **Why:** SCR-045 has the nonce show that the device signs *now* (line 21). On a quiet account it does not.
- **Open today** (*worked out*): a proof signed in advance passes until the nonce has changed twice. An account in steady use ends an old nonce in about 10 minutes; one that syncs
  once a day keeps it for about two days; a silent one until the vault restarts. What is left to a thief is `/auth/login/start` and `/auth/refresh` with a known refresh token. The gain is modest.
- *Run* by the review: 20 proofs signed at 1,000 s for a day later, one every 100 s: five passed (+0 to +400 s), 15 were `FreshNonce`.
- **Cost for an honest client** (*worked out*): one repeated request after a long pause. `FreshNonce` comes before the token is used and before a login start is counted, so
  nothing else is lost. A client with a live access token pays for the age in one case only: the answer to a long upload brings the nonce of the upload's first step, which can then be up to
  300 + 900 = 1,200 s old, and the next request may have to be repeated once. A large upload that meets an old nonce is sent whole again if the client did not wait for the `100`;
  the client refreshes just before a large upload (UI document, 7.3), so its nonce is new.
- **The factor 4** is *judgment*: the period plus the 900 s of an access token. If either changes, look at it again.

| Option | Effect |
|---|---|
| **1,200 s (recommended)** | as above |
| 600 s | a phone that asks every 15 minutes repeats each time |
| none | as today |

- **Tests (T22b4):** 1,200 s and 1,201 s for the present nonce, and for the one before; a pause longer than that costs exactly one repeated request. Two tests of T22b2 change, because they pin the
  old rule: `a_jump_over_many_periods_is_one_change` and `a_clock_that_jumps_ahead_refuses_until_the_time_has_caught_up`. *Run* by the review: 7 lines in, 7 out, only these two red. T22b4 must own `proofs.rs`.

## What this does not change
The form, scope and period of a nonce; the cache; step 2 of the proof, which does not look at the nonce again, so a running upload or socket is not cut.

## Effects elsewhere
- **SCR-045**, 4 and 9: holds; it leaves the life of a nonce to a later request. **SCR-060**, decision 4: holds; a client repeats once with the new nonce, and only a second refusal in a row means a full cache.
- **SCR-064:** holds; it speaks of nonces only as `vault-core`'s. **`docs/api/ui-endpoints.md`:** 5, 7.3 and 8.2 hold, and nothing promises a nonce for longer. Its 6.2, step 2, is corrected: see the ruling below.
- **SCR-062:** a line at change 4 points here. It says that T22b4 does not change; with this request it does.

## Ruled: when a refresh may be repeated
SCR-060, decision 5 ("a retry only after a timeout"), and the UI document, 6.2, step 2, forbade the repeat of a refresh that SCR-060, decision 4, and the UI document, 8.2, ask for after `use_dpop_nonce`. With a greatest age that case is common: the first request after a pause
is often a refresh. The CTO ruled on 2026-12-29: that repeat is allowed. After the check of pull request 101 he ruled the same for a `500` or a `503`, for the wait of a `429`, and once after `invalid_dpop_proof` with the corrected clock. Always with the same refresh token and a new proof.
The refused try used no token: what is looked up before the proof changes nothing, and a token is used only after both steps of the proof. Both texts are corrected in the same pull request as this request.

## Not checked
No code of this rule is on `main`. The run and the seven lines are the review's; the author of this request ran nothing. No client has tried it.

## Row for the decisions log
| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| 2026-12-29 | **SCR-065 accepted: no nonce is valid for longer than 1,200 s**, four periods of SCR-062. | CTO, under the CEO's delegation | On a quiet account a proof signed in advance stayed good for days | 600 s; no limit | The gain is modest; the factor 4 is a judgment. Not reviewed by a cryptographer. The Fable 5.2 read is owed |
