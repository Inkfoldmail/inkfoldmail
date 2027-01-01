# SCR-160: The merged tests that card T22b6 changes

- Status: recorded by the CTO under the CEO's delegation, 2027-01-01
- Date: 2027-01-01
- Author: written in the fix round of pull request 392, after its Fable 5.2 review
- Spec sections changed: none
- Protected parts touched: none
- Human review needed: none for this request
- Sources: card T22b6 ([T22](../plan/tasks/T22.md)), its table "Pinned tests that change"; [SCR-091](091-logout-and-proof-cache.md); the diff of the tests of `crates/inkfold-authsvc` against `main`

## What is asked

Card T22b6 makes a logout keep the *spent* refresh tokens, and gives each registered device its own `jti` cache. Merged tests held the old behaviour, so they change. Each new expectation is what the card's table orders. The histories test is weaker in one respect, as ordered: it accepts *late copy* and *reused* where it demanded *unknown*. The crash test is stronger: it also asks what each row answers. No test is renamed, moved, deleted or skipped. Nothing else is allowed by this request.

All files are under `crates/inkfold-authsvc/src/`.

| Test | Before | Now | Where what was lost is held |
|---|---|---|---|
| `tokens/tests/rules.rs`, `after_a_login_or_a_logout_a_thief_has_nothing` | After a logout every old refresh token is unknown | After a logout the first and second refresh tokens are *reused*, the third, which the logout itself spent, is a late copy and *invalid token*, the fourth is unknown. The login branch is as before | No pair is live and no access token is accepted, as before: the same test. The verdicts for spent tokens over time are also held by `inv_4_after_a_logout_the_live_tokens_are_invalid_and_the_spent_ones_stay` |
| `tokens/tests/rules.rs`, `a_step_that_was_not_stored_gives_no_answer` | The step of a logout gives `SpentChange::ForgetAll` | The step of a logout gives `SpentChange::Keep`, no longer `ForgetAll` | Nothing is lost: a login still forgets all, which `after_a_login_or_a_logout_a_thief_has_nothing` holds |
| `tokens/tests/histories.rs`, `inv_4_any_order_of_events_keeps_the_rules` | A logout counts as a login | A logout no longer counts as a login. Every pair made before it is never live and has no access token; it may be a late copy or *reused* | Weaker, as ordered. Which of the two an old token is, and when, is held by the rows of `tokens/tests/rules.rs` |
| `database/tests/fixture.rs`, the model of the file | A logout clears the model's spent tokens | A logout no longer clears the model's spent tokens | A login and `prune` still take them away |
| `database/tests/crash.rs`, `a_crash_at_any_step_leaves_a_whole_event_or_none` | After a logout 1 row of `refresh_token` is left | After a logout 3 rows of `refresh_token` are left, not 1 | Stronger: it also asks what each row answers |
| `gate/tests/with_token.rs`, `a_logout_ends_every_token_with_the_time_of_the_second_step` | Nothing stays stored; the first refresh token is unknown | The spent token stays stored, and the first refresh token 20 s later is a late copy, refused after the proof, no longer unknown | Every live token and access token is still gone: the same test |
| `gate/tests/joining.rs`, `nonces_and_used_ids_are_those_of_the_account` (already recorded: SCR-091, the amendment of 2026-12-30 on the cache for callers without a device, and row 7 of the card's table) | A recovery proof with the `jti` of the device's refresh is refused | It passes once; the same proof sent again is refused. The nonce half is unchanged | `inv_4_callers_without_a_device_have_one_cache_apart` |
| `gate/tests/with_token.rs`, `a_good_request_gives_its_caller` | Does not ask for the caller's key | One assert added: the caller's key is the phone's | Nothing is lost: stronger |

Some merged tests only pass the new argument, and no expectation of theirs changes: the helper of `proofs/tests.rs`; `inv_4_a_panic_in_one_call_neither_locks_the_account_nor_forgets_a_proof` in `proofs/tests/shared.rs`, where one comment of another test also changes; `a_proof_without_a_token_may_have_12_items` in `gate/tests/whole.rs`; the one call in the random test of `gate/tests/joining.rs`.

The model that the merged tests of `tokens/tests/model.rs` run gained the logout and the thief; those tests' own lines are unchanged.

## Open questions

None.
