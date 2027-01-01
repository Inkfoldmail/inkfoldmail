# SCR-151: The list of one test of `inkfold-authsvc` that card T22d4d changes

- Status: accepted by the CTO under the CEO's delegation, 2026-12-31
- Date: 2026-12-31
- Author: the engineer of card T22d4d, on the CTO's ruling
- Spec sections changed: none
- Protected parts touched: none
- Human review needed: none for this request
- Sources: card T22d4d ([T22](../plan/tasks/T22.md)); `plan/status/T22d4d.md`; the delta review of pull request 386 and the CTO's note under it

## What is asked

The merged test `nothing_in_the_product_evaluates_the_password_function_without_the_count` in `crates/inkfold-authsvc/src/login/tests.rs` counts every product line that names `login_start`. Card T22d4d adds four such lines in three files of `vault-core`, and its list gains them:

| File | Lines |
|---|---|
| `vault-core/src/callers/open.rs` | 2 |
| `vault-core/src/http/open.rs` | 1 |
| `vault-core/src/http/serve.rs` | 1 |

None of the four evaluates the password function: they are the trait method, its call, its implementation, and the call of the gate, which asks `vault-auth`.

Nothing else is allowed by this request. No test is renamed, moved, deleted or skipped.

## Open questions

None.
