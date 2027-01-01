# SCR-179: The merged store tests that T26c2d extends

- Status: accepted by the CTO under the CEO's delegation, 2027-01-01
- Date: 2027-01-01
- Spec sections changed: none
- Protected parts touched: none
- Invariants changed: none
- Sources: [card T26c2d](../plan/tasks/T26.md#t26c2d-the-create-and-the-destroy-of-a-push-subscription-in-one-transaction-store), [SCR-159, decision 2](159-pushsubscription-set-in-up-to-three-transactions.md)

## What is asked

Record the additions to the merged account-isolation tests for the new `AccountHandle::change_push_handle`
call. The tests keep their names and existing assertions.

| Test | Before | Now |
|---|---|---|
| `doors::inv_11_every_public_call_is_in_the_matrix` | The matrix covered 27 account methods. | A 28th entry exercises the new account method. The check still compares the full public inventory with the matrix. |
| `doors::inv_11_every_method_with_own_other_and_admin_auth` | The matrix exercised the existing push read, create and delete calls. | It also checks that a mixed call reports destruction, leaves no own row and changes no other account files. |
| `push::inv_11_the_handles_of_one_account_only` | The test kept Alice's row after Bob deleted his row for the same device id. | After that assertion, a destroy through Bob's new store call reports false and preserves Alice's rows byte for byte. |

All tests listed here are under `crates/inkfold-store/src/database/tests/insert/`. The card also adds six
push transaction tests.
