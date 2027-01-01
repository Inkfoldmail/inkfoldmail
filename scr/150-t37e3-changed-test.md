# SCR-150: Card T37e3 changes what one merged test asserts

- Status: **Accepted by the CTO under the CEO's delegation**, 2026-12-31 (the release of card T37e3, which names the test and the change).
- Spec sections changed: none.

The test is `inv_12_every_other_name_is_an_unknown_method` in `crates/inkfold-admin-api/src/table/tests.rs`. It no longer lists `Invite/set` among the names that are unknown, because SCR-070, decision 10, makes it a method. The new test `inv_12_invite_set_is_a_method_that_a_member_may_not_call` asserts what `judge` says of it now.
