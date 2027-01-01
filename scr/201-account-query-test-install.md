# SCR-201: Serve Account/query on the private test-install listener

- Status: **accepted by the CTO under the CEO’s delegation**, 2027-01-01, after independent Astra approval at `7b6d8f79`. T34d released.
- Date: 2027-01-01. Baseline: Train 27, `75d51935`. Card: [T34d](../plan/tasks/T34.md#t34d-accountquery-on-the-private-test-install-listener).
- Amends: the staged method set of [SCR-185](185-invite-set-test-install-join.md). The protected B5.6 boundary is which names reach the administration door.
- Sources: [SCR-073, changes 2 and 3](073-admin-methods.md#change-2-the-door), [T34b status](../plan/status/T34b.md), and [SCR-060, decision 3](060-http-binding.md).
- Wire forms, method errors, table rows and invariants are unchanged. No new dependency, data field, read permission, write case or listener is requested.

The native private test-install listener recognizes exactly `Invite/set` and
`Account/query` under its existing administration capability. Both require
`accountId: "install"` and `urn:x-inkfoldmail:admin` in `using`. The capability stays
in top-level Session capabilities for every native authenticated caller.
Other administration names await their own joins.

`Account/query` runs the existing T34b read over `AdminScope::page`. The live
transaction checks the caller’s current standing and role. Owners and administrators
get the installation's ordered account IDs and total. Members get their own ID and
a total of one. Pagination and argument validation retain their existing form. The
query accepts the checked device identity from the native gate and needs neither the
quota port nor the wall clock. Existing browser-only and device-revocation routing
stay as in SCR-185. K-O2 and SCR-192 remain held. The existing edge authority and
release holds continue to apply.

## Merged test grant

Extend `start::tests::with_keys::clients::a_session_and_an_api_call_over_tls` with an
`Account/query` helper. Keep all existing assertions, including the `Account/get`
unknown-method witness, browser-only refusal, invite storage checks, and session and
mail/key behavior. Reuse that test's synthetic owner and member and its existing
administrator fixture promotion. The confined test count and the workflow stay
the same. Add focused tests for the checked query entry and the dispatch route.
