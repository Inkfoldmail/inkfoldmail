# SCR-181: Startup tests extended by T47b1a

- Status: accepted by the CTO under the CEO's delegation, 2027-01-01
- Review: independent Astra approval and CTO read at `592dbcc3`.
- Spec sections changed: none
- Protected parts touched: none
- Invariants changed: none
- Source: [card T47b1a](../plan/tasks/T47.md#t47b1a-keyget-at-private-test-install-startup)

## What is asked

Record the edits to the merged tests for the private test-install listener's read-only
`Key/get` dispatch. All test names, listener holds, auth and redaction checks are retained.

| Test | Before | Now |
|---|---|---|
| `clients::tests::one_store_and_one_pool` | The service holds four additional store references and six additional system database references. | It holds four and seven respectively. The added reference is the existing system database Arc for `Key/get`. The lock counts and teardown checks still apply. |
| `start::tests::with_keys::clients::a_session_and_an_api_call_over_tls` | `Mailbox/get` works and `Key/get` returns `unknownMethod`. | `Mailbox/get` works and `Key/set` returns `unknownMethod`. Both disposable members also read their own singleton from `Key/get` with `ids: null`. The complete method response checks the selected properties and absence of all other key fields. The fixture uses distinct synthetic device-list bytes for each member. |
| `start::tests::with_keys::clients::inv_11_the_matrix_on_the_running_server` | Other and unknown accounts get byte-identical forbidden replies for the mail and quota methods in the matrix. | The same check also covers `Key/get`. |

Paths: `crates/vault-core/src/clients/tests.rs` and `crates/vault-core/src/start/tests/with_keys/clients.rs`.
