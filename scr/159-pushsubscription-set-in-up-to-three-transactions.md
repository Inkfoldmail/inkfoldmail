# SCR-159: `PushSubscription/set` runs in up to three transactions

- Status: proposed
- Date: 2027-01-01
- Author: the engineer of card T26c2b, from the Fable 5.2 review of pull request 401 (head `06f13e7b`)
- Spec sections changed: B5.6 (through SCR-061, section 1.5): `PushSubscription/set` is not one write transaction until the call of the decision below exists
- Protected parts touched (B0.9): "The commit ordering and `/changes` design (B5.5)": SCR-061 names "one write transaction for a `/set`" under it
- Invariants: none changed
- Human review needed: none beyond the CTO. Nothing here is cryptographic
- Sources: [SCR-061](061-jmap-methods.md), 1.5 and 11; [the status file of T18b2c](../plan/status/T18b2c.md); `crates/inkfold-jmap/src/push.rs`; `crates/vault-core/src/methods.rs`; the review of pull request 401

## What the texts say

- SCR-061, 1.5: "**The whole call is one write transaction.**" It gives the reason: nothing that another device or the edge writes can stand between `oldState` and `newState`.
- The status file of T18b2c: "A `/set` writes its `Answer` before it commits: `serverFail` says that the call changed nothing."

## What the code does

`PushSubscription/set` runs up to three transactions of the account's database, each in its own call of `inkfold-store`: `set_push_handle` for the create (a write), then, for a `destroy` of the caller's own id, `push_handle` (a read) and `delete_push_handle` (a write). The create runs first (1.5). No answer is written inside any of them.

## What a client can be left in

Measured by the review of pull request 401 with a test that was not kept: a lease that fails after the create of the same call, on an account with an old row.

| Call | Failure | Answer | The account | The port |
|---|---|---|---|---|
| `create` and a `destroy` of the own id | the read of the destroy fails | `serverFail` | holds the new handle; the old one is replaced, rows of revoked devices are gone | `bind`, no `forget` |
| the same | the delete fails | `serverFail` | the same | the same |
| the same call again | none | success | no row | `bind`, `forget` |

- **Only a `create` together with a `destroy` of the caller's own id can end half-done.** A `destroy` of any other id calls nothing of the store, and a create or a destroy alone has one write. (After `CommitFailed` of any write it is not known whether that write was done; one transaction would not change that.)
- It touches only the caller's own device and handle.
- Repeating the call converges.
- A client that does not repeat it keeps a registered handle that it wanted gone, and its next `get` says so.
- `PushSubscription` has no state (SCR-061, D1), so the reason that 1.5 gives for the sentence does not apply here.
- Nothing in the product calls `with_push` yet, so no client can reach the methods.

## Decision asked

1. Card T26c2b merges as built.
2. A small card of `inkfold-store` adds one call of the account's door that does the create and the destroy in one transaction, and `push.rs` then uses it.
3. The card that joins the two methods to a route does not call `with_push` before that card has merged.

## What this does not decide

The order of the writes and the answer inside the new call is the business of its card.

## Open questions

None.
