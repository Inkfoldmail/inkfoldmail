# SCR-159: `PushSubscription/set` runs in up to three transactions

- Status: accepted by the CTO under the CEO's delegation, 2027-01-01, with amendments E1 and E2 of its Fable 5.2 check (the reviews of pull request 401)
- Date: 2027-01-01
- Author: the engineer of card T26c2b, from the Fable 5.2 review of pull request 401 (head `06f13e7b`)
- Spec sections changed: B5.6 (through SCR-061, section 1.5): `PushSubscription/set` is not one write transaction until the call of the decision below exists
- Protected parts touched (B0.9): "The commit ordering and `/changes` design (B5.5)": SCR-061 names "one write transaction for a `/set`" under it
- Invariants: none changed
- Human review needed: none beyond the CTO. Nothing here is cryptographic
- Sources: [SCR-061](061-jmap-methods.md), 1.5 and 11; [SCR-105](105-amendments-from-the-store-and-member-cards.md), C1; `vectors/third-party/jmap/rfc8620.txt`; `crates/inkfold-client/src/calls.rs`; [the status file of T18b2c](../plan/status/T18b2c.md); `crates/inkfold-jmap/src/push.rs`; `crates/vault-core/src/methods.rs`; the review of pull request 401

## What the texts say

- SCR-061, 1.5: "**The whole call is one write transaction.**" It gives the reason: nothing that another device or the edge writes can stand between `oldState` and `newState`.
- The status file of T18b2c: "A `/set` writes its `Answer` before it commits: `serverFail` says that the call changed nothing."
- SCR-105, C1 (accepted), adds to SCR-061, 1.5 the rule for a failed `COMMIT`: "Here `serverFail` does not promise that nothing changed. So after a `serverFail` to a `/set` a client reads the state again before it repeats the call."
- RFC 8620, 3.6.2, says of `serverFail`: "The method call made no changes to the server's state" (`rfc8620.txt:1171-1172`). SCR-105 departs from that sentence for a failed `COMMIT`. This request adds one case to that departure.

## What the code does

`PushSubscription/set` runs up to three transactions of the account's database, each in its own call of `inkfold-store`: `set_push_handle` for the create (a write), then, for a `destroy` of the caller's own id, `push_handle` (a read) and `delete_push_handle` (a write). The create runs first (1.5). No answer is written inside any of them.

So every `set` of push, not only one with both, writes its answer after the last commit, and departs from the sentence of T18b2c's status file. Nothing follows from that for the answer itself: the two answer types hold only ids, which the review of pull request 401 takes to write always (a judgment from the types; the writer was not read), and the door looks at the room for the answers before a call, not after it. What the door can still do after a commit is refuse the whole request when the response cannot be written; that is so for every method.

## What a client can be left in

Measured by the review of pull request 401 with a test that was not kept: a lease that fails after the create of the same call, on an account with an old row.

| Call | Failure | Answer | The account | The port |
|---|---|---|---|---|
| `create` and a `destroy` of the own id | the read of the destroy fails | an error (`serverFail`, or `serverUnavailable` for a busy store or a full disk) | holds the new handle; the old one is replaced, rows of revoked devices are gone | `bind`, no `forget` |
| the same | the delete fails | the same | the same | the same |
| the same call again | none | success | no row | `bind`, `forget` |

- **Only a `create` together with a `destroy` of the caller's own id can end half-done.** A `destroy` of any other id calls nothing of the store, and a create or a destroy alone has one write. (After `CommitFailed` of any write it is not known whether that write was done; one transaction would not change that.)
- It touches only the caller's own device and handle.
- Repeating the call converges.
- A client that does not read again keeps the new handle, which it wanted gone, until its next `get` says so.
- `inkfold-client` names `PushSubscription/get` as the read after a lost answer to this call (`calls.rs`, `Reread::Push`). It does not do so after a `serverFail`: that is an answer, so the rule of SCR-105, C1, is its caller's to follow. Only `calls.rs` was read for this, not its callers.
- The process can end between the two writes: the same state as in the table and no answer at all. The repeat converges.
- The insert of a delivery does not wait behind the account's requests and can read the new row between the two writes: one wake for a handle that is gone a moment later, and none until card T26c2c gives the queue.
- SCR-061, 1.5, "Each entry is done or not done as a whole", still holds: each entry is one transaction.
- `PushSubscription` has no state (SCR-061, D1), so the reason that 1.5 gives for the sentence does not apply here.
- Nothing in the product calls `with_push` yet, so no client can reach the methods.

## Decision asked

1. Card T26c2b merges as built.
2. A small card of `inkfold-store` adds one call of the account's door that does the create and the destroy in one transaction and writes its answer before it commits, and `push.rs` then uses it.
3. Card T20d3 is the card that joins the two methods to a route. Its text gains the line that `with_push` is called only after the card of point 2 has merged. If T20d3 is built first, it leaves the two methods `unknownMethod`, and the second part of the card of point 2 adds the call.
4. A card of the client owes this: after a `serverFail` or a `serverUnavailable` to a `PushSubscription/set`, the caller reads `PushSubscription/get` before it repeats the call (SCR-105, C1). Until point 2 has merged, that read is what tells a client of a call that ended half-done.

## What this does not decide

The order of the writes inside the new call is the business of its card.

## Open questions

None.
