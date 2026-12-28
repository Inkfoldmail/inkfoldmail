# Technical plan

Kept by the CTO. One row per task card, and one pull request per card, in the order of the branches.
Each row links its card in `plan/tasks/` (spec B11.6). The status is the one the card states. The
task graph will be `plan/task-graph.yaml`, which is not written yet. Each card's handoff goes to
`plan/status/` on the card's own branch and arrives here when that card merges.

| Card | Title | Branch | Status |
|---|---|---|---|
| [T01](../plan/tasks/T01.md) | workspace skeleton, CI and xtask | `03-t01-skeleton` | ready |
| [T08](../plan/tasks/T08.md) | SMTP framer and bounded proofs | `04-t08-smtp-codec` | ready once T01 is merged |
| [T09](../plan/tasks/T09.md) | MIME guard | `05-t09-mime-guard` | ready once T01 is merged |
| [T01b](../plan/tasks/T01b.md) | three pending gates, and the follow-ups from the review of T01 | `06-t01b-gates` | ready once T08 is merged into the branch that holds T01 |
| [T27a](../plan/tasks/T27a.md) | logs and metrics that cannot carry mail data | `07-t27a-obs` | ready once T01 is merged |
| [T04](../plan/tasks/T04.md) | HPKE suites 1 and 2 | `08-t04-hpke` | ready once T01 is merged |
| [T21](../plan/tasks/T21.md) | OPAQUE, the server side | `10-t21-opaque` | ready once T01 is merged |
| [T06](../plan/tasks/T06.md) | OpenPGP facade and the PKESK split | `11-t06-pgp` | ready once T01 is merged |

## Departures from the spec's card list, each owed an SCR

The spec's list is in B11.6. None of these has an SCR yet.

- **T01** is split into T01 and T01b. T01b holds three gates and the follow-ups from the review of
  T01.
- **T27** is split. T27a (logs and metrics) is built (pull request 4, open). The rest of T27
  (configuration and audit) has no card yet.
- **T04** does not carry the Wycheproof vectors, which the spec has in its acceptance. The CTO first
  checks that they exist.
- **T09** gives the guard the whole message as one byte slice. ADR-019 says that the edge never
  holds a whole message in memory, and the CEO's directive says to bound memory (finding AF-02). So
  card T12 may not use the guard that way. The CTO owes a decision before T12 is released.
- SCR-014, on T09's branch, changes limits of B5.1 for the guard (one header block, all blocks, the
  cap on a name). It reaches this branch when T09 merges; it is a working reading until accepted.
- SCR-017, on T06's branch: `rand` as a direct dependency of `inkfold-pgp`.
- The cross-check with Sequoia's `sq` moved out of T06 (the library check ran it with `sqop`).
- SCR-014 changes limits of B5.1, a protected part: T09 does not merge before the CEO accepts it.
