# SCR-169: the merged tests that card T37e2 changes

- Status: **recorded by the builder of T37e2, for the CTO to accept** (2027-01-01). No spec text. No test is renamed or removed, and no assertion is weakened.
- Card: `plan/tasks/T37.md`, section T37e2 (deliverables 5 and 10). Crate: `vault-core`.

## What changes, why, and what it still proves

| File | What | Why | Still proves |
|---|---|---|---|
| `http/tests/paths.rs`, `any_other_target_is_unknown` | five more targets in the list: the absolute forms of the three enrolment calls and of the two files | the five paths are known now; as a path alone they are served, with a scheme and a host they stay unknown, as for the three targets that T22d4d added | every target of the list is `404` |
| `http/tests/ceiling.rs`, `Spying`; `limits.rs`, `Failing`; `transfers.rs`, `Pipes` | `Listener::accept` also gives the address of the peer; `Pipes`, which is in memory, gives a loopback address | the trait gives the address for the count of wrong tries | as before |
| `http/tls/tests.rs`, `a_write_before_any_read_runs_the_handshake` and `what_is_written_reaches_a_client_that_reads_late` | `tls.accept().await.unwrap()` is followed by `.0` | the same | as before: no assertion changes |
| `http/tests/fakes.rs`, `store.rs`, `tls/tests.rs` | a stub of the new trait `Joins` on each test implementor of `Checks` | `Checks` has one more supertrait | as before. The stub of `fakes.rs` has two switches, `World::enrolment_passes` and `World::enrolment_run`, and reads the switch `hangs`, which is `None` unless a test sets it; the new tests of `ceiling.rs` and `limits.rs` use them |
| `callers/tests/fixture.rs` | `Shared` passes `Joins` through; `Callers::new` has one more argument; the long fixture function has `#[expect(clippy::too_many_lines)]` | the same | as before |
| `http/open/tests/fixture.rs` (card T22d4d's; not in this card's "Owns") | `Callers::new` has one more argument, with `NoEdge` | the same | as before |
| `http/tests/ceiling.rs`, `limits.rs`, `http/tls/tests.rs` | new tests: two of the share, three of the deadlines and the nonce, one of the address of each listener; `limits.rs` imports `Hangs` and `NONCE` | the card, and the fix round of its review | no merged assertion changes |
