# SCR-168: The merged test lines that card T12c4e changes

- Status: accepted by the CTO under the CEO's delegation, 2027-01-01.
- Spec text: none.

## Why

The card changes four signatures: `ports::Message::piece` returns `Option<Outcome>`; `authentication::Stored::piece` returns
the same; `authentication::Store::begin` takes the sender's address; `authentication::Stored::end` takes the instant of the
end of the data (SCR-107, R7, counts from it, and the checks end after it). `handover::Deadlines` gains `commit_by`. Every
merged fake and constant that names one of them follows. No test is removed or renamed, and no assert changes.

## What changes

| File | What | What it still proves |
|---|---|---|
| `session/tests/fakes.rs` | `FakeMessage::piece` returns `None` | every session test: the fake never ends a message early |
| `listener/tests.rs` | `HeldMessage::piece` hands on what the fake returns | the places of the listener, as before |
| `keys/tests.rs` | `SealingMessage::piece` returns `None` | T33c's sessions, as before |
| `authentication/tests.rs` | `FakeStore::begin` takes the address; `FakeStored::piece` hands on; `FakeStored::end` takes the instant | what the checks tell the store, as before |
| `authentication/tests/measure.rs` | the same three signatures | the measurement, as before |
| `sandbox_tests/work.rs` | the same three signatures, and `commit_by: None` in the `Deadlines` | the sandbox run, as before (Linux only) |
| `staging/tests.rs`, `record/tests.rs`, `handover/tests.rs` | `commit_by: None` in the constant `DEADLINES` | their times are unchanged: no bound on `Commit`, as before |
