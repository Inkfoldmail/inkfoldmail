# SCR-011: B4 leaves four parts of the allow-matrix open

- Status: Draft
- Date: 2026-12-28
- Author: backend engineer of task card T01 (Opus 5.6)
- Spec sections changed: B4
- Protected parts touched: none
- Human review needed: CEO only
- Sources: task card T01, deliverable 4

## Summary

`cargo xtask check-layers` turns B4 into rules that a program applies, and in four places B4 does not
say enough for that. T01 took the strictest reading each time, so nothing is blocked. This request asks
for each reading to be confirmed or replaced.

## Changes

### Change 1: B4, layering rule 3
- **Now**: "ARK unwrap code is never linked into a vault binary."
- **Proposed**: "ARK unwrap code is never linked into a vault binary. It lives in `inkfold-crypto`, so
  `vault-core` and `vault-auth` never reach `inkfold-crypto`, directly or through another crate."
- **Why**: the rule names no crate. The table puts "ARK wrap" in `inkfold-crypto`, and no smaller unit
  exists that a dependency check could refuse. If a vault binary needs another part of that crate, the
  unwrap code needs a crate of its own first.
- **Invariants and tests**: `the_real_file_holds_the_layering_rules` in `xtask/src/layers.rs`.

### Change 2: B4, table, `inkfold-mta` and `inkfold-devca`
- **Now**: "hickory, rustls" and "rcgen or equivalent, p256"
- **Proposed**: "hickory-resolver, rustls" and "rcgen, p256"
- **Why**: a matrix needs exact crate names. `hickory-resolver` is the name B4 uses for
  `inkfold-authcheck`. The certificate crate is still to be chosen at G3; another choice changes this
  line.
- **Invariants and tests**: none.

### Change 3: B4, the list of binaries
- **Now**: "Binaries, each a thin `main` plus `sandbox.rs`: `edge-smtpd`, `edge-keyd`, `edge-spool`,
  `edge-out`, `edge-public`, `edge-gate`, `vault-core`, `vault-auth`, `inkfoldmail-admin`,
  `inkfoldmail` (init and doctor), `inkfold-relay`."
- **Proposed**: the same sentence, followed by: "Except for `edge-gate`, whose dependencies are below, a
  binary may depend on nothing until its task card adds a line to the matrix. The human owns the
  binaries in CODEOWNERS until a card names a workstream."
- **Why**: B4 gives the other ten binaries no allowed dependencies, and none of the eleven a workstream.
- **Invariants and tests**: `a_crate_with_no_line_may_depend_on_nothing` and
  `codeowners_gives_every_path_in_b4_its_owner`.

### Change 4: B4, table, `inkfold-testkit`
- **Now**: "dev only"
- **Proposed**: "— (every crate may use it as a dev-dependency, and in no other way)"
- **Why**: the column lists what a crate may depend on, and "dev only" says how others may use this one.
  With this reading the test kit itself has no allowed dependency until its card adds a line.
- **Invariants and tests**: `a_dev_only_crate_never_ships`.

## What this does not change

The other rows of the table and layering rules 1 and 2 were copied into `xtask/layers.txt` as written.

## Effects elsewhere

`xtask/layers.txt` holds these readings today. A different answer changes that file, and for change 3
also `CODEOWNERS`.

## Open questions

None beyond the four above. Recommendation: accept all four.
