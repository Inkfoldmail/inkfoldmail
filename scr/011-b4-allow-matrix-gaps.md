# SCR-011: B4 leaves parts of the allow-matrix open

- Status: Draft
- Date: 2026-12-28
- Author: backend engineer of task card T01 (Opus 5.6)
- Spec sections changed: B4
- Protected parts touched: none
- Human review needed: CEO only
- Sources: task card T01, deliverable 4; the review of T01, finding 9 (changes 5 to 8, added by T01b)

## Summary

`cargo xtask check-layers` turns B4 into rules that a program applies, and in several places B4 does
not say enough for that. T01 took a working reading each time, so nothing is blocked. This request asks the
CEO to confirm or replace each reading. It decides none of them.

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

### Change 5: B4, layering rule 1
- **Now**: "`inkfold-admin-api` depends on `inkfold-tenancy` at system scope only and never sees
  account-database types."
- **Proposed**: the same sentence, followed by: "The check applies this as: `inkfold-admin-api` never reaches
  `inkfold-store`, directly or through another crate."
- **Why**: the rule names no crate, and the matrix line `never inkfold-admin-api inkfold-store` is a reading.
  B4 puts `AccountDbPool` in `inkfold-tenancy`, which the admin crate may use, so the check does not see
  the admin crate use that type. That part stays with review.
- **Invariants and tests**: `the_real_file_holds_the_layering_rules` in `xtask/src/layers.rs`.

### Change 6: B4, table, versions and features
- **Now**: for example `pgp` with `features = ["pqc"]`, `mail-parser ≥ 1.0.6`, `opaque-ke 4.0.1` and
  `rusqlite (bundled)`
- **Proposed**: the same rows, followed by: "The matrix checks names and sources only. Versions and features
  are pinned in the manifests and in `Cargo.lock`, and reviewed there."
- **Why**: `cargo xtask check-layers` compares no version and no feature. Only `xtask/README.md` says so.
- **Invariants and tests**: none.

### Change 7: B4, table, `inkfold-smtp-codec` and `inkfold-evp`
- **Now**: "core only" and "`no_std`"
- **Proposed**: the same words, followed by: "`#![no_std]` in the crate says so. No test checks that the line
  stays."
- **Why**: T01 put the attribute in both stubs, and nothing fails when somebody removes it.
- **Invariants and tests**: none today. The CEO may ask for one instead.

### Change 8: B4, table, dev-dependencies
- **Now**: the column does not say whether it covers dev-dependencies.
- **Proposed**: "Each dev-dependency needs a line of its own too: `dev-allow` for a crate that only tests
  use."
- **Why**: T01 read the column as covering every kind of dependency. The one exception is
  `inkfold-testkit`, by change 4.
- **Invariants and tests**: `every_kind_of_dependency_needs_a_line` and
  `dev_allow_allows_a_dev_dependency_only`.

## What this does not change

The other rows of the table and layering rule 2 were copied into `xtask/layers.txt` as written.

## Effects elsewhere

`xtask/layers.txt` holds these readings today. A different answer changes that file, and for change 3
also `CODEOWNERS`.

## Open questions

1. Each of the eight changes above is a working reading that waits for the CEO. T01 recommended accepting
   changes 1 to 4. T01b adds 5 to 8 as they stand in the code and recommends nothing.
2. Are `inkfoldmail-admin` and `inkfoldmail` vault binaries in the sense of layering rule 3? Today only
   `vault-core` and `vault-auth` have a `never` line. The other two have no allowed dependency at all yet
   (change 3), so nothing is linked into them until a card asks for a line.
