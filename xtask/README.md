# xtask

The checks of spec B10.4, run with `cargo xtask <command>`. Exit code 0 is success, 1 a failed check,
2 a wrong command line.

| Command | What it does |
|---|---|
| `ci-local` | Runs every gate and prints one line for each. A tool that is not installed skips its gate |
| `ci` | The same, but a tool that is not installed fails its gate, and the advisory database is downloaded. The CI workflow runs this |
| `check-layers` | Compares every declared dependency with `layers.txt` |
| `spec-trace` | Fails when an id in `spec/requirements.md` has no test that names it |
| `contract-hash` | Compares the contract files with `contracts.lock` |
| `contract-hash --update` | Rewrites `contracts.lock`. That needs an accepted SCR (B11.4) |

The tools: `cargo install --locked cargo-nextest cargo-deny cargo-vet`, in the versions that
`.github/workflows/ci.yml` names. 
The `advisories` gate needs the RustSec advisory database, which comes from GitHub and not from
crates.io. `ci` downloads it. `ci-local` never does: it uses the copy that an earlier `cargo deny fetch`
left on the machine, and without one it reports the gate as skipped.

## Gates

`gates.txt` lists the live and the pending gates, and a test compares it with the code. A card that
brings a gate to life changes both.

## Allowing a dependency

Add a line to `layers.txt`; its header explains the format. The check covers normal, build and
dev-dependencies, optional and target-specific ones too. It checks names only. Versions and features
are pinned in the manifests and in `Cargo.lock`, and reviewed there. A new crate also needs its
`cargo vet` entry, and its licence in `deny.toml` if that is a new one.

Two parts of the layering rules in B4 cannot be seen in a dependency graph and stay with review: that
`inkfold-admin-api` uses `inkfold-tenancy` at system scope only, and where inside `inkfold-crypto` the
ARK unwrap code sits. The check refuses the whole of `inkfold-crypto` in the vault binaries instead.

## Naming a requirement in a test

The marker is the test's name. Write the id in lower case, with `_` for `-`, anywhere in the name of
the test function or of a module around it:

```rust
#[test]
fn inv_11_another_account_reads_nothing() {}   // INV-11

mod req_smtp_03 {                              // REQ-SMTP-03, for every test inside
    #[test]
    fn a_bare_lf_is_rejected() {}
}
```

One name may carry several ids: `fr_3_and_inv_7_hold`. The id must match whole words, so `inv_11` does
not count for INV-1. `spec-trace` asks nextest for the list of tests, so a test that is commented out,
compiled out or `#[ignore]`d counts for nothing. It cannot tell whether a test really tests what its
name says.
