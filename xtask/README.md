# xtask

The checks of spec B10.4, run with `cargo xtask <command>`. Exit code 0 is success, 1 a failed check,
2 a wrong command line.

| Command | What it does |
|---|---|
| `ci-local` | Runs every gate and prints one line for each. A tool that is not installed skips its gate |
| `ci` | The same, but a gate that skips fails, unless `gates.txt` names that skip and its reason, and the advisory database is downloaded. The CI workflow runs this in three jobs |
| `ci <gate>`, `ci --without <gate>...` | `ci` for that gate only, and for all but the named ones |
| `check-layers` | Compares every declared dependency with `layers.txt`, and who names the types that open an account |
| `spec-trace` | Fails when an id in `spec/requirements.md` has no test that names it and is not on the pending list |
| `codeowners-paths` | Prints the owners of what the branch changed. Fails on a path with no owner, and on a task card's change to a file of the human |
| `test-deletion` | Fails when the branch loses a test and no SCR in the same change names the path |
| `contract-hash` | Compares the contract files that git tracks with `contracts.lock` |
| `contract-hash --update` | Rewrites `contracts.lock`. That needs an accepted SCR (B11.4) |
| `test-install-guard` | Fails when a release could be built with the feature `test-install` (SCR-074), and runs clippy and the tests of each package that has it, without it |
| `reproducible-builds` | Compares the `SHA256SUMS` of two builders, which only CI has |
| `release --target <target> --out <folder>` | Builds every program, checks it and writes `SHA256SUMS`: see "The release build" |

The tools: `cargo install --locked cargo-nextest cargo-deny cargo-vet cargo-fuzz cargo-mutants`, in the
versions that `.github/workflows/ci.yml` names, and a nightly toolchain for cargo-fuzz. `git` is needed
too.

The `advisories` gate needs the RustSec advisory database, which comes from GitHub and not from
crates.io. `ci` downloads it. `ci-local` never does: it uses the copy that an earlier `cargo deny fetch`
left on the machine, and without one it reports the gate as skipped.

## Gates

CI runs `fuzz-smoke` (card T01c) and `reproducible-builds` (card T45a) in the jobs of those names and every other
gate in the job `gates`. A merge needs `gates`, `fuzz-smoke` and both `musl` jobs
finished and `success` on the newest head. Missing, skipped or
cancelled is not green, and GitHub enforces none of it. A test reads the `run: cargo xtask ci …` lines of `ci.yml` and fails unless each gate
is in exactly one of them. It also refuses `if:` and `continue-on-error:` in that file, but for the one line below. It does not see what
starts the workflow (`on:`, `paths:`), another spelling (`"if": false`, `if : false`), `needs:`, a `shell:` or
`defaults:` that swallows the exit code, or a block that only prints the line. It also cannot guard the line that
runs itself: whoever reviews a change to `ci.yml` reads every `run: cargo xtask ci` line and looks for these.

The four `release` jobs and `reproducible-builds` run on a push to `main` only: `if: github.event_name == 'push'`,
which the test allows on these two and nowhere else. On a pull request they show as skipped. So a change that
breaks the release build, or makes two builders differ, shows on `main` after its merge: **whoever merges looks at
the run on `main`**. A newer push takes the place of one that still waits, and then only the newer one is built.

All fuzz crates build in `target/fuzz`, so they share the dependencies that their lock files have in common.
The name of a fuzz target is therefore unique in the repository.

`cargo fmt --all` does not reach the fuzz crates, which are workspaces of their own, so the `fmt` gate also runs in
each of them. It takes the crates from `FUZZ_TARGETS`. A known limit: a fuzz crate outside `crates/`, or one with no
file in `fuzz/fuzz_targets`, is in no list, and neither this gate nor a test notices it.

`gates.txt` lists the live and the pending gates, what each live gate runs, and the skips that `ci`
accepts. A test compares it with the code, so a card that changes a gate changes both. The change that
adds `spec/requirements.md` also removes the skip of `spec-trace`, here and in `MAY_SKIP`.

In GitHub Actions the summary is also written to the page of the run (`GITHUB_STEP_SUMMARY`).

## The release build

`cargo xtask release --target <target> --out <folder>` builds the programs of B4 for
`x86_64-unknown-linux-musl` or `aarch64-unknown-linux-musl`. It needs that target in the toolchain and a C
compiler for musl, named in `TARGET_CC`; `ci.yml` has both lines. Programs for aarch64 are built on an aarch64 machine
only: `static-pie-cc` calls the machine's own `cc`. A checkout or a Cargo home folder with a space in its path is
refused. What an earlier run left in the folder under these 12 names is removed first. It publishes, signs and uploads nothing.

A program is refused, and no file is written, if it
- names an interpreter (`INTERP`), so it is not static;
- is not position-independent (type `DYN`), or is for another processor;
- has 25,000,000 bytes or more (B1.3);
- holds the path of the checkout or of Cargo's home folder;
- holds the marker of a test build (SCR-074).

The same goes for the whole build if cargo reports a unit with the feature `test-install` or with debug assertions, or
does not report every program. The variables that could turn debug assertions on (`RUSTFLAGS` in every form,
`CARGO_PROFILE_*`) are removed from the environment of the build.

It reads the ELF header and the program headers only. It does not look for a stack that may be executed, or
for writable tables of addresses.

`reproducible-builds` compares what two machines built in two different folders. Both are runners of one kind with
one image, so it does not show that another compiler for C, or another system, gives the same bytes.

## The base of a change

`codeowners-paths` and `test-deletion` compare the working tree with the commit where the branch left its
base. Files that are not in git yet are not seen: `git add` them first. The base is, in this order:

1. `origin/$GITHUB_BASE_REF`. GitHub sets the variable for a pull request; you may set it by hand:
   `GITHUB_BASE_REF=main cargo xtask ci-local`.
2. For a push to `main`, the commit that `main` was on before it. `ci.yml` passes `github.event.before` as
   `XTASK_PUSH_BASE`. It has to be 40 hex digits and not all zeros, to be a commit in the clone, and to be an
   ancestor of `HEAD`. If it is not, as after a force push, there is no base (SCR-018).
3. `origin/<name>` for the name in `git config branch.<branch>.gh-merge-base`. `gh pr create` uses that
   setting as the base of the pull request.
4. The branch that the current one tracks, unless that is its own copy on the remote.

Without any of these the gate skips and says so, which fails `ci`. It never guesses. A change of zero paths
is a skip too, because the base may be the wrong one. For a push the base is checked, so there it passes.

## Losing a test

`test-deletion` fails when a change
- deletes a file below a `tests/` directory, or below `corpus/` or `seeds/` in a `fuzz/` directory;
- removes a function marked `#[test]` (or `#[…::test]`, also inside `proptest!`), a function marked
  `#[kani::proof]`, or a `fuzz_target!`;
- adds `#[ignore]` to a test that was there before, or a `cfg` around it, its module or its file that the CI build does not set,
  also through `cfg_attr`. The CI build is Linux on x86-64 with every feature. Kani sets `kani` for a
  proof, and cargo-fuzz sets `fuzzing` for a fuzz target. A condition that the gate does not know, such as
  `target_feature`, counts as one that switches the test off, also under `not` and in
  `cfg_attr(…, test)`;
- moves a test into `macro_rules!` or into a call of any macro but `proptest!`, which may throw it away;
- removes a `mod name;` line, or puts such a `cfg` on it, when the file it names holds tests.

It passes again when the same change writes each path in the message into a file `scr/NNN-*.md`. Only the
lines that the change adds count, outside `<!-- -->`; a request that only got another name adds none. Paths
are compared as whole words. So a new request that names a file of tests for another reason excuses that file
too: name the test there, not the path. The request need not be accepted.

The summary line gives the request and the losses it excuses. A path can stand in a request where the
rendered page does not show it, as in a link definition or `<span hidden>`, and that counts. So whoever
merges reads the text of the request that the line names.

A test is known by its file, its modules and its name. So a test that is renamed, or moved to another file
or module, counts as removed. That is accepted.

A new test may arrive with `#[ignore]` or behind a `cfg` that CI does not set, and a new `mod` line too:
nothing that ran before stops running. From then on the test is known, and deleting it fails.

It reads the source text and does not compile it. It cannot see:
- a test that still exists and checks less, or nothing, or that got `#[should_panic]`;
- cases taken out of a table inside a test, or out of a file that a test reads: a seed or data file that is
  cut short or emptied;
- a test in a doc comment, or one inside a macro other than `proptest!` or written by it, so losing such a
  test shows nowhere. A macro named `proptest` is taken for the real one, unless the same file defines it
  or imports it `as proptest`;
- a test that `Cargo.toml` (`autotests`, `test`, `harness`, `required-features`) or a filter of nextest
  turns off. `spec-trace` does see the filter, for a test that names an id;
- a new test that CI does not run: see above;
- a test inside an item that a `cfg` leaves out, when that item has an earlier pair of braces: in its type
  or its `where` clause (`const _: [u8; {0}] = { … };`, `fn w() -> [u8; {0}] { … }`) or as an earlier block
  of its value (`if false {} else { … }`, `{ 0 } + { … }`). The gate takes the test as still running;
- a change to `xtask` itself. The review does.

## Owners of a change

`codeowners-paths` reads the patterns `*`, `/file` and `/folder/` of `CODEOWNERS` and refuses any other. The
last line that covers a path wins, as on GitHub.

On the branch of a task card, a change to `spec/`, `vectors/`, `deploy/`, `CLAUDE.md`, `AGENTS.md` or
`CODEOWNERS` (also in `.github/` or `docs/`, where GitHub reads it too) fails, and no SCR changes that. A
card's branch has the card id after its number, as in `04-t08-smtp-codec`. The gate goes by the name only, and
the branch chose that name. So on any other branch the summary line names the human's files that the change
touches, for whoever merges. A push to `main` is never on a card's branch: there these files are guarded by
the run of the pull request alone.

## Allowing a dependency

Add a line to `layers.txt`; its header explains the format. The check covers normal, build and
dev-dependencies, optional and target-specific ones too. A crate that is needed for tests only gets a
`dev-allow` line. The check reads names and sources: a third-party crate comes from crates.io, and a crate
of this workspace from its own folder, so another crate of that name at another path is refused. Versions and
features are pinned in the manifests and in `Cargo.lock`, and reviewed there. A new crate also needs its
`cargo vet` entry, and its licence in `deny.toml` if that is a new one.

Two parts of the layering rules in B4 cannot be seen in a dependency graph and stay with review: that
`inkfold-admin-api` uses `inkfold-tenancy` at system scope only, and where inside `inkfold-crypto` the
ARK unwrap code sits. The check refuses the whole of `inkfold-crypto` in the vault binaries instead.

## Guarding a name

Two statements of `layers.txt` keep code without a user away from an account's data (SCR-038, decision 6).
`names` says which crates may name a word, and `sealed` keeps a crate from handing out a type that only
`made_by_vault_core` may make. The source files are read only while the file has one of the two.

Test code is free: `#[cfg(test)]` items, in exactly these words, the files of a `#[cfg(test)] mod x;`, and
the crate's own `tests/`. Everything else that git tracks below the crate's folder is product code:
`build.rs`, examples, benches, the fuzz crate, `#[cfg(any(test, …))]`, a `#[test]` outside such a module,
and a file that no `mod` line names. A file that product code takes in as a module is product code too, also
one in `tests/`. So is every target that `cargo metadata` lists with another kind than `test`, wherever its
`path` lies. A target outside the crate's folder fails, and so does a symbolic link below a crate. In doubt
a file or a token counts as product code.

In the crate that defines it, a sealed type may stand only directly after `struct`, `impl` or `for`, and in
a `pub use` without `as`. So it has no type parameters, it is written without a path, and it stands in no
macro. In its `impl` blocks, heads included, `Self` may stand only in `made_by_vault_core` and, outside it,
as `Self::name(`, a call, and in no macro call at all. The type has a body in braces without a `pub` field.
It may derive `Debug` only, and no `use` may rename `derive` or make another name `Debug`. In the whole
crate, `made_by_vault_core` may stand only directly after `fn`, so nothing in the crate calls it, and no
`macro_rules!` may say `Self`.

The file of a `mod` line is looked for beside the file and in the folder of its name, and both count. A
`mod` line whose file stays in doubt fails: a `#[path]` in a `cfg_attr`, on or inside a `mod a { … }`, the
word `mod` in a macro, also as `mod $n;` or `mod a { … }`, a file outside the crate's folder. So does a file
that starts with a byte order mark, or with a `#!` that `[` does not follow at once, and a file with the
word `include`, which would bring in text that is not read. A word that the first crate does not define
fails, so a rename cannot switch a line off.

The words are compared without their crate: another type with the same name fails too, and needs another
name.

The check stops an engineer's mistake; the authors of this repository's code are not attackers, and each pull
request is reviewed besides. It catches the known forms and is no proof.

It reads text and does not compile it. It cannot see:
- a value that is parked. The maker, or a method that takes `self`, can put it in a `static` as `Box<dyn …>`, and any
  public function can hand that out. `inkfold-jmap` then uses it without a name. **The review of T16b5 has to look for
  it**;
- a macro of another crate whose body says `Self`, called in an `impl` of a sealed type;
- `derive` under another name that another crate exports;
- a macro that builds a name (`paste!`, `$a`), what an attribute or derive macro writes, and a macro of an allowed
  crate that names the word for its caller. The store itself cannot have one for a sealed type or its maker;
- a call that `vault-core` wraps in a closure or a trait object and hands on. **The review of card T20d has
  to look for that**;
- another name that an allowed crate gives a type: `pub use … as`, `pub type`, a field or a function that
  returns it. In the store `sealed` catches the known forms of this for its four types. It does nothing for
  `AuthContext` and `AccountDbPool`, nor in `vault-core` and `inkfold-ingest`;
- a build that sets `test` itself: a build script that prints `cargo:rustc-cfg=test`, or `rustflags`. Then the code of
  `#[cfg(test)]` items ships. *Measured* on 2026-12-29: Cargo builds that without a word;
- one function. It does not see `copy` of `inkfold-tenancy`, which writes a copy of a database to a new file. It
  needs a connection. Who may call it is in card T16;
- a target of a fuzz crate whose `path` leaves the `fuzz/` folder: `cargo metadata` does not list fuzz crates;
- a file that git does not track, unless a `mod` line of product code names it, and a crate that is neither in
  the workspace nor below one that is;
- a second definition of the word that hides the loss of the first.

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
compiled out, `#[ignore]`d or left out by a filter of nextest counts for nothing. It cannot tell whether a
test really tests what its name says.

`spec/requirements.md` writes every id out. A range fails, because the ids in its middle would be missed:
`INV-1..INV-11`, also with spaces, and with `…`, `–` or `to` between the two ids.

## The pending list

`plan/requirements-pending.txt` holds the ids that no test names yet. A line is the id and the cards that
will cover it; `T?` stands for a card that does not exist yet. `#` starts a comment.

```text
# Not built yet.
INV-5 T08 T09
REQ-ROUTE-1 T?   # waits for the redesign
```

The card that writes the first test for an id removes its line: `spec-trace` fails on an id that has both.
It also fails on an id that has neither, on an id that the requirements file does not hold, and on a list
without a requirements file. That is why the list arrives together with that file.

## Contract files

`contract-hash` hashes the files that git tracks under `spec/wire/`, `spec/jmap/`, `vectors/` and
`spec/*.sql`. `git add` a new one before `--update`. `.gitattributes` keeps git from converting their line
endings. That a human approved the new lock is not checked yet: `contract-lock-approval` in `gates.txt`.

## What the source files may not say

Tests in `src/repository.rs` read every source file under `crates/` and refuse
- an `allow` or `expect` attribute that names a banned-call lint, `warnings`, a clippy group, or
  `renamed_and_removed_lints` or `unknown_lints`, which let a lint be turned off under an old name, or
  `unnameable_test_items`, which hides that a test inside a function never runs;
- `include!`, and a `#[path]` to a file that does not end in `.rs`: these tests would not read that text;
- outside `inkfold-obs`, the ways around its log door that the crate cannot close itself: `__private`,
  the word `leak`, an attribute other than `derive` or `doc` inside `claim_carries_no_mail_data!`, another
  name for that macro, its name inside a `macro_rules!`, and `extern crate … as core` or `as std`.

They read text, so they cannot see
- text that a macro puts together;
- a file that is not `.rs`, or not under `crates/`;
- a `static` `OnceLock<String>` or `LazyLock`, which gives a `&'static str` made at run time without `leak`;
- what a derive macro writes: the log-door check lets `derive` through by design.
