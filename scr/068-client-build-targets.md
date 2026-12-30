# SCR-068: The build targets of the shared crates

- Status: **accepted by the CTO under the CEO's delegation, 2026-12-29, after the Fable 5.2 check of head 59a29fc.** The CTO's rulings of that day are worked in. No new target is a gate yet: each joins B4 once it has been measured (T51m)
- Date: 2026-12-29
- Author: an agent (Opus 5.6), for the CTO
- Spec sections changed: B4 (the sentence on ★), B10.4 (the words "wasm and iOS builds of ★ crates")
- Protected parts touched (B0.9): none found
- Human review needed: the CTO. **Money and accounts stay the CEO's:** none is needed for what is proposed
- Sources: B4 (`spec/SPEC.md:339`), B10.4 (`spec/SPEC.md:1086`); the decisions row of 2026-12-29 on the platforms; `rust-toolchain.toml`, `deny.toml`,
  `xtask/src/gates.rs`; the status notes in `plan/status/`; `spec/review/checks/`

## Summary

The CEO named the platforms on 2026-12-29: "UI is for a browser and a native app for mac/windows/ios/android". B4 asks for two targets, wasm32 and iOS. This
request adds the iOS simulator (which B4 already names and no gate builds), Android and Windows, for the ★ crates only.

## What is true today

| Platform | Our ★ crates | Source |
|---|---|---|
| macOS (aarch64) | built, and every test is run on it | *observed*: the status notes |
| Linux | built, and tests run in CI | *observed*: `ci.yml` |
| wasm32-unknown-unknown | compiled by a gate. Tests of T33b ran in it under Node; the known answers of `inkfold-crypto` did not | *observed*: `plan/status/T33b.md:85`, `T03c.md:96` |
| aarch64-apple-ios | compiled as a library by a gate; never linked, never run | *observed*: `plan/status/T04.md:29` |
| iOS simulator | **no build anywhere** | *observed*: `plan/status/T01.md:22` |
| Android, Windows | **no build anywhere** | *observed*: neither is in `rust-toolchain.toml`, `deny.toml` or a gate |

**Which of our crates do not build there?** For the two gated targets: none of the six. For the other three nobody knows, and it **must be measured**. What the
dependency graph says (*run*: `cargo tree --offline --locked`, normal and build edges of `inkfold-wire`, `-crypto`, `-envelope`, `-pgp` and `-keybundle`, for
`x86_64-pc-windows-msvc`, `aarch64-linux-android`, `aarch64-apple-ios-sim` and wasm32): no `cc`, no `cmake` and no crate whose name ends in `-sys` but `js-sys`
on wasm32. So no C compiler for a foreign system should be needed to compile the libraries. A graph is not a build.

The other crates that a client might be tempted to use are not for these platforms: `inkfold-authsvc` brings SQLite in C, and the TLS provider `aws-lc-rs` brings
C and is not in the library. Whether `aws-lc-sys` builds for Android and Windows matters only to an app that does not use the TLS of its platform. Not measured.

## Changes

### Change 1: B4

- **Now:** "Crates marked ★ are shared with clients and MUST build for `wasm32-unknown-unknown` and `aarch64-apple-ios` (and its simulator target)."
- **Proposed:** "Crates marked ★ are shared with clients and MUST build for `wasm32-unknown-unknown`, `aarch64-apple-ios`, `aarch64-apple-ios-sim`,
  `aarch64-linux-android` and `x86_64-pc-windows-msvc`."

### Change 2: B10.4

- **Now:** "wasm and iOS builds of ★ crates".
- **Proposed:** "builds of ★ crates for every target that B4 names". Tests in wasm32 are not made a gate here: no card has shown one that the repository can repeat. T33b ran a program under Node, and "no gate repeats it" (`plan/status/T33b.md:86`). T51m finds out how, and asks for the gate then.

### The files

| File | Change |
|---|---|
| `rust-toolchain.toml` | three more entries in `targets` |
| `xtask/src/gates.rs` | `build-wasm` and `build-ios` stay. One new gate, `build-apps`, builds the ★ crates with `cargo build --lib --locked --target` for the three new targets |
| `deny.toml` | the three targets in `[graph]`, and the comment "such as Windows, is not counted" corrected, with the two entries for `windows-link` whose reason is "Windows only, which is not a target". **`[graph]` counts the whole workspace**, so the crates that the server programs would need on Windows and Android come in too. The card reports each new duplicate and licence; a licence outside the allowed set is the CEO's. *If that list is long:* leave `[graph]` alone and check the ★ crates in a second run with a file of its own |

**The order.** The card measures first, on the development machine, and changes the gates only for the targets that pass. One that fails goes into its report with
the error, and stays out of B4 until it is repaired.

## Options

| Option | For | Against |
|---|---|---|
| **Compile the libraries for all, on the Linux runner that we have (recommended)** | No new runner, no cost. A dependency that breaks a platform is seen on the day it comes in | Proves no run and no link |
| Runners with macOS and Windows | Tests run on the real system | The price was not looked up. If it costs anything it is the CEO's |
| Wait for the first app | No work now | A break is found late, in a protocol crate |

*Judgment*, medium confidence that a library for `x86_64-pc-windows-msvc` compiles on Linux without Microsoft's linker: an `rlib` is not linked, but a build
script or a macro may still ask (*recalled*). If not, `x86_64-pc-windows-gnu` is tried. The 32-bit and x86-64 forms of Android and iOS, and Windows on ARM, are left out
until an app needs one.

## What this does not change

The server programs: static musl builds for Linux only (B1.3). The command-line client is for macOS and Linux in the pilot. No store, no signing, no account.

## Tests that the card must carry

1. Each new target: the build passes on a clean checkout on Linux.
2. A planted dependency with C in it fails the gate for at least one new target, and is removed.
3. The known answers of `inkfold-crypto`, `inkfold-envelope` and `inkfold-keybundle` run in wasm32 under Node, by a command that anybody can repeat. How is **to be measured**; if it needs a new tool or crate, the card stops and reports. *This is owed today* (`plan/status/T03c.md:96`).
4. `cargo deny check` and `cargo vet` pass, with the list of what is new.

## Ruled by the CTO (2026-12-29, *judgment*)

The three new targets are compiled on the runner that the project has. A runner that costs money is the CEO's.

## Open question

1. **Does "never run" on iOS, Android and Windows hold up the pilot?** No: the pilot uses the command-line client. Recommended: the first card of each app runs the known answers on its system before anything else.

## Draft row for the decisions log

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| 2026-12-29 | SCR-068: the shared crates are also compiled for the iOS simulator, Android and Windows, each once it has been measured, on the runner that exists | CTO, under the CEO's delegation | The CEO's platforms; a broken dependency is seen at once | Runners for each system; waiting for the first app | None known |
