# SCR-067: A client library and a command-line client in the workspace

- Status: **proposed.** The CTO's rulings of 2026-12-29 are worked in. It is accepted only after a Fable 5.2 check. Card T51a is built on it as a working reading and merges after the acceptance. Not reviewed by a cryptographer
- Date: 2026-12-29
- Author: an agent (Opus 5.6), for the CTO
- Spec sections changed: B4 (one row, the list of binaries, one layering rule), B0.7 (one row)
- Protected parts touched (B0.9): none found. No wire byte, label or primitive changes
- Human review needed: the CTO under the CEO's delegation
- Sources: B4 (`spec/SPEC.md:337-378`), B0.7 (`spec/SPEC.md:121`), INV-3 (`spec/SPEC.md:196`); ADR-020 (**proposed**), line 42; the decisions row of
  2026-12-29 on the platforms of the UI; SCR-060 and SCR-061 (accepted), which both say that a card for the client library is needed; `xtask/layers.txt`,
  `xtask/src/repository.rs`, `crates/*` on `main` at `d3b5077`

*Run*: a command was run. *Observed*: read in the named file. *Worked out*, *judgment* and *recalled* are what they say.

## Summary

B4 has 26 library crates and 11 binaries, and none is a client. SCR-060 (test 21, `scr/060-http-binding.md:712`) and SCR-061 (line 664) have tests that
only a client library can carry, and the pilot uses a command-line client. This request adds one shared library, `inkfold-client` ★, and one binary,
`inkfoldmail-client`.

## Changes

### Change 1: B4, one row in the table

- **Now:** the table ends its ★ rows with `inkfold-relay-proto`.
- **Proposed**, after that row:

  > | `inkfold-client` ★ | what every client does: proofs, login, tokens, calls, sync, reading, sending; no transport, no storage on disk, no screen | inkfold-wire, inkfold-crypto, inkfold-envelope, inkfold-pgp, opaque-ke, ed25519-dalek, sha2, rand_core, getrandom, zeroize, serde | WS17 |

- **Why:** the rules on refresh tokens and lost answers are hard to get right. A mistake can get a device revoked (B5.7, "Reuse revokes the device"). They are
  written and tested once, not once for each of five platforms.
- **Invariants and tests:** INV-4, INV-5, INV-7. `the_workspace_is_the_one_in_b4` and `the_shared_crates_are_the_starred_ones` get the row.

**The dependencies.** All are in `Cargo.lock` already (*observed*):

| Crate | Version | For | Note |
|---|---|---|---|
| `opaque-ke` | `=4.0.1` | the client half of OPAQUE | the feature `argon2`, as in `inkfold-authsvc`. Compiled for wasm32 and iOS once, never run there (`spec/review/checks/opaque-ke/report.md`, section g) |
| `rand_core` | 0.6 | the random source that `opaque-ke` takes | on wasm32 the build with the system's randomness fails, and passes once the `js` feature of `getrandom` 0.2 is on (*observed*, same report: there through `opaque-ke`'s feature `std`). Here: a second, renamed entry `getrandom` 0.2 with `js`, for wasm32 only. That form is *not measured*; the fallback is the feature `std` |
| `ed25519-dalek` | 3.0.0, default features off, `zeroize` | signing a proof where the platform does not sign | directly, because `inkfold-crypto` signs only bytes that start with one of our labels, and a proof has none |
| `sha2` | 0.10 | `ath`, `bh`, and the hash that OPAQUE names | the version that `opaque-ke` needs |
| `getrandom` | 0.4.4, `wasm_js` on wasm32 | `jti`, submission ids | as in `inkfold-crypto` |
| `zeroize`, `serde` | as in the workspace | | |

`inkfold-keybundle` is not in the list: no card so far signs or checks a KeyBundle in the client. The enrolment card asks for it.

**Needed and not a crate:** base64url comes from `inkfold-wire`'s types for bytes (`to_text`); the `Date` field is read by a small function of our own (card T51a); no secret is compared, so `subtle` is not asked for (card T51c compares a number).

For tests only: `inkfold-authsvc`, `inkfold-testkit`, `proptest`, `serde_json`. **`inkfold-authsvc` brings SQLite in C, so it is a dev-dependency for every target but wasm32.** A test in wasm32 uses the server half of `opaque-ke` itself.

### Change 2: B4, the list of binaries

- **Now:** "`inkfoldmail` (init and doctor), `inkfold-relay`."
- **Proposed:** "`inkfoldmail` (init and doctor), `inkfold-relay`, `inkfoldmail-client` (the command-line client)."
- **Why:** ADR-020 (proposed), line 42: "The command-line client is built in M2, and the pilot uses it."
- It is a thin `main` over the library, with the native transport and the files. It has no `sandbox.rs`: it is a program of the member and no service.
  B4's words "each a thin `main` plus `sandbox.rs`" get "(the client has none)".
- Its dependencies (`tokio`, `hyper` with `client`, `rustls`, the glue between the two, a way to read a password without echo) are gate G3's, with its card.

### Change 3: B4, a layering rule

- **Proposed**, after "ARK unwrap code is never linked into a vault binary.":

  > - No edge or vault binary, and neither `inkfoldmail` nor `inkfoldmail-admin`, links `inkfold-client`. Their tests may.

- **The page is data, not linking.** By SCR-066 (as amended, proposed) `vault-core` carries the page's files as bytes, `/app.wasm` among them, and that file has this library compiled in. The vault never runs those bytes, so the rule holds.
  **The way the page is built must keep it so:** the page is built on its own first, for wasm32, and `vault-core` takes the finished file. `inkfold-client` never becomes a normal or a build dependency of `vault-core`, and no build script of `vault-core` compiles it. `check-layers` sees the first two. The card that builds the page shows the third.
- **Why:** the client opens keys. INV-3 is kept for the vault by the lines on `inkfold-crypto`. This line says the same for the client by name, and covers
  the programs that have no such line.

### Change 4: B0.7, one row

> | Member's command | `inkfoldmail-client` |

### The lines for `xtask/layers.txt`

```text
# SCR-067: what every client does. Its transport and its storage are traits.
allow inkfold-client inkfold-wire inkfold-crypto inkfold-envelope inkfold-pgp
allow inkfold-client opaque-ke ed25519-dalek sha2 rand_core getrandom zeroize serde
# Its tests run against the gate of the vault.
dev-allow inkfold-client inkfold-authsvc proptest serde_json
# SCR-067: the client is in no program of the install.
never edge-smtpd inkfold-client
never edge-keyd inkfold-client
never edge-spool inkfold-client
never edge-out inkfold-client
never edge-public inkfold-client
never edge-gate inkfold-client
never vault-core inkfold-client
never vault-auth inkfold-client
never inkfoldmail inkfold-client
never inkfoldmail-admin inkfold-client
# With the card that makes the binary (T51j):
allow inkfoldmail-client inkfold-client
```

`dev-allow vault-core inkfold-client` comes with the card that needs it. *Observed* in the header of `layers.txt`: "Dev-dependencies don't count" for `never`,
so that test does not break `never vault-core inkfold-crypto`.

A name on the right that is spelled wrong passes in silence (SCR-037), so the card plants one forbidden dependency and sees the check fail.

## Options

| Option | For | Against |
|---|---|---|
| **One library and one binary (recommended)** | One place for the rules; the smallest change of B4 | The library carries OpenPGP also where only a login is wanted |
| Two libraries: login, and mail | A smaller page before the login is done | A second boundary, before anything has been measured |
| Everything in the command-line client | No new library | A binary has no library part, so the apps could not use it, and neither could the tests of `vault-core` |
| The OPAQUE client half in `inkfold-authsvc` | One copy of the constants | That crate brings `rusqlite` and `inkfold-tenancy`, so SQLite in C, into every app and into the page |

*Judgment*, high confidence for one library. What would change it: a page that is too large (card T51b measures it).

**The OPAQUE constants are written twice**, in `inkfold-authsvc` and here. A test compares them with the public ones of `inkfold-authsvc`
(`CONTEXT`, `ARGON2_MEMORY_KIB`, `ARGON2_PASSES`, `ARGON2_LANES` and the lengths), and a login against the real server half fails if the suite differs.

## What this does not change

- **O-37** (`spec/crypto.md:1111`), where ARK wrap and unwrap code lives. If option (a) there is taken, `inkfold-client` could be the "client-only crate"
  and no further crate would be needed. That is not decided here, and the wrap code stays in `inkfold-crypto`.
- How the account key reaches a client; what a client keeps at rest (O-08); how a web page is served.
- Bindings for Swift, Kotlin, C# and JavaScript. See the open question.

## Effects elsewhere

`xtask/src/repository.rs` (two lists), `STAR_CRATES` in `xtask/src/gates.rs`, `CODEOWNERS` (two lines), `docs/plan.md`, the text "26 library crates and 11
binaries" in `CLAUDE.md` (the CEO's or the CTO's to edit), and the sentence on the 26 names in B0.7 (`spec/SPEC.md:131`), which speaks of a rename and stays.

## Ruled by the CTO (2026-12-29, *judgment*)

1. **One library and one binary,** `inkfold-client` and `inkfoldmail-client`. Whether the names are free on crates.io was not checked; nothing is published.
2. **The workstream is WS17.** None of the 16 has a client.
3. **The native transport lives in the command-line client.** Native apps use the HTTP of their system, with the same rule on the pin.

## Open question

1. **Bindings and `unsafe`.** *Recalled:* the tools that make bindings (`wasm-bindgen`, UniFFI) put `unsafe` into the code that they generate, and the workspace
   forbids it. Recommended: the first card of an app measures this and files its own request. This library stays plain Rust.

## Draft row for the decisions log

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| 2026-12-29 | SCR-067: a shared client library, `inkfold-client` ★, and the command-line client `inkfoldmail-client` join B4; no program of the install may link the library outside its tests | CTO, under the CEO's delegation (proposed) | The rules on tokens and lost answers are written and tested once for all platforms | The client half inside `inkfold-authsvc`; two libraries; the client as a binary only | None known |
