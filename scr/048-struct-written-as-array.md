# SCR-048: A struct written as a JSON array is refused

- Status: Draft
- Date: 2026-12-29
- Author: CTO (Fable 5.2), drafted by an agent (Opus 5.6)
- Spec sections changed: B5.6, "JSON", one sentence added to the four of SCR-027
- Protected parts touched: B0.9, "JSON strictness and the error model (B5.6)". The error model stays as it is
- Human review needed: none beyond the CTO, who accepts it under the CEO's delegation (`CLAUDE.md`, the SCR rule) after a
  Fable 5.2 check. No cryptography changes
- Sources: `plan/status/T02a.md`, "OP-10"; task card T02, OP-10; SCR-027; B9, row NF-002; the code of `inkfold-wire` on `main` at
  `17e9ec8`; the source of `serde_derive`, `serde_core` and `serde` 1.0.230 and of `serde_json` 1.0.157; the draft of card T18 (branch
  `32-card-t18`), the draft of card T22 (branch `48-card-t22`) and the draft of SCR-045 (branch `66-scr045-dpop`), none of them on `main`

## Summary

The strict reader `inkfold_wire::read` takes `["a",1]` where the type is a struct with the fields `id` and `n`. Neither B5.6 nor
SCR-027 says whether it may. This request says that it may not, and has the reader refuse it for every caller. A prototype shows that a
wrapper inside `inkfold-wire`, with no new dependency, does this at every depth, except where `serde` stores a value first and reads it
again. Those types are kept out by a rule on wire types.

*Observed* marks what was read in a source. *Measured* marks what was run. *Worked out* marks a conclusion from those two. *Judgment* marks
an opinion.

## The problem

B5.6 says: "Strict `serde_json`: `deny_unknown_fields`, duplicate keys rejected, integers range-checked." The derived reader of `serde` takes
a struct from an array too, its fields in order (*observed*, `serde_derive`, `src/de/struct_.rs`). Such input has no field names, so
`deny_unknown_fields` has nothing to check, and two fields of one type can change places without an error (*worked out*).

*Measured* for this request on `17e9ec8`, and again with the prototype below. `S` is `{id: String, n: u8}`, `X` is `{x: u8}`. "Refused"
is `WrongShape` everywhere.

| Type | Input | Today | Wrapper |
|---|---|---|---|
| `S`, with and without `deny_unknown_fields` | `["a",1]` | **accepted** | refused |
| `S` | `["a"]`, `["a",1,2]`, `[1,"a"]` | refused | refused |
| `S` with `#[serde(default)]` | `[]`, `["a"]` | **accepted** | refused |
| enum variant `A {x: u8}` | `{"A":[1]}` | **accepted** | refused |
| enum variant `N(X)` | `{"N":[1]}` | **accepted** | refused |
| `X` in `Option`, in `Box`, in a newtype | `[1]` | **accepted** | refused |
| `X` in `Vec`, in a tuple, in a map | `[[1]]`, `[[1],2]`, `{"k":[1]}` | **accepted** | refused |
| the enum in a map in `Option` in `Vec` | `[null,{"k":{"A":[1]}}]` | **accepted** | refused |
| the arguments in a call `(String, S, String)` in a `Vec` | `[["m",["a",1],"c0"]]` | **accepted** | refused |
| the type of the fuzz target | the seed `as-array` | **accepted** | refused |
| adjacently tagged (`tag = "t", content = "c"`), written whole as an array | `["A",{"x":1}]` | **accepted** | refused |
| the same, variant `N(X)`, tag first | `{"t":"N","c":[1]}` | **accepted** | refused |
| the same, variant `N(X)`, content first | `{"c":[1],"t":"N"}` | **accepted** | **accepted** |
| internally tagged (`tag = "t"`), variants `A {x: u8}` and `N(X)` | `["A",1]`, `["N",1]` | **accepted** | **accepted** |
| internally tagged, variant `B {i: X}` | `{"t":"B","i":[1]}` | **accepted** | **accepted** |
| untagged, `N(X)` and `B {i: X}` | `[1]`, `{"i":[1]}` | **accepted** | **accepted** |
| a field `i: X` that comes through `#[serde(flatten)]` | `{"a":1,"i":[1]}` | **accepted** | **accepted** |

`plan/status/T02a.md` has three of these forms. The row with `#[serde(default)]` is new: an empty array gives a struct with every default.

## The proposed sentence

For B5.6, after the four sentences of SCR-027:

> - Where a value is defined as an object, an array in its place, even an empty one, is refused at every depth; a value that is
>   defined as an array, such as a method call, is still read from one.

The second half is there because the example in B5.6 writes a method call as an array: `["EncryptedEmail/get",{…},"c0"]`.

**The error name.** `WrongShape`, which exists: "The input is JSON, but not of the type that was asked for". *Measured:* every refusal in
the table gives it, through the line that maps every error of `serde_json` today. No reason for a new name was found. Which JMAP error a
caller makes of it is the caller's, and is not decided here.

## How the prototype does it

A wrapper around the deserializer of `serde_json`. It passes every call on unchanged and wraps what comes back, so it is still there at the
next level. Where a struct or a struct variant is asked for, it refuses an array. Nothing is parsed by hand.

*Measured*, in a copy of the repository at `17e9ec8`:

- `cargo test -p inkfold-wire --locked`, and the same with `cargo nextest run`: the 44 existing tests pass, 41 in `json` and 3 in `error_names`, none of them changed.
  `Cargo.lock` is unchanged, so there is no new dependency.
- Still accepted: the object form for every type of the table, at the top level and nested; `Vec` from `[1,2]` and `[]`; a tuple, a tuple struct, a tuple variant and `[u8; 2]`
  from arrays; the call `["m",{"id":"a","n":1},"c0"]`; `serde_json::Value`; `IgnoredAny`; `null` for `Option`; `-0` for an `i128`.
- 63 structs inside each other, 126 levels, are read in a debug build. 64, 128 levels, are `Malformed`: the stop of `serde_json`.
- With each of the five features of `tests/json/features.rs` turned on alone, the test with its name still fails.
- `cargo clippy -p inkfold-wire --lib --all-features --locked -- -D warnings` passes. The library builds for wasm32 and iOS.
- Size: one new file of 217 lines without its test, and 6 lines added and 1 removed elsewhere.

**Where it does not reach.** For an internally tagged or untagged enum, for `flatten`, and for an adjacently tagged enum whose content comes
before its tag, the derived reader first stores the value and then reads from the stored copy with a deserializer of `serde`'s own
(*observed*: `ContentDeserializer` and `ContentRefDeserializer` in `src/de/enum_*.rs` of `serde_derive`; `FlatMapDeserializer` in
`src/private/de.rs` of `serde`). That second read does not go through the wrapper. These are the rows that stay accepted.

A reader written by hand is outside it too, when it asks for a list or for any value and takes an array for an object itself (*worked
out*): the wrapper acts only where a struct or a struct variant is asked for.

**The next smallest step, also measured.** The wrapper can refuse every read that does not say which type it wants (`deserialize_any`).
Then nothing in the "Today" column of the table stays accepted. But the *right* form of all four kinds is refused too, among them
`{"t":"B","i":{"x":1}}`. So is `serde_json::Value`, and the existing test `the_feature_preserve_order_is_off` fails. Card T18 (draft)
wants the arguments of a call as "one opaque value", which such a value could hold.

**So the rest is a rule on types**, next to the ones in `src/lib.rs`: a type that is read has no `#[serde(tag)]`, no `#[serde(untagged)]` and no
`#[serde(flatten)]`, and a reader written by hand takes no array for an object. The first covers the adjacently tagged form too. *Observed:* no Rust file on `main` uses any of the three attributes. The reader
cannot see whether a type breaks this rule, as it cannot see `deny_unknown_fields`.

## Options

1. **Fix it in the reader, for everyone, with the rule on types (recommended;** *judgment*, high confidence**).** Cost: the new file, and
   three attributes that wire types cannot use. What would change it: a wire type that cannot be written without one of them.
2. **Each caller looks at the first byte.** No change here. SCR-045 (draft) does it for T22a and says: "Fixing it in `inkfold-wire` for
   everyone is better, and belongs to a card for that crate." It sees the outermost value only (*worked out*): each struct inside another needs
   its own check, and a caller that forgets it gets no error.
3. **Leave it.** No cost now. Every struct then has two forms on the wire, and the second depends on the order of the fields in the source: to
   reorder them changes what is accepted. It is laxity of the kind NF-002 names (card T02, OP-10).

The wrapper that refuses `deserialize_any` as well is not proposed, for the reasons above.

## What it does to the callers

*Observed*, by a search for `inkfold_wire` in the Rust files of `main` at `17e9ec8`, of every branch in the repository and of every worktree on
2026-12-29: **no crate outside `inkfold-wire` calls `read`**. No other crate of the workspace names it in its `Cargo.toml`.

| Caller | Reads | Changes? |
|---|---|---|
| `tests/error_names.rs`, `read_name` | `ErrorName`, from a string | No (*measured*) |
| `tests/json/support.rs`, `read_as`, for the tests in `duplicates`, `errors`, `features`, `malformed`, `properties` and `shape` | the test types `Mail` and `Lax`, numbers, `Value`, `IgnoredAny` | No test changes (*measured*). `Mail` as an array is now refused; no test had that input |
| `tests/json/duplicates.rs`, `errors.rs`, `features.rs` and `limits.rs`, direct calls | as above | No (*measured*) |
| `fuzz/fuzz_targets/strict_json.rs` | its type `Node` | Yes: the seed `as-array` was accepted and is refused (*measured* with a copy of the type). Its assertions do not depend on that (*worked out*) |

Not merged, so only for their authors:

- **T18a** (draft): "A struct written as an array is refused (T02, OP-10)." The reader then does it. If the opaque arguments are kept as a
  `serde_json::Value`, the second read, into the caller's type, must go through the wrapper too. *Measured:* `serde_json::from_value`
  takes `[[1]]` for a `Vec<X>`; the same wrapper around the `Value` refuses it.
- **T22a** (draft) and SCR-045: the look at the first byte is no longer needed. The array gives `WrongShape` from `read`, which SCR-045
  already turns into `HeaderShape` or `ClaimsShape`. Its test 8 stays.

A client that sends arrays for objects is refused. No client exists yet.

## Tests that the card must carry

1. Every row of the table that the wrapper refuses, at the top level and nested, with `WrongShape`; beside each, the object form accepted.
2. What must still be read from an array: `Vec`, empty and not, a tuple, a tuple struct, a tuple variant, `[u8; 2]`, a method call.
3. The seed `as-array`, read from its file into a type like that of the fuzz target: refused.
4. The rows that stay accepted, pinned as a known limit, as the test for `i128` is. The test says that the rule on types covers them.
5. INV-7: an array that holds a marker, where a struct is asked for, gives an error without the marker.
6. No existing test is changed, weakened or removed.

## What this does not change

- The four sentences of SCR-027, `Budget`, and the order of the checks. The scan still runs first, so an array over a limit is that limit's
  error and not `WrongShape`.
- A derived enum that also reads `{"forbidden":null}` for `"forbidden"` (`plan/status/T02a.md`). The wrapper leaves that as it is.
- What `write` writes.

## Not checked

- The fuzz target was not built or run with the wrapper. `cargo mutants` and `cargo xtask ci-local` were not run.
- The time that the wrapper adds, and the size it adds to a client.
- wasm32 and iOS are compiled, not run.
- Newer versions of `serde` and `serde_json`.
- Whether `spec/jmap.md`, which does not exist, will need a type that the rule on types forbids.
- `serde` has a hidden method for the values it stores (`__deserialize_content_v1`, marked "Not public API"). Using it was not tried.

## Open question

**The letter of the card.** `plan/tasks/T02.md` already uses T02c for the "JMAP wire structs for mail, submission, keys and devices". The card for
this request is filed as `plan/tasks/T02c.md`. Recommendation: give one of the two another letter before release (*judgment*).
