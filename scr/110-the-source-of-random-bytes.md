# SCR-110: The source of the random bytes of `vault-core`

- Status: **accepted by the CTO under the CEO's delegation, 2026-12-30; not reviewed by a human cryptographer**, effective when the pull request that carries it merges, after a Fable 5.2 review. Nothing is built
- Date: 2026-12-30
- Author: drafted for the CTO by an agent (Sonnet 5.6)
- Spec sections changed: none. The spec says "random" where bytes are needed here (B5.5: the `blob_id` is 128 random bits) and names no source
- Contract files: none. No frame, table, label or key changes
- Protected parts touched: none found
- Sources: card T20 (deliverable 4 of T20d1, "Added with the cards", OP-28); card T19 (J-11); SCR-007 Change 5 (which also names the source of `inkfold-authsvc`), SCR-017, SCR-038, SCR-079; `xtask/layers.txt`; the `Cargo.toml` of each crate; the manifest and `src/rand/` of `rustix` 1.1.6

*Read* is in a file. *Worked out* is a step of logic. *Recalled* is memory and was not looked up. Nothing was run but `cargo tree`.

## Summary

`vault-core` needs random bytes that are no key: a name for each blob, and the reserve file. No accepted text names where they come from. This request names the kernel's `getrandom` through the feature `rand` of `rustix`, which is in the lock file already, and says what a caller does when the call does not give all that was asked for.

The ruling on OP-28 in card T20, as it stands: "a, **only if** `rustix` with that feature is in the root lock file already. **It is not, so this stays open and needs an SCR**".

## What is there today (*read*, and `cargo tree -i rustix@1.1.6 -e features`)

`rustix` 1.1.6 is in the root `Cargo.lock`. Three crates use it, each with `default-features = false`; the table adds the two that could or should:

| Crate | Features | Its line in `xtask/layers.txt` allows `rustix` |
|---|---|---|
| `edge-gate` | `thread`, `time` | yes |
| `edge-keyd` | `mm`, `process` | yes |
| `edge-smtpd` | `mm`, `process`, `thread` | yes |
| `inkfold-spool` | none: it has no dependency line yet | yes |
| `vault-core` | none | **no** |

- **No crate turns on `rand`.**
- The feature is `rand = []` in the manifest of `rustix`: it brings no crate. So no package is added or changes its version, and the lock file needs no new line (*worked out*).
- In `rustix` 1.1.6 the module `rand` is compiled on every target but Windows when the feature is on; the function `getrandom` and `GetRandomFlags` in it are for Linux kernels only.

## Decisions

**1. The source.** The kernel's `getrandom`, through `rustix::rand::getrandom`, with no flags. No new crate.

With no flags the call waits until the kernel's source is ready, with no limit of ours. That is the only place that can wait, and it can matter only at the start of a program, just after a boot (*recalled*). The wait is accepted.

**2. Who may call it: `vault-core`, and no other crate.**

- It gets `allow vault-core rustix` in `xtask/layers.txt`, which the card T20d1a asks for and `main` does not have, and in its `Cargo.toml` the feature `rand` of `rustix` =1.1.6 with `default-features = false`.
- **One function in one file of `vault-core`** is the only code that names `rustix::rand`. It fills a buffer or says that it did not. The store and the reserve get a function as a value, as `InsertDelivery` and the upload store take it today.
- `check-layers` does not see features, and cargo builds one `rustix` with every feature that any crate asks for. So a test in `xtask/src/repository.rs` holds it, as one holds the feature `tls`: only `vault-core` turns on `rand`, and no product source of another crate names `rustix::rand`.

**3. What for.** This list is closed. Another use needs a text of its own.

| Use | Bytes | Where |
|---|---|---|
| The name of a blob of a delivery | 16 | the function that `InsertDelivery` takes (SCR-038) |
| The name of a blob of an upload | 16 | the function that the upload store takes (T19, J-11) |
| The reserve file `/data/reserve` | the length that card T20 gives it, 16 MB | T20d1b |

**4. All the bytes, or none.**

- **Each call asks for at most 256 bytes.** A longer buffer is filled in pieces.
- **An error, an interrupted call, or fewer bytes than asked for: the function says "none".** Nothing of the buffer is used, and no byte is made up, repeated or left zero in its place. It does not try again. The count that the call returns is checked every time.
- The kernel is *recalled* to give a request of up to 256 bytes whole and uninterrupted once its pool is ready, so this refusal should not be seen in a running vault.
- **The caller then fails as a whole.** A delivery is answered `Failed`; it gets no `Ack`, and card T20d2 has "what has no `Ack` comes again". An upload is refused as a failed store. The reserve is not written: `reserve.new` is removed, the vault warns and is `degraded`, and the next try follows the next sweep, as card T20 has it for any failed write.
- **The reserve is written piece by piece,** from a buffer of a fixed size, never from one buffer of 16 MB (B1.3). *Worked out:* about 65,000 calls for the file. Not measured.

**5. Not on Linux.** The product is built for Linux (B1.3). The one function of decision 2 makes the call under `#[cfg(target_os = "linux")]`; on every other target it says "none" and makes no call. So on a developer's machine that is not Linux, a test that goes through the real function (a delivery through the real program, the reserve) cannot pass: such a test is for Linux only (the `musl` job) or passes its own function.

**6. No keys.** This request makes nothing a source for a key, a token, a nonce, a salt or an id that a peer must not guess. This is stricter than "no source for keys unless an accepted request already says so": no exception is taken. The limit is one of scope and not of quality: the bytes are the kernel's own (*judgment*). As for blob names, nothing is known to rely on one being secret: B5.5 asks for random names so that no content hash is kept, and account data is reached only through `MessageStore::account(auth)` (*judgment*; the download path was not read). It changes none of these:

- SCR-007, Change 5 (accepted): nonces and random keys come "directly from the operating system's random source"; in `inkfold-crypto` through the crate `getrandom`, and `inkfold-authsvc` draws from it through `OsRng`. No vault program may link `inkfold-crypto` (the `never` lines of `xtask/layers.txt`).
- SCR-017 (accepted): the source of `inkfold-pgp`.
- SCR-079 (accepted): `vault-core` makes the web key "with the system's random source". For the account key it gives the type and the file and names no source. This request names a call for neither: the card that makes those keys does.

## The tests owed

With the card that brings the function (T20d1b). **T28e1, the sandbox of `vault-core` beside T20d1a, may merge first: whichever of T20d1b and T28e1 merges second adds `getrandom` to the list of system calls, and test 7.** Otherwise the reserve could never be written.

1. With a source that returns an error, an interrupt, a count one byte short, and nothing: each gives "none". With a source that fails at the second piece: "none" too. *Fault:* the count is not checked, or a loop keeps what came.
2. A buffer of 257 bytes: two calls, none above 256. A buffer of 0 bytes: no call is needed and none may fail it.
3. On Linux, both processors: two draws of 16 bytes succeed and differ. This shows that the call is made, not that it is random.
4. The reserve with a source that fails half way: no `reserve`, no `reserve.new`, and the vault is `degraded`, not ended.
5. An insert with a source that says "none": `Failed`, no row and no file.
6. The `xtask` test of decision 2, seen to fail with `rand` added to another crate.
7. With T28e1: the call still works after `vault-core` has confined itself, so the list of system calls has `getrandom`.
8. Off Linux the function says "none" and makes no call.

## Effects elsewhere

- T20d1b and T20d2 wait for this (card T20). T19's J-11 asks for this request before T20d3.
- T28e1 (card T28): the rule above on the list of system calls. T28e2, which adds the link and so the insert, keeps `getrandom` on it.
- Card T20 says of `rustix` that it has "the feature `time` alone" (OP-28) and names "features `process`, `time` and `fs`" (T20d1). The table above is what `main` has now. The card is not edited here.
- `cargo vet`: nothing more is asked. The exemption in `supply-chain/config.toml` is for the version 1.1.6 and not for a feature.

## What stays open

- The source of the link's key, of the web key and of the account key in a release (O-31, SCR-079).
- What `vault-auth` draws from: its library's source, unchanged, and the vault half of SCR-082 is not looked at here.

## Ruled by the CTO, 2026-12-30

| # | Question | Ruling |
|---|---|---|
| R1 | A short or interrupted call: refuse, or go on until the buffer is full? | Refuse, with pieces of at most 256 bytes (decision 4) |
| R2 | The name of an upload's blob as a third use | Yes (decision 3) |
| R3 | Off Linux | "none" (decision 5) |
| R4 | Is the function of decision 2 the source of SCR-079's web key and account key? | No. A key library takes a generator of its own kind, and the card that makes the keys names it. A later need for secret bytes of our own in `vault-core` is a request that adds the use to decision 3 |
| Flags | None, or one that refuses instead of waiting | None (decision 1) |

## Not checked

Nothing was built or run. No compile with the feature was tried. The behaviour of the kernel call is recalled; no manual page was read. A search of SCR-075, SCR-099, SCR-102 and card T28 for `getrandom` found nothing on `vault-core`'s list of system calls; the filters of the edge programs allow it.
