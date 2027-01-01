# SCR-074: The order of a start, and how disposable keys reach a daemon in a test install

- Status: accepted by the CTO under the CEO's delegation, 2026-12-29, after a Fable 5.2 check and its delta check. For building with disposable test keys only. **Not reviewed by a cryptographer.** `spec/SPEC.md` is not edited here. **Corrected by [SCR-102](102-sandbox-corrections.md), 2026-12-30:** the text on B4's features (one addition: `vault-core` has its rule on `/data` only with `test-install`, while `/data/auth` lies inside). **Changed by [SCR-104](104-the-login-records-leave-data.md), 2026-12-30:** the addition of SCR-102 to the text on B4's features is withdrawn. **Amended on 2026-12-31** (card T13c2; below) **Changed by [SCR-122](122-directory-signer-and-seal-key-in.md), accepted on 2026-12-31:** part 2, rule 6's row for `vault-core` and rule 7.
- Date: 2026-12-29
- Author: drafter for the CTO (Opus 5.6)
- Spec sections changed: B3.2 item 1 (one sentence); B4, "features"; B10.4 (one gate, and two checks in the release build)
- Protected parts touched: B10 (one gate more). No cryptography is chosen. ADR-015 (proposed) and the CEO's decision behind it are kept, not changed
- Human review needed: none beyond the CTO. The CEO's row says "Vault-only boot and a plain-key fallback are out of V1" (`docs/company/decisions.md:36`). **The CTO reads that as not covering a test-only build with throwaway keys that a release cannot contain.** It is the CTO's reading, not the CEO's word: he was told on 2026-12-29 and has not answered (a row of that date in `docs/company/decisions.md`)
- Sources: SCR-033 (second version), SCR-058, SCR-059, SCR-064 (accepted); T27e's handoff (branch `136-t27e-log-sink`); the outline of T15g4; ADR-015; `spec/SPEC.md:305-322`; landlock(7), read on man7.org on 2026-12-29; source of `landlock` 0.4.8 and `seccompiler` 0.5.0

## Why

**The order.** Three texts disagree. SCR-058 puts the locks "before the configuration, a key or a socket, and before a second thread starts". T27e's handoff and T15g4's outline put the log before the configuration, T27e's the sandbox too. SCR-033 has the configuration read before the filesystem view is applied; its first version (eab94b8) gave the reason, "so the view does not grow".

**The keys.** `edge-keyd`, `vault-auth` and `vault-core` need private keys, and no accepted text says how a process gets them: O-25, O-31, O-33, H15 and H39 are open. ADR-015, point 3, allows no way around: "no key in plain form on disk, and no passphrase prompt". So no daemon with a key can start even in a test, and with it neither can the daemons that ask it.

## Part 1: one order for all

| # | Step | Which process | If it fails |
|---|---|---|---|
| 1 | Limits and locks of SCR-058 | `edge-keyd`, `edge-smtpd`: steps 1 to 4. `edge-out`: 1, 2 and 4. `vault-auth`, `vault-core`: 1 and 2 (no core file, not dumpable; *judgment*: SCR-058 asks it of the edge only, both hold a secret, and it is cheap) | its constant line, failure code |
| 2 | `inkfold_config::installed()`: checks the file, takes the program's fields, raises its mark (SCR-033, decision 6) | all | the constant line of the kind, failure code |
| 3 | Bind the TCP port below 1024, **without listening**; give up `NET_BIND`. `edge-smtpd` then runs steps 2 and 4 of SCR-058 again | `edge-smtpd` (25), `edge-gate` (443), `edge-public` in tailnet mode (443) | as above |
| 4 | The sandbox (T28) | all | as above |
| 5 | The log's thread (T27e) | all | as above |
| 6 | The keys (part 2) | `edge-keyd`, `vault-auth`, `vault-core` | a log line, failure code |
| 7 | The disk: directory locks first (SCR-059, S3), then spool and databases | `edge-spool`, `vault-*`, `edge-keyd` | as above |
| 8 | Unix sockets (SCR-059, S2 to S5), then TCP `listen` | all that listen | as above |
| 9 | Serve | all | |

- **A refusal before step 5 is one constant line on standard error, written with a time limit** (*ruled*, 2026-12-29). A write to a full pipe never returns, and then the process would hang instead of ending. So one function does it, in `inkfold-obs`, for every daemon: a second thread writes the line to the descriptor directly and not through `std`'s standard error, whose lock a hanging writer would hold (*recalled*); the main thread waits for it at most 1 second (*judgment*), and then the process ends with the failure code, whether the line is out or not. If no thread can be started, it ends without the line. The end of the process also ends the thread that still writes (*recalled*; the test shows it). This thread is the one exception to the next point, and nothing follows it but the end.
- **Steps 1 to 4 run before any second thread.** Landlock binds "the calling thread" and its later children (*read*, landlock(7)). Both crates can cover all threads (*read* in their source), but Landlock's flag needs ABI 8, Linux 7.0. With the order above nobody needs it.
- **Step 3 before step 4,** so the profile needs no `bind` for TCP and no capability. `std`'s listener binds and listens in one call, so this needs the two steps apart. B3.2's rule "will not listen without a Directory" is kept: the Directory is read in step 7.
- **Step 6 comes after step 4,** so whatever holds the keys must be reachable from inside the view. SCR-075 gives `edge-keyd` no device today. If the sealed file of the edge needs a TPM, the card that builds it (T13d2) adds that one device to the view or shows that the unsealing must come first. This order does not narrow O-25.
- **Ruled on 2026-12-29:** this order. *Alternative:* T27e's order, sandbox and log first. It gives every configuration error the good log. Cost: each view must hold `/etc/inkfoldmail` for the life of the process. What would change it: a kernel need that forces a thread before step 4.

## Part 2: disposable keys

| Option | Result |
|---|---|
| **(a) (ruled, 2026-12-29) A cargo feature `test-install`, off by default. With it, step 6 of `edge-keyd`, `vault-auth` and `vault-core` reads the keys from standard input** | The real `main`, the real order, the real sockets. No key on a disk. The feature must never reach a release |
| (b) Tests call `service::run` with keys in hand | No seam. But no `main` starts, so the order, the refusals and nine joins stay untested |
| (c) A software TPM and ADR-015's sealed file | The real way. It waits for O-25, H15 and H39. It replaces (a) for `edge-keyd` when T13d2 is built |
| (d) A plain key file for tests | What the CEO declined for the edge; a path that exists tends to be used |

Rules for (a):

1. **Without the feature, step 6 refuses:** "this version has no way to unlock its keys". No other way exists in the code. That is what a release does until the CEO's points are answered.
2. **A test build and a real install refuse each other** (*ruled*): SCR-033, "Ids of test installs". The check is at step 2, in `inkfold-config`, so it holds for every program and not only for the three with keys.
3. **Where the feature is** (*judgment*, confirmed by the CTO on 2026-12-29. It follows from rule 2: a program without keys must tell a test install too). `inkfold-config` has it: there it turns the check of rule 2 round and gives the marker. `edge-keyd`, `vault-auth` and `vault-core` have one of the same name that turns on that of `inkfold-config` and adds the reader of standard input. The other programs have none; the harness turns on `inkfold-config/test-install` for them on its command line, because they too must accept the test install's id. **Tried** in the trial of rule 4, with a program `prog` that depends directly on `cfg`: `cargo build --profile test-install -p prog --features cfg/test-install`. It built, cargo reported the feature on `cfg` and not on `prog`, and the marker was in the program. **Not tried:** all programs in one call with the features of the three, where cargo would join the features of `inkfold-config` for all of them; and either form on our own programs. T31a1 shows the form it uses. *Alternative:* the guard in the `main.rs` of each of the three programs, as this text had it. One place is less to forget, and a program cannot have the feature without it.
4. **What keeps it out of a release** (*ruled* as a condition). Three things, and they are not equally strong.
   - **The compile error stops the plain mistake, and no more.** In `crates/inkfold-config/src/lib.rs`:

     ```rust
     #[cfg(all(feature = "test-install", not(debug_assertions)))]
     compile_error!("SCR-074: the feature test-install must not be in a release");
     ```

     `not(debug_assertions)` is not the same as "release". It lets through (*measured* on 2026-12-29 with two throwaway packages of this form and Rust 1.100.1): the profile `test-install` itself, which is optimised; `CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true`; `-C debug-assertions` in `RUSTFLAGS`; every development build. And (*recalled*): `debug-assertions = true` in another profile or for one package, and the other settings of rustflags. The plain `cargo build --release` with the feature failed with the message.
   - **The release build closes the known ways round it.** A test holds that no profile table in the root `Cargo.toml` or in `.cargo/config.toml` but `profile.test-install` sets debug assertions, for a package neither. The build removes from its environment `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, every `CARGO_TARGET_*_RUSTFLAGS` and every `CARGO_PROFILE_*`. It reads cargo's `--message-format=json` and fails if any unit reports `test-install` among its features, or debug assertions in its profile. (*Measured* in the same trial: both are in that output. With `RUSTFLAGS` the profile still said `false`, so the features are the line to trust.)
   - **The search for the marker is the wall that holds,** because it looks at the finished program and not at how it was built. The marker is these 58 bytes of ASCII, without a line end:

     ```
     inkfoldmail test-install: disposable keys, never real mail
     ```

     Every program writes it as its first log line if the feature is on. So that no program can lack it because its `main` forgot, `installed()` also passes it through `std::hint::black_box` where it accepts a test install's id. The release build searches each finished program for it and fails if it finds it, and so does the check of every image: **no shipped image carries it.** A search that finds nothing proves nothing by itself, so the same search must find it in every program of a test build, in each run of CI. (*Measured* in the trial, on macOS: found in the optimised, unstripped program of each way round the compile error, and not in the plain release.)
   - **The marker's one constant** is `inkfold_config::TEST_MARKER`, an `Option<&str>` that is `None` without the feature. `xtask` does not link the programs' crates, so it has the text a second time, and a test in `xtask` holds that `crates/inkfold-config/src/lib.rs` contains exactly this literal, once. *Alternative:* a small crate for one constant. The repeated literal costs no crate and no layer line.
   - **Order:** the guard first (T01h). **No card that uses the feature merges before the search runs in the release build** (T01h2, which changes the release build of T45a, merged with pull request 120). *The one exception is T27c2,* which uses the feature for the check of `install_id` alone and waits for T01h only: no program can take a key through it before T13d1. The first card that builds an image carries the image check (T01h3).
5. **What a release runs must be tested too.** `gates` builds with `--all-features`, for clippy and for the tests, so it never sees the code without the feature. The gate of T01h also runs clippy and the tests of every package that has the feature with default features. The `musl` job shows for the three programs that valid keys on standard input are never read and the refusal of rule 1 comes. **A step that builds with the feature says `--profile test-install`:** the `musl` job's steps of today say `--release`, and copied they meet the compile error.
   **The start tests of the programs without the feature** (T12c5a, T15g4, T39b) meet both kinds of build: in `gates` every feature is on and only a test install's id is accepted; in a `musl` step of their own only another one is. So such a test takes the form of its `install_id` from `inkfold_config::TEST_MARKER.is_some()` and never has a fixed one.
6. **The input** is a list of items, each 4 bytes of length big-endian and the bytes, then the end of the input. At most 16 items of at most 4,096 bytes, read into one `Zeroizing` buffer. The reader takes a `Budget` of those two numbers, like every parser. With two items for the port and the link, 16 items are at most 7 `dkim` entries; a configuration with more is refused in a test install as a wrong count. **This is no format for keys at rest** and settles nothing in O-25.

   | Daemon | Items, in order |
   |---|---|
   | `edge-keyd` | the port-25 key; the link's key; for each `dkim` entry its Ed25519 and its RSA key, all PKCS#8. The seal key joins with T13c1 (SCR-089) |
   | `vault-auth` | the 128 bytes of `ServerSetup::from_bytes` |
   | `vault-core` | the link's key, PKCS#8. The key that signs the Directory joins with T17d (SCR-088). No key for clients is in this list: who makes it is open (O-31) |

7. **Order of refusals** at step 6 (another install was refused at step 2): too many or too long items; a cut item; a wrong count; a key that its own `load` refuses; a public key that is not the one in the configured certificate (link). Each one constant line; no byte of the input in any output.
8. **The audit.** B2.4 wants an entry before a signature, and the durable audit of the edge (T27d) has no card yet. In a test build `edge-keyd` counts entries and logs them; without the feature it refuses to start until T27d exists.

*Worked example* for `vault-auth` (*worked out*): `00000080`, then the 128 bytes, 132 bytes in all.

**The first start** (OP-16): the harness makes all keys before it signs the configuration, so the circle does not arise. That does not answer how a real install gets out of it.

## Part 3: what is fixed for the vault

The ids of the edge are in the CTO's ruling on T15g and in `plan/status/T15g2.md` (SCR-059 names no number), and SCR-064 needs two on the vault. *Ruled on 2026-12-29,* as branch `143-t22d3-vault-auth` proposed them: `vault-core` 47201, `vault-auth` 47202, `inkfoldmail-admin` 47203, stranger of the tests 47204, each with the group of its number.

## Tests

For part 1, in each daemon's start card: with a configuration that is refused, no port, socket, database or key was touched; a step that fails is followed by no later one; `/proc/<pid>/task` holds one thread at step 4. For part 2: rules 1, 2, 4, 5, 6 and 7, at least one test each, and a planted key marker that is in no output.

## Text the spec gains

**B3.2, item 1, one sentence at the end:**

> A process first limits and locks its memory where B10.1 asks for it, then verifies the configuration, then confines itself, and only then starts a second thread, reads a key, or opens a database or a socket that can receive.

**B4, features:** `test-install`, in `inkfold-config`, `edge-keyd`, `vault-auth` and `vault-core`: "test builds only; accepts only ids of test installs, and the three programs read disposable keys from standard input; never in a release (B10.4)".

**B10.4:** one gate, `test-install-guard` (T01h). And: "The release build, and the check of every image, fail if a program contains the marker of a test build."

## Open, and the CEO's

1. **The edge's keys after a restart.** He decided: sealed to a TPM, no plain-key fallback. Open: which host (H15), and who holds the key that signs the boot state (H39). It blocks T13d2 and any real edge, and no test install.
2. **The vault's login secret:** what unlocks it after a restart (O-33). Until he answers, a release of `vault-auth` refuses to start.

## What this does not decide

The sealed file (O-25); live keys; the first setup; the service units (T44, T45). **Where the link key of `vault-core` lies in a release (O-31): a request of its own, later** (ruled). Who answers it: the CTO, as a technical point, unless the request finds it to be part of how the vault's secrets are unlocked after a restart; then it goes with O-33 to the CEO. Until then a release of `vault-core` refuses to start.

## Effects elsewhere

- **T15g4** (outline in `plan/tasks/T15.md`) and **T27e's handoff**: the order changes. **SCR-058, SCR-059, SCR-064:** unchanged; their steps get a place.
- **T22d3:** the ids. **T45a (the release build):** T01h2 adds the checks of rule 4 to it. **T45b and T45c (images):** T01h3.

## Not checked

Nothing was run on Linux. The trial of rule 4 was two empty packages on macOS, not our programs, no stripped musl program, and not the profile tables; T01h and T01h2 show those. That standard input survives systemd and Compose is not needed (the harness starts the programs itself) and not checked. That a wiped buffer leaves no copy in the pipe is not claimed.

## Amendment of 2026-12-31 (card T13c2)

**Accepted by the CTO under the CEO's delegation, 2026-12-31. For disposable test keys only. Not reviewed by a human cryptographer.** It says what `crates/edge-keyd/src/unlock.rs` and `main.rs` do (pull request 358, in train 17). It adds to part 2: rule 6's row for `edge-keyd` and rule 7. Checks 5 and 6 below are made by `Daemon::new` in `serve.rs`, which was merged before this card. A release is unchanged: without the feature `test-install` it reads no byte and refuses (rule 1).

**Rule 6, the row `edge-keyd`,** reads:

> the port-25 key; the link's key; if `edge.seal_keys` is not empty, the 32-byte seed of the private key of its last entry; for each `dkim` entry its Ed25519 and its RSA key. All are PKCS#8 but the seed. If `edge.seal_keys` is empty the item is missing, and no empty item stands in its place.

**The limits** are those of rule 6, unchanged: at most 16 items of at most 4,096 bytes. With a seed that is at most 6 `dkim` entries, without one 7. A seed of any other length than 32 bytes, an empty item too, is refused as a key of the wrong kind; nothing is cut.

**The order of the checks:**

1. Too many or too long items; a cut item. As before.
2. A wrong count. The number of items is 2, plus 1 if `edge.seal_keys` is not empty, plus 2 for each `dkim` entry.
3. A key that its own `load` refuses, in this order: the port-25 key, the link's key, the seed, the DKIM keys.
4. The link's public key is not the one in the configured certificate.
5. The seal key's public half is not that of the last entry of `edge.seal_keys`. It has a line of its own: "refusing to start: the seal key is not that of the last entry in edge.seal_keys".
6. The link's public key is also the port-25 key's, a DKIM Ed25519 key's, or that of any entry of `edge.seal_keys`.

Each refusal is one constant line, with no byte of the input, and no socket is made.

**Ruled by the CTO:** card T13c2's sentence for rule 7, "two keys with the same public half", is met for one key only. **Only the link's key is compared with the other keys. The other pairs are owed:** by card T13d2b for the keys it brings, and by a card of their own for the rest (T13f is merged and compares the link's key alone).
