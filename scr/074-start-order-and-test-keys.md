# SCR-074: The order of a start, and how disposable keys reach a daemon in a test install

- Status: **Proposed.** The CTO ruled on 2026-12-29 that it is the working reading, for building with disposable keys only. It is accepted when he has read it whole and a Fable 5.2 check is back. Nobody has checked it
- Date: 2026-12-29
- Author: drafter for the CTO (Opus 5.6)
- Spec sections changed: B3.2 item 1 (one sentence); B4, "features"; B10.4 (one CI step)
- Protected parts touched: B10 (one gate more). No cryptography is chosen. ADR-015 (proposed) and the CEO's decision behind it are kept, not changed
- Human review needed: none beyond the CTO. The CEO's row says "Vault-only boot and a plain-key fallback are out of V1" (`docs/company/decisions.md:36`). **The CTO reads that as being about a deployment and not about a test build, and tells the CEO so.** It is the CTO's reading, not the CEO's word
- Sources: SCR-033 (second version), SCR-058, SCR-059, SCR-064 (accepted); T27e's handoff (branch `136-t27e-log-sink`); the outline of T15g4; ADR-015; `spec/SPEC.md:305-322`; landlock(7), read on man7.org on 2026-12-29; source of `landlock` 0.4.8 and `seccompiler` 0.5.0

## Why

**The order.** Three texts disagree. SCR-058 puts the locks "before the configuration, a key or a socket, and before a second thread starts". T27e's handoff and T15g4's outline put the log before the configuration, T27e's the sandbox too. SCR-033 has the configuration read before the filesystem view is applied, "so the view does not grow".

**The keys.** `edge-keyd`, `vault-auth` and `vault-core` need private keys, and no accepted text says how a process gets them: O-25, O-31, O-33, H15 and H39 are open. ADR-015, point 3, allows no way around: "no key in plain form on disk, and no passphrase prompt". So no daemon with a key can start even in a test, and with it neither can the daemons that ask it.

## Part 1: one order for all

| # | Step | Which process | If it fails |
|---|---|---|---|
| 1 | Limits and locks of SCR-058 | `edge-keyd`, `edge-smtpd`: steps 1 to 4. `edge-out`: 1, 2 and 4 | its constant line, failure code |
| 2 | `inkfold_config::installed()` | all | the constant line of the kind, failure code |
| 3 | Bind the TCP port below 1024, **without listening**; give up `NET_BIND`. `edge-smtpd` then runs steps 2 and 4 of SCR-058 again | `edge-smtpd` (25), `edge-gate` (443), `edge-public` in tailnet mode (443) | as above |
| 4 | The sandbox (T28) | all | as above |
| 5 | The log's thread (T27e) | all | as above |
| 6 | The keys (part 2) | `edge-keyd`, `vault-auth`, `vault-core` | a log line, failure code |
| 7 | The disk: directory locks first (SCR-059, S3), then spool and databases | `edge-spool`, `vault-*`, `edge-keyd` | as above |
| 8 | Unix sockets (SCR-059, S2 to S5), then TCP `listen` | all that listen | as above |
| 9 | Serve | all | |

- **A refusal before step 5 is one constant line on standard error, written with a time limit** (*ruled*, 2026-12-29). A write to a full pipe never returns, and then the process would hang instead of ending. So one function does it, in `inkfold-obs`, for every daemon: a second thread writes the line, the main thread waits for it at most 1 second (*judgment*), and then the process ends with the failure code, whether the line is out or not. If no thread can be started, it ends without the line. The end of the process also ends the thread that still writes (*recalled*; the test shows it). This thread is the one exception to the next point, and nothing follows it but the end.
- **Steps 1 to 4 run before any second thread.** Landlock binds "the calling thread" and its later children (*read*, landlock(7)). Both crates can cover all threads (*read* in their source), but Landlock's flag needs ABI 8, Linux 7.0. With the order above nobody needs it.
- **Step 3 before step 4,** so the profile needs no `bind` for TCP and no capability. `std`'s listener binds and listens in one call, so this needs the two steps apart. B3.2's rule "will not listen without a Directory" is kept: the Directory is read in step 7.
- **Ruled on 2026-12-29:** this order. *Alternative:* T27e's order, sandbox and log first. It gives every configuration error the good log. Cost: each view must hold `/etc/inkfoldmail` for the life of the process. What would change it: a kernel need that forces a thread before step 4.

## Part 2: disposable keys

| Option | Result |
|---|---|
| **(a) (ruled, 2026-12-29) A cargo feature `test-install`, off by default, in `edge-keyd`, `vault-auth` and `vault-core` only. With it, step 6 reads the keys from standard input** | The real `main`, the real order, the real sockets. No key on a disk. The feature must never reach a release |
| (b) Tests call `service::run` with keys in hand | No seam. But no `main` starts, so the order, the refusals and nine joins stay untested |
| (c) A software TPM and ADR-015's sealed file | The real way. It waits for O-25, H15 and H39. It replaces (a) for `edge-keyd` when T13d2 is built |
| (d) A plain key file for tests | What the CEO declined for the edge; a path that exists tends to be used |

Rules for (a):

1. **Without the feature, step 6 refuses:** "this version has no way to unlock its keys". No other way exists in the code. That is what a release does until the CEO's points are answered.
2. **A test build refuses a real install:** it starts only if the first 12 bytes of `install_id` are zero. A random id has that with a chance of 2^-96 (*worked out*).
3. **A release cannot contain it** (*ruled* as a condition, and built before any card uses the feature: T01h).
   - Each of the three programs has `#[cfg(all(feature = "test-install", not(debug_assertions)))] compile_error!(…)`. So `cargo build --release` with the feature fails. The test install uses a profile of its own with debug assertions on.
   - CI tries exactly that build and fails if it succeeds. A test over `cargo metadata` holds that a package with the feature has the line, that the feature is no default, and that no other package turns it on.
   - A test build prints a constant marker line at its start. The release build and the check of the images search every program for that marker and fail if they find it: **no shipped image carries it.**
   - The `musl` job shows for the three programs without the feature that valid keys on standard input are never read and the refusal of rule 1 comes. `gates` builds with `--all-features` and cannot show it.
4. **The input** is a list of items, each 4 bytes of length big-endian and the bytes, then the end of the input. At most 16 items of at most 4,096 bytes, read into one `Zeroizing` buffer. **This is no format for keys at rest** and settles nothing in O-25.

   | Daemon | Items, in order |
   |---|---|
   | `edge-keyd` | the port-25 key; the link's key; for each `dkim` entry its Ed25519 and its RSA key, all PKCS#8. The seal key joins with T13c |
   | `vault-auth` | the 128 bytes of `ServerSetup::from_bytes` |
   | `vault-core` | the link's key, PKCS#8. No key for clients is in this list: who makes it is open (O-31) |

5. **Order of refusals:** the install is no test install; too many or too long items; a cut item; a wrong count; a key that its own `load` refuses; a public key that is not the one in the configured certificate (link). Each one constant line; no byte of the input in any output.
6. **The audit.** B2.4 wants an entry before a signature, and the durable audit of the edge (T27d) has no card yet. In a test build `edge-keyd` counts entries and logs them; without the feature it refuses to start until T27d exists.

*Worked example* for `vault-auth` (*worked out*): `00000080`, then the 128 bytes, 132 bytes in all.

**The first start** (OP-16): the harness makes all keys before it signs the configuration, so the circle does not arise. That does not answer how a real install gets out of it.

## Part 3: what is fixed for the vault

SCR-059 fixes the ids of the edge, and SCR-064 needs two on the vault. *Ruled on 2026-12-29,* as branch `143-t22d3-vault-auth` proposed them: `vault-core` 47201, `vault-auth` 47202, `inkfoldmail-admin` 47203, stranger of the tests 47204, each with the group of its number.

## Tests

For part 1, in each daemon's start card: with a configuration that is refused, no port, socket, database or key was touched; a step that fails is followed by no later one; `/proc/<pid>/task` holds one thread at step 4. For part 2: rules 1 to 5, one test each, and a planted key marker that is in no output.

## Text the spec gains

**B3.2, item 1, one sentence at the end:**

> A process first limits and locks its memory where B10.1 asks for it, then verifies the configuration, then confines itself, and only then starts a second thread, reads a key, or opens a database or a socket that can receive.

**B4, features:** `test-install`, in `edge-keyd`, `vault-auth` and `vault-core`: "test builds only; reads disposable keys from standard input; never in a release (B10.4)".

## Open, and the CEO's

1. **The edge's keys after a restart.** He decided: sealed to a TPM, no plain-key fallback. Open: which host (H15), and who holds the key that signs the boot state (H39). It blocks T13d2 and any real edge, and no test install.
2. **The vault's login secret:** what unlocks it after a restart (O-33). Until he answers, a release of `vault-auth` refuses to start.

## What this does not decide

The sealed file (O-25); live keys; the first setup; the service units (T44, T45). **Where the link key of `vault-core` lies in a release (O-31): a request of its own, later** (ruled). Until then a release of `vault-core` refuses to start.

## Effects elsewhere

- **T15g4** (outline in `plan/tasks/T15.md`) and **T27e's handoff**: the order changes. **SCR-058, SCR-059, SCR-064:** unchanged; their steps get a place.
- **T22d3:** the ids. **T45a (the release build):** it names its features, and it looks for the marker of rule 3.

## Draft decisions row

> | 2026-12-29 | SCR-074 accepted: one order for every start (memory, configuration, confinement, log, keys, disk, sockets), and a test-only cargo feature through which three daemons take disposable keys on standard input. A release has no such way and refuses. | CTO, under the CEO's delegation | Without it no daemon with a key can start in a test. | Tests that skip `main`; a plain key file; waiting for the sealed file. | — |

## Not checked

Nothing was run on Linux. That standard input survives systemd and Compose is not needed (the harness starts the programs itself) and not checked. That a wiped buffer leaves no copy in the pipe is not claimed.
