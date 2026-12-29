# SCR-075: The sandbox: its crates, the views that B3.1 leaves out, and a kernel without Landlock

- Status: **Proposed.** The CTO ruled on 2026-12-29 that it is the working reading, for building with disposable keys only. It is accepted when he has read it whole and a Fable 5.2 check is back. Nobody has checked it
- Date: 2026-12-29
- Author: drafter for the CTO (Opus 5.6)
- Spec sections changed: the table of B3.1; B4, layering rule 2 and the rows of the binaries; one sentence under the table
- Protected parts touched: none found (B4 and B3.1 are not in B0.9, as this request reads it). INV-1 and INV-13 are served and not changed
- Human review needed: none beyond the CTO
- Sources: `spec/SPEC.md:194, 305-316, 880, 1436`; SCR-058, SCR-059, SCR-064, SCR-074 (proposed); status files of T14a, T14b, T14c1, T15f, T15g1, T15g2; `landlock` 0.4.8, `seccompiler` 0.5.0 and `rustix` 1.1.6, read in part; landlock(7) on man7.org, 2026-12-29

## What is open or wrong

| Text | Problem |
|---|---|
| "`edge-gate` … links only `rustix` and `tokio`" (B3.1; B4, rule 2), and a Landlock view of "none" | `rustix` 1.1.6 has no Landlock call and can only set seccomp's mode, not load a filter (*read*, by search in its source). With those two crates the gate cannot confine itself |
| "`edge-keyd`: read the sealed key file"; "`vault-auth`: `/data/auth/auth.db`"; "`edge-spool`: read-write `/var/spool/inkfoldmail`" | Each also locks, removes, makes and `chmod`s a socket in `/run/inkfoldmail/…` (SCR-059, S2 to S4; SCR-064). As written, the views forbid it. SQLite also makes files beside `auth.db` |
| "`vault-core`: `/data/system.db`, `/data/accounts`, `/data/snapshots`" | The files beside `system.db`, and the reserve file (condition of T20d) lie in `/data` itself |
| "seccomp denies `memfd_create` and `O_CREAT`" (INV-1) | `openat2` takes its flags in memory, which a filter cannot read (*recalled*). A filter that only looks at `openat` leaves a way |
| B5.12's test matrix has NAS systems | No text says what happens on a kernel without Landlock |

## Decisions

1. **Two crates for all 8 processes (*ruled* in principle, 2026-12-29): `landlock` 0.4.8 and `seccompiler` 0.5.0,** default features off, and `libc` for the numbers of the system calls. Appendix B names the first two.

   | | `landlock` 0.4.8 | `seccompiler` 0.5.0 |
   |---|---|---|
   | Published, first release | 2026-11-20, 2021-04-14 | 2025-03-07, 2021-06-16 |
   | Licence | MIT OR Apache-2.0 | Apache-2.0 OR BSD-3-Clause |
   | Owners | one person | three persons and one team |
   | Brings | `enumflags2` and `enumflags2_derive` 0.7.12 (one owner), `libc`, `thiserror` | `libc` |
   | Its calls are safe functions | yes (*read*) | yes (*read*) |

   Looked up on crates.io on 2026-12-29. Not in the lock file today: `landlock`, `seccompiler`, `enumflags2`, `enumflags2_derive`. **Each enters with the first card that needs it,** with `cargo vet`, `cargo deny`, age, owner and a reading of its `unsafe`. A licence outside the allowed set would be the CEO's, by crate name.
   *Alternative:* leave it to systemd and Compose. That is a second wall and not this one: Compose has no Landlock setting (*recalled*), and T28's test is about the binary.
2. **`edge-gate` gets them too.** Rule 2 of B4 becomes: "`edge-gate` depends on `rustix`, `tokio`, `inkfold-config`, `inkfold-obs`, `landlock`, `seccompiler` and `libc` only, and on no TLS library through any chain." *Ruled*, as SCR-033, decision 9.
3. **One function per binary, `confine()`, in its `sandbox.rs`** (B11.6), called at step 4 of SCR-074. No shared crate: B4 has none, and SCR-059's code is a copy per daemon for the same reason.
4. **The views.** Read-only except where it says so. "Its sockets" means: in each of its own directories, make, remove and `chmod` the file `socket`, and lock the directory.

   | Process | View |
   |---|---|
   | `edge-smtpd` | the Directory, the KeyBundles, the certificate of port 25; connect to `spool-smtpd` and `keyd-smtpd`. No write anywhere |
   | `edge-keyd` | the sealed key file; its sockets |
   | `edge-spool` | read-write `/var/spool/inkfoldmail`; its socket; connect to `keyd-spool` |
   | `edge-out` | read-write `/var/spool/inkfoldmail-out`; connect to `keyd-out` |
   | `edge-public` | `/srv/public` |
   | `edge-gate` | none |
   | `vault-core` | read-write `/data` without `/data/auth`; connect to `auth-core`; public certificate roots only when a card needs them |
   | `vault-auth` | read-write `/data/auth`; its socket |

   *Whichever vault process serves the web page* (open; SCR-082) needs read-only access to the one directory with the page's files, no write to it, and nothing else new. If the files are built into the program it needs nothing.
5. **System calls: a list of what is allowed; everything else ends the process** (`KillProcess`; *ruled*). A quiet "not permitted" in the middle of a write looks like a disk that fails; an end is what the spool and SQLite are built for. Exception: `clone3` gives `ENOSYS`, so that the C library falls back (*recalled*). *What would change it:* a card that measures a call that only some kernels make.
6. **`edge-smtpd`** in addition: `openat` only without `O_CREAT` and `O_TMPFILE`; `openat2`, `open`, `creat`, `memfd_create`, `execve`, `execveat`, `ptrace` refused; `mmap` and `mprotect` without `PROT_EXEC`. INV-1 and B3.1 ask for these.
7. **No Landlock, no start, on the vault too** (*ruled*). Every process requires ABI 1 (Linux 5.13) for the view and seccomp for the list, and refuses with a constant line without them. Rights of later ABIs are used where the kernel has them: TCP ports (ABI 4, Linux 6.7), `connect` to a socket by path (ABI 9, Linux 7.1). There is no switch.
   *Cost:* a NAS with an older kernel cannot run the vault. Which NAS has which kernel was not checked. **It is measured before the CEO picks the vault's machine.** *Refused alternative:* the vault starts with a lasting warning and `doctor` reports FAIL.

## Order of refusals

At step 4: no Landlock; the ruleset is not fully in force at ABI 1; a path of the view is missing; the filter is refused. Each one constant line and a failure code; no key and no socket was opened.

## Tests a build card must carry

"Denied-syscall tests" (B11.6), against the started binary, under real UIDs, in the `musl` job on both processors:

1. For each process, a child of the test program calls `confine()` and then tries one forbidden thing at a time: a file outside the view, a write in a read-only place, `execve`, `ptrace`, a new socket of another family. Each is refused or ends the child with `SIGSYS`. **Each test runs once without `confine()` and must then succeed.**
2. `inv_1_`: `edge-smtpd` cannot make a file by any of `open`, `creat`, `openat`, `openat2`, `memfd_create`, `O_TMPFILE`.
3. The real work of the process, all its other tests' paths, under `confine()`: a full disk, a restart after a kill, the largest load. A call that only errors reach is the likely gap.
4. `/proc/<pid>/status`: `Seccomp: 2`, `NoNewPrivs: 1`, no capability, for every thread.
5. A run where Landlock's calls are refused by an outer filter: the constant line and no start.

## Text the spec gains

The table of B3.1 takes decision 4's views, and under it:

> Each process confines itself with Landlock and seccomp before it starts a second thread, reads a key or opens a socket that can receive, and does not start if the kernel refuses. The filter is a list of allowed calls; any other ends the process.

## What this does not decide

The lists of system calls (measured per card, by `strace` on both processors); systemd and Compose settings (T45); the page's process (SCR-082).

**Open, and the CEO's:** which machine carries the vault (H7). If its kernel has no Landlock, it cannot run the vault under decision 7.

## Effects elsewhere

- **T39**: two crates and `libc` more, and its test over the dependency tree. **SCR-033, decision 9**, changes the same rule 2; the sentence above is the final form of both.
- **SCR-074**, step 4. **T45:** the settings of systemd are a second wall; their lists follow the ones measured here.

## Draft decisions row

> | 2026-12-29 | SCR-075 accepted: every process confines itself with `landlock` and `seccompiler`, `edge-gate` too; the views of B3.1 gain the sockets and the files that the accepted requests need; an unlisted system call ends the process; without Landlock no process starts. | CTO, under the CEO's delegation | The gate could not confine itself with `rustix` and `tokio`, and three views forbade the daemon's own socket. | Leaving it to the service manager; a warning in place of a refusal. | — |

## Not checked

Nothing ran on Linux: no profile, no kernel version of any NAS, whether Ubuntu's runner has Landlock switched on, whether each library's calls are complete. `libc` as a direct dependency is new in these binaries.
