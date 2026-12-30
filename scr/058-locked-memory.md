# SCR-058: Locked memory, no core file and no dump in `edge-keyd` and `edge-smtpd`

- Status: Accepted by the CTO under the CEO's delegation, 2026-12-29, after an independent check (Opus 5.6) and the CTO's own read of the whole request. **Nothing ran on Linux:** see "Owed on Linux"
- Date: 2026-12-29
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: one line of B10.1, one row of Appendix B
- Protected parts touched: B10 (B0.9, "coding rules and CI gates"). INV-1 is served and not changed
- Human review needed: none beyond the CTO. No cryptography. `rustix` is new to the lock file: it passes G3 in the pull request of T13b2, not before
- Sources: B1.2, INV-1; B10.1; Appendix B; card T13, OP-15; card T12, deliverable 31 and OP-31; SCR-059

*Read*: in the source of `rustix` 1.1.7 and `memsec` 0.7.0, or in the Linux and systemd manual pages (man7.org, 2026-12-29). *Recalled*: memory. *Worked out*: a sum or a conclusion. *Judgment*: opinion. Nothing was run.

**Version, ruled by the CTO on 2026-12-29: the workspace uses `rustix` 1.1.6, not 1.1.7.** Wherever this text names 1.1.7, that is the version that was read; the cards take 1.1.6. `mlockall`, `setrlimit`, `getrlimit`, `set_dumpable_behavior` and `dumpable_behavior` are safe functions there too (*read*, 2026-12-29).

## Summary

B10.1 asks for `mlock` through `memsec`. That function is an `unsafe fn`, and `CLAUDE.md` says never `unsafe`. So the line cannot be built. This request replaces it: the process locks all its memory with one safe call at the start, allows no core file, and does not start if the system refuses. **It blocks only T13b2.** T12c5 needs the same later (OP-31), and T24 needs steps 1, 2 and 4 for `edge-out`, which holds whole messages.

## What the texts say

| Text | Where |
|---|---|
| "`mlock` (memsec) in `edge-keyd` and `edge-smtpd`." | B10.1, `spec/SPEC.md:1059` |
| "Plaintext message bytes MUST never reach any filesystem or swap on the edge"; means: "swap off; `RLIMIT_CORE=0`; `PR_SET_DUMPABLE=0`" | INV-1, `:194` |
| "Never: `unsafe`" | `CLAUDE.md`; every first-party crate has `#![forbid(unsafe_code)]` |

## Decision 1: how

| Option | Result |
|---|---|
| **(a) `mlockall` for the whole process, through `rustix` (chosen)** | `pub fn mlockall(flags) -> io::Result<()>` is safe (*read*: `src/mm/mmap.rs:408`). It covers every copy, also those inside `rustls` and AWS-LC |
| (b) `mlock` of single buffers, with `memsec` or `rustix` | Both are `unsafe fn`. Copies that a library makes stay unlocked |
| (c) Nothing in the process; the host has no swap | The process cannot tell whether that is so |

*Judgment*, high confidence. What would change it: a locked size that a small edge cannot give.

## Decision 2: the calls

Four steps, on Linux, as the first thing in `main`: before the configuration, a key or a socket, and before a second thread starts.

| # | Call (`rustix` 1.1.7, features `mm` and `process`; all safe, *read*) | Why |
|---|---|---|
| 1 | `process::setrlimit(Resource::Core, …)`, soft and hard limit 0 | No core file. "`RLIMIT_CORE` will be ignored if the system is configured to pipe core dumps to a program" (core(5)), so step 2 is needed as well |
| 2 | `process::set_dumpable_behavior(DumpableBehavior::NotDumpable)` | No core at all; and a process without privileges cannot attach with `ptrace` |
| 3 | `mm::mlockall(CURRENT \| FUTURE \| ONFAULT)` | Pages stay in RAM. `ONFAULT` (Linux 4.4) locks a page when it is first used, so untouched stacks cost no RAM. Nothing secret exists before this call |
| 4 | `process::getrlimit` and `process::dumpable_behavior` | The values are read back: the core limit is `Some(0)` twice, and the process is not dumpable. `main` also reads `Resource::Memlock`. A soft limit below the figure of T13b2 is a refusal like the others, with the line of step 3. No limit (`None`) passes |

- A change of the effective or filesystem UID or GID resets the dumpable state (PR_SET_DUMPABLE(2const)). The service manager starts each process under its own UID, so there is none here. A process that does change them repeats steps 2 and 4 afterwards. `edge-smtpd` repeats steps 2 and 4 after it has given up `NET_BIND`.
- A lock is not inherited by a child and ends at `execve` (mlock(2)). These processes start no child.
- `munlockall` and a second `mlockall` are never called.

## Decision 3: if the system refuses

**The process does not start.** Any error in steps 1 to 3, or a wrong value in step 4: one constant log line that names the step, a failure code, no key read and no socket opened. By SCR-059 the daemon binds its own sockets, and it does so after these steps; so none exists while it refuses, and a caller is refused at once. No setting and no switch turns this off. On a system that is not Linux `main` refuses in the same way: `rustix` has no `mlockall` on macOS (`mmap.rs:406`). Unit tests do not run `main`, so developers on macOS keep them.

**The limit on locked memory is the usual cause.** An unprivileged process may lock up to `RLIMIT_MEMLOCK`. If the limit is too small later, "a later system call (e.g., mmap(2), sbrk(2), malloc(3)), may fail" (mlock(2)), and Rust then ends the process. That is a stop and not a leak, but an attacker who can make the process grow could cause it. So the service unit or container must set a limit that covers the largest address space of the process, not only the RAM that it uses (*recalled*: the kernel counts whole mappings). The process gets no `CAP_IPC_LOCK`.

**The way out.** The line for step 3 is constant too and says what to do, the same for `ENOMEM` and for `EPERM` (the limit is 0): the limit on locked memory (`RLIMIT_MEMLOCK`) is too low; raise it in the unit (`LimitMEMLOCK=`) or in the container's settings (`memlock`, *recalled*). systemd's default is 8M (systemd-system.conf(5)), which a binary of up to 25 MB (B1.3) can pass by itself. So our unit and compose files must set the limit, and without them the daemon may not start on a default host. A container without root rights cannot go above its host's hard limit (*recalled*): there the operator raises it on the host. The container's memory limit is another figure: it must be above `VmHWM`, or the kernel ends the process (*recalled*). T44 carries both figures and `doctor` checks the first.

**The figure** holds only if the number of threads does not depend on the host or on the load. `main` uses `tokio`'s current-thread runtime. If a card brings worker threads or blocking calls, `main` sets their largest numbers and the size of their stacks as constants: by default there is one worker for each CPU and up to 512 blocking threads of 2 MiB each. T13b2 measures `VmPeak` and `VmLck` at full load, on x86-64 and aarch64, and proposes the figure. This request gives none. `edge-smtpd` has a figure of its own, by T12c5.

**Why step 4 reads the limit.** `mlockall` tests only what is mapped at that moment. A limit that is a little too low would pass the start and end the daemon later, under load, at a moment that a caller can choose.

## What this does not protect

- **Suspend and hibernation** write RAM to disk "regardless of memory locks" (mlock(2)). A snapshot of the virtual machine by its host does too (*judgment*).
- **"Swap off" in INV-1 stays.** This is a second wall. `doctor` or `init` must still check the host (T44).
- Root on the edge reads the memory all the same (B2.5: "A live edge compromise").
- Freed memory is not wiped; it only stays in RAM.

## The crate

`rustix` 1.1.7, licence "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT": MIT and Apache-2.0 need nothing new (*to be confirmed by `cargo deny`*). The spec already names it for the spool, for `edge-gate` and in Appendix B, "Sandboxing". **It is in no lock file yet,** on `main` or on T13a's branch. As a dependency for Linux only it brings `linux-raw-sys` 0.12 (same licence). The lock file also lists what other systems would need: `errno` ("MIT OR Apache-2.0") and `windows-sys`, of which one version may be added (*worked out from the manifests; no cargo command was run*). G3 with `cargo vet` is the CTO's, in the pull request of T13b2.

```
# Card T13b2: locked memory, no core file (SCR-058).
allow edge-keyd rustix
```

T12c5 adds its own line for `edge-smtpd`. Each binary has the function itself, about 20 lines (*judgment*), and not in `sandbox.rs`, which is T28's.

## Proposed text

**B10.1.** *Now:* "`mlock` (memsec) in `edge-keyd` and `edge-smtpd`." *Becomes:*

> - `edge-keyd` and `edge-smtpd` lock their whole memory and leave no core file. Before they read the configuration, a key or a byte from outside, they set `RLIMIT_CORE` to 0 (soft and hard), make the process not dumpable, and call `mlockall` for present and future pages, locked at first use. They use `rustix`, without `unsafe`. They also refuse a limit on locked memory that is below what they need at full load. If a step is refused or reads back wrong, the process ends with a failure code and opens no socket.

**Appendix B, "Secrets".** *Now:* "zeroize, secrecy, memsec". *Becomes:* "zeroize, secrecy". `rustix` stands under "Sandboxing" already.

## The tests that T13b2 must carry

All on Linux, in `gates` or the `musl` job, against the started binary. The test process itself never calls the function, because the lock would hold for every other test in it.

1. `inv_1_`: of the running daemon, `/proc/<pid>/limits` has a core limit of 0 and 0; `/proc/<pid>/status` has a `VmLck` above 0; under load `VmLck` grows by as much as `VmSize`, which shows `FUTURE`. `/proc/<pid>/status` belongs to root and not to the daemon's user, with the daemon under a user that is not root (proc_pid(5)): that proves step 2 where the runner writes no cores. If the job can only run it as root, the pull request says so.
2. `inv_1_`: the daemon started from a shell with `ulimit -c unlimited` and killed with `SIGABRT` reports no core (`ExitStatusExt::core_dumped`). The same shell and signal with another program shows whether the runner writes cores at all; if it does not, the pull request says so.
3. Started with `ulimit -l 64`, without privileges: the constant line, a failure code, no socket, and the key file not opened. A second run with a limit under which `mlockall` passes but which is below the figure: the same.
4. A pure function over the results of the four steps: each one refused alone, and each value read back wrong, a limit one byte below the figure among them, gives "do not start" and names the step.
5. A full load inside the limit that the card proposes, on x86-64 and aarch64, with `VmPeak`, `VmLck` and `VmHWM` in the handoff.

## What this does not decide

The figures. The service unit and the container's settings (T44). The profile of seccomp and Landlock (T28), which must allow these calls before it is in force. `edge-out`: INV-1 asks it for no core file and no dump too, but B10.1 does not ask it for locked memory (T24).

## Ruled by the CTO on 2026-12-29

| # | Ruling |
|---|---|
| Q1 | `mlockall` through `rustix`, in place of `memsec` |
| Q2 | Refuse to start, without a switch: a switch would be used on the host that needs the lock most |
| Q3 | `ONFAULT`, so memory is locked at first use. Without it every thread's whole stack takes RAM |
| Q4 | The text covers `edge-smtpd` too, though only T13b2 waits: it is one line of B10.1, and OP-31 wants the same answer |

## Owed on Linux

Nothing was compiled or run, on Linux or in a container.

- **With T13b2:** the five tests above, on x86-64 and aarch64, and the figure of the lock limit.
- **Before real mail** (*judgment*): one real start under systemd and one under Compose with the limits of T44, together with those that SCR-059 owes.
- ***Recalled* and to be seen there:** the kernel counts whole mappings against the limit; it ends a process above a container's memory limit; a container without root rights cannot raise its host's hard limit; the name of the Compose setting; giving up a capability does not reset the dumpable state (nothing hangs on this one, since `edge-smtpd` repeats steps 2 and 4); `/proc/<pid>/status` is readable by all.

Also not checked: the age and owner of `rustix`, `cargo deny` and `cargo vet` (G3).

## Row for `docs/company/decisions.md`

> | 2026-12-29 | SCR-058 accepted: `edge-keyd` and `edge-smtpd` lock their whole memory with `mlockall` through `rustix`, set the core limit to 0 and are not dumpable, before they read anything. If the system refuses one of these, or its limit on locked memory is below the measured need, the process does not start. | CTO, under the CEO's delegation | B10.1 named `memsec`, whose `mlock` is `unsafe`, and `unsafe` is forbidden. One call also covers the copies inside the TLS library. Known: systemd's default of 8M is probably too small, so our unit and compose files must set the limit; suspend, a snapshot by the host and root are not covered; swap stays off by INV-1. | An exception for `unsafe`; trusting the host alone. | Nothing ran on Linux. `rustix` passes G3 with card T13b2. |
