# SCR-102: Corrections of SCR-075: opening files, UDP ports, `/data/auth`, the health socket, calls no test can make

- Status: **proposed**, 2026-12-30. It changes nothing until the CTO accepts it, after a Fable 5.2 check. For building with disposable test keys only. Not reviewed by a human. No card is released by it. `spec/SPEC.md` and `scr/075-sandbox.md` are not edited here
- Date: 2026-12-30
- Author: drafter for the CTO (Opus 5.6)
- Spec sections changed: B3.1, the paragraph under the table and the row of `vault-core`, both as SCR-075 words them (not yet in the file)
- Accepted request changed: SCR-075, decision 4 (one row, one row more), decision 6 (one sentence), decision 7 (one row more, what the operator is told), "Order of refusals", tests 1 and 2, "Text the spec gains". Where SCR-099 has already changed the same line, this text builds on SCR-099's words
- Protected parts touched: none found (B3.1 is not in B0.9). INV-1 is served: its words stay, and one way of holding it is changed. INV-11 is not changed
- Human review needed: none beyond the CTO
- Sources: `spec/SPEC.md` B1.2 (INV-1), B3.1, B4, B5.5, B11.4; SCR-033, SCR-058, SCR-059, SCR-062, SCR-064, SCR-072, SCR-074, SCR-075, SCR-099 (accepted); `plan/tasks/T28.md` (C-1, C-3 to C-5, E-1, E-2, F-1), `plan/tasks/T20.md` (T20d1, OP-22); the reviews and the CTO's note on pull request 197; the code on `main` at `f8ba17f0`, above all `crates/edge-spool/src/sandbox/linux.rs`; the sources of `landlock` 0.4.8 (`src/compat.rs`, `src/net.rs`), `libc` 0.2.192 and the standard library of Rust 1.100.1, read in part. Accepted but not on `main`: SCR-078 (pull request 125)

*Read* is in a file. *Worked out* is a step of logic. *Recalled* has no source here and was not run. *Judgment* is an opinion. **Nothing ran on Linux.**

## Summary

Writing the cards of T28 showed five places where SCR-075 cannot be built as it stands, or says less than it should. `edge-smtpd` could not open a file on x86-64. No row says that UDP is not limited by port. `/data` without `/data/auth` is not a rule that Landlock has. The health socket has no place in the view. And one test asks for calls that our code cannot make. This request corrects the five and states what each costs.

## What is wrong

| Text of SCR-075 | Problem |
|---|---|
| Line 52: `openat2`, `open`, `creat` … "refused" for `edge-smtpd` | musl opens files with `open` on x86-64 (*read*: the merged list of `edge-spool` has `SYS_open` for that processor, and `SYS_openat` there for glibc only). The program that ships could not read the Directory |
| Lines 57 to 65: a row for TCP ports, none for UDP | `edge-smtpd` and `edge-out` ask the DNS (B3.1), so both need UDP sockets. The table does not say that nothing in the process limits where these send |
| Line 47: "read-write `/data` without `/data/auth`" | A Landlock rule holds for a directory and all below it, and no rule takes a part out (*recalled*; the crate calls its rule one "for a file hierarchy", *read*). `system.db`, its `-wal` and `-shm` and the reserve lie in `/data` itself and are made anew, so they need a rule on `/data`, and that one covers `/data/auth` |
| Line 47: no health socket | `vault-core` makes one (T20, OP-22), and a view without its directory refuses it |
| Line 80: `edge-smtpd` "cannot make a file by any of" nine ways, as a test | Six of the nine calls cannot be made by a test without `unsafe`, which B4 forbids, or without a new dependency (decision 5) |

## Decisions (proposed; the CTO's working direction of 2026-12-30)

1. **`edge-smtpd` may call `open` as it may call `openat`: for reading only, and never so that a file is made.** On both calls the access mode is `O_RDONLY`, and neither `O_CREAT` nor the own bit of `O_TMPFILE` is set, whatever the mode argument says. `openat2` stays refused, because its flags lie in memory, which a filter cannot read (*recalled*).
   - *Why:* the flags of `open` are in a register, like those of `openat` (argument 1 and argument 2, counted from 0), so the same condition holds for both. Reading only is a second wall beside Landlock, which gives this process no right to write.
   - *Alternative:* keep `open` refused and make the program open with `openat`. That means another C library or our own opening code, for no gain: the two calls do the same. Not taken.
   - *Cost in security:* none found for INV-1, because no file can be made by either call. There is one call more on the list of the process that reads hostile input. What it can open is what `openat` could open already: what the view allows. *If a library opens something for writing,* the process ends; the trace of T28c has to show that none does.
2. **Only Landlock limits a port, and only from the version that has the right.** The filter cannot read the port in `connect`, `sendto` or `bind`: it lies in memory behind a pointer. Decision 7 gains a row for UDP: ABI 10, Linux 7.2 (*read* in the source of `landlock` 0.4.8, not run; the check on pull request 197 could not confirm it).
   - **The cost, plainly: below ABI 4 for TCP and below ABI 10 for UDP, an `edge-smtpd` that is taken over can send to any address and any port. It is the one process that holds mail in the clear. The host's firewall is then the only wall.** No kernel of our CI is known to have ABI 10, so for UDP the firewall is the wall today and not a reserve.
   - **From those versions on, a port is limited and an address is not.** A rule names a port only (*read*: `NetPort` takes a port and rights). So a process that may send to the port of the DNS may send there at every address. Holding it to the local resolver needs the firewall on every kernel. And whoever may ask the resolver can put data into the names that he asks for (*worked out*): no wall here stops that.
   - *What `doctor` reports:* for each program of its host that has an IP socket, whether its ports are limited for TCP and for UDP on this kernel, as a WARN where they are not, and that the firewall is then what holds. It does not say that the firewall is right unless it has looked. The wording is its card's. How it learns the ABI is open (SCR-099, O4).
   - *Alternative:* require ABI 10 of `edge-smtpd`. It would refuse almost every host of today (*judgment*). *Alternative:* a process of its own that asks the DNS, so that `edge-smtpd` needs no IP socket but that of port 25. It would be the stronger wall; it needs a new process, a new socket and new frames, and changes B3.1. Not taken here.
   - *Not changed:* T28's ruling C-4 on the right to bind UDP. The crate says that the kernel binds an unbound socket by itself when it first sends, and that this needs the right too if it is handled (*read*, `src/net.rs`). That is what C-4 measures.
3. **`vault-core` gets a rule on `/data`, for test installs only. What keeps it out of `/data/auth` is owner and mode alone:** `vault-auth`, 0700 (SCR-064).
   - **The rule on `/data` is for files.** It gives no right to make, rename or remove a directory in `/data` itself. That right is given below `/data/accounts` (T28e1) and below `/data/snapshots` (T28e2) only. *Why:* `vault-core` writes in `/data` itself (the reserve, `-wal`, `-shm`), so its user may change what lies there (*worked out*). With that right in the view it could rename the folder `auth` and put another in its place, whatever the mode of the folder is (*recalled*).
   - **A check at each start,** at step 4 of SCR-074 and before `confine`. `vault-core` tries to list `/data/auth` and to open `/data/auth/auth.db` for reading. For each of the two, only two answers let the start go on: "permission denied" (`EACCES`), and "not there" (`ENOENT`). If one of them succeeds, or gives any other error, `EPERM` included, `vault-core` reads nothing, and refuses to start with one constant line and a failure code. The number of the error is compared, because `std` puts `EACCES` and `EPERM` under one kind.
     Both are tried, because a folder of mode 0711 cannot be listed and still lets a file in it be opened.
   - **The log says it.** Among the first lines: Landlock does not keep `vault-core` out of `/data/auth`; owner and mode do. No ABI logs "enforces the whole view" for this process.
   - **The cost in security, plainly: one of two walls around the login records is gone.** After a takeover of `vault-core` only owner and mode stand before `auth.db`. The check sees a wrong owner after a restore, or one UID for both processes. It sees it at one moment: a mode that is changed later, or a folder that is put there later, is not seen until the next start. It asks about reading, and not about writing (O2).
   - *Alternatives:* a rule for each file of `/data`: it does not work, because a rule holds for a file that is there, and `-wal`, `-shm` and `reserve.new` are made anew (*worked out*). Moving a folder now: it is the right end, and it changes paths that several accepted texts name; it would hold up T28e1.
   - **Owed before the first real mail, and not decided here: `/data/auth` moves out of `/data`, or `system.db` gets a folder of its own.** This decision does not outlive the test installs. What each would change:

   | | `/data/auth` moves out of `/data` | `system.db` and the reserve get a folder of their own |
   |---|---|---|
   | Spec | B3.1, the row of `vault-auth`; B5.5, the layout | B3.1, the row of `vault-core`; B5.5, the layout |
   | Contract file | the first line of `spec/auth.sql` names the path, so `contracts.lock` too (B11.4) | none found: `spec/system.sql` was searched and names no path |
   | Requests | SCR-062, SCR-064, SCR-075; SCR-078 (not on `main`): the lock, the marks and the backup | SCR-072, change 6 (the paths in a copy); SCR-075; SCR-099 (the reserve's rename); SCR-078 (not on `main`) |
   | Cards and code | T22, T28d, T28e1, T44 and `crates/inkfoldmail/src/vault_files.rs`; the volumes of T45 | T20 (the reserve, the marks, the lock), T28e1, T32, T44 and the same file |
   | What the view becomes | the rule on `/data` stays and covers nothing of `vault-auth` | no rule on `/data`; one for each folder |

4. **The health socket lies in `/run/inkfoldmail/vault-health`, and the view has a row for it.** `vault-core` gets there what every process has on the directory of its own socket: list it, remove a file, make a socket (`SOCKET` in the merged code of `edge-spool`). The directory has to exist before the start, or the start is refused. Its owner, mode and group are those of T20, OP-22, and the group's number is T44's or T45's.
   - *Alternative:* the socket directly in `/run/inkfoldmail`. A rule there would cover the directories of every other pair on the vault. *Alternative:* a TCP port on loopback: an IP socket in a process that has none in T28e1, open to every program of the host.
   - *Cost in security:* small. One directory more in which `vault-core` can make a socket and remove files. Who may connect is held by the mode of the directory, and there is no check of the caller's UID (*ruled* in T20: the answer holds nothing).
5. **Calls that no test can make without `unsafe` are held by the test over the list.** That test names them by their numbers, written out for each processor, and not by the constants of the table that it checks.
   - *Which:* `openat2`, `memfd_create`, `mknodat`, and with them `io_uring_setup`, `creat` and `mknod` (T28, C-3, ruled for these three). The standard library has no `openat2`, `memfd_create` or `mknod` in its source (*read*, by search in Rust 1.100.1). Safe functions for the first three are in `rustix` behind its feature `fs`, which `edge-smtpd` does not have, and the CTO ruled that T28c adds none.
   - **`mkfifo`, which would make a name through `mknodat` on aarch64 and `mknod` on x86-64 (*recalled*), is not stable in the pinned toolchain.** `rust-toolchain.toml` pins 1.100.1, and its `std::os::unix::fs::mkfifo` carries `#[unstable(feature = "unix_mkfifo", issue = "139324")]` (*read*). So `mknodat` is held by the list too. If a later pinned version has it as stable, the test tries it.
   - *Alternative:* `rustix` as a dependency of the tests. It would try three calls live, for one dependency more in the package where INV-1 rests. *Alternative:* `unsafe` in a test: B4 forbids it in every first-party crate.
   - *Cost in security:* these six refusals are not seen to happen. What is seen is that a call that is not on the list ends the process, by the calls that can be tried; whether these six are on the list is read. An error in the numbers would hide a gap, so they are written once more here:

   | Call | x86-64 | aarch64 |
   |---|---|---|
   | `openat2` | 437 | 437 |
   | `memfd_create` | 319 | 279 |
   | `mknodat` | 259 | 33 |
   | `io_uring_setup` | 425 | 425 |
   | `creat` | 85 | none |
   | `mknod` | 133 | none |

   *Read* in `libc` 0.2.192, the version of `Cargo.lock`, for musl; not compared with a kernel. The card looks them up again.

## Changes

### Change 1: SCR-075, decision 4, the row of `vault-core` (line 47)
- **Now:** "| `vault-core` | read-write `/data` without `/data/auth`; connect to `auth-core`; public certificate roots only when a card needs them |"
- **Proposed:** "| `vault-core` | read-write `/data`, files only; directories are made, renamed and removed below `/data/accounts` and `/data/snapshots` only; connect to `auth-core`; public certificate roots only when a card needs them. **The rule on `/data` covers `/data/auth`: only its owner and mode keep `vault-core` out (SCR-102, decision 3). For test installs only** |
  | `vault-core`, the health socket | its socket in `/run/inkfoldmail/vault-health` |"
- **Why:** decisions 3 and 4.
- **Invariants and tests:** none changes; tests 3 to 5 below.

### Change 2: SCR-075, decision 6 (line 52)
- **Now:** "`openat` only without `O_CREAT` and `O_TMPFILE`; `openat2`, `open`, `creat`, `mknod`, `mknodat`, `io_uring_setup`, `memfd_create`, `execve`, `execveat`, `ptrace` refused;"
- **Proposed:** "`open` and `openat` only for reading, and without `O_CREAT` and the own bit of `O_TMPFILE`; `openat2`, `creat`, `mknod`, `mknodat`, `io_uring_setup`, `memfd_create`, `execve`, `execveat`, `ptrace` refused;"
- **Why:** decision 1. The rest of the paragraph stays.
- **Invariants and tests:** INV-1; test 1 below.

### Change 3: SCR-075, decision 7, the table: the row for TCP (line 62), and a new row under it
- **Now:** "| TCP `bind` and `connect` by port | ABI 4, 6.7 | **the Network column of B3.1 is not enforced by port.** The filter still refuses any TCP socket to a process that needs none; the host's firewall is the wall for the others |"
- **Proposed:** the same row, and under it: "| UDP `bind`, `connect` and sending by port | ABI 10, 7.2 | **as for TCP.** The filter still refuses any UDP socket to a process that needs none. `edge-smtpd` and `edge-out`, which ask the DNS, can send to any address and port, and the host's firewall is the only wall. `edge-smtpd` holds mail in the clear. **On every kernel a rule limits the port and not the address** |"
- **Why:** decision 2.
- **Invariants and tests:** none changes; test 2 below.

### Change 4: SCR-075, decision 7, what the operator is told (line 68)
- **Now:** "**The operator is told:** the first log lines of each start (step 5 of SCR-074) say which ABI holds and which of the rows above are not enforced,"
- **Proposed:** "**The operator is told:** the first log lines of each start (step 5 of SCR-074) say which ABI holds and which of the rows above are not enforced, the row for UDP only in a process whose list allows a UDP socket; those of `vault-core` say that Landlock does not keep it out of `/data/auth` and that owner and mode do;"
- **Why:** decisions 2 and 3. What follows in the line, with SCR-099's change 4, stays.
- **Invariants and tests:** tests 2 and 4 below.

### Change 5: SCR-075, "Order of refusals" (line 73)
- **Now:** "At step 4: no Landlock;"
- **Proposed:** "At step 4: in `vault-core`, `/data/auth` can be listed, or `auth.db` in it can be opened for reading, or one of the two gives another error than `EACCES` or `ENOENT`; no Landlock;"
- **Why:** decision 3. What follows, with SCR-099's change 5, stays. **The sentence "no key and no socket was opened" stays true;** if `auth.db` could be opened, it was opened and closed, and nothing was read from it.
- **Invariants and tests:** test 4 below.

### Change 6: SCR-075, test 1 (line 79)
- **Now:** "below ABI 4 a TCP `connect` to another port is not refused by Landlock;"
- **Proposed:** "below ABI 4 a TCP `connect` to another port is not refused by Landlock; below ABI 10 a UDP datagram to another port is not;"
- **Why:** decision 2.
- **Invariants and tests:** this is the test.

### Change 7: SCR-075, test 2 (line 80)
- **Now:** "`inv_1_`: `edge-smtpd` cannot make a file by any of `openat`, `openat2`, `mknodat`, `memfd_create`, `O_TMPFILE`, a ring of `io_uring_setup`, and on x86-64 also `open`, `creat` and `mknod`."
- **Proposed:** "`inv_1_`: `edge-smtpd` cannot make a file. **Tried:** a new file and `O_TMPFILE`, by the call that `std` opens with on that processor (`open` on x86-64, `openat` on aarch64, with musl), and an opening for writing. **Held by the test over the list:** `openat2`, `mknodat`, `memfd_create` and `io_uring_setup`, on x86-64 also `creat` and `mknod`, and the conditions of `open` and `openat`. It names each by its number, written out for each processor, and not by the constants of the list."
- **Why:** decision 5.
- **Invariants and tests:** INV-1.

### Change 8: SCR-075, "Text the spec gains", the paragraph under the table of B3.1 (line 89)
- **Now:** "The limits on truncation are enforced from Linux 6.2, on TCP ports from 6.7, on Unix sockets by path from 7.1."
- **Proposed:** "The limits on truncation are enforced from Linux 6.2, on TCP ports from 6.7, on Unix sockets by path from 7.1, on UDP ports from 7.2. No version limits an address."
- **Now** (as SCR-099, change 6, has it): "On a kernel between the required one and those, file owners and modes, the UID check of each socket and the filter hold, and each process logs at its start which version it found."
- **Proposed:** "On a kernel between the required one and those, file owners and modes, the UID check of each socket and the filter hold, but none of them limits a port or an address: for a process that has an IP socket, only the host's firewall does. Each process logs at its start which version it found."
- **Why:** decision 2.
- **Invariants and tests:** none.

## Tests a build card must carry

Beside those of SCR-075 and SCR-099:

1. **`edge-smtpd`, opening (T28c).** Confined: a file of the view is read; an opening for writing, a new file and `O_TMPFILE` end the child by the filter. Without `confine()` each succeeds, in a place where it may. The test over the list has the conditions of `open` and `openat` and the six numbers of decision 5. *By hand:* put `memfd_create` on the list, and take the condition off `open`. Each must fail a test.
2. **`edge-smtpd`, ports (T28c).** The test asks for the ABI. From ABI 4 on, TCP to another port is refused, from ABI 10 on a UDP datagram too; below them it prints that nothing in the process refuses it. The log line is compared.
3. **`vault-core`, `/data/auth` (T28e1),** under the real UIDs of both processes: it can neither list it nor open `auth.db`, and the test prints which wall held. Confined, it can neither make a directory in `/data` nor rename the folder `auth`.
4. **The check at the start (T28e1).** It starts with a folder of `vault-auth` and mode 0700, and with none. It refuses with the constant line if it can list the folder; if the folder has mode 0711 and `auth.db` can be read; and if `auth` is a file. That other errors are refused, `EPERM` among them, is shown by a function that takes the number of the error as an argument. The log line is compared.
5. **The health socket (T28e1).** Confined, it is made after a kill that left a dead one. A missing directory: no start.

## Which cards wait for this request

| Card | Waits? |
|---|---|
| **T28c** (`edge-smtpd`) | **yes:** decisions 1, 2 and 5. Also for T28a2 and T12c5a |
| **T28e1** (`vault-core`: the data and the health socket) | **yes:** decisions 3 and 4. Also for T28a2 and T20d1a |
| T28e2, T28e3 (`vault-core`: outlines) | only through T28e1 |
| T28a2, T28b, T28d, T28f | no. No sentence that they build is changed here. T28f's process has TCP only, and its row stays |
| `edge-out` | no card yet. Its card takes the row for UDP |

## What this does not change

The crates (SCR-075, decision 1), rule 2 of B4, "everything else ends the process" (SCR-075, decision 5), the floors of SCR-099 and its cross-directory right on `/data/accounts` only, the other rows of the two tables, and the order of SCR-074. INV-1's words "seccomp denies `memfd_create` and `O_CREAT`" stay true. No byte, frame or schema.

**Owed elsewhere and not decided here** (T20, "Sentences owed to requests"): SCR-074 on when the health socket opens; SCR-059 or SCR-074 on the missing check of the peer; SCR-075 on the sandbox that a test build of `vault-core` lacks until T28e1 (OP-25) and on the call for the clock's offset (OP-26).

## Effects elsewhere

- **When this file is on `main`,** still as proposed: two places say that it does not exist, the rows of T28c and T28e1 in `docs/plan.md` ("not written") and `plan/tasks/T28.md` ("has no number yet"). They are the CTO's files and not changed here.
- **SCR-078** (accepted, not on `main`) repeats "`/data` without `/data/auth`" for B3.1 (found by search on its branch). It needs the correction of change 1.
- **At acceptance,** not in this pull request: a pointer in the status line of `scr/075-sandbox.md`; the row in `docs/company/decisions.md`; in `plan/tasks/T28.md` the paragraph "The request that corrects SCR-075", C-1, C-3, C-5, E-1 and E-2, T28c's deliverables 2 and 3 and test 2, and T28e1's deliverable 5 and tests 3 and 4, which gain the opening of `auth.db`.
- **T44** (`doctor`): the report of decision 2. Its check of the mode of `/data/auth` gains weight, since that mode is the only wall.
- **T45:** the directory `/run/inkfoldmail/vault-health`, and the firewall (O4).
- **`edge-spool` is not touched:** it has no UDP socket, so its log line "enforces the whole view" from ABI 9 on stays right.
- **Approval to carry real mail** (the CEO's): the move owed under decision 3 is one condition more on that list.

## Open

| # | Point | Recommendation |
|---|---|---|
| **O1** | **`O_TRUNC` with reading only.** Linux cuts a file to nothing if it is opened with `O_RDONLY` and `O_TRUNC` and its mode lets the user write (*recalled*). Landlock limits that from ABI 3 on only. Line 61 of SCR-075 argues for `edge-smtpd` with `truncate` and `ftruncate` and does not speak of this way. No file is made by it, so INV-1 holds; what could be lost is a file that this UID may write | **Refuse `O_TRUNC` on both calls too,** in the same condition: one bit more in the mask. No reader needs it. Write the mask as a number: in `libc`, `O_ACCMODE` for musl is `0o10000003` and so contains `O_PATH` too (*read*), and for glibc it is 3 (*read*) |
| **O2** | **The check of decision 3 asks about reading only.** A folder with mode 0733 passes it, and `vault-core` could then remove `auth.db` and put another there (*worked out*) | **Look at the folder itself too, by `lstat`:** if it is there, it is a directory, its owner is not `vault-core`'s own UID, and its mode, all twelve bits, is 0700; else refuse. One safe call, as SCR-059, S2, has it. High confidence |
| **O3** | **Which of the two moves comes before real mail** (decision 3) | **`/data/auth` out of `/data`.** Then nothing of `vault-auth` lies below a rule of `vault-core`, whatever is added to `/data` later, and the vault can mount it for one process only. It touches a contract file, so it is cheaper before there are installs. Medium confidence: SCR-078 was read by search only |
| **O4** | **No card on `main` has the firewall rule for what the edge sends.** T28 (C-5, F-1) gives it to T45, whose cards on `main` do not name a firewall; SCR-055 and T15 name T44e; the text of T45 in pull request 125 has rules for what comes in only | **One card owns it, T45,** with: the UID of `edge-smtpd` reaches the address and port of `edge.resolver` (SCR-033) and nothing else; T28f's rule for the gate beside it. **Before real mail it is a condition,** because on the kernels of today it is the only wall |
| **O5** | **Is an unlimited port a WARN or a FAIL in `doctor` before real mail?** | WARN, as SCR-075 has it, while test installs run. Once `doctor` can look at the firewall rule of O4: FAIL if neither the kernel nor the rule limits `edge-smtpd`. For T44 |

## Not checked

- Nothing ran on Linux: no refused opening, no port, no listing of `/data/auth`, no version of a kernel.
- *Recalled, not run:* that a rule cannot leave out a part of a tree; that the filter cannot read what a pointer names; what `O_TRUNC` does with `O_RDONLY`; that renaming a folder needs the right to write in its parent and not in itself; that Landlock asks for its own directory rights then.
- The versions of Landlock and of Linux: 4 and 6.7, 10 and 7.2 are read in the source of `landlock` 0.4.8 and not in the kernel's own text. That no kernel of CI has ABI 10 is a judgment.
- How the resolver of `edge-smtpd` opens its UDP sockets (T28, C-4).
- What a move under decision 3 changes was found by searching `main` for the paths. SCR-078 was searched on its branch and not read whole. The list may be short.
- Whether a C library or a crate in `edge-smtpd` opens anything for writing: T28c's trace shows it.
