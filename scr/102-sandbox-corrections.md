# SCR-102: Corrections of SCR-075: opening files, UDP ports, `/data/auth`, the health socket, calls no test can make

- Status: **accepted by the CTO under the CEO's delegation**, 2026-12-30, after an independent Fable 5.2 check of head `e60beb5` ("accept after changes", its nine changes worked in with the CTO's rulings) and its delta check of head `07012b5` ("accept"), both on pull request 201, and the CTO's read of the whole text at `07012b5`. For building with disposable test keys only. Not reviewed by a human. No card is released by it. `spec/SPEC.md` and `scr/075-sandbox.md` are not edited here. **Changed by [SCR-104](104-the-login-records-leave-data.md), 2026-12-30:** decision 3 and what follows from it (changes 1, 4, 5 and 9, tests 3, 4 and 6), and O3 is answered
- Date: 2026-12-30
- Author: drafter for the CTO (Opus 5.6)
- Spec sections changed: B3.1, the paragraph under the table and the row of `vault-core`, both as SCR-075 words them, and one half-sentence on the feature `test-install` in B4, as SCR-074 words it (none is in the file yet)
- Accepted requests changed: SCR-074, the text on B4's features (one addition); SCR-075, decision 4 (one row, one row more), decision 6 (one sentence), decision 7 (one row more, what the operator is told), "Order of refusals", tests 1 and 2, "Text the spec gains". Where SCR-099 has already changed the same line, this text builds on SCR-099's words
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

1. **`edge-smtpd` may call `open` as it may call `openat`: for reading only, and never so that a file is made.** On both calls the access mode is `O_RDONLY`, and none of `O_CREAT`, `O_TRUNC` and the own bit of `O_TMPFILE` is set, whatever the mode argument says. **It is one masked comparison, the same on both processors: the flags under the mask `0o20001103` are 0.** The mask is the access mode 3, `O_CREAT` `0o100`, `O_TRUNC` `0o1000` and the own bit of `O_TMPFILE` `0o20000000` (*read* in `libc` 0.2.192, for musl on both). It is written as a number: `O_ACCMODE` of musl is `0o10000003` there and so contains `O_PATH` too, and `O_TMPFILE` contains `O_DIRECTORY`. `openat2` stays refused, because its flags lie in memory, which a filter cannot read (*recalled*).
   - *Why:* the flags of `open` are in a register, like those of `openat` (argument 1 and argument 2, counted from 0), so the same condition holds for both. Reading only is a second wall beside Landlock, which gives this process no right to write.
   - *Why `O_TRUNC`:* Linux cuts a file to nothing if it is opened with `O_RDONLY` and `O_TRUNC` and its mode lets the user write, and Landlock limits that from ABI 3 on only (*recalled*; to be measured, see below). Line 61 of SCR-075 speaks of `truncate` and `ftruncate` and not of this way. No reader needs the flag.
   - *Alternative:* keep `open` refused and make the program open with `openat`. That means another C library or our own opening code, for no gain: the two calls do the same. Not taken.
   - *Cost in security:* none found for INV-1, because no file can be made by either call. There is one call more on the list of the process that reads hostile input. What it can open is what `openat` could open already: what the view allows. *If a library opens something for writing,* the process ends; the trace of T28c has to show that none does.
2. **Only Landlock limits a port, and only from the version that has the right.** The filter cannot read the port in `connect`, `sendto` or `bind`: it lies in memory behind a pointer. Decision 7 gains a row for UDP, for every process whose list allows a UDP socket: `edge-smtpd` and `edge-out`, and later `vault-core`, whose push asks the DNS (T28e3). It holds from ABI 10, Linux 7.2 (*read* in the source of `landlock` 0.4.8, not run; the check on pull request 197 could not confirm it).
   - **The cost, plainly: below ABI 4 for TCP and below ABI 10 for UDP, an `edge-smtpd` that is taken over can send to any address and any port. It is the one process that holds mail in the clear. The host's firewall is then the only wall.** No kernel of our CI is known to have ABI 10, so for UDP the firewall is the wall today and not a reserve.
   - **"Any address" includes loopback and the tunnel to the vault.** The firewall has to hold there too, and many sets of rules let loopback pass.
   - **A cost on a kernel that has ABI 10.** The kernel binds an unbound UDP socket by itself when it first sends, and the crate says that a ruleset which handles both UDP rights must allow that bind too: by the right on port 0, or by leaving the right unhandled (*read*, `src/net.rs`). The merged pattern of `edge-spool` handles every network right that the kernel has. **A copy of it without that grant fails every DNS question on Linux 7.2 and later, and no kernel of CI shows it.** Which of the two ways is C-4 of T28, and is not changed here.
   - **The session on port 25 is itself a way out for mail.** Whoever takes the process over came through a connection that answers him, and no wall here stops that. So a limit on ports protects other hosts and services, and not the mail that the process holds.
   - **From those versions on, a port is limited and an address is not.** A rule names a port only (*read*: `NetPort` takes a port and rights). So a process that may send to the port of the DNS may send there at every address. Holding it to the local resolver needs the firewall on every kernel. And whoever may ask the resolver can put data into the names that he asks for (*worked out*): no wall here stops that.
   - *What `doctor` reports:* for each program of its host that has an IP socket, whether its ports are limited for TCP and for UDP on this kernel, as a WARN where they are not, and that the firewall is then what holds. It does not say that the firewall is right unless it has looked. The wording is its card's. How it learns the ABI is open (SCR-099, O4).
   - *Alternative:* require ABI 10 of `edge-smtpd`. It would refuse almost every host of today (*judgment*). *Alternative:* a process of its own that asks the DNS, so that `edge-smtpd` needs no IP socket but that of port 25. It would be the stronger wall; it needs a new process, a new socket and new frames, and changes B3.1. Not taken here. *Alternative:* ask the local resolver over TCP only. Then no process needs a UDP socket, the filter refuses one on every kernel, and the port is limited from ABI 4 on and not from ABI 10. **Not chosen now, because nobody has checked that the resolver crate can be held to TCP** (O7).
3. **`vault-core` gets a rule on `/data`, for test installs only. What keeps it out of `/data/auth` is owner and mode alone:** `vault-auth`, 0700 (SCR-064).
   - **The rule on `/data` is for files.** It gives no right to make, rename or remove a directory in `/data` itself. That right is given below `/data/accounts` (T28e1) and below `/data/snapshots` (T28e2) only, and neither is there a right to link, nor the cross-directory right but on `/data/accounts` (SCR-099). *Why:* `vault-core` writes in `/data` itself (the reserve, `-wal`, `-shm`), so its user may change what lies there (*worked out*). With that right in the view it could rename the folder `auth` and put another in its place, whatever the mode of the folder is (*recalled*).
   - **A check at each start,** at step 4 of SCR-074 and before `confine`, in this order. If a step refuses, `vault-core` has read nothing, and ends with one constant line and a failure code.
     1. **The folder itself, by `lstat`,** so that a link is not followed; in the form of SCR-059, S2. If it is there, it is a directory, its owner is `vault-auth`'s constant UID (SCR-064; 47202 by SCR-074, part 3), and its mode, all twelve bits, is 0700. "Not there" (`ENOENT`) passes. Anything else refuses.
     2. **Two attempts:** list `/data/auth`, and open `/data/auth/auth.db` for reading. For each, only "permission denied" (`EACCES`) and "not there" (`ENOENT`) let the start go on. A success refuses, and so does any other error, `EPERM` included. The number of the error is compared, because `std` puts `EACCES` and `EPERM` under one kind.

     *Why both:* only the first sees a link to a place that answers `EACCES`, a folder in which `vault-core` may write, and a folder of mode 0711 in which `auth.db` is not made yet. Only the second sees a capability, root or an access list. The owner is compared with `vault-auth`'s UID and not with the own one, which `std` does not give (SCR-059).
   - **"For test installs only" is held by the build.** The rule on `/data`, with this check, exists only in a build of `vault-core` with the feature `test-install` (SCR-074, part 2), which a release cannot contain. **Without the feature `vault-core` refuses at step 4, with a constant line, as long as the layout has `/data/auth` inside `/data`:** the code has no other view. It does not look whether the folder is there, because the layout decides.
     - *Cost:* **no build of `vault-core` without the feature, a release above all, can start until the move below is decided and built.** Today that takes nothing away: such a build refuses at step 6 anyway, because it has no way to unlock its key (SCR-074, rule 1). From now on it has two reasons, and the first one is said.
     - *Alternative:* a sentence on the list for the CEO's approval of real mail. Such a list was not found in one place, and a sentence stops no program.
   - **The log says it.** Among the first lines: Landlock does not keep `vault-core` out of `/data/auth`; owner and mode do. No ABI logs "enforces the whole view" for this process.
   - **The cost in security, plainly: one of two walls around the login records is gone.** After a takeover of `vault-core` only owner and mode stand before `auth.db`. **And the user of `vault-core` may write in `/data`, so file modes let it rename the folder `auth`: Landlock's absent directory rights (make, remove, link, cross-directory) are the only wall against that, on every ABI.** Where the folder is absent, a `vault-core` that is taken over can make a plain file of that name; that denies service and no more. The check sees a wrong owner after a restore, or one UID for both processes. It sees it at one moment: a mode that is changed later, or a folder that is put there later, is not seen until the next start.
   - *Alternatives:* a rule for each file of `/data`: it does not work, because a rule holds for a file that is there, and `-wal`, `-shm` and `reserve.new` are made anew (*worked out*). Moving a folder now: it is the right end, and it changes paths that several accepted texts name; it would hold up T28e1.
   - **Owed before the first real mail, and not decided here: `/data/auth` moves out of `/data`, or `system.db` gets a folder of its own.** This decision does not outlive the test installs. The direction is given (O3), and the move gets a request of its own. What each would change:

   | | `/data/auth` moves out of `/data` | `system.db` and the reserve get a folder of their own |
   |---|---|---|
   | Spec | B3.1, the row of `vault-auth`; B5.5, the layout | B3.1, the row of `vault-core`; B5.5, the layout |
   | Contract file | the first line of `spec/auth.sql` names the path, so `contracts.lock` too (B11.4) | none found: `spec/system.sql` was searched and names no path |
   | Requests | SCR-062, SCR-064, SCR-075; SCR-078 (not on `main`): the lock, the marks and the backup | SCR-072, change 6 (the paths in a copy); SCR-075; SCR-099 (the reserve's rename); SCR-078 (not on `main`) |
   | Cards and code | T22, T28d, T28e1, T44 and `crates/inkfoldmail/src/vault_files.rs`; the volumes of T45 | T20 (the reserve, the marks, the lock), T28e1, T32, T44 and the same file |
   | What the view becomes | the rule on `/data` stays and covers nothing of `vault-auth` | no rule on `/data`; one for each folder |

4. **The health socket lies in `/run/inkfoldmail/vault-health`, and the view has a row for it.** `vault-core` gets there what every process has on the directory of its own socket: list it, remove a file, make a socket (`SOCKET` in the merged code of `edge-spool`). The directory has to exist before the start, or the start is refused.
   - **Its owner is `vault-core`, its mode 0710, its group the operator's:** root and that group may connect (T20, OP-22, *ruled* there). The number of the group is T44's or T45's.
   - **SCR-059, S2, and this directory** (*read*). S2 has the daemon check its directory by `lstat`: a directory, the owner, "its group is the caller's GID", mode 0710. SCR-059 writes its rules for pairs of a daemon and a caller, lists them in S1, and SCR-064 extends them to one pair by name; no accepted request extends them to the health socket. Only card T20 has the check (T20d1, step 7b). So the texts do not decide it: O6.
   - *Alternative:* the socket directly in `/run/inkfoldmail`. A rule there would cover the directories of every other pair on the vault. *Alternative:* a TCP port on loopback: an IP socket in a process that has none in T28e1, open to every program of the host.
   - *Cost in security:* small. One directory more in which `vault-core` can make a socket and remove files. Who may connect is held by the mode of the directory, and there is no check of the caller's UID (*ruled* in T20: the answer holds nothing, so SCR-059's S5 is not for this socket).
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
- **Proposed:** "| `vault-core` | read-write `/data`, files only; directories are made, renamed and removed below `/data/accounts` and `/data/snapshots` only; connect to `auth-core`; public certificate roots only when a card needs them. **The rule on `/data` covers `/data/auth`: only its owner and mode keep `vault-core` out. It exists only in a build with the feature `test-install`; without it `vault-core` does not start (SCR-102, decision 3)** |
  | `vault-core`, the health socket | its socket in `/run/inkfoldmail/vault-health` |"
- **Why:** decisions 3 and 4. **The row is the end state:** T28e1 gives directory rights below `/data/accounts` only, and T28e2 adds `/data/snapshots`.
- **Invariants and tests:** none changes; tests 3 to 5 below.

### Change 2: SCR-075, decision 6 (line 52)
- **Now:** "`openat` only without `O_CREAT` and `O_TMPFILE`; `openat2`, `open`, `creat`, `mknod`, `mknodat`, `io_uring_setup`, `memfd_create`, `execve`, `execveat`, `ptrace` refused;"
- **Proposed:** "`open` and `openat` only for reading, and without `O_CREAT`, `O_TRUNC` and the own bit of `O_TMPFILE`; `openat2`, `creat`, `mknod`, `mknodat`, `io_uring_setup`, `memfd_create`, `execve`, `execveat`, `ptrace` refused;"
- **Why:** decision 1. The rest of the paragraph stays.
- **Invariants and tests:** INV-1; test 1 below.

### Change 3: SCR-075, decision 7, the table: the row for TCP (line 62), and a new row under it
- **Now:** "| TCP `bind` and `connect` by port | ABI 4, 6.7 | **the Network column of B3.1 is not enforced by port.** The filter still refuses any TCP socket to a process that needs none; the host's firewall is the wall for the others |"
- **Proposed:** the same row, and under it: "| UDP `bind`, `connect` and sending by port | ABI 10, 7.2 | **as for TCP.** The filter still refuses any UDP socket to a process that needs none. A process whose list allows one (`edge-smtpd` and `edge-out`, and `vault-core` once its push asks the DNS) can send to any address and port, loopback and the tunnel included, and the host's firewall is the only wall. `edge-smtpd` holds mail in the clear. **On every kernel a rule limits the port and not the address** |"
- **Why:** decision 2.
- **Invariants and tests:** none changes; test 2 below.

### Change 4: SCR-075, decision 7, what the operator is told (line 68)
- **Now:** "**The operator is told:** the first log lines of each start (step 5 of SCR-074) say which ABI holds and which of the rows above are not enforced,"
- **Proposed:** "**The operator is told:** the first log lines of each start (step 5 of SCR-074) say which ABI holds and which of the rows above are not enforced, the row for UDP only in a process whose list allows a UDP socket; those of `vault-core` say that Landlock does not keep it out of `/data/auth` and that owner and mode do;"
- **Why:** decisions 2 and 3. What follows in the line, with SCR-099's change 4, stays.
- **Invariants and tests:** tests 2 and 4 below.

### Change 5: SCR-075, "Order of refusals" (line 73)
- **Now:** "At step 4: no Landlock;"
- **Proposed:** "At step 4: in `vault-core` without the feature `test-install`, always, while `/data/auth` lies inside `/data`; with it, `/data/auth` is there and is not a directory of `vault-auth` with mode 0700, or it can be listed, or `auth.db` in it can be opened for reading, or one of these gives another error than SCR-102, decision 3, lets pass; no Landlock;"
- **Why:** decision 3. What follows, with SCR-099's change 5, stays. **The sentence "no key and no socket was opened" stays true;** if `auth.db` could be opened, it was opened and closed, and nothing was read from it.
- **Invariants and tests:** test 4 below.

### Change 6: SCR-075, test 1 (line 79)
- **Now:** "below ABI 4 a TCP `connect` to another port is not refused by Landlock;"
- **Proposed:** "below ABI 4 a TCP `connect` to another port is not refused by Landlock; below ABI 10 a UDP datagram to another port is not;"
- **Why:** decision 2.
- **Invariants and tests:** this is the test.

### Change 7: SCR-075, test 2 (line 80)
- **Now:** "`inv_1_`: `edge-smtpd` cannot make a file by any of `openat`, `openat2`, `mknodat`, `memfd_create`, `O_TMPFILE`, a ring of `io_uring_setup`, and on x86-64 also `open`, `creat` and `mknod`."
- **Proposed:** "`inv_1_`: `edge-smtpd` cannot make a file. **Tried:** a new file and `O_TMPFILE`, by the call that `std` opens with on that processor (`open` on x86-64, `openat` on aarch64, with musl), an opening for writing, and one with `O_TRUNC` for reading. **Held by the test over the list:** `openat2`, `mknodat`, `memfd_create` and `io_uring_setup`, on x86-64 also `creat` and `mknod`, and the conditions of `open` and `openat`. It names each by its number, written out for each processor, and not by the constants of the list."
- **Why:** decision 5.
- **Invariants and tests:** INV-1.

### Change 8: SCR-075, "Text the spec gains", the paragraph under the table of B3.1 (line 89)
- **Now:** "The limits on truncation are enforced from Linux 6.2, on TCP ports from 6.7, on Unix sockets by path from 7.1."
- **Proposed:** "The limits on truncation are enforced from Linux 6.2, on TCP ports from 6.7, on Unix sockets by path from 7.1, on UDP ports from 7.2. No version limits an address."
- **Now** (as SCR-099, change 6, has it): "On a kernel between the required one and those, file owners and modes, the UID check of each socket and the filter hold, and each process logs at its start which version it found."
- **Proposed:** "On a kernel between the required one and those, file owners and modes, the UID check of each socket and the filter hold, but none of them limits a port or an address: for a process that has an IP socket, only the host's firewall does. Each process logs at its start which version it found."
- **Why:** decision 2.
- **Invariants and tests:** none.

### Change 9: SCR-074, the text on B4's features (line 101)
- **Now:** "and the three programs read disposable keys from standard input; never in a release (B10.4)"
- **Proposed:** "and the three programs read disposable keys from standard input; `vault-core` has its rule on `/data` only with it, while `/data/auth` lies inside; never in a release (B10.4)"
- **Why:** decision 3.
- **Invariants and tests:** test 6 below.

## Tests a build card must carry

Beside those of SCR-075 and SCR-099:

1. **`edge-smtpd`, opening (T28c).** Confined: a file of the view is read; an opening for writing, a new file, `O_TMPFILE` and `O_RDONLY` with `O_TRUNC` end the child by the filter. The last two go through `custom_flags`, because `OpenOptions` refuses `truncate` without `write` before it makes a call (*read*, by the check). Without `confine()` each succeeds, in a place where it may, and the file is then empty after the last. The test over the list has the mask of `open` and `openat` as a number and the six numbers of decision 5. *By hand:* put `memfd_create` on the list, and take the condition off `open`. Each must fail a test.
2. **`edge-smtpd`, ports (T28c).** The test asks for the ABI. From ABI 4 on, TCP to another port is refused, from ABI 10 on a UDP datagram too; below them it prints that nothing in the process refuses it. The log line is compared.
3. **`vault-core`, `/data/auth` (T28e1),** under the real UIDs of both processes: it can neither list it nor open `auth.db`, and the test prints which wall held. Confined, it can neither make a directory in `/data` nor rename the folder `auth`. **The same rename once without `confine()`, by the same UID, succeeds:** both walls answer `EACCES`, so the confined run alone shows nothing.
4. **The check at the start (T28e1),** in a build with the feature. It starts with a folder of `vault-auth` and mode 0700, and with none. It refuses with the constant line: a folder of another owner; mode 0711 with an `auth.db` that can be read; **mode 0711 with no `auth.db` yet;** mode 0733; a symbolic link to a folder that answers `EACCES`; a plain file named `auth`; and a run by root on a right folder, which only the two attempts see. That other errors are refused, `EPERM` among them, is shown by a function that takes the number of the error as an argument. The log line is compared.
5. **The health socket (T28e1).** Confined, it is made after a kill that left a dead one. A missing directory: no start.
6. **Without the feature (T28e1),** `vault-core` refuses at step 4 with its constant line, with `/data/auth` there and without it, and has opened nothing.

## Which cards wait for this request

| Card | Waits? |
|---|---|
| **T28c** (`edge-smtpd`) | **yes:** decisions 1, 2 and 5. Also for T28a2 and T12c5a |
| **T28e1** (`vault-core`: the data and the health socket) | **yes:** decisions 3 and 4. Also for T28a2 and T20d1a |
| T28e2, T28e3 (`vault-core`: outlines) | only through T28e1 |
| T28a2, T28b, T28d, T28f | no. No sentence that they build is changed here. T28f's process has TCP only, and its row stays |
| `edge-out` | no card yet. Its card takes the row for UDP |

## What this does not change

SCR-074 but for change 9. The crates (SCR-075, decision 1), rule 2 of B4, "everything else ends the process" (SCR-075, decision 5), the floors of SCR-099 and its cross-directory right on `/data/accounts` only, the other rows of the two tables, and the order of SCR-074. INV-1's words "seccomp denies `memfd_create` and `O_CREAT`" stay true. No byte, frame or schema.

**Owed elsewhere and not decided here** (T20, "Sentences owed to requests"): SCR-074 on when the health socket opens; SCR-059 or SCR-074 on the missing check of the peer; SCR-075 on the sandbox that a test build of `vault-core` lacks until T28e1 (OP-25) and on the call for the clock's offset (OP-26).

## Effects elsewhere

- **When this file is on `main`,** still as proposed: two places say that it does not exist, the rows of T28c and T28e1 in `docs/plan.md` ("not written") and `plan/tasks/T28.md` ("has no number yet"). They are the CTO's files and not changed here.
- **SCR-078** (accepted, not on `main`) repeats "`/data` without `/data/auth`" for B3.1 (found by search on its branch). It needs the correction of change 1.
- **SCR-064, line 29:** "until T28 nothing else keeps `vault-core` out of `auth.db`" misleads once this is accepted. In test installs T28 does not keep it out either; the move of O3 does.
- **SCR-074, part 2, rule 1, and T20** (step 6 and the sentence on a release): in a release `vault-core` refuses at step 6. From T28e1 on it refuses at step 4, before that. If a test of T20d1a compares that line, T28e1 changes it.
- **T28e1** adds the feature to the step of the `musl` job, since the view exists only with it.
- **At acceptance,** not in this pull request: a pointer in the status line of `scr/075-sandbox.md`, and one in SCR-074's; the row in `docs/company/decisions.md`, **which names both new conditions before real mail: the move of O3 and the firewall rule of O4;** in `plan/tasks/T28.md` the paragraph "The request that corrects SCR-075", C-1, C-3, C-5, E-1 and E-2, T28c's deliverables 2 and 3 and test 2, and T28e1's deliverable 5 and tests 3 and 4, which take the check of decision 3.
- **T44** (`doctor`): the report of decision 2. Its check of the mode of `/data/auth` gains weight, since that mode is the only wall.
- **T45:** the directory `/run/inkfoldmail/vault-health`, and the firewall (O4).
- **`edge-spool` is not touched:** it has no UDP socket, so its log line "enforces the whole view" from ABI 9 on stays right.
- **Approval to carry real mail** (the CEO's) has two conditions more: the move of O3 and the firewall rule of O4.

## To measure on a real kernel before real mail

None of these is shown by a source that this request could check against a kernel, and CI may never show the first two:

1. ABI 9 (Linux 7.1): `connect` to a Unix socket by path is limited.
2. ABI 10 (Linux 7.2): UDP is limited by port, and the DNS still works beside it (the automatic bind, decision 2).
3. The refused rename of the folder `auth` in `/data` (decision 3).
4. `O_RDONLY` with `O_TRUNC`: what it does without the sandbox, and that the filter ends it (decision 1).

## Open

| # | Point | Recommendation |
|---|---|---|
| **O3** | **The move before real mail** (decision 3) | **The direction is accepted by the CTO: `/data/auth` out of `/data`.** Then nothing of `vault-auth` lies below a rule of `vault-core`, whatever is added to `/data` later. **It needs a request of its own, opened soon,** because it touches `spec/auth.sql` and so `contracts.lock`, and each merged card that names the path (T28d, T22, T44) raises its price. It does not block T28e1 |
| **O4** | **No card on `main` has the firewall rule for what the edge sends.** T28 (C-5, F-1) gives it to T45, whose cards on `main` do not name a firewall; SCR-055 and T15 name T44e; the text of T45 in pull request 125 has rules for what comes in only | **Accepted by the CTO: T45 owns it, and it is a condition before real mail.** `edge-smtpd` reaches the address and port of `edge.resolver` (SCR-033) and nothing else; T28f's rule for the gate stands beside it. **It covers loopback, the tunnel to the vault, IPv4 and IPv6.** The mechanism is T45's: a match on the UID assumes that the host sees it, which the images may not give |
| **O5** | **An unlimited port in `doctor`: WARN or FAIL?** | **Accepted by the CTO: WARN in test installs. FAIL is tied to the approval for real mail,** and not to the day on which `doctor` learns to look: before real mail it must be able to. For T44 |
| **O6** | **Does the check of SCR-059, S2, hold for the directory of the health socket?** The texts do not decide it (decision 4) | **Yes: S1's mode, S2, S3 and S4 hold, with `vault-core` as the daemon and the operator's group in the caller's place; S5 does not** (*ruled* in T20). It is what T20d1, step 7b, builds. One sentence, in the request that SCR-059 is owed for this socket |
| **O7** | **Can the resolver crate be held to TCP only?** (decision 2) | **Measure it, before T28c is released if that is cheap:** the resolver of `inkfold-authcheck` against a server that answers on TCP only, with no UDP socket made, and the time that a message then takes. The local resolver has to answer on TCP too. If it holds, the alternative of decision 2 is the better wall |

O1 (`O_TRUNC`) and O2 (the folder itself) of the first version are now in decisions 1 and 3.

## Not checked

- Nothing ran on Linux: no refused opening, no port, no listing of `/data/auth`, no version of a kernel.
- *Recalled, not run:* that a rule cannot leave out a part of a tree; that the filter cannot read what a pointer names; that renaming a folder needs the right to write in its parent and not in itself; that Landlock asks for its own directory rights then.
- The versions of Landlock and of Linux: 4 and 6.7, 9 and 7.1, 10 and 7.2 are read in the source of `landlock` 0.4.8 and not in the kernel's own text. That no kernel of CI has ABI 10 is a judgment.
- How the resolver of `edge-smtpd` opens its UDP sockets (T28, C-4).
- What a move under decision 3 changes was found by searching `main` for the paths. SCR-078 was searched on its branch and not read whole. The list may be short. Whether a snapshot or a backup set below `/data` holds a copy of `auth.db`, which the rule would then cover, was not checked.
- Whether a C library or a crate in `edge-smtpd` opens anything for writing: T28c's trace shows it.
