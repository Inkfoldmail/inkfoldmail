# SCR-099: The Landlock floor of a process that renames across directories

- Status: **proposed.** The CTO's rulings are the working reading, those on O1 to O5 included. An independent Fable 5.2 check of head `8843bac` (pull request 182): "accept after changes"; its changes are worked in. For building with disposable test keys only. `spec/SPEC.md` and `scr/075-sandbox.md` are not edited here
- Date: 2026-12-29
- Author: drafter for the CTO (Opus 5.6)
- Spec sections changed: B3.1, the paragraph under the table that SCR-075 adds (not yet in the file)
- Accepted request changed: SCR-075, decision 7 (one sentence, one row, the cost, what the operator is told), "Order of refusals", "Text the spec gains", and the open point on the vault's machine
- Protected parts touched: none found (B3.1 is not in B0.9). The write order of B5.3, which is protected, is kept as it is. No invariant changes
- Human review needed: none beyond the CTO
- Sources: `spec/SPEC.md` B3.1, B5.3; SCR-005, SCR-032, SCR-033, SCR-061, SCR-072, SCR-074, SCR-075, SCR-088, SCR-097 (accepted); cards T12, T13, T15, T16, T20, T28, T32; the code on `main` at `4b50ad2`; the source of `landlock` 0.4.8 (`src/fs.rs`, `src/compat.rs`, `src/ruleset.rs`, `src/errata.rs`), read in part. Accepted but not on `main`, and named so where used: SCR-078, SCR-079 and SCR-086 (pull request 125)

*Read* is in a file. *Worked out* is a step of logic. *Recalled* has no source here. *Judgment* is an opinion. **Nothing ran on Linux.**

## Summary

SCR-075, decision 7, requires Landlock ABI 1 of every process and says of a rename into another directory: "No view here needs it". Three of the eight processes do need it: `edge-spool`, `vault-core` and `edge-out`. On Linux 5.13 to 5.18 they would start and could store nothing. So these three require ABI 2 (Linux 5.19) and refuse to start below it. The other five keep ABI 1.

## What is wrong

- **The text** (`scr/075-sandbox.md:60`): "rename or link into another directory | ABI 2, 5.19 | nothing is lost: ABI 1 always refuses it. No view here needs it". Its middle part is right, and that is the fault: what ABI 1 always refuses is a step of our own write orders.
- **`edge-spool`:** B5.3 has "write to `tmp` → `fsync` → rename to `ready` → `fsync` the directory → only then reply `250`". The code does that: `publish` in `crates/inkfold-spool/src/fs.rs` renames `tmp/<name>` to `ready/<name>`. *Worked out:* under ABI 1 each rename fails, the spool finds the name absent from `ready`, and it refuses the message. The process looks healthy and no mail gets in.
- **`vault-core`:** SCR-032 has "A blob is first written to `blobs/tmp/<blob_id>` of its account and then renamed into place". `move_into_place` in `crates/inkfold-store/src/blobs.rs` renames it to `blobs/<aa>/<bb>/<blob_id>` (`names.rs`).
- **How it must be asked for** (*read*, `src/compat.rs`): the crate documents a "best effort" mode, in which a right that the kernel does not know is left out without an error. That is its purpose, and here it would bring the silent failure back; so decision 2 asks for the right as a hard requirement.

## Who renames or links across directories

Searched on `main`, tests and fakes left out: `grep -rnE 'rename|hard_link|linkat|\blink\(|persist\(|exchange' crates --include='*.rs'`. **Product code has two calls that rename a file, and none that links one:** `crates/inkfold-spool/src/fs.rs:122` and `crates/inkfold-store/src/disk.rs:66`. The requests, cards, status files and decision records on `main`, and the spec, were searched for "renam", "hard link", "temporary file" and the file names with `.new` or `.part`, because most of the eight programs are not finished. Where a text leaves a file's place open, it is in the open points (O2, O3).

| Process (B3.1) | Across directories? | Where | Floor |
|---|---|---|---|
| `edge-smtpd` | no | writes no file (INV-1) | ABI 1 |
| `edge-keyd` | no | no code writes a file. Card T13 *recommends* that it replaces its key file by a temporary one "in the same directory" | ABI 1 |
| **`edge-spool`** | **yes, in the code** | `tmp` → `ready`, each record (B5.3). The Directory's file is replaced inside its own folder (O2) | **ABI 2** |
| **`edge-out`** | **yes, by accepted text; no code yet** | SCR-097, section 3: parcel, journal and mark `tmp` → `ready`; `tmp/store` → `store` | **ABI 2** |
| `edge-public` | none found | nothing is built, and B3.1 gives it "read `/srv/public`". B3 and card T48 also give it ACME; where it would keep a certificate is open (card T13, OP-8): point O3 | ABI 1 |
| `edge-gate` | no | no file at all | ABI 1 |
| **`vault-core`** | **yes, in the code of its store** | `blobs/tmp` → `blobs/<aa>/<bb>`, each blob (SCR-032). The bodies of outgoing mail are blobs of the same store (SCR-061). The program does not link `inkfold-store` yet; B3.1 makes it the one that will | **ABI 2** |
| `vault-auth` | no | SQLite and its socket. The bundled SQLite (`libsqlite3-sys` 0.41.0) calls `rename` in two places, Apple's lock files and the RBU extension, and its build script turns on neither (*read* by search) | ABI 1 |

**Renames that stay in one directory,** and so need no more than ABI 1 (*recalled*):

- the version mark `config-mark.new` (SCR-033), which every program writes at step 2 of SCR-074, before the sandbox;
- `vault-core`'s folders `*.partial` → `*.open` → no ending, all directly below `/data/snapshots` (SCR-072, change 6);
- `vault-core`'s reserve, `/data/reserve.new` → `/data/reserve` (card T20, deliverable 4 of T20d1);
- the certificate chain of `vault-core`, if its temporary file lies beside it (SCR-079, not on `main`; it says "a temporary file, sync, rename, sync of the directory").

**Not one of the eight:** the tool that makes a backup set links blob files into `/data/snapshots` (SCR-078, S3, not on `main`). It runs while `vault-core` is stopped and is not in the table of B3.1, so no floor follows from it.

## Decisions (the CTO's ruling, working reading)

1. **The floor is a constant of each process.** A process whose view contains a rename or a link across directories requires ABI 2 (Linux 5.19). Below it, it does not start: one constant line and a failure code, as SCR-075 does for ABI 1. Every other process keeps ABI 1. Today: ABI 2 for `edge-spool`, `edge-out` and `vault-core`.
   **The wall is the crate's hard requirement.** The rights of ABI 1 and, for the three, the cross-directory right are asked for in that mode, so on a kernel without them the crate returns an error and the process ends with its constant line. The crate gives out the ABI only afterwards, in what `restrict_self()` returns (*read*: `RestrictionStatus.landlock`; its own question to the kernel is private, and our code forbids the `unsafe` to ask itself). **Comparing that ABI with the floor is a second check,** which on a kernel with ABI 1 is never reached.
   No program compares a kernel's version number. The Linux versions in this text are those of the unchanged kernel.
2. **The right goes to one place.** Such a view grants the cross-directory right (`LANDLOCK_ACCESS_FS_REFER`) on the smallest root that contains both directories, and on no other path:

   | Process | Root |
   |---|---|
   | `edge-spool` | `/var/spool/inkfoldmail` |
   | `edge-out` | `/var/spool/inkfoldmail-out` |
   | `vault-core` | `/data/accounts` (O1) |

   The right is asked for as a hard requirement, never as "best effort".
   **What the kernel asks of such a move** (*all recalled*): the cross-directory right on the source and on the destination directory; the right to make a file on the destination and to remove one on the source, and to remove on the destination too where a name is replaced, as SCR-097's mark is; and the file gains no right by the move. One read-write rule on the root meets all of it. It is a sufficient case and not the condition: a later card that adds a narrower rule with more rights below the root breaks the last part, and the rename fails with `EXDEV`.
   **The right is wider than the rename that we need.** It has no direction, so it also covers `ready` → `tmp`, and it covers hard links inside the root (*recalled*). No product code links a file, so **the lists of calls of the three programs refuse `link` and `linkat`:** they are not on the list, so a call ends the process (SCR-075, decision 5). What is then left beyond our own renames is a move the other way.
3. **The write orders do not change:** not that of B5.3, not that of the blob store (SCR-032), not that of SCR-097.
4. **The operator is told.** Below its floor, the constant line of the process names what is needed. *Proposed* for the three: "this kernel's Landlock is too old: ABI 2 is needed (Linux 5.19)". From the floor on, the first log lines of SCR-075 stay as they are, without this row: for these three it is never "not enforced", and for the other five nothing is lost. `doctor` names each program of its host that would not start on this kernel, with the verdict FAIL. How it learns that is open (O4).
5. **The cost, plainly: `edge-spool`, `edge-out` and `vault-core` do not start on Linux 5.13 to 5.18.** Both hosts have one of them, so **a whole install needs Linux 5.19 or later on the edge and on the vault.** Without `edge-spool` no mail comes in, and without `vault-core` nobody reads any. The 5.15 series, which is maintained for years, is inside the gap (*recalled*). It is the first kernel of one long-term release of Ubuntu (*recalled*), and the test matrix of B5.12 names "Debian and Ubuntu" without versions, so a row of the matrix can fall into the gap. Which NAS or VPS has which kernel was not checked. The refusal itself loses no accepted mail, because nothing was answered `250`; but "senders retry for about 5 days" (B3.3), and after that a message goes back to its sender.

## Options

| Option | Result |
|---|---|
| **(a) ABI 2 for the three, ABI 1 for the rest (ruled)** | A kernel that is too old is seen at the start and not at the first message |
| (b) ABI 2 for all eight | One number to explain. It refuses five programs for no reason; in a whole install it changes nothing today |
| (c) Keep ABI 1; write straight into the last directory, without a rename across | Changes the protected write order of B5.3 and three stores for the sake of six old kernel versions |
| (d) Keep ABI 1; leave the three unconfined below ABI 2 | A sandbox that is off without a word. SCR-075 refused it: "There is no switch" |

*What would change (a):* the vault's machine, once chosen, has a kernel between 5.13 and 5.18 that cannot be updated. Then (c) for the blob store would be looked at again.

## Changes

### Change 1: SCR-075, decision 7, the second sentence (line 53)
- **Now:** "Every process requires ABI 1 (Linux 5.13) for the view and seccomp for the list, and refuses with a constant line without them."
- **Proposed:** "Every process has a floor, a constant: ABI 2 (Linux 5.19) if its view contains a rename or link across directories, which is so for `edge-spool`, `edge-out` and `vault-core`; ABI 1 (Linux 5.13) for the others. It requires its floor for the view and seccomp for the list, and refuses with a constant line without them."
- **Why:** decision 1.
- **Invariants and tests:** none changes; tests 1 to 3 below.

### Change 2: SCR-075, decision 7, the row of the table (line 60)
- **Now:** "| rename or link into another directory | ABI 2, 5.19 | nothing is lost: ABI 1 always refuses it. No view here needs it |"
- **Proposed:** "| rename or link into another directory | ABI 2, 5.19 | `edge-spool`, `edge-out` and `vault-core` need it for their write orders: **no start.** For the others nothing is lost: ABI 1 always refuses it, and their views do not need it |"
- **Why:** the table above.
- **Invariants and tests:** as change 1.

### Change 3: SCR-075, decision 7, the cost (line 69)
- **Now:** "*Cost:* a NAS with an older kernel cannot run the vault."
- **Proposed:** "*Cost:* a host with a kernel older than 5.19 can run neither the vault nor the edge."
- **Now** (the same line): "Which NAS has which kernel was not checked. **It is measured before the CEO picks the vault's machine.**"
- **Proposed:** "Which NAS or VPS has which kernel was not checked. **It is measured on both: on the vault's machine before the CEO picks it, and on the edge's host before the edge is installed there.**"
- **Why:** decision 5. The edge's host now has the same condition.
- **Invariants and tests:** none.

### Change 4: SCR-075, decision 7, what the operator is told (line 68)
- **Now:** "and `doctor` repeats it as a WARN."
- **Proposed:** "and `doctor` repeats it as a WARN. Below its floor a process says in its one constant line which ABI and which Linux it needs, and `doctor` reports FAIL and names each program of its host that would not start."
- **Why:** decision 4. How `doctor` learns the ABI is open (O4).
- **Invariants and tests:** test 1 below; for `doctor`, "a pass and a fail fixture per check" (B11.6, T44).

### Change 5: SCR-075, "Order of refusals" (line 73)
- **Now:** "the ruleset is not fully in force at ABI 1"
- **Proposed:** "the kernel's ABI is below the floor of this process; the ruleset is not fully in force at that floor"
- **Why:** decision 1.
- **Invariants and tests:** test 1 below.

### Change 6: SCR-075, "Text the spec gains", the paragraph under the table of B3.1 (line 89)
- **Now:** "Landlock's first version (Linux 5.13) is required, or the process does not start."
- **Proposed:** "Landlock's first version (Linux 5.13) is required, and for `edge-spool`, `edge-out` and `vault-core`, which rename files between directories, its second (Linux 5.19), or the process does not start."
- **Now:** "On a kernel between 5.13 and those,"
- **Proposed:** "On a kernel between the required one and those,"
- **Why:** decision 1.
- **Invariants and tests:** none.

### Change 7: SCR-075, "What this does not decide" (line 95)
- **Now:** "If its kernel has no Landlock, it cannot run the vault under decision 7."
- **Proposed:** "If its kernel does not have Landlock ABI 2 (Linux 5.19), it cannot run the vault under decision 7."
- **Why:** decision 1. The choice of the machine stays the CEO's.
- **Invariants and tests:** none.

SCR-075's test 1 stays; "expects, for each row of decision 7's table, the result of that ABI" now reads the row of change 2.

## Tests a build card must carry

Beside those of SCR-075, for each process with the floor ABI 2:

1. **The floor.** The function that compares an ABI with the floor takes the ABI as an argument, and `confine()` calls that same function with the value it gets back. No Landlock and ABI 1 are refused, each with its constant line; ABI 2 and the newest known one are not. For a process with the floor ABI 1, ABI 1 is accepted. *What this does not show:* the way from the crate's error to the constant line on a kernel with ABI 1 (O5).
2. **The write order works under `confine()`:** a real store, from `tmp` to its last place. The same with the cross-directory right left out of the view must fail **with `EXDEV`**. `EACCES` does not count: it means that a right to write is missing.
3. **On no other path.** Under `confine()`, a rename between the root and a directory outside it fails with `EXDEV`, in both directions. **The directory outside must be writable in the view,** or the refusal shows nothing about this right: `/var/lib/inkfoldmail/routes` for `edge-spool`, `/data/snapshots` for `vault-core`. The view of `edge-out` has no second place to write today; its card says that this case is then not shown. The same with a hard link, and with one inside the root: `linkat` is not on the list of calls, so the child ends with `SIGSYS`, which shows the filter and not the view.

**Tests 2 and 3 run each case once without `confine()`, on the same directories, where it must succeed.** Otherwise two file systems give the same `EXDEV`. **Each case prints which wall held:** the view (`EXDEV`) or the filter (`SIGSYS`).

## What this does not change

The other rows of decision 7's table, the views of decision 4 but for the one right, the lists of system calls but for `link` and `linkat`, and SCR-074's order. B3.1's table of views says "read-write" and stays. No byte, frame or schema.

## Effects elsewhere

- **T28a** builds `edge-spool` on this reading now. Its deliverable 2 said "Hard requirement ABI 1"; that sentence is changed in `plan/tasks/T28.md` in the same pull request and marked "working reading, SCR-099 proposed". The same mark covers two things more: `link` and `linkat` are refused, and the view has `/var/lib/inkfoldmail/routes` read-write, which SCR-088 rules and test 3 needs.
- **T15k** (the Directory's file) and the card that will write the KeyBundles' files: O2 binds them.
- **T28e.** To add to its line in the card, at acceptance: "Floor ABI 2 (SCR-099); the cross-directory right on `/data/accounts` only; `link` and `linkat` refused." The card does not contradict the ruling today, so it is not edited.
- **`edge-out`.** To add to its row in the card, at acceptance: "The profile of `edge-out` has the floor ABI 2 and the cross-directory right on `/var/spool/inkfoldmail-out` only, and refuses `link` and `linkat` (SCR-099, SCR-097)."
- **T28b, T28c, T28d, T28f, `edge-public`:** floor ABI 1, as before.
- **T20d1** (`plan/tasks/T20.md`, step 4 and OP-25) says "no Landlock, no start" and stays true; T28e brings the number.
- **T44** (`doctor`) and the operator's guide: Linux 5.19 on both hosts; the versions of Debian and Ubuntu in the matrix of B5.12; and the request that O4 needs.
- **H7,** the vault's machine, is open and the CEO's (`adr/000-decisions.md`). This request adds one condition to it and chooses nothing.

## Points ruled by the CTO, and what stays open

| # | Point | Ruling |
|---|---|---|
| **O1** | **The root in `vault-core`.** The smallest root of one rename is the `blobs` folder of one account. But accounts are made while the process runs, and a view cannot be widened after `confine()` (*recalled*) | **`/data/accounts`,** the smallest root that is there at the start. The bodies of received and of outgoing mail both lie below it. **The cost:** an atomic move between the folders of two accounts becomes possible to this process, and so would a hard link if it were on the list of calls. SCR-075 as accepted refused both. Copy and delete across accounts was always possible to it, since the whole of `/data/accounts` is read-write. INV-11 is held by the code |
| **O2** | **The Directory's file.** SCR-088, section 7, has `edge-spool` write "a temporary file" and rename it to `/var/lib/inkfoldmail/routes/directory`, and does not say where the temporary file lies. In the spool's `tmp`, the smallest root would be `/var` | **The temporary file lies in `/var/lib/inkfoldmail/routes` itself. This binds the card that builds it** (T15k): it keeps the root small. The folder is in the view by SCR-088 (`scr/088-directory-bytes.md:248`): "`edge-spool` read-write and `edge-smtpd` read `/var/lib/inkfoldmail/routes`"; decision 4 of SCR-075 lacks it. **The same for the KeyBundles' files:** the temporary file lies in the folder of the final one. Who writes them, and in which folder, no accepted text says (cards T12, OP-29, and T15, OP-6, "The other frames") |
| **O3** | **A later rename across directories in any other process.** On every newer kernel too, Landlock refuses it unless the view grants it (*recalled*) | **It needs a request of its own,** which changes the floor of that process. The likely one is `edge-public`, if it ever keeps a certificate: with the temporary file beside the last one, the floor stays |
| **O4** | **`doctor` on a kernel below a floor** | **The verdict is FAIL. How `doctor` learns the ABI is open and needs its own ruling, with T44.** The three ways: `doctor` confines itself; a child process does, and reports; or `inkfoldmail` gets `landlock` as a dependency, which SCR-075, decision 1, gives to the eight processes only. All three touch B4 or that decision (*worked out*). Not decided here |
| **O5** | **The refusal on a real old kernel.** The outer filter of SCR-075's test 5 can refuse Landlock's calls but not answer "ABI 1"; the ways that could need `unsafe` or a new dependency (the check, *recalled*) | **Test 1, with the ABI as an argument.** The hard requirement is the wall there and the comparison only the second check, so the way from the crate's error to the constant line **stays unseen until it is run on such a kernel.** The status file of each of the three cards says so |

## Draft row for the decisions log

> | (date) | **SCR-099 accepted: a process that renames files across directories needs Landlock ABI 2 (Linux 5.19), or it does not start.** `edge-spool`, `edge-out` and `vault-core`; the other five keep ABI 1 | CTO, under the CEO's delegation | On Linux 5.13 to 5.18 they would start and could store nothing | ABI 2 for all; another write order; no sandbox on old kernels | A whole install needs Linux 5.19 on both hosts. Which NAS or VPS has it was not checked. `vault-core` can move a file between two accounts' folders in one step, which it could do before only by copy and delete |

## Not checked

- Nothing ran on Linux: no refused rename, no granted one, no kernel version. That ABI 1 refuses a rename across directories, whatever the rules say, is *recalled*; that the first version forbids it is *read* in the documentation of `landlock` 0.4.8 ("this was forbidden with the first version of Landlock, but it is now handled starting with the second version") and in SCR-075; the kernel's own text was not opened again. The kernel versions 5.13 and 5.19 are read in the same file.
- That a file system call of another library renames a file: only the code of this repository and the bundled SQLite were searched. **The other bundled C library, `aws-lc-sys`, was not.**
- **A known and published kernel fault of this right.** The crate's `src/errata.rs` documents it as erratum 3: access rights could be widened by a rename or link on "disconnected directories under bind mounts", which could pass by the limit of this right. The stores are volumes of containers, so it may concern us. It would need a directory of the view that another process moves out of its mount (*recalled*, from the check). Not checked: whether that can happen in our setup, and which kernels have the correction.
- `edge-out`, `vault-core`'s store and the Directory's file are judged from text, or from a library that the program does not link yet. The search of the texts finds the words named above and no others.
