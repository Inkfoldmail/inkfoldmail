# SCR-104: The login records leave `/data`

- Status: **accepted by the CTO under the CEO's delegation**, 2026-12-30, after reading the text whole and after an independent Fable 5.2 check and its delta check (pull request 226). For building with disposable test keys only. Not reviewed by a human cryptographer. Nothing is built; as a condition before real mail it is met only when the cards of change 6 are merged with it.
- **Amended on 2026-12-30, accepted by the CTO under the CEO's delegation:** the CTO's reading: in test 5, "`doctor --before-start` fails while the mark is there", the mark is `restoring`. `closing` fails nothing: each process removes it at its next start (SCR-078, decision 3).
- Date: 2026-12-30
- Author: drafter for the CTO (Opus 5.6)
- Spec sections changed: B3.1 (rows `vault-core` and `vault-auth`, one sentence under the table), B5.5 (the layout), B4 (the feature `test-install`, as SCR-102 words it)
- Accepted requests changed: SCR-064, SCR-075, SCR-074 and SCR-102 (`main`); SCR-078 and SCR-086 (accepted by their own status lines, not on `main`: pull request 125, read at `5563e155`; the quotes were compared again at `9a179377`)
- Contract files: the first line of `spec/auth.sql`, a comment, and so `contracts.lock` (change 3). Only the CTO places that line
- Protected parts touched: none found. B3.1 is not in B0.9. Of B5.5, B0.9 protects "the commit ordering and `/changes` design (B5.5)"; the layout, which changes here, is not protected. No invariant changes. INV-11 is not touched
- Human review needed: none beyond the CTO. The CEO is told one product fact and gets one condition more on the choice of the vault's machine (section 6)
- Sources: `spec/SPEC.md` B0.4, B1.3, B3.1 to B3.3, B4, B5.5, B10.5; SCR-059, 062, 064, 072, 074, 075, 099, 102; SCR-078, SCR-086 and the cards T30, T44 and T45 in pull request 125; `plan/tasks/T20.md`, `T22.md`, `T28.md`, `T32.md`, `T44.md`; `crates/inkfoldmail/src/vault_files.rs`, `crates/inkfold-authsvc/src/database.rs`. Outside: the kernel's documentation of Landlock (docs.kernel.org, "Landlock: unprivileged access control"), landlock(7), rename(2), mount(2) and systemd.exec(5) (man7.org), read in part on 2026-12-30

*Documented* is in one of the outside texts. *Read* is in a file of this repository. *Worked out* is a step of logic. *To be measured* has no source here and nothing rests on it unsaid. *Judgment* is an opinion. **Nothing was run.** The new paths and the option `--vault` are as the CTO ruled on 2026-12-30.

## Summary

`vault-core` has a Landlock rule on `/data`, and that rule reaches `/data/auth`, where `vault-auth` keeps the login records. This request takes the records out: `vault-auth` gets a folder of its own at `/auth`, beside `/data` and not in it. From then on the kernel refuses `vault-core` every opening of a login record, on every kernel on which `vault-core` starts at all.

**Moving the live file alone would not be enough.** By SCR-078 each backup set holds a copy of `auth.db`, and the sets, and what a restore puts aside, lie below `/data` too. They move as well, to one folder of root's that neither process sees.

On the host the three folders stay together in one folder, so `restore` can still rename. `/auth` is a path in the container; it is not the prefix `/auth/…` of the login calls in a URL.

## 1. The problem, and every text that names the folder

*Documented:* "One policy layer grants access to a file path if at least one of its rules encountered on the path grants the access." So a rule on `/data` grants what lies in `/data/auth`, and no second rule in the same ruleset takes it back (*worked out*).

SCR-102 therefore lets owner and mode alone hold, in test installs only, and accepts this cost: "**no build of `vault-core` without the feature, a release above all, can start until the move below is decided and built.**" Its O3: "**The direction is accepted by the CTO: `/data/auth` out of `/data`.** Then nothing of `vault-auth` lies below a rule of `vault-core`, whatever is added to `/data` later."

| Place | What it says |
|---|---|
| `spec/SPEC.md:314` (B3.1) | "\| `vault-auth` \| `/data/auth/auth.db` \| Unix socket to `vault-core` \|" |
| `spec/SPEC.md:583` (B5.5) | "/data/auth/auth.db" |
| `spec/auth.sql:1`, **a contract file** | "-- auth.db, version 1. SQLite 3, one file: /data/auth/auth.db." |
| SCR-062, line 21 | "the layout names `/data/auth/auth.db` (`spec/SPEC.md:583`)." Line 15 says the same, and line 25 is that first line of the contract |
| SCR-062, line 50 | "`vault-auth` can write only in `/data/auth`" |
| SCR-064, lines 27 and 120 | "`/data/auth` belongs to `vault-auth`, mode 0700." |
| SCR-064, line 29 | "until T28 nothing else keeps `vault-core` out of `auth.db`" |
| SCR-064, lines 113 and 115 | "read-write `/data/auth`; make and remove its socket in `/run/inkfoldmail/auth-core`" |
| SCR-075, line 47 | "read-write `/data` without `/data/auth`", replaced by SCR-102, change 1 |
| SCR-075, line 48 | "\| `vault-auth` \| read-write `/data/auth`; its socket \|" |
| SCR-074, status line; SCR-102, line 143 | "`vault-core` has its rule on `/data` only with it, while `/data/auth` lies inside" |
| SCR-102, line 43 (decision 3) | "**`vault-core` gets a rule on `/data`, for test installs only. What keeps it out of `/data/auth` is owner and mode alone:**" |
| SCR-102, line 92 (change 1) | "**The rule on `/data` covers `/data/auth`: only its owner and mode keep `vault-core` out." |
| SCR-102, line 111 (change 4) | "those of `vault-core` say that Landlock does not keep it out of `/data/auth` and that owner and mode do;" |
| SCR-102, line 117 (change 5) | "in `vault-core` without the feature `test-install`, always, while `/data/auth` lies inside `/data`;" |
| SCR-102, lines 153, 154, 156, 193 | tests 3, 4 and 6, and "The refused rename of the folder `auth` in `/data`" |
| SCR-078, S1 | "`vault-core` holds an exclusive lock (`File::try_lock`, as SCR-059, S3) on the directory `/data` for its whole life, `vault-auth` on `/data/auth`." |
| SCR-078, S2, the set | "is `/data/snapshots/backup-<YYYYMMDDThhmmssZ>/`, UTC, with the layout of `/data` below it and the file `manifest`." So `auth/auth.db` is in it |
| SCR-078, decision 3 | the mark `/data/auth/closing`; `incoming-<time>` and `replaced-<time>` in `/data`; "**Nothing is deleted:**" |
| SCR-078, "Text for the spec" and "Effects elsewhere", 7 | B3.1; "these places have to be read again" |
| T22d3b, 5 (`plan/tasks/T22.md:751`) | "`/data/auth/auth.db` missing: refuse." |
| T28d (`plan/tasks/T28.md:170, 178`) | "The process with the logins reaches `/data/auth` and its socket, and no network." and "`/data/auth`: read, list, write, make and remove files" |
| T28e1 (`plan/tasks/T28.md:206` to `220`, `228` to `230`) | "**`/data/auth` at each start** (SCR-102, decision 3)."; tests 3 and 4; E-1: "**Before the first real mail `/data/auth` moves out of `/data`** (SCR-102, O3)" |
| T32, OP-11 (`plan/tasks/T32.md:604`) | "includes `/data/auth/auth.db`, which `vault-core` may not open" |
| T44d1 (`plan/tasks/T44.md:640`) | "`/data/auth` is not 0700 and `vault-auth`'s (SCR-064)" |
| T30a, 1 and 3 (pull request 125) | "`backup --data <dir> [--keep <n>]`"; "**by name and only directly under `/data`**" |
| T44e3, 2 and 4 (pull request 125) | "`auth` 0700 `vault-auth`"; "Everything is made in `/data/.init` and moved into place last" |
| T45c, 2 and 6 (pull request 125) | "**`/data` is one volume,** and `vault-auth` mounts its subdirectory `auth`: `restore` moves `/data/auth` by a rename, which does not work between two volumes."; "restic from the newest `snapshots/backup-<time>`" |
| `plan/status/T44d1.md:38`; `plan/status/T22b5.md:49` | "`/data/auth` missing is a FAIL, so `init vault` has to make it."; "SCR-064 wants `/data/auth` with mode 0700" |
| `docs/company/decisions.md:157`; `scr/README.md:133` | the records of SCR-102: "`/data/auth` moves out of `/data`" |
| `crates/inkfoldmail/src/vault_files.rs` | `data.join("auth/auth.db")`, `data.join("auth")`, and the texts beside them: the only code on `main` that builds the path |
| `crates/inkfold-testkit/src/install.rs` (pull request 227, not on `main`) | `("/data/auth", AUTH, AUTH, 0o700)`: the harness of a test install makes the folder |

**The second half of the problem** (*worked out*; SCR-102 lists it under "Not checked"). A set under `/data/snapshots` lies below `vault-core`'s rule, and so does `replaced-<time>`, which holds the old `auth.db` until somebody removes it by hand. Only owner and mode (root, 0700) would keep `vault-core` out. An old login record is still a login record.

## 2. The options

**All of them share this.** The rights are those of SCR-075 and SCR-102: to open a file for reading or writing, list a directory, make and remove files, and truncate where the kernel has the right. Only the places differ. `vault-core`'s floor stays ABI 2 and `vault-auth`'s stays ABI 1 (SCR-099).

**What the floor gives.** The rights to read, write, list, make and remove are there from ABI 1 (*documented*), so "cannot open" holds on every supported kernel. Two limits:
- Truncating by path is governed from ABI 3, Linux 6.2 (*documented*). Below it, owner and mode refuse it.
- `chdir`, `stat`, `flock`, `chmod`, `chown`, `setxattr`, `utime`, `fcntl` and `access`: "It is currently not possible to restrict" (*documented*; landlock(7) and the kernel's text name the same calls). Owner and mode hold there too. So the claim is "cannot open or list", and not "cannot learn that it is there".

### (a) A folder beside `/data`, mounted at a path of its own

`vault-auth` gets `/auth`. `vault-core` keeps `/data` and every path in it. There are two ways to lay it out on the host.

**(a1) Two independent volumes.** `restore` moves things by renaming. *Documented* for `EXDEV`: "rename() does not work across different mount points, even if the same filesystem is mounted on both." So each volume needs its own `incoming`, `replaced` and half of each set. A set can then be half there, and each step of `restore` has a state in which one volume is done and the other is not.

**(a2) One folder on the host with three in it (recommended).**

```
<the vault's folder>/data     vault-core sees it as /data, and nothing else of this
<the vault's folder>/auth     vault-auth sees it as /auth, and nothing else of this
<the vault's folder>/backup   neither sees it
<the vault's folder>          the root tools and doctor see it whole, as /vault
```

`backup`, `restore`, `rollback` and `init` have one mount, so each rename and each hard link stays inside it. The sets, `incoming-<time>` and `replaced-<time>` all lie in `backup`, which is root's, 0700, and outside both views.

### (b) One volume, with `/data` split into two

`/data/core/` takes `system.db`, `accounts`, `snapshots`, `tls`, the reserve and the marks. `/data/auth` stays. `vault-core`'s rule is on `/data/core`. On the disk this is the same as (a2). What differs is the names: here every path of `vault-core` changes, and the login path and the contract do not.

### (c) Keep the folder, and rely on mounts alone

`vault-core`'s container gets `/data` with something empty mounted over `/data/auth`, or gets each of its paths as a mount of its own.

### Side by side

| | (a1) two volumes | (a2) one folder, three in it | (b) `/data/core` | (c) mounts only |
|---|---|---|---|---|
| **Rule of `vault-core`** | `/data`, as SCR-102 words it. Nothing of `vault-auth` is below it | the same | `/data/core` | `/data`, and it still covers the folder |
| **Rule of `vault-auth`** | `/auth` | `/auth` | `/data/auth` | `/data/auth` |
| **Who enforces it** | the kernel, by the program's own act, in every shape of B0.4 | the same | the same | the operator's Compose file. The program cannot do it: "Appropriate privilege (Linux: the CAP_SYS_ADMIN capability) is required to mount filesystems" (*documented*), and T45c gives both services `cap_drop: ALL`. SCR-075, decision 1, calls Compose "a second wall and not this one". Without containers (shape B) there is no wall |
| **Copies in sets, and what a restore puts aside** | covered only if each set is cut in two | outside both views | outside both views, if they move to a third folder | below the rule |
| **Compose** | one volume for each service, two for `admin` and `doctor` | one mount for each service. `admin` and `doctor` mount the whole folder | as (a2) | one volume and an empty mount over a part of it |
| **Backup: records and mail of one moment** | yes, both processes are stopped. But a set has two halves | yes, one set, one rename at the end | yes | as today |
| **Restore: records and mail stay together** | a crash can leave the volumes at different steps. One volume can be put back alone | one mark, one mount | as (a2) | as today |
| **Upgrade and rollback** | `rollback` to a `.open` folder touches `system.db` and `accounts` only, so nothing changes | the same | the same, with other paths | the same |
| **What a NAS operator sees** | two volumes or shares | one folder. Three lines in the Compose file name parts of it | one folder | one folder, and a line that looks useless and must not be deleted |
| **An existing test install** | stop, copy, change the file | stop, move two folders, change the file | stop, move everything but `auth` | nothing |
| **Texts** | as (a2), and a new `restore` | section 4 | B3.1, B5.5, SCR-064, 072, 075, 078, 079, 086, 099, 102; T16, T20, T28, T30, T32, T44, T45. No contract file | SCR-102, decision 3, becomes permanent |
| **Cost to honest operators** | two volumes that belong together | the engine must mount subfolders, and the three parts must lie on one file system | the same, but for the mounts: one volume in both containers would do | none, until the line is lost |

**Consistency, by the backup requests.** SCR-078, decision 1, makes a set while both processes are stopped and both locks are held: "all databases are from the same moment". (a2) and (b) keep that word for word. SCR-072's copies before a migration never held `auth.db` ("It is not in the folder"), so they are the same under every option.

## 3. Recommendation

**(a2)** (*judgment*, high confidence for the folder of its own, medium for the names).

1. The rule is the program's own and the kernel holds it, also where no container is.
2. `vault-core` keeps all its paths. SCR-072, 079 and 099 and the card T20 do not change.
3. The copies leave `vault-core`'s view together with the live file. A side effect: `vault-core` can no longer rename a backup set, which it can under SCR-078, because `/data/snapshots` is its own.
4. `restore` keeps its marks and its five steps, and the bytes of the manifest and its worked example do not change.
5. T28e1 is not built. Built after this, it never needs the view that depends on a feature, nor its two builds.

**Against it:** the root tools call the folder of the data `/vault/data`, and `vault-core` calls it `/data`. That can confuse in a runbook. Without containers something has to give the folders these names; systemd's `BindPaths=` "makes a particular file or directory available at an additional place in the unit's view of the file system" (*documented*). That shape comes later (T45).

**What would change it:** a wish for one name everywhere, inside and outside the containers. Then (b), at the price of the texts in its column.

**There is no second layout for an engine that cannot mount a subfolder** (*ruled by the CTO, 2026-12-30*). Such a host is not supported. That is one condition more on the choice of the vault's machine (section 6).

**Ruled by the CTO, 2026-12-30, as proposed:** the names `/auth`, `/vault`, `data`, `auth` and `backup`; the option `--vault <dir>` in place of `--data <dir>` for the tools that see the whole.

## 4. The changes

### Change 1: B3.1

- **Now** (`spec/SPEC.md:314`): "| `vault-auth` | `/data/auth/auth.db` | Unix socket to `vault-core` | tokio set, no capabilities |". SCR-064, change 1, makes the view "read-write `/data/auth`; make and remove its socket in `/run/inkfoldmail/auth-core`".
- **Proposed:** the view "read-write `/auth`; make and remove its socket in `/run/inkfoldmail/auth-core`".
- The row of `vault-core` follows change 5.
- **Proposed, one sentence under the table:** "Nothing of `vault-auth`, and no copy of it, lies below `/data`; backup sets, and what a restore puts aside, lie in neither view."
- **Why:** sections 1 and 3. The sentence binds later cards too, that of the sealed `ServerSetup` among them (O-33).
- **Invariants and tests:** none changes; tests 1 to 3.

### Change 2: B5.5, "Layout"

- **Now** (`spec/SPEC.md:583`): "/data/auth/auth.db"
- **Proposed:** "/auth/auth.db". Under the block: "`/data` and `/auth` are the folders `data` and `auth` of one folder of the operator's, on one file system. The folder `backup` beside them is root's, mode 0700, and holds the backup sets and what a restore brings in and puts aside. `vault-core` gets the first, `vault-auth` the second, and only the tools that run as root, and `doctor`, get the whole."
- **Why:** section 2, (a2).
- **Invariants and tests:** none; test 6.

### Change 3: `spec/auth.sql`, the first line (a contract file)

- **Now:** "-- auth.db, version 1. SQLite 3, one file: /data/auth/auth.db."
- **Proposed:** "-- auth.db, version 1. SQLite 3, one file." The place stands in B5.5 alone, as with `system.sql`, which names no path (SCR-102). *Alternative:* the new path in the comment.
- **`contracts.lock` changes** by this one hash. No table changes, and `auth.db` stays at version 1. `inkfold-authsvc` includes the file as its migration, and its test over the tables leaves out lines that begin with `--` (*read*).
- **Invariants and tests:** the present tests of `inkfold-authsvc`, unchanged; `cargo xtask contract-hash`.

### Change 4: SCR-064

- **Now** (lines 27 and 120): "`/data/auth` belongs to `vault-auth`, mode 0700."
- **Proposed:** "`/auth` belongs to `vault-auth`, mode 0700."
- Lines 113 and 115 take the path of change 1. Line 29, "until T28 nothing else keeps `vault-core` out of `auth.db`", is true again, with T28e1 for T28. SCR-062 gets a pointer in its status line, and its line 50 is answered in part: `vault-auth` can write a copy before version 2 below `/auth`. The form of that copy stays owed.
- **Why:** owner and mode stay as the second wall.
- **Invariants and tests:** test 1.

### Change 5: SCR-075, decision 4, the rows of `vault-core` and `vault-auth`

- **Now** (as SCR-102, change 1, has it): "**The rule on `/data` covers `/data/auth`: only its owner and mode keep `vault-core` out. It exists only in a build with the feature `test-install`; without it `vault-core` does not start (SCR-102, decision 3)**"
- **Proposed:** "**`vault-core` does not start if there is anything named `/data/auth` (SCR-104)**". The rest of the row stays, "files only" included.
- **Now** (line 48): "| `vault-auth` | read-write `/data/auth`; its socket |"
- **Proposed:** "| `vault-auth` | read-write `/auth`; its socket |"
- **Why:** nothing in the layout is below the rule any more. The check catches an install that was not moved, and a Compose file that gives `vault-core` the whole folder.
- **Invariants and tests:** tests 1 to 3.

### Change 6: SCR-102

| Part | Becomes |
|---|---|
| Decision 3, "The rule on `/data` is for files" | stays. Its reason, the renamed folder `auth`, falls away; a narrow view is still better |
| Decision 3, the check at each start (`lstat`, then two attempts) | **replaced:** at step 4, before `confine`, `lstat` of `/data/auth`. Only "not there" (`ENOENT`) lets the start go on. Everything else refuses, with one constant line that names the layout. It holds in every build. It opens nothing. *Its cost, as in SCR-102:* a `vault-core` that is taken over can make a plain file of that name, and every later start is refused until root removes it |
| Decision 3, "'For test installs only' is held by the build", and its cost | **ends.** The rule on `/data` is in every build. The sentence "no build of `vault-core` without the feature … can start" ends with the merge of T28e1 as section 4 has it. A release still refuses at step 6, because nothing unlocks its key (SCR-074, rule 1) |
| Decision 3, "The log says it" | **ends.** `vault-core`'s lines are those of the other processes |
| Change 1 | as change 5 here |
| Change 4 (what the operator is told) | the half-sentence "those of `vault-core` say that Landlock does not keep it out of `/data/auth` and that owner and mode do;" goes. What it says on UDP stays |
| Change 5 ("Order of refusals") | "in `vault-core`, `/data/auth` is there, or cannot be looked at; no Landlock;" |
| Change 9 (SCR-074, the feature in B4) | withdrawn: the text is again "and the three programs read disposable keys from standard input; never in a release (B10.4)" |
| Tests 3, 4 and 6 | replaced by tests 1 to 3 below |
| "To measure", 3 (the refused rename of `auth`) | falls away |
| O3 | answered by this request. **As a condition before real mail it is met when T22d3b, T28d, T28e1, T30a, T30b, T44e3, T45c and the follow-up of T44d1 are merged with it,** not when this text is accepted |

### Change 7: SCR-078 (its text is in pull request 125)

**The texts of SCR-078 and SCR-086 change in a pull request of its own, after 125 is merged, with a delta check** (*ruled by the CTO, 2026-12-30*). `<vault>` is the folder that the tool gets by `--vault`, in place of `--data` in every command: `backup`, `restore`, and `rollback` in both its forms.

| Part | Now | Proposed |
|---|---|---|
| S1 | "`vault-auth` on `/data/auth`" | "`vault-auth` on `/auth`". The tool locks `<vault>/data` and `<vault>/auth`, which are the same directories. **That a lock taken through one mount is seen through the other is a question that the design rests on;** it is to be measured first (the card T45f below) |
| S2, the set | "`/data/snapshots/backup-<YYYYMMDDThhmmssZ>/`, UTC, with the layout of `/data` below it" | "`<vault>/backup/backup-<YYYYMMDDThhmmssZ>/`, UTC. Below it lies what is in `<vault>/data`, and in `auth/` what is in `<vault>/auth`". **A path in the manifest stays what it was,** `auth/auth.db` among them |
| S2, what is left out | "by name and only directly under `/data`" | the same list, directly under `<vault>/data` and `<vault>/auth`. `backup` ends with an error if `<vault>/data/auth` is there: the two would meet in one name |
| S3 | blob files are hard links | unchanged: `data` and `backup` are in one mount. `auth.db` is copied and never linked |
| S4, S5 | "sync of `snapshots`"; old sets removed there | the same in `<vault>/backup`. `vault-core`'s own copies stay in `/data/snapshots` |
| S6 | "`/data/snapshots` is mode 0700 and `vault-core`'s … each `backup-<time>` in it is root's, 0700" | `<vault>/backup` is root's, 0700. The care about "a directory of a lesser id" stays for `rollback` to a `.open` folder |
| Decision 3, the marks | "`/data/auth/closing`" | "`/auth/closing`". The other marks stay in `/data` |
| Decision 3, steps 1, 3 and 5 | `incoming-<time>` and `replaced-<time>` in `/data` | **both in `<vault>/backup`,** each root's, 0700, so that one folder holds every copy of the login records. In each, `auth/` holds what belongs to `<vault>/auth`. **What is moved is the content of `data` and of `auth`, never the two folders themselves:** the lock of S1 is on the folder itself, and its owner and mode are what `init` sets and `doctor` checks. S5 touches only names of the form `backup-<time>`, so it leaves both alone |
| Decision 4, 1 | the same two folders | also in `<vault>/backup`. `rollback` to a `.open` folder does not touch `auth` |
| Decision 4, 2 | "`vault-core` can rename a folder in `snapshots`, so the name proves nothing" | that reason ends. The hash is still asked for: the operator can pick the wrong set, and a set can come from elsewhere |
| "Text for the spec", B3.1 and B5.5 | `/data/auth`, `/data/snapshots/backup-<time>` | the paths above |

**One new rule for steps 3 and 5: within `auth`, `auth.db` leaves first and comes last.** Today the folder `auth` moves by one rename, so its files arrive together. Now they move one by one.

- *Step 3:* `auth.db` out; sync of `<vault>/auth` and of its target; then the other files; sync.
- *Step 5:* `closing`; the other files; sync of `<vault>/auth`; `auth.db`; sync.
- *Why:* if `auth.db` were there without its `-wal`, `vault-auth` would open an incomplete database; without `closing`, an old one. With the rule it finds no `auth.db` and refuses, because a missing file is "never a new file" (SCR-062). The syncs keep the order after a power cut.
- *Within `auth` is enough:* `vault-core` does not start while `restoring` is there, whatever state `data` is in.
- *When it matters:* only after the tool was killed. While it runs it holds both locks, and `vault-auth` takes its own at step 7 of SCR-074, before it opens the database.
- *After that:* a `vault-auth` that started meanwhile holds its lock, and "go on" is refused. **The refusal names the service to stop,** `vault-core` or `vault-auth`, by the folder whose lock is held. In the Compose shape both services wait for `doctor --before-start`, and "no unfinished restore" is in its set *start* (SCR-086), so `vault-auth` does not start there.

**Before the first change,** `backup`, `restore` and `rollback` rename one empty file of their own from `<vault>/data` to `<vault>/backup`, and one from `<vault>/auth` to `<vault>/backup`. These are the renames that follow. If one fails, they remove the files, end, and say that the three folders must lie in one mount on one file system. The files have one constant name; a run that finds one from a killed run removes it first, and no set contains it.

*Invariants and tests:* SCR-078's own tests with the new paths; tests 4 and 5 here.

### Change 8: SCR-086 (pull request 125), the command lines

- **Now:** "inkfoldmail doctor --host vault --data /data --before-start", and the longer line with `--data /data`.
- **Proposed:** `--vault /vault` in place of `--data /data` in both.
- **Why:** `doctor` looks at both folders, and at the owners of all three. Its mount of the whole is read-only.

### Change 9: the cards

| Card | Change |
|---|---|
| **T22d3b**, 5 | the path `/auth/auth.db`. Until it is merged with this, `vault-auth` has no start at the new place |
| T28d, 1 and tests | the view `/auth`. "Refused" keeps `/data/system.db`, `/data/accounts` and a file made in `/data` |
| **T28e1** | deliverable 5 becomes the check of change 6. Tests 3 and 4 become tests 1 to 3 below. One build in the `musl` job for them and not two. E-1 is settled by this request. **It waits for the acceptance of this request, and for no measurement and no other pull request because of it:** test 1 lays the folders out itself |
| T30a, T30b | `--vault` for `--data` in `backup`, `restore` and both forms of `rollback`; change 7; tests 4, 5 and 8. They wait for T45f |
| T30c | the place of the mark. `found(directory)` takes the directory as a value already |
| T32, OP-11 | the path, and that `vault-auth` may write its copy below `/auth` |
| **The follow-up of T44d1,** a small card before T44e3 | `--data` becomes `--vault` in `crates/inkfoldmail/src/options.rs` (with the usage text), `src/main.rs`, `src/vault_files.rs`, `src/tests/arguments.rs` and `tests/binary.rs`, and in the card's objective (`plan/tasks/T44.md:626`). `vault_files.rs` looks at `data/…` and `auth/auth.db`; its merged tests change with it. **New lines, each a FAIL:** `data/auth` is there; `auth` is not 0700 and 47202's; `backup` is not 0700 and root's; the vault's folder is not root's, or somebody else may write in it; `replaced-*`, `incoming-*` or `snapshots/backup-*` lies below `data`; something directly in `data` belongs to `vault-auth`'s user, which is the login folder under another name |
| **T31a1** (pull request 227, open, read at `939ae212`; the lines named are unchanged at `34f81d00`), by a follow-up of that card, together with the one above | the harness of a test install makes `/data/auth`, 0700, and `auth/auth.db`. It makes `/auth` instead. Its `/data` has 0711 so that `vault-auth` can go through; that reason ends |
| T44e3, T44e1 | `init vault --vault <dir>` makes `data`, `auth` and `backup`. The half-made files lie in `<vault>/.init`, root's, 0700, and `.init-done` in `<vault>`, where T44e1 looks for it |
| T45c, 2, 5 and 6 | the mounts of (a2), in place of "**`/data` is one volume,**". `vault-core` gets no mount of `auth` or `backup`. `backup.sh` reads `backup/backup-<time>`, and the password file lies outside the vault's folder. `doctor` has the whole folder read-only, and its command is that of change 8. The README says that no tool of the NAS may copy the folder off the machine: `backup` holds password records in plain files (SCR-078, S6) |
| T44d4 | the command lines of change 8 |
| T20 | none. Its paths are all in `/data` |
| **T45f** (new; the id is proposed) | the measurements below |

**T45f: what the engine does with one folder and its parts.** A small card of its own. It waits for nothing of ours and not for T45c: a stock image (its digest from the CTO, as for T45c) and a small Compose file on the CI runner. It asks, and writes down the engine's version with each answer:

1. Can each of three containers mount one subfolder, or the whole, of one folder of the host, as (a2) has it? What happens if the subfolder is missing or misspelt?
2. **Is a lock on a directory, of the kind that `File::try_lock` takes, seen through the other mount?** One container holds it on `/auth`, and a second asks for it on `/vault/auth`; the same for `/data`; and each the other way round.
3. Do a rename and a hard link between `data` and `backup`, and a rename between `auth` and `backup`, work in the container that has the whole?
4. Does a running container's mount go on showing the old folder when the folder on the host is replaced? The design does not rest on the answer.
5. Can the whole be mounted read-only and still be read as `doctor` reads it?

**If the answer to 1, 2 or 3 is no,** T30a, T30b and T45c do not begin, and this request is read again. The runner is not a NAS: the same is tried once by hand on the machine that the CEO chooses (H7).

### An existing test install

None that runs is known: `vault-auth` on `main` refuses to start (*read*: `crates/vault-auth/src/main.rs`). Pull request 227 brings the first code that makes the tree, on a machine that is thrown away; nothing of it has to be moved. Somebody who has made the tree by hand does this once, as root, with both processes stopped:

1. Make the vault's folder, root's, mode 0755. Rename the old folder into it as `data`.
2. Rename `data/auth` to `auth`, beside `data`. Owner and mode stay.
3. Make `backup`, root's, mode 0700. Move sets, `incoming-*` and `replaced-*` from `data` into it, or delete them: they hold login records.
4. Change the Compose file and start.

If step 2 is forgotten, `vault-core` refuses with its line and `vault-auth` finds no database. Neither makes a new one. **Going back to an older program** means the same steps backwards; no byte in a file changes.

## 5. Tests

On a real kernel, in the `musl` job on both processors, with the real UIDs 47201 and 47202. Each prints the ABI that it found.

1. **`the_login_folder_cannot_be_opened` (T28e1).** A child of the test calls `vault-core`'s `confine()` and then tries, on `auth` as (a2) lays it out, a sibling of its data folder under one parent: list it; open `auth.db` for reading and for writing; make a file; remove one; rename `auth.db` into `/data`; open it through a symbolic link that lies in `/data`; open it as `/data/../auth/auth.db`; open it relative to the folder, which the child had entered or opened **before** `confine()`. Each has to be refused. The last one is worked out and not documented in so many words: the rule should go by where the file lies and not by the way to it. The rename may answer `EXDEV` and not `EACCES` (SCR-099, test 3), so the test takes both there.
   - **A hard link** of `auth.db` into `/data` ends the child with `SIGSYS`: the call is not on the list, as in SCR-099, test 3. That shows the filter and not the view. It matters because a second name below the rule would open the record.
   - **The folder and the file are open to everybody in this test (0777, 0666),** and the same calls without `confine()` succeed first. Otherwise owner and mode would answer, with the same `EACCES`, and the test would show nothing about Landlock.
   - A second round with the right owner and 0700.
   - Truncating by path: refused from ABI 3 on. Below it the first round prints that Landlock does not refuse it, and the second shows that owner and mode do.
2. **Why the start refuses (T28e1).** The same open file placed in `/data/auth`: confined, `vault-core` *can* open it. This shows that the check of test 3 is needed and that test 1 measures the place.
3. **The check at the start (T28e1).** With a folder, a plain file, a symbolic link or a dead link named `/data/auth`: the constant line, a failure code, and nothing opened. Without it, the start goes on, with the feature `test-install` and without it; without it, it then ends at step 6 with that step's line. An answer other than `ENOENT` is refused, shown by a function that takes the number of the error.
4. **No copy below `/data` (T30a, T30b).** After `backup`, `restore`, a second `restore` and a `rollback` to a `.open` folder: no file named `auth.db` exists below `<vault>/data`, and the live one has one name (link count 1).
5. **Order and crashes (T30b).** A kill at each step of `restore`, then a start of `vault-auth` alone: it refuses, or it finds a whole `auth.db` and, if that is the restored one, `closing` beside it. The same with the writes since the last sync lost, as far as the test can make that. With that `vault-auth` running, the second run of `restore` is refused, changes nothing and names `vault-auth`; after it is stopped, the second run ends the same. `doctor --before-start` fails while the mark is there. With `auth` on another mount: refused, and nothing changed. **`incoming-<time>` and `replaced-<time>` are root's, 0700, in `<vault>/backup`,** also after a kill.
6. **The images (T45c).** From the container of `vault-core`: no `/auth`, no `/vault`. From that of `vault-auth`: no `/data`. With the whole folder mounted as `/data` by mistake, `vault-core` refuses.
7. **`vault-auth` works in `/auth` under its own sandbox:** T28d's tests, with the path.
8. **The lock through two mounts (T30a, in the images of T45c).** `backup` and `restore` are refused while `vault-core` alone, and `vault-auth` alone, holds its lock, each service through its own mount and the tool through the whole.

*By hand:* add a rule on the login folder to `vault-core`'s view, and take out the check of `/data/auth`. Each must fail a test.

## 6. Costs, what is not solved, and what is the CEO's

**Costs**
- One more path to know, and two names for one folder (section 3).
- SCR-078 and SCR-086 are read once more, in a pull request after 125. The option `--data` and its tests change on `main`, and the harness of T31a1 after it.
- `auth` moves file by file in a restore and not by one rename. The rule of change 7 answers that, and it is one more thing to test.
- T30a, T30b and T45c wait for the answers of T45f.
- T28e1 waits for this decision. In exchange its temporary form is never built.

**Not solved**
- **What `vault-core` may ask.** It reaches `vault-auth` through the socket. If it is taken over it can still set a password for a member with a live token, use the devices' guesses (SCR-064, decision 1; SCR-103, accepted), and set `revoked` back in `system.db`. This request closes the file and not the conversation.
- **Root,** and whoever holds the disk.
- **A folder that is put back by hand,** or from a snapshot of the NAS, whole or in part. Old passwords and tokens then work again, or records and devices do not match, and nothing notices. **It is not a supported restore:** the decisions log has, on 2026-12-30, "The vault is restored only with the project's tool. A NAS snapshot of the data folder is not a supported restore." (in pull request 230, not on `main`). SCR-078, decision 5, which becomes SCR-087, is what would notice it.
- **Files opened before `confine()`** are not under the rules (*documented*: "Files or directories opened before the sandboxing are not subject to these restrictions."). And descriptors can be passed "between processes, keeping their Landlock properties" (*documented*). So two things rest on our code and the service files, and not on the kernel: **`vault-auth` never sends a descriptor over `auth-core`, and `vault-core` is started with no descriptor of anything below `/auth`.** `vault-core` itself opens nothing there, and the check of change 6 is an `lstat`.
- **`doctor` and the root tools see the whole.** `doctor` runs before each start, as root, and opens `system.db`, a file that `vault-core` writes. A fault in reading it would be a way from `vault-core` to the login records. Its mount is read-only, which limits the harm and does not end it.
- **A mount that an operator adds below `/data`** under another name than `auth`. The rule would cover it. `vault-core` cannot add one itself: "Threads sandboxed with filesystem restrictions cannot modify filesystem topology" (*documented*).

**The CEO's.** Nothing here is money, an account or public. Two things for his list:

1. One plain sentence: **"The vault keeps its files in one folder with three parts: mail, logins and backups. Copies that leave the machine are made by the project's backup command, and the vault is put back only by the project's restore command, never by copying a part, or the whole folder, by hand or from a snapshot."**
2. One condition more on the choice of the vault's machine (H7), beside the kernel's version: **its container engine mounts subfolders of one folder, and the three parts lie on one file system.** A machine that cannot do that is not supported.

## Effects elsewhere

**In this pull request:** a pointer in the status lines of SCR-062, 064, 074, 075 and 102, the entry in `scr/README.md`, and the rows of `docs/plan.md`: T28e1 no longer waits for a decision, T28d and T22d3b take the new path, and rows for T45f and the follow-ups of T44d1 and T31a1.

Elsewhere:

- **`spec/auth.sql` and `contracts.lock`** (change 3): a commit of the CTO's own.
- **`docs/company/decisions.md`:** a row, which says that the first condition of SCR-102's row is decided and when it is met (change 6), and carries the condition on the machine (section 6).
- **The rows and cards that name this request in pull request 125 (T44e3, T45c, T45d, and SCR-078, "Effects elsewhere", 5 and 7)** follow in the pull request after it.
- **T44's follow-up part of T44d1** (pull request 125): its line "backup" "counts only `backup-<time>` below `snapshots`". It counts below `backup` instead.
- **The status files** of T44d1 and T22b5 are records of their day and stay.
- **SCR-103** (accepted, pull request 224, not yet on `main`) is about what `vault-core` may ask, and shares no line with this request.

## What this does not change

**B1.3:** "x86-64 and aarch64 OCI images, non-root, read-only root filesystem, `cap_drop: ALL`". It names no volume and no path. That the service `admin` runs as root is T45c's and SCR-078's, and is not changed here.

The tables of `auth.db`, `system.db` and the accounts. The manifest's bytes and example. SCR-072's copies and their folder. SCR-099's floors and its right on `/data/accounts`. The health socket and the calls of `edge-smtpd` (SCR-102, decisions 1, 2, 4 and 5). Each socket, frame, UID and the order of the start. The edge.

## Open questions

All six of the first version are ruled by the CTO, 2026-12-30. None is open.

| # | Question | Ruling |
|---|---|---|
| O1 | The layout | (a2), and no second layout for an engine that cannot mount subfolders |
| O2 | The names `/auth`, `/vault`, `data`, `auth`, `backup`, and `--vault` | as written |
| O3 | Does `spec/auth.sql` name a path? | no |
| O4 | When do SCR-078 and SCR-086 change? | in a pull request of its own after 125 is merged, with a delta check |
| O5 | Who changes `vault_files.rs`? | a small follow-up card of T44, with the paths of T31a1 |
| O6 | Is the backup half accepted with the rest? | yes |

## Not checked

- Nothing ran: no refused opening, no mount, no lock on one directory seen through two mounts, no container.
- *To be measured by T45f, and then on the chosen machine:* the five questions of change 9. No answer is assumed to be known.
- SCR-086 was read in part: its head, decision 1 and a search for the folders. Of B10.5 only the lines on deployment.
- **SCR-099 names a published kernel fault** about "disconnected directories under bind mounts", and leaves open whether it can happen here. The kernel's own page has it as "Erratum 3: Disconnected directory handling": "it was possible to widen access rights through rename or link actions involving disconnected directories". Under (a2) a restore moves folders out of the part that `vault-core` has mounted. It does so only while `vault-core` is stopped and its lock is held, so no confined process is there (*worked out*); that is a second reason to measure the lock (T45f, 2). The question of SCR-099 stays open.
- Which NAS has which kernel (SCR-075). This request needs no newer one than SCR-099 does.
- The places in section 1 were found by searching `main` and pull request 125 for `/data/auth`, `auth.db`, `--data`, `snapshots` and `replaced-`. Pull request 227 was searched for its paths. The texts of the other open pull requests were not read whole.
