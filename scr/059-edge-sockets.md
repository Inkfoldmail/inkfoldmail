# SCR-059: The Unix sockets of `edge-keyd` and `edge-spool`

- Status: **Accepted by the CTO under the CEO's delegation, 2026-12-29**, after an independent check (Opus 5.6) whose five fixes are in the text, and the CTO's own read of the whole request. `spec/SPEC.md` is not edited here. **Nothing ran on Linux:** see "Owed"
- **Amended on 2026-12-30, accepted by the CTO under the CEO's delegation:** beside S1, the spool, `/var/spool/inkfoldmail`, belongs to `edge-spool` (47105), mode 0700. It is no socket directory, so S1's table gains no row; card T45b makes it and `doctor` checks it (card T44d4c).
- Date: 2026-12-29
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B3.1, the rows of `edge-smtpd`, `edge-keyd`, `edge-spool` and `edge-out`, and the sentence under the table
- Protected parts touched: none (B3.1 is not in B0.9's list, as SCR-055 found). INV-2 and INV-8 are applied and not changed
- Human review needed: none beyond the CTO. No cryptography
- Sources, **accepted**: B2.2, B3.1, B3.2, B5.4, B10.5; SCR-051, Part 3; SCR-055, change 5; the CTO's rulings on T15g, 2026-12-29, whose row goes into the decisions log together with this request's
- Sources, **no authority**: card T13, OP-17 (branch `95-t13a-keyd`), which this request replaces; card T15, OP-6
- Sources, **outside**: the table "What was looked up"

*Quoted* is from the source named. *Worked out*, *judgment* and *recalled* are what they say. The author ran nothing. *The check* is the independent one; what it ran, it ran on macOS.

## Summary

B2.2 has the processes of the edge talk "over Unix sockets", and B3.1 gives `edge-keyd` and `edge-spool` no directory in which to make one. T13's OP-17 recommends that the service manager makes the sockets and passes them in. This request decides the other way: **each daemon binds its own sockets, in directories that the deployment has made**; and it says who owns what, what happens to a file that a crash left, and how each side knows the other.

## Why the daemon binds

| | The service manager passes the socket in | The daemon binds (**chosen**) |
|---|---|---|
| B3.1 | No change | Changed here |
| Compose (B10.5) | The Compose specification has no field for it | Works: a volume that two containers share |
| `#![forbid(unsafe_code)]` | Safe only for a socket passed as descriptor 0, 1 or 2. `edge-keyd` needs three sockets, and its log needs descriptor 2 | Nothing special |
| Does the caller know the daemon? (S6) | At first the socket has the manager's credentials. The daemon can call `listen` again and put in its own, but a connection that was already waiting keeps the old ones (*worked out* from the kernel source) | The credentials are the daemon's from the first connection on |
| While the daemon is down | Callers wait in the queue | Callers are refused at once, and `edge-smtpd` says "try later" |

The first three rows decide. The fourth alone would not.

## The rules

- **S1. The directory. The deployment makes it before the start, and the daemon never does.** One for each pair of daemon and caller:

  | Directory | Daemon, owner | Caller, group |
  |---|---|---|
  | `/run/inkfoldmail/spool-smtpd` | `edge-spool` | `edge-smtpd` |
  | `/run/inkfoldmail/keyd-smtpd` | `edge-keyd` | `edge-smtpd` |
  | `/run/inkfoldmail/keyd-out` | `edge-keyd` | `edge-out` |
  | `/run/inkfoldmail/keyd-spool` | `edge-keyd` | `edge-spool` |

  These are the pairs that accepted text or a ruling has today. A new pair is a new row here and in B3.1, by the request that brings its frames.

  Mode 0710: the owner makes and removes files, the caller can only pass through, nobody else gets in. `/run/inkfoldmail` belongs to root, mode 0755. The socket in each is named `socket`. (Names and modes: *judgment*.)
- **S2. The daemon checks the directory and does not repair it.** By `lstat`, so that a link is not followed: it is a directory; its owner is the daemon's UID; its group is the caller's GID; its mode, all twelve bits (`& 0o7777`), is 0710. Else the start fails.
- **S3. A file left by a crash.** The daemon opens each of its directories and takes an exclusive lock on it (`File::try_lock`), and keeps it until the process ends. **If the lock is not given, for whatever reason, the start fails:** held by another, or not supported by the file system. All its directories are checked and locked before the first file is touched. With the lock held no other daemon serves this directory, so a *socket* that lies there is a dead one and is removed. The daemon looks with `lstat`: anything else of that name, a link to a socket included, fails the start and is kept. At the end nobody removes the file. `edge-spool` takes the spool's lock first.
- **S4. The file.** `bind`, then mode 0666. The directory is the wall. Without this step the `umask` decides, and a common one shuts the caller out, because Linux asks for the right to write.
- **S5. The daemon knows the caller by the kernel's UID** and by nothing else, before it reads a byte (T13a, T15f). The UIDs and the GIDs are constants of the edge image (the UIDs: ruled, T15g, OP-11). No two UIDs are the same and no two GIDs are, and none is 0 or 65534; a test holds that. One socket serves one role: on `keyd-smtpd` only `edge-smtpd` is served.
- **S6. The caller knows the daemon in the same way.** After `connect` and before its first byte it asks for the UID of the other side. If it is not the daemon's, the caller closes and treats the daemon as absent. SCR-051 asks for this: "the session should know that it speaks to the real spool, since a false `Stored` loses mail." It has a second use: if `edge-spool` is taken over and puts a link to `edge-keyd`'s socket at its own path, `edge-smtpd` closes.

**What this does not stop:** root on the edge, and a process that has taken over the daemon's own UID.

## Changes

### Change 1: B3.1, four rows

| Process | Column | Now | Proposed |
|---|---|---|---|
| `edge-smtpd` | Filesystem view | "read Directory, KeyBundles, spam model" | "read Directory, KeyBundles, spam model; connect in `/run/inkfoldmail/spool-smtpd` and `keyd-smtpd`" |
| `edge-keyd` | Filesystem view | "read the sealed key file" | "read the sealed key file; make and remove its sockets in `/run/inkfoldmail/keyd-smtpd`, `keyd-out` and `keyd-spool`" |
| `edge-spool` | Filesystem view | "read-write `/var/spool/inkfoldmail`" | "read-write `/var/spool/inkfoldmail`; make and remove its socket in `/run/inkfoldmail/spool-smtpd`; connect in `keyd-spool`" |
| `edge-out` | Filesystem view | "read-write `/var/spool/inkfoldmail-out` (ciphertext)" | the same, and "; connect in `/run/inkfoldmail/keyd-out`" |
| `edge-out` | Network | "25 out, DNS, `wg0`" | "25 out, DNS, `wg0`, Unix sockets" |

- **Why the last row:** B5.4 has `edge-out` ask `edge-keyd` "over a Unix socket", and its row does not allow one.

### Change 2: B3.1, the sentence under the table

- **Now:** "Each process runs under its own UID."
- **Proposed:** "Each process runs under its own UID and its own group. The UIDs and GIDs of the edge are fixed in the edge image; none is 0 or 65534. Before the start the deployment makes one directory for each pair of a listening daemon and its caller: owner the daemon, group the caller, mode 0710. The daemon checks owner, group and mode, locks it, removes a socket that a crash left, and binds. Each side checks the UID of the other with `SO_PEERCRED` before its first byte."

## Tests

| # | Test | Expected |
|---|---|---|
| 1 | S2: the directory is missing; is a link; is a file; has another owner (needs root); has mode 0750, 0711, 0730; has another group; has mode 2710 (both need root) | The start fails, and nothing was changed |
| 2 | S3: a child is killed while it listens, then a second one starts | It serves |
| 3 | S3: two at the same time | The second fails; the first still serves on its path |
| 4 | S3: a file, a link to a live socket or a directory lies at the socket's path | The start fails, and it still lies there |
| 5 | S4: `umask` 077 and 000, each in a child | Mode 0666 both times |
| 6 | S5: the constants | No two UIDs are the same, no two GIDs are; none is 0 or 65534 |
| 7 | S5, **real UIDs** (needs root, in the `musl` job as T13b1 plans it) | The caller is served. A second UID in the caller's group connects and gets zero bytes. A third cannot connect |
| 8 | S6: a listener under another UID stands at the path (needs root) | The caller sends no byte; a session gives a temporary refusal and never `250` |

**By hand:** remove the file before the lock is taken; leave out the mode; ask for the UID after the first write. Each must fail a test.

## Which card builds what

| Card | Part |
|---|---|
| T15g2 | S2 to S5 in `edge-spool`; tests 1 to 7. It waits for T15g1; this request is accepted |
| T13b2 | The same in `edge-keyd`, a copy (ruled, T15g, OP-8). T13a's `Callers` gains the third role; which operation it gets is that card's or T15b's (ruled, OP-10). `serve` gets the one role of its listener; any other UID, also one with another role, is closed without a byte |
| T12c4 | S6 in `edge-smtpd`, for the spool; test 8 |
| The caller's half of each key operation (T12c2 for TLS, T24 for DKIM, T15g3 for the link's key) | S6 towards `edge-keyd`. The UID comes from tokio's `UnixStream::peer_cred`, asked before the stream is turned into a `std` one. No new crate |
| T28 | Landlock and seccomp for these paths and calls. The start needs `chmod`, `unlink`, `bind` and `listen`. From Landlock ABI 9 on a rule can limit `connect` to a path (`LANDLOCK_ACCESS_FS_RESOLVE_UNIX`); below that it cannot (*read* by the check) |

## Request to the human, for `deploy/`

- **systemd:** one `tmpfiles.d` line for each directory, such as `d /run/inkfoldmail/spool-smtpd 0710 <uid of edge-spool> <gid of edge-smtpd> -`. **Not `RuntimeDirectory=`:** it gives the directory the service's own group, removes it at each stop, and changes the owner of one that exists. With `ProtectSystem=strict` the daemon needs `ReadWritePaths=` for its directories; a caller needs nothing. One line more for the parent: `d /run/inkfoldmail 0755 root root -`. No `PrivateUsers=` in these units: it shows every other UID as 65534.
- **Compose:** one named volume for each directory, `driver: local` with `type: tmpfs`, `device: tmpfs` and `o: uid=…,gid=…,mode=0710`, mounted into the two containers and no other. Not the `tmpfs:` field, which containers cannot share. Each mount has `nocopy: true`, and the image does not contain these directories. No `userns-remap` on the engine, or `userns_mode: host` for these containers: `uid=` and `gid=` are numbers of the host.

- **Why the last settings:** without them the directory gets another owner, group or mode, or the callers another UID (the check: *read* in the source of Docker's engine and in systemd.exec, the rest *worked out*). Each fails closed: no mail is lost and no stranger is served, but the edge takes no mail.

## What was looked up

Read on 2026-12-29. "Held" and "did not hold" are about what T15g's draft said from memory.

| Statement | Source, *quoted* | Result |
|---|---|---|
| Compose cannot pass a socket | The Compose specification (`spec.md` and its JSON schema on `main`): searched for "activation", "LISTEN_FDS" and "file descriptor", no hit. The only field about a socket for a service is `use_api_socket`, for the engine's own | **Held**, as an absence. *New:* Podman can pass one into a container ("Socket activation of containers"), so this is about Compose and not about containers |
| `std` cannot take a passed descriptor without `unsafe`, but for standard input | Source of the pinned 1.100.1 (commit 20ddd0171): `impl From<OwnedFd> for UnixListener` is safe (`os/unix/net/listener.rs:352`); `unsafe fn from_raw_fd` (`os/fd/raw.rs:114`); `impl AsFd for io::Stdin` and `try_clone_to_owned` are safe (`os/fd/owned.rs:486`, `:114`). systemd.exec: `socket` needs the unit "to specify a single socket only"; `fd:name` connects "a specific, named file descriptor" | **Held in the main point, too narrow:** standard output and standard error work in the same way, so up to three, one of which is the log |
| `SO_PEERCRED` shows a caller who called `listen` | unix(7): "The returned credentials are those that were in effect at the time of the call to connect(2), listen(2), or socketpair(2)." | **Held** |
| With a passed socket S6 cannot work | Linux `net/unix/af_unix.c`, `unix_listen`: a second `listen` on a listening socket is allowed and sets the credentials anew | **Did not hold.** It can work, except for connections that wait already |
| `connect` needs the right to write on the file, and the `umask` applies | unix(7): "connecting to a stream socket object requires write permission on that socket"; "The socket file has all permissions enabled, other than those that are turned off by the process umask(2)"; sockets "honor the permissions of the directory they are in" | **Held** |
| A file that is left makes `bind` fail | unix(7), `EADDRINUSE`: "The specified local address is already in use or the file already exists." A socket "must be deleted by the caller when it is no longer needed" | **Held** |
| The lock ends with the process | flock(2): released "when all such file descriptors have been closed"; `File::try_lock` calls `flock` on Linux (`sys/fs/unix.rs`) | New; `inkfold-spool` locks its root in the same way. The check ran two starts with a pause between look and removal: with a trial `connect` both came up and one was deaf; with the lock one was refused |
| 65534 stands for an unknown UID | user_namespaces(7): "the default value for the overflow user ID (group ID) is 65534" | **Held** |
| `RuntimeDirectory=` could make S1's directory | systemd.exec: the directories "will be owned by the user and group specified in User= and Group="; with another owner "all files and directories below … will have their file ownership recursively changed"; by default "always removed when the service stops" | It cannot, hence `tmpfiles.d` |
| `ProtectSystem=strict` covers `/run`, and does not hinder `connect` | systemd.exec: "the entire file system hierarchy is mounted read-only, except for … /dev/, /proc/ and /sys/"; read-only options "do not affect the ability for programs to connect to and communicate with AF_UNIX sockets" | Used above |
| Containers cannot share the `tmpfs` field | Docker, "tmpfs mounts": "you can't share tmpfs mounts between containers". `docker volume create` shows a `tmpfs` volume with `o=size=100m,uid=1000` | Used above. The kernel's `tmpfs` takes `mode`, `uid` and `gid` (`tmpfs.rst`, *read* by the check) |
| The own UID by `std` | `UnixStream::peer_cred` in `std` is unstable (issue 42839) | Not needed: the UIDs are constants, and S2 compares the owner |

## What this does not change

INV-2; the frames of SCR-051; the link (SCR-055). B3.2's order of starts: a caller that comes too early is refused and tries again.

## Effects elsewhere

T13's OP-17 and T13b's OP-B2 are answered. T15g, part 3, points here. The rulings on T15g had no row in the decisions log; they get one with this request. SCR-055's network column for `edge-spool` stays; T28's row there, "`edge-spool` connects and never listens or accepts", is about `wg0` only.

## Rulings

By the CTO, 2026-12-29 (*judgment*, under the CEO's delegation).

1. **The daemon binds, and T13's OP-17 falls.** An edge that never runs under Compose, together with a new crate for passed descriptors, would open this again.
2. **A lock on the directory,** in place of a trial `connect`. It closes the gap between two starts at the same moment, and both daemons get the same code.
3. **One directory for each pair.** In T13a a refused connection holds up the next one until the audit has it, so strangers must not be able to connect at all.
4. **Exactly mode 0710,** and no "0710 or stricter": 0700 would shut the caller out in silence. With the group checked too (S2), a wrong deployment is seen at once.

## Owed

- **Test 7 on Linux,** with real UIDs and GIDs, in the `musl` job, and with it the other cases that need root (tests 1 and 8).
- **One real start under Compose and one under systemd,** with the settings of "Request to the human": the owner, group and mode that the daemon finds; a restart of each side alone; under Compose also that the engine can mount into a read-only image that does not contain the directories.

Both before real mail (*judgment*). Neither holds up the build of T15g2 or T13b2.

## Row for the decisions log

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| 2026-12-29 | **SCR-059 accepted: the Unix sockets of `edge-keyd` and `edge-spool`.** Each daemon binds its own sockets, in one directory for each pair of daemon and caller, four today. The deployment makes the directory: owner the daemon, group the caller, mode exactly 0710. The daemon checks owner, group and mode, locks every directory before it touches a file, removes a socket that a crash left, and binds; without the lock it does not start. Each side checks the other's UID before its first byte. The UIDs and GIDs are constants of the edge image. B3.1 changes in four rows and one sentence. | CTO | B3.1 gave neither daemon a place for a socket, and Compose has no field to pass one in. An independent check (Opus 5.6) asked for five fixes, all taken; the CTO read the text whole. *Run* by the check on macOS: with a trial `connect` two starts at once can both come up and one is deaf; with the lock one is refused. | Sockets made by the service manager and passed in (T13, OP-17). | Nothing ran on Linux. Owed: the test with real UIDs in the `musl` job, and one real start under Compose and one under systemd. |

## Not checked

- On Linux: no socket, lock, container, systemd unit, `tmpfs` volume or second real UID or GID. The check ran the start rules on macOS; mode 2710 could not be tried there.
- Podman, rootless Docker, SELinux and AppArmor labels, access control lists.
- *Recalled:* that the kernel shows the same UID in two containers of one user namespace.
- The pages are those of the newest version of each project, not of the version on the edge host, which is not chosen.
