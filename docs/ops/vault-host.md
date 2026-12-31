# The vault host

Part of the [deployment plan](README.md). The vault runs in containers on a NAS or a small server at home or in an office; "the machine" below. **Nothing here is set up yet. The real image and Compose file are card [T45c](../../plan/tasks/T45.md)'s and go under `deploy/`; this page says what they must achieve.**

Every program behaviour on this page is what a text asks for. Most of it is not built; the [README](README.md) names the cards.

**T45c is older than one change.** It still describes one volume `/data` with the logins inside. [SCR-104](../../scr/104-the-login-records-leave-data.md) moves them out. It is accepted; `vault-auth` uses the new path (pull request 271); the test-install harness and the `--data` option still have the old form (cards T31a1's follow-up and T44d1a, the latter named in pull request 306). This page follows SCR-104.

## 1. What the machine must have

| What | Value | Source |
|---|---|---|
| Kernel | Linux 5.19 or later with Landlock **switched on**, or `vault-core` does not start. A container brings no kernel of its own | SCR-099; T45c |
| Kernel, better | From Linux 6.7 the sandbox limits TCP ports too; UDP ports only from Linux 7.2 | SCR-102 |
| Container engine | can mount **subfolders** of one folder into different containers, and keeps the fixed user numbers of section 2. A machine that cannot is not supported | SCR-104, section 6; SCR-064, open point 1 |
| Disk | one local file system for the whole folder of the vault | SCR-104; "local" is *judgment*: no network share |
| Memory | 120 MB + 1.5 MB for each open account, at most 500 MB at 250 accounts | B1.3 |
| Clock | chrony with NTS, offset under 1 s | B3.3, B5.9 |
| Home router | no open port | SCR-055; T45c |

Disk encryption of the machine: the storage decision leans on it, but no text requires it (H2). *Recommended* (*judgment*): on.

## 2. Users

| Program | UID and GID |
|---|---|
| `vault-core` | 47201 |
| `vault-auth` | 47202 |
| `inkfoldmail-admin`, for commands to a running vault | 47203 |
| the tests' stranger; keep it free | 47204 |
| the operator's group, which may read the vault's health; a group without a user | 47205 |

Source: SCR-074, part 3; 47205 is ruled by the CTO, 2026-12-30 (card [T20](../../plan/tasks/T20.md)). The engine must not translate user numbers (no `userns-remap`), or the programs do not recognise each other (SCR-059, SCR-064).

## 3. Folders and volumes

One folder of the host, here called `<vault>`, with three parts on **one file system and one mount** (SCR-104):

| On the host | Owner, mode | `vault-core` sees | `vault-auth` sees | Root's tools and `doctor` see |
|---|---|---|---|---|
| `<vault>` | root, 0755 (SCR-104, "An existing test install") | – | – | `/vault` |
| `<vault>/data` (mail) | 47201, 0755 (T44e3, written before SCR-104) | `/data` | **nothing** | yes |
| `<vault>/auth` (logins) | 47202, 0700 | **nothing** | `/auth` | yes |
| `<vault>/backup` | root, 0700 | **nothing** | **nothing** | yes |

`init vault` makes them (card T44e3); nobody makes them by hand. `vault-core` refuses to start if anything named `auth` lies in its `/data` (SCR-104, change 5).

Outside that folder:

| What | How | Source |
|---|---|---|
| `/etc/inkfoldmail` (configuration, owner's public key, install id) | root's, read-only in every container | SCR-033; T45c |
| `/var/lib/inkfoldmail/<program>` | one lasting volume for each program, 0700. It survives a new container and is **in no backup** | SCR-033; T45c |
| `/run/inkfoldmail/auth-core` | in memory, 47202 : 47201, exactly 0710 | SCR-064, SCR-059 |
| `/run/inkfoldmail/vault-health` | in memory, 47201 : the operator's group, exactly 0710 | SCR-102, decision 4 |

## 4. The containers

| Service | User | Network | Rights | Order |
|---|---|---|---|---|
| `doctor` with `--before-start` | root | none needed | one right: read past file modes | first; the others wait until it has ended with 0 |
| `vault-auth` | 47202 | **none** | none | second |
| `vault-core` | 47201 | section 5 | none | third |
| `admin` (backup, restore, rollback, first set-up) | root | none | three rights over files | never by itself, only by hand |

Source: T45c, items 2 to 5; B3.2; SCR-086, decision 1. For `vault-auth` and `vault-core` also: read-only image, no new privileges, all capabilities dropped, at least 8,192 open files (B5.5), 500 MB of memory to start with (*judgment* in T45c), restart always.

Not from an accepted text: which rights `doctor` and `admin` need exactly; T45c measures them.

**Today a release of the vault refuses to start.** Its keys at rest (O-31) and what unlocks the login secret after a restart (O-33) are open (SCR-074).

- **NOT SPECIFIED:** the base image and its digest. Owed by: the CTO at gate G3.
- **NOT SPECIFIED:** whether an operator may put in a new image by hand while there is no signed update (INV-15, FR-18). T45c is held for it. Owed by: the CTO, a request of its own.

## 5. The port for clients, and why no reverse proxy stands in front

| Port of the vault | For | Published on | Source |
|---|---|---|---|
| 7443 | the edge's mail connection | the WireGuard address **only** | B3.1; SCR-055; T45c |
| 8443, the port of `client.listen` | the members' apps. In private-network mode they dial 443, and the deployment maps that to this port (SCR-112, decision 5) | the WireGuard address (T45c, item 4). Where the private network's 443 is offered: **NOT SPECIFIED**, below | B3.1; T45c, item 4; SCR-112, decision 5 |
| 8444 | the web page, only if switched on | the WireGuard address **only** | SCR-079, SCR-082 |

Out: 443, to the certificate authority and the push relay (B3.1).

**No reverse proxy may stand in front of any of them.** If the machine has one for other services, it gets no entry for the vault's names (T45c, item 4):

1. The proxy would end TLS and see logins and tokens. Nothing between the gate and `vault-core` may end TLS (INV-13).
2. In public mode the vault checks the certificate of the member's **device** in the TLS handshake (B5.11). Behind a proxy it sees the proxy.
3. The certificate for the web page is proved inside the TLS handshake (TLS-ALPN-01, SCR-079), which a proxy answers itself.
4. The gate puts the client's address in front of the connection (SCR-082); a proxy would replace it.

The ports are published on the tunnel's address, never on "all addresses" (T45c, item 4). The private network's 443 of SCR-112, decision 5, is the one thing more, and no card has it yet.

- B3.1 names "tailnet 443 or `wg0:8443`" for the apps. SCR-112, decision 5 (accepted, for test installs only), rules it: `vault-core` binds the port of `client.listen` and no port below 1024; in private-network mode the client dials 443, and the host or the container maps the private network's 443 to that port. T45c, item 4, is older and has no such mapping. Where the two differ, this page follows SCR-112.
- The certificate and key that the vault shows to the apps, **in a test install only** ([SCR-112](../../scr/112-the-key-of-the-client-listener.md), accepted, not built): the key comes on standard input and the certificate stands in the signed configuration. A test install has no mapping: its client dials `client.listen` itself (SCR-112, decision 5).
- **NOT SPECIFIED:** the mapping of 443 on a real host: on which address of the private network it is offered, and whether the host or the container makes it. SCR-112 does not accept making it on a real host, and did not look at how a client on the private network reaches a port that is published on the WireGuard address. Owed by: the CTO, in T45c; the owner (G5, H6).
- **NOT SPECIFIED:** whether 8443 on the WireGuard address stays beside that mapping. Owed by: the CTO, in T45c.
- **NOT SPECIFIED:** that certificate and key in a release, who makes them and where they rest. Owed by: a request (O-31).
- **The access mode is the owner's choice** (H6, open). *Recommended* (*judgment*): the private network, because in public mode nobody can enrol, link a device or recover for now (SCR-101, point 10). And in public mode a test install's `vault-core` does not open the listener for the apps until T38 is built (SCR-112).
- **NOT SPECIFIED:** which private network the members' devices use, and how it is set up. Owed by: the owner (H6), then the CTO.

## 6. Backups

**Only the project's own tool makes backups and puts them back** (decisions log, 2026-12-30): "The vault is restored only with the project's tool. A NAS snapshot of the data folder is not a supported restore."

Why no snapshot, file copy or sync tool of the machine on `<vault>`:

- Old rights come back without a word: a revoked device or an old password works again (SCR-104, section 6).
- The parts can be from different moments, and nothing notices (SCR-104, section 6).
- `<vault>/backup` holds password records and the vault's keys as plain files. They leave the machine only through a tool that encrypts (SCR-078, S6).
- A snapshot keeps deleted mail longer than the 35 days that are promised (B5.5; *worked out*).

**So switch the machine's snapshots, cloud sync and backup jobs, if it has them, off for this folder.**

The routine (SCR-078; T45c, item 6):

1. Stop `vault-core` and `vault-auth`. The edge keeps the mail meanwhile (B3.3).
2. `inkfoldmail-admin backup`. It prints a SHA-256: **write it down, away from the machine.** A restore asks for it.
3. Start both again, **also when step 2 failed**, and make sure that somebody sees the failure.
4. Copy the newest set off the machine with a tool that encrypts (the texts name restic). Its password file lies outside `<vault>`, and a copy of the password outside the house (*judgment*).
5. The tool keeps 3 sets and none older than 35 days; the copies elsewhere get the same limit.

A restore logs every device out, and **each member then needs the 24 words**. Mail that came after the backup and was already taken by the vault is lost (SCR-078; H38). Mail to some members can stop after a restore if they changed devices or keys since the backup; this is owed before real mail (SCR-078, "Open").

Every three months a restore is tried (B10.5). The commands are cards T30a and T30b; neither is built.

## 7. What to measure on the machine before real mail

The vault tells the edge "I have it" only after the disk has said so; then the edge deletes its copy (B5.3, B5.5). A disk that says so too early loses mail in a power cut, and nothing can notice it.

| # | Measure | Expect | Source |
|---|---|---|---|
| 1 | Kernel and Landlock, **from inside a container** | at least Linux 5.19, Landlock on | SCR-099 |
| 2 | Subfolder mounts; a lock taken through one mount and seen through the other; rename and hard link between `data`, `auth` and `backup`; a read-only mount of the whole | all work | SCR-104; T45f (written in pull request 306, not released) |
| 3 | The file system under `<vault>`, by name, and that all three parts are on one | one local file system | SCR-104 |
| 4 | Owner numbers: a file made as 47201 in a container is 47201 on the host and in the other container | the same | SCR-064, open point 1 |
| 5 | SQLite with a write-ahead log and `synchronous=FULL`, two processes, on that volume | opens, stays in that mode, recovers after a kill | B5.5 |
| 6 | **Does `fsync` tell the truth, for a file and for a folder?** | see below | B5.3, B5.5; SCR-042 |
| 7 | `fsync` in a second, with the machine's other work, if any, running | well above 20 a second, which is what 10 messages a second need | B0.3 |
| 8 | Free memory with everything else running | above 500 MB for `vault-core` and the same for `vault-auth` | B1.3; T45c |
| 9 | Free space, and what the machine does when the volume is full | mail is refused and kept by the edge, nothing breaks | B3.3 |
| 10 | Clock offset | under 1 s | B3.3 |

**About row 6.** The project's own texts tried no power cut and no real disk (SCR-042, SCR-090, SCR-097). *General practice*, not from an accepted text:

- A rate is a first sign. A spinning disk that syncs far faster than it turns has a protected write cache, a solid-state cache, or does not tell the truth (*recalled*).
- Look for settings that turn synchronous writing off (for example "write cache", "sync disabled") on the volume and in the array.
- The only proof is a power cut: a program on it writes numbered records, syncs each, and tells **another machine** each number after its sync; the power is cut; every number that the other machine knows must be there. One good round proves little. **Do it before other data depends on it or with a backup of the whole machine: a power cut can harm whatever else runs there.** An uninterruptible power supply lowers the risk and proves nothing.
- **NOT SPECIFIED:** the test itself, its number of rounds and who judges it. Owed by: the CTO (no card).
