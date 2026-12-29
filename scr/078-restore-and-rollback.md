# SCR-078: Backup sets, and what a restored vault may still trust

- Status: **proposed.** Nothing here is in force and nothing here is built. The CTO took decisions 1 to 4 as the working reading on 2026-12-29; they are accepted only after a Fable 5.2 check. Decision 5 becomes a request of its own, SCR-087, to be written with card T30d. **Not reviewed by a cryptographer.** `spec/SPEC.md` is not edited here
- Date: 2026-12-29
- Author: drafted by an agent (Opus 5.6) for the CTO. Not checked by a second agent yet
- Spec sections changed: B5.5 ("Migrations", "Backup"), B3.2 (step 3), B3.3 ("Migration failure"). New: the bytes of the manifest
- Protected parts touched: decisions 1 to 4: none in B0.9. INV-4 and INV-11 are applied and not changed. Decision 5, which touches EVP (B0.9), is only named here
- Human review needed: none beyond the CTO. The manifest is hashed and not signed. SCR-087 will meet WC-11, which is the CEO's (ADR-007, point 8 (b), proposed)
- Sources: B3.1 to B3.3, B5.5, B5.9; SCR-038, 059, 062, 063 (accepted); the CEO's directive of 2026-12-28, demonstration 4, "During an outage" and R-36; H29, H33, H36, H38 (`adr/000-decisions.md`); T32, OP-7, OP-8, OP-9, OP-11. **No authority:** ADR-007 and design C (proposed). ADR-007 says of its point 8 that it is "not to be built on yet"

*Quoted*, *read* (in code on `main`), *worked out*, *judgment* and *recalled* are what they say. Nothing was run but the hashes of the example.

## Summary

A backup is old. Put back, it makes a revoked phone valid again, and a spent token, a changed password and a cancelled message. SCR-062 says so of the tokens and leaves `rollback` open ("nothing says so yet (T30)"). This request gives a way to take and put back a set that opens no database, and one rule: **what comes out of a backup may be stored mail, and never a permission.** Each member comes back with the recovery words. An owner names the addresses again.

## What comes back to life

| In the set | Effect if nothing is done | Rule |
|---|---|---|
| `device_index.revoked` = 0 (`system.db`) | A stolen phone that was revoked later gets in | R1 |
| `refresh_token` in state `newest` (`auth.db`) | A spent token works for up to 30 days, and its reuse is not seen | R2 |
| `credential` (`auth.db`) | The old password works, perhaps the one that leaked. This weighs more if members log in to a web page from any computer (SCR-082, proposed) | R2 |
| `address`, `account.state` | An address that was retired or moved gets its old route; a suspended member is active | R3 |
| `submission` in `held`, `queued`, `sending` | A cancelled message goes out; one that was sent goes out twice | R4 |
| `changelog`, `email.id` | Ids are given a second time (SCR-038, decision 3) and an app shows wrong mail | R5 |
| `invite` | A used invite is open again, for the 24 hours of B5.10 at most | R6 |
| Mail acknowledged after the backup | Lost. Accepted for the pilot (H38) | Said in the tool's output |

## Decision 1. A set is made while the vault is stopped, and nobody opens a database

| Way | Cost |
|---|---|
| **A. Stop both vault processes and copy the files (recommended)** | Members wait for some minutes a night at the most. Mail waits on the edge, which is what the spool is for (B3.3) |
| B. `VACUUM INTO` by `inkfoldmail-admin`, vault running (B5.5 as written) | Opens account databases without a user. INV-11's exception covers four calls and the pool, and a copy is none of them ("Migration, copies and `fsck` also open databases without a user; that is T32 OP-11 and SCR-001", SCR-038). So a new yes of the CEO. It would also open `auth.db`, which "`vault-auth` … alone opens" (SCR-062) |
| C. `vault-core` and `vault-auth` each copy their own | Two more doors, a protocol between two processes for one moment in time, and a program that can write outside `/data/auth` |

*Judgment*, high confidence. A also gives what B and C do not: all databases are from the same moment. What would change it: a night copy that takes longer than members accept. Then the hashing of blobs moves behind the restart first.

**The rules.**
- **S1. Stopped, and proved.** `vault-core` holds an exclusive lock (`File::try_lock`, as SCR-059, S3) on the directory `/data` for its whole life, `vault-auth` on `/data/auth`. The tool takes both or ends.
- **S2. The set** is `/data/snapshots/<YYYYMMDDThhmmssZ>/`, UTC, with the layout of `/data` below it and the file `manifest`. A `-wal` file belongs to the set, because a killed process leaves rows in it; a `-shm` does not. Not in it: `snapshots`, `replaced-*`, the reserve file, and the marks `unserved` and `restoring`. **The other marks of decision 3 are in the set:** a backup made between a restore and the next start must not lose the closing.
- **S3. Blob files are hard links,** everything else is copied. A blob is never changed in place (*read*: `inkfold-store` writes it under `tmp` and renames it). If the file system refuses the link, the file is copied.
- **S4. Whole or not there.** The set is written under `.<name>.part`, every file and directory is synced, the manifest is last, then rename, then sync of `snapshots`. A `.part` found by the next run is removed.
- **S5. Age.** B5.5 promises "at most 35 days". After a new set is whole, the tool removes sets above the number to keep (3, *judgment*) and every set older than 35 days, never the one named in the mark `unserved` (decision 4). A copy made elsewhere needs the same limit; the runbook sets it.
- **S6. Encryption.** The set itself is plain files: sealed mail, metadata, password records and the vault's keys. It leaves the machine only through a tool that encrypts (B5.5 names restic). `/data/snapshots` is mode 0700, owner root.

## Decision 2. The manifest

UTF-8 text, lines end with one `\n`, paths sorted by their bytes, no blank line:

```
inkfoldmail backup set 1
created <seconds since 1970>
f <sha256, 64 lower-case hex> <length> <mode, octal> <uid> <gid> <path>
d <mode, octal> <uid> <gid> <path>
end <number of f and d lines>
```

`d` lines stand after the `f` lines. Numbers are decimal without a leading zero. A path is relative, of the characters `a-z 0-9 . - _ /`, without an empty, `.` or `..` part. At most 256 bytes for a path and 2,000,000 lines (*judgment*). Any other form is refused.

**Worked example** (two files, no `d` line; computed): 323 bytes, SHA-256 `fea3ade475e08046d5fd8eb8034eda373466e25a1730f9d7568b2c44ef206b23`.

```
inkfoldmail backup set 1
created 1798560000
f 7bf2af95bb4d2f2a5d4abd6c29f78805533dd98cfe4fd7581259de72b0d8a961 13 600 47111 47111 accounts/6f0c1d2e-0000-4000-8000-000000000001/blobs/aa/bb/aabb0000000000000000000000000000
f 84090f082c774331d0da774655167b88f20216ec33de0746dd2a2167d29965dc 15 600 47111 47111 system.db
end 2
```

The number 47111 is only an example here: the vault's UIDs are not ruled. (The contents are the texts `example body` and `example system`, each with `\n`.)

**Not signed yet.** B5.5 says "signed (E-7)". The key that would sign, the install identity key, has no text on who makes it or where it rests (`spec/crypto.md`, O-31). So `backup` prints the SHA-256 of the manifest, and `restore` asks for it: the operator's note is the record outside the backup. The signature later goes into a file beside the manifest, and these bytes stay. One manifest for the set and not one for each account: export of one account is the member's own (B5.5, "Export is client-side").

## Decision 3. After a restore nothing old is a permission

| | What a household of two pays | What it needs |
|---|---|---|
| **A. Everything is closed; each member returns with the recovery words (recommended, now)** | Each member types 24 words once and links the other devices again. The owner names the addresses again | The recovery route (enrolment cards). It must exist anyway for a lost phone (H29, H36) |
| B. Design C (`adr/007`, proposed): both hosts report, the owner signs a lift | One signed file on two hosts | Six open points listed at the top of ADR-007, WB-09, WC-11, WA-10, new frames, the owner's tool |
| C. The operator says "nothing was revoked since", and all goes on | Nothing | Wrong when the operator does not know. The directive: "If freshness cannot be established, restrict sensitive actions"; and an administrator may not "enroll devices" for a member (R-36) |

*Judgment*, high confidence for the pilot. SCR-087 may later spare members the words when nothing had changed. What would change A: a restore more than once or twice a year.

- **R1.** Every row of `device_index` gets `revoked` = 1. Nothing sets it back (SCR-063); a member's device comes back under a new id.
- **R2.** In `auth.db` every `refresh_token`, `access_token` and `credential` row is deleted. `device_key` rows stay, "so that it can be told" (SCR-062). Without a record a login meets the dummy record, on the web page too. The recovery route makes the new record, as for a forgotten password (H36). If SCR-082 (proposed) is accepted, its web sessions, web access and web words are permissions too: `web_access` and `web_wrap` go with the `credential` row by their `ON DELETE CASCADE`, and `web_session` must be deleted by name, because its `device_key` row stays (*worked out*).
- **R3.** `vault-core` sends the edge **no Directory** until an owner has confirmed the addresses. The edge goes on with the one it holds, which is newer than the backup, until that expires, and then defers (`451`). That is the directive's "defer uncertain routes". After the confirmation the version must be above the edge's: `max(last + 1, seconds since 1970)` (*judgment*). Suspensions made since the backup are gone: the tool lists each account with its state, and the owner compares.
- **R4.** The sender relays no `submission` whose `updated` is not later than the time of the restore. The member sees it as held and decides. No row is changed, so no account database is opened for this.
- **R5.** An app that enrols again starts with an empty store. As every device is new, no old state string can arrive.
- **R6.** Every open invite counts as expired.
- **Incoming mail** is taken at once, as for a suspended member (H33). A delivery for an account that the backup lacks gets a `Nack` that asks for another try, never one that lets the edge drop the mail.

**Who does it.** The tool writes no SQL. It leaves two marks, and each process, after its migrations and before it listens, closes its own database:

| File | Content | Read by |
|---|---|---|
| `/data/closing` | empty | `vault-core`: R1 and R6 in one transaction, then the mark is removed and `/data` synced |
| `/data/auth/closing` | empty | `vault-auth`: R2 in one transaction, then the same |
| `/data/restored` | `<name of the set> <seconds since 1970>\n` | `vault-core` at every start, for R4. Replaced by the next restore, never removed |
| `/data/routes-unconfirmed` | empty | `vault-core`, for R3. Removed by the owner's confirmation |

A crash between the transaction and the removal repeats the closing. That is harmless, because no listener was open. A mark that cannot be read or removed ends the start.

`rollback` and `restore` never close by a guess of the operator: there is no option to skip the marks.

**Order of refusals of `restore`:** a process holds a lock; no manifest; its form; its hash is not the one given (or `--unverified` was not given in its place); a file is missing, extra, or has another length or hash; no space. Until here nothing was changed. Then: the mark `/data/restoring`; the present files move to `/data/replaced-<time>/`; the new ones move in, with the four files of the table; sync; `restoring` is removed. While `restoring` is there `vault-core` does not start, and `restore` goes on where it stopped. **Nothing is deleted:** `replaced-<time>` may hold the only copy of newer mail, and the operator removes it by hand.

## Decision 4. A rollback right after a failed upgrade closes nobody

`backup` ends by writing `/data/unserved` with the name of the set. `vault-core` removes it, and syncs, after its migrations and **before it opens any listener or link**. So while the mark is there, nobody was served since the set was made, and nothing can have been revoked.

- `rollback <set>` is `restore` of a set on this disk. If `unserved` names that set, the marks of decision 3 are not written. In every other case it is a restore, with all of decision 3.
- `vault-core` and `vault-auth` migrate only if a set was made: a migration is pending and `unserved` (for `vault-auth`: its own copy `/data/auth/unserved`) is missing → the start ends with "make a backup first". That replaces step 1 of "Migrations" and answers T32, OP-8: a loop of failing starts makes no second set. OP-11 is answered for copies: nobody copies a database of another process.

*Judgment*, high confidence. *Read:* B3.2 has the migration check before both processes serve.

## Decision 5, not taken here: the edge remembers how far the vault had come

**The CTO, 2026-12-29: a request of its own, SCR-087, written with T30d.** This is the sketch it starts from.

Decisions 1 to 4 help only if somebody runs the tool. A volume that is put back by hand, or by the host's own snapshots, wakes everything in silence. Demonstration 4 asks to "detect the older state using an independent trusted record". So **the pilot needs this step; building decisions 1 to 4 does not.**

Smallest form (*judgment*, medium confidence): the head of the vault's own audit chain, `{seq: u64, hash: [u8; 32]}`, in the body that `AuditHead` already has (SCR-036). The vault sends it after each change of a permission (revocation, suspension, password, address, invite). The edge keeps the newest durably and gives it back after `Welcome`. `inkfold-audit` already tells *same*, *fork* and *behind* (*read*).

| What the edge shows | The vault |
|---|---|
| The vault's own head | Goes on. If `closing` is there, only the tokens go: nothing had changed since the backup |
| A head the vault does not know, or a fork | Closes as in decision 3 |
| None (new edge) | Reports it. With `closing` it closes |
| The edge is out of reach | **WC-11, the CEO's.** Design C recommends that the vault then serves nobody |

The edge can lie, and gets only that members are shut out; it can stop all mail anyway. *Not bound here:* the frame numbers, whether a change may be answered before the edge has the head, and the edge's file. It needs the audit entries of T27d.

## Tests that the cards must carry

1. The example's bytes and hash; each malformed manifest refused: another first line, `..`, an absolute path, an unsorted path, a leading zero, a wrong `end`, no last `\n`.
2. A set of a database whose writer was killed holds its last commit.
3. A kill at every step of `backup`: no set without a whole manifest. At every step of `restore`: the vault does not start, and a second run ends the same.
4. **Restore of an old set after:** a revocation, a refresh, a password change, a cancelled message, a used invite. The old device, the old token and the old password get nothing; the message does not go out; stored mail is there.
5. A kill between the closing and the removal of the mark; then a start.
6. `rollback` with `unserved` keeps every login. The same after `vault-core` has served once closes them.
7. A migration without `unserved` does not run. A backup made after a restore and before the next start, then a rollback to it: everything is still closed.
8. `restore` refuses while either lock is held, and has then changed nothing.

## Text for the spec

- **B5.5, "Migrations", step 1:** "`inkfoldmail-admin backup` makes a set of all databases and blobs while the vault is stopped. No migration runs without one."
- **B5.5, "Backup":** "A set is `/data/snapshots/<time>`: copies of the databases, links to the blobs, and one manifest with the SHA-256 of every file. An encrypting tool such as restic carries it away. Sets are kept at most 35 days. What comes out of a set is stored mail and never a permission: after a restore every device is revoked, every token and password record is deleted, open invites are expired, no older submission is relayed, and no Directory is sent until an owner has confirmed the addresses."
- **B3.2, step 3:** "after its migrations and before it serves, each of the two carries out a closing that a restore has left."
- **B3.3, "Migration failure":** add "If the vault has served since that snapshot, this is a restore."

## What it does not decide

The signature and its key (E-7, O-31); the recovery route; the form of the owner's confirmation (administration cards); a member who reset the keys after the backup: the edge then refuses the older key material (INV-16) and that member's mail waits; both hosts lost; primary mail (H37). `fsck` and its doors stay with SCR-001.
