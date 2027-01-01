# SCR-078: Backup sets, and what a restored vault may still trust

- Status: **accepted by the CTO under the CEO's delegation on 2026-12-29 at `20b5da0`,** "for building with disposable test keys only; not reviewed by a cryptographer. Accepted with the stated costs: a restore, and a rollback to a backup, log every device out and each member needs the 24 words; the two cases under "Open: owed before real mail" (a device list or keys changed after the backup) stay owed. The cards were not read whole by me." His read was of the whole text, "long rows cut at 520 to 800 characters". **The changes of 2026-12-30 are proposed until the CTO has read the delta:**
  - *after SCR-102 (accepted):* the row of `vault-core` under "Text for the spec", B3.1, and point 7 of "Effects elsewhere";
  - *after the Fable 5.2 review at `5563e155`:* R4, with its row of the marks, test 4 and the text for B5.5; R2 against SCR-091, in the header and in R2; the row on old intents; `/data/reserve.new` in S2; R6's builder; `<name>` for the folders of SCR-072 in decision 4 and test 7; the citation in decision 4, point 1; the list "Open, for the CTO"; points 6 and 7 of "Effects elsewhere".

  **Changed by [SCR-122](122-directory-signer-and-seal-key-in.md), accepted on 2026-12-31:** R3 and test 10 (the version counts per Directory key).

  Accepted are decisions 1 to 4. Decision 5 becomes a request of its own, SCR-087, to be written with card T30d. Nothing is built, and the points under "Open" are owed before real mail. `spec/SPEC.md` is not edited here
- Date: 2026-12-29
- Author: drafted by an agent (Opus 5.6) for the CTO. A Fable 5.2 check of pull request 125 at `5e992209`: "accept after changes". A delta check at `13151b0`: "accept after changes", three musts. A second one at `91bfaff`: "accept after one change", the ruling on the mark `unserved` (decision 4). The changes of all three and the CTO's rulings on them (2026-12-29, *judgment*) are worked in; a third one at `20b5da0`: "accept". A review of the whole pull request at `5563e155` (2026-12-30): "approve after fixes"; its fixes are the second list above
- Spec sections changed: B3.1 (rows `vault-core` and `vault-auth`), B3.2 (step 3), B3.3 ("Migration failure"), B5.5 ("Backup"). "Migrations" is SCR-072's. New: the bytes of the manifest. **SCR-063 (accepted) is changed too:** a second function writes `device_index.revoked` (R1). **SCR-091 (accepted) is changed by R2** (*ruled by the CTO, 2026-12-30*). Its sentence "Of a remembered browser every end after which its entry **rests** ends the live tokens only, by the rule of part 1: a logout, "end" in an app or on another page (`/web/end`), a new password, a suspension, a restore, 30 days without a visit. **The spent rows stay** until their own end or the next confirmed login, which is a login and forgets them." no longer holds for "a restore": there the spent rows go too. For the other ends it stands
- Protected parts touched: none in B0.9 by decisions 1 to 4. INV-4 and INV-11 are applied and not changed. *Near one:* R3 lives with B5.1's "It rejects lower versions", and "Incoming mail" uses a `Nack` of SCR-085 (accepted); no line of either changes. Decision 5, which touches EVP, is only named here
- **It leans on the recovery route:** SCR-070 and SCR-071 (accepted for test keys only; the texts are on `main` since pull request 128, the calls of the route are card T37g and not merged). Without it nobody comes back after a restore, so no restore with real accounts before it is on `main`
- Human review needed: none beyond the CTO. The manifest is hashed and not signed. SCR-087 will meet WC-11, which is the CEO's (ADR-007, point 8 (b), proposed)
- Sources: B3.1 to B3.3, B5.5, B5.9; SCR-038, 059, 062, 063 (accepted); the CEO's directive of 2026-12-28, demonstration 4, "During an outage" and R-36; H29, H33, H36, H38 (`adr/000-decisions.md`); T32, OP-7, OP-8, OP-9, OP-11; accepted and not on `main` on that day: SCR-082 (pull request 117), 1.7, 1.10 and 2.3; SCR-088 (133), decision 4; SCR-072 (124), change 6; SCR-073 (124); SCR-074 (127), part 3. **No authority:** ADR-007 and design C (proposed). ADR-007 says of its point 8 that it is "not to be built on yet"

*Quoted*, *read* (in code on `main`), *worked out*, *judgment* and *recalled* are what they say. Nothing was run but the hashes of the example.

## Summary

A backup is old. Put back, it makes a revoked phone valid again, and a spent token, a changed password and a cancelled message. SCR-062 says so of the tokens and leaves `rollback` open ("nothing says so yet (T30)"). This request gives a way to take and put back a set that opens no database, and one rule: **what comes out of a backup may be stored mail, and never a permission.** Each member comes back with the recovery words. An owner names the addresses again.

## What comes back to life

| In the set | Effect if nothing is done | Rule |
|---|---|---|
| `device_index.revoked` = 0 (`system.db`) | A stolen phone that was revoked later gets in | R1 |
| `refresh_token` in state `newest` (`auth.db`) | A spent token works for up to 30 days, and its reuse is not seen | R2 |
| `credential` (`auth.db`) | The old password works, perhaps the one that leaked. On the web page it can be tried from any computer (SCR-082) | R2 |
| `web_session` with `ends` (`auth.db`, SCR-082): a session that forgets | A session that was ended works again, for the rest of its 12 hours | R2 |
| `web_session` with `part`: a remembered browser | A browser that the member, or the loss of a phone, had signed out gets its half of the key back and opens the mail, with no longest life | R2 |
| `web_access`, `web_wrap` | Old web words open the mail again, with the old password | R2: without a password record they open nothing, and the recovery deletes them (SCR-071; SCR-082, 1.8) |
| `recovery_key` (`auth.db`, SCR-070) | None: a member's 24 words cannot be replaced in V1 (H34), so it is the same key. **It must stay, or nobody comes back** | R2 keeps it |
| `/data/tls` (SCR-079): web key, certificate, account key at the authority | They come back as they were. They let nobody in: they prove the vault to others. A certificate that was renewed since is older again, and the vault renews it | none |
| `address`, `account.state` | An address that was retired or moved gets its old route; a suspended member is active | R3 |
| `submission` in `held`, `queued`, `sending` | A cancelled message goes out; one that was sent goes out twice; a question about a `sending` row gets a wrong answer (SCR-096) | R4 |
| `intent` in `pending` (`system.db`, SCR-072) | An old change of a limit or an alias is carried out again | **Old intents after a restore: open (SCR-072).** It leaves "what a restored vault does with intents" undecided |
| `changelog`, `email.id` | Ids are given a second time (SCR-038, decision 3) and an app shows wrong mail | R5 |
| `invite` | A used invite is open again, for the 24 hours of B5.10 at most | R6 |
| Mail acknowledged after the backup | Lost. Accepted for the pilot; "the restore lists what is missing" (H38) | The tool prints the time of the set and how many files lie only in `replaced-<time>`. It cannot say which messages |

## Decision 1. A set is made while the vault is stopped, and nobody opens a database

| Way | Cost |
|---|---|
| **A. Stop both vault processes and copy the files (recommended)** | Members wait for some minutes a night at the most. Mail waits on the edge, which is what the spool is for (B3.3) |
| B. `VACUUM INTO` by `inkfoldmail-admin`, vault running (B5.5 as written) | Opens account databases without a user. INV-11's exception covers four calls and the pool, and a copy is none of them ("Migration, copies and `fsck` also open databases without a user; that is T32 OP-11 and SCR-001", SCR-038). So a new yes of the CEO. It would also open `auth.db`, which "`vault-auth` … alone opens" (SCR-062) |
| C. `vault-core` and `vault-auth` each copy their own | Two more doors, a protocol between two processes for one moment in time, and a program that can write outside `/data/auth` |

*Judgment*, high confidence. A also gives what B and C do not: all databases are from the same moment. What would change it: a night copy that takes longer than members accept. Then the hashing of blobs moves behind the restart first.

**The rules.**
- **S1. Stopped, and proved.** `vault-core` holds an exclusive lock (`File::try_lock`, as SCR-059, S3) on the directory `/data` for its whole life, `vault-auth` on `/data/auth`. The tool takes both or ends.
- **S1a. No `backup` while a folder `*.open` is there** (*ruled by the CTO, 2026-12-29*). It ends with a text that says why: a migration did not end, the databases may be half migrated, and a set of them would later cost the clean copy (decision 4). *The cost:* after a failed upgrade the nightly backup fails, loudly, until a start takes the ending away: the new program's when the migration succeeds, or the old program's after a `rollback`.
- **S2. The set** is `/data/snapshots/backup-<YYYYMMDDThhmmssZ>/`, UTC, with the layout of `/data` below it and the file `manifest`. A `-wal` file belongs to the set, because a killed process leaves rows in it; a `-shm` does not. Not in it, by name and only directly under `/data`: `snapshots`, `replaced-*`, `incoming-*`, `lost+found`, the reserve file `/data/reserve` and `/data/reserve.new`, its form while it is made (card T20d1b), and the mark `restoring`. Everything else that lies there is in the set, also a file that nobody knows. A name that the manifest cannot write ends the run and nothing is made. **The other marks of decision 3 are in the set:** a backup made between a restore and the next start must not lose the closing.
- **S3. Blob files are hard links,** everything else is copied. A blob is never changed in place (*read*: `inkfold-store` writes it under `tmp` and renames it). If the file system refuses the link, the file is copied.
- **S4. Whole or not there.** The set is written under `.<name>.part`, every file and directory is synced, the manifest is last, then rename, then sync of `snapshots`. A `.part` found by the next run is removed.
- **S5. Age.** B5.5 promises "at most 35 days". After a new set is whole, the tool removes sets **named `backup-<time>`** above the number to keep (3, *judgment*) and every set older than 35 days. A copy made elsewhere needs the same limit; the runbook sets it.
- **S6. Encryption.** The set itself is plain files: sealed mail, metadata, password records and the vault's keys. It leaves the machine only through a tool that encrypts (B5.5 names restic): "Backups are encrypted" is about that copy. The 35 days of S5 hold for the local set, and mail in it is sealed as it is in `/data`. `/data/snapshots` is mode 0700 and `vault-core`'s, because `vault-core` writes its own copies there (SCR-072); each `backup-<time>` in it is root's, 0700. **A root tool works here in a directory of a lesser id,** so it follows no link, creates only new names, and installs from it only what decision 4 allows. **`backup`, `restore` and `rollback` run as root, with the vault stopped:** they read both owners' files and give them back their owners. The id 47203 of `inkfoldmail-admin` (SCR-074) is for commands that talk to a running vault (*reading*).

## Decision 2. The manifest

UTF-8 text, lines end with one `\n`, paths sorted by their bytes, no blank line:

```
inkfoldmail backup set 1
created <seconds since 1970>
f <sha256, 64 lower-case hex> <length> <mode, octal> <uid> <gid> <path>
d <mode, octal> <uid> <gid> <path>
end <number of f and d lines>
```

- `f` lines stand first, then `d` lines, each kind sorted. Every directory of the set has a `d` line, but not the top one.
- **`<mode>` is the permission bits in octal. Every other number is decimal.** No number has a leading zero, and a bare `0` is valid: an empty file has the length `0`, and root is `0`.
- A path is relative, of the characters `a-z 0-9 . - _ /`, without an empty, `.` or `..` part. At most 256 bytes for a path and 2,000,000 lines (*judgment*).
- Any other form is refused.

**Worked example** (three files, one of them empty, and five directories; computed): 718 bytes, SHA-256 `c14d651f9ea10ee3ed39ec3709427e4c983ff86df9b0d71dc11aaf6dae3f07f4`.

```
inkfoldmail backup set 1
created 1798560000
f 7bf2af95bb4d2f2a5d4abd6c29f78805533dd98cfe4fd7581259de72b0d8a961 13 600 47201 47201 accounts/6f0c1d2e-0000-4000-8000-000000000001/blobs/aa/bb/aabb0000000000000000000000000000
f e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 0 644 0 0 closing
f 84090f082c774331d0da774655167b88f20216ec33de0746dd2a2167d29965dc 15 600 47201 47201 system.db
d 700 47201 47201 accounts
d 700 47201 47201 accounts/6f0c1d2e-0000-4000-8000-000000000001
d 700 47201 47201 accounts/6f0c1d2e-0000-4000-8000-000000000001/blobs
d 700 47201 47201 accounts/6f0c1d2e-0000-4000-8000-000000000001/blobs/aa
d 700 47201 47201 accounts/6f0c1d2e-0000-4000-8000-000000000001/blobs/aa/bb
end 8
```

The contents are the texts `example body` and `example system`, each with `\n`, and nothing. The ids are those of SCR-074, part 3 (47201 is `vault-core`).

**Not signed yet.** B5.5 says "signed (E-7)". The key that would sign, the install identity key, has no text on who makes it or where it rests (`spec/crypto.md`, O-31). So `backup` prints the SHA-256 of the manifest, and `restore` asks for it: the operator's note is the record outside the backup. The signature later goes into a file beside the manifest, and these bytes stay. One manifest for the set and not one for each account: export of one account is the member's own (B5.5, "Export is client-side").

## Decision 3. After a restore nothing old is a permission

| | What a household of two pays | What it needs |
|---|---|---|
| **A. Everything is closed; each member returns with the recovery words (recommended, now)** | Each member types 24 words once and links the other devices again. The owner names the addresses again | The recovery route (enrolment cards). It must exist anyway for a lost phone (H29, H36) |
| B. Design C (`adr/007`, proposed): both hosts report, the owner signs a lift | One signed file on two hosts | Six open points listed at the top of ADR-007, WB-09, WC-11, WA-10, new frames, the owner's tool |
| C. The operator says "nothing was revoked since", and all goes on | Nothing | Wrong when the operator does not know. The directive: "If freshness cannot be established, restrict sensitive actions"; and an administrator may not "enroll devices" for a member (R-36) |

*Judgment*, high confidence for the pilot. SCR-087 may later spare members the words when nothing had changed. What would change A: a restore more than once or twice a year.

- **R1.** Every row of `device_index` gets `revoked` = 1. Nothing sets it back; a member's device comes back under a new id. **This is a second writer of `revoked`.** SCR-063 has `revoke` "for one reason only, a reused refresh token"; `close_all` of card T30c is the other, runs without a caller and before anybody is served, and can do nothing else. It also revokes a remembered browser that has a row there; that is accepted, since a recovery revokes every browser anyway (SCR-082; *the CTO, 2026-12-29*).
- **R2.** In `auth.db`, one transaction:
  - every `refresh_token` and `access_token` row is deleted, **the spent rows of a remembered browser too** (*ruled by the CTO, 2026-12-30*; this changes SCR-091, see the header). *Why* (*judgment*): SCR-091 keeps them so that a reuse is seen and revokes the browser, and after a restore R1 has revoked it already;
  - **every password record is closed: the `record` in `credential` is overwritten with 192 zero bytes, and the row stays.** `vault-auth` treats such a record as none: a login meets the dummy record, on the web page too. *Why the row stays:* `recovery_key` hangs on it with `ON DELETE CASCADE` (SCR-070), and without that key the member's words open nothing on this vault. *Why zeros:* two layers refuse them. The read gives "none" for 192 zero bytes (card T30c), so nothing of them reaches the library. Without that the library's decoding fails, because its public key cannot be the identity, and the login answers with the dummy (*read* by the delta check in `opaque.rs`, `login.rs` and `opaque-ke` 4.0.1, not run). **The value stays reserved:** an upload of 192 zero bytes is refused at a password change and at a recovery. The old record is gone from the file, and no column is added. The recovery replaces the record, as for a forgotten password (H36);
  - **web sessions, as SCR-082, 1.7 and 1.10, has them: "both forms are ended for the whole account".** A session that forgets loses both rows, in `device_key` and in `web_session`. A remembered browser, and the entry made ahead for web words, loses the vault half (`part`) and its tokens, and **its entry rests: both rows stay.** The row in `web_session` is what marks the key as a web id, so no key is left that looks like an app's;
  - `device_key` rows of apps stay, "so that it can be told" (SCR-062). `recovery_key`, `web_access` and `web_wrap` stay.
- **R3.** `vault-core` sends the edge **no Directory** until an owner has confirmed the addresses. The edge goes on with the one it holds, which is newer than the backup, until that expires, and then defers (`451`). That is the directive's "defer uncertain routes".
  - *The version after it* is SCR-088's, decision 4: the vault's clock in whole seconds, higher than the last one issued, **never above its own clock**, so at most one issue a second. The clock is above what the edge holds, because no vault that kept the rule was ever ahead of it. If the last version in the backup is ahead of the clock, the vault waits.
  - *Suspensions made since the backup are gone.* The owner compares, **after the start and not in the tool**, which opens no database: once an owner is back with the recovery words, the owner's own program lists the accounts with their state through the administration door of the vault (`Account/get`, SCR-073) and suspends again what has to be.
- **R4.** **After a restore the sender relays nothing and asks nothing about `sending` rows until T25d's rule says otherwise** (*ruled by the CTO, 2026-12-30*). That rule has to close the four restore cases of SCR-096; SCR-005 has "a vault restored from a backup must not send". It holds for messages submitted after the restore too. `/data/restored` is how the vault knows. No row is changed, so no account database is opened for this. What a member sees and may decide about a waiting message is T25d's. *What it costs:* until T25d is built, a restored vault sends no mail to the outside.
- **R5.** An app that enrols again starts with an empty store. As every device is new, no old state string can arrive.
- **R6.** Every open invite counts as expired. **Who builds it is open:** the table `invite` is on `main` (T32c5), and no card has this line yet.
- **Incoming mail** is taken at once, as for a suspended member (H33). A delivery for an account that the backup lacks gets a `Nack` with code 3, "no such account" (SCR-085): the edge "treats every code … as 'try later'" and keeps the mail.

**Who does it.** The tool writes no SQL. It leaves two marks, and each process, after its migrations and before it listens, closes its own database:

| File | Content | Read by |
|---|---|---|
| `/data/closing` | empty | `vault-core`: R1 and R6 in one transaction, then the mark is removed and `/data` synced |
| `/data/auth/closing` | empty | `vault-auth`: R2 in one transaction, then the same in `/data/auth` |
| `/data/restored` | `<name of the set> <seconds since 1970>\n` | `vault-core` at every start, for R4: while it is there, nothing is relayed and nothing is asked. Replaced by the next restore, never removed |
| `/data/routes-unconfirmed` | empty | `vault-core`, for R3. Removed by the owner's confirmation |

A crash between the transaction and the removal repeats the closing. That is harmless, because no listener was open. A mark that cannot be read or removed ends the start.

`rollback` and `restore` never close by a guess of the operator: there is no option to skip the marks.

**Order of refusals of `restore`:** a process holds a lock; `restoring` is there (then only "go on", below); no manifest; its form; its hash is not the one given (or `--unverified` was not given in its place); a file is missing, extra, or has another length or hash; the free space is less than the set and a tenth (*judgment*). Until here nothing was changed.

**The steps.** A set is **copied, never moved or linked,** so it is still there afterwards.
1. Copy the set to `/data/incoming-<time>/`, with the four files of the table, and sync. An `incoming-*` without a `restoring` is a leftover and is removed.
2. Write the mark `/data/restoring`: one line, `out <name of the set> <time>`, by temporary file, sync, rename, sync.
3. Move everything under `/data` that is not on the list of S2 to `/data/replaced-<time>/`. Sync.
4. Replace the mark by the same line with `in`.
5. Move everything from `incoming-<time>` into `/data`. Sync. Remove the empty directory, then the mark, and sync.

While `restoring` is there `vault-core` does not start. `vault-auth` cannot see the mark and need not: alone it serves nobody, and all it can do to a restored file is the closing. A second `restore` reads the mark and does step 3 to 5 again from the word it finds: with `out` everything that is not on the list still has to go, with `in` everything in `incoming` still has to come. **Nothing is deleted:** `replaced-<time>` may hold the only copy of newer mail, and the operator removes it by hand.

## Decision 4. Only a rollback to the copy of a migration that did not end closes nobody; a rollback to a backup closes everything

**The copy before a migration is not this request's.** *Ruled by the CTO, 2026-12-29:* SCR-072, change 6, stands. Before a migration `vault-core` itself copies the databases into a folder under `/data/snapshots`. It copies `system.db` and the account databases. The second half waited for the CEO (question A there), **who answered yes on 2026-12-29.** The CTO asked: "May the vault open every mailbox database before it starts serving? I recommend yes." The CEO's answer, whole: "yes to all three questions"; the other two were on the push handle and on an administrator's revocations (*the CTO's statement of what he asked, not the CEO's words*). *The CTO's reading, beyond the quoted words:* that the opening is there to read each version, to copy and to migrate, as change 6 has it, so change 6 now holds for the account databases too. No second copy is made here, and **no program asks for a `backup` before it migrates.** `backup` stays the operator's own act. Before an upgrade it is recommended: SCR-072's folder has no blobs and no `auth.db`.

**Two kinds of folder in `/data/snapshots`:**

| | `<name>.partial`, `<name>.open`, `<name>` | `backup-<time>` |
|---|---|---|
| Made by | `vault-core` at a start (SCR-072) | `backup` (decision 1) |
| Holds | databases only, no manifest | everything of S2, with a manifest |
| Removed by | `vault-core`, after 35 days | the next `backup` (S5) |

`<name>` is as SCR-072 forms it: the time in UTC, `YYYYMMDDTHHMMSSZ`, and the suffix `-1`, `-2` and so on if that name is taken. So `rollback` takes a folder like `20270115T031500Z-1.open` too.

Neither program touches the other's names: SCR-072 leaves folders with a name of another form alone (its card T32b2), and so does S5.

**`rollback --data <dir> <folder>` takes one of two.** For the second it also needs `--manifest <sha256>` or `--unverified`:

1. **`<name>.open`: the migration did not end.** SCR-072 takes the ending away before anybody is served, so the ending itself proves that nobody was served since the copy (*worked out*). **Only `system.db` and `accounts/<id>/account.db` are put back** (*ruled by the CTO, 2026-12-29*), with `vault-core`'s owner and mode 0600. Blobs, `auth.db` and every mark stay as they are, and nothing is closed.
   - *The steps:* copy the folder to `incoming-<time>` and sync; check the copy (below); write the mark `restoring`, one line, `databases <name of the folder> <time>`; for each file in `incoming-<time>`, move the live file, its `-wal` and its `-shm`, each if it is there, to `replaced-<time>/`, then move the copy into its place; sync; remove the mark. **The old `-wal` must go:** SQLite would play it into another file. A second run reads the folder and the time from the mark and skips what is no longer in `incoming-<time>`.
   - The folder keeps its `.open`. The old program then finds nothing to migrate and closes it itself; the new one finds the set it needs.
   - *Checked before anything live is moved.* While copying, on each thing as it is opened, without following a link: a directory, or a regular file with one name (no symbolic and no hard link) that is `vault-core`'s. Then **on the copy in `incoming-<time>`, so that what is checked is what is installed:** `system.db` is there; each file is one of the two names and at least 100 bytes long; `<id>` has the form of an account id. **Anything else, and nothing is installed;** the copy is removed. Why: `vault-core` can write in this folder and must not reach `auth.db` through a root tool (B3.1, SCR-064; in a test install B3.1's row is owner and mode alone, SCR-102). There is no manifest; SCR-072 checked each copy when it was made. A `vault-core` that was taken over can still change its own databases there, as it can in `/data`.
   - *WAL:* these copies are not in WAL mode (SCR-072). The tool need not act: the programs set it when they open a database (*read* by the delta check).
2. **`backup-<time>`:** this is `restore` of a set on this disk, **with the same `--manifest <sha256>` and the same check of every hash** (*ruled by the CTO, 2026-12-29*): `vault-core` can rename a folder in `snapshots`, so the name proves nothing. **All of decision 3 holds, always** (*ruled by the CTO, 2026-12-29*), with `--unverified` as without.

**No mark says "nobody was served since this backup"** (*ruled by the CTO, 2026-12-29, judgment*). An earlier text had one, `/data/unserved`, which spared the members the closing. `vault-core` has to remove such a mark at every start, so it can also write it: a taken-over `vault-core` could forge it, and the next `rollback` would leave an old `auth.db` open, with its old passwords and tokens. A mark that only root can write is not taken, for the same reason: whoever serves must be able to remove it.
   - *The cost:* after an upgrade that "finished early" (below) and then does not start, and after a rollback to a backup before the first start, **every device is logged out and each member needs the 24 words,** though nobody was served.
   - *The way back that closes nobody* is point 1. A forged `.open` gives a taken-over `vault-core` only databases that it can write anyway (*worked out*).

**A `<name>` without an ending is refused** (*the drafter's choice*). The vault may have served since; its databases beside today's blobs and today's `auth.db` would be no state that ever was, and the blobs of newer mail would then be swept. The way back is `restore` of a `backup-<time>`. *What it costs:* an operator who made no `backup` can undo a failed migration, but not a finished upgrade. **"Finished" comes early:** SCR-072 takes the ending away when the last migration is done, before the vault serves. An upgrade that migrates and then fails to start for another reason is finished, though nobody was served, and only a `backup` leads back, with all of decision 3.

**A `restore`, or a `rollback` to a `backup-<time>`, takes the ending from a `.open` that is there,** before it removes the mark `restoring`. Otherwise the next start would take that copy for its own and make none. By S1a every set is from another moment than a `.open` that is there.

`auth.db` has one version. Its own copy, by `vault-auth`, is owed before its second (SCR-062, SCR-072).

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

1. The example's bytes and hash. A length and a uid of `0` are read. Each malformed manifest is refused: another first line, `..`, an absolute path, an unsorted path, a leading zero, a mode with an 8, a `d` line before an `f` line, a directory without a line, a wrong `end`, no last `\n`.
2. A set of a database whose writer was killed holds its last commit.
3. A kill at every step of `backup`: no set without a whole manifest. At every step of `restore`: the vault does not start, and a second run ends the same.
4. **Restore of an old set after:** a revocation, a refresh, a password change, a cancelled message, a used invite. The old device, the old token and the old password get nothing; the message does not go out; stored mail is there. **A message submitted after the restore does not go out either, and the edge gets no question about a `sending` row,** also after a second start. **Then the 24 words bring the member back.**
   With SCR-082's tables: a session that forgets has no row; a remembered browser has both rows, no `part` and no token, and `/auth/login/*` refuses its id; after the recovery it is revoked.
   An upload of 192 zero bytes is refused at a password change and at a recovery. A record of zeros in the file: a login ends like one with a wrong password, on the same path.
5. A kill between the closing and the removal of the mark; then a start.
6. `rollback` to a `backup-<time>` closes everything, also when nobody was served since, and **also with a forged file `/data/unserved` that names the set.** Only `rollback` to a `.open` keeps every login, with a kill at every step, and the old `-wal` is not played into the copy.
7. A migration runs without a `backup`. `rollback` to a `<name>` without an ending is refused and changes nothing; to a `<name>-1.open` it works. After a `restore` with a `.open` present the next migration makes a new copy. `backup` leaves SCR-072's folders alone, also those older than 35 days. A backup made after a restore and before the next start, then a rollback to it: everything is still closed.
8. `restore` refuses while either lock is held, and has then changed nothing. The set is still whole after it.
   A failed upgrade, then `backup`: refused with its reason, nothing made, and the `.open` is still there. Then `rollback` to it, a start of the old program, and `backup` works again.
   **A `.open` with something that is not on the list:** `auth/auth.db`, a third file, a symbolic link, a hard link, a directory that is a link, a wrong owner. Each is refused, nothing is installed, and `auth.db` is byte for byte the same.
   `rollback` to a `backup-<time>` with another hash is refused.
9. A volume with `lost+found`, a reserve file, a left-over `reserve.new` and an old `replaced-*`: none is in the set or is moved.
10. A clock behind the backup's last version: no Directory goes out until it has passed.

## Text for the spec

- **B5.5, "Backup":** "`inkfoldmail-admin backup` makes a set of everything while the vault is stopped; it is recommended before an upgrade. A set is `/data/snapshots/backup-<time>`: copies of the databases, links to the blobs, and one manifest with the SHA-256 of every file. An encrypting tool such as restic carries it away. The signature (E-7) comes later; until then the hash of the manifest is noted outside the backup and `restore` and `rollback` ask for it. The restore drill checks it. Sets are kept at most 35 days. What comes out of a set is stored mail and never a permission: after a restore every device is revoked, every token is deleted, every password record is closed, every web session is ended, open invites are expired, no submission is relayed and nothing is asked about one until the rule for a restored vault (card T25d) says otherwise, and no Directory is sent until an owner has confirmed the addresses."
- **B3.1:** `vault-core`: its row stays as SCR-102, change 1, words it. Its rule on `/data` covers `/data/auth` too: in test installs only owner and mode keep `vault-core` out of that folder, with a check at each start, and no build of `vault-core` without the feature `test-install` starts until the folder is out of `/data`. That move is a request of its own (SCR-104, pull request 226, proposed). `vault-auth`: "`/data/auth`". Each locks its directory and reads and removes the marks in it. A row for `inkfoldmail-admin`: "`backup`, `restore`, `rollback`: as root, no network, only while both are stopped".
- **B5.7, after SCR-063's sentence on `revoke`:** "A closing after a restore sets `revoked` for every device, before anybody is served. Nothing else writes it."
- **B3.2, step 3:** "after its migrations and before it serves, each of the two carries out a closing that a restore has left."
- **B3.3, "Migration failure":** add "This works while the migration has not ended. After that only a `restore` of a backup does, and it logs every device out."

## Open: owed before real mail

**A member whose device list changed after the backup** (*the CTO, 2026-12-29: owed before real mail*). The restored vault has the older list and the older KeyBundle, and the recovery builds the next ones on them. Their versions can then be lower than the highest that the edge has accepted for this account, and the edge refuses a lower KeyBundle (SCR-049; B5.1, "It rejects lower versions").

*What the member would see* (*worked out*): the 24 words are taken, the old mail is there, and everything looks well. New mail still comes until the KeyBundle that the edge holds expires. **Then nothing new arrives, and nothing on the screen says why.** The edge answers `451`, the senders try again, and after some days they get the message back (*recalled*: often four or five).

*What is owed:* a way for the recovery to sign above the edge's version. *Recommended* (*judgment*, medium): the edge tells the vault its highest version when it refuses, and the app signs above it, with a limit on the jump, because the edge is not trusted. That is a new frame or field of EVP, which B0.9 protects, so **it needs a request of its own.**

**A member who reset the keys after the backup. This is worse than a changed list** (*the CTO, 2026-12-29: owed before real mail*). After a reset the edge pins the new AIK and refuses the bundles and lists of the old one (B5.1; ADR-001, point 8, proposed; the reset itself is not designed, O-12). The restored vault has only the old keys and the old recovery key. So the edge refuses everything that the recovery signs, **and no higher version cures it.** The member sees the same as above: old mail, and then no new mail. Mail that the edge sealed to the new keys after the reset cannot be opened with the old ones. *What is owed:* the request that designs the reset, or one of its own, says how the edge and a restored vault come together again; that too meets EVP. Until then the way out is a new account.

**Who is told meanwhile** (*ruled by the CTO, 2026-12-29*): **the operator, by the output of `restore`,** before the first change and at the end: "Members who changed their devices or reset their keys after <time of the set> may stop getting new mail. Ask each of them." The tool cannot name them, because it opens no database. The vault's alert for a missing KeyBundle (B5.1; INV-6) comes later, when the mail has already stopped. The member is told by nobody but the operator.

**An install in public mode.** There a restore shuts every member out, and nobody can come back until recovery in public mode exists (SCR-101, point 10: no enrolment, no link and no recovery there).

## Open, for the CTO

1. **SCR-033's list of commands that run without `load()`.** `backup`, `verify` and `rollback` are not on it, and "restore a vault" waits there for WB-09. An amendment for the four is owed by the CTO; T30a and T30b wait for it. SCR-033 is not changed here.
2. **What a restored vault may send and ask (T25d).** Not drafted. Until then R4 holds.
3. **Old intents after a restore** (SCR-072).
4. **Who builds R6.** T37 is named for it, and its card does not have it.
5. **Copies of `auth.db` below `/data`.** `backup-<time>`, `replaced-<time>` and `incoming-<time>` each hold `auth/auth.db`, and all three lie below `vault-core`'s rule on `/data`. Only owner and mode keep `vault-core` out of them, and the check at each start (SCR-102, decision 3) looks at `/data/auth` alone. This text gives no owner and mode for the top folders `incoming-<time>` and `replaced-<time>`; *recommended:* root, 0700, as each `backup-<time>` has. SCR-104 (pull request 226, proposed) moves the copies out too.

## Effects elsewhere

1. **SCR-072, change 6,** makes the copy before a migration (*ruled by the CTO*, decision 4). For its cards: `/data/snapshots` is `vault-core`'s, and `rollback` relies on `.open` being gone before anybody is served. **It also relies on the folder holding every database that the start migrates** (step 4 there). That holds for the account databases too: question A was answered yes on 2026-12-29 (the words are in decision 4), and by the CTO's reading change 6 copies them before it migrates them. SCR-072's own text says so since pull request 153. If a later text lets the start migrate them without a copy, decision 4, point 1, has to be read again: it would put `system.db` back beside newer account databases.
2. **SCR-082 and R1.** *Ruled by the CTO, 2026-12-29:* R1 may revoke remembered browsers in `device_index`, since a recovery revokes every browser anyway (SCR-082, 1.10).
3. **SCR-070.** `recovery_key` must survive R2, which is why the record is overwritten and not deleted. If that table ever hangs on something else, R2 has to be read again.
4. **SCR-069 and SCR-071** have no answer for the two points under "Open", and SCR-071 leaves the reset out (O-12).
5. **SCR-063** gains the second writer (R1). **SCR-074** has the locks first in its step 7, as S1 needs them.
6. **Cards:** T22d3b and T20d1a (locks, closing, marks), T25d (R4), T17b (`Nack` 3), T34 (R3), T37 (the recovery). R6: open.
7. **SCR-102 and SCR-104.** This request has `/data/auth` inside `/data`: the lock of S1, the set of S2, the mark `/data/auth/closing`, and the moves of `restore`. When SCR-104 (pull request 226, proposed) moves the folder out, these places have to be read again. Until then a restored `/data/auth` must belong to `vault-auth` and have the mode 0700, as in the vault that was backed up, or `vault-core` refuses to start (SCR-102, decision 3).

## What it does not decide

The signature and its key (E-7, O-31); the recovery route; the form of the owner's confirmation (administration cards); both hosts lost; primary mail (H37). `fsck` and its doors stay with SCR-001.
