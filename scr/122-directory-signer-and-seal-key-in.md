# SCR-122: The Directory key that `last_version` counts for, and the way in of that key

- Status: accepted by the CTO under the CEO's delegation, 2026-12-31, with the amendments below, after the CTO read it whole and a Fable 5.2 check; not reviewed by a human cryptographer (B6.9), which stays owed before real mail; a check that refuses a Directory key that comes back is owed before real mail
- Date: 2026-12-30
- Author: drafted for the CTO by an agent
- Spec sections changed: B5.5 (`system.db` version 5, the table `directory`); B5.1 ("Directory")
- Protected parts touched: B0.9, "EVP semantics (B5.3)" (which version the vault may issue) and the cryptographic design in B6.1 to B6.8 (which key signs, and how it reaches a daemon in a test install)
- Human review needed: none beyond the CTO. **Not reviewed by a human cryptographer** (B6.9); that review stays owed before real mail
- Contract files: the `directory` line of `spec/system.sql`, and `contracts.lock` (only through `cargo xtask contract-hash --update`): a commit of the CTO's, merged through a merge train together with card T32c8's migration
- Sources, accepted: SCR-003, part a; SCR-074; SCR-078; SCR-088; SCR-089; SCR-112. The CTO's ruling "a vault's clock that once stood far ahead" of 2026-12-30 (`plan/tasks/T15.md`)
- Line numbers: at `99cd894a`, before the pointer lines and card changes that came with this request's acceptance

## Why

1. The ruled way out for a clock that once stood far ahead is a new Directory key: `last_version` counts for one key. So the vault must keep the public key under which `last_version` was issued. No accepted text has a place for it. The lines of version 5 are on `main` without it (pull request 369); no migration of version 5 is merged, so the column still joins version 5.
2. SCR-074, rule 6, as SCR-112 changed it, says that the Directory's signing key joins with T17d as the third item, with no form and no refusal.

## Amendments at acceptance (2026-12-31)

The six of the Fable 5.2 check that the CTO took (its seventh, a further `CHECK`, is not taken):

1. Version 5 is on `main` without `signer`: change 1, "Why" and the header say so.
2. SCR-112 is named: the items of `vault-core` and the order of its refusals (changes 3 and 4).
3. Changes 7 and 8, on the edge's seal key, are withdrawn.
4. The key that comes back: what breaks, and that a check is owed before real mail (change 2).
5. One refusal more: the Directory key is not the link's key (change 4).
6. Wording: changes 2, 3, 4 and 6 and the table of card T32c8.

## What this is, for the invariants and the shared database

`signer` is **install data**: the public half of the install's Directory key, the same 32 bytes that stand in the signed configuration as `vault.directory_key`. It holds no account, no member and no request of a member. `vault-core` writes it when it issues, as it writes `last_version`, which the accepted decision 5 already puts in that row. **It is no new exception to the `system.db` rule of `CLAUDE.md`, and none to INV-11** (the CTO's reading, not the CEO's words). The seed is read in a test build only and written nowhere.

**To the CEO** (this is the telling; nothing is asked of him): the shared database gains one column with a public key of the install, and no member's data.

## The changes

### 1. SCR-003, part a, decision 5 (`scr/003-domains-and-addresses.md:151`)

Now:

> `CREATE TABLE directory(id INTEGER PRIMARY KEY CHECK(id=1), dir_key BLOB NOT NULL CHECK(length(dir_key)=32), last_version INTEGER NOT NULL DEFAULT 0 CHECK(last_version>=0)) STRICT;`

New:

> `CREATE TABLE directory(id INTEGER PRIMARY KEY CHECK(id=1), dir_key BLOB NOT NULL CHECK(length(dir_key)=32), last_version INTEGER NOT NULL DEFAULT 0 CHECK(last_version>=0), signer BLOB NOT NULL DEFAULT x'' CHECK(length(signer) IN (0,32))) STRICT;`
>
> `signer` is empty before the first issue, and else the public Directory key under which `last_version` was issued.

`spec/system.sql` on `main` has version 5 without the column (pull request 369). The change is its `directory` line (and `; SCR-122` in the marker above it), with its line of `contracts.lock`. The CTO made both in a commit of its own (`99cd894a`), which merges through a merge train together with card T32c8's migration:

```diff
--- system.db, version 5 (SCR-003, part a, decision 5).
-CREATE TABLE directory(id INTEGER PRIMARY KEY CHECK(id=1), dir_key BLOB NOT NULL CHECK(length(dir_key)=32), last_version INTEGER NOT NULL DEFAULT 0 CHECK(last_version>=0)) STRICT;
+-- system.db, version 5 (SCR-003, part a, decision 5; SCR-122).
+CREATE TABLE directory(id INTEGER PRIMARY KEY CHECK(id=1), dir_key BLOB NOT NULL CHECK(length(dir_key)=32), last_version INTEGER NOT NULL DEFAULT 0 CHECK(last_version>=0), signer BLOB NOT NULL DEFAULT x'' CHECK(length(signer) IN (0,32))) STRICT;
```

`:155`, now "*Run:* a second row, 31 bytes, a text of 32 characters and −1 are refused." Add behind it:

> A `signer` of 31 or 33 bytes is refused; an empty one and one of 32 are taken.

`:158`, now "it gives `dir_key`, the active names and the rows, and raises `last_version`." New:

> it gives `dir_key`, `signer`, the active names and the rows, and raises `last_version` together with `signer`, in one transaction.

`:159`, now "`last_version` is raised and on disk **before** a Directory with that version is sent (T17d)." New:

> `signer` and `last_version` are written and on disk **before** a Directory with that version is sent (T17d2).

### 2. SCR-088, decision 4 (`scr/088-directory-bytes.md:93`)

Now:

> **`version` is the vault's clock at the issue, in whole seconds since 1970, and always higher than the last one issued. The vault never issues a version above its own clock.** If the clock has not passed the last version, the vault waits.

New:

> **`version` is the vault's clock at the issue, in whole seconds since 1970, and always higher than the last one issued under the same Directory key. The vault never issues a version above its own clock.** If the configured key is another one than `signer`, `last_version` counts as 0, and the vault writes `signer` and the new `last_version` in one transaction, on disk before any byte of that Directory is sent. If the clock has not passed the last version under the configured key, the vault waits.

*The ruled wording was* "sets `signer` to it and `last_version` to 0 in one transaction, before it issues". The one call gives the same states: the floor is 0 because the key differs, and a stop before the write leaves both as they were.

`:96`, now "The way out needs an owner's act. **T17d is not released before that way out is ruled** (*open*)." New:

> The way out is a new Directory key in a new signed configuration, and nothing else (ruled by the CTO, 2026-12-30). **A Directory key never comes back:** one that was once configured is never configured again, because every Directory signed under it would verify again.
>
> The sentence "always higher than the last one issued under the same Directory key" holds only while no Directory key is configured a second time. Nothing in the vault or the edge notices one that is: `signer` knows the last key only, and the edge's stored file under another key counts as none. A key is retired only once `vault-core`, `edge-spool` and `edge-smtpd` have each started with the new configuration: each has a mark of its own, and one that was not started again, or never saw the new file, still checks under the old key (SCR-033, decision 6, "What it does not stop", (b) and (c)). **A check that refuses a Directory key that comes back is owed before real mail** (no card yet). A copy of the edge's whole disk from before the change brings a retired key back without the operator ((d) there, the known limit).

The sentences go into the operator's guide too.

### 3. SCR-074, part 2, rule 6, the row `vault-core`

Now, as SCR-112 changed it:

> the link's key, then the key for clients, both PKCS#8. The key that signs the Directory joins with T17d (SCR-088) as the third.

New:

> | `vault-core` | the link's key, PKCS#8; from the merge of card T20d3 on, the key for clients, PKCS#8 (SCR-112); **last, the 32-byte seed** of the Ed25519 key whose public half is `vault.directory_key` (SCR-088, decision 5). Two items until T20d3 is merged, three from then on; any other count is a wrong count |

A configuration without `vault.directory_key` is no start at step 2 of SCR-074's order, as for any missing field. Rule 1 stands: a build without the feature refuses, and nothing writes the seed. Where this key rests in a real install stays O-31's.

### 4. SCR-074, rule 7, for `vault-core`

Too many or too long items, and a cut item, stand as they are. Then, in this order:

> a wrong count; a key that its own `load` refuses or that is of another kind for its place, a seed that is not 32 bytes included, all items before any is matched (SCR-112, decision 3); the link's key is not that of the configured certificate; the key for clients is not that of its certificate (SCR-112); the seed's public half is not `vault.directory_key`; the public half of the Directory key is that of the link's key (SCR-088, decision 5, turned that reuse down).

The lines of the last two, constant and with no byte of the input (the second is the writer's wording):

> "refusing to start: the key of the Directory is not vault.directory_key of the configuration"
> "refusing to start: the key of the Directory is the key of the link"

### 5. SCR-088, test 11 (`scr/088-directory-bytes.md:224`)

Now: "A vault clock that was set back: nothing is issued until it passes the last version." New:

> A vault clock that was set back: nothing is issued until it passes the last version issued under the same Directory key. With another configured key the vault issues at its clock.

### 6. SCR-078, R3 and test 10 (`scr/078-restore-and-rollback.md:114`, `:213`)

`:114`, now "higher than the last one issued, **never above its own clock**". New: "higher than the last one issued under the same Directory key, **never above its own clock**".

`:213`, now "A clock behind the backup's last version: no Directory goes out until it has passed." New:

> A clock behind the backup's last version, while the backup's `signer` is the configured key: no Directory goes out until it has passed. With another configured key the floor is 0 (change 2) and the vault issues at its clock, once the addresses are confirmed.

### Changes 7 and 8: withdrawn

They gave the way in of the edge's seal key. **SCR-074's amendment of 2026-12-31 (card T13c2) is the accepted text for it** and says more; change 8 contradicted its ruling on two keys with the same public half. It is not changed here.

### Left as they are

`003:147`, `:323` and `:353` speak of what T17d waited for; this request and the CTO's ruling answer `:353`. `003:511` (part b, proposed) and `088:94`, `:95`, `:262` stay true as written.

## Card T32c8 (`plan/tasks/T32.md`): what changes

| Place | New |
|---|---|
| "The contract file", the three lines | the `CREATE TABLE directory` line with `signer`, as above; changed by the CTO, not by the engineer |
| Deliverable 9, "It raises `last_version`, never to the same number or a lower one" | "`raise(version, signer)` writes both in one transaction. It takes a version that is higher than `last_version`, and, if `signer` is another than the stored one, any version from 0 to 2^63 − 1 (the vault never calls it with 0)." "Another" is a comparison of the bytes; an empty stored `signer` is another one than any key. It also gives `signer` |
| "Types and signatures" | `pub fn raise(&self, version: u64, signer: &[u8; 32]) -> Result<bool, SystemError>;` and `Routing` gains `signer: Option<[u8; 32]>`: `None` for the empty column; any other length is `DamagedRow` |
| Test 7, the words on `raise` | "`raise`: under the stored signer a higher version is taken, the same and a lower one are not; under another one a lower version is taken too, and both columns change together; after the file is closed and opened they are there; a stop before the commit leaves both as they were; a version above the largest `i64` is not taken." |
| Test 8, what the table refuses | add: a `signer` of 31 and of 33 bytes, and a text; a row written without `signer` has an empty one |
| R8, "`raise` refuses an equal number too" | "under the stored signer" behind those words |

## Text the spec gains

With SCR-003's version 5 in B5.5: the column `signer`. In B5.1, "Directory", the sentence of change 2, "A Directory key never comes back", and: "That the version is higher than the last one under the same key holds only while no Directory key is configured twice. A key is retired only once `vault-core`, `edge-spool` and `edge-smtpd` have each started with the new configuration. A check that refuses a Directory key that comes back is owed before real mail. A copy of the edge's whole disk brings a retired key back without the operator (SCR-033, decision 6, (d))."

## Tests

| Where | Test |
|---|---|
| T32c8 | tests 7 and 8, as above |
| T17d2 | another configured key after a far-ahead version issues at the clock and changes `signer`; a kill between `raise` and the send gives a higher version next; a seed for another public key, or of 31 or 33 bytes, is no start |
| T17d2 | a seed whose public half is the link key's is no start; the count is two until T20d3 makes it three |
| T17d2 | a build without the feature reads no seed (SCR-074, rule 1) |

*Run* (`sqlite3`, a table in memory): an empty `signer` and one of 32 bytes are taken; 31 bytes, 33 bytes and a text of 32 characters are refused.

## Effects elsewhere

| Text | Effect |
|---|---|
| SCR-003, SCR-074, SCR-088, SCR-078 | a line in each header, naming this request; SCR-088 also one in decision 5 |
| SCR-112 | its row for `vault-core` reads as change 3 |
| Cards T32c8 and T17d2 | as above and as their own text |
| The operator's guide | a Directory key never comes back |

## Not checked

No Rust code was written or run. Whether any other accepted text speaks of the last version outside `scr/` and `plan/tasks/T32.md` was not searched. `plan/tasks/T32.md` lines `:957` and `:991` were read in the search only and are left; R8 (`:961`) has its row in the table above.

## Open questions

A Directory key never comes back: held by the operator's guide only. Accepted for test installs; the check that refuses one that does is owed before real mail. A copy of the edge's whole disk from before the change brings the old configuration, its mark and the old Directory back together (SCR-033, decision 6, "What it does not stop", (d)): a retired key also returns that way, without the operator.
