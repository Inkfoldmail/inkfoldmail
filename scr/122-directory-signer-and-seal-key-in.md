# SCR-122: The Directory key that `last_version` counts for, the way in of that key, and the way in of the edge's seal key

- Status: proposed; working reading of the CTO, 2026-12-30
- Date: 2026-12-30
- Author: drafted for the CTO by an agent
- Spec sections changed: B5.5 (`system.db` version 5, the table `directory`); B5.1 ("Directory")
- Protected parts touched: B0.9, "EVP semantics (B5.3)" (which version the vault may issue) and the cryptographic design in B6.1 to B6.8 (which key signs, and how it reaches a daemon in a test install)
- Human review needed: the CTO accepts it under the CEO's delegation, after reading it whole and after a Fable 5.2 check of it. **Not reviewed by a human cryptographer** (B6.9); that review stays owed before real mail
- Contract files: `spec/system.sql`, `contracts.lock` (only through `cargo xtask contract-hash --update`, in the CTO's pull request for version 5)
- Sources, accepted: SCR-003, part a; SCR-074; SCR-088; SCR-089. Card T13c2 (`plan/tasks/T13.md`, "What an SCR must add"). The CTO's ruling "a vault's clock that once stood far ahead" of 2026-12-30 (`plan/tasks/T15.md`)

## Why

1. The ruled way out for a clock that once stood far ahead is a new Directory key: `last_version` counts for one key. So the vault must keep the public key under which `last_version` was issued. No accepted text has a place for it, and the column belongs in version 5 before its contract lines merge: afterwards it costs a migration of its own.
2. SCR-074, rule 6, says that the Directory's signing key "joins with T17d (SCR-088)", and gives no form and no refusal.
3. The same rule says of `edge-keyd` "The seal key joins with T13c1 (SCR-089)", with no form and no place either.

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

`spec/system.sql` on `main` ends at version 4, so for that file the change is the block of version 5 with the column:

```diff
+-- system.db, version 5 (SCR-003, part a, decision 5; SCR-122).
+CREATE TABLE directory(id INTEGER PRIMARY KEY CHECK(id=1), dir_key BLOB NOT NULL CHECK(length(dir_key)=32), last_version INTEGER NOT NULL DEFAULT 0 CHECK(last_version>=0), signer BLOB NOT NULL DEFAULT x'' CHECK(length(signer) IN (0,32))) STRICT;
+CREATE UNIQUE INDEX address_primary ON address(account_uuid) WHERE kind='primary';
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

> **`version` is the vault's clock at the issue, in whole seconds since 1970, and always higher than the last one issued under the same Directory key. The vault never issues a version above its own clock.** If the configured key is another one than `signer`, `last_version` counts as 0, and the vault writes `signer` and the new `last_version` in one transaction, before it issues. If the clock has not passed the last version under the configured key, the vault waits.

*The ruled wording was* "sets `signer` to it and `last_version` to 0 in one transaction, before it issues". The one call gives the same states: the floor is 0 because the key differs, and a stop before the write leaves both as they were.

`:96`, now "The way out needs an owner's act. **T17d is not released before that way out is ruled** (*open*)." New:

> The way out is a new Directory key in a new signed configuration, and nothing else (ruled by the CTO, 2026-12-30). **A Directory key never comes back:** one that was once configured is never configured again, because every Directory signed under it would verify again.

No code notices a key that comes back: `signer` knows only the last one. The sentence goes into the operator's guide.

### 3. SCR-074, part 2, rule 6 (`scr/074-start-order-and-test-keys.md:78`)

Now:

> | `vault-core` | the link's key, PKCS#8. The key that signs the Directory joins with T17d (SCR-088). No key for clients is in this list: who makes it is open (O-31) |

New:

> | `vault-core` | the link's key, PKCS#8; the 32-byte seed of the Ed25519 key whose public half is `vault.directory_key` (SCR-088, decision 5). No key for clients is in this list: who makes it is open (O-31) |

Rule 1 stands: a build without the feature refuses, and nothing writes the seed. Where this key rests in a real install stays O-31's.

### 4. SCR-074, rule 7 (`:80`)

Now:

> a key that its own `load` refuses; a public key that is not the one in the configured certificate (link).

New:

> a key that its own `load` refuses (a seed that is not 32 bytes included: the writer's reading); a public key that is not the one in the configured certificate (link); a seed whose public half is not `vault.directory_key` (Directory).

### 5. SCR-088, test 11 (`scr/088-directory-bytes.md:224`)

Now: "A vault clock that was set back: nothing is issued until it passes the last version." New:

> A vault clock that was set back: nothing is issued until it passes the last version issued under the same Directory key. With another configured key the vault issues at its clock.

### 6. SCR-078, R3 and test 10 (`scr/078-restore-and-rollback.md:114`, `:213`)

`:114`, now "higher than the last one issued, **never above its own clock**". New: "higher than the last one issued under the same Directory key, **never above its own clock**".

`:213`, now "A clock behind the backup's last version: no Directory goes out until it has passed." New:

> A clock behind the backup's last version, under the Directory key of the backup: no Directory goes out until it has passed.

### 7. SCR-074, part 2, rule 6, the row `edge-keyd` (`scr/074-start-order-and-test-keys.md:76`)

Ruled by the CTO, 2026-12-30 (card T13c2; `plan/tasks/T13.md`, Q-3: "The 32-byte seed on standard input"). In place of the row's text:

> the port-25 key; the link's key; **if `edge.seal_keys` is not empty, the 32-byte seed of the private key of its last entry**; for each `dkim` entry its Ed25519 and its RSA key. All are PKCS#8 but the seed. If `edge.seal_keys` is empty the item is missing, and no empty item stands in its place.

The limit of 16 items stays, which leaves room for 6 `dkim` entries (card T13c2; SCR-003, part a, decision 6).

### 8. SCR-074, rule 7, two lines for `edge-keyd`

Behind "a public key that is not the one in the configured certificate (link)" (ruled by the CTO, 2026-12-30):

> a seal key whose public half is not that of the last entry of `edge.seal_keys`; two keys with the same public half.

Rule 7 then reads: … a key that its own `load` refuses (a seed that is not 32 bytes included); a public key that is not the one in the configured certificate (link); a seal key whose public half is not that of the last entry of `edge.seal_keys`; two keys with the same public half; a seed whose public half is not `vault.directory_key` (Directory). Each one constant line; no byte of the input in any output.

### Left as they are

`003:147`, `:323` and `:353` speak of what T17d waited for; this request and the CTO's ruling answer `:353`. `003:511` (part b, proposed) and `088:94`, `:95`, `:262` stay true as written.

## Card T32c8 (`plan/tasks/T32.md`): what changes

| Place | New |
|---|---|
| "The contract file", the three lines | the `CREATE TABLE` line with `signer`, as above |
| Deliverable 9, "It raises `last_version`, never to the same number or a lower one" | "`raise(version, signer)` writes both in one transaction. It takes a version that is higher than `last_version`, and, if `signer` is another than the stored one, any version that the column can hold." It also gives `signer` |
| "Types and signatures" | `pub fn raise(&self, version: u64, signer: &[u8; 32]) -> Result<bool, SystemError>;` and `Routing` gains `signer: Option<[u8; 32]>` (a proposed name) |
| Test 7, the words on `raise` | "`raise`: under the stored signer a higher version is taken, the same and a lower one are not; under another one a lower version is taken too, and both columns change together; after the file is closed and opened they are there; a stop before the commit leaves both as they were; a version above the largest `i64` is not taken." |
| Test 8, what the table refuses | add: a `signer` of 31 and of 33 bytes, and a text; a row written without `signer` has an empty one |
| R8, "`raise` refuses an equal number too" | "under the stored signer" behind those words |

## Text the spec gains

With SCR-003's version 5 in B5.5: the column `signer`. In B5.1, "Directory", the sentence of change 2 and "A Directory key never comes back".

## Tests

| Where | Test |
|---|---|
| T32c8 | tests 7 and 8, as above |
| T17d2 | another configured key after a far-ahead version issues at the clock and changes `signer`; a kill between `raise` and the send gives a higher version next; a seed for another public key, or of 31 or 33 bytes, is no start |
| T17d2 | a build without the feature reads no seed (SCR-074, rule 1) |

*Run* (`sqlite3`, a table in memory): an empty `signer` and one of 32 bytes are taken; 31 bytes, 33 bytes and a text of 32 characters are refused.

## Effects elsewhere

| Text | Effect |
|---|---|
| SCR-003, SCR-074, SCR-088, SCR-078 | a line in each header on acceptance, naming this request |
| Cards T32c8, T17d2 and T13c2 | as above and as their own text |
| The operator's guide | a Directory key never comes back |

## Not checked

No Rust code was written or run. Whether any other accepted text speaks of the last version outside `scr/` and `plan/tasks/T32.md` was not searched. `plan/tasks/T32.md` lines `:957` and `:991` were read in the search only and are left; R8 (`:960`) has its row in the table above.

## Open questions

A Directory key never comes back: held by the operator's guide only. Accepted for test installs.
