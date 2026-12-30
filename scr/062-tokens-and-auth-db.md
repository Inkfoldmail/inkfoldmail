# SCR-062: The tokens, and the tables of `auth.db`

- Status: **accepted by the CTO under the CEO's delegation**, 2026-12-29; checked by an Opus 5.6 agent under the CEO's interim rule, whose findings are in the text as the CTO ruled on them. The Fable 5.2 read is owed. **Not reviewed by a cryptographer.** `spec/SPEC.md` is not edited here. **Corrected on 2026-12-29, accepted by the CTO under the CEO's delegation,** after the review of card T22b3: `expires` of a spent token (change 1, and test 6b). The SQL does not change. **Changed by [SCR-104](104-the-login-records-leave-data.md), 2026-12-30:** the place of `auth.db` (`/auth/auth.db`)
- Date: 2026-12-29
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B5.5 (a new block of SQL), B5.7 ("OPAQUE", "Devices and tokens", "Rate limiting"), B2.4 (one sentence). The new file `spec/auth.sql`
- Protected parts touched: the cryptographic design (B0.9), in B5.7. INV-4, INV-5 and INV-11 are applied and not changed; change 6 says against whom INV-4 does not hold
- Human review needed: the CTO accepts it under the CEO's delegation. **Not reviewed by a cryptographer** (B6.9): the form of the tokens and the OPAQUE user id. That review stays owed before real mail
- Sources: T22, OP-4, OP-6 to OP-8 and OP-12; `spec/crypto.md`, O-34 and O-35; SCR-045, decision 9 (accepted), which asks for "a second request"; SCR-060 (accepted); T32, OP-6, OP-7 and OP-11; the check of this request ("the check") and the CTO's rulings on it and on the login cards, 2026-12-29

*Quoted* is from the source named. *Run*: tried in SQLite 3.50.4 with the settings of B5.5, by throwaway scripts and not by our code (`rusqlite` 0.44.0 brings 3.55.0). *Worked out*, *judgment* and *recalled* are what they say. "Ruled" is a ruling of the CTO of 2026-12-29 on the login cards, on SCR-060 or on the check.

## Summary

B5.5 names `/data/auth/auth.db` and gives it no table, and B5.7 gives the tokens a life and claims but no form. This request gives both. It fixes the OPAQUE user id and the nonces. It takes the limit for each address off login and refresh, and counts the backoff for each device, as SCR-060 says.

## Changes

### Change 1: B5.5, a block for `auth.db`, and `spec/auth.sql`

- **Now:** the layout names `/data/auth/auth.db` (`spec/SPEC.md:583`). There is no SQL for it.
- **Proposed**, after the block of `system.db`, and as the whole file `spec/auth.sql`, with its line in `contracts.lock`:

```sql
-- auth.db, version 1. SQLite 3, one file: /data/auth/auth.db.
-- Every column that ends in sha256 holds the SHA-256 of a token's text. Times are seconds since 1970.
CREATE TABLE migration(db TEXT, version INTEGER, applied INTEGER, PRIMARY KEY(db,version)) WITHOUT ROWID;
CREATE TABLE credential(account_uuid BLOB PRIMARY KEY CHECK(length(account_uuid)=16), record BLOB NOT NULL CHECK(length(record)=192)) WITHOUT ROWID, STRICT;
CREATE TABLE device_key(device_id BLOB PRIMARY KEY CHECK(length(device_id)=16), account_uuid BLOB NOT NULL CHECK(length(account_uuid)=16), pubkey BLOB NOT NULL CHECK(length(pubkey)=32)) WITHOUT ROWID, STRICT;
CREATE TABLE refresh_token(sha256 BLOB NOT NULL CHECK(length(sha256)=32), device_id BLOB NOT NULL REFERENCES device_key ON DELETE CASCADE, state TEXT NOT NULL CHECK(state IN('newest','replaced','spent')), spent INTEGER, expires INTEGER NOT NULL, CHECK((state='spent')=(spent IS NOT NULL)), PRIMARY KEY(device_id,sha256)) WITHOUT ROWID, STRICT;
CREATE UNIQUE INDEX refresh_live ON refresh_token(device_id,state) WHERE state<>'spent';
CREATE TABLE access_token(sha256 BLOB PRIMARY KEY CHECK(length(sha256)=32), device_id BLOB NOT NULL REFERENCES device_key ON DELETE CASCADE, refresh_sha256 BLOB NOT NULL CHECK(length(refresh_sha256)=32), jkt TEXT NOT NULL CHECK(length(jkt)=43), origin TEXT NOT NULL CHECK(origin IN('login','refresh')), expires INTEGER NOT NULL) WITHOUT ROWID, STRICT;
CREATE INDEX access_device ON access_token(device_id);
```

> `auth.db` belongs to `vault-auth`, which alone opens it and migrates it before it listens. Its `migration` rows have `db` = `auth`, and `applied` is the time in seconds since 1970. A missing file is an error at the start, never a new file.
>
> A refresh token is `newest`, `replaced` or `spent`; `spent` is also the time when it became so. When a token becomes `spent`, its `expires` becomes the earlier of its own and that of the token that replaced it. A token that has *ended* has no row. A first use changes something only while a `replaced` token stands beside the newest pair. Each of these is one transaction, which takes the write lock before it reads, reads the state again and is on disk before the answer: a login, a refresh, a first use, a logout, a new password. A refresh that is refused for too many access tokens is a use, and that is stored too.
>
> `access_token.origin` is `login` until the token's account gets a new password, then `refresh`. A new password is stored only if the access token of the request still lives and has the origin `login`. A login makes tokens only if `credential.record` is still the one with which it started.
>
> `vault-auth` does not learn of a revocation. The rows of a revoked device stay, so that it can be told. Expired rows go in the next transaction of their device, and those of every device when `vault-auth` starts. When an account is offboarded its tokens go (B5.10); when it is deleted, its `device_key` and `credential` rows go too. The calls for these two come with T35.

- **Why:** T22, OP-8. The states are those of SCR-060, decision 5. `refresh_sha256` names the pair and is no reference: the rules end both together, and a reference would need one more index.
- **Why `expires` changes** (*corrected* on 2026-12-29; nothing was said): the vault remembers a spent token only until the earlier of the two ends (SCR-060, decision 5). After a clock was set back the older token can have the later end, and a phone that slept until the newer one had expired would be revoked.
- **Why the key of `refresh_token` begins with the device:** ruled on the check. Every question about a refresh token has the device, and the hash is random, so with the hash alone as key the rows of one device lie all over the file. With 2.16 million rows the check measured (*run*, a laptop's SSD) 297 MB against 165 MB, and 28 ms against 2.5 ms for a login that ends 2,880 rows, all under the one write lock.
- **Why `STRICT`:** `length()` also counts letters and digits. Without it SQLite takes an id as text, and `expires` = 'never', which is alive at every time (*run* by the check). The four new tables have it; `migration` stays as B5.5 has it.
- **Why `device_key`:** a proof is checked before there is a caller, and `account.db`, which has the key in `device`, opens only for one. Ruled: "a device's public key for the proof is login material of vault-auth, like the OPAQUE record that B5.5 already puts beside `account.db`, and no call gives it to a member". So INV-11 holds as it stands. Told to the CEO.
- **Not in it:** the sealed `ServerSetup`. What seals it is open (O-33), so it comes with that answer, as migration 2 or as a file. Until then `vault-auth` has no real start.
- **Owed:** B5.5 wants a copy of every database before a migration, and `vault-auth` can write only in `/data/auth` (T32, OP-11). That is needed before migration 2. An older `auth.db` that is put back makes spent tokens and old passwords valid again. ADR-007, point 8 (proposed), deletes the tokens after a restore; for `inkfoldmail-admin rollback` nothing says so yet (T30).
- **Invariants and tests:** the table of tests below.

### Change 2: B5.7, "Devices and tokens", the access token

- **Now:** "Access token: 15 minutes, `{sub, dev, exp, jti, cnf.jkt}`."
- **Proposed:**

> Access token: 15 minutes. Access and refresh tokens are each 32 random bytes, written as 43 characters of unpadded base64url. The text says nothing and is stored nowhere: the vault keeps its SHA-256 and looks it up. `sub`, `dev`, `exp` and `cnf.jkt` are the columns of that row, and the hash stands for `jti`. A token has no signature and there is no key for it.

- **Why:** O-35 recommends it and it is ruled (OP-17). A signed token would save a lookup, but SCR-060 needs one anyway: a login ends earlier tokens, and row 14 asks whether the token has ended. A lookup by hash compares no secret, so `subtle` has no part in it.

### Change 3: B5.7, "OPAQUE", a bullet

- **Now:** nothing. T21's code takes `user: &[u8]` and does not say what it is.
- **Proposed:**

> - The OPAQUE user id is the 16 bytes of `account_uuid`. No client or server identity is passed. An account without a record is answered with the library's dummy record under the same user id. The session key of a login is dropped; nothing uses it.

- **Why:** O-34, ruled (OP-24). A login name can change and would then make the record useless; the id does not. **This must hold before the first registration:** a later change makes every record useless.

### Change 4: B5.7, "Devices and tokens", the nonces

- **Now:** "Every request carries a DPoP proof (RFC 9449): … and a `DPoP-Nonce`." and "The server keeps a `jti` cache for 120 s, sharded per account. On overflow it demands a fresh nonce."
- **Proposed**, added after them:

> A nonce is 16 random bytes in unpadded base64url. Each account has its own, for every endpoint. They are made together with the account's `jti` cache, live only in memory, and end with it. A new one is made when the present one is older than 300 s; the one before stays valid until the next. The cache holds 1,024 entries for an account. When it is full nothing is freed early: the request is refused and the client waits (SCR-060).

- **Changed by [SCR-065](065-nonce-greatest-age.md), 2026-12-29:** after "the one before stays valid until the next" comes a greatest age of 1,200 s.
- **Why:** SCR-045, decision 9, left this to "a second request, before T22b". Ruled (OP-20). 300 and 1,024 are *judgment* and settings. *Worked out:* 1,024 in 120 s are 8.5 requests a second for one account.

### Change 5: B5.7, "Rate limiting"

- **Now:** "1 s × 2ⁿ per account, capped at 15 minutes and never permanent. 30 attempts per hour per IP address."
- **Proposed:**

> 1 s × 2ⁿ per device, capped at 15 minutes and never permanent; n counts the logins and the password changes that the device has started since its last successful login, and it is kept in memory. Each such start is one guess at the password. A password change counts for the device whose access token it carries. A successful login sets n of its own device to 0 and of no other; a finished change sets no n back. A device has at most 32 live access tokens; a refresh above that is refused until one expires. 30 attempts per hour per IP address for calls that no registered device signs (invites, links, recovery).

- **Why no limit for each address:** ruled (OP-21; SCR-060, decision 5). In public mode the vault sees the edge's address for every client (B5.11), so one member could stop every login. A login needs a registered device's key, and one device gets at most 13 starts in its first hour (*worked out*: at 0, 1, 3, 7 … 1,023, 1,923 and 2,823 s), then 4 an hour. So for one device the limit of 30 was never the tighter one. It stays for the calls of a stranger (T37).
- **Why for each device and not for each account:** ruled on the check, and in SCR-060, decision 5. A start needs a registered device's key, so a thief with one device has the same 13 guesses in the first hour. Counted for the account, that thief could take every free start and keep the member from logging in; counted for the device, the member's other devices never wait for it.
- **Why a password change counts too:** ruled on the check of SCR-064. `registration_start` and `login_start` evaluate the same function for the same user id, so whoever holds an unlocked device just after a login could test guesses without a wait. (RFC 9807, `vectors/third-party/opaque/rfc9807.txt:862-868` and `:1331-1337`: both derive `oprf_key` from the same seed and the same `credential_identifier`.) The first start after a successful login is free, so an honest change waits for nothing.
- **Known cost:**
  - A thief with several devices of the member has that many times the guesses.
  - On a stolen device that comes back to the member, the thief's wait still runs, at most 15 minutes.
  - A successful login on the same device sets the count back, so it gives a thief who shares that device 13 more guesses in the next hour.
  - A restart of `vault-auth` forgets the waits. The memory is one entry for each registered device.
  - Refreshes with the *replaced* token never reach the limit of 32. One account can cause up to 1,024 commits in 120 s, where the proof cache stops it. T22d3 measures it.
  - 32 is *judgment*.

### Change 6: B2.4, `vault-auth`

- **Now** (`spec/SPEC.md:273`): "It holds the device CA key: a vault compromise can mint certificates, but INV-4 still demands device proof keys."
- **Proposed**, in place of that sentence:

> It holds the device CA key and the public keys against which proofs are checked. INV-4 does not hold against whoever has taken it over: they can mint certificates, name a key of their own and act as any device, an owner's included. They get ciphertext and metadata, can change or delete them, can send mail in a member's name, can use the admin methods, and can have any device revoked. They get no key that opens mail.

- **Why:** with change 1 the second half of the sentence no longer holds against a taken-over `vault-auth`.
- **What narrows it, ruled:** once `account.db` has the table `device`, `vault-core` compares the key that `vault-auth` names with `device.pubkey`, for **every** request with a token. An admin method opens no account database itself, so there the caller's own is opened for this. Login and refresh have no caller, so there it cannot. The card that brings the table `device` builds it; it costs one read for each request.

## Tests

| # | Test | Expected | State |
|---|---|---|---|
| 1 | The file is accepted; each `CHECK`, type, reference, primary key and the unique index `refresh_live`, 35 wrong rows, 12 of them for `STRICT` | Each refused | *Run* |
| 2 | Deleting a device | Its tokens go; the account's record stays | *Run* |
| 3 | A new password with two devices of the account and one of another | No token of the account is from a login; the other account's is. A second change by the other device is refused | *Run* |
| 4 | A login that began before the change | The record's hash is another one: no tokens | *Run* (the comparison) |
| 5 | The table of T22b3 over these tables: lost, late and doubled refreshes; 120 s and 121 s; a thief before and after; a login; the limit | As in the card | *Run*: 30,000 random histories, no honest device revoked or asked for the password. With 119 s in place of 120: 33 revoked |
| 6 | A process killed before and after the commit; two connections at once, 300 rounds for each pair of events | Before: nothing changed. After: a refresh can be sent again. At most one newest pair, never *reused* | *Run* by the check, not in our code; T22b5 |
| 6a | The writes of one refresh: *replaced* to *spent*, *newest* to *replaced*, new row; then with the second or the third of them first | Taken; refused by `refresh_live` | *Run* |
| 6b | A token becomes `spent` whose own end is later than that of the token that replaced it, and one whose end is earlier | `expires` is the end of the newer one; its own | Not run; T22b5 |
| 7 | The stored file holds no text of a token | None found | Not run; T22b5 |
| 8 | Two devices of one account; login starts and password starts of one device | They share no wait; one count | Not run; T22d1 |

## What this does not change

The life of the tokens; the proof (SCR-045); the endpoints and the rule of reuse (SCR-060); `account.db` and its table `device`; `system.db`; what unseals `ServerSetup` (O-33); WebAuthn; the calls of invites, links and recovery.

## Effects elsewhere

- SCR-006 no longer owes the tables of `auth.db`. `spec/crypto.md`: O-34 and O-35 are answered; K-40 falls away.
- `xtask/layers.txt`: `inkfold-authsvc` gets `rusqlite` and `inkfold-tenancy`, and only `vault-core` may name `AccountDbPool` (OP-28, ruled). They come with T22b5. No new package.
- **T22d1 changes:** the wait is for each device. T22b5 is no longer blocked by this request. T22b2, T22b3 and T22b4 do not change (T22b4 does: SCR-065).
- SCR-060, decision 5, and SCR-064, decision 3, say the same of the wait.

## Open question

**How large it gets.** A client that refreshes every 15 minutes leaves 2,880 spent rows in 30 days; 750 such devices leave 2.16 million, 165 MB (*run* by the check). Recommendation: accept, and measure in T22b5. If it is too much, old spent rows go first; a very old stolen token is then *invalid* and not *reused*.

## Not checked

No Rust was built, and nothing ran on Linux, on a hard disk or in SQLite 3.55.0. A killed process tests that a commit is whole, not a loss of power. The times and sizes are the check's; the rules of the tokens ran in the author's model (*run*), the backoff in none.

## Row for the decisions log

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| 2026-12-29 | **SCR-062 accepted: the tokens and `auth.db`.** Tokens are 32 random bytes; only their SHA-256 is stored. `spec/auth.sql` is a contract: records, the devices' public keys for the proof, tokens. The OPAQUE user id is `account_uuid`, without identities. Nonces are 16 random bytes for each account, new every 300 s. The backoff counts for each device, not for each account; a password change counts in it like a login. The limit of 30 attempts for each address holds only for calls that no registered device signs. | CTO, under the CEO's delegation | B5.5 gave `auth.db` no table and B5.7 the tokens no form. Counted for the account, a thief with one device could keep the member from logging in | A signed token; the device's key in `system.db`; a fifth call into `account.db` without a user; the hash alone as key of `refresh_token` | A taken-over `vault-auth` can act as any device, an owner's included, and have any device revoked. A thief with several devices has that many times the guesses. Not reviewed by a cryptographer. 300, 1,024 and 32 are judgments. The Fable 5.2 read is owed |
