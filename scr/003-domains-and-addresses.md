# SCR-003: Domains and addresses. Part a: a domain, a first address, a second domain

- Status: **accepted by the CTO under the CEO's delegation, 2026-12-30, for building with disposable test keys and for test installs only. Not reviewed by a cryptographer.** The CTO read the whole text at `57211028`, after an independent Fable 5.2 check and its delta check (pull request 241), whose points are worked in. **Ten places are changed since:**
  - decision 1, the sentence on dots in a local part: amended by the CTO on 2026-12-30 after the review of the cards; needs a delta check;
  - decision 3, the names and the order of the refusals of `Founding`: amended by the CTO on 2026-12-30 after the review of the cards; needs a delta check;
  - decision 4, the point "Refusals": amended by the CTO on 2026-12-30 after the review of the cards; needs a delta check;
  - decision 4, the two answers in the examples, now with four maps: amended by the CTO on 2026-12-30 after the review of the cards; needs a delta check;
  - "Part a changes SCR-106 as follows", what the first statement would delete without `used_at`: amended by the CTO on 2026-12-30 after the review of the cards; needs a delta check;
  - the same part, the SQL for an unused invite and the words for `remove_owner`: amended by the CTO on 2026-12-30 after the review of the cards; needs a delta check;
  - decision 3, the clause on a run of `init` that was stopped: amended by the CTO on 2026-12-30 after the review of the cards; needs a delta check;
  - decision 5, "a new invite" while the row is missing: amended by the CTO on 2026-12-30 after the review of the cards; needs a delta check;
  - test 1, the drawn addresses in place of "Proptest": amended by the CTO on 2026-12-30 after the review of the cards; needs a delta check;
  - O7, the clause on the unit tests of `inkfold-tenancy`: amended by the CTO on 2026-12-30 after the review of the cards; needs a delta check.

  **The sentence for INV-11 is the CEO's and open; T32c7 waits for it.** `spec/SPEC.md`, `spec/system.sql`, `contracts.lock`, the other requests and the cards are not edited here
- Date: 2026-12-30
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B5.5 (`system.db` version 5; what `login` is), B5.9 (two actions), B5.10 (`Domain/set`), B2.3 (one sentence), B4 (one row)
- Accepted requests changed: SCR-070 (decisions 4 and 9), SCR-072 (changes 1 and 5), SCR-073 (changes 1 to 3), SCR-088 (decision 2 and P9, for a primary address), SCR-101 (point 6, `login`), SCR-033 (decision 1, one number), **SCR-086 (decision 3 and its text for B5.10)**. SCR-106 (on `main`) is proposed and not accepted: "Part a changes SCR-106 as follows", below
- Protected parts touched: "JSON strictness and the error model (B5.6)": no new error name, one new method with its object. No invariant changes by this request. INV-11 is applied (decision 1, "What it costs"), and the sentence that SCR-106 proposes for it gains two words here, which are the CEO's to allow
- Human review needed: the CTO. **The CEO was told on 2026-12-30 that a login is an address; one question to him is open:** "To tell the CEO". His other points are under "Not decided here". No cryptography is chosen: the keyed hash is SCR-088's
- Sources: `spec/SPEC.md` B0.3, B2.3, B4, B5.1, B5.5, B5.9 to B5.12; `spec/system.sql`; SCR-033, 061, 070, 072, 073, 074, 078, 082, 086, 088, 101, 103 (accepted); SCR-106 (proposed); SCR-107 (pull request 244, proposed); card T12d (pull request 243); SCR-004, part a (pull request 240, proposed); card T32c7 (pull request 228); ADR-013 (**proposed**); the idea on the admin console (pull request 234); cards T03, T13, T15, T32, T34, T37, T44; the code on `main`
- Line numbers: `main` at `80998a78`. `088:76` is line 76 of `scr/088-directory-bytes.md`, and so on; `SPEC:790` is line 790 of `spec/SPEC.md`. The console idea was read at `0e1b0ab9`, SCR-004 at `0a4744d1`, SCR-107 at `eb2b840f`, T12d at `4e061255`, T32c7 at `0771d336`. `joining.rs` and `member.rs` are in `crates/inkfold-tenancy/src/system/`

*Read* is in a file. *Run* was tried in SQLite (3.54.0, and 3.50.4 for the index and the ending of an account) with a throwaway script. *Worked out* is a step of logic, *judgment* an opinion.

**The number.** `scr/README.md` reserved 003 for B5.1, the receive path. Later requests also left to it how a domain and an address are made. This file is part a, for the second; the receive path is a later part (appendix). Part a also takes `Domain/set` over from SCR-009, not written.

## Summary

No program can make a domain or an address, so the edge has nothing to accept mail for. Part a proposes the least that ends this. **A login is the account's full primary address.** `init` makes the domains it is told and the first owner with an address in one of them; an owner adds a further domain and sets it active with `Domain/set`; and every invite makes the primary address of its account. A Directory row (SCR-088) follows from these rows alone. No address is made in any other way in part a.

## What it lets the first install do

*Worked out*, for `example.org` and `example.net` with two accounts:

1. `init` gets both domains and the owner's login `anna@example.org`. Both domains are `pending`.
2. The owner enrols (SCR-070), and invites `ben@example.net`. That is the first address of the second domain.
3. The DKIM keys, the signed configuration, the DNS records and `doctor` go their own way (T13d2a, SCR-033, SCR-086).
4. The owner sets each domain `active`. The next Directory has both names and both addresses.

`postmaster@` works in both domains at once, because "`postmaster@` one of our domains without a row go to `edge.postmaster`" (`088:81`).

**What it does not give:** one person with an address in both domains. That is part c. If the first install needs it, part c is needed too. And mail for an address is accepted only once the edge holds that account's KeyBundle (`451` until then, `088:85`): how it gets there is SCR-004's, part b. Sending is part b of this request. "Is part a enough to receive?", below, has the whole list.

## Decisions

### 1. A login is the full address

> `account.login` is the account's primary address, `local@domain`, in the normal form of SCR-088, decision 2: lower-case ASCII, no `+`, at most 254 bytes, and a domain that is in the table `domain`. A login in any other form is refused and never changed into one. Each account has exactly one address of kind `primary`, and it is this one.

What the sources say: `login TEXT UNIQUE NOT NULL` (`SPEC:595`), so one login exists once in the install. SCR-088 found it open: "*Open:* `account.login` in B5.5 is text, and no text found says whether a login is an address." (`088:180`). No method changes a login: the patch keys of `Account/set` are "`role`, `state`, `quotaBytes`" (`073:74`). **So it has to be settled before the first invite.**

| Option | What it gives | What it costs |
|---|---|---|
| **(a) The full address (recommended, high)** | `anna@example.org` and `anna@example.net` are two logins. One text for the member to know. The Session (SCR-060) tells the app its own address. No new column and no new member in `Invite/set` | Below |
| (b) A free name, and the address beside it | The address can change and the login stay. The login is not public | Two people called Anna in two domains collide. `Invite/set` needs a second text, and nothing tells the app its own address |
| (c) The local part, unique for each domain | Short | `UNIQUE` on `login` has to go, a column is added, and a login must name the domain anyway |
| (d) The login is the HMAC of the address | The file and the list of accounts hold no text of an address | `dir_key` lies in the same file, so "list every address" only becomes "confirm a guessed one". `Account/get` and the Session, whose `name` and `username` "are `account.login`" (`060:142`), would show a number. A new `dir_key` would change every login; today that is unsolved for the rows of `address` alone (`088:180`) |

**What it costs:**

- **The vault keeps the text of every primary address.** This changes SCR-088's working reading: the program that makes an address "stores the HMAC, and neither stores nor logs the text" (`088:76`). It still never logs it. For a primary address the HMAC in `address` therefore hides nothing from whoever reads `system.db`.
- An administrator sees each member's primary address, because `Account/get` shows the login. SCR-073 adds to INV-11: "An administrator may list the accounts with their login, role, state and limit" (`073:128`). **Those words are the CTO's.** The CEO's yes beside them was to another question, on devices and on stopping addresses (`073:130`), and no row of `docs/company/decisions.md` tells him that a login is an address.
- **In a local backup set too:** "The set itself is plain files" (`078:58`). There the HMAC hides nothing of a primary address, and whoever has the file can later tie a guessed alias to its account.
- **On the web a stranger knows the login.** SCR-082 accepts that "whoever knows a login name can keep the web login of that account shut, up to 15 minutes at a time" (`082:112`). SCR-103 (accepted) replaces the rule behind that sentence, `082:110` and `082:111`, by a budget for web logins alone, because "Whoever knows a login name can start one" (its O2); its numbers come with the card of those frames. With (a) every correspondent knows the name. The apps are not touched, and web access is off when an account begins. This is the strongest reason for (b).
- An address cannot be renamed in part a: a new name means a new account. A later method can rename one. The password record hangs on the account id (`062:67`) and an app's login names no login (`060:384`), so it would change one row of `account` and one of `address` (*worked out*).
- Addresses that are not ASCII cannot be logins. SCR-088 has none in any case.

*What would change it:* the web login is opened to the Internet and that lock is misused; then a login name for the web alone can be added without touching this.

**No account column is added.** `login` is in B5.5 already, and `directory` holds no field of an account. The Directory's form on the edge, HMACs only, stays.

**The check needs no new function.** The login is split at its one `@`. A login without `A-Z`, for which `row_key` of `inkfold-signed` gives an HMAC, is in the normal form (*read* in `crates/inkfold-signed/src/directory.rs`: it lowers letters, refuses a `+`, and changes nothing else). **One condition is added to it:** a local part that begins or ends with a dot, or has two dots in a row, is refused like any other wrong form, because other servers may refuse such an address. `row_key` takes it, so the caller looks for it first.

### 2. Who may make what, and through which door

| What | Door | Who | Type of `inkfold-tenancy` |
|---|---|---|---|
| The first domains, 1 or more | `inkfoldmail init`, on the host, with the vault stopped | the operator | `Founding` |
| The first owner's address | the same, with the first invite (SCR-070, decision 9) | the operator | `Founding` |
| A further domain | `Domain/set` `create`, from a registered device | an owner | `AdminScope` |
| `pending` to `active` | `Domain/set` `update`, from a registered device | an owner | `AdminScope` |
| Every other account's primary address | `Invite/set` `create` (SCR-070, decision 10; SCR-101) | as SCR-070: an owner for any role, an administrator for members | `InviteScope` |

| Option for the door | Why, or why not |
|---|---|
| **(a) Both, as above (recommended, high)** | `init` alone can make the first ones: no device is registered before the first owner has a login, and the login needs its domain. B5.12 already has `init` ask for "install name, owner, domains" (`SPEC:864`). Afterwards the vault runs, and SCR-086 says of `active`: "An owner sets it, by an audited call" (`086:95`) |
| (b) Calls only | Impossible for the first domain |
| (c) Host commands only | Nothing says how a command reaches a running vault: SCR-093 is reserved and not written (T30f). Such an entry would also name no actor |

- **Owners only, narrower than B5.10.** Its table gives `Domain/get\|set` to an administrator too (`SPEC:790`). A domain decides what the edge accepts, and SCR-086 has the owner for `active`. SCR-073 made the same kind of cut (`073:51`). *Judgment*, high. ADR-013 (proposed) would ask for the owner's **key**; that needs the owner's tool and is not taken here.
- **Names that prove control over a domain.** A login whose local part is `postmaster`, `abuse`, `admin`, `administrator`, `hostmaster`, `webmaster`, `root`, `security` or `mailer-daemon` may be invited by an owner or by `init` only; from an administrator it is `forbidden`. The list is ADR-013's (proposed, point 3), and so is the reason: "Certificate authorities accept mail to several of them as proof of control over the domain." Without this rule decision 1 would hand that power to every administrator. *Judgment*, high.
- **No member's own call writes any of this.** `Founding`, `AdminScope` and `InviteScope` are the types of `init` and of administration. `Joining` and `MemberScope` gain nothing. So the five cases of the `system.db` rule in `CLAUDE.md` are not touched and there is no sixth. A member's own kill does not reach a primary address either (*read*: `member.rs` asks for `kind='alias'`).

### 3. Which rows are written

One transaction of `system.db` each. Nothing in an account's database, so no `intent`.

| Act | Rows |
|---|---|
| `init`, after `install`: **one** transaction with the owner's invite | `directory` (decision 5): one row. `domain`: one for each name, `pending`, `dkim_selectors` `''`. `audit`: entry 10 for each, without an actor. Then the rows of the invite, next line |
| An invite, the first owner's too | As today `account`, `invite` and entry 8, **and** `address`: the HMAC, the domain's id, the account, `primary`, `active`, `allowlist_hmac` `NULL` |
| An unused invite that is withdrawn; the clean-up of those that ran out, which a new invite brings about; `remove_owner`; the end of a used invite (SCR-106) | The `address` row goes **first**, then the others as today, `account` last |
| `Domain/set` `create` | `domain`, `pending`; entry 10 |
| `Domain/set` `update` | `domain.state` = `active`; entry 11 |

- **`dkim_selectors` is always `''`, and nobody reads it.** No text gives its form (`plan/tasks/T32.md:77`). The selectors stand in the signed configuration, `dkim[]` (`033:147`), and are not known when the domain is made: SCR-086 prints them in its second round. Two places could disagree. *Alternative:* fill it by hand from the configuration; a second truth for nothing.
- **An invite may name a `pending` domain,** or no owner could exist before the first domain is active. Its address then has no row in the Directory yet: SCR-088 puts in an address "in an active domain" (`088:85`).
- **Why the address goes with the invite.** The reference from `address` to `account` stops the removal (*run*: `FOREIGN KEY constraint failed`; with the address deleted first it works). `plan/status/T32c5.md` says so: "until then the reference stops the removal, and with it every new invite". No mail is lost: an account that was never active has sent no KeyBundle, so its mail got `451`.
- **An address never passes to another account from one that was ever active.** After an offboarding its row stays `killed` (`073:113`) and its login taken, so a new invite for it is refused. **From an account that was never active it can:** the same login may be invited again under a new id. That is safe on the vault: only after the activation the device "makes the mailboxes and sends its first KeyBundle" (`070:104`), and until then the address's mail "gets `451`" (`088:85`), so there is no mail that could reach the wrong one. What the edge may still hold for the old id is SCR-004's.
- **`init` run again is refused whole** as soon as the row of `directory`, a domain or an account is there, whatever its list says: the same names, others, more, or another owner. Nothing is added and nothing is silently ignored. A run that was stopped before that transaction left none of these rows, so it can be made again; if `install` was written already, it goes on only with that same install, which `init` reads (how, T44e1 settles before its release). `--new-owner-invite` (SCR-070, decision 9) takes a login in a domain that is there and makes none.
- **`Founding` refuses in this order, and writes nothing:** `Again`, the row of `directory`, a domain or an account is there; `Domains`, the list has no name or more than 20, a name of a wrong form, or a name twice; `Owner`, what a new invite is refused for, in SCR-101's order.
- **One primary address for each account** is held by the database too: a partial unique index (decision 5).
- **A row of `domain` is never deleted,** in part c neither: a domain that ends becomes `disabled`. The log names a domain by its number alone, and the number of a deleted last row could be given out again.
- **Who computes the HMAC:** `inkfold-tenancy`, inside the transaction that reads the domains, with `row_key`. It passes **every** name in `domain`, whatever its state: the list only says which domains exist, so the HMAC is the same before and after `active` (*read*). The comment on `row_key` says that the names are "those that go into the Directory" and that the caller "neither stores nor logs" the text; the card corrects both. So a login and an HMAC that do not belong together cannot be stored. This needs `allow inkfold-tenancy inkfold-signed zeroize` in `xtask/layers.txt`, which puts the signature and hash crates under every crate that uses `inkfold-tenancy`. That is **the CTO's decision at G3**. *Alternative:* `vault-core` and `init` each compute it and hand over 32 bytes: no new line, but two callers must get it right, and `dir_key` leaves the crate more often.

### 4. `Domain/set`

- `create`: `{"name":"example.net"}`; the answer has `id` (the text of the number, as `Domain/get`) and `state`. `update`: the patch `{"state":"active"}` and nothing else. `destroy` is an unknown argument. The answer has the common form of SCR-061, 1.5, without a state. The call is refused from a web session like every administration call (SCR-082).
- **Refusals.** Who may not make the call gets `forbidden` for the whole call, and never as a set error. **Set errors,** the first that holds. `create`: `overQuota` (20 domains are there); `invalidProperties` `["name"]` (its form, or it is taken). `update`: `notFound`; `invalidProperties` `["state"]` (`pending` or `disabled` as the new state, or the domain is `disabled`). A word that is no state at all is `invalidArguments` for the whole call (SCR-061, 1.2). A domain that is `active` already is `updated`, without an entry.
- **The form of a name** is the stricter of two rules, so that no domain is taken that the configuration refuses later: 1 to 253 bytes; at least two labels; each label 1 to 63 of `a-z 0-9 -`, not starting or ending with `-` and not starting with `xn--`; the last one not of digits only. (*Read:* `host_name` in `crates/inkfold-config/src/fields.rs`; `088:38`.) Capital letters are refused and not lowered.
- **`active` is the owner's word.** The call checks neither `doctor` nor the DNS nor the configuration. SCR-086: "No program believes another program's word for it."
- **Three rows more in the table** of SCR-073, change 2: owner *all*, admin *none*, member *none*.

```json
["Domain/set",{"accountId":"install","create":{"d":{"name":"example.net"}}},"a4"]
```
```json
["Domain/set",{"accountId":"install","created":{"d":{"id":"2","state":"pending"}},"notCreated":{},"updated":{},"notUpdated":{}},"a4"]
```
```json
["Domain/set",{"accountId":"install","update":{"2":{"state":"active"}}},"a5"]
```
```json
["Domain/set",{"accountId":"install","created":{},"notCreated":{},"updated":{"2":null},"notUpdated":{}},"a5"]
```

**Left out, on purpose:** removing a domain and `disabled`. *The cost:* a name typed wrongly stays in the list as `pending` and takes one of the 20 places until part c. It reaches neither the edge nor the DNS. The same holds for a wrong name given to `init`; if it was the only one, the owner's own login has it too, and the operator does better to begin again with an empty data directory (*worked out*).

**No way back from `active` in part a.** With O1 the two mail tests come after it. A domain that fails them stays active, and the edge goes on taking mail for it.

### 5. What the edge needs: the place of `dir_key` and of the last version

SCR-088 asks for it: "`system.db` needs a place for `dir_key` and the last version: one row in a table of its own (*recommended*, medium)" (`088:262`). No version of `system.sql` has it, and without the key no address can be made. Version 5, after T32c6's version 4:

```sql
-- system.db, version 5 (SCR-003, part a, decision 5).
CREATE TABLE directory(id INTEGER PRIMARY KEY CHECK(id=1), dir_key BLOB NOT NULL CHECK(length(dir_key)=32), last_version INTEGER NOT NULL DEFAULT 0 CHECK(last_version>=0)) STRICT;
CREATE UNIQUE INDEX address_primary ON address(account_uuid) WHERE kind='primary';
```

- *Run:* a second row, 31 bytes, a text of 32 characters and −1 are refused. A second primary address of one account is refused, an alias beside the primary one is taken.
- **The migration to version 5 makes the table and no key.** No accepted text says who makes `dir_key`: SCR-088 has that "The vault holds `dir_key` in any case" (`088:76`), and T17d waits for "the store of `dir_key`" (`088:279`). **`init` alone (O7)** draws the 32 bytes, from the operating system's random source, and writes the row in its one transaction.
- **While the row is missing,** a new invite, `Domain/set` and the Directory's writer end in a server failure (`serverFail`; for the writer an alert and no Directory), and nothing is written. It is never `invalidProperties` `["login"]`, which would look like a taken login. A caller without the right still gets `forbidden`. **No program makes a new key because it found none:** with another key every stored HMAC is wrong, and the edge would refuse all mail with `550`.
- **The type for the writer:** `Routes` (a proposed name), made from a `SystemDb`: it gives `dir_key`, the active names and the rows, and raises `last_version`. One line, `names inkfold-tenancy Routes vault-core`; the CTO's with the other.
- `last_version` is raised and on disk **before** a Directory with that version is sent (T17d).
- **The content of the Directory does not change.** `domains` are the names in state `active`; `entries` are the rows that `088:85` names. With no active domain, or none with an address, nothing is issued. After a restore nothing is issued until an owner has confirmed the addresses (`078:113`); how he does that is not in part a.
- Our own copies of `dir_key` are `Zeroizing`, and nothing more is promised for memory. **The key lies in clear beside the HMACs,** in the file and in every backup set. How the vault's keys rest is O-31, open; until it is answered this holds for test installs only.
- *Alternative:* a file of its own below `/data`. It parts the key from the rows on paper only, since both lie on one disk, and a restore could bring back one without the other.

### 6. How many domains: 7 or 20

| Text | Number |
|---|---|
| B0.3, tested ceiling (`SPEC:62`) | "\| Domains / aliases \| 1–5 \| 20 / 5,000 \|" |
| SCR-088, `domains` (`088:38`) | "1 to 20 names" |
| SCR-074, part 2 (`074:72`) | "With two items for the port and the link, 16 items are at most 7 `dkim` entries; a configuration with more is refused in a test install as a wrong count." |
| T27c2's code (`crates/inkfold-config/src/fields.rs:26-28`) | "The most a test install has keys for (SCR-074, part 2, rule 6)", `MAX_DKIM: usize = 7`, for **every** install. The comment goes on: "and the number in the sum of SCR-033, decision 1"; both halves change |

So a limit of the test keys' input has become the limit of the signed configuration.

**Proposed:** the product's number is **20**, in the table `domain`, in the Directory and in the configuration's `dkim[]`. The test keys' input keeps its own bound of 16 items and refuses more by itself, as SCR-074 says. In SCR-033, decision 1, "56 for 7 `dkim` entries" becomes "160 for 20 `dkim` entries", and the sum 330 becomes 434, still below 512 (*worked out*: 8 items for each entry). The list of fields is "**Not frozen** (O-40)" (`033:133`).

- **In a test install the 7 will be 6.** "The seal key joins with T13c1" (`074:76`); with three single items, 16 leave room for 6 entries (*worked out*). The first install has two domains, so nothing waits for this.
- *Alternative:* the product says 7. It fits what is built and costs a sentence in B0.3, and it takes from the spec what the Directory already gives. *Alternative:* 20 in the table and 7 in the configuration. Then the eighth domain receives and cannot send a signed message, and nobody is told.
- *Why refuse the 21st at `create`:* the writer refuses a Directory with 21 names, and then **no** domain gets a new one.

### 7. What is audited

Entry 8, `inviteMade`, already tells of a primary address, since the account's login is that address. Two actions are new:

> | No. | `action` | Detail |
> |---|---|---|
> | 10 | `domainAdded` | the domain's number, 8 bytes, big-endian; no actor if `init` made it |
> | 11 | `domainActivated` | the domain's number, 8 bytes, big-endian |
>
> A domain is no account. In these two the 16 bytes of the target are zero, in `entry` and in the column. The next free number is 12.

- An entry has "the account it was done to" (`072:102`), and SCR-086 wants the call audited. So the target needs a rule.
- In `AuditLog/query` (`073:80`) `account` is `null` for these two, and an entry gains `domain`: the text of the number, or `null` for every other action. The name is in `Domain/get`. A member sees "entries about self" (`073:47`), so not these.
- *Cost:* `account` can be `null` for the first time, and a client built before this refuses such a list. None is built; SCR-101, point 8, had the same.
- *Alternatives:* a second form of the entry, `02`, with a kind of target: cleaner, but two forms to read for ever. The owner's own account as the target: no change on the wire, and the log then says that something was done to the owner. The name in the detail: readable by itself, but an entry holds none today ("No entry holds an address, a login or a label", `072:105`).

## Changes, sentence by sentence

| # | Now | Proposed |
|---|---|---|
| 1 | `072:46`: "Until SCR-003 says how a route is made, no product code inserts a row in `domain` or `address`." | "Only what SCR-003 names inserts a row in `domain` or `address`: part a has `init`, `Domain/set` and the invite." |
| 2 | `070:56`: "The `account` row is made in the same transaction as the invite, in state `invited`, with login, role and limits." | Added: "So is the account's primary address, which is the login (SCR-003, decision 1)." |
| 3 | `070:57`: "**An invite that ran out or was withdrawn** goes with its `account` row, if no device belongs to it." | "**An invite that ran out or was withdrawn** goes with its `account` row and its row in `address`, if no device belongs to it." |
| 4 | `070:143`: "`inkfoldmail init` makes both databases and, in them, `install`, one `account` with role `owner` in state `invited`, and its invite with `created_by` empty." | "`inkfoldmail init` makes both databases and, in them, `install`, the row of `directory`, the domains it is told, one `account` with role `owner` in state `invited`, its primary address, and its invite with `created_by` empty." |
| 5 | `070:146`: "the command first removes that account from `system.db`, with its rows in `device_index` and `invite`, in one transaction" | "the command first removes that account from `system.db`, with its rows in `device_index`, `invite` and `address`, in one transaction" |
| 6 | `101:112`: "and `login` has at least 1 byte." | "and `login` is a full address in the normal form of SCR-088, decision 2, in a domain of the install (SCR-003, decision 1)." Another form is `invalidProperties` `["login"]`, at the place that a taken login has. A reserved name from an administrator is `forbidden`, with the role |
| 7 | `073:27`, the row of `Domain/set`, `Address/get`, `Address/set`: "`unknownMethod` until SCR-003" | `Domain/set`: "yes (SCR-003, decision 4)". The other two: "`unknownMethod` until part c of SCR-003" |
| 8 | `073:39`: "15 rows for the five methods that do not rest on B, and 6 more with T35a" | "18 rows for the six methods that do not rest on B, and 6 more with T35a" |
| 9 | `073:80`: "An entry has `seq`, `at`, `actor` (account id or `null`), `action` (SCR-072, change 5), `account`, `role`, `quotaBytes`; the last two are `null` unless the action has them." | "An entry has `seq`, `at`, `actor` (account id or `null`), `action` (SCR-072, change 5), `account`, `role`, `quotaBytes`, `domain`; the last three are `null` unless the action has them, and `account` is `null` if the entry is about a domain." |
| 10 | `072:119`: "The next free one is 10." | The two rows of decision 7, and "The next free one is 12." |
| 11 | `088:76`: "and neither stores nor logs the text." | Added: "The text of a primary address is also the account's login, which is stored (SCR-003, decision 1). It is not logged." P9 (`088:295`) is answered for primary addresses, for test installs; for others it stays open |
| 12 | `088:268`: "`inkfold-signed` for `edge-smtpd`, `edge-spool`, `vault-core`" | "`inkfold-signed` for `edge-smtpd`, `edge-spool`, `vault-core`, `inkfold-tenancy`" |
| 13 | `033:28`: "56 for 7 `dkim` entries" | "160 for 20 `dkim` entries", with the sums of decision 6 |
| 14 | `086:95`: "**A domain may become `active`** when both runs, the edge's for that domain, ended with 0 and the two steps below are done." | "**A domain may become `active`** when both runs, the edge's for that domain, ended with 0. The two steps below come next; one that fails is repeated after the repair." (O1) |
| 15 | `086:167`, its text for B5.10: "when an owner sets it, after `doctor` passed on both hosts and the operator's two mail tests were done" | "when an owner sets it, after `doctor` passed on both hosts; the operator's two mail tests come next" (O1) |

**The spec:** B5.5 gains the SQL of decision 5 and the paragraph of decision 1. B5.9 gains decision 7. **B5.10**, the row `Domain/get\|set` (`SPEC:790`): "✔ \| ✔ \| get" becomes "✔ \| get \| get". `SPEC:826`: "once `doctor` passes" becomes the words of row 15, in place of those that SCR-086 has for it. **B4**, the row of `inkfold-tenancy`, gains `inkfold-signed` and `zeroize`. **B2.3**, the row "Recipient address table", gains: "On the vault the primary address of each account stands in clear text as its login."

## Part a changes SCR-106 as follows

SCR-106 is on `main` as proposed (pull request 236), and refuses an account that has an address. With part a **every** invited account has one, so no invite could be withdrawn, used or unused. The CTO carries these changes into SCR-106 before he accepts it; its file is not edited here.

| Where | Now | With part a |
|---|---|---|
| Decision 6 | "An account with a row in `address` is refused whole: nothing of it is removed." and the rest of the point | "**The address goes with the account:** its one primary address, first of all rows. An account that has an address of another kind is refused whole, `forbidden` for that id alone, by a condition in every statement and not by the reference: nothing of it is deleted. No such account can come about: only a primary address is made for an account that is `invited`." |
| "The guard" | the condition "that the account has no row in `address`" in each statement, and "Exactly one row of `invite` and one of `account` must go" | The four statements below. Exactly one row of `address`, one of `invite` and one of `account` must go; the number of device rows stays no condition |
| "What it destroys" | "the account, its invite and every row of `device_index` of the account" | "the account, its primary address, its invite and every row of `device_index` of the account" |
| "Why these three tables are all" | "An address is refused (decision 6)." | "four tables"; "The address goes first (decision 6)." |
| Change 3, the last row of the table | "Neither if the account has an address" | The sentence goes |
| Change 4 | "An account that has an address is refused, with a used invite or an unused one: `forbidden` for that id alone." | The sentence goes |
| Change 5, for `101:128` | "If the account has an address, its id is `forbidden` in either case, and no other id of the call is held up." | "No other id of the call is held up by a refused one." |
| Change 5, for `101:392` | "unless its account is still `invited` and has no address (SCR-106)" | "unless its account is still `invited` (SCR-106)" |
| **Change 6, INV-11. The CEO's** | "with its devices and its invite. Nothing of it is read." | "with its devices, its invite and its address. Nothing of it is read." In the note below it, "at whether it has an address" stays |
| Test 6 | An account with a row in `address`: `forbidden`, and every row stays | An invited account, with a used invite and with an unused one: it goes with its address, and the login **and the address** can be made again under a new id. With an alias put there by raw SQL: `forbidden`, and every row stays |
| Test 8 | "a call with an account that has an address, an `active` one and one that can be ended ends the last" | "a call with an account that has an alias, an `active` one and one that can be ended ends the last" |
| "What this does not change" | The clean-up of expired invites; the condition on `address` "is in the path of `destroy` only" | The clean-up takes the address too, in `remove_unused`, for both of its callers. `remove_owner` takes it first |
| "Protected parts touched" and O2 | an account that has an address "is `forbidden` for its id alone"; "The refusal stays" | Only for an address that is not the primary one. O2 is settled by this request |

**The order of the statements,** for a used invite, in one savepoint for each id (*run* against accounts in each state, with a used and an unused invite; table names shortened):

```sql
DELETE FROM address WHERE account_uuid=?1 AND kind='primary'
  AND EXISTS(SELECT 1 FROM account AS a WHERE a.uuid=?1 AND a.state='invited')
  AND EXISTS(SELECT 1 FROM invite AS i WHERE i.account_uuid=?1 AND i.used_at IS NOT NULL)
  AND NOT EXISTS(SELECT 1 FROM address AS d WHERE d.account_uuid=?1 AND d.kind<>'primary');
DELETE FROM device_index WHERE account_uuid=?1
  AND EXISTS(SELECT 1 FROM account AS a WHERE a.uuid=?1 AND a.state='invited')
  AND EXISTS(SELECT 1 FROM invite AS i WHERE i.account_uuid=?1 AND i.used_at IS NOT NULL)
  AND NOT EXISTS(SELECT 1 FROM address AS d WHERE d.account_uuid=?1 AND d.kind<>'primary');
DELETE FROM invite WHERE account_uuid=?1 AND used_at IS NOT NULL
  AND EXISTS(SELECT 1 FROM account AS a WHERE a.uuid=?1 AND a.state='invited')
  AND NOT EXISTS(SELECT 1 FROM address AS d WHERE d.account_uuid=?1 AND d.kind<>'primary');
DELETE FROM account WHERE uuid=?1 AND state='invited'
  AND NOT EXISTS(SELECT 1 FROM address AS d WHERE d.account_uuid=?1);
```

**The guard is the conditions, and each of the first three statements has all three:** the account is `invited`, its invite is used, and it has no address of another kind. Without `invited` in the first one, an active member's address would be deleted. Without `used_at` it would take the address of an invited account whose invite is unused, not an active member's.

*Run,* each case without any rollback; the counts are those of `address`, `device_index`, `invite`, `account`:

| Account | Counts | What is left |
|---|---|---|
| `invited`, used invite, one device; the same without a device | 1, 1, 1, 1; 1, 0, 1, 1 | nothing of it |
| `invited`, used invite, with an alias beside the primary address, or an alias only | 0, 0, 0, 0 | all of it |
| `active` (also with an alias), `suspended`, `offboarding`, `deleted`, each with its used invite | 0, 0, 0, 0 | all of it |
| `invited`, unused invite; an id that nobody has | 0, 0, 0, 0 | all of it |
| `invited`, used invite, no address | 0, 1, 1, 1 | nothing: here only the second line refuses |

**The second line** is the count of the rows and the savepoint: if not exactly one row of `address`, of `invite` and of `account` went, the id is refused and its savepoint undoes the rest. **So an invited account that has no address, made before version 5, cannot be ended by this path;** with O7 no such account exists outside tests.

**For an unused invite** the statement on `address` comes first in `remove_unused`. It and the one on `invite` ask that `used_at` is empty, that the account is `invited`, that no device has joined and that there is no address of another kind (*run* for the clean-up: an account with an alias stays whole and holds up nothing). When `destroy` calls it, the same counts are asked for. No `invited` account has another address in any case; part c keeps that.

The two statements (*run*; `{which}` is `expires<=?1` for the clean-up and `account_uuid=?1` for the withdrawal; table names shortened), then `DELETE FROM account WHERE uuid=?1` for each id that the second one returns:

```sql
DELETE FROM address WHERE kind='primary' AND account_uuid IN(
  SELECT i.account_uuid FROM invite AS i WHERE i.{which} AND i.used_at IS NULL
    AND EXISTS(SELECT 1 FROM account AS a WHERE a.uuid=i.account_uuid AND a.state='invited')
    AND NOT EXISTS(SELECT 1 FROM device_index AS d WHERE d.account_uuid=i.account_uuid)
    AND NOT EXISTS(SELECT 1 FROM address AS x WHERE x.account_uuid=i.account_uuid AND x.kind<>'primary'));
DELETE FROM invite AS i WHERE i.{which} AND i.used_at IS NULL
    AND EXISTS(SELECT 1 FROM account AS a WHERE a.uuid=i.account_uuid AND a.state='invited')
    AND NOT EXISTS(SELECT 1 FROM device_index AS d WHERE d.account_uuid=i.account_uuid)
    AND NOT EXISTS(SELECT 1 FROM address AS x WHERE x.account_uuid=i.account_uuid AND x.kind<>'primary')
  RETURNING account_uuid;
```

The clean-up asks for no count, so an invited account without an address goes as before; the withdrawal asks for exactly one row of each. `remove_owner` deletes `address` where `kind='primary'`, then `device_index`, `invite`, `account`, without these conditions: its guard is the check, in the same transaction, that no account is anything but `invited`.

**Card T32c7** (pull request 228, read at `0771d336`) changes with it, there and not here:

- **Waits:** the new card in `inkfold-tenancy` too, because "exactly one row of `address`" holds only once an invite makes one.
- **Ruling 6:** decision 6 as above.
- **Deliverable 1:** "**but if its account has an address it is refused too.**" goes.
- **Deliverable 2:** the conditions and the counts of the four statements; the paragraph that keeps the condition on `address` out of `remove_unused` goes.
- **Deliverable 4:** the order is `address`, `device_index`, `invite`, `account`; `remove_owner` deletes the same four.
- **Test 9:** as test 6 above, with the alias as the case that is refused, and other ids of the same call that go through. **Test 1** also compares the address of each target after a refusal. **Test 10:** the merged tests pass with the address among the rows.
- **"Tests can fail":** the state and `used_at` left out of the statement on `address`, one at a time; the condition on an address of another kind left out of each of the first three statements, one at a time (the test looks at the rows with the second line taken out, or that line hides the fault); the count check left out (an invited account without an address, put there by raw SQL, must stay whole); `address` not first.

## Tests that the build cards must carry

1. **Logins.** `anna@example.org` and `anna@example.net`: two accounts. Refused, and no row changes: `anna`, `Anna@example.org`, `anna+x@example.org`, `anna@other.example`, `anna@`, `@example.org`, two `@`, 255 bytes, a letter outside ASCII. 254 bytes are taken. Over many drawn addresses (a proptest, or a small generator with a fixed start): a stored login and its `hmac_addr` always agree with `row_key`, and the edge's lookup finds it.
2. **An invite and its address are there together or not at all,** with a crash at each step. Withdrawn, run out, `remove_owner`: all three rows are gone, and the same login can be invited again. An invite in a `pending` domain: after `active` the edge's lookup finds that row. An `active` account's address stays in each case.
3. **Who:** `Domain/set` by owner, administrator, member, a suspended owner, a revoked device: `inv_11_…`, `inv_4_…`. Each reserved name invited by an administrator (`forbidden`) and by an owner (taken).
4. **Domains:** the 20th is taken and the 21st `overQuota`; two owners who add the 20th at once: one wins; a taken name; each wrong form; `active` twice: one entry; `disabled` in a patch: refused.
5. **`init`** with one and with two domains, stopped at each step and run again: one `directory` row, each domain once. **Run again after it finished,** with the same list, a longer one, another one and another owner's login: refused each time, and every table is equal to before. `--new-owner-invite` makes no domain, and refuses a login in a domain that is not there.
6. **The Directory** from these rows: only `active` domains; `pending` ones and their addresses are absent; after `active` the next one has them. No `active` domain: nothing is issued.
7. **Version 5:** the file equals the contract; a file of version 4 with rows migrates and keeps them, and `directory` is empty; what the table and the index refuse (decision 5). **With `directory` empty:** an invite, `Domain/set` and the writer give the server failure and write nothing, no row of `directory` appears, and a caller without the right gets `forbidden`.
8. **The log:** entries 10 and 11 with and without an actor, byte for byte; the chain is whole; a member does not see them.
9. **The configuration** with 20 `dkim` entries is read and with 21 refused; `edge-keyd` of a test install refuses more than its input holds.
10. **For part c:** an `hmac_addr` that is taken while the login is free is `invalidProperties` `["login"]` and not an error of the database.
11. **`inv_7_…`:** no address, login, `dir_key` or HMAC in any log line, error or `Debug`.

## Cards

| Card | What part a gives it |
|---|---|
| *New,* in `inkfold-tenancy` 🔴 | Version 5; domains in `Founding` and `AdminScope`; the address with the invite and its removal; `Routes`; the comment on `row_key`. After T32c6 (version 4, pull request 228). Size M (*judgment*) |
| *New,* small | `Domain/set` in `inkfold-wire`, `domain` and `account: null` in an audit entry; `MAX_DKIM`; the check of a domain's name as a public function of `inkfold-signed` |
| T34b | `Domain/set` beside its five, or a card after it. Its present five do not wait |
| T44e1, T44e2 | `init` asks for the domains and the owner's full address, and may write that address as `edge.postmaster`. T44e2 has the question for the list of domains; T44e1, which makes the owner, comes first and needs it already |
| T37e | `Invite/set` with a full address. It waits for its other parts as before |
| T17d | A place for `dir_key` and the last version. It still waits for its own list, **the ruling on a clock that once stood far ahead among it** (`088:96`) |
| T32c7 (pull request 228) | "Part a changes SCR-106 as follows". It comes after the new card in `inkfold-tenancy` |

T47c (`create`), T24e, T12c4, T14c2 and T35's successor go on waiting: appendix. The two new cards get their ids from the CTO after the merge. **No card is released by this text.**

## Ruled by the CTO on 2026-12-30

O1 to O6 after the check, O7 to O9 after the delta check.

| # | The texts | The ruling |
|---|---|---|
| **O1** | **The first domain can never become `active` as SCR-086 has it.** `086:95`: "**A domain may become `active`** when both runs, the edge's for that domain, ended with 0 and the two steps below are done." The steps: connect to port 25 "and see its `220`", and "send one message to a mailbox outside the install, and one back". But an address counts only "in an active domain" (`088:85`), a Directory without a row is refused (`088:46`), and without one the edge does not listen (`088:163`). So there is no `220`, and no message back, before a domain is active | The two steps come **after** `active`, before the domain is used in earnest: "**A domain may become `active`** when both runs, the edge's for that domain, ended with 0. The two steps below come next; one that fails is repeated after the repair." None of `doctor`'s own checks connects to our port 25 (*read*, decision 1 there), so its runs can pass before that. "Certificate of port 25" is among them (`086:61`); it comes from the configuration (T12, deliverable 7) and can be read as a file (*worked out*; T44d4's text does not say how). Not taken: rows of `pending` domains in the Directory. That changes SCR-088, and `pending` would then mean nothing to the edge. *Judgment*, high. **Part a does not work without this.** Its costs: decision 4, "No way back", and mail from outside can arrive before the tests are done |
| **O2** | SCR-106 (proposed), decision 6: "An account with a row in `address` is refused whole: nothing of it is removed." With part a **every** invited account has such a row, so SCR-106 could end none. Its O2 leaves it so: "The card that first writes an address settles the removal." | The address goes with the account, for a used invite and an unused one: "Part a changes SCR-106 as follows" |
| **O3** | Who adds a domain, and who sets it `active`. B5.10 (`SPEC:826`): "**Domains** go from `pending` to `active` once `doctor` passes", and `SPEC:790` lets an administrator do both. SCR-086: "An owner sets it, by an audited call". **On adding a domain no later accepted text narrows B5.10** | An owner for both. For `active` that is SCR-086. For adding it is this request's own proposal: whoever may add names fills the 20 places, and part a cannot take one away. *Judgment*, high |
| **O4** | 7 `dkim` entries (`074:72`, for a test install; the code, for all) against 20 domains (`SPEC:62`, `088:38`) | 20 for the product, and the test keys' input keeps its own bound (decision 6). *Judgment*, high |
| **O5** | The web login. `082:122` shows `"login":"alice"`, and a login is "Compared byte by byte" (`joining.rs`). A member who types a capital letter is unknown | The server goes on comparing bytes. **Clients lower the ASCII letters `A` to `Z` and nothing else, never by the platform's locale** (a Turkish `I` would become a letter outside ASCII): on the web page, where an invite is typed, and where `init` asks. A sentence in the card of each |
| **O6** | `T12c4` is held "only when SCR-003 and SCR-004 are accepted" (`plan/tasks/T12.md`, OP-28), and without it no message is stored | From this request it needs two points, **owed before T12c4**: the replies to refused content (T12, OP-8) and how the guard gets a whole message that the edge must not hold (T12, OP-7). SCR-107 (proposed) answers both (O9). The share of a network (T14, OP-11; finding R-27) is ruled away for the first test install: no shares until T14c2 |
| **O7** | Who writes the first row of `directory`. No accepted text names the maker of `dir_key` (decision 5) | `init` alone (`Founding`): the first owner's address needs the key in the same transaction, and there is then one maker. **The test harness makes its install through `Founding` too,** never by raw SQL. That is said of a test install (T31): the unit tests of `inkfold-tenancy` may put rows in by raw SQL, the row of `directory` only where a test needs it alone. A file of version 4 that already has an install gets no key and is made anew. No program on `main` can make such an install outside a test (*read*: only `Founding` writes `install`, and nothing calls it), so nothing is lost. *Not taken:* `vault-core` at its start, if the row is missing: it would hide a lost row |
| **O8** | **Who makes the vault's Directory key.** "`vault-core` holds the private half" (`088:116`), and the public half stands in the signed configuration. No text says who makes it or where it rests, and decision 5 gives it no place | **A test install:** it comes on standard input, with T17d (`074:78`). **A real install:** a request of its own, together with O-31, which is the CEO's before real mail. The natural maker is `init` on the vault, because the public half must be there before the owner signs the configuration |
| **O9** | **Staging for the first message.** Card T14, OP-14, gives it to SCR-001 and to this request; SCR-004, part a (pull request 240, proposed), names it in O11 | A request of its own: **SCR-107** (pull request 244, proposed). It also answers T12, OP-7, OP-8 and the part of OP-24 on the end of a message |

## Is part a enough to receive?

**No.** *Worked out.* Before the first message from outside is stored, these are needed beside it:

1. **SCR-004, part b:** the KeyBundle and its pin at the edge. Pull request 240 does not propose it. Without it every address answers `451`.
2. **The address parser** and its rules (T12, OP-10): card T12d (pull request 243). T12c3a, which answers `RCPT`, "waits for the address parser" (`docs/plan.md`).
3. **The replies** to refused content (T12, OP-8) and those that SCR-029 leaves to later cards (T12, OP-24). SCR-107 has the first, and of the second those at the end of a message; the others stay open.
4. **How the guard gets a whole message** (T12, OP-7): SCR-107.
5. **Staging:** a request of its own, SCR-107 (pull request 244, proposed).
6. **The ruling on a clock that once stood far ahead** (`088:96`), for T17d.
7. **Who makes the vault's Directory key** (O8): for a test install it comes on standard input; for a real one a request is owed.
8. **O1:** SCR-086's words, changed by rows 14 and 15.

The build cards that wait for these, and the DKIM and DNS steps, are not listed again.

## To tell the CEO

**Told to him on 2026-12-30,** in the CTO's status, in plain words:

1. The server at home will keep each member's main address as readable text, in its shared database and in backups, and administrators see it in the list of accounts.
2. Anyone who knows a member's address can keep that member out of the **web page**. The apps are not touched, and the page is off until the member switches it on.
3. No call changes a login today. One can be added later.

**One question, asked and open,** in place of the one that SCR-106 has put to him: may INV-11 gain this sentence? "An administrator may also end an account whose invite was used and that was never activated, with its devices, its invite and its address. Nothing of it is read."

## Not decided here: the CEO's, or another request's

- **A changed configuration on a real host.** A second domain can send signed mail only after an owner signed a configuration with its `dkim` entry. On which device that key lies (H21) and whether such a file may change a real host (WB-09) are the CEO's. Test installs do not wait.
- **The real records at the registrar** (G5), and approval to carry real mail.
- **How `dir_key` and the vault's other keys rest** (O-31), and `dir_key` inside the Directory on the edge (SCR-088, P8): asked of the CEO before real mail.
- **A catch-all.** FR-1 names it and the CEO's directive uses one; SCR-088 leaves it out and told him. Not in part a.
- **A taken-over vault can still move an address to another account** (`088:182`). Part a adds no signature against it. ADR-013's grants would, and `088:183` has them as owed before real mail.

## Not checked

No Rust was built or run. The SQL ran in the system's `sqlite3` tool and in Python's, and not in the library that rusqlite bundles; `activate` against the four statements from two threads was not tried, and the `INSERT`s of decision 3 only as far as the foreign keys. That no other open pull request claims version 5 of `system.db` was looked up on 2026-12-30, by a search for that version and for new tables. That `Founding` and `AdminScope` can take the new functions is *read* in their code. How the web login treats a login of 254 bytes was not looked at. The numbers of SCR-103's budget for web logins were not worked out again. The size of a configuration with 20 `dkim` entries was not computed against its 65,536 bytes.

---

# Appendix, not proposed here

## 1. What the texts leave to SCR-003

"Needed" means: mail end to end for one owner, two domains and at least two accounts, in a test install.

| What | Where | What waits | Needed? | Part |
|---|---|---|---|---|
| How a domain and an address are made; who sees the text | `072:46`, `072:187`, `073:27`, `088:76`, `088:263`, `088:295`; T03 (T03f, "Who uses it") | T34 (`Domain/set`), T37e, T44e1, T17d | **yes** | **a** |
| Whether a login is an address | `088:180`, `088:295` | the first invite | **yes** | **a** |
| The address of an invited account that ends | `plan/status/T32c5.md`; SCR-106 | T32c7 | **yes** | **a** |
| Which account may send from which address: "the device list, the grants and the signature" | `005:306`; T24e; `docs/plan.md:185` | T24e | **yes, to send.** Not to receive | b |
| `Address/get`, `Address/set`; an address for an account that exists; a domain that ends | `073:27`; SPEC B5.10 | an administrator's call | only if one person needs both domains | c |
| A member makes or revives an alias | `061:34`, `061:573`; T32 (T32c4), T47 (T47c), `plan/status/T32c3.md` | T47c `create` | no | d |
| Successor and auto-reply at an offboarding; what the edge is told | `073:113`; T35a; `098:358` | T35's rest | no | e |
| **The address parser** and its rules: `+tag`, letters outside ASCII, a cap on unknown recipients in one session | T12 OP-10; SCR-004, part a (pull request 240); `docs/plan.md`, T12c3a | T12c3a, so every `RCPT` | **yes** | card T12d (pull request 243) |
| **The replies to refused content** | T12 OP-8; SCR-004, part a | T12c4 | **yes** | SCR-107 (proposed) |
| **The replies that SCR-029 leaves to later cards:** a failure of the store, an expired Directory, a path outside ASCII | T12 OP-24; SCR-004, part a | T12c3, T12c4 | **yes** | SCR-107 for the end of a message; the others f, first |
| **How the guard gets a whole message** | T12 OP-7 ("needs an SCR") | T12c4 | **yes** | SCR-107 (proposed) |
| The caps: a message against its network's share; how a recipient is counted | T14 OP-11; X-43, X-61; ADR-008, ADR-019 | T14c2 | no: ruled away for the first test install (O6) | f |
| "Mailbox full" and the 14 days while the vault is away | X-44, X-62; ADR-016; `030:74` | T14c2 | no | f |
| The table of answers at `RCPT` | X-53; T12 OP-6; ADR-016, point 11 | T12c | no | f |
| Ten minutes for `DATA`: whole or for each wait; a lowest rate | X-66; T12 OP-3; `029:404` | nothing: T12a is built | no | f |
| IPv6 by /48 | T12 OP-16 | nothing | no | f |
| Staging on the edge | T14 OP-14; T12 OP-7, OP-28; SCR-004, part a, O11 | T12c4b | **yes** | a request of its own: SCR-107 (pull request 244, proposed) |
| Text that a new B5.1 must carry over | `012:44`, `014:194`, `029:383`, `049:629`; T33 OP-4; T11 OP-7 (feedback goes) | nothing | no | f |
| 16 days and 5 minutes for a Directory | `088:108`; X-63 | real mail | no: in force for test installs | g |
| The release inside a grant | X-55; ADR-013, "Open", point 1 | grants | no | g, with SCR-004 |
| `init`: spool limits, a TPM and more | T44 OP-23 | parts of T44e2 | no | stays with SCR-001 and SCR-009 |
| The console's "Domains: add, verify, remove", "Create an alias for a member", and log entries for a domain | the idea of pull request 234, its table of screens and its questions to the CTO | the console | adding a domain: **yes**. The rest: no | a; c |
| An address that delivers to another member or to several; a member's wish for an address, answered by the owner | the same, part 4, groups 23 and 14 | the console | no | c; d |

SCR-089 leaves nothing to SCR-003. It gives the seal; a domain appears in it nowhere that matters here.

## 2. Outline of the later parts

| Part | Content | Before it can be written | For the first install |
|---|---|---|---|
| **b** | Who may send from an address: what `edge-out` compares a submission with. It "cannot read from this folder" (`088:254`) which address belongs to whom | The sealed submission and its signature (O-23, SCR-004). The question to settle first: is the Directory's row enough for a test install, or are grants needed? | **next: nobody can send before it** |
| **c** | An owner gives an existing account a further address, in either domain; an address for several members; `Address/get`; `disabled` for a domain, whose row is never deleted; no address for an account that is still `invited` | Which addresses an administrator may see (INV-11) | wanted if one person uses both domains |
| **d** | A member's own aliases: make and revive | **The CEO:** it would be a sixth case of a member's own write to `system.db`. ADR-013 (proposed) or a smaller rule | no |
| **e** | Offboarding: a successor, an auto-reply, what the edge hears | c; SCR-004's frames for a stop | no |
| **f** | The receive path of B5.1, for which `scr/README.md` reserved the number | First, and owed before T12c3a: the replies of OP-24 that SCR-107 does not have. The parser is T12d's; staging, OP-7 and OP-8 are SCR-107's. The rest: X-43, X-44, X-53, X-61, X-62 | **the first point: yes.** The rest: no |
| **g** | Before real mail: the Directory's life, a new `dir_key`, catch-all and sender filters | The CEO on P8 and the catch-all; ADR-013; SCR-004 | before real mail, not before the test |

`b` and `c` do not depend on each other.

---

## Row for `docs/company/decisions.md`

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| 2026-12-30 | **SCR-003, part a, accepted, for building with disposable test keys and for test installs only.** A login is the account's full primary address. `init` makes the first domains, the first owner's address and `dir_key`; an owner adds a domain and sets it `active` with `Domain/set`; an invite makes its account's address, which goes with an account that was never active. `system.db` version 5. The limit is 20 domains, also in the signed configuration. A domain becomes `active` before the two mail tests of SCR-086, not after them. **The sentence for INV-11 is the CEO's and open; T32c7 waits for it.** | CTO, under the CEO's delegation | Nothing could make a domain or an address, so no mail could arrive. The same name in two domains must not collide, and no method changes a login. | A free login name; the HMAC as the login; host commands only; 7 domains. | The vault keeps primary addresses as text, and whoever knows an address can hold that member's web login shut for a time; the CEO was told both on 2026-12-30. No way back from `active` yet. Not reviewed by a cryptographer. |
