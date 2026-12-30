# SCR-003: Domains and addresses. Part a: a domain, a first address, a second domain

- Status: **proposed**, 2026-12-30. Nothing here is in force. The CTO accepts it only after an independent Fable 5.2 check and his own read of the whole text. For building with disposable test keys and for test installs only. **Not reviewed by a cryptographer** or any other human. `spec/SPEC.md`, `spec/system.sql`, `contracts.lock`, the accepted requests and the cards are not edited here
- Date: 2026-12-30
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B5.5 (`system.db` version 5; what `login` is), B5.9 (two actions), B5.10 (`Domain/set`), B2.3 (one sentence), B4 (one row)
- Accepted requests changed: SCR-070 (decisions 4 and 9), SCR-072 (changes 1 and 5), SCR-073 (changes 1 to 3), SCR-088 (decision 2 and P9, for a primary address), SCR-101 (point 6, `login`), SCR-033 (decision 1, one number)
- Protected parts touched: "JSON strictness and the error model (B5.6)": no new error name, one new method with its object. No invariant changes. INV-11 is applied: see decision 1, "What it costs"
- Human review needed: the CTO. The CEO's points are listed under "Not decided here". No cryptography is chosen: the keyed hash is SCR-088's
- Sources: `spec/SPEC.md` B0.3, B2.3, B4, B5.1, B5.5, B5.9 to B5.12; `spec/system.sql`; SCR-033, 061, 070, 072, 073, 074, 078, 082, 086, 088, 101 (accepted); SCR-106 (pull request 236, proposed); ADR-013 (**proposed**); the idea on the admin console (pull request 234); cards T03, T13, T15, T32, T34, T37, T44; the code on `main`
- Line numbers: `main` at `c508ff28`. `088:76` is line 76 of `scr/088-directory-bytes.md`, and so on; `SPEC:790` is line 790 of `spec/SPEC.md`. The console idea was read at `0e1b0ab9`, SCR-106 at `a555d1a2`

*Read* is in a file. *Run* was tried in SQLite 3.54.0 with a throwaway script. *Worked out* is a step of logic, *judgment* an opinion.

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

**What it does not give:** one person with an address in both domains. That is part c. If the first install needs it, part c is needed too. And mail for an address is accepted only once the edge holds that account's KeyBundle (`451` until then, `088:85`): how it gets there is SCR-004's. Sending is part b.

## Decisions (proposed)

### 1. A login is the full address

> `account.login` is the account's primary address, `local@domain`, in the normal form of SCR-088, decision 2: lower-case ASCII, no `+`, at most 254 bytes, and a domain that is in the table `domain`. A login in any other form is refused and never changed into one. Each account has exactly one address of kind `primary`, and it is this one.

What the sources say: `login TEXT UNIQUE NOT NULL` (`SPEC:595`), so one login exists once in the install. SCR-088 found it open: "*Open:* `account.login` in B5.5 is text, and no text found says whether a login is an address." (`088:180`). No method changes a login: the patch keys of `Account/set` are "`role`, `state`, `quotaBytes`" (`073:74`). **So it has to be settled before the first invite.**

| Option | What it gives | What it costs |
|---|---|---|
| **(a) The full address (recommended, high)** | `anna@example.org` and `anna@example.net` are two logins. One text for the member to know. The Session (SCR-060) tells the app its own address. No new column and no new member in `Invite/set` | Below |
| (b) A free name, and the address beside it | The address can change and the login stay. The login is not public | Two people called Anna in two domains collide. `Invite/set` needs a second text, and nothing tells the app its own address |
| (c) The local part, unique for each domain | Short | `UNIQUE` on `login` has to go, a column is added, and a login must name the domain anyway |

**What it costs:**

- **The vault keeps the text of every primary address.** This changes SCR-088's working reading: the program that makes an address "stores the HMAC, and neither stores nor logs the text" (`088:76`). It still never logs it. For a primary address the HMAC in `address` therefore hides nothing from whoever reads `system.db`.
- An administrator sees each member's primary address, because `Account/get` shows the login. That is within the words that SCR-073 adds to INV-11, "An administrator may list the accounts with their login, role, state and limit" (`073:128`), and whoever made the invite typed it.
- **On the web a stranger knows the login.** SCR-082 accepts that "whoever knows a login name can keep the web login of that account shut, up to 15 minutes at a time" (`082:112`). With (a) every correspondent knows it. The apps are not touched, and web access is off when an account begins. This is the strongest reason for (b).
- An address cannot be renamed. Until part c, a new name means a new account.
- Addresses that are not ASCII cannot be logins. SCR-088 has none in any case.

*What would change it:* the web login is opened to the Internet and that lock is misused; then a login name for the web alone can be added without touching this.

**The check needs no new function.** A login without `A-Z`, for which `row_key` of `inkfold-signed` gives an HMAC, is in the normal form (*read* in `crates/inkfold-signed/src/directory.rs`: it lowers letters, refuses a `+`, and changes nothing else).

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
| `init`, after `install` and before the owner's invite | `directory` (decision 5): one row. `domain`: one for each name, `pending`, `dkim_selectors` `''`. `audit`: entry 10 for each, without an actor |
| An invite, the first owner's too | As today `account`, `invite` and entry 8, **and** `address`: the HMAC, the domain's id, the account, `primary`, `active`, `allowlist_hmac` `NULL` |
| An unused invite that is withdrawn or ran out; `remove_owner` | The `address` row goes **before** the `account` row |
| `Domain/set` `create` | `domain`, `pending`; entry 10 |
| `Domain/set` `update` | `domain.state` = `active`; entry 11 |

- **`dkim_selectors` is always `''`, and nobody reads it.** No text gives its form (`plan/tasks/T32.md:77`). The selectors stand in the signed configuration, `dkim[]` (`033:147`), and are not known when the domain is made: SCR-086 prints them in its second round. Two places could disagree. *Alternative:* fill it by hand from the configuration; a second truth for nothing.
- **An invite may name a `pending` domain,** or no owner could exist before the first domain is active. Its address then has no row in the Directory yet: SCR-088 puts in an address "in an active domain" (`088:85`).
- **Why the address goes with the invite.** The reference from `address` to `account` stops the removal (*run*: `FOREIGN KEY constraint failed`; with the address deleted first it works). `plan/status/T32c5.md` says so: "until then the reference stops the removal, and with it every new invite". No mail is lost: an account that was never active has sent no KeyBundle, so its mail got `451`.
- **An address never passes to another account in part a.** The row of an ended account stays `killed` (`073:113`), and its login stays taken. A new invite for it is refused.
- **Who computes the HMAC:** `inkfold-tenancy`, inside the transaction that reads the domains, with `row_key`. So a login and an HMAC that do not belong together cannot be stored. This needs `allow inkfold-tenancy inkfold-signed zeroize`. *Alternative:* `vault-core` and `init` each compute it and hand over 32 bytes: no new line, but two callers must get it right, and `dir_key` leaves the crate more often.

### 4. `Domain/set`

- `create`: `{"name":"example.net"}` gives `id` (the text of the number, as `Domain/get`) and `state`. `update`: the patch `{"state":"active"}` and nothing else. `destroy` is an unknown argument. The answer has the common form of SCR-061, 1.5, without a state. The call is refused from a web session like every administration call (SCR-082).
- **Set errors,** the first that holds. `create`: `forbidden`; `overQuota` (20 domains are there); `invalidProperties` `["name"]` (its form, or it is taken). `update`: `forbidden`; `notFound`; `invalidProperties` `["state"]` (another word than `active`, or the domain is `disabled`). A domain that is `active` already is `updated`, without an entry.
- **The form of a name** is the stricter of two rules, so that no domain is taken that the configuration refuses later: 1 to 253 bytes; at least two labels; each label 1 to 63 of `a-z 0-9 -`, not starting or ending with `-` and not starting with `xn--`; the last one not of digits only. (*Read:* `host_name` in `crates/inkfold-config/src/fields.rs`; `088:38`.) Capital letters are refused and not lowered.
- **`active` is the owner's word.** The call checks neither `doctor` nor the DNS nor the configuration. SCR-086: "No program believes another program's word for it."
- **Three rows more in the table** of SCR-073, change 2: owner *all*, admin *none*, member *none*.

```json
["Domain/set",{"accountId":"install","create":{"d":{"name":"example.net"}}},"a4"]
```
```json
["Domain/set",{"accountId":"install","created":{"d":{"id":"2","state":"pending"}},"notCreated":{}},"a4"]
```
```json
["Domain/set",{"accountId":"install","update":{"2":{"state":"active"}}},"a5"]
```
```json
["Domain/set",{"accountId":"install","updated":{"2":null},"notUpdated":{}},"a5"]
```

**Left out, on purpose:** removing a domain and `disabled`. *The cost:* a name typed wrongly stays in the list as `pending` and takes one of the 20 places until part c. It reaches neither the edge nor the DNS.

### 5. What the edge needs: the place of `dir_key` and of the last version

SCR-088 asks for it: "`system.db` needs a place for `dir_key` and the last version: one row in a table of its own (*recommended*, medium)" (`088:262`). No version of `system.sql` has it, and without the key no address can be made. Proposed as version 5, after T32c6's version 4:

```sql
-- system.db, version 5 (SCR-003, part a, decision 5).
CREATE TABLE directory(id INTEGER PRIMARY KEY CHECK(id=1), dir_key BLOB NOT NULL CHECK(length(dir_key)=32), last_version INTEGER NOT NULL DEFAULT 0 CHECK(last_version>=0)) STRICT;
```

- *Run:* a second row, 31 bytes, a text of 32 characters and −1 are refused.
- `init` draws the 32 bytes from the operating system's random source and writes the row once; the same call again leaves it. `last_version` is raised and on disk **before** a Directory with that version is sent (T17d).
- **The content of the Directory does not change.** `domains` are the names in state `active`; `entries` are the rows that `088:85` names. With no active domain, or none with an address, nothing is issued. After a restore nothing is issued until an owner has confirmed the addresses (`078:113`); how he does that is not in part a.
- Our own copies of `dir_key` are `Zeroizing`, and nothing more is promised for memory. **The key lies in clear beside the HMACs,** in the file and in every backup set. How the vault's keys rest is O-31, open; until it is answered this holds for test installs only.
- *Alternative:* a file of its own below `/data`. It parts the key from the rows on paper only, since both lie on one disk, and a restore could bring back one without the other.

### 6. How many domains: 7 or 20

| Text | Number |
|---|---|
| B0.3, tested ceiling (`SPEC:62`) | "\| Domains / aliases \| 1–5 \| 20 / 5,000 \|" |
| SCR-088, `domains` (`088:38`) | "1 to 20 names" |
| SCR-074, part 2 (`074:72`) | "With two items for the port and the link, 16 items are at most 7 `dkim` entries; a configuration with more is refused in a test install as a wrong count." |
| T27c2's code (`crates/inkfold-config/src/fields.rs:26-28`) | "The most a test install has keys for (SCR-074, part 2, rule 6)", `MAX_DKIM: usize = 7`, for **every** install |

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

**The spec:** B5.5 gains the SQL of decision 5 and the paragraph of decision 1. B5.9 gains decision 7. **B5.10**, the row `Domain/get\|set` (`SPEC:790`): "✔ \| ✔ \| get" becomes "✔ \| get \| get". `SPEC:826`: "once `doctor` passes" becomes "when an owner sets it, after `doctor` has passed (SCR-086)". **B4**, the row of `inkfold-tenancy`, gains `inkfold-signed` and `zeroize`. **B2.3**, the row "Recipient address table", gains: "On the vault the primary address of each account stands in clear text as its login."

## Tests that the build cards must carry

1. **Logins.** `anna@example.org` and `anna@example.net`: two accounts. Refused, and no row changes: `anna`, `Anna@example.org`, `anna+x@example.org`, `anna@other.example`, `anna@`, `@example.org`, two `@`, 255 bytes, a letter outside ASCII. 254 bytes are taken. Proptest: a stored login and its `hmac_addr` always agree with `row_key`, and the edge's lookup finds it.
2. **An invite and its address are there together or not at all,** with a crash at each step. Withdrawn, run out, `remove_owner`: all three rows are gone, and the same login can be invited again. An `active` account's address stays in each case.
3. **Who:** `Domain/set` by owner, administrator, member, a suspended owner, a revoked device: `inv_11_…`, `inv_4_…`. Each reserved name invited by an administrator (`forbidden`) and by an owner (taken).
4. **Domains:** the 20th is taken and the 21st `overQuota`; two owners who add the 20th at once: one wins; a taken name; each wrong form; `active` twice: one entry; `disabled` in a patch: refused.
5. **`init`** with one and with two domains, run twice, and stopped at each step and run again: one `directory` row whose key does not change, each domain once. With an account that is not `invited`: refused.
6. **The Directory** from these rows: only `active` domains; `pending` ones and their addresses are absent; after `active` the next one has them. No `active` domain: nothing is issued.
7. **Version 5:** the file equals the contract; a file of version 4 with rows migrates and keeps them; what the table refuses (decision 5).
8. **The log:** entries 10 and 11 with and without an actor, byte for byte; the chain is whole; a member does not see them.
9. **The configuration** with 20 `dkim` entries is read and with 21 refused; `edge-keyd` of a test install refuses more than its input holds.
10. **`inv_7_…`:** no address, login, `dir_key` or HMAC in any log line, error or `Debug`.

## Cards

| Card | What part a gives it |
|---|---|
| *New,* in `inkfold-tenancy` 🔴 | Version 5; domains in `Founding` and `AdminScope`; the address with the invite and its removal. After T32c6 (version 4, pull request 228). Size M (*judgment*) |
| *New,* small | `Domain/set` in `inkfold-wire`, `domain` and `account: null` in an audit entry; `MAX_DKIM`; the check of a domain's name as a public function of `inkfold-signed` |
| T34b | `Domain/set` beside its five, or a card after it. Its present five do not wait |
| T44e1, T44e2 | `init` asks for the domains and the owner's full address, and may write that address as `edge.postmaster`. T44e2 has the question for the list of domains; T44e1, which makes the owner, comes first and needs it already |
| T37e | `Invite/set` with a full address. It waits for its other parts as before |
| T17d | A place for `dir_key` and the last version. It still waits for its own list, **the ruling on a clock that once stood far ahead among it** (`088:96`) |
| T32c7 (pull request 228) | Its ruling 6 on `address`: O2 |

T47c (`create`), T24e, T12c4, T14c2 and T35's successor go on waiting: appendix. **No card is released by this text.**

## Open, for the CTO

| # | The texts | Recommendation |
|---|---|---|
| **O1** | **The first domain can never become `active` as SCR-086 has it.** `086:95`: "**A domain may become `active`** when both runs, the edge's for that domain, ended with 0 and the two steps below are done." The steps: connect to port 25 "and see its `220`", and "send one message to a mailbox outside the install, and one back". But an address counts only "in an active domain" (`088:85`), a Directory without a row is refused (`088:46`), and without one the edge does not listen (`088:163`). So there is no `220`, and no message back, before a domain is active | The two steps come **after** `active`, before the domain is used in earnest: "**A domain may become `active`** when both runs, the edge's for that domain, ended with 0. The two steps below come next; one that fails is repeated after the repair." None of `doctor`'s own checks connects to our port 25 (*read*, decision 1 there), so its runs can pass before that Not taken: rows of `pending` domains in the Directory. That changes SCR-088, and `pending` would then mean nothing to the edge. *Judgment*, high. **Part a does not work without a ruling here** |
| **O2** | SCR-106 (proposed), decision 6: "An account with a row in `address` is refused whole: nothing of it is removed." With part a **every** invited account has such a row, so SCR-106 could end none. Its O2 leaves the removal to "the card that first writes an address" | The address goes with the account there too, by decision 3 here. If SCR-106 is accepted first, part a changes that sentence. *Judgment*, high |
| **O3** | Who adds a domain, and who sets it `active`. B5.10 (`SPEC:826`): "**Domains** go from `pending` to `active` once `doctor` passes", and `SPEC:790` lets an administrator do both. SCR-086: "An owner sets it, by an audited call". **On adding a domain no later accepted text narrows B5.10** | An owner for both. For `active` that is SCR-086. For adding it is this request's own proposal: whoever may add names fills the 20 places, and part a cannot take one away. If the CTO keeps B5.10 here, one row of the authorisation table changes and nothing else. *Judgment*, high |
| **O4** | 7 `dkim` entries (`074:72`, for a test install; the code, for all) against 20 domains (`SPEC:62`, `088:38`) | 20 for the product, and the test keys' input keeps its own bound (decision 6). *Judgment*, high |
| **O5** | The web login. `082:122` shows `"login":"alice"`, and a login is "Compared byte by byte" (`joining.rs`). A member who types a capital letter is unknown | The page lowers `A-Z` before it sends the login. One sentence in the card of the web login. *Judgment*, high |
| **O6** | `T12c4` is held "only when SCR-003 and SCR-004 are accepted" (`plan/tasks/T12.md`, OP-28). Without T12c4 no message is stored, so this holds the whole path. SCR-050 (accepted) has since answered the commit over several recipients | The CTO reads T12c4's list again and says which single point of part f it really needs. *Judgment*, medium |

## Not decided here: the CEO's, or another request's

- **A changed configuration on a real host.** A second domain can send signed mail only after an owner signed a configuration with its `dkim` entry. On which device that key lies (H21) and whether such a file may change a real host (WB-09) are the CEO's. Test installs do not wait.
- **The real records at the registrar** (G5), and approval to carry real mail.
- **How `dir_key` and the vault's other keys rest** (O-31), and `dir_key` inside the Directory on the edge (SCR-088, P8): asked of the CEO before real mail.
- **A catch-all.** FR-1 names it and the CEO's directive uses one; SCR-088 leaves it out and told him. Not in part a.
- **A taken-over vault can still move an address to another account** (`088:182`). Part a adds no signature against it. ADR-013's grants would, and `088:183` has them as owed before real mail.

## Not checked

No Rust was built or run. The SQL ran in the system's `sqlite3` tool and not in the library that rusqlite bundles, and the `INSERT`s of decision 3 only as far as the foreign keys. That no other open pull request claims version 5 of `system.db` was looked up on 2026-12-30, by a search for that version and for new tables. That `Founding` and `AdminScope` can take the new functions is *read* in their code. How the web login treats a login of 254 bytes was not looked at. The size of a configuration with 20 `dkim` entries was not computed against its 65,536 bytes.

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
| The caps: a message against its network's share; how a recipient is counted | T14 OP-11; X-43, X-61; ADR-008, ADR-019 | T14c2 | no; but see O6 | f |
| "Mailbox full" and the 14 days while the vault is away | X-44, X-62; ADR-016; `030:74` | T14c2 | no | f |
| The table of answers at `RCPT` | X-53; T12 OP-6; ADR-016, point 11 | T12c | no | f |
| Ten minutes for `DATA`: whole or for each wait; a lowest rate | X-66; T12 OP-3; `029:404` | nothing: T12a is built | no | f |
| IPv6 by /48 | T12 OP-16 | nothing | no | f |
| Staging on the edge | T14 OP-14 | a card of its own | no | f |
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
| **c** | An owner gives an existing account a further address, in either domain; an address for several members; `Address/get`; `disabled` and the removal of a domain without addresses | Which addresses an administrator may see (INV-11) | wanted if one person uses both domains |
| **d** | A member's own aliases: make and revive | **The CEO:** it would be a sixth case of a member's own write to `system.db`. ADR-013 (proposed) or a smaller rule | no |
| **e** | Offboarding: a successor, an auto-reply, what the edge hears | c; SCR-004's frames for a stop | no |
| **f** | The receive path of B5.1, for which `scr/README.md` reserved the number | X-43, X-44, X-53, X-61, X-62; O6 | only what O6 finds |
| **g** | Before real mail: the Directory's life, a new `dir_key`, catch-all and sender filters | The CEO on P8 and the catch-all; ADR-013; SCR-004 | before real mail, not before the test |

`b` and `c` do not depend on each other.
