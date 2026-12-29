# SCR-088: The bytes of the Directory, and how the edge takes it

- Status: **proposed.** The CTO took every recommendation below as the working reading on 2026-12-29 ("The CTO's rulings"). It is accepted only after a Fable 5.2 check. For building with disposable test keys only. **Not reviewed by a cryptographer.** `spec/SPEC.md` is not edited here
- Date: 2026-12-29
- Author: drafter for the CTO (Opus 5.6)
- Spec sections changed: B5.1 ("Recipients", "Directory", one of the "Rules"), B5.3 (the content of one frame), B2.3 (one row), B3.1 (two rows), B6.2 (one label), the glossary
- Protected parts touched: B0.9, "EVP semantics (B5.3)" and "the cryptographic design in B6.1–B6.8". The SMTP rules of B5.1 are protected too: the reply codes stay, the normal form of an address becomes exact
- Human review needed: signed data and a keyed hash, so B6.9's review stays owed before real mail
- Sources: `spec/SPEC.md` B0.3, B0.9, B1.1, B2.3, B2.4, B3.1 to B3.3, B5.1, B5.3, B5.5, B5.13, B6.2, M-2; `spec/crypto.md` K-37, K-56, L-12, O-27, O-31; SCR-007 Changes 1 and 2; SCR-029, SCR-036, SCR-043, SCR-049, SCR-054, SCR-055, SCR-059 (accepted); `docs/company/decisions.md` line 35; drafts SCR-005, 033, 072, 073, 074, 078, 089; ADR-013, ADR-016 (proposed); cards T12, T15, T31a, T33; findings AF-06, AF-13, AF-14

## Summary

`edge-smtpd` "will not listen without a Directory" (B3.2), and no text gives the Directory's bytes (O-27). This request fixes the smallest Directory with which the edge can answer `RCPT`: which addresses exist, and to which account each belongs. The keys of an account travel in its KeyBundle (SCR-049); the Directory names only the account.

It takes from the unwritten SCR-004 the bytes, the lookup, the versions and the file on the edge. "What stays with SCR-004" lists the rest.

*Judgment* marks an opinion or a value that no text gives. *Computed* marks what the script gave. *Worked out* marks a sum.

## The CTO's rulings (2026-12-29, *judgment*)

P1 to P9 in the last table are taken as recommended, as the working reading. Three marks:

- **P3, P8 and P9 hold for test installs only and are reopened before real mail.** P8 is stricter: it is **not open for an install that carries real mail** until the CEO has been asked whether his row on AF-06 / R-14 reaches `dir_key` ("What an attacker gains", fault 1).
- After the Fable 5.2 check: the vault never issues a version above its own clock; the folder has mode 0710 and the file 0640; the readings of INV-2 and INV-3 are written down.
- **P2: catch-all is not in this request.** FR-1 names it, and the CEO's directive uses one: "Use two accounts and a catch-all" (demonstration 3). So this Directory alone cannot carry that demonstration. The CEO is told. Nothing about it is decided here.
- The two faults of B2.3 ("What an attacker gains") are written as proposed spec text below.

## The decisions

### 1. The bytes

**The container is the signed part and then the 64 bytes of an Ed25519 signature over it.** The signed part is the 28-byte label `inkfoldmail/v1/sig/directory` and then `LP(field)` for these six fields, in this order, each always there. `LP(x)` is the length of `x` as an unsigned 64-bit big-endian integer, then `x`.

| # | Field | Bytes | Rule |
|---|---|---|---|
| 1 | `version` | 8, big-endian | decision 4 |
| 2 | `expires_at` | 8, big-endian, whole seconds since 1970-01-01 UTC | decision 4 |
| 3 | `domains` | `LP(name)` for each, one after another | 1 to 20 names; each 1 to 253 bytes (*judgment*, the usual limit of a DNS name, *recalled*); bytes `a-z 0-9 - .`; no empty label; no label that starts with `xn--`; strictly ascending by bytes |
| 4 | `entries` | rows of 48 bytes: `hmac_addr` (32) and then `account_uuid` (16) | 1 to 8,192 rows (*judgment*), strictly ascending by `hmac_addr` |
| 5 | `dir_key` | 32 | any |
| 6 | `install_id` | 16 | the reader compares it |

- *Form.* The one of every signed object (SCR-007, Change 2; the pattern of SCR-049). `domains` is a list in the sense of Change 2: each name has its own `LP`. **`entries` is not such a list: it is one byte-string field, and its inner layout, rows of 48 bytes, is defined here.** Not postcard, though B5.1 says "a postcard structure": the bytes that are signed are the bytes that are read, and nothing is encoded again. "Strictly ascending" gives one form for one content and no double row, which a map in postcard does not (SCR-036, decision 13).
- *Rows without lengths.* The edge finds an address by binary search in the bytes it received. An `hmac_addr` is not a secret, since every row is in the file that this process reads, so comparing one is not a comparison of secrets and the rule on `subtle` does not apply. With `LP` in each row the largest Directory grows from 398,640 to 595,248 bytes for nothing.
- *8,192.* B0.3's ceiling is 250 accounts and 5,000 aliases, so 5,250 rows; the next power of two leaves room (*judgment*). 20 domains is B0.3's.
- *Not empty.* A Directory without a row would answer every sender with a permanent `550`. One mistake in the vault would do that, so it is refused. The price: a vault whose last address is switched off cannot say so, and the edge keeps the old Directory until it expires.
- *Size (computed):* smallest 261 bytes, largest 398,640; 5,250 addresses in 5 domains of 11 bytes: 252,299.
- Any change to the fields, a width or the order takes a new label.

**Left out of B5.1's list:**

| Field | Why | What it costs |
|---|---|---|
| `kind` | The edge does nothing with "primary" or "alias" | A catch-all needs it. See decision 3 |
| `state` | A killed address is simply not in the list. The reply is the same, `550 5.1.1` | The edge cannot tell "killed" from "never existed". That is a gain: neither can its attacker. A later catch-all needs the difference |
| `allowlist_hmac` | One 32-byte value cannot hold a list, and no text says what it is (AF-13) | No sender filter for an alias. The vault does not issue an alias with a filter (decision 3) |
| `model_key` | No spam model exists | — |
| `min_client_version` | The edge serves no clients | — |

*Alternative:* carry them present and empty, as SCR-049 does with `push_pubs`. There a new label costs a new signature from every member's device. Here the vault issues a new Directory every day, so a new label costs one release of edge and vault (*judgment*, medium).

### 2. The lookup

**`hmac_addr = HMAC-SHA256(dir_key, "inkfoldmail/v1/dir-hmac" ‖ LP(address))`**, 32 bytes, with the address in its normal form. The label is 23 bytes. This is O-27's option (a).

**The normal form** starts from the two halves of a mailbox as the address parser gives them (T12, OP-10: quotes and comments are already gone):

1. The local part has only `atext` characters and dots, all ASCII. Otherwise: unknown.
2. Everything from the first `+` on is cut off. If nothing is left: unknown.
3. `A-Z` becomes `a-z` in both halves.
4. The domain is one of `domains`. Otherwise: unknown (the edge relays for nobody).
5. `local@domain` has at most 254 bytes (*judgment*; the usual limit of a mailbox in SMTP, *recalled*). Otherwise: unknown.

"Unknown" is `550 5.1.1`. **Whoever makes a row and the edge call the same function.** A difference between the two would refuse good mail for good, which is the largest risk in this request.

*Who makes a row.* The vault keeps `hmac_addr` and not the text (SCR-072, SCR-073, drafts), and how an address is made is SCR-003's, not written. **Working reading:** the program that makes an address on the vault gets the text once, applies the function, stores the HMAC, and neither stores nor logs the text. The vault holds `dir_key` in any case, because it writes it into the Directory. If SCR-003 lets a client compute the row, the client needs `dir_key` and the same function; the bytes here do not change (P9).

- Cutting at `+` makes `+tag` work (FR-1) and means that no address of the install may contain a `+`. Whoever makes a row refuses one.
- Dots count: `a.b` and `ab` are two addresses.
- *Addresses that are not ASCII* (B5.13) need Unicode normalisation, and no crate for it is chosen. Not in this version; `xn--` domains are refused so that nobody makes half of one.
- `<Postmaster>` without a domain is always accepted (SCR-029, ruling 11). It and `postmaster@` one of our domains without a row go to `edge.postmaster` (SCR-033, draft; T12, OP-30), which is then looked up like any address.

### 3. What the vault puts in

A row for each address that is active, in an active domain, of kind primary or alias, and without a sender filter. A suspended account keeps its rows and goes on receiving. An invited account may have rows: until it has a KeyBundle its mail gets `451` (B5.1).

**If an active address has a filter, or is a catch-all, the vault issues nothing and reports an error.** Leaving the row out would refuse mail for good; putting it in would open an alias that its owner closed. Until SCR-004, the vault refuses to store such an address in the first place.

After a restore it issues none until an owner has confirmed the addresses (SCR-078, R3, proposed). Otherwise it issues after each `Welcome`, after each change (at most once a second, decision 4), and at least every 24 hours while the link is up ("daily" in the same row). `expires_at` is 16 days after the issue (decisions, line 35: "valid 16 days").

### 4. Versions, times and replacement

- **`version` is the vault's clock at the issue, in whole seconds since 1970, and always higher than the last one issued. The vault never issues a version above its own clock.** If the clock has not passed the last version, the vault waits. So there is at most one issue a second, and all changes that come meanwhile go out together in the next one.
  - *Why no `last version + 1`.* A bulk import with one issue for each alias would run ahead of the clock. More than 300 seconds ahead, the edge refuses every Directory (`FromTheFuture`), and new addresses get a permanent `550` until the clock catches up.
  - *Difference from SCR-078 (proposed), R3,* which has `max(last + 1, seconds since 1970)`. For a restored vault both give the clock, unless the backup's last version is ahead of it. R3 should take this rule.
  - *A clock that was set back.* The vault waits until it passes the last version, and raises an alert if that is more than 300 seconds away. A clock that once stood far ahead would block issuing for as long. The way out needs an owner's act and is T17d's to propose (*open*).
- The edge takes a Directory only if all of this holds, with `now` from its own clock:

| Check | Name | Why |
|---|---|---|
| `install_id` is its own | `OtherInstall` | A signature of another install is worth nothing here |
| `version` ≤ `now` + 300 (*judgment*) | `FromTheFuture` | Otherwise a vault that was taken over once could use up all numbers, and the repaired one could never follow |
| `version` is not lower than the one it has | `Older` | B5.1 |
| equal `version`: the signed parts are equal | `Conflict`; equal: nothing to do, the old bytes stay | Two contents under one number. The signature is not compared: one content can have several (SCR-049, decision 2) |
| `expires_at` > `now` | `Expired` | B3.2 |
| `expires_at` ≤ `now` + 1,382,400 + 300 | `TooFarAhead` | 16 days, and 5 minutes for a clock that is behind: B3.3's figure for tokens, taken over here by X-63 |

**B5.1 says 7 days twice; the CEO's row (decisions, line 35) says 16.** That row speaks of a snapshot that is also acknowledged daily, which this request does not have. The 5 minutes are the working reading X-63, which "needs the CEO's yes through SCR-003; not in force" (ADR-016, "Open", point 1). *Recommendation:* 16 days and 5 minutes for test installs, and the CEO's yes with SCR-003 before real mail. The limit is a constant of the edge and not in the signed bytes, so 7 days would change one number.

A refused Directory changes nothing: the old one stays until it expires. The link stays open. One log line has the name of the refusal and the version, never an address or an HMAC.

**A refusal raises an alert at the edge** (an error line and a metric), because nothing else tells anybody. A vault clock more than 5 minutes ahead makes the edge refuse every Directory. The vault gets no answer and does not know. After 16 days every `RCPT` gets `451`. An alert that reaches the vault needs a frame that does not exist (T33, OP-11).

### 5. The key that signs

**An Ed25519 key of its own.** `vault-core` holds the private half. The public half stands in the owner-signed configuration as `vault.directory_key`, 64 lower-case hex digits.

| Option | Cost |
|---|---|
| **(a) A key of its own (recommended, medium)** | One field more in SCR-033's working list, and a second item for `vault-core` on standard input in SCR-074 (both drafts; both differ from this today) |
| (b) The install's identity key (K-37), as the proposed records do for the routing snapshot | One key fewer. But it is the install's name towards its members (`iid`), so replacing it after a break-in of the vault costs far more than replacing a key that only signs routes |
| (c) The key of the link | A TLS key would sign a second kind of object |
| (d) No signature: the link proves the sender | `edge-spool` could then invent routes. B5.1 says "vault-signed" |

**How two invariants read here** (*reading, for the cryptographer's review*; no invariant changes):

- **INV-3:** "The vault never holds an unwrapped private key, ARK, AIK or MEK". The Directory key is a server key of the vault's own. It opens no mail and belongs to no member. INV-3 is read as speaking of the members' keys: its enforcement column names `WrappedArk` types and unwrap code. B5.1's "vault-signed" already needs a signing key in the vault, and so do K-37 and the key of the link. If the review reads INV-3 more strictly, B5.1 cannot be built as it stands.
- **INV-2:** "Its own keys (TLS, DKIM, edge-seal, weekly submission) live only in `edge-keyd`". The list does not name `dir_key`, which here lies in a file and in two other processes of the edge. It is no user's key and opens no mail, but its place is the fault that AF-06 found (P8).

In memory the signing key (vault) and `dir_key` (vault, `edge-spool`, `edge-smtpd`) are `Zeroizing`, and so is a buffer that holds the whole container.

A new key: the owner signs a new configuration, and the vault issues again. A stored Directory that fails under the configured key counts as none.

How the key rests on the vault's disk is O-31's, open. `vault-core` may not link `inkfold-crypto`; it signs through the crate `inkfold-signed` of **SCR-089, decision 5**, which is the one place that answers this question.

### 6. How it travels

Frame `0x84`, `Directory { signed: Vec<u8> }` (SCR-036 reserves the number). `signed` is the container.

- `len` is at most **398,644** (*worked out*: 1 type byte, 3 for the count, 398,640). An empty `signed` is accepted by the codec and refused by the reader, as with `KeyBundle`. The worst decoded size is 398,640 bytes, and one is held at a time.
- Vault to edge only. It is part of `proto` 1 (SCR-055). No new frame number.
- There is no answer to it. So the vault does not learn whether the edge took it. **"Installed and acknowledged daily" (decisions, line 35) is therefore not met by this request.** A frame for that belongs to SCR-004.

### 7. Where it lies on the edge

`edge-spool` has the link and `edge-smtpd` answers `RCPT`, so a file is between them.

1. `edge-spool` checks the container (decision 4), away from the task that serves the link.
2. It writes a temporary file, syncs, renames it to **`/var/lib/inkfoldmail/routes/directory`**, and syncs the directory. The file is the whole container and is also the mark for "highest version": there is no second one.
3. `edge-smtpd` opens the file at its start and looks every 10 seconds whether it is another one (*judgment*). It checks everything again itself and never goes below the version in its memory.

The folder is made by the deployment and checked by both daemons, not repaired, as in SCR-059: owner `edge-spool`, group `edge-smtpd`, exactly mode 0710. The caller can open the file by its fixed name and cannot list the folder. The file has owner `edge-spool`, group `edge-smtpd` and mode 0640, because it holds `dir_key`. The temporary file is made with 0600 and gets group and mode before the rename.

*A consequence.* SCR-059 refuses the setgid bit (2710), so a new file does not take the folder's group by itself. `edge-spool` sets it with `fchown`, and may do so without a privilege only if `edge-smtpd`'s group is one of its supplementary groups. The deployment gives it that. *Its cost (worked out):* `edge-spool` can then also reach the socket folder `keyd-smtpd`, where `edge-keyd` checks the UID and closes (SCR-059, S5). KeyBundles and pins can live beside it (T33, OP-9); that is T33c's request.

| Option | Cost |
|---|---|
| **(a) A file (recommended, high)** | Up to 10 seconds of delay after an alias is killed |
| (b) A frame on the socket between the two | `edge-smtpd` then cannot start before the vault has been reached once after each boot |

### 8. What the edge does without one

| State | Behaviour |
|---|---|
| None, or none that passes, at the start | `edge-smtpd` logs "no Directory, not listening" and ends with a failure code (T12c5a). The service manager starts it again |
| Expires while it runs | It goes on listening. `RCPT` gets `451` (B3.3) with `4.7.0` (T12's recommendation in OP-24, not ruled; SCR-029 leaves the code open) for every address except bare `<Postmaster>`, without a lookup. A transaction whose `RCPT` was accepted is finished |
| Old, not expired | It is used. A new alias is refused with `550` until the new Directory comes: the price of a vault that is away |
| A newer one comes | Used from the next `RCPT` on |

## Order of refusals for the reader

(1) longer than 398,640, or over the reader's budget; (2) another label; (3) fewer than 64 bytes behind the label; (4) the signature, strict, over the received bytes; (5) each field in turn: length past the end, wrong width; (6) `domains`: count, length, characters, order; (7) `entries`: no multiple of 48, none, too many, order; (8) bytes left over. Then the checks of decision 4 in the order of its table. Everything from 5 to 8 is `Malformed`.

## What an attacker gains

**A taken-over edge** learns `dir_key`, the number of addresses, which of them belong to the same account, and the domains. It can test any guessed address (B2.3 says so). It does not learn address texts, login names, killed addresses, or which address is the primary one.

**Fault 1 of the spec, known since step 0.** AF-06 (`spec/review/step-0-findings.md:105`) has it: "a disk reader gets the key with the table". B2.3 says: "The HMAC hides addresses only from disk and spool readers." With `dir_key` in the same file **it does not hide them from a reader of the disk either**: he can test guesses too. The text below says so. The way out is a lookup key that only `edge-keyd` holds (ADR-013, proposed); it costs a frame, a request for each `RCPT`, and a way for the vault to compute the rows. Not needed for a test install.

**P8 goes against AF-06's proposed resolution (a), "Keys never go in the Directory file".** The CEO's directive has a row for AF-06 / R-14 on the edge's keys at rest: "A disk copy alone must be unable to unlock it." Whether that row reaches `dir_key` has not been asked. It is asked before real mail; until he has answered, P8 is not open for an install that carries real mail.

**Fault 2 of the spec.** "Rotate `dir_key` monthly" (B2.3) cannot be done by the vault alone. Its `address` table holds `hmac_addr` and no text, and `alias_meta.enc_label` is encrypted (B5.5), so it cannot compute new rows. A member's client knows its own addresses, but no text gives it a part in this. *Open:* `account.login` in B5.5 is text, and no text found says whether a login is an address. If it is one, the vault does hold the text of each primary address.

**A taken-over vault** can make the edge
- hand one member's address to **another member's account**, whose keys are pinned and good. The mail is then sealed to the wrong person. Only ADR-013's grants, signed by the member's device, close this. **Owed before real mail;**
- refuse mail for good, by leaving rows out, or for now, by letting the Directory expire;
- accept mail for more domains.

It cannot read mail, have mail sealed to a key that no device signed (INV-16), make the edge relay to other servers, or block its own successor for more than 5 minutes.

**A taken-over `edge-spool`** can hold a new Directory back, and can put an older one that has not expired back on the disk before `edge-smtpd` starts again. It cannot make one. Since the file is the only mark of the highest version, a restored snapshot of the edge's disk does the same. **So a killed alias can receive again for up to 16 days** (7 with B5.1's figure).

## Worked example

**Disposable keys.** *Computed* by `scr/088-directory-bytes.py` (Python `cryptography` 43.0.3 and the standard library). The script of the Fable 5.2 check, which shares no code with it, gave the same bytes.

| | |
|---|---|
| Seed; public key | 32 × `0b`; `66be7e332c7a453332bd9d0a7f7db055f5c5ef1a06ada66d98b39fb6810c473a` |
| `dir_key`; `install_id` | 32 × `0d`; `000102030405060708090a0b0c0d0e0f` |
| `version`: 2026-12-29 00:00 UTC, 1,798,502,400 | `000000006b32f800` |
| `expires_at`: 16 days later | `000000006b481000` |
| `domains`, 38 bytes | `000000000000000b6578616d706c652e636f6d` `000000000000000b6578616d706c652e6f7267` |
| HMAC input for `alice@example.com` | `696e6b666f6c646d61696c2f76312f6469722d686d6163` `0000000000000011` `616c696365406578616d706c652e636f6d` |
| Row 1, `alice@example.com` | `7bb6476da6de676937f91432e71772f0f3f26575232311b2ec1444a1090f65a5` `a0a1a2a3a4a5a6a7a8a9aaabacadaeaf` |
| Row 2, `shop@example.org`, the same account | `984994a8c64c0ad64f4f0eee0d028309f3def67a6306dd588e464d512d28e2eb` `a0a1a2a3a4a5a6a7a8a9aaabacadaeaf` |
| Row 3, `bob@example.com` | `c0739a0546f154edf15cfb2538038acf1403b86df07dc4d9cb721782f6b07574` `b0b1b2b3b4b5b6b7b8b9babbbcbdbebf` |
| Signed part | 322 bytes, SHA-256 `be83b58e2ca8963bcf4750589a718397b55f8feb279b3e49f2e51f1a629b9320` |
| Signature | `d6e593e31025bbaf9240740b902fb1011f6439a426ddb9f5534af53eb0cdbef234ff723733a969528be5296c57f09837fe1d2ec1b89dcc5b95267ff6facfc109` |
| Frame | container 386 bytes; `len` 389; it starts `00000185` `84` `8203` |

`Alice+news@Example.COM` has the row of `alice@example.com`. `+x@example.com` and `a b@example.com` are unknown.

## Tests

1. The example, byte for byte, both ways; the largest and the smallest container; one row and one domain too many.
2. For each line of the order of refusals an input that fails there **and** at the next line, and gets the earlier name.
3. Each bit of a small container flipped: refused. A Directory's signature is no good for a seal, a KeyBundle or a configuration.
4. Decision 4: each bound at its last good and its first bad second; equal version with the same signed part, with the same part under a second valid signature (nothing to do), and with another part (`Conflict`); the old one is still in use after each refusal.
5. The normal form: a table of cases, and a proptest that applying it twice changes nothing. One table of vectors is read by the tests of the edge **and** of whatever makes a row.
6. Binary search against a plain search, for any rows (proptest).
7. The file: cut off at any byte, or with the process killed at each step of the write: the old or the new Directory, never a third state. Another owner or mode: refused.
8. The programs: no file, no listener; expiry while running gives `451 4.7.0`, a new file gives `250` again without a restart.
9. The vault: an address with a filter or of kind `catchall` means that nothing is issued; a killed address is gone from the next one.
10. **A burst:** 1,000 aliases imported at once. The edge accepts every Directory that is issued, no version is above the vault's clock, and the last one has all 1,000.
11. **Clocks:** a vault 4 minutes ahead is accepted; 6 minutes ahead is refused, the old Directory stays in use, and the alert is raised at the edge. A vault clock that was set back: nothing is issued until it passes the last version.
12. The folder with mode 0750, 0700 and 2710, or another owner or group: neither daemon uses it. The file has 0640 and the right group after each replacement, under any `umask`.
13. The fuzz target `directory_decode` (B10.3 names it). `inv_7_`: no address, HMAC or key in any log line.

## Text the spec gains

**B5.1, "Recipients":** "`HMAC-SHA256(dir_key, "inkfoldmail/v1/dir-hmac" ‖ LP(normalised address))`. Normalised: the local part up to its first `+`, and the domain, in lower-case ASCII, joined by `@`. An address that is not ASCII is unknown in version 1."

**B5.1, "Directory", replaces "a postcard structure" and the block:**

> The label `inkfoldmail/v1/sig/directory`, then `LP` of `version`, `expires_at`, `domains`, `entries`, `dir_key`, `install_id`, then a 64-byte Ed25519 signature by the vault's Directory key, whose public half is in the signed configuration. `entries` are rows of `hmac_addr` (32 bytes) and `account_uuid` (16), strictly ascending. Killed addresses have no row. SCR-088 has the widths and limits.

**B5.1, "Rules":** "more than 7 days ahead" becomes "more than 16 days and 5 minutes ahead" (once the CEO has said yes to X-63), "or a version more than 5 minutes ahead of its clock".

**B5.3:** `Directory { signed }`: at most 398,644 bytes of `len`; sent after each `Welcome`, after a change, and every 24 hours.

**B2.3, the row "Recipient address table", last column (both faults).**

> *Now:* "the edge can confirm any guessed address, because it holds `dir_key`. The HMAC hides addresses only from disk and spool readers. Rotate `dir_key` monthly"
>
> *Proposed:* "the edge, and whoever reads its disk, can confirm any guessed address, offline and at the speed of the HMAC, because `dir_key` lies in the Directory beside the rows. Local parts are short, so the HMAC only keeps the list from being read off as text. `dir_key` is not changed in version 1: the `address` table holds no text, and the vault alone cannot compute new rows. One read of the edge's disk therefore exposes the table for good. A way to change the key is owed before real mail (SCR-004)"

The column "until rotated" in the same row becomes "until the next Directory".

**B3.1:** `edge-spool` read-write and `edge-smtpd` read `/var/lib/inkfoldmail/routes`.

**B6.2:** the label `inkfoldmail/v1/sig/directory`. **Glossary:** "It holds no keys" becomes "It holds no key of a user; it holds the lookup key `dir_key`".

## What stays with SCR-004

The routing snapshot of ADR-016 (proposed), a larger object with its own label `inkfoldmail/v1/sig/routing-snapshot`, which would replace this Directory; catch-all; sender filters; grants signed by the member (ADR-013) and a lookup key in `edge-keyd`; the acknowledgement of a Directory; the spam model's key; the client's lowest version; addresses that are not ASCII; a new `dir_key`; how `edge-out` learns the domains, which it needs for mail between two local accounts (B5.4) and cannot read from this folder; and, from other requests, whatever they left to it about B5.1 and B5.3.

## Effects elsewhere

| Text | Effect |
|---|---|
| SCR-033 (draft) | One new field, `vault.directory_key` |
| SCR-074 (draft) | A second test key for `vault-core` |
| SCR-072 (draft) | `system.db` needs a place for `dir_key` and the last version: one row in a table of its own (*recommended*, medium). Not an account field. How `dir_key` is protected beside the HMACs is O-31's |
| SCR-073, SCR-003 | Who makes an address, and so who applies the normal form and sees the text (decision 2) |
| SCR-075 (draft) | The new folder for both programs, and `fchown` for `edge-spool` |
| SCR-059 (accepted) | Unchanged. `edge-spool` gets one supplementary group (decision 7) |
| SCR-078 (draft) | R3's rule for the version (decision 4) |
| T12c3 | The trait `Recipients` answers "accepted" without an account today; it must give the `account_uuid` on |
| `xtask/layers.txt` | `inkfold-signed` for `edge-smtpd`, `edge-spool`, `vault-core` |

## Cards (outlines)

| Card | What | Owns | Needs | Size |
|---|---|---|---|---|
| T03d | The crate `inkfold-signed` | SCR-089 | SCR-089 | S |
| **T03f** 🔴 | Module `directory`: write, read, checks, normal form, lookup; vectors; the fuzz target | `inkfold-signed` | T03d; its G3 row (SCR-089, decision 5) | M |
| **T15j** 🟡 | Frame `0x84` in the codec | `inkfold-evp` | this request | S |
| **T12c3a** 🔴 | `edge-smtpd` reads the file, looks up, `550`/`451`, reloads, and gives the account on | `edge-smtpd` | T03f; the address parser (OP-10) for the session half | M |
| **T15k** 🔴 | `edge-spool` checks and stores the file | `edge-spool` | T03f, T15j, T15g4 | M |
| **T17d** 🔴 (T17's card is not on `main`: it stands in T15's until then) | `vault-core` issues it | `vault-core` | T03f, T15j, SCR-072's tables, the store of `dir_key`, a way to send on T17b3's loop | M |

**The first test of T31a stage 3 needs only T03f and T12c3a of these:** the test writes the signed file itself with a disposable key. T15j, T15k and T17d make it real afterwards.

## Points for the CTO

| # | Question | Recommendation | Confidence | What would change it |
|---|---|---|---|---|
| P1 | The form of SCR-007 and not postcard? | Yes | high | Nothing seen |
| P2 | Leave five fields out, and refuse to issue filters and catch-all? | Yes; a new label when they come | medium | Catch-all is wanted in the first install: then `state` and a rule for it come in now |
| P3 | 16 days and 5 minutes in place of 7 days? | Yes, for test installs only | medium | The CEO's answer to X-63 |
| P4 | A signing key of its own, in the configuration? | Yes | medium | ADR-016's snapshot, signed with the identity key, is accepted first |
| P5 | Cut at the first `+` for every address? | Yes; no address contains one | high | Somebody has an address with a `+` to bring along |
| P6 | A file between the two edge programs, in `/var/lib/inkfoldmail/routes`? | Yes | high | The sandbox rules (SCR-075) cannot give `edge-smtpd` the folder |
| P7 | Is an empty Directory refused? | Yes | medium | An install with no address must be able to say so at once |
| P8 | `dir_key` in the Directory, with honest words in B2.3, until ADR-013 is ruled? | Yes, for test installs only. It goes against AF-06's resolution (a), "Keys never go in the Directory file". **Not open for an install with real mail** until the CEO is asked whether his row on AF-06 / R-14 reaches `dir_key` | medium | The CEO's answer; or ADR-013's key in `edge-keyd` is accepted before T12c3a is built |
| P9 | Working reading: the vault sees an address's text once, when it is made? | Yes, for test installs only, until SCR-003 | low | SCR-003; and whether a login is an address, which the vault keeps as text |

## Draft decisions row

> | 2026-12-29 | SCR-088 accepted, for test keys only: the Directory is a signed list of keyed address hashes and account ids, in the form of SCR-007, at most 8,192 rows and 398,640 bytes, valid up to 16 days. It has no catch-all and no sender filter: a vault with one of these issues none. `edge-spool` checks and stores it, `edge-smtpd` checks it again and answers from it. | CTO, under the CEO's delegation | `edge-smtpd` may not listen without a Directory, and its bytes had no text. | The postcard map of B5.1; all of SCR-004 first. | Not reviewed by a cryptographer (B6.9). A vault that is taken over can still send one member's mail to another: owed before real mail (ADR-013, proposed). |

## Not checked

No Rust code read the example. No time was measured: neither the check of the largest Directory nor the reload. Whether the address parser (OP-10) gives the two halves in the form that decision 2 assumes is open, because no parser is chosen. SCR-005, 033, 072 to 075, 078 and 089 are drafts and may change.
