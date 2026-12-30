# SCR-108: Opening a submission (SCR-004, part d)

- Status: **proposed**. An independent check (Fable 5.2) is owed. **For disposable test keys only. Not reviewed by a cryptographer.** Nothing is released by this text. **The readings of INV-2 (decision 3) and INV-11 (decision 8) are questions to the CEO and are not decided** ("For the CEO")
- Date: 2026-12-30
- Author: drafter for the CTO (Opus 5.6)
- **This is part d of SCR-004, kept in a file of its own**, because parts a and b are being changed in other pull requests. It answers rows 19 and 20 of the appendix of SCR-004, O-23, and "What this needs from other requests", points 1 and 2, of SCR-005
- Spec sections changed, if accepted: B1.2 (a reading of INV-2), B2.3 (two rows), B2.4 and SCR-051 Part 3 (two pairs of frames), B3.1 (`edge-out`, `edge-spool`), B5.3 (one EVP frame), B5.4 (the submission), B6.12 (two labels). The text is under "Text the spec gains"
- Protected parts touched: **INV-2** and **INV-11** (a reading of each, open), and in B0.9 the outbound path of B5.4. The outbound TLS table is not touched
- Accepted requests touched: SCR-005, 051, 057, 059, 074, 075, 084 and 098 ("Effects elsewhere"). Their files are not edited
- Human review needed: the sealed form is a new use of two named ciphers, so it joins the review of B6.9, owed before real mail
- Sources, accepted: SCR-005, 007, 036, 049, 051, 057, 058, 059, 061, 069, 074, 075, 082, 084, 089, 097, 098; `spec/SPEC.md`
- Sources not on `main` or not accepted there: SCR-004 part b (pull request 253), cited as a working reading; SCR-107 (proposed), its R1 as changed in pull request 250; RFC 9580 as pinned in pull request 257; ADR-006 and ADR-018 (proposed); `spec/crypto.md` (a draft)
- Line numbers: `main` at `6af24ba3`

*Read*: in the file named. *Worked out*: a sum or a step of logic. *Computed*: by a throwaway script in Python that shares no code with ours. *Judgment*: an opinion, or a value that no text gives. Nothing of ours was built, run or measured for this request.

## Summary

- A sealed submission is a **head of 1,237 bytes** and a **body in chunks of 64 KiB**. The head holds a key made for this one message, sealed with HPKE to the submission key. The body is the message under that key, in the cipher of SCR-107, R1.
- **`edge-keyd` opens the head and nothing else.** The weekly private key never leaves it. `edge-out` gets the key of one message and reads the body in parts. It never holds 50 MB, and it never writes an opened byte to the disk.
- **SCR-107's cipher can do it, and its writer and reader almost can.** No new primitive is needed. It is a second use of R1 with another rule for its key, so two functions are added to card T06b's module (decision 2).
- The device signs what it asks for: account, message id, key, hold time, sender, recipients and the hash of the message. `edge-out` checks that against the member's signed device list, which reaches the edge beside the KeyBundle in one new frame.
- The right to send from an address is **not** settled here: it is part b of SCR-003. Until it answers, `edge-out` refuses every submission, as SCR-005 has it.

## Decisions

All are recommendations.

### 1. The bytes of a sealed submission (O-23)

| Offset | Bytes | Field |
|---|---|---|
| 0 | 2 | `VS` (`56 53`) |
| 2 | 1 | version, `01` |
| 3 | 2 | HPKE suite, big-endian, `00 02` only (B5.4) |
| 5 | 32 | `key_id`: SHA-256 of the 1,216 raw bytes of the public key |
| 37 | 32 | `salt`, random |
| 69 | 1,120 | HPKE encapsulation |
| 1,189 | 48 | HPKE ciphertext of the 32-byte *message key*, with its tag |
| 1,237 | *n* + 16 for each chunk + 16 | the body: *n* bytes in the cipher of R1 |

- HPKE: base mode, `seal_once` (B6.3), `info` = `inkfoldmail/v1/submission` (B5.4), **associated data = the first 69 bytes as they stand**. So a changed version, key id or salt does not open.
- The body is R1 exactly: the message key is the session key and `salt` is the salt; chunks of 65,536 bytes; AES-256-OCB; the chunk's number in the nonce; a last tag over the whole length. A missing, moved, cut or added chunk does not open.
- **The sender draws a fresh message key and a fresh salt for each sealing**, also when it seals the same message again under the same id. The vault never re-seals: a repeat of `Submit` sends the same bytes.
- The opened body, *P*: `LP(statement) ‖ LP(message) ‖ zero bytes`. `LP` is the prefix of SCR-007 (8 bytes, big-endian). Any byte that is not zero behind the message: cannot be read.
- **The zero bytes bring the sealed length to exactly one of the eight buckets of B5.2** (4 KiB to 64 MiB). The largest case is 67,108,864, below the 75,497,472 that SCR-005 allows.

This answers a question that SCR-097 left open: sealing **is** randomised, so two equal messages give different parcels.

| Option | Judged |
|---|---|
| **A key for each message in HPKE, the body in chunks (recommended)** | 1,237 bytes more. Opens in parts. The key daemon sees no address and no text |
| HPKE over the whole message, as the letter of B5.4 has it | One tag at the end of 50 MB: nothing may be used before all of it is in memory, sealed and open. Either `edge-keyd` holds all mail that leaves, or the long-term key leaves it |
| Many messages in one HPKE context, one for each chunk | B6.3 allows one message for each context |
| OpenPGP to a key of its own | B5.4 names an HPKE key, and it brings a packet parser to a program that faces the network |
| The statement in the head too | The daemon would learn who writes to whom, and needs no word of it |
| No associated data | The salt and the version could be changed unseen until the body fails |
| The submission id in the associated data | Binds nothing more: the id is inside the device's signature and is compared (code 23) |
| No padding, or the client's choice | The vault and the disk of the edge see the exact length. *Cost of padding:* up to about four times the bytes on a home line. A 17 MB message goes out as 64 MiB, about 9 minutes at 1 Mbit/s (*worked out*) |

*Confidence:* high for the two layers, medium for the padding. *What would change it:* the cryptographer; a pilot household whose line cannot carry the padding.

### 2. Can R1's writer and reader do this?

**The cipher: yes. The code of card T06b: not without two additions** (*read*, pull request 250).

| R1 says of staging | A submission | So |
|---|---|---|
| The key and salt never leave the process | The client seals the key to the edge | A writer that gives its key and salt once, to the function that seals the head, and to nothing else |
| The lengths come only from the session's own memory | The length comes from the parcel's size | A reader made from a key, a salt and a sealed length. The length is checked against the shape (at least 1 byte, 16 for each chunk) before a read, and the last tag proves it |
| Only its own writer makes what its reader reads | Another machine wrote it | The reader treats every byte as hostile. It gives back a chunk only after that chunk's tag |

A chunk that is good says nothing about those behind it. **So nothing leaves the edge before a first pass has seen the last tag** (decision 7).

*Not taken:* a second cipher for this one use (more to review), and a public constructor from a key for staging too (staging must stay unable to do it).

### 3. Who opens it: a reading of INV-2 that is the CEO's

INV-2: "The edge holds no user private key. Its own keys (TLS, DKIM, edge-seal, weekly submission) live only in `edge-keyd`".

- The weekly submission key is generated, kept, used and destroyed in `edge-keyd`. No frame gives it out.
- `edge-out`, which faces the network, gets **the 32-byte key of one message**, for one attempt. It is in memory only, in a `Zeroizing`, and goes with the attempt. It opens that message and no other.
- *For this reading:* B5.4 has `edge-out` ask `edge-keyd` "to decapsulate" and then decrypt "in RAM on each attempt". A decapsulation gives a secret of one message, and B2.3 has the opened message in `edge-out`'s memory. Whoever controls `edge-out` reads the message with or without the key.
- *Against it:* INV-2 names no exception, and it is absolute.

This is the same kind of question as SCR-107's, about another program. **It is put to the CEO with the recommendation yes. Until he answers, cards are built as a working reading and with test keys, if the CTO says so, and no real mail goes out.**

| Option | Judged |
|---|---|
| **`edge-keyd` gives the message key (recommended)** | One small question for each attempt |
| `edge-keyd` opens the body too and streams it | INV-2 to the letter. The daemon that holds every key then handles up to 64 MiB for each attempt and reads all mail that leaves |
| `edge-out` gets the weekly key | Against INV-2 |

### 4. The frames between `edge-out` and `edge-keyd`

In the form of SCR-051 (a 4-byte length that counts the type byte, then postcard), on the socket `keyd-out` with its one role.

| Type | Name | Fields | `len` |
|---|---|---|---|
| `0x14` | `OpenSubmission` | `head`: byte string of exactly 1,237 | 1,240 |
| `0x94` | `SubmissionOpened` | `message_key`: 32 bytes; `key_ends`: u64, Unix seconds | 34 to 43 |
| `0x16` | `GetSubmissionKey` | `key_id`: 32 bytes; 32 zero bytes mean the newest | 33 |
| `0x96` | `SubmissionKeyRecord` | `key_ends`: u64; `signed`: byte string of exactly 1,407 (decision 5) | 1,411 to 1,420 |

- Any other length of a byte string is a broken frame and closes the connection.
- **`0x16` is needed because the second line of SCR-005's order asks for the key's end before the body comes,** and no head exists then. `edge-out` may remember an answer until that key's end. `edge-spool` asks with zero bytes for the newest record, on `keyd-spool`, and sends its bytes to the vault as `SubmissionKey` (B5.3). `0x14` is unknown on every other connection, `keyd-spool` included.
- The budgets of SCR-057 for `keyd-out` stand: 65,827 for a question and 1,883 for an answer. **On `keyd-spool` accepted SCR-084 changes:** its daemon knows `0x15` "and nothing else", and now also `0x16`; the caller knows `0x96` too. The budget of a question stays 54 (`0x16` has 37 bytes); that of an answer goes from 69 to 1,424. `0x16` has a limit of its own there, so it never uses up the link's.
- `0x16` and `0x96` are used in no text and no code (*read*: searched in `scr/`, `plan/`, `crates/`).

**What the daemon answers to `0x14`,** first match:

| # | Case | Answer | `edge-out` then says to the vault |
|---|---|---|---|
| 1 | Not `edge-out`'s UID | closed without a byte (SCR-059) | |
| 2 | Over the limit of this operation | `Refused` 2 | `Later` 600 |
| 3 | First 5 bytes are not `VS`, 1, 2, or the key id is not kept | `Refused` 3 | `KeyExpired`. `edge-out` compares the 5 bytes (16) and the key id (23) itself first, so 3 can mean only this |
| 4 | HPKE does not open | `Refused` 4 | `Refused` 16 |
| 5 | It opens, but not to exactly 32 bytes | `Refused` 4 | `Refused` 16 |

- **On this question code 4 means only "does not open".** A fault of the daemon itself closes the connection, and the vault hears `Later` 600. Otherwise a fault of ours would be a final "refused" for a good message.
- `0x16`: `Refused` 3 for a key that is not kept. Before the body comes, that is `KeyExpired`.
- The operation has a limit and an audit entry of its own (SCR-051). The entry has the outcome and nothing of the head. The figure of the limit is left to the card.

*Options:* a second code for "does not open" (clearer, but changes the closed list of SCR-051); the key's end in `0x94` only (then line 2 of SCR-005 cannot be answered before 64 MiB have come).

### 5. The submission key and its public record

Signed with the edge seal key, by the rule of SCR-007, change 2: label `inkfoldmail/v1/sig/submission-key`, then

| Field | Form |
|---|---|
| `pub` | nested: suite (u16), key (1,216 bytes) |
| `not_before` | u64 |
| `not_after` | u64, exactly `not_before` + 691,200 (8 days) |
| `seal_epoch` | u32 |
| `install_id` | 16 bytes |

and then the 64 bytes of the signature: 1,343 + 64 = **1,407 bytes, always**. There is no field `key_id` as in ADR-006: a reader computes it, so it cannot disagree.

- *Life, from ADR-006 (proposed):* a new key every 7 days; each is destroyed 1,814,400 seconds (21 days) after `not_before`, which is `key_ends`; at most four are kept. The key is made by `inkfold-crypto` in `edge-keyd`.
- *The client* seals only to the newest record, and only if the signature holds under the pinned seal key, `install_id` is its own, and its clock lies between `not_before` − 300 s and `not_after` (300 is *judgment*). **How a client learns the seal key is O-24, which is open. It blocks a real client, not the edge.**
- *The vault* can check the record's form and compute the key id with `inkfold-signed`. It does not need to trust it: a client that is shown a false record refuses it.
- *Test installs:* one key comes on standard input with the others (SCR-074, part 2): the 32-byte private key and `not_before` as 8 bytes. Ed25519 gives the same signature again, so the record has the same bytes after a restart. Whoever starts the daemon gives a new key before the 8 days end. Keys that turn over by themselves need the key file (T13d).

### 6. What the device signs

Label `inkfoldmail/v1/sig/submission`, the form of SCR-007, then 64 bytes of Ed25519 by the device's key in the device list:

| # | Field | Form |
|---|---|---|
| 1 | `account_uuid` | 16 |
| 2 | `device_id` | 16 |
| 3 | `submission_id` | 16, made by the client (SCR-061) |
| 4 | `key_id` | 32 |
| 5 | `hold_until` | u64, Unix seconds, 0 = none |
| 6 | `envelope_from` | text, 1 to 254 bytes |
| 7 | `recipients` | list of 1 to 100, each 1 to 254 bytes, no two equal, blind copies included |
| 8 | `message_hash` | SHA-256 of the message |
| 9 | `needs_smtputf8` | boolean |
| 10 | `install_id` | 16 |

Fields 1 to 8 and 10 are ADR-018's, point 1. The largest statement has 26,764 bytes (*computed*), so it lies whole in the first chunk.

**Field 9 is new.** SCR-098 (O-2b) wants `edge-out`'s reader to say whether a message needs `SMTPUTF8`, and that takes the headers at every level of its MIME structure.

| Option | Judged |
|---|---|
| **The client says so and signs it; the edge also takes "yes" if the outer header has a byte above `0x7F` (recommended)** | The client built the structure and knows. *If it is wrong*, an inner header goes as raw 8-bit to a server that did not offer it, and hurts only the member's own message |
| The edge walks the structure | `inkfold-mime-guard` takes a whole message in one slice (*read*, `crates/inkfold-mime-guard/src/lib.rs:100`): 50 MB in memory, and far more by the figures in SCR-107 |

It changes the source that SCR-098 names, not its client.

### 7. The checks, their order and the answers

**Before the body** (SCR-005, section 4, lines 1 to 5) one line is added between lines 2 and 3:

> 2a. The edge holds no pin for the account, or no valid pair of KeyBundle and device list for it (decision 8): `Later` 600.

**With the whole body on the disk,** still sealed, in `tmp`, one pass over it. **The first row of this table that fails gives the answer,** in whatever order the program finds the faults:

| Code | Check | ADR-018, point 3 |
|---|---|---|
| 16 | The head opens; every tag and the last one hold; *P* has the form of decision 1; the statement has the form of decision 6; the message has 1 to 52,428,800 bytes. **And it can be sent at all:** it ends in CRLF, has no bare CR or LF, and gives no `Unfit` in `dkim.rs` or `client.rs`, except for what rows 20 and 21 name | |
| 17 | `device_id` is in the current device list, and the signature holds under its key by the strict check of SCR-049. Kinds 1, 2 and 3 may sign (SCR-082) | 1 |
| 18 | `account_uuid` is the account of the frame | 2 |
| 19 | The account may send from `envelope_from` | 3 |
| 20 | Exactly one `From` field with exactly one address; the account may send from it; `Sender` absent or the same address | 4 |
| 21 | The recipients are valid paths; no `Bcc` field in the outer header | 5 |
| 22 | The hash is that of the message | 6, first half |
| 23 | `submission_id` and `key_id` are those of the frame, `key_id` is that of the head, and `install_id` is this install's | 6, second half; X-56 |

- *A mismatch between two texts, for the CTO:* SCR-005 says "17 to 22: checks 1 to 6" and gives code 23 to the key id, which ADR-018 has in check 6. The table follows SCR-005. ADR-018's check 7 has no code: a known id is line 1 of SCR-005, and the hold is its line 8, `NotYet`.
- *A head whose `key_id` is not the frame's* is 23. `edge-out` sees it before it asks the daemon, and then no other row can be judged.
- *Not checked here:* that the account is not suspended (ADR-018, check 1). The vault holds back a suspended account's queue (SCR-005); the edge's own check needs the frames for a suspension, which SCR-005 leaves to SCR-004 and part b does not have.
- **The second half of row 16 is why no accepted message can fail for its form later.** Without it the edge says `Accepted` to mail that it can never send.
- **An unknown device is not refused at once.** If `device_id` is in neither `devices` nor `revoked`, the edge may be the one that is behind: a new device was approved while the link was down. The answer is then `NotYet` 3,600 (*judgment*), which holds this message alone. It ends when the pair arrives, or with `KeyExpired`. *Cost:* the body crosses the home line again each hour. SCR-005's meaning of `NotYet` gains "or the edge does not know the device yet". A device in `revoked`, or a wrong signature: 17.
- **Checks 19 and 20 ask a port**, `may_send(account, address)`, with the `+tag` removed. *For the CTO, with SCR-003 part b:* for a test install the Directory's row for the address could be the answer (*recommended for tests only*). Its costs: `edge-out` needs the Directory and its key, as a third program; and whoever receives at an address may send from it, which ADR-018 does not want in general. Until a text answers, the port says no and all is refused.
- The recipients come from the statement alone. `To` and `Cc` are not compared, so a list and a blind copy work.

**What the member is told.** For 16 to 31 the same: `refused`, which says that nobody got the message and that it is safe to send again (SCR-061, SCR-005). The audit log of the edge has the account and the code, and no address. Entries are limited for each account and hour, and more are counted in one (ADR-018). *Option:* tell the member's app the code. It helps only a member whose app has a fault, and it opens SCR-061's closed list. Not recommended.

**At each attempt all of this runs again.** The parcel lay on a disk for up to 5 days, and the checksum of its journal finds damage and not a forger (SCR-097).

1. *First pass:* `0x14`, all chunks, the last tag, the hash, the checks, and the DKIM body hash. Nothing leaves.
2. `edge-out` asks for the DKIM signatures (SCR-057).
3. *Second pass:* chunk by chunk to the server, for each host again. If a tag fails, the connection closes with no final dot (SCR-098, decision 9).

| At an attempt | Then |
|---|---|
| The device is in `revoked`, or gone from the list | The message stops: undelivered. The bounce that tells the member is owed by T24d, since `edge-out` has no seal yet. ADR-018, point 7, has the same |
| The pair has expired, the port has no answer, or `edge-keyd` is away or has not the key | The attempt is put off, until the queue ends |
| Any other line fails | `Lost` (SCR-005, code 8), and the operator is told |

### 8. How the device list reaches the edge, and how old it may be

**One EVP frame, vault to edge: `0x8c` `DeviceList { signed }`,** 247 to 7,846 bytes in a byte string (SCR-069). `len` is 7,849 at most. The number is used in no text; one test of `inkfold-evp` uses it as an unknown number (`tests/incoming.rs:103`), and the card gives it another one.

- *When:* directly before each `KeyBundle`, at the two occasions of SCR-004 part b, K2, and at no other: inside or beside a live session of that member, through `MessageStore::account(auth)`, and only that member's own list.
- **INV-11: open.** Part b reads the invariant this way for the KeyBundle alone, and the CEO has been told of that and has not agreed yet. The list is other data of the account: device ids, keys, kinds and dates. So it is **a second question to the CEO**, with the recommendation yes. Until he answers, it may be built with test keys only if the CTO rules a working reading.
- *What `edge-spool` does:* it holds the list until the KeyBundle of that account comes. If the KeyBundle is taken (part b) and its `device_list_hash` is the SHA-256 of the list's signed part, it writes both. A list that may not follow the one held (SCR-069, decision 3) is not taken and gives an alert. **Frames are handled in order, so a `Submit` behind a pair meets it.**
- *Where:* `/var/lib/inkfoldmail/devices`, owner `edge-spool`, group `edge-out`, mode 0710. One file for each account, named like part b's; content `LP(KeyBundle) ‖ LP(DeviceList)`, at most 24,246 bytes. It is written as part b writes. **One file, so the two can never disagree,** and part b's folder and its group stay as they are.
- *What `edge-out` does:* it reads the file for each submission and each attempt. It checks both signatures under the pin in its own signed configuration, the hash, `install_id`, the account, the versions against the highest since its start, and the dates. It trusts nothing that `edge-spool` says.

**How old:** as old as the KeyBundle that covers it, so at most 90 days (part b, K7), and in fact until the next `Key/set` or the next login on a link that is up.

- *An honest vault:* a blocked device cannot hand in a message at all, from that second on (SCR-061, `Device/revoke`).
- *A vault that was taken over, together with a stolen device:* it can hold back the new list. That device then sends as the member until the old KeyBundle ends, **up to 90 days**. Without a device's key such a vault can send nothing that a device did not sign. The operator's way to stop it at once is to take the account's pin out.

| Option | Judged |
|---|---|
| **A frame beside the KeyBundle (recommended)** | One frame and one folder |
| The client puts the list into each submission | No frame. But after any change of the list, held and queued messages carry a list that no longer fits the KeyBundle, and the edge cannot tell whether their device was blocked |
| The list inside the KeyBundle | Changes accepted bytes (SCR-049), and `edge-smtpd` would carry it for nothing |
| The list in the frame `Submit` | Changes accepted bytes (SCR-005), and the server would read the list while the member is logged out, which is plainly a new exception to INV-11 |
| A shorter life for the pair | Members who do not open an app for some weeks could not send held mail. Part b chose 90 days for receiving |

### 9. Memory and disk

| In `edge-out`, for one open message | Bytes |
|---|---|
| One sealed chunk and one opened chunk | 65,552 + 65,536 |
| The statement | at most 26,764 |
| The outer header block, at most 262,144 (*judgment*; more is 16), and its twelve signed fields | 262,144 + 65,536 |
| Pair of KeyBundle and list | at most 24,246 |
| A block for the server, with doubled dots | about 131,072 |
| **Sum** | **about 0.65 MB** (*worked out*, not measured) |

- For comparison, whole in memory: a 50 MB message is 52 MB for each attempt. B1.3 gives the edge 96 MB and 1.5 MB for each session.
- *Price:* `Question::read` and `client.rs` take the message as slices today (*read*). `read` must be split behind the header (`BodyHash` already takes pieces), and the client must take its message from a source of pieces. The checks that need the whole message (CRLF, bare CR and LF) run in the first pass.
- *Another price:* `edge-out` links `inkfold-pgp` for R1, and with it the OpenPGP library, although no packet from outside is parsed there. That is a larger binary, more code in a program that faces the network, and more for `cargo geiger`. *Alternative:* R1 in a small crate of its own, which moves T06b's file (Q9).
- *Option:* keep the slices and open one message at a time in the program. No change to merged code; 53 MB more, and a large message blocks all others while a slow server takes it. A fallback if the split turns out hard.
- *Disk:* only the parcel, at most 64 MiB, inside the limits of SCR-005 (512 MiB for an account, 2 GiB in all). `edge-keyd`: 1,237 bytes for each question.

### 10. What is never written readable

- **The parcel is the only file, and it is ciphertext, byte for byte as it came.** So nothing is staged, and SCR-107's staging files and frames are not used. **Its cipher is reused, not its files.**
- Never on the disk, in a log, a metric or an audit entry: the message key, the statement, the message, a sender, a recipient. The journal has the number of recipients and results by place (SCR-097).
- `edge-out` makes no core and is not dumpable (SCR-058). **It does not lock its memory, so with swap a chunk could reach the disk.** Recommended: it locks its memory at the start as `edge-keyd` does (SCR-074), since it needs little now. *Otherwise* INV-1 rests on the operator turning swap off. The CTO's to rule.
- Bounces and mail for a member of the same install are not settled here (T24d). They need a seal, and local mail needs the whole-message check of SCR-107.

## Example (*computed*; test values)

Values: submission `00…0f`, install `10…1f`, device `20…2f`, account `a0…af`; the seed of the seal key is 32 times `05`, of the device 32 times `06`; message key `00…1f`, salt `20…3f`; `not_before` 1,798,502,400; `seal_epoch` 1. The submission key pair, the encapsulation and its shared secret are those of `vectors/third-party/hpke/hpke-pq-05-A5.txt` (`pkRm`, `skRm`, `enc`, `shared_secret`), so whoever holds `skRm` can open the head. **Never use these for anything else.**

The message, 150 bytes, each line ending in CRLF:

```
From: Anna <anna@example.org>
To: ben@example.net
Subject: Hello
Date: Tue, 29 Dec 2026 12:00:00 +0000
Message-ID: <1@example.org>

Hello Ben.
```

| What | Bytes | Value, or its SHA-256 |
|---|---|---|
| public key of the seal | 32 | `6e7a1cdd29b0b78fd13af4c5598feff4ef2a97166e3ca6f2e4fbfccd80505bf1` |
| public key of the device | 32 | `8a875fff1eb38451577acd5afee405456568dd7c89e090863a0557bc7af49f17` |
| `key_id` | 32 | `ad42b3d8669605eb351273b945e2f4bfe62986517b411e606c225d96d4de9099` |
| the key's record, signed | 1,407 | SHA-256 `2e121f3c552c2689e70852a926e8cf19b501255a1a5ae0f8bde066685b737e0e` |
| the message | 150 | SHA-256 `f18bc046be3b598eada7aae14d729fd5e2ce21c59658e98d8fdd191c9210fc3d` |
| the statement, signed | 349 | SHA-256 `452936a5affa4cf1f0641b9084478fed1e7f36e1281c5e1565e6169985585db5` |
| *P*: 515 bytes and 2,312 zero bytes | 2,827 | SHA-256 `1f4ab549502f32edcf5b36b44e14c243e596d84fdbb64140036e93e609543a3d` |
| HPKE `key` | 32 | `784214385ac420ec990e3a8dc47f7be7f348945f7733a3aa9eaf8a8fd9906f6e` |
| HPKE `base_nonce` | 12 | `0309c8deff2be45ff3723f04` |
| HPKE ciphertext | 48 | `54e576a6070ad4df1f84d1b396f77a788c9dec0cb2fe3743bb8238adf52e1fa75ad6e4d8d0cce3d5f2241ba3d407a766` |
| the head | 1,237 | SHA-256 `0f7a4e4a72514048f68062daba676504d66cd42fcfa04dfbb9065ab62f4ee445` |
| body, first 32 bytes | | `9920852f50c8082c8b46fdc8406c85836a305fb005f5ce5c681877b9dc3f37e6` |
| body, last 16 bytes | | `5a719be3564b8e24176e73390b5483c3` |
| the sealed submission | 4,096 | SHA-256 `31d44da4b769d332dcc2cc91d26c89822ebb55640c4fbe9b0b238deeb15ef68a` |

The statement's signed part, 285 bytes:

```
696e6b666f6c646d61696c2f76312f7369672f7375626d697373696f6e
0000000000000010 a0a1a2a3a4a5a6a7a8a9aaabacadaeaf
0000000000000010 202122232425262728292a2b2c2d2e2f
0000000000000010 000102030405060708090a0b0c0d0e0f
0000000000000020 ad42b3d8669605eb351273b945e2f4bfe62986517b411e606c225d96d4de9099
0000000000000008 0000000000000000
0000000000000010 616e6e61406578616d706c652e6f7267
0000000000000017 000000000000000f 62656e406578616d706c652e6e6574
0000000000000020 f18bc046be3b598eada7aae14d729fd5e2ce21c59658e98d8fdd191c9210fc3d
0000000000000001 00
0000000000000010 101112131415161718191a1b1c1d1e1f
```

The frames:

```
0x14   00 00 04 d8  14  d5 09  <the head>                     1,244 bytes
       SHA-256 7665786593b36d01b2a7bf9bf5efa1d7122f24d8a2996f57a083b6929582999e
0x94   00 00 00 26  94  00…1f  80 cf ba da 06                 42 bytes, key_ends 1,800,316,800
       SHA-256 5569bb245803c8860833a78cd37536bbd73977da98374a279ceba5901177fb73
0x16   00 00 00 21  16  <32 zero bytes>                       37 bytes, the newest
       SHA-256 a2a6c4b62291d256f63fe95cc3fb660dbfceb720d14fc6514848cb649b08c557
0x96   00 00 05 87  96  80 cf ba da 06  ff 0a  <the record>   1,419 bytes
       SHA-256 903861fe583fa28a739064da60825b26bed2719b2a9e287831a126026b80149f
```

The length of *P* that fills each bucket: 2,827; 15,115; 64,267; 260,827; 1,047,067; 4,192,027; 16,771,867; 67,091,227. The largest valid *P* without padding has 52,455,580 bytes.

**How it was run.** One script of about 110 lines, Python 3.13 with `cryptography` 43.0.3, called as `python3 -I`. Before it prints anything it must reproduce two values of SCR-107, R1 (1 byte, and 65,537 bytes), `key`, `base_nonce` and the first `ct` of the pinned HPKE vector from its `shared_secret`, and the 38-byte `SignLink` of SCR-084. It opens its own body again and sees a changed byte and a cut byte refused. **It does not compute the KEM:** the shared secret is taken from the vector.

## Text the spec gains

**B1.2, below INV-2** (only if the CEO says yes): "The key of one submission, which a client made for that message alone, is not one of the edge's own keys. `edge-keyd` opens it and gives it to `edge-out` for one attempt; it is held in memory only and is wiped after it."

**B2.3,** row "Outbound MIME": "in clear only in the client and, chunk by chunk, in the memory of `edge-out` during a check or an attempt". New row: "Signed device list: at the edge in `/var/lib/inkfoldmail/devices`; account id, device ids, public keys, dates; no name".

**SCR-051, Part 3:** the table of decision 4, and "`0x14` is answered on the connection of `edge-out` only; `0x16` on that one and on `edge-spool`'s. On `0x14`, code 4 means that the head does not open; a fault of the daemon closes the connection."

**B3.1:** `edge-spool`: "read-write `/var/lib/inkfoldmail/devices`". `edge-out`: "read `/var/lib/inkfoldmail/devices` and the signed configuration".

**B5.3:** "`DeviceList { signed: Vec<u8> }`, `0x8c`, vault to edge, directly before each `KeyBundle`."

**B5.4,** instead of "The client seals `{mail_from, rcpt[], mime}` to the current submission key": "The client signs the statement of SCR-108, decision 6, with its device key, and seals statement and message as decision 1 of that request says. `edge-keyd` opens the head and gives `edge-out` the key of that message. `edge-out` reads the body in chunks, checks it whole before it says `Accepted` and again before each attempt, and writes nothing that it opened to the disk."

**B6.12:** the labels `inkfoldmail/v1/sig/submission` and `inkfoldmail/v1/sig/submission-key`.

## Invariants

| | |
|---|---|
| INV-1 | The parcel stays ciphertext. Open point: swap (decision 10) |
| INV-2 | Decision 3, **a question to the CEO** |
| INV-5 | Each reader takes a budget, and no length reserves memory before it is checked |
| INV-7 | No address, id of a message or key in a log |
| INV-10 | The vault still sends only what a client sealed. The device's signature lets the edge see that |
| INV-11 | Decision 8, **a question to the CEO** |

The others are not touched (*judgment*).

## Tests the cards must carry

1. The example, byte for byte, both ways. The head opened by our `open` with `skRm`. Until then the example has been opened by nobody but its author.
2. Each byte of the first 69 changed, one at a time: refused by the daemon with 3 or 4. A head of one message before the body of another: 16.
3. The body: a chunk missing, twice, two changed places, cut at each border and one byte beside it, a byte too many, the last tag gone. *P* of 1 byte; a length prefix past the end and of 2⁶⁴−1; one byte of the padding not zero.
4. Each limit of the statement at its edge and one above: 0, 1, 100 and 101 recipients; 254 and 255 bytes; a doubled recipient; a byte left over. The largest statement.
5. Each line of decision 7 alone gives its code, and each pair of neighbours gives the earlier row. After each refusal there is no parcel and no journal.
6. A device that is unknown, then a pair that has it: `NotYet`, then `Accepted`. A blocked device: 17. A device blocked between `Accepted` and the next attempt: undelivered, and no byte reached the server.
7. The message signed under another account's device; with another `From`; with two `From` fields; with a `Bcc` field; with a `Sender` that differs.
8. A signature made for one object of the registry never holds for another: device list, KeyBundle, statement, key record.
9. A daemon that dies in the middle of `0x14`: `Later`, never `Refused`. A key destroyed between `Send` and the last piece: `KeyExpired`.
10. *Clear text on the disk:* a message with a known mark is accepted, tried and put off; no file under the spool, no log and no audit entry has the mark, the sender or a recipient. By hand: write *P* to `tmp`, and the test fails.
11. *A parcel changed on the disk* after `Accepted`, in the first and in the last chunk: no byte reaches the server.
12. *Memory:* a 50 MB message, and the peak of `edge-out` on Linux, printed. A limit is set from it, not before.
13. The pair: a list with another hash, a lower version, a dropped device, a list without its KeyBundle, a crash at each step of the write. The vault sends no list outside a live session.
14. Frames: each `len` at its limits and one beside; `0x14` and `0x16` unknown on every other connection; the merged tests pass unchanged, except that the one that uses `0x8c` as an unknown number takes another.
15. Fuzz targets for *P* with its statement, for the head and for the pair. Property tests: what the writer makes, the reader takes.

## Cards (outlines, not released)

| Card | Part | Waits for |
|---|---|---|
| T24e1 | `inkfold-signed`: two labels, the statement, the key record, with their readers | this request |
| T24e2 | `inkfold-pgp`: the writer that gives up its key once, the reader from a key | T06b |
| T24e3 | The head: sealing (for clients) and opening in `inkfold-crypto`; `0x14`, `0x94`, `0x16`, `0x96` and `0x8c` in `inkfold-evp` | T24e1 |
| T13c2 | `edge-keyd`: one submission key from standard input, the record, both questions. A line in `xtask/layers.txt` for `inkfold-crypto` | T24e3, T13c1 |
| T13c3 | `edge-keyd`: a new key each week, four kept, destroying | T13c2, the key file of T13d |
| T24e4 | `edge-spool`: the pair and its folder; the record to the vault | T24e3, the card of part b that stores bundles |
| T24e5 | `vault-core`: sends the list before the KeyBundle | T24e3, the card of part b that sends it |
| T24e6 | `edge-out`: split `Question::read`, the client's source of pieces | nothing |
| T24e7 | `edge-out`: the reader, the checks, the port, the first pass. Lines in `xtask/layers.txt` for `inkfold-pgp`, `inkfold-signed`, `inkfold-keybundle`, `inkfold-config` | T24c, T24e1 to T24e6, T13c2; the CEO's answers or the CTO's working readings |

The second pass is T24f's. The port's real answer comes with SCR-003 part b. T28 and T45 gain the folder.

## Effects elsewhere (nothing is edited here)

| Text | Change |
|---|---|
| SCR-005 | Line 2a; `NotYet` also for an unknown device; "What this needs", points 1 and 2, are answered but for the right to an address |
| SCR-051, 057 | Two pairs of frames; code 4 on `0x14` |
| SCR-084 | `0x16` and `0x96` on `keyd-spool`, and the budget of 1,424 for an answer |
| SCR-074, part 2 | One more key with its date on standard input |
| SCR-059, 075; T28, T45 | The folder `devices` in two views and in the deployment |
| SCR-097 | Sealing is randomised |
| SCR-098, O-2b | The need for `SMTPUTF8` comes from the statement; the client's message comes in pieces |
| SCR-107, card T06b | A second use of R1, with two functions |
| SCR-004 part b | A list goes before each KeyBundle; its own folder stays |
| ADR-006, ADR-018 | No `key_id` in the record; one more signed field |
| `spec/crypto.md`, O-23 | Answered |

## Open, for the CTO

| # | Question | Recommended |
|---|---|---|
| Q1 | May cards be built on decisions 3 and 8 before the CEO answers, with test keys? | Yes, as with SCR-107 |
| Q2 | Padding to the buckets | Yes |
| Q3 | Field 9, `needs_smtputf8`, from the client | Yes |
| Q4 | An unknown device waits instead of being refused | Yes |
| Q5 | A blocked device's accepted mail stops | Yes |
| Q6 | `edge-out` locks its memory | Yes |
| Q7 | The Directory's row as the right to send, for tests only | Yes, by SCR-003 part b |
| Q8 | The mark of a member's own submission (SCR-004, O7) | **Later.** It can be written only by a program that ran these checks and seals the local copy. That is T24d, which has no accepted seal for `edge-out` yet |
| Q9 | Where R1 lives for `edge-out`: `inkfold-pgp`, or a small crate of its own | `inkfold-pgp` first, and look at the binary in T24e7 (*judgment*, low) |

## For the CEO

**Two questions. Both are open; nothing here says that he agreed.**

1. INV-2:

> "When a member sends a message, the edge must open it to pass it on. Our rule INV-2 says the edge's own keys live only in the key program. The long-lived key stays there. May the key program hand the sending program a key that opens that one message only, kept in memory and wiped after each try? Recommended: yes. Otherwise the program that guards all keys would have to read every outgoing message itself."

2. INV-11:

> "While a member is signed in, may the home server send that member's signed list of devices to the edge? The list has device numbers, public keys and dates, and no names. The edge needs it to refuse mail from a device that the member blocked. Recommended: yes. Without it the edge cannot tell who really sent a message."

**To tell him:**

1. A device that a member blocks cannot send from that moment. The exception: if somebody has taken over the home server **and** holds that device, they could send as the member until the edge hears of the block, 90 days at most. The operator can stop it at once.
2. If a member blocks a device, messages from it that are still being tried are stopped, and the member gets a notice.
3. Messages are padded so that their size says little. A large attachment can take up to about four times as long on a home line.
4. No cryptographer has reviewed this. That stays owed before real mail.

## Not checked

- Nothing was built or run but the script. That our `open` opens the example's head, and that `inkfold-pgp` can offer the reader, the first cards show.
- The shared secret and the encapsulation of the example come from the pinned vector. The script did not compute them.
- R1 was read against the text of RFC 9580, 5.13.2, that pull request 257 pins: key derivation, associated data, nonce and last tag agree. The RFC's own sample was not run.
- No figure of memory was measured. How long two passes over 64 MiB take on a small VPS is not known.
- No proof is given that the two layers together are safe. It is the usual form of hybrid encryption (*judgment*).
- SCR-004 part b and SCR-107 were read at the heads of their pull requests, and both can still change.
- Whether a member's app can sign and seal 50 MB in a browser without holding all of it.
- That no text outside this repository uses `0x16`, `0x96` or `0x8c`.

## Row for `docs/company/decisions.md`, if accepted

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| | SCR-108 accepted, for building with disposable test keys only. **The readings of INV-2 and INV-11 are open with the CEO.** A submission is a small head, sealed to the weekly key and opened by `edge-keyd`, and a body in chunks that `edge-out` reads in parts. The device signs what it asks for. The signed device list goes to the edge before each KeyBundle. | CTO, under the CEO's delegation | 50 MB must open within B1.3, and without the checks any member can send as another (AF-05). | HPKE over the whole message; the list inside each submission. | |
