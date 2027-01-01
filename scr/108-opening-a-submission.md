# SCR-108: Opening a submission (SCR-004, part d)

- Status: **accepted by the CTO under the CEO's delegation on 2027-01-01 for T24e1 only**, after the CTO read the whole at `2687b9c7` and Astra independently approved the protected whole-text review. Acceptance covers the statement format, label, writer, strict reader and the submission-only bounded structural lookup exception to SCR-007 Change 2. All other SCR-108 proposals remain held. **Disposable test keys only. Not reviewed by a cryptographer.** This decision changes no invariant wording.
- **Before any future opening:** `edge-out` must lock its whole memory and refuse startup if that is unavailable. The memory limit must come from the measured Linux full-size path, with supervised failure evidence. This is a condition on future opening work. T24e1 grants only the statement library.
- Date: 2026-12-30
- Author: drafter for the CTO (Opus 5.6)
- **This is part d of SCR-004, kept in a file of its own**, because parts a and b were being changed in other pull requests when it was written. It answers rows 19 and 20 of the appendix of SCR-004, O-23, and "What this needs from other requests", points 1 and 2, of SCR-005
- Spec sections changed, if accepted: B2.3 (two rows), B2.4, B3.4 and SCR-051 Part 3 (two pairs of frames), B3.1 (`edge-out`, `edge-spool`), B5.3 (one EVP frame), B5.4 (the submission), B6.2 (one statement label), B10.1 (locked memory). The text is under "Text the spec gains"
- Protected parts touched: **INV-2** and **INV-11** (the readings with scoped answers recorded under [For the CEO](#for-the-ceo)), and in B0.9 the outbound path of B5.4. The outbound TLS table is not touched
- Accepted requests touched: SCR-005, 007 (Change 2, proposed scoped lookup exception), 051, 057, 058, 059, 074, 075, 084 and 098, and SCR-004 part b ("Effects elsewhere"). SCR-005 carries a cross-reference to the proposal. Its accepted wording stands
- Human review needed: the sealed form is a new use of two named ciphers, so it joins the review of B6.9, owed before real mail
- Sources, accepted: SCR-004 parts a and b, SCR-005, 007, 036, 049, 051, 057, 058, 059, 061, 069, 071, 074, 075, 082, 084, 089, 097, 098; `spec/SPEC.md`
- Sources: SCR-107 (accepted for test installs only), its R1. Sources not accepted: card T06b (on `main`, not built); RFC 9580 as pinned in pull request 257 (merged); ADR-006 and ADR-018 (proposed); `spec/crypto.md` (a draft)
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
- **The zero bytes bring the sealed length to exactly the smallest of the eight buckets of B5.2 (4 KiB to 64 MiB) that fits.** The edge refuses a size that is no bucket, before the body (decision 7, line 2b). It does not check that a smaller one would have done. The largest case is 67,108,864, below the 75,497,472 that SCR-005 allows.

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

**The cipher: yes. The code of card T06b: not without two additions** (*read*, `plan/tasks/T06.md`).

| R1 says of staging | A submission | So |
|---|---|---|
| The key and salt never leave the process | The client seals the key to the edge | A writer that gives its key and salt once, to the function that seals the head, and to nothing else |
| The lengths come only from the session's own memory | The length comes from the parcel's size | A reader made from a key, a salt and a sealed length. The length is checked against the shape (at least 1 byte, 16 for each chunk) before a read, and the last tag proves it |
| Only its own writer makes what its reader reads | Another machine wrote it | The reader treats every byte as hostile. It gives back a chunk only after that chunk's tag |

A chunk that is good says nothing about those behind it. **So nothing leaves the edge before a first pass has seen the last tag** (decision 7).

*Not taken:* a second cipher for this one use (more to review), and a public constructor from a key for staging too (staging must stay unable to do it).

### 3. Who opens it, and the reading of INV-2

INV-2: "The edge holds no user private key. Its own keys (TLS, DKIM, edge-seal, weekly submission) live only in `edge-keyd`".

| Part | Rests on | Needs the CEO? |
|---|---|---|
| The weekly private key is made, kept, used and destroyed in `edge-keyd`; no frame gives it out | The letter of INV-2 | No |
| `edge-out`, which faces the network, gets **the 32-byte key of one message**, for one attempt | The letter of B5.4: `edge-out` asks `edge-keyd` "to decapsulate" and "decrypts in RAM on each attempt". A decapsulation gives a secret of one message | No, for the act |
| That key is no "user private key" and none of the edge's "own keys" | **A reading, the CTO's to make and to record. It is not the CEO's words.** The key belongs to nobody's key pair, a client made it for one message, and it opens nothing else | **Delegated by the CEO to Astra, who ruled yes as CTO** ([question 1](#for-the-ceo), 2027-01-01) |
| Words added below INV-2 | nothing | They would. **So this request adds none** |

- The key is in **locked** memory only (decision 10), in a `Zeroizing`, and is wiped with the attempt. Whoever controls `edge-out` reads the message with or without it.
- *The difference from SCR-107:* there a program that faces the network makes a key of its own outside `edge-keyd`. Here a client made the key, and `edge-keyd` opened it.

**When proposed on 2026-12-30, this reading awaited the CEO and needed a CTO working ruling for any earlier work with test keys.** The [2027-01-01 decision](#for-the-ceo) covers one message key in memory, wiped after each attempt, with the long-lived key kept in the key service. SCR-108 still awaits acceptance.

| Option | Judged |
|---|---|
| **`edge-keyd` gives the message key (recommended)** | One small question for each attempt |
| `edge-keyd` opens the body too and streams it | No reading is needed. The daemon that holds every key then handles up to 64 MiB for each attempt and reads all mail that leaves |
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
- **`0x16` is needed because the second line of SCR-005's order asks for the key's end before the body comes,** and no head exists then. `edge-out` may remember an answer until that key's end. `edge-spool` asks with zero bytes for the newest record, on `keyd-spool`, after each `Welcome` and once an hour (*judgment*), and sends a changed record to the vault as `SubmissionKey` (B5.3). It also sends the current record after every forwarded `OutStore`, including when the same bytes were already sent on that link (SCR-005, section 8). `0x14` is unknown on every other connection, `keyd-spool` included.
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

[SCR-149](149-the-signed-record-of-a-submission-key.md) owns the signed record, its label and the reading rules. T25f owns the reader.

- *Life, from ADR-006 (proposed):* a new key every 7 days; each is destroyed 1,814,400 seconds (21 days) after `not_before`, which is `key_ends`; at most four are kept. The key is made by `inkfold-crypto` in `edge-keyd`.
- *The client* seals only to the newest record, and only if the signature holds under the pinned seal key, `install_id` is its own, and its clock lies between `not_before` − 300 s and `not_after` (300 is *judgment*). **How a client learns the seal key is O-24, which is open. It blocks a real client, not the edge.**
- *The vault* uses the T25f reader and SCR-149 verification order, including the configured seal key, epoch and install checks. It acts on the record only after verification.
- *Test installs:* one key comes on standard input with the others (SCR-074, part 2): the 32-byte private key and `not_before` as 8 bytes. Ed25519 gives the same signature again, so the record has the same bytes after a restart. Whoever starts the daemon gives a new key before the 8 days end. Keys that turn over by themselves need the key file (T13d).

### 6. What the device signs

Label `inkfoldmail/v1/sig/submission`, the form of SCR-007, then 64 bytes of Ed25519 by the device's key in the device list:

| # | Field | Form |
|---|---|---|
| 1 | `account_uuid` | 16 |
| 2 | `device_id` | 16 |
| 3 | `submission_id` | 16, made by the client (SCR-061) |
| 4 | `key_id` | 32 |
| 5 | `hold_until` | u64, big-endian, absolute Unix seconds. Zero means no hold |
| 6 | `envelope_from` | text, 1 to 254 bytes for a valid statement. Decision 7 specifies the diagnostic for a structurally readable empty field |
| 7 | `recipients` | list of 1 to 100 UTF-8 SMTP envelope address strings, each 1 to 254 bytes and encoded as `LP(text)`. Blind copies are included |
| 8 | `message_hash` | SHA-256 of the message |
| 9 | `needs_smtputf8` | One byte: `0x00` is false and `0x01` is true |
| 10 | `install_id` | 16 |

Fields 1 to 8 and 10 are ADR-018's, point 1. Preserve each recipient's original position, starting at zero, for the SCR-097 journal slots. Reject a zero or 255-byte item, an empty or over-limit list, and any duplicate. For this statement, duplicate means exact equality of the UTF-8 bytes. Do not normalize, reorder or deduplicate the signed list. Row 21 still checks that each address is a valid submission path.

The reader's maximum is **26,700 signed bytes**, plus the **64-byte signature** for **26,764 bytes total**. The sum is 29 label bytes, ten 8-byte outer prefixes, 391 bytes of other field payloads and 100 × (8 + 254) bytes for recipients. The field budget is **110** at most: 10 outer fields (including the list) and 100 inner items. The label and trailing signature count only towards the applicable byte limits. The whole statement fits in the first chunk.

SCR-061 limits a submission's API hold to 604,800 seconds after the vault's clock when created. The edge uses the verified signed absolute time for SCR-005 section 4, row 8. Zero or a time at or before the edge's current time adds no wait. A future time yields `NotYet` for the remaining seconds, subject to SCR-005's existing vault retry bounds. The edge does not apply a second seven-day admission limit. The unknown-device wait is a separate one-hour retry before verification. It derives no delay from the unverified hold field.

**Verification boundary.** SCR-007 Change 2 requires verification of the original received signed bytes before reading semantic fields. This proposal requires an explicit, submission-statement-only exception to SCR-007 Change 2 for routing verification through a bounded untrusted structural scan: split off the fixed signature, require the statement label and reject the known longer record label before lookup, check length framing within the byte and field budgets, and locate the fixed-width device ID. Use that ID only as a lookup hint in the caller-supplied, already validated device view for the outer frame account, bounded to 16 current entries and 256 revoked IDs (SCR-069). No storage, live-list or lookup-service access is granted. The scan must not use the statement's account to select another pair, decode addresses, decide a hold, expose fields to callers or produce an acceptance. Compare every length as u64 against its available slice and budget before conversion or allocation. An unknown hint can trigger the fixed retry in decision 7. For a known device, verify strictly under its key and only then read and release typed fields from the same bytes. No semantic decision from the statement or positive acceptance may use unverified fields.

**Field 9 is new.** The CTO confirms these values for this statement alone after independent Astra review of the exact rule. After successful signature verification, reject a field of any other length or with any other byte value. The shared fields API gains no boolean form. SCR-098 (O-2b) wants `edge-out`'s reader to say whether a message needs `SMTPUTF8`, and that takes the headers at every level of its MIME structure.

The signed client flag and outer header bytes cannot establish the inner-header requirement. SCR-098 O-2b remains in force until an explicit reviewed amendment replaces it. The bounded inner-header check is owed before release.

### 7. The checks, their order and the answers

**Before the body** (SCR-005, section 4, lines 1 to 5) keep known journal outcomes first. A missing or ended key is distinct from temporary lookup failure, which defers the submission. After line 2 and before daily admission, add:

> 2a. The edge holds no pin for the account, or no valid pair of KeyBundle and device list for it (decision 8): `Later` 600.
> 2b. `size` is none of the eight buckets: `Refused` 16.

**With the whole body on the disk,** still sealed, in `tmp`, one pass over it. **First of all, `edge-out` compares the `key_id` in the head with that of the frame. If they differ, the answer is 23 and nothing else is judged,** since the daemon is not even asked. **Otherwise use this refusal order within the checks that can run.** Row 16 covers the bounded scan and independently checkable form before device lookup. Semantic checks of signed fields, including any remaining row 16 encoding checks, can run only after verification.

| Code | Check | ADR-018, point 3 |
|---|---|---|
| 16 | The head opens; every tag and the last one hold; *P* has the form of decision 1; the statement has the form of decision 6; the message has 1 to 52,428,800 bytes. **And it can be sent at all:** it ends in CRLF, has no bare CR or LF, and gives no `Unfit` in `dkim.rs` or `client.rs`, except for the sender, header and recipient checks assigned to rows 19 to 21 | |
| 17 | The device lookup hint selects a current entry in the validated pair for the frame account, and the original bytes verify under its key by the strict check of SCR-049. Kinds 1, 2 and 3 may sign (SCR-082) | 1 |
| 18 | `account_uuid` is the account of the frame | 2 |
| 19 | The normalized `envelope_from` names an active Directory row for this account. Empty sender, `mailer-daemon`, quoted local parts and malformed paths are refused (SCR-003 part b, B2 and B6) | 3 |
| 20 | Exactly one `From` field with one address equal to the normalized envelope sender. Any `Sender` or `Resent-*` field is refused. A display name that cannot be decoded or contains a decoded `@` is refused. `Reply-To` is unrestricted (SCR-003 part b, B3) | 4 |
| 21 | The recipients are valid paths; no `Bcc` field in the outer header | 5 |
| 22 | The hash is that of the message | 6, first half |
| 23 | `submission_id` and `key_id` in the statement are those of the frame, and `install_id` is this install's | 6, second half; X-56 |

- This table supplies the proposed cross-reference for SCR-005. Keep the early head/frame key-id mismatch and the statement submission/key/install mismatches at 23, the device check at 17 and the account mismatch at 18. The journal check stays first and the signed hold stays `NotYet`.
- *Not checked here:* that the account is not suspended (ADR-018, check 1). The vault holds back a suspended account's queue (SCR-005); the edge's own check needs the frames for a suspension, which SCR-005 leaves to SCR-004 and part b does not have.
- **Sender structure and validation stay distinct.** Row 16 covers malformed statement encoding, including a truncated, non-text or over-limit sender field. A framed zero-length sender does not stop the untrusted scan. After successful verification and the account check in row 18, refuse at 19 for the empty sender. A readable nonempty string with invalid address syntax also reaches row 19. Generic `Unfit` must not preempt rows 19 to 21 for faults assigned to them. This is a proposed refusal classification. Valid signed statements retain the 1–254-byte sender rule.
- **The second half of row 16 is why no accepted message can fail for its form later.** Without it the edge says `Accepted` to mail that it can never send.
- **An unknown device is not refused at once.** If `device_id` is in neither `devices` nor `revoked`, the edge may be the one that is behind: a new device was approved while the link was down. The answer is then `NotYet` 3,600 (*judgment*), which holds this message alone. **It stands where row 17 stands: the structural scan and other independent form checks come before it. No signed-field semantics are judged without verification.** *What the member sees:* the message stays `sending`, with no word why, until the pair arrives or the key ends, which can be 21 days. Opening an app brings the pair. *Cost:* the body crosses the home line again each hour. SCR-005's meaning of `NotYet` gains "or the edge does not know the device yet". A device in `revoked`, or a wrong signature: 17.
- **Checks 19 and 20 follow SCR-003 part b for disposable installs.** B6 checks Directory availability before `Send`, after SCR-005 line 3, and again with the opened message. A primary invite gives permission but cannot activate a pending domain. Without a usable Directory, a new submission waits. Missing DKIM configuration for an authorized sender is `Later` for 3,600 seconds with one fixed operator alert.
- Submission paths refuse unquoted whitespace without changing the lower SMTP transport. Before implementation, specify the remaining submission path grammar and the display-name decoder's charset support, byte budget and refusal mapping.
- The recipients come from the statement alone. `To` and `Cc` are not compared, so a list and a blind copy work.

**What the member is told.** For 16 to 31 the same: `refused`, which says that nobody got the message and that it is safe to send again (SCR-061, SCR-005). The audit log of the edge has the account and the code, and no address. Entries are limited for each account and hour, and more are counted in one (ADR-018). *Option:* tell the member's app the code. It helps only a member whose app has a fault, and it opens SCR-061's closed list. Not recommended.

**At each attempt all of this runs again.** The parcel lay on a disk for up to 5 days, and the checksum of its journal finds damage and not a forger (SCR-097).

1. *First pass:* `0x14`, all chunks, the last tag, the hash, the checks, and the DKIM body hash. Nothing leaves.
2. `edge-out` asks for the DKIM signatures (SCR-057).
3. *Second pass:* chunk by chunk to the server, for each host again. **Before the final dot it has checked every chunk's tag, the last tag, and that the length is that of the first pass.** A parcel cut at a chunk's border has no chunk that fails, and only the last tag shows it. If anything is wrong, the connection closes with no final dot (SCR-098, decision 9).

| At an attempt | Then |
|---|---|
| The usable pair confirms device revocation, or a usable Directory withdraws sending authority | Stop all recipients without a final outcome. Record the failures and use the account-only bounce rules below |
| The pair or key service is unavailable | Defer the attempt. Loss of a key after `Send` and before acceptance follows the `KeyExpired` case in test 9 |
| Directory is unavailable for previously accepted mail | Continue only if the other required checks hold, as in SCR-005 section 5 and SCR-003 part b B6 |
| Anything else fails. It held at `Accepted`, so the parcel has changed on the disk | `Lost` (SCR-005, code 8), and the operator is told |

Follow SCR-003 part b S10(a), SCR-005 and SCR-097 for the end of the journal. A bounce goes to the submitting account alone.
`Undelivered` follows a stored bounce. If the bounce cannot be stored before the submission key ends, finish as `Lost`.
For `NotYet`, the acceptance port uses an absolute time and converts it to seconds remaining. A 3,600-second wait on the wire
must remain 3,600 seconds. `Later` also needs a variable delay in the acceptance port.

### 8. How the device list reaches the edge, and how old it may be

**One EVP frame, vault to edge: `0x8c` `DeviceList { signed }`,** 247 to 7,846 bytes in a byte string (SCR-069). `len` is 7,849 at most. No text gives the number a meaning. One test of `inkfold-evp` uses it as an unknown number (`tests/incoming.rs:103`), and `plan/status/T15h.md:31` offers it to tests for that; the card gives them another one.

- *When:* directly before each `KeyBundle`, at the two occasions of SCR-004 part b, K2, and at no other: inside or beside a live session of that member, through `MessageStore::account(auth)`, and only that member's own list.
- **INV-11.** The 2026-12-30 proposal asked the CEO separately about the device list because the accepted part b reading covered the KeyBundle alone. On 2027-01-01 the CEO approved sending the member’s signed device list from vault to edge only while that member is signed in. The list contains device numbers, kinds, public keys and dates, with no names ([question 2](#for-the-ceo)). SCR-004 part b K2 already covers the KeyBundle under its two exact live-session conditions. Its test-enrolment question K-O2 is separate. A logged-out sender round reads no list. T17e1 supplies the link interface only. T17e2 still owes the checked caller lifetime, hook and link ordering evidence.
- *On the vault's side the two frames are one unit:* one place in part b's waiting place, both read together, one question to `still_allowed` before the first byte, and no frame between them on the link. If the question is answered with no, neither goes. At most 250 × 7,846 = 1,961,500 bytes more wait there.
- **A `DeviceList` names no account, and nothing is taken from it before it is checked.** `edge-spool` keeps it in **one place for each link, at most 7,846 bytes. It belongs to the very next frame.** Any frame but a `KeyBundle` drops it, and so do another `DeviceList` and the end of the link. A `KeyBundle` takes it along into part b's waiting place for that account (again at most 1,961,500 bytes in all). A bundle that is not kept there takes its list with it; the same bytes again bring the newer list.
- **The account comes from the KeyBundle, after its signature held** under the pin that part b, K3, chose. The list is then that account's list if all of this holds: its own signature under the same pin, this `install_id`, and SHA-256 of its signed part = the bundle's `device_list_hash`. (Q10)
- *A `KeyBundle` with no list before it:* `keys` as in part b, and `devices` is not touched.
- *Where:* `/var/lib/inkfoldmail/devices`, owner `edge-spool`, group `edge-out`, mode 0710. One file for each account, named like part b's; content `LP(KeyBundle) ‖ LP(DeviceList)`, at most 24,246 bytes. It is written as part b writes: `new`, sync, rename, sync of the folder. **One file, so the two can never disagree,** and part b's folder and its group stay as they are.

**When the pair is written: one step behind the eight of part b, K4, in the same unit for the account** (Q11).

> 9. Step 8 has written the bundle, **or step 7 found an equal version with the same bytes**. A list came with the bundle and passed the checks above. If the pair file does not hold exactly these two, it is written.

- So `keys` comes first and `devices` second. After a stop between the two, the member's next request on the new link brings the same bundle, step 7 writes nothing to `keys`, and step 9 writes the pair. The same repairs an edge that held `keys` before this was built, and a pair file that is lost. Until then line 2a answers, or the older pair counts.
- *Not written, with an alert, and the older pair stays:* if the pair file is whole and its bundle has a higher version than this one (then `keys` was lost), or if the list may not follow the one in it (SCR-069, decision 3).
- **A damaged pair file counts as missing, with an alert,** unlike a damaged file in `keys`. The mark of the highest version is in `keys`, and an older bundle does not pass there, so nothing old comes in this way. *Cost:* the old list is gone, so a list that silently drops an id is not noticed that once. It would need the member's account key.
- *A pin that is taken out:* at its start `edge-spool` deletes that account's file here too, and a left-over `new`, as in part b, K5.
- **A `Submit` does not overtake a pair:** `edge-spool` holds it (at most 73 bytes, one at a time) while a bundle of that account waits or is being written.
- *What `edge-out` does:* it reads the file for each submission and each attempt. It checks both signatures under the pin in its own signed configuration, the hash, `install_id`, the account, the versions against the highest since its start, and the dates. It trusts nothing that `edge-spool` says.

**How old:** as old as the KeyBundle that covers it, so at most 90 days (part b, K7), and in fact until the next `Key/set` or the member's next request on a new link.

**What a stolen device can do, and for how long.** An app device (kind 1) holds the account key, the AIK: "Revoking it stops its calls and not that key" (SCR-071, "A reset after a theft"; part b, K8).

| The thief has | He can send as the member |
|---|---|
| Any device, and the home server is honest | Until the member blocks it. From then on it hands in nothing (SCR-061, `Device/revoke`). **What it handed in before can still go out until the edge has the new list,** which a member's app must sign and send. The account key alone is no use to him here: the edge takes a list only from the home server |
| **An app device, and he has also taken over the home server** | **Without an end.** He signs a new list and a new KeyBundle with a higher version whenever he likes. Blocking the device does nothing, and neither do the 90 days |
| A browser (kind 2 or 3) or a device key alone, which hold no account key, and the home server | Until the old KeyBundle ends, at most 90 days: the server holds back the new list |
| The home server alone | Nothing that no device signed. But see "The same message twice" |

- **The only stop for the second row is at the edge:** the operator takes the account's pin out. That is a new signed configuration and a restart of `edge-spool`, `edge-smtpd` and `edge-out`, which reads its pins at its start only. It ends the member's incoming mail as well (`451`). The way on is a new account with a new pin; the reset that would keep the account is not designed (O-12).
- **The same message twice.** After `OutDone` the journal goes, and the edge no longer knows the id. A home server that was taken over can then hand in the same sealed bytes again, as long as their key lives, up to 21 days. All checks hold, and the recipients get a signed message again. SCR-005 does not have this case: its vault is honest. (Q12)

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
- `edge-out` makes no core and is not dumpable (SCR-058). **A condition of this request: it locks its whole memory at its start, by steps 1 to 4 of SCR-058, and does not start if the system refuses.** SCR-058 leaves this open for `edge-out` (step 3 is not asked of it today). INV-1 names swap in its own words, and the key of a message must be in no file either. It needs the call at the start, a figure for `RLIMIT_MEMLOCK` from the measurement of test 12, and a line in the unit and the container's settings. Decision 9 keeps the figure small.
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

**B1.2:** nothing. No invariant gains or loses a word.

**B2.3,** row "Outbound MIME": "in clear only in the client and, chunk by chunk, in the memory of `edge-out` during a check or an attempt". New row: "Signed device list: at the edge in `/var/lib/inkfoldmail/devices`; account id, device ids, public keys, dates; no name".

**B2.4,** the sentences of SCR-084 (change 1) become: "`edge-spool` may only request TLS 1.3 client signatures for the link to the vault, with a key that serves nothing else, and the signed public record of a submission key. No other process may request the first; `edge-out` may request the second too. Each has a limit of its own."

**B3.4,** the text of SCR-084 (change 3): "and 50 and 65 on the connection of `edge-spool` to `edge-keyd`" becomes "and 50 and 1,420 on …". "On this connection the daemon knows no other request" becomes "On this connection the daemon knows `SignLink` and `GetSubmissionKey` and no other request". "`edge-spool` makes one connection and one request for each attempt to open the link" gains "and one of each for `GetSubmissionKey`, after each `Welcome` and once an hour". The daemon's 1 second to write its answer stays: 1,424 bytes go into an empty socket in one call (*judgment*).

**SCR-051, Part 3:** the table of decision 4, and "`0x14` is answered on the connection of `edge-out` only; `0x16` on that one and on `edge-spool`'s. On `0x14`, code 4 means that the head does not open; a fault of the daemon closes the connection."

**B3.1:** `edge-spool`: "read-write `/var/lib/inkfoldmail/devices`". `edge-out`: "read `/var/lib/inkfoldmail/devices` and the signed configuration".

**B5.3:** "`DeviceList { signed: Vec<u8> }`, `0x8c`, vault to edge, directly before each `KeyBundle`. It belongs to the next frame; before any other frame it is dropped."

**B5.4,** instead of "The client seals `{mail_from, rcpt[], mime}` to the current submission key": "The client signs the statement of SCR-108, decision 6, with its device key, and seals statement and message as decision 1 of that request says. `edge-keyd` opens the head and gives `edge-out` the key of that message. `edge-out` reads the body in chunks, checks it whole before it says `Accepted` and again before each attempt, and writes nothing that it opened to the disk."

**B6.2 Labels:** add the statement label `inkfoldmail/v1/sig/submission` to the SCR-007 registry. SCR-149 already registers `inkfoldmail/v1/sig/submission-key`. Record this exact prefix pair in the registry check. The encoding remains SCR-007 Change 2. Add only the scoped verification-lookup exception in decision 6 to Change 2. The scoped T24e1 acceptance covers this label and exception only.

**B10.1,** the line of SCR-058: "`edge-keyd` and `edge-smtpd` lock their whole memory" becomes "`edge-keyd`, `edge-smtpd` and `edge-out` lock their whole memory".

## Invariants

| | |
|---|---|
| INV-1 | The parcel stays ciphertext, and `edge-out` locks its memory (decision 10, a condition) |
| INV-2 | Decision 3 records the scoped [2027-01-01 ruling](#for-the-ceo). The invariant keeps its wording |
| INV-5 | Each reader takes a budget, and no length reserves memory before it is checked. A list that waits: 7,846 bytes for a link, 1,961,500 for all accounts |
| INV-7 | No address, id of a message or key in a log |
| INV-10 | The vault still sends only what a client sealed. The device's signature lets the edge see that |
| INV-11 | Decision 8 records the scoped [2027-01-01 answer](#for-the-ceo) on the signed device list |

The others are not touched (*judgment*).

## Tests the cards must carry

1. The example, byte for byte, both ways. The head opened by our `open` with `skRm`. Until then the example has been opened by nobody but its author.
2. Each byte of the first 69 changed, one at a time: refused by the daemon with 3 or 4. A head of one message before the body of another: 16.
3. The body: a chunk missing, twice, two changed places, cut at each border and one byte beside it, a byte too many, the last tag gone. *P* of 1 byte; a length prefix past the end and of 2⁶⁴−1; one byte of the padding not zero.
4. Check 0, 1, 100 and 101 recipients and 0, 1, 254 and 255-byte items. Reject non-UTF-8, exact duplicate bytes and any trailing byte. Verify the original position of a deliberately unsorted list, including blind copies. Check the 26,700-byte signed part, 26,764-byte total, 110 fields and budgets one below each applicable maximum.
5. Each row of decision 7 alone gives its code. A structural row 16 fault stops before row 17 and takes precedence over a bad signature. With valid structural framing and a semantic row 16 fault, an invalid signature fails at row 17 and the semantic fault is never judged. With a valid signature, evaluate the semantic row 16 fault before rows 18 to 23. For the other eligible neighbouring checks, the earlier row wins. A head with another `key_id` than the frame gives 23, whatever else is wrong, and the daemon is not asked. A size that is no bucket: 16, and no piece is asked for. After each refusal there is no parcel and no journal.
6. A device that is unknown, then a pair that has it: `NotYet`, then `Accepted`; the same with a wrong account inside: still `NotYet`. A blocked device: 17. A device blocked between `Accepted` and the next attempt: no byte reaches the server and all pending recipients stop. Expect `Undelivered` after the account-only bounce is stored, or `Lost` at key end if it cannot be stored. The same holds when a usable Directory withdraws sending authority.
7. The message signed under another account's device; with another `From`; with two `From` fields; with a `Bcc` field; with a `Sender` even if it matches. With an otherwise valid signature and account, a framed empty sender and a readable malformed path each give 19. A truncated sender field gives 16.
8. Test both directions between the statement and the SCR-149 record, including a correctly signed other-label input adjusted to a valid total length so the wrong length alone cannot cause the refusal. The structural scan refuses the longer record label on the statement path before key lookup despite the shared prefix. Preserve the existing SCR-149 registry tests and add the exact pair to the prefix test. Cover device list and KeyBundle labels too. A bad signature releases no fields. An unknown device with any hold bytes returns only the fixed one-hour retry. A verified zero or elapsed hold adds no wait. A verified future hold uses the remaining time.
9. A daemon that dies in the middle of `0x14`: `Later`, never `Refused`. A key destroyed between `Send` and the last piece: `KeyExpired`.
10. *Clear text on the disk:* a message with a known mark is accepted, tried and put off; no file under the spool, no log and no audit entry has the mark, the sender or a recipient. By hand: write *P* to `tmp`, and the test fails.
11. *A parcel changed on the disk* after `Accepted`, in the first and in the last chunk: no byte reaches the server. Cut at a chunk's border between the two passes: no final dot.
12. *Memory:* a 50 MB message, and the peak of `edge-out` on Linux, printed. A limit is set from it, not before.
13. The pair: a list with another hash, a lower version, a dropped device, a list without its KeyBundle, a crash at each step of the write. The vault sends no list outside a live session, and neither frame if `still_allowed` says no.
    - `keys` holds the bundle and `devices` has no file, a damaged one or an older pair: the same bundle with its list writes the pair and leaves `keys` as it is. A stop between the two writes, then the same.
    - A list and then any other frame, a second list, or the end of the link: it is dropped. A list for account A before the bundle of B: nothing is written to `devices`.
    - A `Submit` directly behind a pair is judged by that pair. A pin that is taken out: the file is gone after the start.
    - A new list and a new KeyBundle, both signed by the account key of a blocked device, are taken. This test shows the limit of decision 8 and not a fault.
14. Frames: each `len` at its limits and one beside; `0x14` and `0x16` unknown on every other connection; the merged tests pass unchanged, except that the one that uses `0x8c` as an unknown number takes another.
15. Fuzz targets for *P* with its statement, for the head and for the pair. Property tests: what the writer makes, the reader takes.
16. *Locked memory:* the tests of SCR-058 for `edge-out`; with a limit that is too low it does not start.

## Cards (outlines, not released)

| Card | Part | Waits for |
|---|---|---|
| T24e1 | `inkfold-signed`: statement label, format, strict reader and writer | Released on 2027-01-01 for disposable test keys after scoped protected acceptance and the separate scoped Directory ruling. SCR-149 and T25f own the record and its reader |
| T24e2 | `inkfold-pgp`: the writer that gives up its key once, the reader from a key | T06b |
| T24e3 | The head: sealing (for clients) and opening in `inkfold-crypto`; `0x14`, `0x94`, `0x16`, `0x96` and `0x8c` in `inkfold-evp` | T24e1 |
| T13g | `edge-keyd`: submission service. Before release, specify per-operation limits, startup item order, restart continuity and replacement-store behavior. T13c2 already covers test seal-key input | separate release and review |
| Held rotation work | `edge-keyd`: weekly key rotation, retention and destruction | T13g, the key file of T13d, and separate approval |
| T24e4 | `edge-spool`: the list that waits, step 9, the folder `devices`; the record to the vault | T24e3, the card of part b that stores bundles |
| T24e5 | `vault-core`: sends the list before the KeyBundle | T24e3, the card of part b that sends it |
| T24e6 | `edge-out`: split `Question::read`, the client's source of pieces | nothing |
| T24e7 | `edge-out`: the reader, the checks, the port, the first pass, locked memory. Lines in `xtask/layers.txt` for `inkfold-pgp`, `inkfold-signed`, `inkfold-keybundle`, `inkfold-config` | T24c, T24e1 to T24e6, T13g; the scoped decisions of 2027-01-01 under [For the CEO](#for-the-ceo), and the ruling on CTO question Q6 |

The second pass is T24f2's. The port's real answer comes with SCR-003 part b. T28 and T45 gain the folder.

## Effects elsewhere (nothing is edited here)

| Text | Change |
|---|---|
| SCR-007 Change 2 | Proposed exception limited to the submission-statement structural scan for verification-key lookup. Semantic fields remain unavailable until verification |
| SCR-005 | Lines 2a and 2b; `NotYet` also for an unknown device; "What this needs", points 1 and 2, are answered but for the right to an address |
| SCR-051, 057 | Two pairs of frames; code 4 on `0x14` |
| SCR-058 | `edge-out` locks its memory too |
| SCR-084 | `0x16` and `0x96` on `keyd-spool`, the budget of 1,424 for an answer, and four sentences ("Text the spec gains") |
| SCR-074, part 2 | One more key with its date on standard input |
| SCR-059, 075; T28, T45 | The folder `devices` in two views and in the deployment |
| SCR-097 | Sealing is randomised |
| SCR-098, O-2b | The inner-header check stands. The SMTP piece-source interface needs separate approval with T24f2b |
| SCR-107, card T06b | A second use of R1, with two functions |
| SCR-004 part b | A list goes before each KeyBundle and waits with it; a step 9 behind the eight of K4. The eight and the folder `keys` stay |
| ADR-006 | The record has no `key_id`, and has `seal_epoch` and `install_id` |
| ADR-018 | One more signed field |
| `plan/status/T15h.md` | `0x8c` is no longer free for tests |
| `spec/crypto.md`, O-23 | Answered |

## For the CTO

The table records working choices for the delta check. Owner decisions on the readings in Q1 were recorded on [2027-01-01](#for-the-ceo). The choices below still require protected review and acceptance.

| # | Question | Recommended |
|---|---|---|
| Q1 | Scope of the owner decisions | The recorded answers cover only their stated scope. Implementation remains held |
| Q2 | Padding to the buckets | Retain the proposed buckets pending independent format approval |
| Q3 | Field 9, `needs_smtputf8`, from the client | Keep SCR-098 O-2b, including inner headers, pending a separate reviewed amendment |
| Q4 | An unknown device waits instead of being refused | One hour after form validation |
| Q5 | A blocked device's accepted mail stops | Yes |
| Q6 | `edge-out` locks its memory | Mandatory before any opening. Require SCR-058 start refusal, measured Linux peak at full size, limits and supervised failure evidence |
| Q7 | The Directory row as the right to send on disposable installs | Scoped ruling: only the submitting account's normalized active primary row. See SCR-003 part b |
| Q8 | The mark of a member's own submission (SCR-004, O7) | **Later.** It can be written only by a program that ran these checks and seals the local copy. That is T24d, which has no accepted seal for `edge-out` yet |
| Q9 | Where R1 lives for `edge-out` | Existing T06b module, subject to review of the permitted interface and binary footprint. Staging authority stays as approved |
| Q10 | From what does the edge know whose list it is? | (a), see below |
| Q11 | How does the pair come into being when the edge already holds the bundle? | (a), see below |
| Q12 | A home server that was taken over hands in a sent message again (decision 8) | For test installs: named and left. Before real mail: the edge keeps each id until its key ends. That changes SCR-005 and SCR-097, so it is a request of its own |

**Q10, the account of a list**

| Option | Judged |
|---|---|
| **(a) From the KeyBundle that follows it, after that bundle's signature held (recommended)** | No new field, and nothing is believed unchecked. The two frames must stay together |
| (b) A field `account` in the frame | It would be a hint and nothing more, like the one of part b, K3, and the bundle would still have to come |
| (c) One frame with the bundle and the list | Cannot come apart. It replaces `KeyBundle` (`0x85`), which is accepted and has cards |
| (d) Try each pin on the list | Up to 250 signature checks for each frame, and the bundle is still needed for the hash |

**Q11, the pair and an equal version**

| Option | Judged |
|---|---|
| **(a) A step 9 behind part b's eight (recommended)** | None of the eight changes. Part b's waiting place carries the list along; if that counts as a change to part b, this row is where it is asked |
| (b) Step 7 writes again when the version is equal | Changes an accepted step, and writes `keys` for nothing |
| (c) `edge-spool` makes the pair from the file in `keys` when a list comes | The list names no account, so it would search all files for the hash |

## For the CEO

**2027-01-01 owner decision note.** The CEO delegated question 1 to Astra, who ruled yes as CTO. The CEO answered yes to question 2 within its stated scope. The [decision log](../docs/company/decisions.md) records the scope of both decisions. Only the T24e1 scope in the status above is accepted. Review and acceptance of the remaining proposed design are still owed.

1. INV-2:

> "When a member sends a message, the edge must open it to pass it on. Our rule INV-2 says the edge's own keys live only in the key program. The long-lived key stays there. May the key program hand the sending program a key that opens that one message only, kept in memory and wiped after each try? Recommended: yes. Otherwise the program that guards all keys would have to read every outgoing message itself."

2. INV-11:

> "While a member is signed in, may the home server send that member's signed list of devices to the edge? The list has device numbers, kinds, public keys and dates, and no names. The edge needs it to refuse mail from a device that the member blocked. Recommended: yes. Without it the edge cannot tell who really sent a message."

**To tell him:**

1. **Blocking a stolen phone or computer does not always stop the thief.** A stolen app device holds the member's account key, and blocking does not take that key back.
   - If the home server is sound, a blocked device hands in nothing more. What it handed in before the block can still go out until one of the member's other devices has sent the edge the new list.
   - **If the thief has also taken over the home server, he can send mail as that member for as long as he likes.** Blocking the device does not stop it, and it does not run out by itself.
   - The only stop is on the VPS: the operator takes the member's key out of the signed settings and restarts the mail programs. The member then gets no mail either, and needs a new account.
   - With a stolen browser login instead of an app, and the home server, it runs out after 90 days at most.
2. If a member blocks a device, messages from it that are still being tried are stopped once the edge has the new list. The bounce goes to that member alone and follows the final-outcome rules in decision 7.
3. Messages are padded so that their size says little. A large attachment can take up to about four times as long on a home line.
4. Somebody who has taken over the home server can make the edge send a message again that the member did send, for up to 21 days.
5. The VPS then holds, for every member, the list of devices with their numbers, kinds and dates.
6. No cryptographer has reviewed this. That stays owed before real mail.

## Not checked

- Nothing was built or run but the script. That our `open` opens the example's head, and that `inkfold-pgp` can offer the reader, the first cards show.
- The shared secret and the encapsulation of the example come from the pinned vector. The script did not compute them.
- R1 was read against the text of RFC 9580, 5.13.2, that pull request 257 pins: key derivation, associated data, nonce and last tag agree. The RFC's own sample was not run.
- No figure of memory was measured. How long two passes over 64 MiB take on a small VPS is not known.
- No proof is given that the two layers together are safe. It is the usual form of hybrid encryption (*judgment*).
- SCR-107 is accepted for test installs only; not reviewed by a human cryptographer.
- Whether an honest vault holds back what a device handed in before it was blocked. Decision 8 assumes that it does not.
- When `edge-out` reads its configuration: assumed at its start, as part b has it for the other two.
- Whether a member's app can sign and seal 50 MB in a browser without holding all of it.
- That no text outside this repository uses `0x16`, `0x96` or `0x8c`.

## Draft decision-log row for possible future review of the remaining proposal

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| | If the remaining proposal is accepted in a later decision, record its exact approved scope. The original broad recommendation follows for reference. **The scoped decisions on INV-2 and INV-11 were recorded on 2027-01-01.** The invariants retain their wording. `edge-out` locks its memory. A submission is a small head, sealed to the weekly key and opened by `edge-keyd`, and a body in chunks that `edge-out` reads in parts. The device signs what it asks for. The signed device list goes to the edge before each KeyBundle while the member is signed in. | CTO, under the CEO's delegation | 50 MB must open within B1.3, and without the checks any member can send as another (AF-05). | HPKE over the whole message; the list inside each submission. | |
