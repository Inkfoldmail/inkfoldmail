# SCR-107: Staging a received message on the edge

- Status: **proposed**. Nothing may be built on it. **Not reviewed by a cryptographer.** `spec/SPEC.md`, the contract files and other requests are not edited here
- Date: 2026-12-30
- Author: drafter for the CTO (Opus 5.6)
- Spec sections changed, if accepted: B1.2 (a reading of INV-1 and of INV-2), B1.3 (the edge's memory), B2.3 (one row), B3.1 (`edge-spool`), B5.1 (replies to refused content), B5.2 (a step before step 1), B5.3 (one directory). The text is under "Proposed text"
- Protected parts touched: **INV-1 and INV-2** (a reading, no change of words) and, in B0.9, the sealing path of B5.2 (a step in front of it; the sealing format stays)
- Accepted requests touched: SCR-029 (new replies), SCR-051 Part 3 (three frames), SCR-059 (a second kind of connection on the same socket), SCR-075 and 102 (one system call for `edge-spool`). Their files are not edited
- Human review needed: the cipher is a new use of a named format, so it joins the review of B6.9, owed before real mail
- Sources, accepted: SCR-014, 029, 042, 044, 050, 051 (Part 3), 054, 056, 058, 059, 075, 102; `spec/SPEC.md`; the CEO's directive of 2026-12-28 (`docs/company/directives/2026-12-28-architecture-decision.md`, below "the directive")
- Sources, no authority: ADR-019 and ADR-008 (proposed); `spec/crypto.md`, O-26 and K-60 (a draft); SCR-004 part a (proposed; pull request 240 at `20664603`); SCR-003 part a (proposed; pull request 241 at `01d9034e`); card T12, OP-7, 8, 23 to 25 and 28
- Line numbers: `main` at `726cfa01`

*Read*: in the file named. *Worked out*: a sum or a step of logic. *Measured by others*: with its place. *Computed*: by a throwaway script in Python, which shares no code with ours. *Recalled*: from memory, no pinned text. *Judgment*: an opinion or a value that no text gives. Nothing of ours was run or measured for this request.

## Summary

The content guard needs a whole message in one slice (*read*, `docs/plan.md:380` to `:384`). Sealing needs the message a second time, once for each account, because everything in the envelope must be known before the body is written (*read*, SCR-056, `:15`, `:18`, `:50` to `:56`). INV-1 forbids readable mail on the edge's disk. No accepted text says where the message is in between.

**Proposed:**

1. While `DATA` runs, `edge-smtpd` encrypts the message piece by piece under a random key made for this message, and `edge-spool` writes only ciphertext, into a file that has no name any more. The key never leaves the locked memory of `edge-smtpd`.
2. After the end of the data, **one message at a time** comes back into memory, whole, for the guard. The others wait, with a deadline.
3. Sealing reads the staged file again for each account, in pieces.
4. If anything of ours fails, the sender gets `451` and keeps the message. If the content is refused, the sender gets a permanent `5xx`.

**The price, plainly:** while one large message is checked, the process goes above the memory that B1.3 allows (R6). No option avoids this while the guard takes one slice.

SCR-004, O11, leaves staging to "a request of its own" (*read*, pull request 240, marked there as the CTO's ruling and a working reading). The brief for this draft adds that the stop-gap is not used. That stop-gap was to "hold one message at a time in memory under one budget (T12, OP-7, option A)", in place of staging (*read*, the same request at `0a4744d1`, `:263`). **Rule 2 above is not that:** the message is staged, and it is whole in memory only for its check, not while a sender is still sending. It does share the cost above B1.3 (O2).

## What is settled

| Fact | Where (*read*) |
|---|---|
| "Stream into private encrypted staging. Bound memory, storage, work per message and per-account consumption." | the directive, `:27` |
| Plaintext message bytes never reach a filesystem or swap on the edge | INV-1, `spec/SPEC.md:194` |
| `edge-smtpd` may not create files; `edge-spool` owns `/var/spool/inkfoldmail` | B3.1, `spec/SPEC.md:307`, `:309`; SCR-075, 102 |
| "RSS ≤ 96 MB + 1.5 MB × sessions", and "the peak per message is about one message plus 1 MB" | B1.3, `spec/SPEC.md:214` |
| One check reserves 99 MB or more for a message from 500 KB up, 411 MB for an ordinary one of 50 MB, 633 MB at worst; 170 MB is the most *measured* on top of a message of 50 MB | `plan/tasks/T12.md:1129` to `:1135` |
| The whole memory of `edge-smtpd` is locked, never swapped, never dumped. Freed memory is not wiped | SCR-058, `:31`, `:69`, `:86` |
| A message is at most 52,428,800 bytes, for at most 100 recipients | B5.1, `spec/SPEC.md:392`, `:393`; SCR-029 |
| `452 4.3.1` is said at the end of the message only | SCR-029, `:85`, row 34 |

## Options

| | Option | Cost | |
|---|---|---|---|
| A | **Memory only**, one budget for all sessions | 25 sessions with 50 MB each are 1.3 GB (*worked out*). With a smaller budget, a few slow senders fill it and all other mail gets `452`. Against the directive's "encrypted staging" | no |
| **B** | **Staged file, encrypted under a key that lives only in session memory; one message at a time back into memory for the guard** | Above B1.3 for large messages; other messages wait; each message is written once and read 1 + *accounts* times; a new use of a cipher | **recommended**, medium confidence |
| B2 | As B, but a message of at most 65,536 bytes is never staged | Saves a file for most mail. Two paths to build and test, and two crash stories | later, once measured (O10) |
| C | A guard that reads pieces; nothing whole in memory | The MIME library takes a slice, so this is a MIME parser written by hand: T09 forbids it and B9 advises against it (`plan/tasks/T12.md`, OP-7) | no |
| D | The guard only up to a size | Refusing larger messages breaks "50 MB per message"; passing them unchecked breaks the limits of B5.1 | no |
| E | `edge-smtpd` writes the file itself, or through a handle that `edge-spool` passes to it | One copy less. The process that parses hostile input can then write to the disk, against B3.1 and SCR-075 | no |
| F | Seal for each account while the bytes arrive | No key of our own. The guard still needs the whole message; the envelope comes before the body (SCR-056); refused mail is sealed up to 100 times for nothing | no |

*What would change the recommendation:* a measurement that the guard needs far less, or a guard that reads pieces from a library.

## Rules

`DATA` below means the whole content of one message, with `BDAT` from its first chunk to the last. The replies of R8 come where SCR-029 has them, at the end of the message.

### R1. The cipher

*Not reviewed by a cryptographer.*

**It is the encryption of an OpenPGP SEIPDv2 packet with AES-256-OCB in chunks of 65,536 bytes: the format that B5.2, step 2, and B6.4 already name for message bodies** (`spec/SPEC.md:447`, `:940`). It is option (b) of O-26, "an existing chunked format for staging". The spec names RFC 9580 as mandatory (`spec/SPEC.md:1412`).

- For each message, `edge-smtpd` draws 32 random bytes as the session key and 32 random bytes as the salt, from the operating system's source. Both exist only in memory. They are never written, sent or logged, and never used for a second message.
- The plaintext is the received message, dot-unstuffed and otherwise unchanged: `M` as P9 of SCR-004 has it. **It is not wrapped in an OpenPGP literal packet.** Nobody but this process reads it.
- There is no recipient, so there is no PKESK. What goes to `edge-spool` is only the encrypted chunks, each with its tag, and the final tag. The packet header, the version and algorithm bytes and the salt are not sent: the reader has them.
- A message of *n* bytes becomes `n + 16 × ceil(n / 65,536) + 16` bytes (*worked out*): 52,441,616 for the largest message, and 16 for an empty one.
- **Reordering and cutting.** Each chunk's nonce holds the chunk's number, and the final tag covers the total length. So chunks that are swapped, repeated, left out or cut off are refused. **Reading ends well only when the final tag is verified and the length is the one that was written.**

**The exact bytes.** *Recalled* from RFC 9580, which is not among the pinned texts (O9); the source of the locked library, `pgp` 0.23.1, does the same (*read*).

| | |
|---|---|
| `info`, 5 bytes | `d2 02 09 02 0a`: packet type 18, version 2, AES-256, OCB, chunks of 2^(10+6) bytes |
| Key and IV | HKDF-SHA256 with the session key as input, the salt as salt and `info` as info gives 39 bytes: 32 of message key, 7 of IV |
| Chunk *i*, from 0 | AES-256-OCB, nonce = IV and *i* as 8 bytes big-endian, associated data = `info`, tag of 16 bytes behind the chunk |
| Final tag | the same over nothing, with *i* = the number of chunks, and associated data = `info` and the length of the plaintext as 8 bytes big-endian |

*Computed*, session key `00 01 … 1f`, salt `20 21 … 3f`:

| Message | Staged bytes |
|---|---|
| empty | `79c34e4fb6f9e042e2ca6ab30e86b362` |
| `a` | `c38ec52eb2cb74615065b8159c1a124f65af2ae218d0c1efe0ce8c854390512a76` |
| 65,537 times `a` | 65,585 bytes, SHA-256 `68c5beff9ee458f53db8211f0b5e2628a696043592c7623cd7fdf25e99d16bf3` |

SCR-004, O11, says that a cipher over pieces "needs a rule against reordering and cutting that the spec does not name". Of a bare AEAD that is right. This text's answer is that a format the spec names brings the rule with it. **Three things in the use are new:** a bare key with no recipient; a plaintext that is not an OpenPGP packet; and the header and salt kept out of the stored bytes. **If the CTO or the check finds that this is not the named construction any more, then none fits, and T12c4b stays blocked** (O1).

| Rejected | Why |
|---|---|
| XChaCha20-Poly1305 for each chunk (O-26, option (a)) | The spec names the cipher and no rule for chunks. We would have to invent one |
| One AEAD over the whole message | It cannot be verified before all of it is in memory, once for each account |
| No encryption, file without a name | Plaintext on a filesystem: INV-1 |

`inkfold-pgp` is the only crate that may touch OpenPGP. It has no function for this today: it needs a writer that takes pieces and a reader that gives pieces. Inside, it already opens a message with the library's stream reader under a session key and a salt (*read*, `crates/inkfold-pgp/src/message.rs:183`). For writing under a given session key the library has public functions too (*read*, its interface; not tried).

### R2. Who does what, and the frames

`edge-smtpd` opens **one staging connection for each message**, to the socket of SCR-059 that takes records. **It connects when its first chunk is ready to send, not at `DATA`:** a slow sender may need longer for 64 KiB than rule 7 allows a silent connection. The first frame decides the kind: `Stage` makes it a staging connection, `Record` a connection of SCR-051. Frames of the two kinds on one connection are an error, and `edge-spool` closes it. The later hand-over uses a connection of its own, as SCR-051 has it.

| Type | Frame | Fields | `len` | From |
|---|---|---|---|---|
| `0x25` | `Stage` | `bytes`: 1 to 65,536 | 3 to 65,540 | session |
| `0x26` | `ReadBack` | none | 1 | session |
| `0xa2` | `Staged` | `bytes`: 1 to 65,536 | 3 to 65,540 | `edge-spool` |
| `0xaf` | `Refused` | as in SCR-051: code 1, no room; code 3, failed | 2 | `edge-spool` |

1. The rules of SCR-051 on headers, encoding and the order of checks hold for these frames. The largest `len` of a session's reader is 65,540 on a staging connection and stays 2 on the other kind.
2. The session sends `Stage` any number of times, each with 65,536 bytes but the last. A `Stage` that would bring the file above 52,441,616 bytes is an error: `edge-spool` closes.
3. After the first `ReadBack` no `Stage` is allowed. `ReadBack` gives the whole file from its start, as `Staged` frames of 65,536 bytes and a rest. The session knows the length and counts. The next `ReadBack` comes only after the last byte of the one before. **At most 101 of them:** one for the guard and one for each of 100 accounts.
4. `Refused` may come at any time in place of the next frame, and `edge-spool` closes after it. The session looks for it while it sends.
5. **The file lives as long as the connection.** There is no frame that deletes: closing is deleting.
6. Between two whole frames there is no deadline in `edge-spool`: a slow sender is allowed (SCR-029, rule 16), and the session closes when its own limits pass. A frame that has begun, in either direction, has 30 seconds, the starting value for a frame in `plan/tasks/T15.md:1996` (OP-4).
7. **Each kind has its own limit of connections, `2 × min(300, 20 + N)`,** so that staging never takes the place of a hand-over. For records that is the value of T15, OP-4; twice, because a connection that is closing still counts. The kind is known at the first frame, so `edge-spool` accepts the sum of both, and a connection without a first frame is closed after 30 seconds.

### R3. On the disk

1. `edge-spool` creates the file in `/var/spool/inkfoldmail/staging`, mode 0600, under a random name and only if the name is free. **It removes the name at once and keeps the open file.** Only then does it write.
2. If the name cannot be removed, nothing is written, and the session gets code 3.
3. The file is never synced. Losing it is allowed, because no `250` was given.
4. The directory is on the filesystem of the spool. The deployment makes it, as it makes `tmp` and `ready`. If it is missing, `edge-spool` does not start.
5. At every start, after it holds the lock of the spool, `edge-spool` deletes each regular file in `staging`. Anything else there stays, and is counted in one log line.
6. No file moves from `staging` to `tmp` or `ready`, and no staged byte becomes part of a record.
7. `edge-spool` needs one system call more, to go back to the start of a file (`lseek`). Its list has none today (*read*: neither `lseek` nor `pread64` stands in `crates/edge-spool/src/sandbox/linux.rs`).

### R4. Budgets

| Budget | Value | Who counts |
|---|---|---|
| All staged files | `S` = the larger of `spool_bytes / 8` and 209,766,464 bytes (four of the largest messages) | `edge-spool`: checked before each write, given back at the close |
| One sender network (IPv4 /24, IPv6 /64) | `S / 4` | `edge-smtpd`, the same way |
| One message | 52,428,800 bytes, as today | the session |

With the default spool of 8,000,000,000 bytes, `S` is 1,000,000,000 and one network may hold 250,000,000. The eighth and the quarter are ADR-019's starting values (*read*, `:208`, `:209`); the floor is *judgment*: without it a small spool could not take one largest message from one network. `S` is on top of `spool_bytes`: the volume must hold both.

Five sessions of one network with the largest message each need 262,208,080 bytes (*worked out*), so with the default the last of them gets `452`.

**If a budget is used up or the disk is full**, the session closes the staging connection, wipes the key, reads and drops the rest of the message, and answers `452 4.3.1` at its end. The dropped bytes count towards SCR-029, rule 7. A full disk ends only this message.

**What the budgets do not stop:** four or more sender networks that fill their quarters and then send slowly hold all of `S` for as long as SCR-029 lets them. Until then other mail gets `452 4.3.1` and is tried again later. It delays mail and loses none. No rule against it is proposed here (O4).

### R5. The order of steps

| # | Step | If it fails |
|---|---|---|
| 1 | `DATA`: draw key and salt | read and drop to the end, `451 4.3.0` |
| 2 | Each piece goes to sender authentication and into the cipher; each full chunk goes out as ciphertext, the first one over a new staging connection. The session holds at most one chunk in plaintext and one in ciphertext | budget or disk: `452 4.3.1`. Otherwise `451 4.3.0` |
| 3 | End of the data: last chunk and final tag. **The clock of R7 starts** | `451 4.3.0` |
| 4 | Sender authentication ends, within the time of T12b1 | no reply of its own (`plan/tasks/T12.md:500` to `:545`) |
| 5 | Wait for the **check slot**. There is one in the process, given in the order of asking | R7 |
| 6 | `ReadBack` into one buffer of the known length. **Length and final tag are verified before anything looks at the bytes** | `451 4.3.0`, slot free |
| 7 | In the slot: `content_sha256`, the guard, the header fields for the envelope (the card of SCR-004, O8), the classifier | the replies of R8 |
| 8 | Wipe the buffer, then free the slot. **What leaves the slot is only the verdict, the hash and the bounded fields of the envelope** | |
| 9 | For each account in turn: `ReadBack`, open the pieces, seal them to that member's key (B5.2) and send them as the record's pieces. **`EdgeSig` goes out only after the final tag of this read was verified** | close both connections, `451 4.3.0`; no key: `451 4.7.0` |
| 10 | After the last account: wipe key and salt, close the staging connection | |
| 11 | `Commit`, but only within the time of R7; wait for `Stored`; `250` | `451 4.3.0` |

- The slot is held for steps 6 to 8 only, never while sealing.
- The guard runs with the limits of SCR-014, and its budget is the one for the message's own length (`Budget::for_limits`). It is never made smaller because memory is short: that would refuse good mail.
- "Wipe" means that our buffers for plaintext, session key and salt are `Zeroizing`. **What the MIME library and the OpenPGP library copy is not wiped.** It stays in locked memory until it is used again (SCR-058). No text here claims more.
- Every way out of steps 1 to 10, `QUIT`, a lost client and a panic included, closes the connection and drops the key.

### R6. Memory

| | 25 sessions (5 accounts) | 270 sessions (250 accounts) |
|---|---|---|
| B1.3 | 133,500,000 | 501,000,000 |
| Buffers for staging, during `DATA` (196,632 each) | 4,915,800 | 53,090,640 |
| All sessions sealing at once (1,704,000 each: 1,507,352 of SCR-051 and 196,648 here) | 42,600,000 | 460,080,000 |
| **The check slot, on top:** message, and the most *measured* for the guard | about 222 MB | about 222 MB |
| **The check slot, on top:** message, and the most that the guard may *reserve* | about 685 MB | about 685 MB |

*Worked out.* The figure of 170 MB belongs to a message for which 627 MB were reserved (`plan/status/T09.md:61`). A session is not in `DATA` and sealing at once. For sender authentication each of 25 sessions held up to 1.30 MB (`plan/status/T12b1.md:66`), and in an earlier table 2.67 MB for hostile mail (`plan/tasks/T12.md:558`), so 1.5 MB for a session is tight already.

**So B1.3 does not hold while a large message is checked.** The proposed text says so and gives the slot a line of its own. Because all memory is locked, a limit that is too low does not slow the process down: it ends it (SCR-058, `:56`), and every session with it. **So the limit on locked memory must cover B1.3 and the reservation, about 819 MB for 25 sessions and 1,186 MB for 270, until T12c5b has measured on Linux that less is enough.** An edge host with 1 GB is then too small, with the system and the other processes beside it (*judgment*). That is a cost for the operator.

### R7. Deadlines

All *judgment*, starting values.

- **Wait for the slot: 120 seconds.** Then `451 4.3.0`.
- **From the end of the data to `Commit`: 480 seconds.** After that the session sends no `Commit`: it drops everything and answers `451 4.3.0`. The message is then certainly not stored.
- **From `Commit` to `Stored`: 60 seconds.** If they pass, the message may be stored. The answer is `451 4.3.0` too, and the sender's second copy is accepted, as SCR-042 has it. Only this case can give two copies.
- Together 540 seconds. RFC 5321, 4.5.3.2.6, has the client wait 10 minutes for this reply (*read*, `vectors/third-party/smtp/rfc5321.txt:3656`).

*Worked out:* at worst 25 seconds for authentication and 120 in the queue leave 335 for the check and the sealing. `edge-spool` allows a hand-over 300 seconds (`plan/tasks/T15.md:1996`), so a hand-over that uses them all leaves 35 for the check. If that is too little, the mail is late and not lost.

One sender network can have five messages in the queue for the slot. A flood of large messages from several networks makes others wait, and after 120 seconds they get `451` and try again. That delays mail and loses none. How long one check of a hostile message of 50 MB takes was not measured.

### R8. Replies

This answers OP-8, and OP-24 for the end of a message only.

| Case | Reply | |
|---|---|---|
| A limit of the guard is broken: every refusal that `mime.rs` sorts as the message's fault, but the next row | `554 5.6.0` | X.6.0 is for content that makes a message undeliverable |
| The guard finds no structure it can read (`StructureUnreadable`) | `554 5.6.0` | counted apart in the log, because the fault may be ours (O7) |
| Score of 15 or more | `550 5.7.1` | B5.1: "Reject stays global at 15" |
| An attachment with a name on the list of B5.1 | `550 5.7.1` | O6. A name that the guard cannot determine is not refused; it is only marked |
| SPF, DKIM, DMARC, ARC, whatever the result | none | ruled for T12b1: recorded and scored |
| A header block that `inkfold-authcheck` calls unclean | none | P9 of SCR-004: the results stand in the envelope, nothing is cut out of `M`. If P9 falls: `554 5.6.0` |
| The guard's budget is spent, or an error it cannot name | `451 4.3.0` | ours |
| Staging lost, tag or length wrong, no random bytes, slot or total time over | `451 4.3.0` | ours |
| Hand-over: not stored, may be stored, `edge-spool` gone or stopping | `451 4.3.0` | ours |
| Staging budget or disk full; the spool has no room | `452 4.3.1` | row 34 of SCR-029 |
| No valid key for an account | `451 4.7.0` | row 21 of SCR-029, INV-6, INV-16 |

- **One reply for all recipients.** A refusal of content refuses the message for everybody, because there is one score today. A reply never says which attachment, which rule or which recipient it was.
- If several cases hold, the first in the order of R5 decides. In the slot: the guard, then the attachment, then the score.
- RFC 5321, 4.3.2, lists 450, 451, 452, 550, 552 and 554 after the data (*read*, `vectors/third-party/smtp/rfc5321.txt:3113` to `:3117`). RFC 5248 gives no basic code for X.6.0 (*read*, `rfc5248.txt:326`); 554 is *judgment*.

### R9. The log

One line for each message that gets no `250`: the constant name of the reason, and the milliseconds since the end of the data. When `edge-spool` starts: how many files it removed from `staging`, and how many it left. **Never** an address, a subject, a file name, a size, a network, a hash, an id of the message or a byte of it (INV-7).

### R10. What is left after a failure

| What happens | On the disk | In memory | The sender |
|---|---|---|---|
| Client goes away, or sends `RSET` between two chunks of `BDAT` | nothing | key and buffers wiped | no `250`: tries again |
| `edge-smtpd` dies | nothing: the connection closes, the file has no name | gone with the process, not dumped | connection lost: tries again |
| `edge-spool` dies | nothing: the system frees a file that has no name when its last user ends | the session wipes the key | `451` |
| Crash between creating the file and removing its name | one empty file, removed at the next start | | |
| Power cut | perhaps ciphertext, in a file with or without a name; its key is gone | gone | tries again |
| Disk full | nothing of this message | wiped | `452` |

**What this does not protect.** Whoever controls a running `edge-smtpd` reads the messages that are in it (B2.3, "A3 through live memory"). Deleted ciphertext may stay in free blocks of the disk; without the key it is unreadable, by the strength of the cipher. `edge-spool` sees the length of each message to the byte and when it came. For accepted mail it learns much of that from the record too.

## Invariants

| | |
|---|---|
| INV-1 | Needs a reading: see "Proposed text" and O3. No plaintext is written; swap and dumps are off (SCR-058) |
| INV-2 | Needs a reading: the staging key is a key of the edge outside `edge-keyd` (O3) |
| INV-5 | Bounds: bytes (R4), frames (R2), time (R7), the guard's budget (SCR-014) |
| INV-6, INV-16 | No key or no valid KeyBundle: `451 4.7.0`, and the staged file goes. Staging never becomes a store for mail that waits for a key |
| INV-7 | R9 |

## Proposed text

*For whoever edits the spec after acceptance.*

- **B1.2, below the table:** "INV-1: ciphertext whose key exists only in locked memory is not plaintext at rest. INV-2: a key that is made for one message and held only in locked memory is not one of the edge's own keys." (The words of ADR-019, `:373`, `:374`, the second one adapted.)
- **B1.3, the edge:** after the first sentence: "On top of it, one received message at a time is held whole for the content check, with the memory of that check." In the last sentence, "about one message plus 1 MB" becomes "about 1.7 MB while sealing".
- **B2.3, the row "Inbound headers, body and envelope":** "`edge-smtpd` RAM; between `DATA` and the reply also encrypted in `edge-spool`'s staging, under a key in `edge-smtpd` RAM", "seconds; at most the time for `DATA` and 8 minutes".
- **B3.1, `edge-spool`:** plus `lseek`.
- **B5.1:** the replies of R8.
- **B5.2, before step 1:** "0. **Staging.** While the message arrives it is encrypted as SEIPDv2 with AES-256-OCB in chunks of 64 KiB, under a random session key and salt that exist only in the locked memory of `edge-smtpd`, and `edge-spool` holds the ciphertext in a file without a name. After the end of the data it is read back whole, for one message at a time, for the content check, and then once for each account, for steps 2 to 7."
- **B5.3:** beside `{tmp,ready}`: "`staging` holds files that have no name while they are used; whatever has a name there at a start is deleted."

## Tests

1. **Vectors for R1:** 0, 1, 65,535, 65,536, 65,537 and 52,428,800 bytes with a fixed key and salt, made by a second implementation, the examples of R1 among them. **A stock SEIPDv2 reader that is given the session key opens the staged bytes once the header and the salt stand in front again.** Pieces cut at any place give the same bytes.
2. **Tampering in `edge-spool`:** one bit changed in each chunk and in the final tag; two chunks swapped; one repeated; one left out; cut at each chunk's end; bytes added; the file of another message. For the first read: the guard is never called. For a later read: no `EdgeSig` and no `Commit`. Always `451`.
3. **Frames:** each `len` limit, one below and one above; `Stage` after `ReadBack`; `Record` after `Stage` and the reverse; `ReadBack` first; the 102nd `ReadBack`; one byte above the largest file.
4. **Budgets:** exactly at and one byte above `S` and `S / 4`; given back after each way out; a small spool gets the floor; a full disk ends one message and the next small one is stored.
5. **The slot:** two messages at once, never two buffers; the second gets it after a refusal, an error and a panic of the first; the wait ends after 120 seconds; the order is that of asking.
6. **Time:** a sender that needs minutes for its first 64 KiB, and one that pauses later, keep their staging; at 480 seconds no `Commit` goes out and nothing is stored; no answer 60 seconds after `Commit` gives `451`.
7. **Crashes:** kill `edge-smtpd` and `edge-spool` in each step of R5: no file with a name but an empty one, no `250` without a record, the sweep at the start.
8. **`inv_1`:** the canary of B1.2 also over `staging` and the raw volume while messages are staged; and a search for the session key and the salt.
9. **Replies:** one test for each row of R8, `StructureUnreadable` apart from a broken limit; one refusal for all recipients.
10. **`inv_6`, `inv_7`:** no key after staging leaves no file and no record; a canary scan of the log for every row of R8.
11. **Memory, on Linux:** 25 sessions in `DATA`, one of 50 MB in the slot, the rest sealing: the measured peak goes into the pull request. A limit on locked memory below the need is refused at the start and is not met later.

## Cards

| Card | What this does |
|---|---|
| **New, `inkfold-pgp`** 🔴 (S) | The writer and the reader of R1, with test 1. First: it shows whether the library can do it |
| **New, `inkfold-evp` and `edge-spool`** 🔴 (M) | The frames of R2, the directory, sweep, budget and system call of R3 and R4; tests 3, 4 and 7, its half |
| **T12c4b** 🔴 | The session's half: key, `Stage`, `ReadBack`, the budget for a network, tests 2 and 7. Needs the two above and the line `allow edge-smtpd inkfold-pgp` in `xtask/layers.txt` |
| **T12c4c** 🟡 | Slot, guard, classifier, the refusals of R8. If P9 of SCR-004 is accepted, its deliverable 20 (result headers) falls away |
| T12c4d | Reads from staging (step 9). Still blocked by what SCR-004 lists |
| **T12c4e** 🔴 | Deadlines, replies, memory. `ports::Message::end` gives only *stored*, *no key* and *no room* today (*read*, `crates/edge-smtpd/src/ports.rs:53` to `:59`): it gains *refused content*, *refused by policy* and *failed* |
| T12c5b | Measures R6 and sets the limit on locked memory |
| T44, T45 | Make `staging`; a volume that holds the sum of `spool_bytes` and `S`; refuse a host whose memory is too small |
| T31a | Test 8 |

Answered, if accepted: T12, OP-7, OP-8 and the part of OP-24 on the end of a message; the staging point of OP-28 and of O-26; the verbs of OP-25 that are for staging ("drop" is the close). **Overlap:** SCR-003 part a counts OP-7, OP-8 and OP-24 as its part f. If this is accepted, part f keeps only the rest of OP-24.

## Open points for the CTO

| | Question | Recommendation |
|---|---|---|
| **O1** | Is R1 the named construction, or a new one? Three things are new: no recipient, a plaintext that is not a packet, header and salt kept apart | Accept it for disposable test keys, after the Fable 5.2 check has looked at exactly this. Medium confidence. If the answer is "new": T12c4b stays blocked, and no cipher is improvised |
| **O2** | One message whole in memory, above B1.3, and against ADR-019's "never holds a whole message in memory" | Yes, with one slot and the text for B1.3. ADR-019 is only proposed; the directive says "bound memory", and one slot is a bound. It is not the stop-gap that was ruled out (Summary), but it has the same peak, so the CTO should say yes to it by itself. A second slot costs up to 685 MB more |
| **O3** | Who may rule the reading of INV-1 and INV-2? ADR-019's reading of INV-2 is marked as put to the CEO, and no answer was found in the files. `CLAUDE.md` calls the invariants absolute, and lets the CTO accept requests on protected parts | Treat it as the CTO's working reading for test keys, tell the CEO in one line, and have his yes before real mail |
| **O4** | The numbers of R4: an eighth, a quarter, the floor | Accept as starting values. Low confidence: no traffic was measured. Slow senders from four networks can hold it all (R4) |
| **O5** | The times of R7 | Accept 120, 480 and 60 seconds. Low confidence: the sum leaves as little as 35 seconds for a check, and nobody has timed one |
| **O6** | Blocked attachment: refuse, or mark and deliver? The spec has the list and no action | Refuse: the sender learns of it, while a mark needs a client that shows it. Medium confidence. It is a choice about the product, so the CPO should see it |
| **O7** | `StructureUnreadable`: permanent or temporary? | Permanent. A `451` would make the sender try for days with the same result. The log counts it, so that a fault of ours is seen |
| **O8** | Results only in the envelope (P9 of SCR-004) is not accepted yet | Accept SCR-004 first. If P9 falls, only the row on the unclean header block and `M` in R1 change |
| **O9** | RFC 9580 is not pinned in `vectors/third-party/`; R1 is from memory and from the library's source | Pin its text with the new `inkfold-pgp` card, and check R1 against it before that card merges |
| **O10** | Keep messages of at most one chunk in memory (B2)? | Not in the first version. Decide after T30 measures |
| **O11** | One score and one refusal for all recipients, while thresholds are per account | Keep it: B5.1 has the reject global |

## Not checked

- Nothing was built or run. That `inkfold-pgp` can offer R1 over the locked library is not shown; only the public interface was read.
- The memory of the guard is quoted from T12. No figure of R6 was measured, and none on Linux.
- RFC 9580 is recalled. The examples of R1 come from one script, written from memory; no second implementation has opened them.
- ADR-008, ADR-016, T14 and T15 were read in part. SCR-052 is not on `main`.
- Of SCR-004 and SCR-003 the heads named above were used; both can still change.

## Row for `docs/company/decisions.md`, if accepted

| Date | Decision | Who | Why | Rejected alternative | Dissent |
|---|---|---|---|---|---|
| | SCR-107 accepted, for building with disposable test keys only: a received message is staged by `edge-spool` as SEIPDv2 ciphertext under a key that only `edge-smtpd` holds in memory, comes back whole for the content check one at a time, and is then sealed from staging. Refused content gets `554 5.6.0` or `550 5.7.1`, a failure of ours `451`. | CTO, under the CEO's delegation | The guard needs a whole message and INV-1 forbids readable mail on the disk. | Memory only; a guard in pieces; a size limit. | Above B1.3 while a large message is checked. The numbers are judgment. Not reviewed by a cryptographer. |
