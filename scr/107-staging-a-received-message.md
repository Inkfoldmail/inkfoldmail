# SCR-107: Staging a received message on the edge

- Status: **accepted by the CTO under the CEO's delegation, 2026-12-30, for test installs only; not reviewed by a human cryptographer; real mail waits for the owner's answer on INV-2** (effective when pull request 274 merges). Changed before the acceptance on 2026-12-30 after an independent check (Fable 5.2, on pull request 244: "accept with changes") and the CTO's rulings on it. **For disposable test keys only; the reading of INV-2 is a working reading, open with the CEO** ("For the CEO"). `spec/SPEC.md`, the contract files and other requests are not edited here. **Amended on 2026-12-30, after the acceptance** (two dated lines: R5, the 5% of a network for test installs; "Cards", who has which half of test 7)
- **Changed again on 2026-12-30, before the acceptance.** After the review of the cards (pull request 250) and the CTO's rulings on it: R1 (an empty message is never staged; the program draws the key by a call into `inkfold-pgp`; three more rows of bytes), R2 (rules 3 to 5, 7 and 8, and the new rule 9), R10 (three rows) and "Cards" (who pins RFC 9580; tests 3 and 4, and the message of 0 bytes, in T12c4b), tests 1 and 3 (the message of 0 bytes), and the line numbers
- **Amended on 2026-12-30, before the acceptance.** After an independent check of the whole at `7fac866f` (Fable 5.2: "accept after changes") and the CTO's rulings on what it left open: a message of 0 bytes gets `554 5.6.0` (R8); what a `BDAT` chunk gets after staging ended (R4); a bound between frames in `edge-spool` (R2, rule 7); two cases of the start (R3); the unit and the reach of a network's part (R4); four gaps of R5; a row of R6; two more things that are not protected (R10); the cards of tests 2, 5, 6, 9 and 10; and the state of SCR-004. What the CTO ruled on the new places is under "For the CTO". Nothing that hangs on INV-2 is changed. A delta review of these changes (Fable 5.2, on pull request 274: "approve after fixes") followed, and its fixes are in
- Date: 2026-12-30
- Author: drafter for the CTO (Opus 5.6)
- Spec sections changed: B1.2 (a clarification of INV-1 and a reading of INV-2), B1.3 (the edge's memory), B2.3 (one row), B3.1 (`edge-spool`), B5.1 (replies to refused content), B5.2 (a step before step 1), B5.3 (one directory). The text is under "Proposed text"
- Protected parts touched: **INV-1** (a clarification, no change of words), **INV-2** (a working reading, open with the CEO) and, in B0.9, the sealing path of B5.2 (a step in front of it; the sealing format stays)
- Accepted requests touched: SCR-029 (new replies; row 34 and Amendment 1, point 2, for a chunk in which staging ended), SCR-051 Part 3 (three frames), SCR-059 (a second kind of connection on the same socket), SCR-075 and 102 (one system call for `edge-spool`). Their files are not edited
- Human review needed: the cipher is a new use of a named format, so it joins the review of B6.9, owed before real mail
- Sources, accepted: SCR-003 (part a), 004 (parts a and b), 014, 029, 042, 044, 050, 051 (Part 3), 054, 056, 058, 059, 075, 102; `spec/SPEC.md`; the CEO's directive of 2026-12-28 (`docs/company/directives/2026-12-28-architecture-decision.md`, below "the directive")
- Sources, no authority: ADR-019 and ADR-008 (proposed); `spec/crypto.md`, O-26 and K-60 (a draft); card T12, OP-7, 8, 23 to 25 and 28
- Line numbers: `main` at `910469ae`; those of `docs/plan.md` with the three rows that pull request 250 adds. `029:85` is line 85 of `scr/029-smtp-session-replies.md`

*Read*: in the file named. *Worked out*: a sum or a step of logic. *Measured by others*: with its place. *Computed*: by a throwaway script in Python, which shares no code with ours. *Recalled*: from memory, no pinned text. *Judgment*: an opinion or a value that no text gives. Nothing of ours was run or measured for this request.

## Summary

The content guard needs a whole message in one slice (*read*, `docs/plan.md:390` to `:394`). Sealing needs the message a second time, once for each account, because everything in the envelope must be known before the body is written (*read*, SCR-056, `:15`, `:18`, `:50` to `:56`). INV-1 forbids readable mail on the edge's disk. No accepted text says where the message is in between.

**Proposed:**

1. While `DATA` runs, `edge-smtpd` encrypts the message piece by piece under a random key made for this message, and `edge-spool` writes only ciphertext, into a file that has no name any more. The key never leaves the locked memory of `edge-smtpd`.
2. After the end of the data, **one message at a time** comes back into memory, whole, for the guard. The others wait, with a deadline.
3. Sealing reads the staged file again for each account, in pieces.
4. If anything of ours fails, the sender gets `451` and keeps the message. If the content is refused, the sender gets a permanent `5xx`.

**The price, plainly:** while one large message is checked, the process goes above the memory that B1.3 allows (R6). No option avoids this while the guard takes one slice.

SCR-004, O11, leaves staging to "a request of its own" (*read*, `scr/004-sealing-spool-and-evp.md`, O11, accepted). The brief for this draft adds that the stop-gap is not used. That stop-gap was to "hold one message at a time in memory under one budget (T12, OP-7, option A)", in place of staging (*read*, the same request at `0a4744d1`, `:263`). **Rule 2 above is not that:** the message is staged, and it is whole in memory only for its check, not while a sender is still sending. It does share the cost above B1.3 (O2).

## What is settled

| Fact | Where (*read*) |
|---|---|
| "Stream into private encrypted staging. Bound memory, storage, work per message and per-account consumption." | the directive, `:27` |
| Plaintext message bytes never reach a filesystem or swap on the edge | INV-1, `spec/SPEC.md:194` |
| `edge-smtpd` may not create files; `edge-spool` owns `/var/spool/inkfoldmail` | B3.1, `spec/SPEC.md:307`, `:309`; SCR-075, 102 |
| "RSS ≤ 96 MB + 1.5 MB × sessions", and "the peak per message is about one message plus 1 MB" | B1.3, `spec/SPEC.md:214` |
| One check reserves 99 MB or more for a message from 500 KB up, 411 MB for an ordinary one of 50 MB, 633 MB at worst; 170 MB is the most *measured* on top of a message of 50 MB | `plan/tasks/T12.md:1130` to `:1136` |
| The whole memory of `edge-smtpd` is locked, never swapped, never dumped. Freed memory is not wiped | SCR-058, `:31`, `:69`, `:86` |
| A message is at most 52,428,800 bytes, for at most 100 recipients | B5.1, `spec/SPEC.md:392`, `:393`; SCR-029 |
| `452 4.3.1` is said at the end of the message only (this request changes that for a chunk in which staging ended, R4) | SCR-029, `:85`, row 34 |

## Options

| | Option | Cost | |
|---|---|---|---|
| A | **Memory only**, one budget for all sessions | 25 sessions with 50 MB each are 1.3 GB (*worked out*). With a smaller budget, a few slow senders fill it and all other mail gets `452`. Against the directive's "encrypted staging" | no |
| **B** | **Staged file, encrypted under a key that lives only in session memory; one message at a time back into memory for the guard** | Above B1.3 for large messages; other messages wait; each message is written once and read 1 + *accounts* times; a new use of a cipher | **recommended**, medium confidence |
| B2 | As B, but a message of at most 65,536 bytes is never staged | Saves a file for most mail. Two paths to build and test, and two crash stories | later, once measured (O10) |
| C | A guard that reads pieces; nothing whole in memory | A MIME parser written by hand: T09 forbids it and B9 advises against it (`plan/tasks/T12.md`, OP-7) | no |
| D | The guard only up to a size | Refusing larger messages breaks "50 MB per message"; passing them unchecked breaks the limits of B5.1 | no |
| E | `edge-smtpd` writes the file itself, or through a handle that `edge-spool` passes to it | One copy less. The process that parses hostile input can then write to the disk, against B3.1 and SCR-075 | no |
| F | Seal for each account while the bytes arrive | No key of our own. The guard still needs the whole message; the envelope comes before the body (SCR-056); refused mail is sealed up to 100 times for nothing | no |

*What would change the recommendation:* a measurement that the guard needs far less, or a guard that can read pieces without a parser written by hand.

## Rules

`DATA` below means the whole content of one message, with `BDAT` from its first chunk to the last. The replies of R8 come where SCR-029 has them, at the end of the message, but for a chunk in which staging ended (R4).

### R1. The cipher

*Not reviewed by a cryptographer.*

**It is the body encryption of SEIPDv2, with no packet around it and no recipient, with AES-256-OCB in chunks of 65,536 bytes: the format that B5.2, step 2, and B6.4 already name for message bodies** (`spec/SPEC.md:447`, `:940`). It is option (b) of O-26, "an existing chunked format for staging". The spec names RFC 9580 as mandatory (`spec/SPEC.md:1412`).

- For each message, the process of `edge-smtpd` draws 32 random bytes as the session key and 32 random bytes as the salt, from the operating system's source, by a call into `inkfold-pgp`. The key does not pass through the caller. Both exist only in memory. They are never written or logged.
- The plaintext is the received message, dot-unstuffed and otherwise unchanged. By SCR-004, P9 (accepted), it is also `M` of B5.2. **It is not wrapped in an OpenPGP literal packet.** Nobody but this process reads it.
- There is no recipient, so there is no PKESK. What goes to `edge-spool` is only the encrypted chunks, each with its tag, and the final tag. The packet header, the version and algorithm bytes and the salt are not sent: the reader has them.
- **One key and salt encrypt one message once.** There is no second pass and no second staging connection for the same message. Every failure wipes both, and nothing is tried again with them. Otherwise a retry would use a nonce twice under one key.
- **They serve staging only.** They are never the session key or the salt of a sealed record, and they never leave the process, not to `edge-keyd` either.
- **Counts come only from the session's own memory:** the number of chunks, the length of each, and the total. If `edge-spool` gives fewer bytes or more, that is a failure of ours: `451 4.3.0`.
- **Staging takes a message of at least 1 byte.** RFC 9580, 5.13.2, says "A v2 SEIPD packet consists of one or more chunks of data", so a form without a chunk is not ours to choose. The writer refuses an input of 0 bytes with an error of its own, before any byte is written. The session answers such a message itself, `554 5.6.0` (R8), and opens no staging connection for it (Cards, T12c4b). Behind a full last chunk comes no empty one.
- A message of *n* bytes becomes `n + 16 × ceil(n / 65,536) + 16` bytes (*worked out*): 33 for the smallest message and 52,441,616 for the largest.
- **Reordering and cutting.** Each chunk's nonce holds the chunk's number, and the final tag covers the total length. So chunks that are swapped, repeated, left out or cut off are refused. **Reading ends well only when the final tag is verified and the length is the one that was written.**
- **Sealing may use a chunk before the final tag of that read (R5, step 9).** A chunk whose own tag fails stops the read before any byte of it is sealed. A chunk that opens is the one that was staged at that place, because `edge-spool` never has the key and the chunk's number is in its nonce. What is left to `edge-spool` is to cut or to withhold. The session finds that against its own count and the final tag, and a cut record gets no `EdgeSig` and no `Commit`. The guard is stricter: it sees nothing before the final tag (step 6).

**The exact bytes.** *Recalled* from RFC 9580 when written; the text is pinned since, and the check of R1 against it is owed (O9).

| | |
|---|---|
| `info`, 5 bytes | `d2 02 09 02 0a`: packet type 18, version 2, AES-256, OCB, chunks of 2^(10+6) bytes |
| Key and IV | HKDF-SHA256 with the session key as input, the salt as salt and `info` as info gives 39 bytes: 32 of message key, 7 of IV |
| Chunk *i*, from 0 | AES-256-OCB, nonce = IV and *i* as 8 bytes big-endian, associated data = `info`, tag of 16 bytes behind the chunk |
| Final tag | the same over nothing, with *i* = the number of chunks, and associated data = `info` and the length of the plaintext as 8 bytes big-endian |

*Computed*, session key `00 01 … 1f`, salt `20 21 … 3f`:

| Message | Staged bytes |
|---|---|
| `a` | `c38ec52eb2cb74615065b8159c1a124f65af2ae218d0c1efe0ce8c854390512a76` |
| 65,535 times `a` | 65,567 bytes, SHA-256 `ff885f625b32340fd94e80a79567009216b076de90fd1357297afb97e87d6550` |
| 65,536 times `a` | 65,568 bytes, SHA-256 `20bea4a10732f7b4976705187cf7102d681cf052bdc2fba5990f4bd9cd5dfc64` |
| 65,537 times `a` | 65,585 bytes, SHA-256 `68c5beff9ee458f53db8211f0b5e2628a696043592c7623cd7fdf25e99d16bf3` |
| 52,428,800 times `a` | 52,441,616 bytes, SHA-256 `3c0e42d2787c1b00d97826d615fc18f7f0fedc893b534af3f78a8e0f2622d21b` |

The review of pull request 250 computed these five rows with a script of its own and got the same.

SCR-004, O11, says that a cipher over pieces "needs a rule against reordering and cutting that the spec does not name". Of a bare AEAD that is right. This text's answer is that a format the spec names brings the rule with it. **Three things in the use are new:** a bare key with no recipient; a plaintext that is not an OpenPGP packet; and the header and salt kept out of the stored bytes. All three are outside the cipher: where the key comes from, what the plaintext means, and where the header and salt are kept. **If the pinned text of RFC 9580 differs from R1 in any byte, the `inkfold-pgp` card stops, and T12c4b stays blocked** (O1, O9).

| Rejected | Why |
|---|---|
| XChaCha20-Poly1305 for each chunk (O-26, option (a)) | The spec names the cipher and no rule for chunks. We would have to invent one |
| One AEAD over the whole message | It cannot be verified before all of it is in memory, once for each account |
| No encryption, file without a name | Plaintext on a filesystem: INV-1 |

`inkfold-pgp` is the only crate that may touch OpenPGP. It has no function for this today: it needs a writer that takes pieces and a reader that gives pieces. `inkfold-pgp` already opens a body under a session key and a salt (`crates/inkfold-pgp/src/message.rs:183`). Whether it can offer the writer and reader of R1 is shown by the first card (Cards).

### R2. Who does what, and the frames

`edge-smtpd` opens **one staging connection for each message**, to the socket of SCR-059 that takes records. **It connects when the first 65,536 bytes of ciphertext are ready, and for a smaller message at the end of the data, never at `DATA`:** a slow sender may need longer for them than rule 8 allows a silent connection. The first frame decides the kind: `Stage` makes it a staging connection, `Record` a connection of SCR-051. Frames of the two kinds on one connection are an error, and `edge-spool` closes it. The hand-over uses a connection of its own, as SCR-051 has it. **It opens at step 9 of R5, after the slot is free and when the first `Record` is ready.** Opened sooner, it would be closed during the wait: `edge-spool` gives the first `Record` 30 seconds (`plan/tasks/T15.md:2081`, `:2188`).

| Type | Frame | Fields | `len` | From |
|---|---|---|---|---|
| `0x25` | `Stage` | `bytes`: 1 to 65,536 | 3 to 65,540 | session |
| `0x26` | `ReadBack` | none | 1 | session |
| `0xa2` | `Staged` | `bytes`: 1 to 65,536 | 3 to 65,540 | `edge-spool` |
| `0xaf` | `Refused` | as in SCR-051: code 1, no room; code 3, failed | 2 | `edge-spool` |

1. The rules of SCR-051 on headers, encoding and the order of checks hold for these frames. The largest `len` of a session's reader is 65,540 on a staging connection and stays 2 on the other kind.
2. **Frames are slices of the ciphertext, not chunks.** A chunk with its tag has 65,552 bytes, so a chunk's end and a frame's end do not fall together. Each `Stage` has 65,536 bytes but the last, which has the rest. `edge-spool` cannot know which one is the last, so it takes a shorter one, and then takes no further `Stage`.
3. `ReadBack` gives the whole file from its start, as `Staged` frames of 65,536 bytes and a rest. The session knows the length and counts. The next `ReadBack` comes only after the last byte of the one before. **At most 101 of them:** one for the guard and one for each of 100 accounts. That rule is the session's to keep: `edge-spool` reads nothing while it sends, so it takes an early `ReadBack` in its turn and counts it.
4. **Out of order, each of these:** `Stage` after a shorter `Stage`; `Stage` after a `ReadBack`; a `Stage` that would bring the file above 52,441,616 bytes; `ReadBack` before any `Stage` (an empty message is never staged, so there is always one); the 102nd `ReadBack`; a frame of the other kind. **`edge-spool` closes without an answer and the file is gone,** as SCR-051, section 11, line 3, has it for records. The session sees the close and answers `451 4.3.0`: it is a defect of ours.
5. `Refused` 1 is for the budget `S` and a full disk, also when the disk is full as the file is made. `Refused` 3 is for a file that cannot be made, unnamed, written or read for another reason. **A staging connection has no other code:** for both sides one that is neither 1 nor 3 is a broken frame. `Refused` may come at any time in place of the next frame. The file is gone before it is sent. Then `edge-spool` does as after its answer to a hand-over: at most 10 seconds for writing it; then it reads and throws away what still comes, until the session closes and for at most 10 seconds; then it closes. So a session that is still sending can read the code. The session looks for it while it sends.
6. **The file lives as long as the connection.** There is no frame that deletes: closing is deleting.
7. A slow sender is allowed (SCR-029, rule 16), and the session closes when its own limits pass. Behind them stands a second bound: **between two whole frames of a staging connection `edge-spool` waits at most 1,140 seconds for the next one to begin,** counted from the last byte of the whole frame before, read or sent. If they pass, it closes without an answer and the file is gone, and the session answers `451 4.3.0`. It is a setting; 1,140 is its ceiling and the value in use. *Worked out* from limits that stand here: the 600 seconds that SCR-029, rule 16, gives a sender between two bytes, and the 540 of R7, the longest that an honest session is silent behind the end of the data. *Judgment.* **Its cost:** a sender so slow that 65,536 bytes take more than 1,140 seconds (under 58 bytes a second) is refused, although SCR-029 allows it, and again at every try. **It gives no short life:** a session that sends each frame just inside the bound keeps a file for about 12 days (902 waits, for 801 `Stage` and 101 `ReadBack`). A frame that has begun, in either direction, has 30 seconds from its first byte to its last; only `Refused` has the times of rule 5. The value is borrowed from T15 (`plan/tasks/T15.md:2188`); the meaning is new, because there it is the wait for the next whole frame (`:2081`).
8. **Each kind has its own limit of connections,** so that staging never takes the place of a hand-over. It is a setting, one value for both kinds, and 600 is its ceiling and the value in use: `2 × min(300, 20 + N)` at its largest, because no text gives N to `edge-spool`; twice, because a connection that is closing still counts. The kind is known at the first frame, so `edge-spool` accepts the sum of both, and a connection whose first frame is not whole after 30 seconds is closed.
9. The `Budget` of a staging connection in `edge-spool` is 52,514,072 bytes (*worked out*): the largest file in `Stage` frames, 52,448,023; 101 `ReadBack`, 505; and one more frame of the largest size, 65,544, so that the order decides and never the budget.

### R3. On the disk

1. `edge-spool` creates the file in `/var/spool/inkfoldmail/staging`, mode 0600, under a random name and only if the name is free. **It removes the name at once and keeps the open file.** Only then does it write.
2. If the name cannot be removed, nothing is written, and the session gets code 3.
3. The file is never synced. Losing it is allowed, because no `250` was given.
4. The directory is on the filesystem of the spool. The deployment makes it, as it makes `tmp` and `ready`. If it is missing, or on another file system than `ready`, `edge-spool` does not start.
5. At every start, after it holds the lock of the spool, `edge-spool` deletes each regular file in `staging`. If one cannot be deleted, `edge-spool` does not start. Anything else there stays, and is counted in one log line.
6. No file moves from `staging` to `tmp` or `ready`, and no staged byte becomes part of a record.
7. `edge-spool` needs one system call more, to go back to the start of a file (`lseek`). Its list has none today (*read*: neither `lseek` nor `pread64` stands in `crates/edge-spool/src/sandbox/linux.rs`).

### R4. Budgets

| Budget | Value | Who counts |
|---|---|---|
| All staged files | `S` = the larger of `spool_bytes / 8` and 209,766,464 bytes (four of the largest messages) | `edge-spool`: checked before each write, given back at the close |
| One sender network (IPv4 /24, IPv6 /64) | `S / 4`, in staged bytes: the ciphertext with its tags, as `S` counts | `edge-smtpd`: charged before each `Stage`, given back when that staging connection closes, by any way out |
| One message | 52,428,800 bytes, as today | the session |

With the default spool of 8,000,000,000 bytes, `S` is 1,000,000,000 and one network may hold 250,000,000. The eighth and the quarter are ADR-019's starting values (*read*, `:208`, `:209`); the floor is *judgment*: without it a small spool could not take one largest message from one network. `S` is on top of `spool_bytes`: the volume must hold both.

Five sessions of one network with the largest message each need 262,208,080 bytes (*worked out*), so with the default the last of them gets `452`.

**If a budget is used up or the disk is full** (`452 4.3.1`), **or staging fails for a reason of ours** (`451 4.3.0`), staging has ended: the session closes the staging connection and wipes the key.

- **By `DATA`** it reads and drops the rest of the message and gives that reply at its end.
- **By `BDAT`** the chunk in which staging ended gets that reply when the chunk ends, in place of its `250`; if staging ended between two chunks, that is the next one. **Every later `BDAT` of that transaction gets `503 5.5.1`, and its bytes are read and thrown away within the session's `Budget`, until the failed state ends** (SCR-029, rule 6, which stands whole: a `MAIL` in that state gets `503` too, and it ends at `RSET`, `EHLO`, `HELO` or a refused last chunk).

The dropped bytes count towards SCR-029, rule 7. A full disk ends only this message.

**What the budgets do not stop:** a few sender networks that fill `S` and then send slowly hold it for as long as SCR-029 and R2, rule 7, let them. **With the default spool it takes 20 sessions from four networks.** At the floor (`S` = 209,766,464, where a quarter is one largest staged file, 52,441,616) four sessions from four networks are enough. With a spool of 16,000,000,000 bytes a quarter is 500,000,000, but five sessions of one network hold at most 262,208,080, so it takes eight networks and 39 sessions. **Until then all incoming mail gets `452 4.3.1`, small messages too,** because every message is staged. It is tried again later: mail is late and not lost. On an install of 5 accounts this adds little, because five networks can already fill all 25 sessions (`029:280`). On one of 250 accounts, with the default spool, 20 of 270 sessions are enough. A part of `S` kept for messages of one chunk was considered and is not in the first version; it belongs with O10. R9 has a count, so that an operator sees it.

### R5. The order of steps

| # | Step | If it fails |
|---|---|---|
| 1 | `DATA`: draw key and salt | `451 4.3.0`, at the place that R4 gives for `DATA` and for `BDAT` |
| 2 | Each piece goes to sender authentication and into the cipher; each full chunk goes out as ciphertext, the first one over a new staging connection. The session holds at most one chunk in plaintext, and at most 131,087 bytes of ciphertext: up to 65,535 that wait for a full frame and the next chunk of 65,552 | budget or disk: `452 4.3.1`. Otherwise `451 4.3.0` (R4) |
| 3 | End of the data. **The clock of R7 starts.** A message of 0 bytes ends here. Else last chunk and final tag | 0 bytes: `554 5.6.0`. Otherwise `451 4.3.0` |
| 3a | The cap of B5.1 on the sealed size of one message, 512 MiB over all recipients, from the length of the message and the number of accounts, before the wait (`plan/status/T12c4a.md`, point 7). The network's 5% of the spool is not tested here (below) | `452 4.3.1` |
| 4 | Sender authentication ends, within the limits of T12b1 | no reply of its own (`plan/tasks/T12.md:501` to `:546`) |
| 5 | Wait for the **check slot**. There is one in the process, given in the order of asking | R7 |
| 6 | `ReadBack` into one buffer of the known length, asked for with a call that can fail. **Length and final tag are verified before anything looks at the bytes** | `451 4.3.0`, slot free |
| 7 | In the slot: room for the guard, asked for in the same way; `content_sha256`, the guard, the header fields for the envelope (the card of SCR-004, O8), the classifier | the replies of R8; no room: `451 4.3.0` |
| 8 | Wipe the buffer, then free the slot. **What leaves the slot is only the verdict, the hash and the bounded fields of the envelope** | |
| 9 | Open the hand-over connection. **The key of every account is checked again (SCR-004, K4) before the first `Record`.** Then for each account in turn: `ReadBack`, open the chunks, seal them to that member's key (B5.2) and send them as the record's pieces. A chunk whose tag fails ends the read before any byte of it is sealed (R1). **`EdgeSig` goes out only after the final tag of this read was verified** | close both connections, `451 4.3.0`; no key: `451 4.7.0` |
| 10 | After the last account: wipe key and salt, close the staging connection | |
| 11 | `Commit`, but only within the time of R7; wait for `Stored`; `250` | `451 4.3.0` |

- The slot is held for steps 6 to 8 only, never while sealing.
- **A network's 5% of the spool** (B5.1) is not tested at step 3a: the session does not know what a network holds in the spool, and no accepted text says who counts it (card T14, OP-11, is open). It stays with whoever that change request (card T14c2) names, and it has to be settled before T12c4e's card is written.
  **Amended on 2026-12-30 (ruled by the CTO, 2026-12-30; test installs only):** for test installs, "and it has to be settled before T12c4e's card is written" is withdrawn. T12c4e may be released without the cap. B5.1's 5% of the spool for one network is then not met there, and it is owed before real mail (SCR-003, part a, O6, accepted, rules the share away for the first test install; who counts it is not written: card T14, OP-11; SCR-113, proposed).
- **A message that passes 52,428,800 bytes while it is staged** (SCR-029, row 33): the session at once closes the staging connection, wipes the key and drops what it holds, and answers `552 5.3.4` where row 33 says.
- **A reservation that fails** (steps 6 and 7) ends that one message with `451 4.3.0`, never the process. The guard's own allocations cannot be made to fail today: asking for its room first makes that case rarer and does not remove it.
- The guard runs with the limits of SCR-014, and its budget is the one for the message's own length (`Budget::for_limits`). It is never made smaller because memory is short: that would refuse good mail.
- "Wipe" means that our buffers for plaintext, session key and salt are `Zeroizing`. **Copies outside our own buffers are not claimed to be wiped.** They stay in locked memory (SCR-058, `:69`).
- Every way out of steps 1 to 10, `QUIT`, a lost client and a panic included, closes the connection and drops the key.

### R6. Memory

| | 25 sessions (5 accounts) | 270 sessions (250 accounts) |
|---|---|---|
| B1.3 | 133,500,000 | 501,000,000 |
| Buffers for staging, during `DATA` (196,632 each) | 4,915,800 | 53,090,640 |
| All sessions sealing at once (1,704,000 each: 1,507,352 of SCR-051 and 196,648 here) | 42,600,000 | 460,080,000 |
| `edge-spool`, a process of its own: one buffer of 65,544 bytes, and one thread, for each staging connection | 1,638,600 | 17,696,880 |
| **The check slot, on top:** message, and the most *measured* for the guard | about 222 MB | about 222 MB |
| **The check slot, on top:** message, and the most that the guard may *reserve* | about 685 MB | about 685 MB |

*Worked out.* The figure of 170 MB belongs to a message for which 627 MB were reserved (`plan/status/T09.md:61`). A session is not in `DATA` and sealing at once. For sender authentication each of 25 sessions held up to 1.30 MB (`plan/status/T12b1.md:66`), and in an earlier table 2.67 MB for hostile mail (`plan/tasks/T12.md:559`), so 1.5 MB for a session is tight already. **The classifier and the hash in the slot are in no row yet,** here or below.

**So B1.3 does not hold while a large message is checked.** The proposed text says so and gives the slot a line of its own. Because all memory is locked, a limit that is too low does not slow the process down: it ends it (SCR-058, `:56`), and every session with it. So the limit on the locked memory of `edge-smtpd` must be the larger figure (*worked out*, in MB; the row of `edge-spool` is not in it):

| | 25 sessions | 270 sessions |
|---|---|---|
| All sessions sealing: 96 + sessions × 1.704 + 685.4 | 824 | 1,242 |
| **All sessions in `DATA` with hostile mail: 96 + sessions × (2.67 + 0.197) + 685.4** | **about 853** | about 1,555 |

**The limit on locked memory is computed from the install's own `sessions_max` by the second row: 96 + `sessions_max` × 2.867 + 685.4 MB. It is a floor until T12c5b has measured.** The 2.67 MB were measured with 25 sessions; for 270 the row only multiplies. An edge host with 1 GB is then too small, with the system and the other processes beside it (*judgment*). That is a cost for the operator.

**Measurements owed:** T12c4c measures one check on Linux, and T12c5b the peak of the process (test 11). They are no condition of this text. They are a condition of the first test message on a real host.

**Amendment (ruled by the CTO, 2026-12-30; not reviewed by a cryptographer):** the reader of staging may hold up to two chunks of staged input with their tags (2 × 65,552 bytes) and the 16-byte final tag between two calls, because a reader has to see whether a chunk is the last before it gives it out; the writer's limit stays one chunk.

**Amended on 2026-12-30 (ruled by the CTO; not reviewed by a cryptographer):** the reader holds up to two chunks with their tags, 131,104 bytes, and one call may give up to three chunks of text, 196,608 bytes, when it is fed a whole frame of 65,536 bytes; fed so that no piece passed to `read` crosses a multiple of 65,552 it gives at most two. So "196,648 here" becomes 393,256 (frame 65,544, reader 131,104, text 196,608), or 327,720 when no piece passed to `read` crosses a multiple of 65,552 of the staged bytes, which `Staged::read_back` (card T12c4b, `crates/edge-smtpd/src/staging.rs`) must see to (ruled). The row "All sessions sealing at once" becomes 1,835,072 a session: 45,876,800 for 25 sessions and 495,469,440 for 270; with whole frames it would be 1,900,608 a session and 513,164,160 for 270, above B1.3's 501,000,000. "All sessions sealing" in MB becomes about 829 and 1,295 with whole frames, and about 827 and 1,277 with the pieces cut by that rule. The row of `DATA` stays the larger, so the formula for the limit on locked memory does not change. These are worked out, not measured; memory that a library holds beside our buffers is in none of these rows, and T12c5b measures the process (test 11) before any real host.

### R7. Deadlines

All *judgment*, starting values.

- **To the check slot: 120 seconds, counted from the end of the data.** What is left of sender authentication after the data (step 4) is inside them. A session that has no slot by then answers `451 4.3.0`.
- **From the end of the data to `Commit`: 480 seconds.** After that the session sends no `Commit`: it drops everything and answers `451 4.3.0`. The message is then certainly not stored.
- **From `Commit` to `Stored`: 60 seconds.** If they pass, the message may be stored. The answer is `451 4.3.0` too, and the sender's second copy is accepted, as SCR-042 has it. A `250` that does not reach the sender gives two copies as well (`scr/042-spool-write-order-conditions.md:183`).
- Together 540 seconds. RFC 5321, 4.5.3.2.6, has the client wait 10 minutes for this reply (*read*, `vectors/third-party/smtp/rfc5321.txt:3656`).

*Worked out:* a session that gets the slot in the last moment has 360 seconds left for the check and the sealing. `edge-spool` allows a hand-over 300 seconds (`plan/tasks/T15.md:2188`), so one that uses them all leaves 60 for the check. If that is too little, the mail is late and not lost.

**What was timed** (*measured by others*, `plan/status/T09.md:103` to `:117`): the guard alone took from 1 ms to 1.00 s for messages of 40 to 52 MB, and the slowest accepted one 0.87 to 1.00 s. That was a development machine under load, not Linux. Not timed: reading back and opening 50 MB, the hash and the classifier.

One sender network can have five messages in the queue for the slot. A flood of large messages from several networks makes others wait, and after 120 seconds they get `451` and try again. That delays mail and loses none.

### R8. Replies

This answers OP-8, and OP-24 for the end of a message only.

| Case | Reply | Session | Counts as dropped | |
|---|---|---|---|---|
| The message has 0 bytes | `554 5.6.0`, with the text `message is empty` | goes on | nothing to count | a new row of SCR-029, below |
| A limit of the guard is broken: every refusal that `mime.rs` sorts as the message's fault, but the next row | `554 5.6.0` | goes on | yes | X.6.0 is for content that makes a message undeliverable |
| The guard finds no structure it can read (`StructureUnreadable`) | `554 5.6.0` | goes on | yes | counted apart in the log, because the fault may be ours (O7) |
| An attachment with a name on the list of B5.1 | `550 5.7.1` | goes on | yes | O6: **the CPO's confirmation of this row is still owed.** For all recipients. A name that the guard cannot determine is not refused; it is only marked |
| Score of 15 or more | `550 5.7.1` | goes on | yes | B5.1: "Reject stays global at 15" |
| The guard's budget is spent, or an error it cannot name | `451 4.3.0` | goes on | yes | ours |
| Staging lost, tag or length wrong, no random bytes, a reservation that failed, a time of R7 over | `451 4.3.0` | goes on | yes | ours |
| Hand-over: not stored, may be stored, `edge-spool` gone or stopping | `451 4.3.0` | goes on | yes | ours |
| Staging budget or disk full; a cap on sealed size; the spool has no room | `452 4.3.1` | goes on | yes | row 34 of SCR-029 |
| No valid key for an account | `451 4.7.0` | goes on | yes | row 21 of SCR-029, INV-6, INV-16 |
| **The count of dropped bytes passes its bound with this message** | **`421 4.3.0 <name>`, in place of any reply above** | **closes** | | row 35 of SCR-029 |
| SPF, DKIM, DMARC, ARC, whatever the result | none | | no | ruled for T12b1: recorded and scored |
| A header block that `inkfold-authcheck` calls unclean | none | | no | P9 of SCR-004 (accepted): the results stand in the envelope, nothing is cut out of the message |

- **SCR-029 gains a row by this line** (its file is not edited here). *Case:* the message has 0 bytes, by `DATA`, or by a last chunk with no byte before it. *Reply:* `554 5.6.0 message is empty`, at the end of the data. *Session:* goes on, the transaction is over. It is one of the three messages of rule 13. T12c4b builds it.
- **The count of dropped bytes** is that of SCR-029, rule 7: one for the session, bound 52,428,800, never started again. A message that is "read whole and refused only at its end counts as dropped, by the bytes handed on; of a message in chunks only its last chunk counts" (`029:197` to `:199`). So every row with a reply counts, the temporary ones too. If staging ends in the middle of a message: **for `DATA` the whole message counts, by the bytes handed on, as for any message refused only at its end; for a message in chunks, the chunk in which staging ended and every chunk dropped after it count,** and not the chunks before, which already had their `250` (`029:192`, `:198`).
- *Worked out:* one refused message never passes the bound alone, because the bound is "more than 52,428,800". A second large one in the same session does, and gets `421` in place of its `554` or `550`. The sender then tries again, in a new session with a new count, and gets the permanent reply there.
- **A refused message is one of the three of the session** (SCR-029, rule 13), whatever the reply.
- **One reply for all recipients.** A refusal of content refuses the message for everybody, because there is one score today. A reply never says which attachment, which rule or which recipient it was.
- If several cases hold, the first in the order of R5 decides. So the cap of step 3a wins over a refusal of content. In the slot: the guard, then the attachment, then the score.
- RFC 5321, 4.3.2, lists 450, 451, 452, 550, 552 and 554 after the data (*read*, `vectors/third-party/smtp/rfc5321.txt:3113` to `:3117`). RFC 5248 has 451 with X.3.0 and 550 with X.7.1 (*read*, `vectors/third-party/smtp/rfc5248.txt:301` to `:305`, `:343` to `:345`). It gives no basic code for X.6.0 (*read*, `:326`); 554 is *judgment*.

### R9. The log

One line for each message that gets no `250`: the constant name of the reason, and the milliseconds since the end of the data. **A count of the messages refused for a used-up budget,** at most one line a minute and only if it grew (*judgment*). `edge-smtpd` writes both of its numbers: one for the part of a network, which it counts itself, and one for `S`, which it counts from `Refused` 1 on staging connections. **The number for `S` also takes in a full disk,** because both come as `Refused` 1 (R2, rule 5). It names no network. When `edge-spool` starts: how many files it removed from `staging`, and how many it left. **Never** an address, a subject, a file name, a size, a network, a hash, an id of the message or a byte of it (INV-7).

### R10. What is left after a failure

| What happens | On the disk | In memory | The sender |
|---|---|---|---|
| Client goes away, or sends `RSET` between two chunks of `BDAT` | nothing | key and buffers wiped | no `250`: tries again |
| `edge-smtpd` dies | nothing: the connection closes, the file has no name | gone with the process, not dumped | connection lost: tries again |
| `edge-spool` dies | nothing: the system frees a file that has no name when its last user ends | the session wipes the key | `451` |
| Crash between creating the file and removing its name | one empty file, removed at the next start | | |
| Power cut | perhaps ciphertext, in a file with or without a name; its key is gone | gone | tries again |
| Disk full | nothing of this message | wiped | `452` |
| The spool has stopped (an error in a record) | nothing: each staging connection gets `Refused` 3 at once, and its file goes | the session wipes the key | `451` |
| No next frame within the bound of R2, rule 7 | nothing: `edge-spool` closes, and the file goes | the session wipes the key | `451` |
| `edge-spool` ends as planned | nothing: it closes without an answer | the session wipes the key | `451` |
| An error or a panic in the staging of one message | nothing of this message: `Refused` 3. Only this connection ends; the spool does not stop, because no record was touched | the session wipes the key | `451` |

**What this does not protect.** Whoever controls a running `edge-smtpd` reads the messages that are in it (B2.3, "A3 through live memory"). Deleted ciphertext may stay in free blocks of the disk; without the key it is unreadable, by the strength of the cipher. `edge-spool` sees the length of each message to the byte and when it came. For accepted mail it learns much of that from the record too. A taken-over `edge-spool` can damage, withhold or delay a message, which gives `451`; it cannot change, swap or replay content. A taken-over `edge-smtpd` can have up to `S` of bytes of its choice written to files without a name, which go at the close: `edge-spool` counts `S` itself, but the part of a network does not hold then, because the session counts it.

**Two more things are not protected.** `edge-spool` sees how often a message is read back: not at all or once means that it was refused or failed, more that sealing began (*k* + 1 times for a message of *k* accounts that went through), so for refused mail it learns the verdict. And copies of a key outside our own buffers stay in locked memory (R5) while deleted ciphertext may stay on the disk: whoever later reads both the memory of `edge-smtpd` and the raw disk may open a message that was handled earlier, until both are overwritten. So the times in the proposed row of B2.3 hold for our buffers and the file, not for every copy.

## Invariants

| | |
|---|---|
| INV-1 | Kept as written: ciphertext is not "plaintext message bytes" (`spec/SPEC.md:194`). The added sentence is a clarification by the CTO (O3). No plaintext is written; swap and dumps are off (SCR-058) |
| INV-2 | Needs a reading: the staging key is a key of the edge outside `edge-keyd`. **It is a working reading, open with the CEO** (O3) |
| INV-5 | Bounds: bytes (R4), frames (R2), the guard's budget (SCR-014) and time: the session's clocks of R7 from the end of the data, and behind them the bound on each wait in `edge-spool` (R2, rule 7). The whole life of a file has no short bound |
| INV-6, INV-16 | No key or no valid KeyBundle: `451 4.7.0`, and the staged file goes. Staging never becomes a store for mail that waits for a key |
| INV-7 | R9 |

## Proposed text

*For whoever edits the spec after acceptance.*

- **B1.2, below the table:** "INV-1: ciphertext whose key exists only in locked memory is not plaintext at rest." A clarification. **Only after the CEO's yes:** "INV-2: a key that is made for one message and held only in locked memory is not one of the edge's own keys." (The words of ADR-019, `:373`, `:374`, the second one adapted.)
- **B1.3, the edge:** after the first sentence: "On top of it, one received message at a time is held whole for the content check, with the memory of that check." In the last sentence, "about one message plus 1 MB" becomes "about 1.7 MB while sealing".
- **B2.3, the row "Inbound headers, body and envelope":** "`edge-smtpd` RAM; between `DATA` and the reply also encrypted in `edge-spool`'s staging, under a key in `edge-smtpd` RAM", "seconds; at most the time for `DATA` and 8 minutes".
- **B3.1, `edge-spool`:** plus `lseek`.
- **B5.1:** the replies of R8, with what the session does and what counts as dropped.
- **B5.2, before step 1:** "0. **Staging.** While the message arrives it is encrypted with the body encryption of SEIPDv2, with no packet around it and no recipient (AES-256-OCB, chunks of 64 KiB), under a random session key and salt that exist only in the locked memory of `edge-smtpd`, and `edge-spool` holds the ciphertext in a file without a name. After the end of the data it is read back whole, for one message at a time, for the content check, and then once for each account, for steps 2 to 7."
- **B5.3:** beside `{tmp,ready}`: "`staging` holds files that have no name while they are used; whatever has a name there at a start is deleted."

## Tests

1. **Vectors for R1:** 1, 65,535, 65,536, 65,537 and 52,428,800 bytes with a fixed key and salt, made by a second implementation, the examples of R1 among them. **A stock reader opens the staged bytes once the header and the salt stand in front again.** A stock reader is an implementation of RFC 9580 that shares no code with `inkfold-pgp` or what it is built on, takes the session key as given, and gives out the bytes of the opened body. One that reads only whole messages will refuse a plaintext that is not a sequence of packets (*recalled*); for it, the test stages the bytes of a literal packet. Pieces cut at any place give the same bytes.
2. **Tampering in `edge-spool`:** one bit changed in each chunk and in the final tag; two chunks swapped; one repeated; one left out; cut at each chunk's end; bytes added; the file of another message; a byte more and a byte fewer than the session counted. For the first read: the guard is never called. For a later read: no byte of a chunk with a wrong tag is sealed, and there is no `EdgeSig` and no `Commit`. Always `451`. After each failure no second staging connection opens for that message, and the next message has another key and salt.
3. **Frames:** each `len` limit, one below and one above; each case of R2, rule 4: a close, no answer, the file gone. A message whose ciphertext is one byte below, at and above 65,536 bytes. An empty one: no staging connection opens. A staging connection that ends with 0 bytes of the message leaves no file. No hand-over connection is open during the wait for the slot.
4. **Budgets:** exactly at and one byte above `S` and `S / 4`; given back after each way out; a small spool gets the floor; a full disk ends one message and the next small one is stored; with `S` full a small message gets `452`, and the count of R9 grows.
5. **The slot:** two messages at once, never two buffers; the second gets it after a refusal, an error and a panic of the first; the wait ends 120 seconds after the end of the data, also when authentication took a part of them; the order is that of asking.
6. **Time:** a sender that needs minutes for its first 64 KiB, and one that pauses later, keep their staging; a pause just inside the bound of R2, rule 7, keeps it, and just past it `edge-spool` closes and the answer is `451`; at 480 seconds no `Commit` goes out and nothing is stored; no answer 60 seconds after `Commit` gives `451`.
7. **Crashes:** kill `edge-smtpd` and `edge-spool` in each step of R5: no file with a name but an empty one, no `250` without a record, the sweep at the start.
8. **`inv_1`:** the canary of B1.2 also over `staging` and the raw volume while messages are staged; and a search for the session key and the salt.
9. **Replies:** one test for each row of R8, the message of 0 bytes by `DATA` and by `BDAT` among them, `StructureUnreadable` apart from a broken limit; one refusal for all recipients. A second refused large message gets `421` and a close; the bound itself and one byte more; staging that ends in the middle of a message, once by `DATA`, where the whole message counts, and once in the second of three chunks, where the second gets the failure's reply and the third `503 5.5.1`, and the second and the third count and the first does not; the cap on sealed size before the slot; a message that passes 52,428,800 bytes while staged; a reservation that fails; a key that went bad for the last of several accounts, with nothing sealed; a refused message uses up one of the three.
10. **`inv_6`, `inv_7`:** no key after staging leaves no file and no record; a canary scan of the log for every row of R8.
11. **Memory, on Linux:** 25 sessions in `DATA`, one of 50 MB in the slot, the rest sealing: the measured peak goes into the pull request. The same with 25 sessions of hostile mail (R6). A limit on locked memory below the need is refused at the start and is not met later.

## Cards

| Card | What this does |
|---|---|
| **New, `inkfold-pgp`** 🔴 (S) | The writer and the reader of R1, with test 1. First: it shows whether `inkfold-pgp` can offer R1. **The CTO pins RFC 9580 in `vectors/third-party/` before the card starts; the card checks R1 against it line by line before it merges. If the pinned text differs from R1 in any byte, the card stops** |
| **New, `inkfold-evp` and `edge-spool`** 🔴 (M) | The frames of R2 and its times, the directory, sweep, budget and system call of R3 and R4; tests 3, 4 and 7, its half |
| **T12c4b** 🔴 | The session's half: key, `Stage`, `ReadBack`, the budget for a network, the close at 52,428,800 bytes, test 7, the session's half of tests 3 and 4, and of test 2 what needs neither the guard nor sealing. It answers a message of 0 bytes itself, `554 5.6.0` (R8), without a staging connection. Needs the two above and the line `allow edge-smtpd inkfold-pgp` in `xtask/layers.txt` |
| **T12c4c** 🟡 | Slot, guard, classifier, the refusals of R8, the reservations of steps 6 and 7; test 5, and of test 2 that the guard is never called. Measures one check on Linux: memory and time. P9 of SCR-004 is accepted, so its deliverable 20 (result headers) falls away |
| T12c4d | Reads from staging (step 9), the key check of all accounts before the first `Record`; of test 2 the half on sealing, `EdgeSig` and `Commit`. Still blocked by what SCR-004 lists |
| **T12c4e** 🔴 | Deadlines, the cap of step 3a, replies, memory; tests 6, 9 and 10. A message must also be able to answer at the end of a chunk (R4): `ports::Message::piece` returns nothing today. `ports::Message::end` gives only *stored*, *no key* and *no room* today (*read*, `crates/edge-smtpd/src/ports.rs:53` to `:59`): it gains *refused content*, *refused by policy* and *failed* |
| T12c5b | Measures the peak of R6 on Linux (test 11) and sets the limit on locked memory |
| T44, T45 | Make `staging`; a volume that holds the sum of `spool_bytes` and `S`; refuse a host whose memory is too small |
| T31a | Test 8 |

**Amended on 2026-12-30 (ruled by the CTO, 2026-12-30; test installs only):** of test 7, which the row of T12c4b names, T12c4b does the half with the stand-in spool; the half that needs `edge-smtpd`, `edge-spool` and a `250` is T12c5b1's.

Answered: T12, OP-7, OP-8 and the part of OP-24 on the end of a message; the staging point of OP-28 and of O-26; the verbs of OP-25 that are for staging ("drop" is the close). **Overlap:** SCR-003 part a counts OP-7, OP-8 and OP-24 as its part f. Part f keeps only the rest of OP-24.

## Open points, with the CTO's rulings

*Ruled by the CTO after the check, and accepted with the request. O3's reading of INV-2 stays a working reading.*

| | Question | Ruling |
|---|---|---|
| **O1** | Is R1 the named construction? Three things are new: no recipient, a plaintext that is not a packet, header and salt kept apart | Accepted, for test keys only, with the check's conditions: the rule on sealing before the final tag, the three rules on the key (both in R1), and O9. Not reviewed by a cryptographer; it stays on the list for B6.9 |
| **O2** | One message whole in memory, above B1.3, and against ADR-019's "never holds a whole message in memory" (proposed) | Yes, one slot. It is not the stop-gap that was ruled out (Summary), but it has the same peak. The limit follows the larger figure of R6. The measurements of R6 are a condition of the first test message on a real host, not of this text |
| **O3** | Who may rule the reading of INV-1 and INV-2? | INV-1: a clarification by the CTO. INV-2: **a working reading, open with the CEO.** ADR-019 marks it as put to him (`:343`, `:374`), and no answer is recorded. Test keys only until he has answered |
| **O4** | The numbers of R4: an eighth, a quarter, the floor | Accepted as starting values. No traffic was measured. Slow senders from four networks can hold it all, and then small messages are refused too (R4) |
| **O5** | The times of R7 | 120, 480 and 60 seconds accepted as starting values. The 120 start at the end of the data. The guard's own time is known from T09, the rest of a check is not (R7) |
| **O6** | Blocked attachment: refuse, or mark and deliver? The spec has the list and no action | Refuse, for all recipients. **The CPO's confirmation is still owed;** the CTO's acceptance does not stand for it |
| **O7** | `StructureUnreadable`: permanent or temporary? | Permanent. A `451` would make the sender try for days with the same result. **Before real mail the guard is run over ordinary mail, to show that this refusal does not occur** |
| **O8** | Results only in the envelope (P9 of SCR-004) | Closed: P9 is accepted with SCR-004, part a. The row of R8 on the unclean header block stands, and deliverable 20 of T12c4c falls away |
| **O9** | R1 was written from memory. RFC 9580 is now pinned: `vectors/third-party/pgp/rfc9580.txt` (pull request 257) | A condition of O1: R1 is checked against it line by line before the `inkfold-pgp` card merges. If it differs in any byte, that card stops |
| **O10** | Keep messages of at most one chunk in memory (B2)? | Not in the first version |
| **O11** | One score and one refusal for all recipients, while thresholds are per account | Kept: B5.1 has the reject global |

## For the CTO

*Ruled by the CTO on 2026-12-30, after the delta review.* Places where the amendment had to choose, or where its first wording and another text differed.

1. **A failed chunk and SCR-029.** Rule 6 of SCR-029 stands whole (R4): in the failed state `BDAT`, `DATA`, `MAIL` and `RCPT` get `503`, and the state ends at `RSET`, `EHLO`, `HELO` or a refused *last* chunk.
2. **Row 34** and Amendment 1, point 2, of SCR-029 say that the store refuses a message at its end only. **Changed for one case:** a chunk in which staging ended (R4).
3. **R5.** The cap on sealed size comes before the slot, so its `452` wins over a refusal of content. All keys are checked before the first `Record`. The guard's own allocations cannot fail today, so its reservation is only a probe; T12c4c reports whether the guard can take its room from the caller.
4. **The 1,140 seconds** (R2, rule 7): value and ceiling are one, as for the connections of rule 8.
5. **Tests 5, 6, 9 and 10** are T12c4c's and T12c4e's, which hold their code. The `edge-spool` half of test 6 is T15l2's.
6. **`DATA` and the count of dropped bytes:** "the whole message" is the bytes handed on (SCR-029, rule 7).

## For the CEO

**One question. It is open; nothing here says that he agreed.**

> "While a message arrives, the edge keeps it encrypted on its disk under a key that exists only in the memory of the mail-receiving program, for the minutes until it is checked and passed on. Our rule INV-2 says the edge's own keys live only in the key program. May a key that is made for one message, never written anywhere, and wiped after it, live in the receiving program? Recommended: yes. Without it, incoming mail cannot be both checked and kept off the disk in readable form."

**Three things to tell him:**

1. While a large message is checked, the edge needs far more memory than the spec allows: by today's cautious figures about 0.85 GB for a small install. A VPS with 1 GB will not do; plan for 2 GB until a measurement on Linux says less. If that costs more, it is a spending decision.
2. Mail with a forbidden attachment (.exe, .js, .iso and so on) or a very high spam score is refused outright for all its recipients, and the sender gets an error. The CPO should confirm this.
3. The cipher is a known one used in a new place. It has not been reviewed by a cryptographer; that review stays owed before real mail.

## Not checked

- Nothing was built or run. That `inkfold-pgp` can offer R1 is not shown; the first card shows it.
- The memory of the guard is quoted from T12. No figure of R6 was measured, and none on Linux.
- RFC 9580 is pinned on `main`, `vectors/third-party/pgp/rfc9580.txt` (pull request 257); R1 has not been checked against that file line by line (O9). The independent check of the whole reproduced the RFC's own worked example (A.10) with its script and then got the five rows of R1; A.10 does not exercise AES-256, more than one chunk or chunks of 65,536 bytes. No stock reader has opened the staged bytes.
- ADR-008, ADR-016, T14 and T15 were read in part.
- How much of sender authentication runs after the end of the data (R7). T12 has 25 seconds at `MAIL` (`plan/tasks/T12.md:514`).
- SCR-004 and SCR-003 (part a) are accepted on `main`.

## The decision

The row of 2026-12-30 at the end of `docs/company/decisions.md`.
