# SCR-051: The bytes of the frames between the edge's processes

- Status: Parts 1 and 2 accepted by the CTO under the CEO's delegation, 2026-12-29, after two independent reads by Opus 5.6 and the CTO's read of the whole text. **Part 3 accepted by the CTO under the CEO's delegation, 2026-12-29.** It follows SCR-054 and SCR-056, both accepted on 2026-12-29. An independent check read it (Opus 5.6: "accept after two must-fixes"), then a delta read by the same checker ("accept after two must-fixes"). The fixes of both are in this text, and the CTO read the whole of Part 3 after them. `spec/SPEC.md` is not edited here
- Date: 2026-12-29
- Author: drafted for the CTO by an agent (Opus 5.6)
- Spec sections changed: B3, a new section B3.4; B2.4, one sentence (Part 2)
- Protected parts touched: no protected sentence changes. It leans on two protected parts (B0.9): B5.2 step 7 (what is signed) and the
  write order of B5.3 (when `250` may be sent). *Recommendation:* treat it as protected, with an independent check of the whole text first
- Human review needed: the CTO accepts it under the CEO's delegation. Part 2 carries what two keys sign: **not reviewed by a
  cryptographer** (B6.9), and that review stays owed before real mail
- Sources: B1.2, B1.3, B2.2, B2.4, B3, B4, B5.1 to B5.4 and B11.4; SCR-036 (decisions 1 to 8 and 13), SCR-042, SCR-044, SCR-050;
  T12 (OP-7, OP-24 to OP-28), T14 (OP-14), T15 (OP-9); T13 (a draft on a local branch: OP-2, OP-6, OP-7, OP-9, OP-10, OP-13, OP-17); finding
  R-19; `spec/crypto.md` (draft), O-13; ADR-019 (proposed); `main` at `1edbf70`; the check of this request ("the check" below), the second read, and the CTO's rulings on both, 2026-12-29. For Part 3 also SCR-052, SCR-054, SCR-055 and SCR-056, all accepted, and the check of Part 3 with the CTO's rulings on it, 2026-12-29

## Summary

`edge-smtpd` talks to two processes over Unix sockets, and no accepted text gives a byte of it. This request reuses the frame of
SCR-036 with a table of its own. **Part 1** is the common form. **Part 2** lets a session ask `edge-keyd` for a TLS 1.3 signature
and for a seal signature. **Part 3** lets a session hand a message of 1 to 100 sealed records to `edge-spool` in pieces of 64 KiB, and gives
its answer.

**Parts 1 and 2 can be accepted without Part 3** (the CTO's ruling). Their text for the spec, their tests and their decisions row stand alone below. **Part 3 was accepted later the same day.** The order of its parts is that of the spool file
(SCR-056, accepted). **The seal key signs nothing before O-13 is ruled,** whatever is accepted here.

*Measured* is a result of the programs of the check or of the second read. *Observed* was read in a source. *Worked out* is a sum or a step of logic. *Judgment* is an opinion. *Recalled* is memory. Bytes are
hexadecimal. D is `00 01 … 0f`, A is `a0 a1 … af`, H is `00 01 … 1f`.

## What the texts say today

| Text | Where |
|---|---|
| "edge↔vault and IPC frames (`no_std`)", `postcard` | B4, line 349 |
| "edge processes ↔ each other over Unix sockets" | B2.2, line 248 |
| "edge-smtpd ──UDS──► edge-keyd (TLS, DKIM, edge-seal, submission keys)" and "UDS sealed frames" to `edge-spool` | B3, lines 286 and 287 |
| "it may only request seal signatures, at no more than twice the accepted-message rate. DKIM signing and submission-key decapsulation are served only to `edge-out`'s UID (`SO_PEERCRED`). All requests are rate-limited and audited." | B2.4, line 270 |
| "**The IPC frames** of B4 (T15, OP-9), and whether decision 13 binds them." is left open | SCR-036, "What this does not settle" |

## Part 1: the common form

**What sections 1 to 5 say about the frames of `edge-spool`, their limits and their budgets belongs to Part 3 and is not accepted with Part 1.** Only the reservation of their numbers is.

### 1. Header and body: SCR-036, with another table

**A frame is `u32 len | u8 type | body`. SCR-036, decisions 1, 2, 5, 6, 7 and 13 hold here word for word:** `len` is big-endian and counts the
type byte and the body; the body is the fields in order in the measured `postcard` form; an account is 16 bytes; one value has one form,
which the reader checks by encoding again and comparing; every count has a limit. The numbers and limits of this request are a table of their own.
B5.3 and the EVP table do not change. A writer refuses a frame outside the limits of its own type, not only above the largest.

| Option | Result |
|---|---|
| **(a) The same five bytes, a second table (recommended)** | One splitter, one budget and one fuzz target. In `crates/inkfold-evp/src/frame.rs` the function `limits`, the constant `LARGEST_LEN` and the direction bit become values that the reader passes in. No EVP byte changes |
| (b) New rows in SCR-036's table | Edits a protected text, and gives the link to the vault numbers that it must never accept |
| (c) A form of its own | A second parser for untrusted bytes, for no gain |

*Judgment*, high confidence. What would change it: a measured cost of the second encoding for each piece.

### 2. The numbers

**The highest bit says who speaks: 0 is the session, 1 is the daemon.** `edge-keyd` has the numbers from `0x11` and `0x91`, and `edge-spool` those from `0x21` and `0xa1`. No number means two things on any link of the edge, so a frame on
the wrong socket is unknown there. *Reserved* has the meaning of SCR-036, decision 3: until a request that gives the frame its bytes is accepted, a reader treats the number as unknown. **All numbers of `edge-spool` are reserved until Part 3 is accepted.**

**`serde` has no form for an array of 64 bytes** (*measured* with 1.0.230: it does not compile). In the code `edge_sig` is two arrays of 32 bytes, one after the other. The bytes on the wire are the same 64 (*measured*), with no length in front.

### 3. The limits

- `len` counts the type byte. The tables of sections 7 and 10 give the limits of each frame, *worked out* from the sizes that SCR-036 measured, and its worst size in memory ("decoded"; decision 13, rule 4), beside a small fixed amount.
- **Each reader, one for each socket and direction, knows only its own rows.** It refuses a `len` above its own largest at four bytes.
- **Each frame has a fresh `Budget`,** as large as the largest frame of its reader: 57 bytes for a request to `edge-keyd`, 519 for its answer, and 6 for an answer of `edge-spool`. The messages to `edge-spool` have one budget for the connection (section 11).
- **Two counts are not implied by `len`, and are checked by themselves:** `transcript_hash`, at most 48, and `routing`, at most 65,418. With short numbers beside them, 50 and 65,438 bytes still fit the largest `len`.

### 4. Who may speak

- **Both are stream sockets.** The spec names no kind. *Judgment*: SCR-036's length field is made for a stream.
- **The daemon asks the kernel for the peer's UID before it reads a byte** (`SO_PEERCRED`). A UID without a role: it closes, and writes nothing. No frame
  has a field that says who asks. For `edge-keyd` this is B2.4 and B5.4. `SignTls` and `SignSeal` are for `edge-smtpd` only.
- **The session speaks first.** A daemon only answers. It never sends a frame unasked.
- **There is no greeting and no version.** Both ends come from one release (*judgment*; no text says it). After an update that is only half done, an unknown frame closes the connection,
  and the mail is refused for now.

### 5. What a reader does with a broken or unknown frame

**It closes the connection and answers nothing,** in this order, which is that of SCR-036 and of the code of T15c:

1. `len` is 0 or above the reader's largest;
2. the type is unknown, reserved, or of the other direction;
3. `len` is outside the limits of the type;
4. the body does not decode, is not the one form, has a count above its limit, or has a `code` that its table does not list.

Points 1 to 3 come before any byte of the body. The `Budget` is charged before each read, as in T15c's code, and a budget that is used up closes the connection too.

A frame, once begun, has a deadline; so have the session's wait for an answer and the daemon's writing of one (section 6). They are settings; no number is given here (T12, OP-23; T13, OP-13). **For the session, every close without the answer it waits for is a failure of ours:
never `250`, never a plaintext record.** No log line, error or `Debug` text holds a field of a frame (INV-7).

## Part 2: the session and `edge-keyd`

### 6. The conversation

One request, one answer, then perhaps the next request on the same connection. At most one request is open, so an answer needs no number. **That holds only with these rules. The session sends no request before it has read the whole answer to the last one. An answer that no request is open for, and an answer of a type that does
not belong to the open request, count as broken frames: `SignTls` is answered by `TlsSignature` or `Refused`, `SignSeal` by `SealSignature` or `Refused`. When the deadline of an answer passes, the session closes the connection and never reads from it again. The daemon reads no further request before it has written its answer, and that write
has a deadline too; when it passes, the daemon closes.** Bytes of a second request that come early wait unread and are no fault of their own.

*Why* (*measured* by the second read): a caller that gave up on one request, kept the connection and sent another read the signature of the first digest as the answer to the second. The frame is valid, so no reader finds it, and the record would get a wrong seal and its `250`. And a caller that writes and never reads holds a daemon
without a write deadline for ever (macOS).

An idle connection may stay open. A session that wants two at once opens two connections; how many the daemon allows is its setting.

### 7. The two requests

| `type` | Frame | Fields, in order | `len` | Decoded | Largest count |
|---|---|---|---|---|---|
| `0x11` | `SignTls` | `scheme: u16`, `transcript_hash` (byte string) | 35 to 53 | 50 | 48 |
| `0x12` | `SignSeal` | `seal_epoch: u32`, `digest: [u8; 32]` | 34 to 38 | 36 | |
| `0x91` | `TlsSignature` | `signature` (byte string, not empty) | 3 to 515 | 512 | 512 |
| `0x92` | `SealSignature` | `edge_sig: [u8; 64]` | 65 | 64 | |
| `0x9f` | `Refused` | `code: u8` | 2 | 1 | |

`0x13` and `0x93` are reserved for a DKIM signature and its answer, `0x14` and `0x94` for opening a submission and its answer. 512 bytes is the length of an RSA-4096 signature (*worked out*); the key's type is open (O-42). *Judgment*.

**`SignTls` asks for the server's signature in a TLS 1.3 handshake, and for nothing else.** `scheme` is the TLS number of the signature scheme. `transcript_hash`
has 32 or 48 bytes. **The daemon builds the signed bytes itself:** 64 bytes `20`, the 33 letters `TLS 1.3, server CertificateVerify`, one byte
`00`, and the hash (*observed* in `rustls` 0.23.49, `src/tls13/mod.rs`): 130 or 146 bytes. The UID selects the key. **The key of `edge-smtpd` serves port 25 and nothing else.**
No other process and no EVP certificate uses it, and it makes no other signature, except on the request for its own certificate, which `edge-smtpd` can never ask for. How that request is made is T13, OP-8. Its certificate holds only the names under which port 25 is served, and never a name under which `edge-public` or `vault-core` serves
content. Answering an ACME challenge is not serving content. The daemon cannot enforce the names; the card that gets the certificate (T48) does.

- *Why the hash and not the message.* R-19 asks that "`edge-keyd` builds the signed bytes from typed fields". `rustls` hands its signer the whole message. The signer in the
  session checks the first 98 bytes, strips them and sends the rest. With the hash alone, there is no request that can ask for another kind of signature.
- *Not taken:* to send the message and check it in the daemon (T13, OP-9). Equally safe, but the check can be forgotten.
- **The spec contradicts itself here (R1).** B2.4: "it may only request seal signatures". INV-2 keeps the TLS key in `edge-keyd`, B3 draws the line,
  and B11.6 wants a "rustls signer over IPC". *Recommendation:* yes, `edge-smtpd` may. INV-2 leaves no other way to do STARTTLS.

**What a taken-over session can do with `SignTls`** (not reviewed by a cryptographer). Whoever has taken over `edge-smtpd` can finish full TLS 1.3 handshakes as the port-25 server, from any machine, for as long as it reaches the daemon. It never gets the key. A signature
covers one handshake with the client's fresh random value in it, so it cannot be made ahead (*recalled*).
**It can go on after it has lost the daemon.** TLS 1.3 has resumption: a client that holds a ticket is served again without a certificate signature, until the ticket ends (*recalled*: at most seven days). A taken-over session can hand out tickets of its own in every handshake that it finishes, whatever our settings say, and pose as the
server to those clients until the tickets end. A new key does not end them. The daemon signs any hash, so the harm is what the certificate says. If port 25 shared a key, or a certificate name, with `edge-public`, that session could also pose as the MTA-STS policy host, the WKD host and
the password-message page. If it were the key of the EVP certificate, it could pose as the edge to the vault wherever the edge is the TLS server. That is why the key serves port 25 alone. That session reads all inbound mail anyway: "a live edge compromise" is a residual risk of B2.5.

**Port 25 gives out no session tickets and resumes no session** (ruled by the CTO; not reviewed by a cryptographer). *Why:* the tickets or their keys would lie in `edge-smtpd`, and whoever takes it over would also get those of the honest handshakes before. The rule takes these away. It does not stop the tickets that a taken-over session makes
itself. *The cost:* a full handshake, and a signature, for each connection. *In `rustls` 0.23.49* (*observed*, `src/server/builder.rs`, `handy.rs` and `tls13.rs`): the default is 2 tickets and a store of 256 sessions. So `send_tls13_tickets` and `max_tls13_tickets` are set to 0, `session_storage` is set to `NoServerSessionStorage`, and the
ticketer stays the default, which makes none. To give no store is not enough, because the default is one.

**TLS 1.2 is not served, and never through `SignTls`.** Its signed bytes have another form (*recalled*). A sender that has only TLS 1.2 cannot use STARTTLS, and may then send in the
clear. T12, OP-26, leans to offering it. *Ruled by the CTO:* it stays out. Whether it stays out for real mail is to be ruled before real mail; it would then get a frame of its own.

**`SignSeal` asks for the edge seal of one record.** `digest` is the 32-byte BLAKE3 hash of B5.2 step 7. The session computes it over the bytes that it sends.
`seal_epoch` is the epoch that went into the hash. The daemon cannot check that.

**What a taken-over session can do with `SignSeal`** (not reviewed by a cryptographer). **It can get the current key's signature over any 32 bytes: a record for any account, with any routing and any epoch written in it, and signatures to be used later.** The daemon cannot see an account or an epoch in 32 bytes, and cannot see that they are a hash at
all. **Until the break-in is noticed and the key is changed, nothing bounds what such a signature says.** Three things bound it after that, or for other objects. The key is that of the daemon's current epoch, so a record that names another epoch fails under that epoch's key. **For this every new epoch must have a new key.** Once it is known, clients distrust the whole affected epoch (B5.1), honest mail in it included. And a label keeps the signature from
passing for another object, once O-13 is ruled that way.

- **What the daemon signs is not fixed here.** O-13 is open: the bare hash, or a label in front of it. The label would be the daemon's to add, so the frame is the same under O-13's options (a), (b)
  and (c). It is not the same if R-19's sentence, "`edge-keyd` builds the signed bytes from typed fields", is taken to mean that the daemon makes the hash itself. **No daemon signs with the seal key before O-13 is ruled.** Until then it answers every `SignSeal` that would get a signature with code 4 (*judgment*). With a bare hash a taken-over session could pass off
  the hash of another object (R-19).
- *For whoever rules O-13:* the daemon can put its own epoch beside the label in front of the digest. The frame already allows it, and the epoch in the signature is then the daemon's word and not the session's. *Judgment*, not reviewed by a cryptographer.
- *Not taken:* to send the record and hash it in the daemon. Up to 512 MiB for each message would pass through the process that holds the keys. It would
  prove nothing more, since the session chooses all the bytes either way (*judgment*).
- One request for each record: a message to 100 accounts needs 100. The spec's "twice the accepted-message rate" would refuse the mail of a message to three accounts, and the daemon cannot see that rate (R-19; T13, OP-13).
  So the sentence of B2.4 changes its unit now, and T13 brings the figure.
- *Where the session learns the epoch* is open. *Recommendation:* the signed configuration.

### 8. The order of refusals in `edge-keyd`

| # | Refused | Answer | The connection |
|---|---|---|---|
| 1 | a UID without a role; too many connections of its role | none | closes |
| 2 | a broken or unknown frame (section 5) | none | closes |
| 3 | a request that is not the caller's | `Refused` 1, not allowed | closes |
| 4 | more requests than its limit allows. Every whole request counts, refused ones too | `Refused` 2, over the limit | stays |
| 5 | a `scheme` that is not on the daemon's fixed list for its key (below); a hash that fits the frame and has neither 32 nor 48 bytes; a `seal_epoch` that is not the daemon's | `Refused` 3, wrong value | stays |
| 6 | the audit entry cannot be written, or signing fails | `Refused` 4, failed | stays |

**The fixed lists:** for an ECDSA P-256 key `0x0403` only; for an RSA key `0x0804`, `0x0805` and `0x0806` only; for Ed25519 `0x0807` only. The PKCS #1 v1.5 and SHA-1 schemes are never on one, since TLS 1.3 forbids them here. The numbers and the ban agree with `rustls` 0.23.49, `src/enums.rs` (*observed*). Another type of key needs a list of its own first.

Every request counts in the audit before its answer leaves. Whether that is an entry or a count for each caller and minute is T13, OP-14. Requests over the limit are only ever counted. **If the audit cannot count a request, the answer is code 4, whatever else is wrong with it.** After a request that is not the caller's the connection closes all the same. A code says no more than the table. The session
never tries another scheme.

## Part 3: the session and `edge-spool`

**Accepted 2026-12-29.** The order of the parts and of their lengths is that of the spool file, by SCR-056, decision 1: `pkesk`, `envelope`, `seipd`, `previews`, and `edge_sig` behind them. One order holds in the file and on the socket.

With Part 3, what sections 1 to 5 say about the frames of `edge-spool` is accepted too, and its numbers are no longer reserved. Where those sections and the row for Parts 1 and 2 speak of Part 3 as open, they show the state before it.

### 9. Why in pieces: the sum

B1.3: "RSS ≤ 96 MB + 1.5 MB × sessions", for the whole edge. With five accounts there are min(300, 20 + 5) = 25 sessions, so 133,500,000 bytes.
*Worked out:*

| | Whole record in one frame | Pieces of 256 KiB | **Pieces of 64 KiB** |
|---|---|---|---|
| Held for the frames of one session | 67,108,864 on each side for the largest bucket: **134,217,728** | 1,835,032 | **458,776** |
| 25 sessions | far above | 45,875,800 | **11,469,400** |
| 270 sessions, the most that 250 accounts give (budget 501,000,000) | far above | 495,458,640 | **123,869,520** |

**One large record in one frame passes the whole budget of a five-account edge.** So the memory bound needs pieces. The last column counts what the merged code allocates at most in writing and in checking a frame (*measured*: 196,624 and 196,608), and the arrived frame of 65,544. The column before it is *worked out* the same way.

**The session also keeps the envelope.** It is sent before `seipd` and hashed after it (section 10). So one session holds up to 458,776 + 1,048,576 = **1,507,352 bytes** (*worked out*; the same number as in SCR-056, decision 5): 7,352 above the 1.5 MB of B1.3. The budget is for all sessions together: 25 take 37,683,800 of
133,500,000, and 270 take 406,985,040 of 501,000,000. **The number rests on the bound of 1,048,576 bytes on `pkesk` and `envelope` together** (quoted from SCR-054, decision 3, accepted; there it is *judgment*). The spool refuses more at `Record`
(section 11, line 4), but by then the session has the envelope in memory. So the session keeps the same bound itself: it counts the envelope's length before it takes the memory for it, and gives up a message whose `pkesk` and `envelope` would pass 1,048,576 bytes. No `Record` goes out for that record. If records of the message were sent already, it closes the connection. For T12, OP-24: such a message fails the same way at each try and nothing of it is stored, so nothing in this request forbids a permanent reply; OP-24 decides. `previews` and the staging of the message are not in it.

256 KiB is more than a session's 1.5 MB, and 64 KiB takes 31% of it, without the envelope. A reader that compares while it encodes, which SCR-036, decision 7, allows, would need no second buffer. The check takes about 0.06 ms for each piece in a release build, about 0.07 s for the largest record (*measured*).
**A piece holds at most 65,536 bytes** (*judgment*; it is also the encryption chunk of `inkfold-pgp`). 256 KiB is the number of AF-03 for the vault link and is not needed here.

### 10. The conversation

| `type` | Frame | Fields, in order | `len` | Decoded | Largest count |
|---|---|---|---|---|---|
| `0x21` | `Record` | `delivery_id: [u8; 16]`, `account`, `routing` (byte string), `seal_epoch: u32`, `pkesk_len: u32`, `envelope_len: u32`, `seipd_len: u32`, `previews_len: u32` | 39 to 65,479 | 65,470 | `routing` 65,418, the writer's bound (SCR-056, decision 6). `pkesk_len` + `envelope_len` at most 1,048,576 (SCR-054, decision 3): not a limit of the frame, but line 4 of section 11 |
| `0x22` | `Piece` | `bytes` (byte string, not empty) | 3 to 65,540 | 65,536 | 65,536 |
| `0x23` | `EdgeSig` | `edge_sig: [u8; 64]` | 65 | 64 | |
| `0x24` | `Commit` | none | 1 | 0 | |
| `0xa1` | `Stored` | none | 1 | 0 | |
| `0xaf` | `Refused` | `code: u8` | 2 | 1 | |

Only `edge-smtpd` may send these. No text says that `edge-spool` checks the UID; it is new here (*judgment*), so that no other process of the edge can put mail in the spool.

**One connection carries one message:**

```
Record, Piece × k, EdgeSig      for each record, 1 to 100 times
Commit
                                Stored, or Refused
```

1. **`Record`** begins a record. The four lengths are those of `VspHeader.lens`, in that order.
2. **`Piece`** carries the parts, joined in the order of the file: `pkesk`, `envelope`, `seipd`, `previews`. **Every piece holds exactly the smaller of 65,536 and what is left of the
   record.** So a record of S bytes has S ÷ 65,536 pieces, rounded up, and none if S is 0. A piece may cross from one part into the next.
3. **`EdgeSig`** ends a record, after its last byte, as in the file.
4. **`Commit`** ends the message. The spool then stores all records as one, by SCR-050.
5. **`Stored` is sent only when that commit is durable.** It is the only thing that allows `250`.
6. **`Commit` is the last frame that the spool reads.** Bytes behind it stay unread and change nothing: the commit runs to its end and its answer is sent. The next message takes a new connection.

**A connection that ends before `Commit` abandons the message,** and the spool removes all of it. There is no frame to cancel. After `Commit` was read the spool finishes, whoever
is still there: a commit that is durable is never undone. If the session does not see the answer, the sender gets no `250` and may bring a second copy; SCR-042, change 4, accepts that.

**What may be stored without a `Stored`.** After code 1, 2 or 4 nothing of the message is stored. After code 3, and after a connection that ended once `Commit` was sent, it is stored whole or not at all (*modelled* by the check), and the session cannot know which. So it gives no `250`, no reply that refuses the message for good,
and does not hand the message over again by itself: with new ids that would make a second copy, and SCR-042 accepts one only from a sender who saw no `250`. Which temporary reply it gives is T12, OP-24.

**The spool may refuse early,** and at the latest instead of `Stored`. So the session waits for an answer and for room to write at the same time, never one after the other. Both waits have a deadline. (*Measured*, on macOS only: a session that looked for an answer between two blocking writes hung until the daemon closed.) `Stored` before the session has sent `Commit` counts as a broken frame.
A refusal is sent after the undo (SCR-050, section 3). The spool then closes when the session does, or at a deadline.

**The spool checks two sums and no single length:** the four together, and `pkesk` with `envelope`. Two lengths that are exchanged can pass both, and the trailer, unseen (SCR-056, decision 1). So the session compares the length of each part that it sent with the field of that name in the `Record` it sent, before it sends `EdgeSig`. If one differs, it closes the connection.

| Exchange | Who notices |
|---|---|
| In the session, any two | The session, before `EdgeSig` |
| In the codec | Test 8, by its literal bytes. A round trip alone would not |
| In the spool, from the frame into `lens` | At run time nobody on the edge, unless the spool's writer finds more than 1,048,576 bytes under `pkesk` and `envelope`. The test with files 1 and 3 of SCR-056 |
| Later | The vault by that same bound, or else `fsck` or the client, when the signature does not verify. The edge then has no copy. No byte is lost, but the parts are cut in the wrong places |

**Why the signature comes last, and the lengths first.** B5.2 step 7 hashes `LP(pkesk) ‖ LP(seipd) ‖ LP(envelope) ‖ LP(routing) ‖ epoch`, with the length in front of the bytes. SCR-056 leaves that order as it is, and it is not the order of the parts here. So the session keeps the envelope in memory until `seipd` is hashed. And a session that seals and hashes in one pass must know `pkesk` and the length of
`seipd` before the first byte of `seipd`. The signature is the only field that it learns later (*worked out*). So the session has read the whole message once, from its staging, before
the first `Record`: `routing` holds `size_bucket`, and the envelope, which now goes out before the body, holds `content_sha256` (B5.2), computed before padding and encryption (SCR-056, decision 2). T12, OP-7, already needs that for the guard.

| Option | Result |
|---|---|
| **(a) Lengths first, signature last (recommended)** | The session never holds the sealed body, only the envelope. The spool sees the size, and can refuse it, before the bytes. The signature reaches the spool after the parts, where the file has it |
| (b) The signature first, beside the lengths | The session must hold 64 MiB, or store the sealed record elsewhere and read it back, before it can begin |
| (c) Lengths and signature last | The spool cannot refuse by size, and the hash needs the length early all the same |
| (d) The spool computes the hash | The session would then sign what another process says, and the seal would no longer show that the session saw these bytes |

*Judgment*, high confidence for pieces, medium for the order.

**The length of `seipd` can be told in advance.** *Measured* by the check with `seal_message`, for 1,255 lengths from 0 to 4 MiB and two texts for each: it depends on the length of the text alone. For a text of n bytes, let p(b) = b + ⌊b ÷ 65,536⌋ + 1, 2 or 5, where the last number is for a rest of b ÷ 65,536 below 192, below 8,384, or
more; inner = 1 + p(6 + n); and c = inner ÷ 65,536, rounded up. The length is 1 + p(36 + inner + 16c + 16). That is `main` without padding, and no card builds on it. **With the padding of SCR-052 the length is exactly the size of the smallest bucket that holds the message,** one of eight numbers (SCR-056, decision 4).

**What (a) asks of the spool.** Nothing that SCR-056 does not already ask. `Record` has every field of the file's header but `ver`, which is fixed, the pieces are its parts in its order, and `EdgeSig` is what follows them. So `edge-spool` writes each record once, as it arrives, and never goes back in a file. Card T14d builds that order. **The spool's half is
built after T14d.**

### 11. The order of refusals in `edge-spool`

| # | Refused | Answer |
|---|---|---|
| 1 | a UID that is not `edge-smtpd`'s; too many connections | none, closes |
| 2 | a broken or unknown frame (section 5), or a deadline that passes before `Commit` was read | none, closes, and the message is undone |
| 3 | a frame out of order: `Piece` or `EdgeSig` without an open record, a piece of another size than section 10 gives, `EdgeSig` before the last byte, `Record` or `Commit` inside a record, `Commit` without a record (the crate's `BadRecord` for it is never reached) | none, closes, and the message is undone |
| 4 | at `Record`, before a piece is read: a 101st record, `pkesk_len` + `envelope_len` above 1,048,576 (SCR-054, decision 3), or four lengths that add up to more than 75,497,472 (SCR-044, decision 7) | `Refused` 4, bad record |
| 5 | at `Record`: the message's lengths add up to more than 536,870,912 (B5.1; SCR-050, section 5) | `Refused` 1, no room |
| 6 | the ids are in use, in the spool or in this message | `Refused` 2, name in use |
| 7 | the spool's limit or a full disk | `Refused` 1, no room |
| 8 | the spool has stopped, or the disk reports an error. **This line goes before lines 6 and 7:** a spool that has stopped answers code 3, also if a full disk stopped it | `Refused` 3, failed |

Sums are made in 64-bit numbers. Lines 4 and 5 look at the frames alone and keep their code also when the spool has stopped; no `Commit` was read, so nothing is stored. Lines 6 to 8 come when the spool finds them. After code 3 the records may still be there at the next start (SCR-050, row D15), so the session never says that
nothing was stored (section 10). Code 1 is row 34 of SCR-029. The replies for the other codes are T12, OP-24.

**A stopped spool.** The rule is that of SCR-054, decision 4: `edge-spool` reports the stop once, exits with an error and starts again. It does not open the spool again in the same process. The next start settles the messages (B5.3). For the sessions:

- One that can still be answered gets code 3. A connection on which no `Record` has come is closed without an answer. For every other the connection closes, and that close counts as section 10 says: before `Commit` was sent nothing is stored; after it the message may be.
- A commit that has succeeded gets `Stored`, also if the spool stopped behind it. Whether the spool has stopped is asked after every failure, and after every message that was given up, also when no call reported anything: a removal that fails while a message is dropped stops the spool in silence. It is never asked between a commit that succeeded and its `Stored`.
- A stop can be met first on this side, in a `create`, a `write`, a `finish`, a `commit` or the dropping of a message, while the link is idle. So the listener tells the process, as SCR-054 has the link's port do, and one place reports the stop for both.
- From the stop on, `edge-spool` takes no new connection and reads nothing more from any session, and the link is dropped. It waits only for answers that are being written, or can be, and no longer than one deadline for writing an answer, counted from the stop (*judgment*; SCR-054 names no time). It waits for no call into the spool: a commit that hangs on the disk does not hold the exit. So the process is ended outright, and not by waiting for its threads.
- A thread that the kernel holds in a disk call may keep the process, and its lock on the spool directory, after the exit was asked for (*recalled*, Linux; not measured). A start that finds the spool locked ends with an error and is tried again, like any failed start. It never works beside the old process.
- **Here section 10, point 6, has its limit.** A commit of another message that is still running at a stop fails, or is cut off by the exit, and its session may see only the close. For the files that is a crash, which SCR-050 covers.

**The budget.** One `Budget` for the connection, of 543,557,928 bytes (*worked out*: 536,870,912 of parts; at most 8,291 pieces with 8 bytes around each;
100 `Record` frames of 65,483; 100 `EdgeSig` frames of 69; `Commit`, 5; and one more `Record` frame, so that a 101st is answered with code 4 and not cut off). A record has at most 1,152 pieces (*worked out*). No message can use the budget up: 100 `Record` frames of that length need lengths of 2^28 and more, and those get code 4.

**The time.** Every wait for the other side has an end; all these deadlines are settings.

- **`edge-spool`** has one for the arrival of each next whole frame, the first `Record` included, counted while the spool waits for it, and not while it writes, syncs or waits for a lock; one for the whole message, from the first `Record` to `Commit`; one for the writing of its answer; and one for the close after the answer. **When one of the first two
  passes, it closes the connection and undoes the message.**
- **The session** has one for its wait for an answer and one for its wait for room to write. When one passes, it closes the connection and gives no `250`.
- The disk has none: a sync that never returns holds the lock, and with it every message. The sessions then leave at their own deadlines.

The limit on connections of line 1 must not be below the sessions of B5.1, min(300, 20 + N).

Without the first two a stalled session keeps its bytes in the spool without end: 25 sessions of 512 MiB hold 13.4 GB, and the spool has 8 GB (*worked out*). T12, OP-23, is a limit inside the session, and a
daemon cannot rely on its caller for it.

## Worked example

**Part 2.** For the scheme `0x0403` and the hash H; and for the epoch 16,909,060, `84 86 88 08`, and the digest H:

| Frame | Bytes |
|---|---|
| `SignTls` | `00 00 00 24` `11` `83 08` `20` H |
| `SignSeal` | `00 00 00 25` `12` `84 86 88 08` H |
| `TlsSignature`, the smallest: the signature is `aa` | `00 00 00 03` `91` `01 aa` |
| `TlsSignature`, the largest: 512 bytes of `55` | `00 00 02 03` `91` `80 04`, then `55` 512 times |
| `SealSignature`, if the signature is `55` 64 times | `00 00 00 41` `92`, then `55` 64 times |
| `Refused`, over the limit | `00 00 00 02` `9f 02` |

**Part 3.** One record, that of SCR-056's file 1. 143 bytes from the session. The spool makes the 172 bytes of file 1 from them.

| Frame | Bytes |
|---|---|
| `Record` | `00 00 00 2f` `21` D A `05 c1 c2 c3 c4 c5` `84 86 88 08` `03` `04` `05` `00` |
| `Piece` | `00 00 00 0e` `22` `0c` `11 12 13 31 32 33 34 21 22 23 24 25` |
| `EdgeSig` | `00 00 00 41` `23`, then `55` 64 times |
| `Commit` | `00 00 00 01` `24` |
| the answer: `Stored`; or `Refused`, no room | `00 00 00 01` `a1`; or `00 00 00 02` `af 01` |

## Proposed text for Parts 1 and 2

It stands without Part 3.

**B3, a new section after B3.3:**

> ### B3.4 Frames between the edge's processes
>
> The frames of this section pass between `edge-smtpd` and `edge-keyd`, over a Unix stream socket. The daemon takes the peer's UID from the kernel before it reads, and closes without a word if that UID has no role. The daemon only answers.
>
> A frame has the header, the encoding, the one form for each body and the order of checks of an EVP frame (B5.3), with the types and limits below. A type below `0x80` goes to the daemon, and one from `0x80` on comes from it. A reader also refuses, before it reads the type, a `len` above the largest that it accepts:
> 53 for the daemon, 515 for the session. A writer keeps to the limits too. Every byte string has the largest count given here. An unknown frame, a broken frame and a `code` that is not in the table close the connection without an answer.
>
> | Type | Frame | Fields | `len` |
> |---|---|---|---|
> | `0x11` | `SignTls` | `scheme: u16`, `transcript_hash`: a byte string of at most 48 | 35 to 53 |
> | `0x12` | `SignSeal` | `seal_epoch: u32`, `digest: [u8; 32]` | 34 to 38 |
> | `0x91` | `TlsSignature` | `signature`: a byte string of 1 to 512 | 3 to 515 |
> | `0x92` | `SealSignature` | `edge_sig: [u8; 64]` | 65 |
> | `0x9f` | `Refused` | `code: u8`: 1 not allowed, 2 over the limit, 3 wrong value, 4 failed | 2 |
>
> `0x13`, `0x14`, `0x93` and `0x94` are reserved for DKIM signatures and for opening submissions, and `0x21` to `0x24`, `0xa1` and `0xaf` for the frames to and from `edge-spool`. They count as unknown until they are given their bytes. No number of the EVP
> table is used here.
>
> **The turn.** One request is open at a time on a connection. `SignTls` is answered by `TlsSignature` or `Refused`, and `SignSeal` by `SealSignature` or `Refused`. Any other answer, and an answer without an open request, is a broken frame. The daemon reads the next request only after it has written its answer. A frame that has begun, the wait for
> an answer and the writing of an answer each have a deadline. The side whose deadline passes closes the connection and does not use it again. A session that gets no seal signature stores no record and gives no `250`.
>
> **`edge-keyd`.** `SignTls` and `SignSeal` are for `edge-smtpd` only. For `SignTls` the daemon signs 64 bytes `0x20`, `TLS 1.3, server CertificateVerify`, a zero byte and the hash, and never anything else, with a key that serves port 25 only. That key's certificate holds only the names under which port 25 is served. Port 25 gives out no
> session tickets and resumes no session. The schemes are `0x0403` for an ECDSA P-256 key, `0x0804`, `0x0805` and `0x0806` for an RSA key, and `0x0807` for an Ed25519 key; another type of key needs its own list here first. For `SignSeal`, `digest` is the hash of B5.2 step 7, and every epoch has a new key. The seal key signs nothing until this
> specification fixes the exact bytes that it signs. Until then the daemon answers every `SignSeal` that would get a signature with code 4.
>
> A request that is not the caller's gets code 1, and the connection closes. A request over the limit gets code 2. A hash that fits the frame and has neither 32 nor 48 bytes, a scheme that is not on the list of the daemon's key, and a `seal_epoch` that is not the daemon's get code 3. One that could not be audited or signed gets code 4. They are
> checked in this order, but a request that the audit cannot count always gets code 4.

**B2.4,** in the line on `edge-keyd`, in place of "it may only request seal signatures, at no more than twice the accepted-message rate.":

> it may only request TLS 1.3 server signatures and seal signatures. Each has a limit of its own, which is a setting. The limit on seal signatures counts records and not messages: a message needs one for each recipient account, up to 100.

## Proposed text for Part 3

Added to B3.4; the reservation of the numbers of `edge-spool` then goes. The order of the four lengths and of the parts is that of SCR-056's text for B5.3.

> The first sentence becomes: The frames of this section pass between `edge-smtpd` and `edge-keyd`, and between `edge-smtpd` and `edge-spool`, each over a Unix stream socket. What is said of the daemon holds for each of the two. The largest `len` is 65,540 for `edge-spool` and 2 for the session that reads its answers. "The turn" is for `edge-keyd` only.
>

> | Type | Frame | Fields | `len` |
> |---|---|---|---|
> | `0x21` | `Record` | `delivery_id: [u8; 16]`, `account`, `routing`: a byte string of at most 65,418, `seal_epoch: u32`, `pkesk_len`, `envelope_len`, `seipd_len`, `previews_len`: `u32` each | 39 to 65,479 |
> | `0x22` | `Piece` | `bytes`: a byte string of 1 to 65,536 | 3 to 65,540 |
> | `0x23` | `EdgeSig` | `edge_sig: [u8; 64]` | 65 |
> | `0x24` | `Commit` | none | 1 |
> | `0xa1` | `Stored` | none | 1 |
> | `0xaf` | `Refused` | `code: u8`: 1 no room, 2 name in use, 3 failed, 4 bad record | 2 |
>
> **`edge-spool`** takes messages from `edge-smtpd` only. One connection carries one message: for each of 1 to 100 records `Record`, its pieces and `EdgeSig`; then `Commit`. A frame out of this order closes the connection without an answer. The pieces are `pkesk`, `envelope`, `seipd` and `previews`, joined in this order, which is that of the spool file (B5.3); each piece holds the smaller
> of 65,536 bytes and what is left of the record, and a record of 0 bytes has none. At `Record`, a 101st record, `pkesk_len` and `envelope_len` that add up to more than 1,048,576, and four lengths that add up to more than 75,497,472 get code 4; lengths of the whole message above 536,870,912 get code 1. All are decided on the `Record` frames alone, before a piece of that record is read or a file for it is made, in 64-bit numbers.
>
> `Stored` is sent only when all records are durably stored (B5.3), and only `Stored` allows `250`. The session counts a `Stored` before its `Commit` as a broken frame. A refusal may come at any time before `Stored`, after what was written is undone. If the spool has stopped, it cannot undo, and the next start settles the
> message (B5.3). After code 1, 2 or 4 nothing of the message is stored. If the spool has stopped, the code is 3, whatever stopped it; only what is decided on the `Record` frames alone keeps its code. A commit that succeeded is still answered with `Stored`. After code 3, and after a connection that ended once `Commit` was sent, the message may be stored: the session gives no `250`, no reply that refuses
> the message for good, and does not hand the message over again by itself. When the spool has stopped, `edge-spool` reports it once, exits with an error and starts again; it does not open the spool again in the same process. It first answers the sessions that it still can, for no longer than one deadline of an answer, counted from the stop. It takes no new connection meanwhile and waits for no call into the spool. A connection on which no `Record` has come is closed without an answer. A connection that ends before `Commit` abandons the message. `Commit` is the last frame that is read: the commit then runs to its end, whoever is still there, unless the spool stops, and bytes behind it change nothing.
>
> The session sends no `Record` whose `pkesk_len` and `envelope_len` add up to more than 1,048,576. Before it sends `EdgeSig`, the session compares the length of each part that it sent with the field of that name in its `Record`. If one differs, it closes the connection.
>
> `edge-spool` bounds each wait for the next whole frame, the first one included, the time from the first `Record` to `Commit`, and the writing of its answer. The wait for a frame counts only while `edge-spool` waits, and not while it works. When one passes before `Commit` was read, the connection closes and the message is undone. The spool gives
> one answer or none. After it both sides close; `edge-spool` does so at the latest at a deadline. The session waits for an answer and for room to write at the same time, and has a deadline for each wait. When one passes, it closes the connection and gives no `250`.

## The tests, and what T15e delivers

**T15e, first part (Parts 1 and 2). It waits for nothing else.** In `crates/inkfold-evp`: the splitter of T15c with its table as a value; the five frames of section 7 and their two readers and writers; the vectors from the tables here. No socket, no key, no signature.

1. Each frame of the Part 2 example, both ways. Our writer against the vectors, for every frame. `edge_sig` takes 64 bytes and no length.
2. For each frame the smallest and the largest `len`, one below and one above, in reading and in writing; `len` 0; a little-endian `len`.
3. Unknown: `00`, `80`, every reserved number, those of `edge-spool` among them, every EVP number, and each frame in the wrong direction. A `len` above the reader's largest is refused at four bytes, and each of these numbers at five.
4. One byte left over, a number and a length written longer than needed, and `code` 0, 5 and 255. A hash of 49 and of 50 bytes with a one-byte `scheme`: refused as a broken frame. A hash of 31 bytes with a two-byte `scheme` and one of 47: read, for the daemon to answer with code 3.
5. Every beginning of a valid frame gives "more bytes are needed", and costs no budget. A budget that is one byte short is refused before the body. 57 and 519 bytes are enough for the largest frames.
6. `inv_5`: a proptest of any bytes in any cuts. The fuzz target `evp_frame` also runs the new readers, so no target is added. `inv_7`: no `Debug` on a frame.
7. Every test of T15c passes unchanged.

Whether an answer belongs to the open request is the caller's to check, not the codec's.

**T13, over a real socket:** the wrong UID reads zero bytes; each line of section 8 in its order, with two faults at once for each pair of neighbours; every scheme that is not on the list of the key, the PKCS #1 v1.5 ones among them; a `rustls` handshake with this signer; a signer that is given a message without the 98 bytes sends nothing; no answer
before the audit has counted the request, and a flood over the limit adds counts and no entries. A caller that writes requests and reads nothing is closed at the deadline, and another caller is served meanwhile. With an audit that cannot count: code 4 for each of lines 3 to 5, and line 3 still closes. The seal key signs nothing until O-13 is ruled: a right `SignSeal` gets code 4, a wrong epoch
code 3. A new epoch never starts with the old key.

**T12c2 and T12c4, against a stand-in `edge-keyd`:** an answer of the other request's type, an answer without a request, and an answer after the deadline: no signature is used, and the connection is not used again. No second request leaves before the first answer was read whole.

**T12c2 and T13b, no resumption on port 25:** a `rustls` client with a session store of its own gets no ticket after the handshake, and its second connection is a full handshake with a new `SignTls`. A client that offers a ticket all the same, taken from a server that gives them, also gets a full handshake.

**T15e, second part (Part 3). Depends on T14d on `main` (SCR-056, decision 6): no line in `xtask/layers.txt` lets a binary use `inkfold-spool` before that.** The six frames of section 10, their two readers and writers, and the order check, a pure function with three outcomes: go on; close; refuse with code 1 or 4. The order check gets whole, decoded frames. A `Piece` counts with its length only. That `Stored` before `Commit` is a broken frame is the session's to check (T12c4), not the codec's. The budget of the connection belongs to the caller, who passes the same one to every read.

8. Tests 1 to 6 for these frames, with the Part 3 example; a `routing` of 65,419 and of 65,438 bytes is refused; 6 bytes of budget are enough for an answer. **Four different lengths:** a `Record` with the lengths 3, 4, 5 and 2, against literal bytes `03 04 05 02`, gives and takes each number under its own name.
9. Every sequence of up to five frames from `Record`, `Piece`, `EdgeSig` and `Commit`; only whole messages pass. **Behind `Commit` the order check takes no further input. Bytes that follow it do not change the result.** A record of 0 bytes has no piece. 65,536, 65,537 and 131,072 bytes give 1, 2 and 2 pieces;
   a short piece before the last is refused.
10. Lines 4 and 5 of section 11 just at and just above, with lengths that are counted and not written; 100 and 101 records; lengths that overflow 32 bits. The budget is enough for 100 records with the longest `routing`, 536,870,912 bytes of parts in 8,291 pieces, and one more `Record` of 65,483 bytes, which gets code 4. The sum is tested on the counts, and not with half a gigabyte of input.
    **`pkesk_len` + `envelope_len`:** 1,048,576 is taken, as 1,048,576 and 0, 0 and 1,048,576, and 1,048,575 and 1; 1,048,577 gets code 4 at the `Record`, before a piece, as 1,048,576 and 1, 1 and 1,048,576, and 0 and 1,048,577; so do two of 4,294,967,295. The same 1,048,577 bytes in `seipd` or `previews` are taken.

**T12c4, against a stand-in spool:** the connection cut after every frame, and inside each: never `250`; a refusal while the session is writing is seen and does not block; `Stored` too early, an unknown code, silence and a late answer: never `250`; as many records as accepted accounts, since `Commit` carries no count and the spool cannot notice a
forgotten one; the length of `seipd` told in advance, padding included, and each part's length compared with its field: with two lengths exchanged the session closes before `EdgeSig`; `pkesk` and `envelope` of 1,048,577 bytes together: no `Record` goes out, and no `250`; also as the second record: the connection closes; a stand-in that stops reading and says nothing: the session ends at its deadline, without a `250`; code 3, and a close behind `Commit`: neither `250` nor a permanent reply, and one hand-over only; a record with four different lengths, in which the stand-in finds each part in its own place; the peak memory of a session that sends a 64 MiB record.

**The spool's half, after T14d** (the card of the listener carries the same sentence on `xtask/layers.txt`)**:** the example gives file 1 of SCR-056, byte for byte, and with `previews` = `41 42` its file 3; a cut before `Commit` leaves nothing in `tmp` or `ready`; a cut after it leaves all or none; bytes behind `Commit` change nothing; a stall after each frame meets the deadline and leaves nothing; a session that keeps just inside the first deadline meets the second; `Stored` never comes before the last sync of
SCR-050; a connection without a `Record`, and one that stays open after its answer, are closed at a deadline; a store that is held longer than the deadline between two frames that have both arrived does not close the connection; a sync of `ready` that fails with "no space": code 3, not 1; a stop, met in a commit while the link is idle and met by the link: one report,
code 3 to the sessions that still read, a close for the others, an exit with an error, and no second opening in the process; a session that does not read its answer does not hold up the exit; a commit that succeeded before the stop gets `Stored`; a session is cut between two pieces and the removal of its file fails, with the link idle: one report and an exit, without a further call from anybody; one commit hangs in a sync and another message stops the spool by a removal that fails (a second sync would wait for the lock of the first): the process ends within the deadline.

## The points, with an answer for each

Both reads agree with these answers, the second for Parts 1 and 2 only, and the CTO took them (2026-12-29). Those for Parts 1 and 2 took effect when these were accepted.

| Point | Answer |
|---|---|
| **R1**, scope | The two sockets of `edge-smtpd`. DKIM and submissions (`edge-out`) come with T24, and their numbers are reserved. `vault-auth` to `vault-core`, the weekly key's path, `edge-spool` to `edge-out`, the audit and `/healthz` each wait for their card. `edge-smtpd` may ask for TLS signatures, with a key for port 25 alone |
| **R2**, protected or not | No protected sentence changes here. Handled as protected all the same. SCR-056 does change one |
| **R3**, one header or two | One form, a second table |
| **R4**, who owns what, and when | T15e owns all frame types and the order check in `inkfold-evp`. T13 owns the daemon's half, T12c2 and T12c4 the session's. **No card owns the listener in `edge-spool`:** a new part, after T14d (SCR-056, decision 6), which also owns its deadlines. Do not wait for T13a: it can use these frames in place of its test format |
| R5, `zeroize` in `inkfold-evp` | Not needed: no frame here carries a secret. It returns with the opening of submissions |
| R6, decision 13, vectors, fuzzing | It binds these frames, with the two counts of section 3. The examples and the tables are the vectors. The existing fuzz target serves |
| R7, T15e has no deliverables | They are written above, in two parts; the CTO puts them in the card |
| Acceptance in parts | Parts 1 and 2 first. Part 3 after SCR-056, which is accepted since 2026-12-29 |
| Where the record waits for its signature | Nowhere: the signature comes behind the parts, on the socket and in the file (SCR-056) |
| Session tickets on port 25 | None, and no resumption. Ruled by the CTO after the second read |
| TLS 1.2 on port 25 | Out, and never through `SignTls`. Before real mail it is ruled again |

## Values proposed here

All *judgment*, with no source but the reason given: the type numbers; the codes; 65,536 bytes for a piece; 512 bytes for a TLS signature; one message for each connection; the UID check at `edge-spool`; code 4 for `SignSeal` until O-13 is ruled. The other numbers are quoted or worked
out from quoted ones.

## What this does not decide

- **What Ed25519 signs for the edge seal (O-13), and O-01.** TLS 1.2 on port 25. The TLS key's type, its replacement, and more than one key (T13, OP-8).
- The figures of all limits on rates, connections and deadlines (T13, OP-13; T12, OP-23).
- The paths, rights and makers of the sockets, and where the UIDs come from (T13, OP-17). *To add there:* the session should know that it speaks to the real spool, since a false `Stored` loses mail. That must be ruled before real mail.
- The order inside the spool file: SCR-056 has settled it, and Part 3 follows it. The bound on `pkesk` and `envelope`: SCR-054, accepted.
- The wait between two starts after a stopped spool, and the alert when they repeat: the card that owns the `edge-spool` service (SCR-054, decision 4). That covers a start that finds the spool locked.
- **A sync that hangs while the spool has not stopped.** Nothing exits then, every message waits for the lock, the sessions leave at their own deadlines, and their connections fill the limit of line 1 in section 11. Owner: the card that owns the `edge-spool` service.
- Who signs for the TLS of `edge-public` (T13, OP-8).
- Staging of the **plaintext** message under a key, for the guard (T12, OP-7; T14, OP-14; O-26). T12, OP-25, asks for its verbs too: open, append, read back, drop. They are not here, because that format has no accepted text.
- The SMTP replies (T12, OP-24), how a delivery id is made (O-21), and the padding.
- How mail from `edge-out` for a local account, and bounces, reach the spool. They need a caller of their own at `edge-spool`.
- Shares of the spool and room reserved at `RCPT` (T14c2).

**What each card still waits for.** After Parts 1 and 2: T15e's first part, nothing but its text; T13a, its own points before release; T12c2, for T13b and the TLS crates. After Part 3 too: T12c4 waits for the build of SCR-050 (T14c1) and of SCR-056 (T14d), the spool's listener, staging and the points in its row of card T12. **This request alone does not release T12c4,
and no `250` for real mail rests on it.**

## Effects elsewhere

- **T15c's code**: the splitter takes its table as a value. No byte and no test of it changes.
- **T13 draft**: `SignTls` carries the hash, not the message; the test format goes; OP-6, OP-7 and OP-9 are answered in part. SCR-037, part 2, group D, still decides the client's crate.
- **`inkfold-pgp`**: `seal_message` returns `pkesk` after the body, and it does not tell the length of `seipd` beforehand. T12c4 needs both before the first byte of the body. The packets are already made first (*observed* in
  `src/message.rs`), so this changes the call and not a byte of the output. Card T05c hands `pkesk` out before the body (SCR-056, decision 3).
- **T12**: OP-25 in part, OP-27 for its first half. T12c2 turns tickets and the session store off, and carries the tests above. **T15**: OP-9.
- **T48**: the certificate for port 25 holds the names of port 25 only.
- **SCR-056**, accepted: Part 3 takes over its order of the parts. Its card **T14d** comes before T15e's second part, T12c4 and the listener in `edge-spool`.
- **SCR-054**, accepted: Part 3 takes over its bound on `pkesk` and `envelope` (sections 9 and 11) and its rule for a stopped spool. Its card T15d3 puts the same number into the spool's writer and into `inkfold-evp`; T15e's second part uses that constant if it is there. *Two additions to it:* a stop met by the listener is told to the process too, and one place reports it for both; and the exit has a time.
- **SCR-055**, accepted: it has the Unix sockets of `edge-spool` in B3.1. Nothing in it changes.
- **B11.4**: the types live in `inkfold-evp`, so `contracts-v1` freezes them.

## What was run, and what was not checked

- **Run by the drafter:** a script outside the repository. It makes the examples' bytes, the limits and the sums, and it has a small model of the order in section 10. The model takes the example, refuses every cut of it, takes only whole messages among all sequences of up to
  five frames, and takes nothing in behind `Commit`. The largest count of pieces was compared with a full search on small numbers. A small model of the spool makes a file from the frames: from the Part 3 example file 1 of SCR-056, all 172 bytes, and files 2 and 3 from
  frames of their own. Its BLAKE3 is the script of SCR-056, which reproduces the trailers of SCR-044.
- **Run by the check:** the frames of the examples with `postcard` 1.2.0 and `serde` 1.0.230, all but `SealSignature`, byte for byte as here, but `Record` and `Piece` in the order before SCR-056; the `len` limits; the allocations and times of section 9; the lengths of `seipd`; a socket that refuses and stops reading, on macOS.
- **Run by the check of Part 3:** `Record`, `Piece` and `EdgeSig` in the order of SCR-056 with the same crates, the same bytes; the files 1, 2 and 3 of SCR-056 from the frames, with the crate `blake3` 1.8.9; every `len` limit; all sequences of up to six frames; a model of session, socket, spool and disk for 1, 2 and 3 records, one message at a time. **Not in those runs, since they are newer:**
  line 4's bound on `pkesk` and `envelope`, which only the drafter's model has.
- **Run by the delta read:** the exit of a stopped spool was modelled, for two messages that share the lock, with at most two records each and an exit or a power cut in every state. No process was ended and nothing ran on Linux.
- **Run by the second read:** a codec of its own, written from the spec text: the four earlier examples of Part 2, the two of `TlsSignature`, every `len` limit of the five frames, and 55,530 random bodies; and the two cases of section 6 over a socket pair on macOS.
- **Not checked by anyone:** Linux; the longest life of a ticket, the ACME challenge and the certificate request (*recalled*); no handshake was run with tickets off; the length of `seipd` once padding is there; TLS 1.2's signed bytes and the text of the TLS RFC (*recalled*). No code of the project has these frames yet. **Not reviewed by a cryptographer.**

## Rows for `docs/company/decisions.md`

For Parts 1 and 2:

> | 2026-12-29 | SCR-051, Parts 1 and 2, accepted: the frames between `edge-smtpd` and `edge-keyd`. They have the form of an EVP frame (SCR-036) with a table of their own. `edge-smtpd` may ask for two things: a TLS 1.3 server signature, for which the daemon builds the signed bytes from the hash, with a key that serves port 25 and nothing else, and no session tickets or resumption there; and a seal signature over a 32-byte digest, with a new key for every epoch. The limit on seal signatures counts records, not messages (B2.4). One request is open at a time, and a connection on which a deadline passed is not used again. An unknown or broken frame closes the connection. The seal key signs nothing before O-13 is ruled; until then a `SignSeal` gets code 4. TLS 1.2 is out. Part 3, the frames to `edge-spool`, is not accepted: it waits for SCR-056. | CTO, under the CEO's delegation | B4 names these frames and no text gave their bytes. B2.4 allowed seal signatures only, against INV-2, B3 and B11.6. Two reads ("approve after fixes"; "accept Parts 1 and 2 after four must-fixes"). Not reviewed by a cryptographer. Known: a taken-over `edge-smtpd` can finish full TLS 1.3 handshakes as the port-25 server while it reaches the daemon; with tickets that it hands out itself it can pose as that server to those clients for longer (*recalled*: up to seven days); and it can get the current seal key's signature over any 32 bytes, for any account and for later use. The CTO read the whole text after the last fixes and found nothing against Parts 1 and 2. | New rows in the EVP table (edits B5.3). The whole TLS message to the daemon (a check that can be forgotten). The whole record through the daemon. | — |

For Part 3:

> | 2026-12-29 | SCR-051, Part 3, accepted: the frames between `edge-smtpd` and `edge-spool`. One connection carries one message: for each of 1 to 100 records its ids and lengths, pieces of at most 65,536 bytes with `pkesk`, `envelope`, `seipd` and `previews` in the order of the spool file (SCR-056), and the seal signature last; then a commit, the last frame that is read. Only `Stored` allows `250`. After codes 1, 2 and 4 nothing is stored; after code 3, or a close behind `Commit`, the message may be: no `250`, no permanent refusal, and no second hand-over by the session. `pkesk` and `envelope` of more than 1,048,576 bytes together get code 4 (SCR-054). A stopped spool gives code 3 where it still can; `edge-spool` reports it once, exits without waiting for the disk, and starts again. Every wait on both sides has a deadline. What sections 1 to 5 say about `edge-spool` is accepted too, and its numbers are no longer reserved. | CTO, under the CEO's delegation | One record of the largest bucket, held on both sides, takes 134,217,728 bytes, more than the 133.5 MB of a five-account edge. In pieces a session holds up to 1,507,352 bytes, given SCR-054's bound of 1 MiB on `pkesk` and `envelope`. An independent check and a delta read ("accept after two must-fixes", twice), then the CTO's read. No code has these frames yet; nothing ran on Linux. A sync that hangs while the spool has not stopped is open, with the card that owns the service. Not reviewed by a cryptographer. | The whole record in one frame (memory). The signature before the parts (the session must hold or store the sealed record). | — |
