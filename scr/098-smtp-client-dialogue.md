# SCR-098: One SMTP dialogue as a client: what each reply means and what the client never does

- Status: **accepted by the CTO under the CEO's delegation**, 2026-12-29, after a Fable 5.2 check and its delta check; the one commit after the delta check applies that check's own point and the CTO's rulings on it, and was read by the CTO. Not reviewed by a human. The CEO's question on plain text after a refused `STARTTLS` or a failed handshake stays open and is not decided by this acceptance.
- Date: 2026-12-29
- Author: drafted by an agent (Opus 5.6) for the CTO. The decisions marked *ruled* are the CTO's working rulings, given with the order for this request
- Spec sections changed: B5.4 gains one paragraph, and its sentence "`REQUIRETLS` is honoured." is replaced for version 1; Appendix A, the line "SMTP" ("8689 M", and how 2920 and 3030 are read); B4, one line of the allow-matrix in `xtask/layers.txt`. B5.1 is not changed
- Accepted requests changed: none
- Protected parts touched (B0.9): "the outbound TLS decision table (B5.4)". The table itself gains and loses no row. The sentence on `REQUIRETLS` stands under its heading, directly behind it, so **it is treated as a part of the protected part**: the CTO accepted after the Fable 5.2 check and its delta check, and after reading this request whole at head `890a52b`. The smuggling rules and extensions of B5.1 are not changed (O-17)
- Invariants: INV-5 and INV-7 are served. None is changed
- Human review needed: none beyond the CTO. **One question is left to the CEO:** plain text after a refused `STARTTLS` or a failed handshake (decision 3). Nothing here is cryptographic
- Sources: card T24b; card T23, open points 4, 5 and 13; `plan/status/T08b.md`, `T23a.md`, `T23c.md`, `T24a.md`; SCR-005; `crates/inkfold-mta/src/{queue,tls}.rs`; `crates/inkfold-smtp-codec/src/reply.rs`; RFC 1870, 2034, 3207, 3463, 5321, 6152 and 6531 in `vectors/third-party/smtp/`. SCR-097; RFC 8689
- Line numbers: `main` at `7042b1a`, and SCR-097 at `bc97fd1`. `rfc5321:3576` is line 3576 of `vectors/third-party/smtp/rfc5321.txt`, and so on

*Ruled*: a working ruling of the CTO. *Observed*: read in the named file. *Worked out*: a step of logic. *Judgment*: an opinion. *Recalled*: from memory. **O-n** is a point that the first text left open; "Ruled by the CTO" has the answers.

## Summary

Card T24b says which commands `edge-out` sends to another mail server. It does not say what each reply means for a recipient, when the client must stop, or what it may never do. This request says it: one result for each recipient, which fits the queue of T23c; no plain text on a connection after `STARTTLS` was sent; no change to a message but the doubled dots; no `HELO`; every wait given by the caller but one.

The rule behind it: **before the final dot, a doubt means "not sent, try again". From the final dot on, a doubt means "it may have arrived", and never "failed".**

## Where a source disagrees with a ruling

| # | The ruling | The source | What this text does |
|---|---|---|---|
| S1 | 552 to `RCPT` is "for now" | `rfc5321:3576` says so only for "too many recipients". For a message whose size was declared, `rfc1870:296`: "If a 552 code is returned, the client may not requeue the message for later delivery to the same recipient." Decision 4 declares the size, so both sentences apply | "For now" **only when an earlier `RCPT` of the same transaction was accepted**, else "failed for good" (O-1): before that, "too many" cannot be meant. **What is left is a known departure from RFC 1870, 6.4.** *Cost:* a recipient whose server means "too large", behind an accepted one, is tried again. It gets its bounce at the first attempt in which no recipient before it is accepted, and at the queue's end, after 5 days, at the latest (*worked out*) |
| S2 | `SMTPUTF8` is sent when the server offers it | `rfc6531:430`: a client that knows that neither envelope nor message needs it "SHOULD NOT supply the SMTPUTF8 parameter". For 8-bit, `rfc6152:124`: the parameter is for a client "when it wishes to transmit a content body consisting of a MIME message containing arbitrary lines of octet-aligned material" | **Departs from the letter of the ruling:** both are sent when offered *and* needed. Confirmed (O-2) |
| S3 | The caller, T24c, decides "with T23c's table" | T23c has no table. Its handoff says that the table is *owed by T24c* (`plan/status/T23c.md:46`). And T24c sends nothing ("Not in it. … sending"): the attempts are T24f's | "The caller" is T24f, and it owns the table too (O-3) |
| S4 | The values of the waits are the caller's and open | SCR-005 is accepted and has one of them: "The wait for that answer is 10 minutes" (`scr/005-outbound.md:179`) | That one is fixed in the client and is no argument. The others are the caller's |
| S5 | A list of points that has no step before the final dot | SCR-097, accepted, needs one (`scr/097-edge-out-store-bytes.md:428`): "a call-back just before the final dot, which can stop the transaction" | Added as decision 9. Confirmed |
| S6 | `REQUIRETLS` stays out | `spec/SPEC.md:555`: "`REQUIRETLS` is honoured." | **A stated departure: version 1 does not honour `REQUIRETLS`.** "What is replaced in the spec" has the sentences and what a sender loses |
| S7 | A malformed reply closes the connection | `rfc5321:2212`: "The sender MUST NOT intentionally close the transmission channel until it sends a QUIT command" | Follows the ruling and `reply.rs:18` ("the connection is out of step and must be closed"). **A departure from a MUST.** *Cost:* the server sees a connection that ends without a word, and may write that down as an error |
| S8 | After `STARTTLS` never plain text on that connection | `rfc3207:119` leaves it to the client after a 454; `:158` says that a client which cannot start the handshake "SHOULD abort the connection" | No conflict: stricter than the first, as the second |
| S9 | `<` and `>` in a path are refused | `rfc5321:2332`: both are allowed inside a quoted local part | Follows the ruling. **A departure.** *Cost:* an address with `<` or `>` in a quoted local part, such as `"a>b"@example.org`, cannot be mailed in version 1 |
| S10 | Card ownership without `Cargo.lock` | Two dependencies more change the entry `edge-out` in `Cargo.lock` | Added to decision 1. Confirmed; no new package |
| S11 | A path over 256 bytes is refused | `rfc5321:3462-3470` gives the size as what a server "MUST be able to receive", and not as a maximum for a client: "Clients MAY attempt to transmit these" larger ones | **A mild departure:** 256 bounds the command line. No limit on the local part or the domain alone. *Cost:* an address over 254 bytes cannot be mailed |

## Decisions

### 1. What T24b owns (*ruled*, with S10)

`crates/edge-out/src/client.rs` and its tests; the line `mod client;` in `main.rs`; `crates/edge-out/Cargo.toml`; the entry `edge-out` in `Cargo.lock`. In `xtask/layers.txt`: `allow edge-out inkfold-smtp-codec tokio`. Tokio's `test-util` is a dev feature. **No new crate enters the workspace:** both are there (*observed*: `crates/edge-smtpd/Cargo.toml`, tokio 1.55.1).

| Option | Judged |
|---|---|
| **In `edge-out`, over any stream (ruled)** | As card T23, open point 9, recommends: "sockets and the dialogue in T24" |
| In `inkfold-mta` | That crate has no first-party crate and no tokio (B4), and the reader is in `inkfold-smtp-codec` |

*Cost:* `edge-out` has an async runtime before it has a service. *Would change it:* a second program that sends mail.

### 2. From a reply to a result (*ruled*; O-1, O-4 to O-6)

**The results.** The client gives exactly one for each recipient that it was given, by its place and never by its address: `queue.rs:62` says "one left out is due again at once".

| Result | When | In the queue's `Outcome` (`queue.rs:23`) |
|---|---|---|
| *Delivered*, code | The recipient was accepted, and the reply to the final dot is 2yz | `Delivered(code)` |
| *Refused*, stage, code | A 5yz | At `RCPT` and after the final dot: `Failed(Some(code))`. At the greeting, `EHLO`, `MAIL` and `DATA`: **the caller decides,** also whether to try the next MX |
| *Later*, stage, code if there is one | A 4yz, a 552 to `RCPT` behind an accepted one, or any fault before the final dot | `Deferred(code)` |
| *Unanswered* | A fault from the final dot on | `Unanswered` |
| *No TLS*, with why | Decision 3 | The caller decides |
| *Lacks* 8BITMIME or SMTPUTF8, **with its cause:** the message, the sender, or this recipient | Decision 4 | The caller decides: the next MX, else `Failed(None)` |

A code is 200 to 599 (`reply.rs`), so it fits the queue's `u16` and the 100 to 999 of SCR-097. The results also carry the enhanced code, if there is one (O-7). The queue has no place for it. It is never logged unless it is `Redacted`.

The table from result to `Outcome` is T24f's (O-3). What is fixed here for it: the last column above, with a 5yz after the final dot as "failed for good" (O-12).

**Stage by stage.** "Fault" is: the wait ended, the connection closed or failed, a malformed reply (any `ReplyError`, but `BytesBehind` only as decision 8 says), or a well-formed reply that the stage does not have: another class, and at `DATA` every 2yz and 3yz but 354. A result from a fault has no code (*judgment*: a 250 in the wrong place says nothing).

| Stage | Goes on with | 4yz | 5yz | Fault |
|---|---|---|---|---|
| Greeting | 2yz | *Later* | *Refused* | *Later*, close |
| `EHLO`, both | 2yz | *Later* | *Refused* | *Later*, close |
| `STARTTLS` | 2yz, and nothing behind it | *No TLS*, code | *No TLS*, code: the same result (O-4) | *Later*, close |
| Handshake | The caller's function gives a stream | | | *No TLS*, handshake |
| `MAIL` | 2yz | *Later* | *Refused* | *Later*, close |
| `RCPT`, each | 2yz | *Later* for this one; the next `RCPT` | *Refused* for this one; a 552 behind an accepted `RCPT`: *Later* | *Later*, close |
| `DATA` | 354 only | *Later* | *Refused* | *Later*, close |
| Body, and decision 9 | Written whole | | | *Later*, close, **no final dot** |
| The final dot | | *Later* | *Refused* | ***Unanswered***, close |

- **A result that is there stays.** A recipient that had its own 4yz or 5yz at `RCPT` keeps it. How the dialogue ends is the result of all the others.
- No recipient accepted: no `DATA`, but `QUIT`.
- Only the first digit counts (`rfc5321:3043`), with one exception: "message data MUST NOT be sent unless a 354 reply is received" (`rfc5321:1135`).
- A lost connection before the dot is "for now" as in `rfc5321:1675`: "treat the mail transaction as if a 451 response had been received".
- The reply to the final dot is for the whole message: "either the message is accepted by the server for delivery […] or it is not accepted" (RFC 5321, 4.1.1.4).
- **"From the final dot on" begins when the first byte of the last line `.` CRLF is given to the stream** (O-5). A write that fails half way may have arrived.
- **A 3yz after the final dot is *Unanswered*** (O-5, confirmed). The ruling on a wrong class says "for now", and the one on the final dot names only "missing or malformed". Only a 4yz or 5yz says that the server has not taken the message.
- **`QUIT` changes no result.** The results are fixed before it is sent. Its reply is waited for, for its time, and is not judged.
- **After a fault the client closes without `QUIT`** (S7). After a well-formed refusal it sends `QUIT` (*judgment*).
- **"Close" is dropping the stream.** The client never waits for a shutdown: a TLS shutdown that waits for the other side would be a wait without a name and without an end.

| Option for a 5yz before `RCPT` | Judged |
|---|---|
| **Stage and code go to the caller (ruled)** | A 554 greeting of one MX says nothing about the next one. The client knows one server only |
| The client says "failed for good" | One badly set host among three would bounce all mail to that domain |
| The client says "for now" | A refusal that is final is told to the member after five days |

*Cost:* until T24f's table is written, nobody can say what a member sees for a 5yz at `MAIL`. *Would change it:* a server in the pilot that answers `DATA` with a class that this table calls a fault.

**The member's side.** `docs/company/decisions.md:118`, the CEO's answer: "yes, clear "unknown" status with a "send again" button and a warning that it may arrive twice". *Unanswered* is what makes `went_unanswered` true in the queue.

### 3. TLS (*ruled*; O-4)

- The caller asks for one of two: **TLS required**, or **TLS if offered**. They come from `tls_requirement`: only `Opportunistic` is "if offered" (`tls.rs:38`; `plan/status/T23a.md:30-31`). The other four are "required".
- *Required* and not offered: *No TLS*, not offered; `QUIT`; no address has been sent. *If offered* and not offered: the dialogue goes on in plain text.
- **Offered: the client sends `STARTTLS`, and from then on it never sends anything but `QUIT` in plain text on that connection.** A 4yz or 5yz to `STARTTLS` and a failed handshake are results of their own, so the caller can tell them from every other fault.
- **Bytes behind the reply to `STARTTLS` end the dialogue,** as T08b says. The spec says "MUST discard any bytes received before the TLS handshake completes" (`spec/SPEC.md:555`). Closing is stricter: such bytes are never used.
- The handshake, its certificate check and the versions are a function of the caller. It gives back a stream only if the handshake completed and the requirement of that host is met. **It must never give back a stream on which no handshake completed:** the client cannot see the difference.
- After a failed handshake the connection is closed without `QUIT`: the function had the stream.
- After the handshake `EHLO` is sent again, and everything from the first one is forgotten: the client "MUST discard any knowledge obtained from the server, such as the list of SMTP service extensions" (`rfc3207:215`). A `STARTTLS` in the second list is ignored.

**Open, and the CEO's: may the caller connect again and send in plain text after a refused `STARTTLS` or a failed handshake, when TLS was only "if offered"?** Card T23, open point 4, names the handshake only: "Whether a failed handshake may also fall back to plain text is the CEO's to decide". That a refused `STARTTLS` (a 4yz or 5yz) belongs to the same question is this request's reading: whoever can break the one on the way can forge the other.
**The CTO's recommendation: no plain-text retry in version 1.** A retry would let anybody on the way turn TLS off by breaking it (*judgment*). Hiding the offer of `STARTTLS` does the same already, so "no" closes one of two ways and not both (*worked out*). The decision is the CEO's, and this request does not take it. **The client has no argument that says "do not ask for TLS",** so such a retry cannot be built by accident. If the CEO says yes, that argument is added by a request of its own.

**The first half of that open point is answered here:** TLS required and not offered: no message is sent. "If offered" and not offered: plain text.

| Option after a refused `STARTTLS` or a failed handshake | Judged |
|---|---|
| **Stop on this connection, and tell the caller which it was (ruled)** | Nobody on the path can bring a dialogue that asked for TLS back to plain text on that connection |
| Go on in plain text at once | `rfc3207:119` allows it. It would decide the CEO's question |
| One result "for now" for all | The caller could not count such hosts, and TLS reports would have nothing to say |

*Cost:* unless the CEO allows the retry, a server whose TLS is broken gets no mail from us, also where nothing requires TLS. *Would change it:* the CEO's answer.

### 4. `8BITMIME`, `SMTPUTF8` and `SIZE` (*ruled*, with S2; O-2)

| Extension | When the parameter is sent | Not offered |
|---|---|---|
| `SIZE` | Always when offered: `SIZE=` and the length of the message | Left out |
| `8BITMIME` | Offered, and the message has a byte above `0x7F`: `BODY=8BITMIME` | *Lacks*, if there is such a byte. `rfc6152:178`: "must not, under any circumstances" send it |
| `SMTPUTF8` | Offered, and needed (below): `SMTPUTF8` | *Lacks*, if it is needed (`rfc6531:292`) |

- **Who needs `SMTPUTF8`.** The caller gives an argument, "this message needs `SMTPUTF8`": T24e's reader finds out, because headers "at any level within its MIME structure" count (RFC 6531, 3.2), and T24f passes it on. The client adds one thing by itself: a byte above `0x7F` in the sender or in a recipient.
- **Whose need it is.** *Lacks* names the first that applies: the message (always so for `8BITMIME`), the sender, the recipients. For the message or the sender it is the result of every recipient. **If only recipients cause it, it is the result of those places, and the others get *Later* at `MAIL` without a code:** nothing was tried for them. The caller calls again for those others at once, without the places that caused it, before it records anything for them. The two calls are one attempt of the schedule: the extra call is not counted.
- **The order in the line is `SIZE`, `BODY`, `SMTPUTF8`** (*judgment*: the grammar allows any). With all three: `MAIL FROM:<a@example.org> SIZE=21 BODY=8BITMIME SMTPUTF8`.
- Judged from the last `EHLO` before `MAIL`. *Lacks* comes before `MAIL`, so no address was sent. Then `QUIT`.
- The size is "the number of octets, including CR-LF pairs, but not the SMTP DATA command's terminating dot or doubled quoting dots" (`rfc1870:148`). The two signature fields in front of the message count.
- **The number that the server names is not read.** A message that is too large gets its 552 at `MAIL`, before a byte of it is sent, and the caller sees stage and code. So the client needs no reader for a number. *Cost:* one command more. O-13.
- **The client never converts a body, a header or an address.** RFC 6152 allows a conversion to 7 bits. It would break the DKIM signature, which is made before (`plan/status/T24a.md`: "Every change of line ends or transfer encoding comes before `read`").
- **The only byte it adds to a message is the doubled dot** at the start of a line (`rfc5321:3423`, 4.5.2).
- **A message that does not end in CRLF, or holds a bare CR or LF, is refused before anything is sent** (O-8). RFC 5321, 4.1.1.4, allows this: "MUST either reject the message as invalid or add <CRLF>". A bare LF is how one message is smuggled inside another. The same pass over the message looks for 8-bit bytes.
- **The signer does not promise the last CRLF.** The ruling supposed that T24a always ends in one. *Observed, not run:* T24a refuses a bare CR or LF (`crates/edge-out/src/dkim.rs:31`), but it accepts a body without a last CRLF, hashes it "as if it had one" (`plan/status/T24a.md:74`; `BodyHash::finish`), and `signed` gives "the message as it was read". So such a message can be signed and is then refused here. **Until T24e exists, such a message would be accepted, signed and never sent.** T24e refuses it before it is accepted (O-15); the refusal here is the second line of defence.

| Option for a message that the server cannot take | Judged |
|---|---|
| **For good, for that host (ruled)** | `rfc6152`: "may treat the barrier to 8-bit as a permanent error". The next MX may offer more |
| Convert to 7 bits | Breaks the signature |
| Try later | The server will not offer more tomorrow |

*Cost:* mail with 8-bit text to a server without `8BITMIME` bounces. The client's author can avoid it by writing 7-bit bodies. *Would change it:* such a server in the pilot.

### 5. No `HELO` in version 1 (*ruled*)

**A departure from a SHOULD.** `rfc5321:998`: "if the server returns a "command not recognized" response to EHLO, the client SHOULD be able to fall back and send HELO." The client does not. A 5yz to `EHLO` is *Refused* with its code.

| Option | Judged |
|---|---|
| **No fallback (ruled)** | One path less. A server without `EHLO` has no `STARTTLS`, no `8BITMIME` and no `SIZE`; RFC 5321, 4.1.1.1, calls it "in violation of this specification" |
| `HELO` after a 500 or 502, if TLS is not required | The letter of the RFC. An attacker on the path can force it with one false reply, and gets plain text (as by hiding `STARTTLS`, *worked out*) |

*Cost:* a server that knows only `HELO` gets no mail from this install. How many there are is *not known*. *Would change it:* one that a member needs.

### 6. Every wait has a name, and all but one are arguments (*ruled*, with S4)

| Name | What it covers | RFC 5321's "minimum per-command timeout values SHOULD be" |
|---|---|---|
| greeting | From the open stream to the end of the greeting | 5 minutes (`:3623`) |
| ehlo | Each of the two | no figure in the texts kept here |
| starttls | The command and its reply | no figure |
| handshake | The caller's function | no figure |
| mail | | 5 minutes (`:3631`) |
| rcpt | Each one | 5 minutes (`:3633`) |
| data | To the 354 | 2 minutes (`:3647`) |
| block | The writing of one block of the message | 3 minutes (`:3651`) |
| final dot | To the end of the reply | 10 minutes (`:3656`). **Fixed: the client has these 10 minutes as a constant, from SCR-005, `:179`** |
| quit | To the end of the reply, or to the close | no figure |

- A wait runs from the first byte of the command to the last byte of the whole reply, so a server that sends one byte at a time gains nothing (*judgment*; `rfc5321:3615`: "a timer is set for each SMTP command and for each buffer of the data transfer").
- For the other nine the client has **no default** and no number. Their values stay T23's open point 13, and so do the two budgets of a reply (bytes, lines) and the length of a block: they are arguments too.
- *Worked out:* the time for all blocks grows with the message. 52,428,800 bytes in blocks of 65,536 (an example, not a proposal) are 800 blocks, and 800 × 3 minutes are 40 hours for a server that is as slow as it may be. The client has no bound for the whole (O-9); the caller may drop the call.

*Options not taken:* the final dot as an argument too (a caller could then go below an accepted figure); constants from the RFC for all (four of ten have no figure). *Would change it:* nothing known.

### 7. What the client never does (*ruled*; O-10)

- **No pipelining.** Each command waits for its reply, as `rfc5321:2995` asks without the extension: "the sender MUST wait for this response before sending further commands". *Cost:* one round trip for each recipient. *Would change it:* measured times in the pilot.
- One connection, one transaction. No `RSET`, no second message, no `BDAT`.
- `REQUIRETLS` is not read and not sent (S6).
- The name for `EHLO` is an argument.
- **Refused before a byte is sent** (O-10), in this order; the first one found is told:

  | | Refused |
  |---|---|
  | The `EHLO` name | Empty; over 255 bytes; anything but printable ASCII without a space (`0x21` to `0x7E`) |
  | The recipients | None given |
  | The sender | As a recipient, but the empty path is allowed: `MAIL FROM:<>`, for bounces |
  | Each recipient, by its place | Empty; `<` or `>`; a control byte, which is `0x00` to `0x1F` and `0x7F`, so CR and LF too; not valid UTF-8; a path over 256 bytes with its two brackets, so over 254 without them (S11) |
  | The message | It does not end in CRLF; a bare CR or LF (O-8) |

  Without it, an address could carry a command of its own. Nothing else of the grammar is judged: that is the server's.
- *The lengths* are figures of RFC 5321: "The maximum total length of a reverse-path or forward-path is 256 octets (including the punctuation and element separators)" (4.5.3.1.3), and for the `EHLO` name "The maximum total length of a domain name or number is 255 octets" (4.5.3.1.2). The 64 octets of a local part (4.5.3.1.1) are no reason to refuse: a server may take more.
- *The message comes in two pieces* (`signed` of T24a). A CRLF that is cut by the border between them is a CRLF, and not a bare CR and a bare LF.
- The refusal names the place of the recipient, or the sender, the name, the message or the empty list, and never the text (INV-7). It is an error of the call, and nobody gets a result, because nothing was tried. For a recipient, the caller records `Failed(None)` (O-14) and calls again without it. For the sender or the message it records `Failed(None)` for every recipient. For the `EHLO` name it records nothing and tells the operator (O-16). A call without a recipient is a fault of the caller, with nobody to record it for.
- No address, reply text or server name in a log or an error, and no `Debug` on what holds one.

### 8. Two points from the review of T08b (*ruled*; O-6)

- **After a reply that ended, the client calls `next` once more with what is left.** Bytes there end the dialogue (`BytesBehind`). This is right only because there is no pipelining (`plan/status/T08b.md:24`).
- **What the complete reply said still counts** (O-6, confirmed). The reader gives the last line first and the error with the next call (`reply.rs:91-93`). So a 250 to the final dot with bytes behind it is *Delivered*, and a 550 to `RCPT` stays *Refused*. A good server can do this: a 421 may come "asynchronously from command receipt" (`rfc5321:1654`), behind a 250. Read as "no answer", that would send the message again at each attempt.
- `enhanced` is ignored on a greeting and on replies to `EHLO`: "other than the initial greeting and any response to HELO or EHLO" (RFC 2034, section 3).

**The rule for every stage:** the reply means what it says, and then the dialogue ends as after a fault, without `QUIT`, for every recipient that has no result yet.

| The complete reply, with bytes behind it | Result |
|---|---|
| Greeting, `EHLO`, `MAIL`: 2yz; `DATA`: 354 | *Later* without a code, for all that have none |
| The same stages: 4yz, or 5yz | *Later* or *Refused*, with the code |
| `STARTTLS`: 2yz | ***Later*, and never *No TLS*:** it must not feed a retry in plain text, if the CEO allows one |
| `STARTTLS`: 4yz or 5yz | *No TLS*, with the code |
| `RCPT` | This recipient keeps what its own 4yz or 5yz says. After a 2yz it is *Later*, as are all others without a result |
| The final dot | *Delivered*, *Later* or *Refused*, as the reply says. A 3yz: *Unanswered* |
| `QUIT` | Nothing changes |

*Its limit:* bytes that arrive in a later read are not seen by that call. They would be taken as the reply to the next command. **One place is guarded:** bytes that wait to be read just before the final dot end the dialogue as *Later*, without the dot (O-11; decision 9 has the order). Else a server that answered `DATA` twice would have a stray 250 waiting, and the client would say *Delivered* of a message that the server may refuse. *Cost:* a server that refuses in the middle of the body is tried again, where its code could have been read.

### 9. The caller's step before the final dot (S5, confirmed)

- When the whole message is written, and before the first byte of the last line, the client calls a function of the caller with **the places of the accepted recipients**, and waits for it.
- It says "go" or "stop". The caller syncs its line 11 there (SCR-097, O1 (a)).
- **The order after "go":** the client looks once at the stream, by one poll that never waits, for bytes that arrived; then it gives the first byte of the last line. Bytes, an end of the stream or a read error found there are a fault before the final dot: *Later*, close, and **no dot is sent**. The look comes after the step, because the step takes time and the server can speak during it.
- *Stop:* no final dot, the connection is closed without `QUIT`, which would be text of the message. All accepted recipients are *Later* without a code.
- The client puts no time on this function. *Worked out:* if the server gives up meanwhile, the look finds it, or the dot that follows fails or gets no answer. The first is *Later*, the second *Unanswered*, the safe side.
- If the caller drops the call before "go", no dot was sent. After "go", every accepted recipient counts as *Unanswered*, which is what an open line 11 says: the caller cannot know how far the client came. If the look ends the dialogue, the call returns *Later*, and the caller records that behind its line 11.

| Option | Judged |
|---|---|
| **A function that the client calls (SCR-097's words)** | One call for a transaction, and the client owns the order |
| The client stops before the dot and gives back a half-done dialogue | The same, with one type more that must not be forgotten |

## A worked example

Two recipients; the server knows the first one only. The message is `Subject: Hi`, an empty line and `.dot`, each with CRLF: 13 + 2 + 6 = 21 bytes. TLS "if offered"; the server does not offer it. Each line ends in CRLF.

```text
S: 220 mx.example.net
C: EHLO mail.example.org
S: 250-mx.example.net
S: 250-8BITMIME
S: 250 SIZE 1000000
C: MAIL FROM:<a@example.org> SIZE=21
S: 250 ok
C: RCPT TO:<b@example.net>
S: 250 ok
C: RCPT TO:<c@example.net>
S: 550 5.1.1 no such user
C: DATA
S: 354 go
C: Subject: Hi
C:
C: ..dot
        the caller's function gets place 0, syncs, and says "go"
C: .
S: 250 ok
C: QUIT
S: 221 bye
```

The results: place 0 *Delivered* 250; place 1 *Refused* at `RCPT`, 550, with 5.1.1. Without the last 250: place 0 *Unanswered*, place 1 as before. No `BODY=`, because the message has no 8-bit byte.

## What is seen from outside

What other mail servers do is *recalled*, not checked.

| Who | What differs |
|---|---|
| The recipient's operator | No mail to a server that knows only `HELO`, that ends lines with a bare LF, or whose reply lines are over 512 bytes (T08b). No mail to a server that offers `STARTTLS` and refuses it or fails at the handshake, unless the CEO allows a retry. One connection for each message, one command at a time. After a broken reply the connection closes without `QUIT` |
| The recipient | A second copy, if a server takes the message and its answer is lost (SCR-005, R7) |
| The member | A bounce for 8-bit mail to a server without `8BITMIME`, where others convert. An address with `<` or `>` in quotes cannot be used. For a 552 to `RCPT` that means "too large", the bounce can come late if an earlier recipient was accepted (O-1). Nobody can ask for `REQUIRETLS`. A message without a last CRLF is not sent |
| This install's operator | A result can be told from another by its stage and code. No text of a server is kept, so "what did they answer" has a number and no words |

## What is replaced in card T24b

| Now | Proposed |
|---|---|
| "**Owns.** `crates/edge-out/src/client.rs` and tests." | Decision 1 |
| "`STARTTLS` when asked for" | "`STARTTLS` whenever it is offered", decision 3 |
| "For each recipient: delivered, failed for good, failed for now, no answer after the final dot; with the reply code." | The six results of decision 2 |
| "the wait after the final dot is 10 minutes by default" | Decision 6: 10 minutes, fixed |

"Bytes in front of the TLS handshake are refused" and "TLS is a function of the caller" stay.

## What is replaced in T24a's rule for the client's author

Handoffs in `plan/status/` are records and are not edited, this one and T23c's. The new sentence stands here and in card T24a.

- **Now** (`plan/status/T24a.md`, "For the author of the client"): "Every line ends in CRLF, also in the body."
- **Proposed:** "Every line ends in CRLF, also in the body and also the last one: a message that does not end in CRLF is refused."

## What is replaced in the spec, for version 1

**1. B5.4** (`spec/SPEC.md:555`; treated as protected)

- **Now:** "`REQUIRETLS` is honoured."
- **Proposed:** "Version 1 does not honour `REQUIRETLS`: `edge-out` does not send it, and nothing carries a sender's wish for it."

**2. Appendix A, the line "SMTP"** (`spec/SPEC.md:1408`)

- **Now:** "1870, 2920 (strict), 6152, 3030, 6531, 2034, 8689, 7505 M"
- **Proposed:** the same, and behind it: "In version 1, 8689 is not met by `edge-out` as a client. 2920 and 3030 are M for the receiving side only: the client pipelines nothing and sends no `BDAT`."

**Not changed: B5.1** (`spec/SPEC.md:388`, protected). `edge-smtpd` goes on advertising `REQUIRETLS` to senders, and inside TLS only (SCR-029, 14). That stays right while `edge-out` does not honour it, on a condition: O-17.

**What a sender loses.** `REQUIRETLS` asks every server on the way to pass the message on only over TLS with a server whose name is proved, and only to servers that promise the same (RFC 8689, 2 and 4.2). In version 1 a member cannot ask for that. Each message goes by the TLS table: where neither MTA-STS nor DANE applies, that can be TLS with a server that nobody checked, or plain text if the server offers no `STARTTLS`. And the next server gets no word that it must not pass the message on without TLS.
It comes back with card T23, open point 5, which needs a field in the submission. Nothing that works today is lost: nothing carries the wish now.

## The text that the spec gains

For B5.4, behind the sentence that ends in "(STARTTLS injection).":

> As an SMTP client, `edge-out` gives one result for each recipient. Any fault before the final dot means "not sent, try again"; any fault from the final dot on means that the message may have arrived, and never "failed". A 5yz before `RCPT` is judged by the caller, who may try the next MX host. Once `STARTTLS` was sent, nothing but `QUIT` goes out in plain text on that connection. A message or an address that needs `8BITMIME` or `SMTPUTF8` fails at a host without it: `edge-out` never converts a message. Version 1 sends no `HELO` and no pipelined commands.

`spec/SPEC.md` is not edited: the CEO owns it.

## Tests that card T24b must carry

All over an in-memory stream with a fake server and a paused clock.

1. **The worked example,** byte for byte, both endings. **The table of decision 2, cell by cell:** each stage with 2yz, 3yz, 4yz, 5yz, a malformed reply, a close and a time that ends. For each: the result of every recipient, the commands that were sent, and `QUIT` or none. At `DATA` a 250 and a 350 are faults.
2. A mix: one recipient refused, one for later, one accepted, and then each ending. The first two keep their results.
3. 552 to `RCPT`: to the first recipient, and behind refused ones only: *Refused*. Behind an accepted one: *Later*. 552 to `MAIL` and after the final dot: *Refused*.
4. No recipient accepted: no `DATA`.
5. **The final dot:** nothing, a close, half a reply, a bare LF, a 3yz: *Unanswered*. **Bytes that arrive while the caller's step runs, and an end of the stream there: *Later*, and no dot.** The look does not move the paused clock. A stream that fails at the first and at each later byte of the last line: *Unanswered*; one that fails at the last byte before it: *Later*.
6. **TLS:** required and not offered; 454; 5yz; the function fails; its time ends. In none of them does an address reach the stream, and after `STARTTLS` nothing but `QUIT` goes out in plain text. "If offered" and not offered goes on. After a handshake function that failed, nothing is written any more, not even `QUIT`.
7. Bytes behind a 220 to `STARTTLS`: *Later* and not *No TLS*, and the caller's function is not called.
8. The second `EHLO` counts: `8BITMIME` only in the first list gives *Lacks*; a `STARTTLS` in the second is ignored.
9. The parameters: each extension offered or not, needed or not, with the exact bytes of `MAIL`. Names in small letters. A name in the first line of the reply is not an extension. A name is the whole first word: `STARTTLSX` and `SIZE=1000` offer nothing. `SMTPUTF8` needed by the caller's argument alone, by the sender alone and by a recipient alone. **One recipient with a byte above `0x7F` and one without, and a server without `SMTPUTF8`: *Lacks* names place 0 only, place 1 is *Later*, and nothing but `QUIT` goes out after `EHLO`.** `SIZE` counts the message without doubled dots.
10. **The dot:** a line that begins with a dot, a line of one dot, a dot as the first byte of the message, and one at each border between two pieces and between two blocks. Property: what the fake server undoes is the message, byte for byte, for any cut.
11. Each wait by its name, with **ten different values**; the final dot's is pinned as 600 seconds. A reply just before its end is taken, one just after is a fault. A server that sends one byte at a time does not get more time. After `QUIT`: no reply, a malformed one, a close: the results are the same.
12. **Every row of the table in decision 7**, for the sender and for each place: CR, LF, NUL, `0x1F`, `0x7F`, `<`, `>`, bytes that are not UTF-8, an empty recipient; a path of 256 and of 257 bytes with its brackets; a local part of 65 bytes in a path that is short enough is taken. The `EHLO` name: empty, a space, a CR, `0x7F`, a byte above it, 256 bytes; one of 255 is taken. No recipient. A message without a last CRLF, with a bare CR, with a bare LF. In all of them nothing is written. Two at once: the first in the order is told. `MAIL FROM:<>` goes out. **A CRLF cut by the border of the two pieces is taken;** a CR at the end of the first piece without a LF behind it is refused.
13. **Bytes behind a reply** (`BytesBehind`): the table of decision 8, line by line. No further command is sent.
14. **A greeting and an `EHLO` reply that look as if they had an enhanced code:** it does not appear in the result.
15. **The step before the dot:** it is called once, with the right places, after the last byte of the message and before the first of the last line. *Stop*: neither the last line nor `QUIT` goes out.
16. A canary: an address, a reply text of the fake server, and a marker in the subject and in the body appear in no error and no `Debug` text, also when the call is refused.
17. **One command at a time:** at each stage the fake server withholds its reply, and nothing more arrives until it comes.
18. **Closing does not wait:** with a stream whose shutdown never ends, the call still returns.

## Effects elsewhere

- **T24b:** amended in this pull request, and released by the CTO on acceptance.
- **T24f** owns the table from result to `Outcome`; its outline says so now. T23c's handoff still names T24c (`plan/status/T23c.md:46`); it is a record and is not edited.
- **T24f** is also the caller: it gives the nine waits, the TLS function and the step before the dot, and chooses the next MX. Its outline has four duties from here: the argument for `SMTPUTF8`; a second call at once for the recipients that did not cause *Lacks*, before anything is recorded for them and not counted as an attempt of the schedule; a handshake function that never gives back a stream without a completed handshake; and `TlsRequirement` turned into "required" or "if offered" by a `match` without a catch-all, so that a sixth value does not become "if offered" in silence.
- **T24e** refuses a message that does not end in CRLF before it is accepted, with a test (O-15), and says whether a message needs `SMTPUTF8`. Its outline has both now.
- **T24a:** no code changes; the client takes the two pieces that `signed` gives. Its card has the new sentence for the client's author.
- **T24d:** a bounce can name stage, code and enhanced code only if the client's result is still at hand. After a restart the journal has the code alone.
- **T23**, open point 4: its first half (what happens when `STARTTLS` is not offered, in each of the five behaviours) is answered here. Open is plain text after a refused `STARTTLS` or a failed handshake, and that is the CEO's. Its other questions (an MTA-STS policy that cannot be fetched, TLS versions, names) are not touched. Open point 5 stays open, and 13 but for the final dot.
- **T23's table of "other requirements"** (`plan/tasks/T23.md:129-130`) gives "`REQUIRETLS`" and "8689 M" to T23b. For version 1 neither is due there.
- **T12, OP-18** (`plan/tasks/T12.md:1361`) asks about `REQUIRETLS` on inbound mail, and **the request that designs the auto-reply of offboarding** (B5.10, step 2; SCR-003 by SCR-073, not written) has the condition of O-17 to answer.

## What this does not decide

Which MX host is next; what a member sees for each 5yz before `RCPT`; the values of the waits and budgets; the TLS client, its versions and its checks (T23b); lines over 1,000 octets, which the server judges; the text of a bounce; TLS reports.

## Ruled by the CTO

On the draft of this request, and on the Fable 5.2 check. The three places where the draft left the letter of a ruling are **confirmed**: O-2, the 3yz in O-5, and O-6.

| # | Question | Ruling | Not taken |
|---|---|---|---|
| O-1 | 552 to `RCPT` | "For now" only when an earlier `RCPT` of the same transaction was accepted; otherwise "failed for good", like any 5yz. *Changed after the check* | Always "for now", the first ruling. "For good" if the enhanced code is 5.2.3 or 5.3.4 (`rfc3463:382`, `:434`: message too large) |
| O-2 | When `SMTPUTF8` and `BODY=8BITMIME` are sent | When offered and needed | Whenever offered: a server then passes plain mail on as mail that needs the extension (*worked out*) |
| O-2b | Who says that a message needs `SMTPUTF8`, and whose need *Lacks* names | The caller, by an argument, from T24e's reader; the client adds any byte above `0x7F` in an address. *Lacks* names the message, the sender or the places. For `8BITMIME` the client looks itself | The client reads the first header, and misses the inner ones. *Lacks* for the whole call: one address would bounce the mail of all |
| O-3 | Where the table from result to `Outcome` lives | T24f | T24c, as T23c's handoff says: it sends nothing |
| O-4 | A 5yz to `STARTTLS` | The same distinct result as a 454, with its code | *Refused* |
| O-5 | When "sent" begins, and a 3yz after the dot | At the first byte of the last line; a 3yz is *Unanswered* | When the write has returned: that can say "failed" of a message that arrived |
| O-6 | A complete reply with bytes behind it | The reply counts, and the dialogue ends | *Unanswered* for a 250: a second copy at each attempt |
| O-7 | The enhanced code in a result | Carried. Never logged unredacted | The three digits only |
| O-8 | A message without a last CRLF, or with a bare CR or LF | **Refused before anything is sent.** The client changes no byte but by dot-stuffing. *Changed from the draft* | Add the last CRLF, as the draft had it |
| O-9 | A bound on the whole transaction | None in the client | An eleventh wait |
| O-10 | What else is refused before a byte is sent | The table in decision 7: control bytes `0x00` to `0x1F` and `0x7F`, an empty recipient or name, no recipient, a path that is not UTF-8 or is over 256 bytes (S11), a name that is not printable ASCII (`rfc6531:548`) | Only CR, LF, `<` and `>`, in paths only. A limit of 64 bytes on a local part |
| O-11 | Bytes that wait just before the final dot | One look without waiting, after the caller's "go": *Later*, no dot | Not looked at; a look before the step only |
| O-12 | A 5yz after the final dot. RFC 5321, 4.2.5: "SHOULD not again attempt delivery to the same server" | "Failed for good" | The caller decides, since another server is left open |
| O-13 | The number behind `SIZE` | Not read; the server refuses at `MAIL` | A check of our own (`rfc1870`, section 7) |
| O-14 | An address that was refused before a byte was sent | `Failed(None)` | `Deferred(None)` |
| O-15 | Who stops a message without a last CRLF early | T24e, before it is accepted. The client keeps its own refusal (O-8) | A refusal in `Question::read`, which is merged code |
| O-16 | The message or the sender is refused before a byte is sent | `Failed(None)` for every recipient. A bad `EHLO` name is a fault of the install: nothing is recorded against the message, and the operator is told | |
| O-17 | The edge advertises `REQUIRETLS` to senders (B5.1), and `edge-out` does not honour it | **It goes on advertising in version 1,** because no inbound message is sent on or bounced by SMTP (below). **The condition:** the request that designs the offboarding auto-reply (B5.10, step 2) decides, together with OP-18 of card T12, how a reply to a `REQUIRETLS` message is sent, or that none is | Stop advertising: a sender who asks for `REQUIRETLS` could not write to us at all, and B5.1 is protected |

**Why O-17 holds.** By RFC 8689, 1, advertising is "in effect promising that it will honor the requirement to enforce TLS transmission and REQUIRETLS support for onward transmission of those messages". In version 1 there is no onward transmission (the check's sources, looked up again here):

- *Not bounced.* `spec/SPEC.md:405`: "An unknown or killed alias → `550 5.1.1` at `RCPT`, never after `DATA`, which avoids backscatter." The bounces of B5.4 are for a member's own mail and "are sealed like inbound mail to the sender's account" (`:543`), so they never leave by SMTP.
- *Not sent on.* The non-goals have "Server-side search or decryption." (`:52`), and the table of lessons "no Sieve" (`:1030`). The check found no text with a forwarding rule, a list or a redirect on the server.
- *What could change it.* B5.10, step 2, "or set an auto-reply" (`:815`): a new message made because of an inbound one, which RFC 8689, 6, names ("vacation" responders).

Card T23, open point 4, first half: ruled as decision 3 has it. The rulings on S4 to S7 and S9 to S11 are in the table at the top.

## Left to answer

**For the CEO, through the CTO:** may `edge-out` try again in plain text after a refused `STARTTLS` or a failed handshake, when TLS is only "if offered" (decision 3)? **The CTO recommends: no, not in version 1.** Confidence low, either way.

- *What "no" buys* (*judgment*, the check's): turning TLS off then needs someone who rewrites the server's reply, and not only someone who breaks a handshake. And an honest fault never sends mail in plain text to a server that offered TLS.
- *What it costs a member:* mail to a server whose TLS is broken waits. The member gets a notice after 1 day and after 3 days, and a bounce after 5 days (`spec/SPEC.md:542`: "Delay DSNs at 1 and 3 days. Expiry at 5 days"). Other mail servers do try again in plain text by default (*recalled*, the check's), so this install would be the stricter one.

*Would change it:* a server that members need and that does not repair its TLS.

## Told to the CEO

Told by the CTO in chat on 2026-12-29, and not decided by the CEO:

- **Version 1 does not honour `REQUIRETLS`,** which the spec names. A member cannot ask that a message travel over proved TLS only. Nothing that works today is lost.

## The row in the decisions log

> | 2026-12-29 | **SCR-098 accepted: one SMTP dialogue as a client.** One result for each recipient. A fault before the final dot is "for now", one from the final dot on is "no answer" and never "failed". A 5yz to the greeting, `EHLO`, `MAIL` or `DATA` goes to the caller with stage and code. A 552 to `RCPT` is "for now" only behind an accepted `RCPT`, else "failed for good". After `STARTTLS` nothing but `QUIT` in plain text on that connection. No conversion of a message, no `HELO`, no pipelining, no `REQUIRETLS` in version 1. Every wait is the caller's but the final dot's, which is 10 minutes. A message without a last CRLF, or with a bare CR or LF, is refused before anything is sent. A step of the caller before the final dot, for SCR-097. O-1 to O-17 as in the table of the request. The edge goes on advertising `REQUIRETLS` to senders, because version 1 sends no inbound message on and bounces none by SMTP; the request that designs the offboarding auto-reply decides, with OP-18 of card T12, how a reply to such a message is sent, or that none is. Card T23, open point 4, first half: no `STARTTLS` offered means no message where TLS is required, and plain text where it is "if offered". Told to the CEO, not decided by the CEO: version 1 does not honour `REQUIRETLS`. | CTO, under the CEO's delegation | Card T24b did not say what a reply means, and its builder stopped | `HELO` as a fallback; conversion to 7 bits; constants for the waits | The `HELO` fallback is a SHOULD of RFC 5321 that is not followed. Version 1 does not honour `REQUIRETLS`, against B5.4 and Appendix A. 552 to `RCPT` behind an accepted one departs from RFC 1870, 6.4, and closing without `QUIT` after a fault, such as a malformed reply, from RFC 5321, 4.1.1.10. An address with `<` or `>` in a quoted local part, or over 254 bytes, cannot be mailed. Plain text after a refused `STARTTLS` or a failed handshake is open and the CEO's; the CTO recommends no |

## Not verified

- No live server was spoken to, and nothing was run. How often a server knows only `HELO`, lacks `8BITMIME`, sends 552 to `RCPT` or puts a 421 behind a 250 is *not known*.
- The behaviour of other mail servers in "What is seen from outside" is *recalled*.
- The RFC texts are the copies in the repository. Whether a later RFC or an erratum changes a quoted sentence was not checked.
- The queue and the reader were read, not run. That tokio's in-memory stream can fail at a chosen byte (test 5) was not tried; the fake may need a stream of its own.
- That one poll of a stream finds what has arrived, without waiting, was not tried. A poll can say "nothing" of bytes that the runtime has not seen yet (*recalled*), so the look narrows the gap and does not close it.
- RFC 8689 was read in 1, 2, 4, 5 and the start of 6 only. That no text sends an inbound message on or bounces it (O-17) rests on a search by the check, not on reading every request whole.
- That T24a accepts and signs a body without a last CRLF was read in its code and its handoff, and not run.
- Not reviewed by a human.
