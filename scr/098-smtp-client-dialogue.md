# SCR-098: One SMTP dialogue as a client: what each reply means and what the client never does

- Status: **proposed.** It waits for a Fable 5.2 check. Nothing may be built on it before the CTO accepts it
- Date: 2026-12-29
- Author: drafted by an agent (Opus 5.6) for the CTO. The decisions marked *ruled* are the CTO's working rulings, given with the order for this request
- Spec sections changed: B5.4 gains one paragraph ("The text that the spec gains"). No sentence of the spec is replaced
- Accepted requests changed: none
- Protected parts touched (B0.9): none is changed. "The outbound TLS decision table (B5.4)" is carried out here: the client gets "required" or "if offered" from it and adds no row
- Invariants: INV-5 and INV-7 are served. None is changed
- Human review needed: none beyond the CTO. **One question is left to the CEO:** plain text after a failed TLS handshake (card T23, open point 4). Nothing here is cryptographic
- Sources: card T24b; card T23, open points 4, 5 and 13; `plan/status/T08b.md`, `T23a.md`, `T23c.md`, `T24a.md`; SCR-005; `crates/inkfold-mta/src/{queue,tls}.rs`; `crates/inkfold-smtp-codec/src/reply.rs`; RFC 1870, 2034, 3207, 3463, 5321, 6152 and 6531 in `vectors/third-party/smtp/`. **Not merged, and named so where used:** SCR-097, in pull request 165
- Line numbers: `main` at `7042b1a`. `rfc5321:3576` is line 3576 of `vectors/third-party/smtp/rfc5321.txt`, and so on

*Ruled*: a working ruling of the CTO. *Observed*: read in the named file. *Worked out*: a step of logic. *Judgment*: an opinion. *Recalled*: from memory. **O-n** is a point that is open for the CTO; the text shows the recommendation.

## Summary

Card T24b says which commands `edge-out` sends to another mail server. It does not say what each reply means for a recipient, when the client must stop, or what it may never do. This request says it: one result for each recipient, which fits the queue of T23c; no plain text on a connection after `STARTTLS` was sent; no change to a message's text; no `HELO`; every wait given by the caller.

The rule behind it: **before the final dot, a doubt means "not sent, try again". From the final dot on, a doubt means "it may have arrived", and never "failed".**

## Where a source disagrees with a ruling

| # | The ruling | The source | What this text does |
|---|---|---|---|
| S1 | 552 to `RCPT` is always "for now" | `rfc5321:3576` says so only for "too many recipients". For a message whose size was declared, `rfc1870:296`: "If a 552 code is returned, the client may not requeue the message for later delivery to the same recipient." Decision 4 declares the size, so both sentences apply | Follows the ruling; the cost and another way are in O-1 |
| S2 | `SMTPUTF8` is sent when the server offers it | `rfc6531:430`: a client that knows that neither envelope nor message needs it "SHOULD NOT supply the SMTPUTF8 parameter". For 8-bit, `rfc6152:124`: the parameter is for a client "when it wishes to transmit a content body consisting of a MIME message containing arbitrary lines of octet-aligned material" | **Departs from the letter of the ruling:** both are sent when offered *and* needed. O-2 |
| S3 | The caller, T24c, decides "with T23c's table" | T23c has no table. Its handoff says that the table is *owed by T24c* (`plan/status/T23c.md:46`). And T24c sends nothing ("Not in it. … sending"): the attempts are T24f's | "The caller" is T24f here, and the table is T24c's. O-3 |
| S4 | The values of the waits are the caller's and open | SCR-005 is accepted and has one of them: "The wait for that answer is 10 minutes" (`scr/005-outbound.md:179`) | The wait is an argument, and its value is not open. The card's "by default" goes |
| S5 | A list of points that has no step before the final dot | SCR-097 (accepted by the CTO, pull request 165, not merged) needs one: "a call-back just before the final dot, which can stop the transaction" | Added as decision 9 |
| S6 | `REQUIRETLS` stays out | `spec/SPEC.md:555`: "`REQUIRETLS` is honoured." | Stays out. That sentence of the spec is **not met** by version 1 until T23's open point 5 is answered |
| S7 | A malformed reply closes the connection | `rfc5321:2212`: "The sender MUST NOT intentionally close the transmission channel until it sends a QUIT command" | Follows the ruling and `reply.rs:18` ("the connection is out of step and must be closed"). A departure from a MUST, written down in decision 2 |
| S8 | After `STARTTLS` never plain text on that connection | `rfc3207:119` leaves it to the client after a 454; `:158` says that a client which cannot start the handshake "SHOULD abort the connection" | No conflict: stricter than the first, as the second |
| S9 | `<` and `>` in a path are refused | `rfc5321:2332`: both are allowed inside a quoted local part | Follows the ruling. An address such as `"a>b"@example.org` cannot be written to |
| S10 | Card ownership without `Cargo.lock` | Two dependencies more change the entry `edge-out` in `Cargo.lock` | Added to decision 1 |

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
| *Later*, stage, code if there is one | A 4yz, a 552 to `RCPT`, or any fault before the final dot | `Deferred(code)` |
| *Unanswered* | A fault from the final dot on | `Unanswered` |
| *No TLS*, with why | Decision 3 | The caller decides |
| *Lacks* 8BITMIME or SMTPUTF8 | Decision 4 | The caller decides: the next MX, else `Failed(None)` |

A code is 200 to 599 (`reply.rs`), so it fits the queue's `u16` and the 100 to 999 of SCR-097. The results for *Refused* and *Later* also carry the enhanced code, if there is one; the queue has no place for it (O-7).

The queue columns for `RCPT` and the final dot are the drafter's proposal; the table is owed by a later card (O-3, O-12).

**Stage by stage.** "Fault" is: the wait ended, the connection closed or failed, a malformed reply (any `ReplyError`, but `BytesBehind` only as decision 8 says), or a well-formed reply of a class that the stage does not have.

| Stage | Goes on with | 4yz | 5yz | Fault |
|---|---|---|---|---|
| Greeting | 2yz | *Later* | *Refused* | *Later*, close |
| `EHLO`, both | 2yz | *Later* | *Refused* | *Later*, close |
| `STARTTLS` | 2yz, and nothing behind it | *No TLS*, code | *No TLS*, code (O-4) | *Later*, close |
| Handshake | The caller's function gives a stream | | | *No TLS*, handshake |
| `MAIL` | 2yz | *Later* | *Refused* | *Later*, close |
| `RCPT`, each | 2yz | *Later* for this one; the next `RCPT` | *Refused* for this one, but 552: *Later* | *Later*, close |
| `DATA` | 354 only | *Later* | *Refused* | *Later*, close |
| Body, and decision 9 | Written whole | | | *Later*, close, **no final dot** |
| The final dot | | *Later* | *Refused* | ***Unanswered***, close |

- **A result that is there stays.** A recipient that had its own 4yz or 5yz at `RCPT` keeps it. How the dialogue ends is the result of all the others.
- No recipient accepted: no `DATA`, but `QUIT`.
- Only the first digit counts (`rfc5321:3043`), with one exception: "message data MUST NOT be sent unless a 354 reply is received" (`rfc5321:1135`).
- A lost connection before the dot is "for now" as in `rfc5321:1675`: "treat the mail transaction as if a 451 response had been received".
- The reply to the final dot is for the whole message: "either the message is accepted by the server for delivery […] or it is not accepted" (RFC 5321, 4.1.1.4).
- **"From the final dot on" begins when the first byte of the last line `.` CRLF is given to the stream** (O-5). A write that fails half way may have arrived.
- **A 3yz after the final dot is *Unanswered*** (O-5). The ruling on a wrong class says "for now", and the one on the final dot names only "missing or malformed". Only a 4yz or 5yz says that the server has not taken the message.
- **`QUIT` changes no result.** The results are fixed before it is sent. Its reply is waited for, for its time, and is not judged.
- **After a fault the client closes without `QUIT`** (S7). After a well-formed refusal it sends `QUIT` (*judgment*; the rulings do not name it).

| Option for a 5yz before `RCPT` | Judged |
|---|---|
| **Stage and code go to the caller (ruled)** | A 554 greeting of one MX says nothing about the next one. The client knows one server only |
| The client says "failed for good" | One badly set host among three would bounce all mail to that domain |
| The client says "for now" | A refusal that is final is told to the member after five days |

*Cost:* until T24c's table is written, nobody can say what a member sees for a 5yz at `MAIL`. *Would change it:* a server in the pilot that answers `DATA` with a class that this table calls a fault.

**The member's side.** `docs/company/decisions.md:118`, the CEO's answer: "yes, clear "unknown" status with a "send again" button and a warning that it may arrive twice". *Unanswered* is what makes `went_unanswered` true in the queue.

### 3. TLS (*ruled*; O-4)

- The caller asks for one of two: **TLS required**, or **TLS if offered**. They come from `tls_requirement`: only `Opportunistic` is "if offered" (`tls.rs:38`; `plan/status/T23a.md:30-31`). The other four are "required".
- *Required* and not offered: *No TLS*, not offered; `QUIT`; no address has been sent. *If offered* and not offered: the dialogue goes on in plain text.
- **Offered: the client sends `STARTTLS`, and from then on it never sends anything but `QUIT` in plain text on that connection.** A 454 and a failed handshake are results of their own, so the caller can tell them from every other fault.
- **Bytes behind the reply to `STARTTLS` end the dialogue,** as T08b says. The spec says "MUST discard any bytes received before the TLS handshake completes" (`spec/SPEC.md:555`). Closing is stricter: such bytes are never used.
- The handshake, its certificate check and the versions are a function of the caller. It gives back a stream only if the requirement of that host is met.
- After a failed handshake the connection is closed without `QUIT`: the function had the stream.
- After the handshake `EHLO` is sent again, and everything from the first one is forgotten: the client "MUST discard any knowledge obtained from the server, such as the list of SMTP service extensions" (`rfc3207:215`). A `STARTTLS` in the second list is ignored.

**Open, and the CEO's: may the caller connect again and send in plain text after a 454 or a failed handshake, when TLS was only "if offered"?** Card T23, open point 4: "Whether a failed handshake may also fall back to plain text is the CEO's to decide". This request does not decide it. **The client has no argument that says "do not ask for TLS",** so such a retry cannot be built by accident. If the CEO says yes, that argument is added by a request of its own.

| Option after a 454 or a failed handshake | Judged |
|---|---|
| **Stop on this connection, and tell the caller which it was (ruled)** | Nobody on the path can bring a dialogue that asked for TLS back to plain text on that connection |
| Go on in plain text at once | `rfc3207:119` allows it. It would decide the CEO's question |
| One result "for now" for all | The caller could not count such hosts, and TLS reports would have nothing to say |

*Cost:* until the CEO answers, a server whose TLS is broken gets no mail from us, also where nothing requires TLS. *Would change it:* the CEO's answer.

### 4. `8BITMIME`, `SMTPUTF8` and `SIZE` (*ruled*, with S2; O-2)

| Extension | When the parameter is sent | Not offered |
|---|---|---|
| `SIZE` | Always when offered: `SIZE=` and the length of the message | Left out |
| `8BITMIME` | Offered, and the message has a byte above `0x7F`: `BODY=8BITMIME` | *Lacks*, if there is such a byte. `rfc6152:178`: "must not, under any circumstances" send it |
| `SMTPUTF8` | Offered, and needed: `SMTPUTF8` | *Lacks*, if it is needed (`rfc6531:292`) |

- **The order in the line is `SIZE`, `BODY`, `SMTPUTF8`** (*judgment*: the grammar allows any). With all three: `MAIL FROM:<a@example.org> SIZE=21 BODY=8BITMIME SMTPUTF8`.
- Judged from the last `EHLO` before `MAIL`. *Lacks* comes before `MAIL`, so no address was sent. Then `QUIT`.
- The size is "the number of octets, including CR-LF pairs, but not the SMTP DATA command's terminating dot or doubled quoting dots" (`rfc1870:148`). The two signature fields in front of the message count.
- **The number that the server names is not read.** A message that is too large gets its 552 at `MAIL`, before a byte of it is sent, and the caller sees stage and code. So the client needs no reader for a number. *Cost:* one command more. O-13.
- **The client never converts a body, a header or an address.** RFC 6152 allows a conversion to 7 bits. It would break the DKIM signature, which is made before (`plan/status/T24a.md`: "Every change of line ends or transfer encoding comes before `read`").
- **Two exceptions, neither a conversion:** a dot at the start of a line is doubled (`rfc5321:3423`, 4.5.2). And a message that does not end in CRLF gets one before the final dot (O-8): RFC 5321, 4.1.1.4, says "MUST either reject the message as invalid or add <CRLF>", and the body hash is made as if it were there (`plan/status/T24a.md:74`).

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

### 6. Every wait is an argument with a name (*ruled*, with S4)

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
| final dot | To the end of the reply | 10 minutes (`:3656`). **Fixed by SCR-005, `:179`** |
| quit | To the end of the reply, or to the close | no figure |

- A wait runs from the first byte of the command to the last byte of the whole reply, so a server that sends one byte at a time gains nothing (*judgment*; `rfc5321:3615`: "a timer is set for each SMTP command and for each buffer of the data transfer").
- The client has **no default** and no number of its own. The other values stay T23's open point 13, and so do the two budgets of a reply (bytes, lines) and the length of a block: they are arguments too.
- *Worked out:* the time for all blocks grows with the message. 52,428,800 bytes in blocks of 65,536 (an example, not a proposal) are 800 blocks, and 800 × 3 minutes are 40 hours for a server that is as slow as it may be. O-9.

*Option not taken:* constants from the RFC. Four of ten have no figure. *Would change it:* nothing known.

### 7. What the client never does (*ruled*; O-10)

- **No pipelining.** Each command waits for its reply, as `rfc5321:2996` asks without the extension: "the sender MUST wait for this response before sending further commands". *Cost:* one round trip for each recipient. *Would change it:* measured times in the pilot.
- One connection, one transaction. No `RSET`, no second message, no `BDAT`.
- `REQUIRETLS` is not read and not sent (S6).
- The name for `EHLO` is an argument. `MAIL FROM:<>` is allowed, for bounces.
- **Refused before a byte is sent:** CR, LF, `<` or `>` in the given sender or a recipient. Without it, an address could carry a command of its own.
- The refusal names the place of the recipient, or the sender, or the name, and never the text (INV-7). It is an error of the call, and nobody gets a result, because nothing was tried. The first one found is told, in this order: the `EHLO` name, the sender, the recipients by their places, the message (O-8, O-10). The caller settles that recipient itself and calls again without it (O-14).
- No address, reply text or server name in a log or an error, and no `Debug` on what holds one.

### 8. Two points from the review of T08b (*ruled*; O-6)

- **After a reply that ended, the client calls `next` once more with what is left.** Bytes there end the dialogue (`BytesBehind`). This is right only because there is no pipelining (`plan/status/T08b.md:24`).
- **What the complete reply said still counts** (O-6). The reader gives the last line first and the error with the next call (`reply.rs:91-93`). So a 250 to the final dot with bytes behind it is *Delivered*, and a 550 to `RCPT` stays *Refused*. A good server can do this: a 421 may come "asynchronously from command receipt" (`rfc5321:1654`), behind a 250. Read as "no answer", that would send the message again at each attempt.
- `enhanced` is ignored on a greeting and on replies to `EHLO`: "other than the initial greeting and any response to HELO or EHLO" (RFC 2034, section 3).

*Its limit:* bytes that arrive in a later read are not seen by that call. They would be taken as the reply to the next command. O-11 is about the one place where this can lose a message.

### 9. The caller's step before the final dot (S5; not in the rulings)

- When the whole message is written, and before the first byte of the last line, the client calls a function of the caller with **the places of the accepted recipients**, and waits for it.
- It says "go" or "stop". The caller syncs its line 11 there (SCR-097, O1 (a)).
- *Stop:* no final dot, the connection is closed without `QUIT`, which would be text of the message. All accepted recipients are *Later* without a code.
- The client puts no time on this function. *Worked out:* if the server gives up meanwhile, the dot that follows fails or gets no answer. That is *Unanswered*, the safe side.
- If the caller drops the call before "go", nothing was sent. After "go", every accepted recipient counts as *Unanswered*, which is what an open line 11 says.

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
| The recipient's operator | No mail to a server that knows only `HELO`, that ends lines with a bare LF, or whose reply lines are over 512 bytes (T08b). No mail to a server that offers `STARTTLS` and fails at it, until the CEO answers. One connection for each message, one command at a time. After a broken reply the connection closes without `QUIT` |
| The recipient | A second copy, if a server takes the message and its answer is lost (SCR-005, R7) |
| The member | A bounce for 8-bit mail to a server without `8BITMIME`, where others convert. An address with `<` or `>` in quotes cannot be used. For a 552 to `RCPT` that means "too large", the bounce comes after up to five days (O-1). A message with `REQUIRETLS` cannot be sent |
| This install's operator | A result can be told from another by its stage and code. No text of a server is kept, so "what did they answer" has a number and no words |

## What is replaced in card T24b

| Now | Proposed |
|---|---|
| "**Owns.** `crates/edge-out/src/client.rs` and tests." | Decision 1 |
| "`STARTTLS` when asked for" | "`STARTTLS` whenever it is offered", decision 3 |
| "For each recipient: delivered, failed for good, failed for now, no answer after the final dot; with the reply code." | The six results of decision 2 |
| "the wait after the final dot is 10 minutes by default" | Decision 6: an argument, no default; the caller gives SCR-005's 10 minutes |

"Bytes in front of the TLS handshake are refused" and "TLS is a function of the caller" stay.

## The text that the spec gains

For B5.4, behind the sentence that ends in "(STARTTLS injection).":

> As an SMTP client, `edge-out` gives one result for each recipient. Any fault before the final dot means "not sent, try again"; any fault from the final dot on means that the message may have arrived, and never "failed". A 5yz before `RCPT` is judged by the caller, who may try the next MX host. Once `STARTTLS` was sent, nothing but `QUIT` goes out in plain text on that connection. A message that needs `8BITMIME` or `SMTPUTF8` fails at a host without it: `edge-out` never converts a message. Version 1 sends no `HELO`, no pipelined commands and no `REQUIRETLS`.

`spec/SPEC.md` is not edited: the CEO owns it.

## Tests that card T24b must carry

All over an in-memory stream with a fake server and a paused clock.

1. **The worked example,** byte for byte, both endings. **The table of decision 2, cell by cell:** each stage with 2yz, 3yz, 4yz, 5yz, a malformed reply, a close and a time that ends. For each: the result of every recipient, the commands that were sent, and `QUIT` or none.
2. A mix: one recipient refused, one for later, one accepted, and then each ending. The first two keep their results.
3. 552 to `RCPT`: *Later*. 552 to `MAIL` and after the final dot: *Refused*.
4. No recipient accepted: no `DATA`.
5. **The final dot:** nothing, a close, half a reply, a bare LF, a 3yz: *Unanswered*. A stream that fails at the first and at each later byte of the last line: *Unanswered*; one that fails at the last byte before it: *Later*.
6. **TLS:** required and not offered; 454; 5yz; the function fails; its time ends. In none of them does an address reach the stream, and after `STARTTLS` nothing but `QUIT` goes out in plain text. "If offered" and not offered goes on.
7. Bytes behind the reply to `STARTTLS`: the caller's function is not called.
8. The second `EHLO` counts: `8BITMIME` only in the first list gives *Lacks*; a `STARTTLS` in the second is ignored.
9. The parameters: each extension offered or not, needed or not, with the exact bytes of `MAIL`. Names in small letters. A name in the first line of the reply is not an extension. `SIZE` counts the message without doubled dots.
10. **The dot:** a line that begins with a dot, a line of one dot, a dot as the first byte of the message, and one at each border between two pieces and between two blocks. Property: what the fake server undoes is the message, byte for byte, for any cut.
11. Each wait by its name: a reply just before its end is taken, one just after is a fault. A server that sends one byte at a time does not get more time. No reply comes to `QUIT`: the results are the same.
12. Refused before a byte is sent: CR, LF, `<`, `>` in the sender and in each recipient. `MAIL FROM:<>` goes out.
13. **Bytes behind a reply** (`BytesBehind`) at each stage: the dialogue ends, and no further command is sent. With a 250 to the final dot: *Delivered*. With a 550 to `RCPT`: *Refused* for this one.
14. **A greeting and an `EHLO` reply that look as if they had an enhanced code:** it does not appear in the result.
15. **The step before the dot:** it is called once, with the right places, after the last byte of the message and before the first of the last line. *Stop*: the last line is never sent.
16. A canary: an address and a reply text of the fake server appear in no error and no `Debug` text.

## Effects elsewhere

- **T24b:** amended in this pull request, not released.
- **T24c** owes the table from result to `Outcome` (`plan/status/T23c.md:46`), and its card does not say so (O-3). **T24f** is the caller: it gives the waits, the TLS function and the step before the dot, and chooses the next MX.
- **T24a** changes nothing: the client takes the two pieces that `signed` gives.
- **T24d:** a bounce can name stage, code and enhanced code only if the client's result is still at hand. After a restart the journal has the code alone.
- **T23**, open point 4: still open, and now with a cost that is felt (decision 3). Open points 5 and 13 stay open.
- **SCR-097:** if pull request 165 does not merge as it is, decision 9 has to be read again.

## What this does not decide

Which MX host is next; what a member sees for each 5yz before `RCPT`; the values of the waits and budgets; the TLS client, its versions and its checks (T23b); lines over 1,000 octets, which the server judges; the text of a bounce; TLS reports.

## Open for the CTO

| # | Question | Options | Recommendation (*judgment*) |
|---|---|---|---|
| O-1 | 552 to `RCPT` (S1) | (a) always for now, as ruled. (b) For good if the enhanced code is 5.2.3 or 5.3.4 (`rfc3463:382`, `:434`: message too large), else for now | (a), medium. It never bounces wrongly. (b) is a few lines, and right only for servers that send such a code |
| O-2 | When are `SMTPUTF8` and `BODY=8BITMIME` sent (S2)? | (a) When offered and needed. (b) Whenever offered, the letter of the ruling: then no one has to know what a message needs, but a server passes plain mail on as mail that needs the extension, and may refuse it further on (*worked out*) | (a), high |
| O-2b | Who says that a message needs `SMTPUTF8`? RFC 6531, 3.2, counts headers "at any level within its MIME structure" | (a) The caller, from the opened body (T24e), and the client adds: any byte above `0x7F` in an address. (b) The client looks at the first header too, and misses the inner ones | (a), medium. For `8BITMIME` the client looks itself: any byte above `0x7F` |
| O-3 | Where does the table from result to `Outcome` live? | (a) T24c, as T23c's handoff says; its card gets a line. (b) T24f, which is the only user | (b), medium: T24c sends nothing |
| O-4 | A 5yz to `STARTTLS`. The rulings name a 454 only | (a) *No TLS* with its code, as the 454. (b) *Refused* | (a), high |
| O-5 | When "sent" begins, and a 3yz after the dot | (a) At the first byte of the last line; a 3yz is *Unanswered*. (b) When the write has returned; a 3yz is "for now" | (a), high. (b) can say "failed" of a message that arrived |
| O-6 | A complete reply with bytes behind it, above all a 250 to the final dot | (a) The reply counts, and the dialogue ends. (b) It is malformed: *Unanswered*, the letter of the rulings read together | (a), high. (b) sends a second copy at each attempt to a server that did nothing wrong |
| O-7 | Does a result carry the enhanced code? The ruling to ignore it at two stages suggests that it counts at the others | (a) Yes, for T24d's bounce. (b) No, code only | (a), medium. With (b), test 14 has nothing to test |
| O-8 | A message without a last CRLF, and one with a bare CR or LF | (a) Add the last CRLF; refuse a bare CR or LF before a byte is sent, in the same pass that looks for 8-bit bytes. (b) Refuse both. (c) Trust T24a, which refuses the second (`crates/edge-out/src/dkim.rs:31`) | (a), high for the first, medium for the second: a bare LF is how one message is smuggled inside another, and this is the last place before the wire |
| O-9 | A bound on the whole transaction | (a) None in the client; the caller may drop the call. (b) An eleventh argument | (a), medium. RFC 5321, 4.5.3.2, wants waits "per command" and not one for all |
| O-10 | What else is refused before a byte is sent | (a) All control bytes in a path (the grammar has none, `rfc5321:2332`), and in the `EHLO` name everything but printable ASCII without a space (`rfc6531:548` wants ASCII there). (b) Only the four of the ruling, in paths only | (a), high: no legal address is lost, and the `EHLO` name has the same hole |
| O-11 | Bytes that wait to be read just before the final dot | (a) They end the dialogue: *Later*, no dot. (b) Not looked at. Then a server that answered `DATA` twice has a stray 250 waiting, and the client says *Delivered* of a message that the server may refuse | (a), medium. *Cost:* a server that refuses in the middle of the body is tried again, where its code could have been read |

| O-12 | A 5yz after the final dot. RFC 5321, 4.2.5, says "SHOULD not again attempt delivery to the same server", which leaves another one open | (a) "Failed for good" for the accepted recipients, as the card had it. (b) The caller decides, as before `RCPT` | (a), medium: the server has judged this message. The result has its stage, so (b) needs no change of the client |
| O-13 | The number behind `SIZE` | (a) Not read; the server refuses at `MAIL`. (b) The client refuses a message above it (`rfc1870`, section 7, calls that the minimum) | (a), high: the same result without a reader |
| O-14 | What does the caller record for an address that was refused before a byte was sent? | (a) `Failed(None)`: it will never be sendable. (b) `Deferred(None)` | (a), medium. It belongs in the table of O-3. Better still, T24e refuses such a submission before it is accepted |

O-2, O-4 to O-6, O-8 and O-10 to O-13 are in the card as recommended. If the CTO rules otherwise, the card changes with them.

**For the CEO, through the CTO:** plain text after a 454 or a failed handshake, when TLS is only "if offered" (decision 3).

## Draft row for the decisions log

> | (date) | **SCR-098 accepted: one SMTP dialogue as a client.** One result for each recipient. A fault before the final dot is "for now", one from the final dot on is "no answer" and never "failed". A 5yz to the greeting, `EHLO`, `MAIL` or `DATA` goes to the caller with stage and code. A 552 to `RCPT` is "for now". After `STARTTLS` nothing but `QUIT` in plain text on that connection. No conversion of a message, no `HELO`, no pipelining, no `REQUIRETLS` in version 1. Every wait is the caller's. A step of the caller before the final dot, for SCR-097. O-1 to O-14: (as ruled). | CTO, under the CEO's delegation | Card T24b did not say what a reply means, and its builder stopped | `HELO` as a fallback; conversion to 7 bits; constants for the waits | The `HELO` fallback is a SHOULD of RFC 5321 that is not followed. `REQUIRETLS` "is honoured" (B5.4) is not met. Plain text after a failed handshake is open and the CEO's |

## Not verified

- No live server was spoken to, and nothing was run. How often a server knows only `HELO`, lacks `8BITMIME`, sends 552 to `RCPT` or puts a 421 behind a 250 is *not known*.
- The behaviour of other mail servers in "What is seen from outside" is *recalled*.
- The RFC texts are the copies in the repository. Whether a later RFC or an erratum changes a quoted sentence was not checked.
- The queue and the reader were read, not run. That tokio's in-memory stream can fail at a chosen byte (test 5) was not tried; the fake may need a stream of its own.
- SCR-097 was read on its branch, not on `main`.
- Not reviewed by a human.
