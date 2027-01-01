# SCR-029: The replies of the SMTP session that B5.1 does not give

- Status: accepted by the CTO under the CEO's delegation on 2026-12-28, after two Fable 5.2 checks (the first draft, then the corrected text) and the CTO's read of the whole text. Card T12a is being built on it (pull request 24). Amendment 1, at the end, changed rows 12, 27, 34 and 40 and rules 2, 7, 16 and 17 in place after the Fable 5.2 review of that pull request. `spec/SPEC.md` is not edited here: the text below is what B5.1 gains **Read with [SCR-118](118-smtp-replies-for-the-directory.md), accepted on 2026-12-31,** which amends rows 42 to 45 of the table "`MAIL` and `RCPT`"
- Date: 2026-12-28
- Author: CTO (Fable 5.2), drafted by an agent
- Spec sections changed: B5.1
- Protected parts touched: the SMTP rules (B0.9)
- Human review needed: none beyond the CTO. No cryptography is touched
- Sources: card T12, points OP-2 and OP-3; a check of its reply table against the RFC texts; the texts in `vectors/third-party/smtp/` (with card T12 they are on the branch `39-t12a-smtp-session` until pull request 24 merges); the merged `inkfold-smtp-codec`; SCR-024

## Summary

B5.1 gives a reply for a few cases. Card T12a needs one for every case it meets. This request gives that table,
the source of each reply, and the rules that go with it. It changes or adds to B5.1 in eight places:

- the bare `554` for early bytes gains an enhanced code and a close, after `STARTTLS` as after `DATA`;
- a command line that is too long ends the connection;
- `STARTTLS` and `REQUIRETLS` are advertised only when they can be used;
- `HELO` is accepted beside `EHLO`;
- the 10 minutes for DATA are read as the longest wait, not as a total;
- it is said what counts as one of the 3 messages;
- the bytes that one session may have read and dropped get a bound;
- the replies are those of the table.

Words in double quotes that stand beside a source are exact. *Judgment* marks what the texts do not require.
*Departure* marks what a text says otherwise. "Table 1" is Table 1 of RFC 5248, which lists the basic codes that usually go with each
enhanced code. It calls itself "a non-exclusive list".

## The reply table

`<name>` is the edge's own name (OP-11 of the card). *Goes on* means that the session stays open.

### Opening and general commands

| Row | Case | Reply | Session | Source |
|---|---|---|---|---|
| 1 | A connection is accepted | `220 <name>` | goes on | RFC 5321 §4.3.2, connection establishment: "S: 220". No enhanced code: RFC 2034 §4 (rule 1) |
| 2 | Too many sessions in all, or too many from one network | `421 4.3.2 <name>` as the opening line | closes | B5.1 has the limits and no reply. The texts show no `421` as an opening line. RFC 5321 §4.3.2 lists "E: 554" there, and §3.1 then wants a wait for `QUIT`. *Judgment* (rule 12) |
| 3 | `EHLO` | first line `250-<name>`, then one line for each extension: `250-` before all but the last, `250` and a space before the last | goes on, any transaction is dropped | RFC 5321 §4.1.1.1: "there is no transaction in progress and all state tables and buffers are cleared". The form: the grammar `ehlo-ok-rsp` there |
| 4 | `HELO` | `250 <name>`, one line | goes on, any transaction is dropped | RFC 5321 §4.1.1.1: "servers MUST support the HELO command and reply properly to it" (rule 5) |
| 5 | `RSET` | `250 2.0.0` | goes on, any transaction is dropped | RFC 5321 §4.1.1.5: "Any stored sender, recipients, and mail data MUST be discarded" |
| 6 | `NOOP` | `250 2.0.0` | goes on | RFC 5321 §4.1.1.9: "It specifies no action other than that the receiver send a" `250` reply |
| 7 | `QUIT` | `221 2.0.0 <name>` | closes | RFC 5321 §4.1.1.10: "and then close the transmission channel" |
| 8 | `VRFY`, `EXPN`, at any time | `252 2.5.0` | goes on | RFC 5321 §7.3: "the SMTP server MUST return a 252 response" (rule 3) |
| 9 | Unknown command, `HELP` included | `500 5.5.2` | goes on | RFC 5321 §3.8: "Servers are expected to be tolerant of unknown commands, issuing a 500 reply and awaiting further instructions from the client". For `HELP`, departure from RFC 5321 §4.1.1.8, "SMTP servers SHOULD support HELP without arguments", because the codec does not know the command |
| 10 | Malformed command: a known verb with arguments its syntax does not allow | `501 5.5.4` | goes on | RFC 5321 §4.3.2: "Syntax error in command or arguments" |
| 11 | `MAIL` before `EHLO` or `HELO`, or with a transaction open. `RCPT` without `MAIL`, or after the first chunk. `MAIL` or `RCPT` in a failed transaction (rule 6) | `503 5.5.1` | goes on | RFC 5321 §4.1.4: "If the commands in a transaction are out of order to the degree that they cannot be processed by the server, a 503 failure reply MUST be returned" |

### `STARTTLS`

| Row | Case | Reply | Session | Source |
|---|---|---|---|---|
| 12 | Accepted | `220 Ready to start TLS` | goes on in TLS, in the state before `EHLO`: `MAIL` without a new `EHLO` or `HELO` is row 11 | RFC 3207 §4: "220 Ready to start TLS" (rule 2). The state: §4.2, "the SMTP protocol is reset to the initial state" |
| 13 | Before `EHLO`, after `HELO`, with a transaction open, or after TLS | `503 5.5.1` | goes on | The texts are silent. RFC 3207 §4 names `220`, `501` and `454` only. *Judgment*: the general reply for a command out of order |
| 14 | The edge cannot start TLS now | `454 4.7.0` | goes on | RFC 3207 §4: "454 TLS not available due to temporary reason" |
| 15 | The handshake fails | none | closes | The texts are silent on the server. *Judgment*: nothing more is sent in the clear |

### `MAIL` and `RCPT`

| Row | Case | Reply | Session | Source |
|---|---|---|---|---|
| 16 | `MAIL` accepted, the empty sender included | `250 2.1.0` | goes on | RFC 2034 §6, an example: "S: 250 2.1.0 Originator" |
| 17 | `RCPT` accepted. `<Postmaster>` without a domain is always accepted | `250 2.1.5` | goes on | RFC 2034 §6, an example: "S: 250 2.1.5 Recipient". For `Postmaster`, rule 11 |
| 18 | Source route in either command | as for the mailbox without the route | goes on | RFC 5321 §4.1.1.3: "Receiving systems MUST recognize source route syntax but SHOULD strip off the source route specification" (rule 4) |
| 19 | Empty `RCPT` path, or a route with no mailbox behind it | `501 5.1.3`; for such a route in `MAIL`, `501 5.1.7`. `MAIL FROM:<>` is valid (row 16) | goes on | RFC 5321 §4.1.2: "Forward-path = Path", so an empty one is a syntax error. The choice of enhanced code is *judgment* |
| 20 | Unknown or killed alias | `550 5.1.1` | goes on | B5.1 |
| 21 | No valid KeyBundle, at `RCPT` or at the end of the message | `451 4.7.0` | goes on | B5.1 for the code. It names no moment: that the reply can also come at the end of the message is new, and *judgment* |
| 22 | A recipient after the hundredth accepted one, known or not | `452 4.5.3` | goes on | B5.1. The limit is checked before the lookup (rule 17) |
| 23 | Unknown parameter; any parameter after `HELO`; `REQUIRETLS` before TLS | `555 5.5.4` | goes on | RFC 5321 §4.1.1.11: "If the server SMTP does not recognize or cannot implement one or more of the parameters associated with a particular MAIL FROM or RCPT TO command, it will return code 555." The last two cases are *judgment* (rules 5 and 14) |
| 24 | A known parameter given twice or with a bad value | `501 5.5.4` | goes on | The texts name no code. *Judgment* (rule 10) |
| 25 | `SIZE` above 52,428,800 | `552 5.3.4` | goes on | RFC 1870 §6.1: "If the indicated size is larger than the server's fixed maximum message size, the server responds with code" `552` |
| 26 | A fourth message, at `MAIL` | `421 4.3.2 <name>` | closes | B5.1 has the limit and no reply. RFC 5321 §4.2.3: "This may be a reply to any command if the service knows it must shut down". That a limit is such a case is *judgment* (rule 12) |

### The message

| Row | Case | Reply | Session | Source |
|---|---|---|---|---|
| 27 | `DATA` accepted | `354 Start mail input` | goes on | RFC 5321 §3.3: "If accepted, the SMTP server returns a 354 Intermediate reply" |
| 28 | `DATA` without `MAIL` or without a recipient | `503 5.5.1` | goes on, the state is unchanged | RFC 5321 §3.3 allows `503` or `554`. `503` is *judgment*: one reply for every command out of order |
| 29 | `DATA` after a chunk of the same message, or in a failed transaction | `503 5.5.1` | goes on, the transaction is failed | RFC 3030 §2: "DATA and BDAT commands cannot be used in the same transaction." It names `503`. The failed state: "The state resulting from this error is indeterminate." (rule 6) |
| 30 | `BDAT` without `MAIL`, without a recipient, after `HELO`, or in a failed transaction | `503 5.5.1`, after its bytes were read and dropped | goes on. An open transaction is failed, or over if this chunk was the last (rule 6) | RFC 3030 §2: "Any BDAT command sent after the BDAT LAST is illegal and MUST be replied to with a 503". The `503` of the other cases: RFC 5321 §4.1.4, as in row 11. The failed state: RFC 3030 §2, "The resulting state from a failed BDAT command is indeterminate." Departure from RFC 5321 §4.1.4, "the SMTP server MUST stay in the same state" (rule 6) |
| 31 | A chunk that is not the last | `250 2.0.0` | goes on | RFC 3030 §2: "A 250 response MUST be sent to each successful BDAT data block within a mail transaction." |
| 32 | The message is stored | `250 2.6.0` | goes on | B5.3 for the moment: "only then reply `250`". The code: RFC 2034 §6, an example: "S: 250 2.6.0 Message accepted" |
| 33 | The message is larger than 52,428,800 bytes: by `DATA`, or in the first chunk that does not fit. Later chunks of that message are row 30, although the codec says `OverBudget` in each | `552 5.3.4`, at `EndOfData` or at the `EndOfChunk` of that first chunk | goes on. The transaction is over after `DATA` or a last chunk, and failed after any other chunk (rule 6) | RFC 1870 §4: "will be rejected with a permanent failure (552) reply code" |
| 34 | No room: the caps on sealed size, or a full spool. Said at the end of the message only | `452 4.3.1` | goes on | B5.1, B3.3 and B5.3 |
| 35 | More than 52,428,800 bytes were read and dropped in this session | `552 5.3.4` if the `DATA` or the chunk being dropped is refused for its size (row 33); otherwise `421 4.3.0 <name>` | closes | Departure from RFC 3030 §2, because the bytes would otherwise have no end. For `552`: RFC 1870 §4, as in row 33, and departure from RFC 5321 §3.8 in the close (rule 7) |

### Errors that end the session

| Row | Case | Reply | Session | Source |
|---|---|---|---|---|
| 36 | A bare CR or LF (`BareCr`, `BareLf`) | `554 5.5.2` | closes | B5.1. Departure from RFC 5321 §3.8 (rule 9) |
| 37 | Bytes after `DATA` or `STARTTLS` and before the reply (`EarlyBytes`), whatever that reply would be | `554 5.5.1` | closes | B5.1 has a bare `554` after `DATA`, and an empty buffer after `STARTTLS`. The enhanced code and the close are new (rules 1 and 9). Departure from RFC 5321 §3.8. For `STARTTLS` also from RFC 2920 §3.2 and from the list of replies in RFC 3207 §4 |
| 38 | A bad `BDAT` line (`BadChunkSize`) | `501 5.5.4` | closes | SCR-024, accepted. Departure from RFC 5321 §3.8 |
| 39 | A command line above 512 bytes, its CRLF included (`LineTooLong`) | `500 5.5.2` | closes | RFC 5321 §4.3.2: `500` is for the "command line too long" case. Departure from §3.8 in the close (rule 9), and from three extensions in the length (rule 8) |
| 40 | A deadline passed while waiting for a command or for the bytes of a message | `421 4.4.2 <name>` | closes | RFC 5321 §3.8 allows the close: "After a timeout, as specified in Section 4.5.3.2, occurs waiting for the client to send a command or data." That `421` goes with it is *judgment* |
| 41 | `NothingToAnswer`, a defect of ours | `421 4.3.0 <name>` | closes | RFC 5321 §3.8 allows `421` and a close when the service must stop. *Judgment* that a defect is such a case |

## Where each enhanced code comes from

| Code | What defines it (RFC 3463 §3) | In Table 1 with this basic code? |
|---|---|---|
| `2.0.0` | "It should be used for all errors for which only the class of the error is known." The use for success is the `QUIT` example of RFC 2034 §6: "S: 221 2.0.0 Goodbye" | yes ("Any") |
| `2.1.0` | "Something about the address specified in the message caused this DSN." | none given |
| `2.1.5` | "This mailbox address as specified was valid." | yes, `250` |
| `2.5.0` | "the problem cannot be well expressed with any of the other provided detail codes" | yes, `252` |
| `2.6.0` | "Other or undefined media error". Only the example of RFC 2034 supports it for a stored message | none given |
| `4.3.0` | "something about the system has caused the generation of this DSN" | yes, `421` |
| `4.3.1` | "Mail system storage has been exceeded." | yes, `452` |
| `4.3.2` | "Examples of such conditions include an immanent shutdown, excessive load, or system maintenance." | no, it has `453` |
| `4.4.2` | "unable to complete the message transaction, either because of time-out, or inadequate connection quality". The text speaks of an outbound connection | yes, `421` |
| `4.5.3` | "More recipients were specified for the message than could have been delivered by the protocol." | no, it has `451`. B5.1 fixes the code |
| `4.7.0` | "This status code may also be used when the condition cannot be further described because of security policies in force." | yes for `454`; no for `451`, which B5.1 fixes |
| `5.1.1` | "The mailbox specified in the address does not exist." | yes, `550` |
| `5.1.3` | "The destination address was syntactically invalid." | yes, `501` |
| `5.1.7` | "The sender's address was syntactically invalid." | none given |
| `5.3.4` | "The message is larger than per-message size limit." | yes, `552` |
| `5.5.1` | "A mail transaction protocol command was issued which was either out of sequence or unsupported." | yes, `503` and `554` |
| `5.5.2` | "could not be interpreted, either because the syntax was wrong or the command is unrecognized" | yes for `500`; no for `554`, which B5.1 fixes |
| `5.5.4` | "A valid mail transaction protocol command was issued with invalid arguments, either because the arguments were out of range or represented unrecognized features." | yes, `501` and `555` |

## The rules

**1. Every reply carries an enhanced code, except `354`, the greeting, and the reply to `EHLO` and `HELO`.** One
more exception is rule 2.
RFC 2034 §4: "These codes must appear in all 2xx, 4xx, and 5xx response lines other than initial greeting and
any response to HELO or EHLO." It holds after `HELO` too: "regardless of whether or not EHLO is employed by the
client". The code comes first in the text. In every `221` and `421` the edge's name follows it, as in
`221 2.0.0 <name>`: RFC 5321 §4.2.3 shows the name in both. No text says where it goes beside an enhanced code
(*judgment*). The opening `421` of
row 2 is not a greeting: RFC 5321 §4.2 uses that word only for the `220` line. It carries a code (*judgment*).
For early bytes the proposal is `5.5.1`: the bytes came out of sequence, and it is the one precise code of the
protocol group that Table 1 lists with `554` (*judgment*).
*Cost:* the reply to early bytes is no longer the bare `554` of B5.1.

**2. The `220` after `STARTTLS` stays bare**, as RFC 3207 §4 and its example in §5 show it: "S: 220 Go ahead". "Bare"
means without an enhanced code. The text behind the code is that of RFC 3207 §4.
*Judgment:* this is a departure from the letter of RFC 2034 §4, quoted in rule 1. Table 1 does list `220` with
two codes, X.5.0 and X.7.0, so a code would have been possible.
*Cost:* a client that insists on a code in every `2xx` line would miss it here.

**3. `VRFY` and `EXPN` get `252` and verify nothing.** RFC 5321 §7.3: "If a site disables these commands for
security reasons, the SMTP server MUST return a 252 response, rather than a code that could be confused with
successful or unsuccessful verification." That leaving the commands out counts as this case is *judgment*. The
codec does not hand over their argument, so a `VRFY` without one gets `252` too. Appendix A stays true: neither
command is implemented.
*Cost:* `252` sounds friendlier than `502` and tells a client nothing.

**4. A source route is dropped and the mailbox is used.** RFC 5321 §4.1.2 says of the route that it "MUST BE
accepted, SHOULD NOT be" and "generated, and SHOULD be ignored" (a comment in the grammar, over two lines).
The codec accepts the syntax today: the whole path
reaches the session, and `Envelope::has_source_route` says whether it begins with `@`. So no change to the
codec is needed. The session takes what stands after the first `:`. No domain name in a route can hold a `:`.
Without a `:`, or with nothing behind it, row 19 applies. The names in the route are not checked, logged or
used. That is a cut at one byte, not a second parser.
Appendix A has "N for VRFY, EXPN and source routes". This request reads it as *a route is never followed*,
not as *routes are refused* (*judgment*). So the words of Appendix A stay.
*Cost:* a mistake in the names of a route goes unnoticed.

**5. `HELO` is accepted, and resets like `EHLO`.** The states of B5.1 do not name it. After it no extension is
in force. A parameter on `MAIL` or `RCPT` gets `555 5.5.4`, and `BDAT` gets `503 5.5.1` after its bytes were
dropped. The texts are silent on both refusals; they are *judgment*. Enhanced codes stay (rule 1).
*Cost:* a client that says `HELO` and still sends `SIZE=` is refused. A client that says `HELO` gets no TLS.

**6. A transaction with a refused chunk is failed, until its last chunk.** Two things fail the open transaction:
a refused `BDAT` that is not the last, and a `DATA` refused after a chunk. The
chunk that did not fit gets `552 5.3.4` (row 33). After it, and after any other refusal, every further `BDAT` of
that message gets `503 5.5.1` (row 30), and so do `DATA`, `MAIL` and `RCPT` (rows 29 and 11).

Four things end the failed state: `RSET`, `EHLO`, `HELO`, and a refused *last* chunk. RFC 5321 §4.1.4: "A mail
transaction may be aborted by the RSET, a new EHLO, or the QUIT command."
**After a refused last chunk the transaction is over, and the next `MAIL` is accepted.** That is so whatever the
refusal was: `552`, `503`, `451` or `452`. The codec has reset the message at that boundary, and both sides agree
where the chunk ended. It is the same as after `DATA`.
**The session calls the codec's `reset_message` at every accepted `EHLO`, `HELO` and `MAIL`.** The codec resets itself
only at a last chunk, at `RSET` and at the end of `DATA`. Without the call, a chunk that did not fit followed by `EHLO`
in the place of `RSET` would give the next message a `552`, however small it is.
RFC 3030 §2 leaves the state open: "The resulting state from a failed BDAT command is indeterminate. A RSET
command MUST be issued to clear the transaction before additional commands may be sent." The second sentence is a
duty of the client. That RFC 3030 wins here over the "same state" of RFC 5321 §4.1.4 is *judgment*, and so is the
rule on the last chunk. A `BDAT` refused while no transaction is open fails nothing, and the next `MAIL` is
accepted (*judgment*).
*Cost:* a client that gives up a message after a refused chunk that was not the last, and sends neither its last
chunk nor `RSET`, gets a permanent `503` for its next `MAIL`. So an unrelated message can bounce.

**7. In one session at most 52,428,800 bytes are read and dropped, whatever the reason.** The number is the limit
B5.1 advertises: "`SIZE 52428800`". There is one count for the session. It starts with the first refused chunk, or
with the first bytes of a `DATA` that do not fit (counted on the wire: the stuffed dots of that message and its
last line are part of it), whether or not a `MAIL` was given. It takes in a message that is
too large, a `BDAT` out of place and a `BDAT` in a failed transaction. Nothing starts it again: not `MAIL`,
`RSET`, `EHLO` or TLS.
Bytes handed on to a message that is later abandoned or refused are bounded by the three messages of rule 13, not
by this count, except as the next sentences say.
Past the bound the session answers and closes. If the `DATA` or the chunk being dropped is refused for its size,
the reply is `552 5.3.4`, so an honest sender learns at once that the message is too large for ever. In every other
case, a chunk that gets `503` included, it is `421 4.3.0`. Also when the bound is passed in a later chunk of a message
whose first refused chunk already had its `552`. A `DATA` message or a last chunk that is read whole and refused only at its
end counts as dropped, by the bytes handed on; of a message in chunks only its last chunk counts. If that passes the
bound, the reply is `421 4.3.0` and a close.
RFC 3030 §2: "the receiver-SMTP MUST accept and discard the associated message data before sending the appropriate
5XX or 4XX code". That sentence has no upper bound, so the close is a departure, and *judgment*. The codec follows a
chunk of any size it can count, so without a bound one `BDAT` could go on for ever. The `552` with a close departs
from RFC 5321 §3.8 as well (rule 9).
*Cost:* an honest client with two oversized messages in one session can lose the connection at the second. A client
that declares `SIZE` gets its `552` at `MAIL` and has nothing dropped.

**8. The command line stays at 512 bytes.** B5.1: "command line 512 bytes". Three extensions that the edge
advertises raise the limit for `MAIL`: RFC 1870 §3 "by 26 characters", RFC 6531 §3.1 "by 10 characters" and RFC
8689 §2 "by 11 octets". Together that is 559 bytes. This is an open departure for a later change request. No
change now.
*Cost:* a `MAIL` line of 513 to 559 bytes, which the texts allow, ends the connection.

**9. Four errors close the connection.** RFC 5321 §3.8: "An SMTP server MUST NOT intentionally close the
connection under normal operational circumstances (see Section 7.8) except" after `QUIT`, with `421`, or after a
timeout. It adds that "a server that closes connections in response to commands that are not understood is in
violation of this specification". Rows 36 to 39 depart from that. The smuggling defence needs it: after such
bytes the two sides may no longer agree on what is a command and what is content. RFC 5321 §7.8 is the opening:
"rational operational behavior requires that servers be permitted to detect such attacks and take action to
defend themselves". That these errors count as such an attack is *judgment*. The `552` of row 35 closes too, for the
reason in rule 7.
Who orders each close today: B5.1 for a bare CR or LF, SCR-024 for a bad `BDAT`. For early bytes and for a line
too long the spec has no close. It comes from the merged codec, whose errors are all final. This request makes
those two part of B5.1. For early bytes after `STARTTLS` it also departs from RFC 2920 §3.2, a server "MUST NOT
flush or otherwise lose the contents of the TCP input buffer under any circumstances whatsoever".
*Cost:* an honest client with one such defect loses its connection, and sees a permanent code.

**10. A repeated or bad-value parameter gets `501`, an unknown one `555`.** RFC 5321 §4.2.3 gives `555` the
meaning "MAIL FROM/RCPT TO parameters not recognized or not implemented", which does not fit a known one.
RFC 1870 §6: "Only one SIZE parameter may be specified in a single MAIL command." RFC 6152 §3: "Only one BODY
parameter may be used in a single MAIL command." Neither names a code. So `501` is *judgment*. `BODY=BINARYMIME`
is a bad value here, because RFC 6152 §2 has only "7BIT" and "8BITMIME". A `SIZE` of up to 20 digits is well formed
(RFC 1870 §3: "1*20DIGIT"), so one that is too large to count gets `552`, not `501`.
*Cost:* none known.

**11. `RCPT TO:<Postmaster>` without a domain is always accepted**, in any case of letters. RFC 5321 §4.5.1 says
that this case "(with no domain specification), MUST be supported", and §4.1.1.3 that the word is "treated as
case-insensitive". The codec takes it today: it does not look inside the path, and the session gets the bytes
`Postmaster` in a normal `RCPT`. The checks of rule 17 that come before the lookup still apply: place, parameters
and the limit of 100. After them the reply is `250 2.1.5`, never `550` or `451`, whatever a lookup would say. The
path goes to `Messages` with the other recipients. Whose mailbox it is, is for T12c, and so is `Postmaster` with one
of our domains, which is an ordinary path here.
*Cost:* the edge accepts a recipient before it knows that a mailbox stands behind it. If that one has no valid
KeyBundle at the end, row 21 refuses the message for everybody. Until card T12c gives `<Postmaster>` a mailbox, that is
the fate of every message that names it: `250` at `RCPT`, then `451` at the end, each time the sender tries. This is
accepted for the time before T12c, and no install carries mail before it.

**12. Limits on sessions and messages answer `421`.** Too many sessions, or too many from one network: `421` as
the opening line, then close. A fourth message: `421` at `MAIL`, then close. A deadline: `421`, then close. The
listed way to refuse a connection is `554` and a wait for `QUIT` (RFC 5321 §3.1). `554` is permanent, so an
honest sender would give up, and the wait would hold the place that is missing. *Judgment.* The limits
on sessions, on sessions from one network and on messages share `4.3.2`, so the reply does not say which one was
hit. A deadline has `4.4.2` (row 40).
*Cost:* `421` tells an abuser to come back later as well.

**13. What counts as one of the "3 messages per session" (B5.1).** Each message whose `DATA` or first `BDAT` was
accepted, stored or not. "Accepted" means taken in its place: a first chunk that is then refused for its size
counts. The texts have no such limit. *Judgment:* otherwise a client could send refused messages without end.
*Cost:* an honest client whose three messages are refused must connect again.

**14. `STARTTLS` is advertised only before TLS, `REQUIRETLS` only after.** The first is required, RFC 3207 §4.2: "A
server MUST NOT return the STARTTLS extension in response to an EHLO command received after a TLS handshake has
completed." For the second, RFC 8689 §2 requires it after TLS: "the SMTP server MUST advertise in the subsequent
EHLO response that it supports REQUIRETLS". Leaving it out before TLS is *judgment*.
*Cost:* none known.

**15. No limit on the number of commands in a session, for now.** The texts have none. The deadlines bound each
wait. *Judgment.*
*Cost:* they do not bound the session: a client that sends `NOOP` in time keeps its place.

**16. "10 minutes for DATA" (B5.1) is the longest wait for the next bytes of the message, not a total.** B5.1
cites RFC 5321 §4.5.3.2, which supports neither reading. Its ten minutes are the client's, "while awaiting the"
`250` after the data ("DATA Termination: 10 Minutes."). Its one sentence for a server is about commands: "An SMTP
server SHOULD have a timeout of at least 5 minutes while it is awaiting the next command from the sender." For
the client it says "the overall timeout is inherently proportional to the size of the message", which is against
a total. *Judgment.*
The TLS handshake has 5 minutes, counted from the `220`. The last reply of a session gets 5 minutes, but after a deadline
has passed, and for a client turned away at the door, it gets one try and no wait. A handshake that takes longer is row 15, and a
reply that cannot be written in its time is a close with no `421`, because part of a reply may be out. *Judgment*: the
texts give no time for either.
*Cost:* a client that sends one byte every nine minutes holds its place. Five networks with five sessions each
fill the 25 places of a five-account install (card T12, OP-3).

**17. Which check comes first.** A command is checked for its place, then a `MAIL` for the limit of three
messages, then the path, then the parameters, then `SIZE` against the limit, then a `RCPT` for the limit of 100
recipients. `Recipients` is asked last. So recipient 101 gets `452` whether it exists or not. Of two bad parameters
on one line the first from the left gives the reply. A malformed command is row 10 wherever it stands, and changes no
state. The first failure gives the reply. An error of the codec comes
before all of these, so early bytes after a `DATA` out of place are row 37. *Judgment:* the texts give no order.
*Cost:* none known.

**18. The session passes all unread bytes to `accept` and `refuse`.** After `DATA` and `STARTTLS` the codec waits for
one of the two calls. The session gives it every byte that has arrived and that the codec has not used, also when it
refuses the command, and it writes the reply only after the call. Rows 27 to 29 and 12 to 14 rest on this: only so are
early bytes noticed (row 37), and only so can message bytes never be read as commands. *Judgment:* no text has the
rule. The codec's `SPEC.md` asks for it.
*Cost:* bytes that the system has not yet delivered when the session looks cannot be noticed.

**19. The session checks no more of a path than row 19 and rules 4 and 11 say.** Any other bytes between `<` and `>` are taken as they
are. A `MAIL` with such a path gets `250 2.1.0`, and a `RCPT` gets what the lookup answers. *Judgment:* the address
parser is a card of its own (card T12, OP-10), and a second one here would be a second reading of one address.
*Cost:* until that card, a sender with bad syntax is accepted.

## What it costs

The costs of a rule stand under it. These come from several rules together, or from a row:

- **Address probing** (rules 13 and 15): `MAIL`, any number of `RCPT` and `RSET`, repeated, never counts as a message, so
  one session can test addresses without limit; B5.1 gives the `550` at `RCPT` by design.
- **Four good messages** (row 26): the fourth waits for the sender's next attempt, because the edge closes with `421`
  and does not keep the session open with another `4xx`.
- **A line of 513 to 559 bytes** (row 39): the extensions allow it, and the permanent `500` makes an honest sender
  bounce the message.
- **One missing KeyBundle at the end** (row 21): the message is refused for all its recipients, because one reply
  covers them all.
- **A session kept open without limit**: by `NOOP` (rule 15), by slow data (rule 16) or by the probing above. Dropped
  bytes no longer do it (rule 7).

## Proposed text for B5.1

Under "States", added:

> `HELO` is accepted in the place of `EHLO`. After it `MAIL` and `RCPT` take no parameter, and `STARTTLS` and `BDAT` are
> refused. Enhanced codes stay.

Under "Extensions advertised", added:

> `STARTTLS` is advertised only before TLS, and `REQUIRETLS` only after.

Under "Limits", added:

> The 10 minutes for DATA are the longest wait for the next bytes of a message, by `DATA` or by `BDAT`. The TLS
> handshake has 5 minutes from the `220`. The last reply of a session has 5 minutes, or one try and no wait
> after a deadline has passed or when the client is turned away at the door. A
> message counts toward the 3 once its `DATA` or its first `BDAT` was accepted, stored or not. In one
> session at most 52,428,800 bytes are counted as read and dropped: the bytes of a `DATA` that do not fit, a
> chunk that is refused, and what was handed on of a `DATA` message or of a last chunk that is refused only at its
> end. Other bytes handed on to a message that is abandoned or refused are bounded by the 3 messages. There is one
> count for each session, and it never starts again. Past it → `552 5.3.4` if the bytes being dropped were refused for their size, otherwise `421 4.3.0`, and
> disconnect.

Under "Smuggling defence (MUST)", in place of the line on bytes pipelined after `DATA`:

> - bytes pipelined after `DATA` or `STARTTLS` and before the reply → `554 5.5.1` and disconnect;
> - a command line above 512 bytes, its CRLF included → `500 5.5.2` and disconnect.

After "Smuggling defence (MUST)", added:

> **Replies.** Every reply of the session for a case of the table in SCR-029 is that row, and its rules apply. A reply
> for another case is added by a change request.

## Replies of later cards, not in this table

The session of T12a does not meet these cases. Each needs its reply from the card that brings it, by a change
request. No code is proposed here; where a text has one, it is named.

- A message refused for its content: the reject score of 15, a blocked attachment, the MIME depth and the number of
  parts, the limits on header lines and headers (all B5.1). SCR-014 leaves the reply for each refusal of the MIME
  guard to the session card.
- A NUL in the content (SCR-020, open).
- A failure of the store that is not "no room".
- An expired Directory. B3.3 has `451` for "Directory expired or KeyBundle invalid", without an enhanced code.
- A path that is not ASCII without the `SMTPUTF8` parameter. RFC 6531 §3.5 names `553` for `RCPT`, `550` for `MAIL`, and
  X.6.7.
- A sender who is not on the allowlist of an alias. A reply that differs from row 20 would show that the alias
  exists.
- A sender domain with a null MX. RFC 7505 §4.1 names `550` and `5.7.27`, as a `SHOULD`.
- A planned shutdown of the edge.

## Decision

All rows and rules are accepted as written (the CTO, under the CEO's delegation; *judgment*, medium confidence). The
replies stand in one table in the code, so a changed code is one line. What would reopen a row: an interoperability
run in which a real client fails on it.

## Effects elsewhere

- Card T12: this table replaces the one in OP-2. Its deliverables 1 and 4 and its row for Appendix A still say
  that `VRFY`, `EXPN` and source routes are refused, and that a refusal changes nothing. Deliverable 4 also hands
  `<Postmaster>` to `Recipients` like any other path; by rule 11 it is always accepted. This request rules.
- `inkfold-smtp-codec`: no change in behaviour. The comment on `has_source_route` and the crate's `SPEC.md` say
  that a source route is refused, and the `SPEC.md` has a bare `554` for `EarlyBytes`. Both want a small
  correction when that crate is next changed.
- SCR-003 (B5.1, not written) must carry these rules or change them by name.
- Card T12c: a mailbox for `<Postmaster>` (rule 11), and the replies listed for later cards that it brings.

## What was not checked

- No server and no client was run. How real clients take these replies is not known.
- No text shows `421` as an opening line, a reply for early bytes, a reply for a repeated parameter, or a reply
  for a `STARTTLS` out of place.
- The current IANA registry of enhanced codes was not read, only the RFC texts named here.
- That the three increases of rule 8 add up is a reading; no text gives a sum.

## Open questions

- **Appendix A on `STARTTLS`.** It has "3207 M with a buffer flush". This request refuses the early bytes and closes
  (row 37), which is not a flush. No text for Appendix A is proposed here. Recommendation: correct it when the spec
  is next edited.
- **`DATA` and `STARTTLS` behind leading white space**, carried from SCR-024 and still open. Today they are unknown
  commands (row 9), and the lines after them are read as commands. The rule on early bytes does not apply to them.
- **An announced chunk that must pass the bound.** Rule 7 reads up to the bound and then closes. Closing as soon
  as the `BDAT` line is read would save the traffic. Recommendation: decide after the interoperability run.
- **A limit on commands in a session** (rule 15). B5.1 has no number, and none is proposed here.
- **A lowest rate for the data** (rule 16), left to SCR-003.
- **The `MAIL` line above 512 bytes** (rule 8), left to a later request.
- **`STARTTLS` after `HELO`** (row 13). It follows from rule 5: after `HELO` no extension is in force. Recommendation: keep it.

## Amendment 1 (ruled by the CTO on 2026-12-28, after the Fable 5.2 review of pull request 24)

The rows and rules above are changed in place. What changed:

1. **Rows 12 and 27 have a text**: `220 Ready to start TLS` and `354 Start mail input`. In rule 2, "bare" means without an
   enhanced code. RFC 5321 §4.2: "senders SHOULD NOT send bare codes". RFC 3207 §4: "220 Ready to start TLS".
2. **Row 34: the store refuses a message at its end only.** A refusal in place of `354` would be a new row, by a change
   request.
3. **Rule 17:** a malformed command is row 10 wherever it stands, and changes no state. The codec does not say which verb it
   was.
4. **Rule 7:** a `DATA` message or a last chunk that is read whole and refused only at its end counts as dropped, by the
   bytes handed on; of a message in chunks only its last chunk counts. If that passes the bound, the reply is
   `421 4.3.0` and a close. Before, the sentence named only a chunk.
5. **Rule 16:** the TLS handshake has 5 minutes, counted from the `220`. The last reply gets 5 minutes, but after a deadline
   has passed, and for a client turned away at the door, it gets one try and no wait. A handshake that takes longer is row 15; a reply that cannot be written in its time is a
   close with no `421`. Row 40 is a deadline passed while waiting for a command or for the bytes of a message.
6. **Rule 7, one more sentence** (after the re-review): bytes handed on to a message that is later abandoned or refused
   are bounded by the three messages of rule 13, not by the count, except what the rule counts of a message
   refused only at its end.
7. **The text B5.1 gains under "Limits"** now says what is counted and names the two times of rule 16; row 40 names
   what is waited for; rule 7 says the count is taken on the wire. These are the reviewer's own words, from its
   diff-only read after the merge of pull request 24.
