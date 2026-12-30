# inkfold-smtp-codec

Turns the bytes of a client on port 25 into commands and message data, and the address of a recipient into
its two halves (spec B5.1). The framer is written by hand because SMTP smuggling lives here. `core` only: no allocation, no
I/O, no clock, no dependencies.

The sections up to "What it leaves to the session" are about the framer, `Codec`. "The replies of another
server" is about the client side, and "The address of a recipient" about the parser `mailbox`.

## How a session uses it

```text
codec = Codec::new(Budget::new(the largest message))
for each read from the socket:
    input = the bytes read
    while codec.next(&mut input) gives an event:
        Command(Data | StartTls)  -> read once more without waiting, then
                                     codec.accept(everything unread) and reply 354 or 220, or
                                     codec.refuse(everything unread) and reply 4xx or 5xx
        anything else             -> act on it
```

`next` gives `None` when it has used all of `input`. The bytes in an event are borrowed until the next
call.

## What it promises

1. **Only CRLF ends a line**, in command lines, `DATA` and `BDAT` alike. A bare LF or CR is an error. One
   function decides this for all three.
2. **`DATA` ends at `CRLF.CRLF` and nowhere else**, however the bytes were cut. The CRLF of the `DATA` line
   counts as the first one, so `.CRLF` right away is an empty message (RFC 5321 section 4.1.1.4). The dot
   that the client added to a line is taken out.
3. **A chunk is exactly as long as `BDAT` said.** Dots mean nothing in it. A CRLF may be cut by a chunk
   boundary: the CR is held back until the next chunk brings its LF. A last chunk that ends in a CR is an
   error, and so is anything but a `BDAT` after a chunk that ends in one (see below).
4. **Nothing grows past its budget (INV-5).** A command line is at most 512 bytes with its CRLF, and that
   is all the framer ever holds. The session sets how many message bytes it may be handed, for `DATA` or
   for all chunks of a message together. The stuffed dots and the final dot line do not count.
5. **How the bytes were cut changes nothing**, except where a run of message bytes is split.
6. **A client that does not wait is caught**: any byte after `DATA` or `STARTTLS` and before the answer is
   an error, whatever the answer is. Bytes that came in the same read as the command make the framer fail by
   itself, whatever the session passes to `accept` or `refuse`.
7. **No panic**, for any input and any order of calls.

A message piece is either a run without CR and LF, or one whole CRLF.

## After a chunk that ends in CR

B5.1 forbids a bare CR anywhere, and only the first byte of another chunk can still show that this one is
not bare. So the framer never forgets it:

| What comes next | Result |
|---|---|
| `BDAT` with a valid size | The command. The chunk must begin with LF, or it is `BareCr`; `BDAT 0 LAST` is `BareCr` too |
| `BDAT` with a bad size, or a line that only a laxer reader takes for `BDAT` (see Errors) | `BadChunkSize`: where the next chunk ends is unknown, so whether the CR is bare is too |
| Any other command: `RSET`, `EHLO`, `HELO`, `MAIL`, `RCPT`, `DATA`, `STARTTLS`, `NOOP`, `QUIT`, `VRFY`, `EXPN`, a malformed or an unknown one | `BareCr` in place of the command |
| A line that is itself broken | Its own error: `BareLf`, `BareCr` or `LineTooLong` |
| `accept` or `refuse` | `NothingToAnswer`, as after any chunk: `DATA` and `STARTTLS` never get that far |
| `reset_message` | The budget is new and the CR stays, so the rows above still hold |

All of these errors are final. If the session drops the message with `reset_message` and the client goes on
with a chunk that begins with LF, the two bytes are one CRLF, and it is charged to the new budget whole.

## Over the budget

`OverBudget` is an event, not an error. It comes once in `DATA`, and once in every chunk from the one that
does not fit, which is refused whole. From there no more bytes of the message are handed out, but the
framer follows it to its true end, with the same rules for line endings. The session replies `552` at
`EndOfData` or `EndOfChunk` and goes on. `RSET` or the end of the message renews the budget.

## Errors

Every error is final: the codec gives the same one forever. The session replies and disconnects.

| Error | Meaning | Reply, as B5.1 says or as a proposal to T12 |
|---|---|---|
| `BareLf`, `BareCr` | A line ending other than CRLF | `554 5.5.2` (B5.1) |
| `EarlyBytes` | The client did not wait after `DATA` or `STARTTLS` | `554` (B5.1) |
| `LineTooLong` | More than 512 bytes | `500 5.5.2`, proposal |
| `BadChunkSize` | `BDAT` without a space and a size that can be counted, so `BDAT<TAB>5`, `BDAT5` and `BDATA 5` too, or `BDAT` after nothing but bytes that are not printable ASCII (below `0x21` or above `0x7e`: white space, controls, a no-break space, a byte order mark): whether a chunk follows, or where it ends, is unknown | `501 5.5.4`, proposal |
| `NothingToAnswer` | `accept` or `refuse` with no `DATA` or `STARTTLS` open: a bug in the session | `421`, proposal |

`Command::Malformed` (a known verb with wrong arguments) and `Command::Unknown` are not errors: the line
ended properly, so the session can reply `501` or `500` and go on.

## What it leaves to the session

- Sockets, timeouts, replies, the order of commands, and how many of them a client may send.
- **Calling `next` until it gives `None`** after every read from the socket.
- **Reading the socket once more before `accept` or `refuse`**, and passing them the bytes that are really
  unread. The framer sees only what it is given, and cannot know of bytes that arrived in a later read.
- **The end of the connection.** There is no call for it, and the framer reports nothing. If it comes inside
  a message (after `accept` for `DATA` and before `EndOfData`, or before the `EndOfChunk` of the last chunk),
  the message is aborted and must not be delivered.
- **Closing the connection after `OverBudget` on a chunk that it will not read to the end.** The framer
  follows the chunk however long it is, and `BDAT 18446744073709551615` is a valid size.
- Refusing source routes (`Envelope::has_source_route`), `VRFY`, `EXPN`, an empty `RCPT` path, `BDAT` and
  `DATA` in one message, and a `BDAT` without recipients, whose bytes still arrive and must be dropped.
- **`reset_message`** when it drops a chunked message for any reason but `RSET`, such as an accepted second
  `EHLO`. The framer does not do that by itself, because the session may refuse the `EHLO`. If it is
  forgotten, the next message has a smaller budget.
- Reading the paths. They may hold any byte but CR and LF, a NUL included. For the path of a `RCPT TO` there
  is `mailbox`, below.
- The limits on header lines and headers (B5.1), and a NUL in a message: they are content here. Whether the
  session refuses a NUL is open (`scr/020-nul-in-message-content.md`).

The types that hold client bytes do not implement `Debug`, so an address cannot be logged by accident
(INV-7).

## The replies of another server

`ReplyReader` reads one reply of another mail server (RFC 5321 section 4.2), when we are the client. It
shares nothing with `Codec` but `Budget`.

```text
reader = ReplyReader::new(Budget::new(bytes), Budget::new(lines))      one for each reply
for each read from the socket:
    input = the bytes read
    while reader.next(&mut input) gives a line:
        look at line.code, line.enhanced and line.text
        if not line.more: the reply is complete
```

What it promises:

1. **Every line of a reply has the same code**, from 200 to 599, and then a space, a hyphen or its end. A
   code alone is a good line. The second and third digit are not judged.
2. **Only CRLF ends a line**, and a line has at most 512 bytes with it.
3. **Nothing grows (INV-5).** It holds one line. A reply that needs more bytes or more lines than its two
   budgets is an error, and each byte costs a fixed amount of work.
4. **How the bytes were cut changes nothing**, errors and the bytes left in `input` included.
5. **Nothing behind the last line is taken.** It stays in `input`, and calling `next` with it is
   `BytesBehind`.
6. **No panic, and no text of a reply in an error** (INV-7). `ReplyLine` does not implement `Debug`.

Every error is final: close the connection.

| Error | Meaning |
|---|---|
| `BareLf`, `BareCr` | A line ending other than CRLF |
| `LineTooLong` | More than 512 bytes |
| `OverBudget` | More bytes or more lines than the budgets |
| `BadCode` | A line without a code from 200 to 599, or with something else than a space or hyphen behind it |
| `MixedCodes` | A line with another code than the first |
| `BytesBehind` | Bytes behind the last line |

The cost of being strict: a server that sends a bare LF or a longer line gets no mail from us.

What it leaves to the client:

- Sockets, timeouts, the end of the connection inside a reply, the size of the budgets, and what to do
  after a reply.
- **Before the TLS handshake:** after the `220` to `STARTTLS`, call `next` once more with everything unread,
  or see that nothing is. The reader knows nothing of bytes that arrived in a later read.
- **After several commands sent at once** the bytes behind a reply are the next reply. Stop at
  `more: false` and give them to a new reader.
- **The replies to `EHLO`.** The first line names the server. Each later one is an extension, in capital or
  small letters. `enhanced` means nothing there, nor in a greeting (RFC 2034 section 3).
- The text may hold any byte but CR and LF, a NUL or an escape sequence included. Do not log or show it as
  it is.

## The address of a recipient

`mailbox` takes the path of a `RCPT TO` apart into the local part and the domain, as the lookup in the
Directory asks for them. It shares nothing with `Codec` but `Budget` and `COMMAND_LINE`.

```text
room = [0; COMMAND_LINE]
mailbox(path, room, Budget::new(COMMAND_LINE)) gives local and domain, or an error
```

The checks run in this order, and the first that fails gives the error:

| Error | Meaning |
|---|---|
| `OverBudget` | More than 512 bytes, or more than the budget, which then stays as it was. Every other result has charged the whole path, once |
| `NotAscii` | A byte of `0x80` or above, in UTF-8 or not |
| `Syntax` | Not `Local-part "@" ( Domain / address-literal )` with nothing before or behind it |

| Part | What is taken |
|---|---|
| Local part, unquoted | One or more letters, digits, dots and ``!#$%&'*+-/=?^_`{\|}~`` |
| Local part, quoted | Between two quotes, also nothing: printable ASCII and spaces, with a backslash before `"` and `\` and, if the client likes, before any other. Quotes and backslashes are taken out |
| Domain | Labels of letters, digits and hyphens with one dot between them |
| Address literal | `[`, one or more letters, digits, dots, colons and hyphens, `]`. Not read: `[999.1]` passes |

What it promises:

1. **It is never stricter than whoever makes a row in the Directory** (SCR-088). So it is laxer than RFC 5321
   where that is: a dot may stand anywhere in the local part, and a hyphen anywhere in a label. The lookup
   decides which addresses exist.
2. **It is stricter than RFC 5321 in one place:** a general address literal with other characters is refused.
3. **Nothing is cut off or lowered.** The part from a `+` on and capital letters are the lookup's.
4. **It has no limit of its own for a half,** only the 512 bytes for the path.
5. **No panic, and no byte of the path in an error** (INV-7). `Mailbox` does not implement `Debug`.

What it leaves to the session: a source route and `Postmaster` alone, which are `Syntax` here; the replies;
and what `room` holds afterwards, which is a part of an address.

## How it is checked

| What | Command |
|---|---|
| Corpus, limits, properties | `cargo nextest run -p inkfold-smtp-codec` |
| Proofs, by induction over inputs of up to 32 bytes (one, of the buffer content, 16); the two of the address parser take short paths whole | `cargo kani -p inkfold-smtp-codec` |
| Mutation testing | `cargo mutants -p inkfold-smtp-codec` |
| Fuzzing, from the smuggling corpus in `fuzz/seeds`, in this directory | `cargo +$(cat ../../xtask/fuzz-toolchain) fuzz run smtp_command fuzz/corpus/smtp_command fuzz/seeds -- -dict=fuzz/words.dict`, after `mkdir -p fuzz/corpus/smtp_command` |

The proofs cover one step of `Codec::step`, `accept`, `refuse`, `reset_message` and what `next` does with a
command, each from every state that agrees with some bytes received. They do not cover the command parser
(`src/command.rs`), the loop in `next`, or which bytes a message piece holds: the tests and the fuzz targets
do. Of the reader of replies they cover the step of one byte (`LineBuffer::take`), from every state; what a
complete line means is left to the tests and to the fuzz target `smtp_reply`. Of the parser of
addresses two proofs cover the split into two halves:

- Quoted, for up to 16 bytes behind the first quote: no index leaves the input or `room`, the lengths of the
  halves fit, and every byte of the local part is printable and was written by this call.
- Unquoted, for a path of up to 4 bytes: no index leaves it, an `@` stands behind the local part, and the
  lengths of the halves and the `@` add up to the path.

Neither proves that the halves hold the right bytes. That, and the rest of the parser, is left to the tests and
to the fuzz target `mailbox_addr`.
