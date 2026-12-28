# inkfold-smtp-codec

Turns the bytes of a client on port 25 into commands and message data (spec B5.1). It is the only
hand-written parser of the project, because SMTP smuggling lives here. `core` only: no allocation, no
I/O, no clock, no dependencies.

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
   boundary: the CR is held back until the next chunk brings its LF, and a last chunk that ends in a CR is
   an error.
4. **Nothing grows past its budget (INV-5).** A command line is at most 512 bytes with its CRLF, and that
   is all the framer ever holds. The session sets how many message bytes it may be handed, for `DATA` or
   for all chunks of a message together. The stuffed dots and the final dot line do not count.
5. **How the bytes were cut changes nothing**, except where a run of message bytes is split.
6. **A client that does not wait is caught**: any byte after `DATA` or `STARTTLS` and before the answer is
   an error, whatever the answer is.
7. **No panic**, for any input and any order of calls.

A message piece is either a run without CR and LF, or one whole CRLF.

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
| `BadChunkSize` | `BDAT` without a size that can be counted: where the chunk ends is unknown | `501 5.5.4`, proposal |
| `NothingToAnswer` | `accept` or `refuse` with no `DATA` or `STARTTLS` open: a bug in the session | `421`, proposal |

`Command::Malformed` (a known verb with wrong arguments) and `Command::Unknown` are not errors: the line
ended properly, so the session can reply `501` or `500` and go on.

## What it leaves to the session

- Sockets, timeouts, replies, the order of commands, and how many of them a client may send.
- **Reading the socket once more before `accept`.** The framer sees only what it is given.
- Refusing source routes (`Envelope::has_source_route`), `VRFY`, `EXPN`, an empty `RCPT` path, `BDAT` and
  `DATA` in one message, and a `BDAT` without recipients, whose bytes still arrive and must be dropped.
- **`reset_message`** when it drops a chunked message for any reason but `RSET`, such as an accepted second
  `EHLO`. The framer does not do that by itself, because the session may refuse the `EHLO`. Forgetting it
  fails safe: the next message has a smaller budget.
- Reading the paths. They may hold any byte but CR and LF, a NUL included.
- The limits on header lines and headers (B5.1), and a NUL in a message: they are content here.

The types that hold client bytes do not implement `Debug`, so an address cannot be logged by accident
(INV-7).

## How it is checked

| What | Command |
|---|---|
| Corpus, limits, properties | `cargo nextest run -p inkfold-smtp-codec` |
| Proofs, by induction over inputs of up to 32 bytes (one, of the buffer content, 16) | `cargo kani -p inkfold-smtp-codec` |
| Mutation testing | `cargo mutants -p inkfold-smtp-codec` |
| Fuzzing, in this directory | `cargo +nightly fuzz run smtp_command -- -dict=fuzz/words.dict` |

The proofs cover `Codec::step`, which takes one step, from every state that agrees with some bytes
received. They do not cover the command parser (`src/command.rs`), `accept` in every state, or the loop in
`next`: the tests and the fuzz targets do.
