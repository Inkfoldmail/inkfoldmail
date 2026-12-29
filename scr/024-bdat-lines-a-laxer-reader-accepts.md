# SCR-024: A line that a laxer reader could take for `BDAT` ends the connection

- Status: accepted by the CEO on 2026-12-28, option 1 ("yes accept SCR-024"). Built in pull request 9. `spec/SPEC.md` is not edited here: the sentence below is the text B5.1 gains
- Date: 2026-12-28
- Author: CTO (Fable 5.2)
- Spec sections changed: B5.1, "Smuggling defence (MUST)", one added line
- Protected parts touched: the SMTP rules (B0.9)
- Human review needed: CEO only
- Sources: the three reviews of pull request 9 and the rulings after each; task card T08, deliverables 2 and 4

## Summary

B5.1 lists five smuggling rules. None says what the edge does with a command line that is not a correct
`BDAT <size> [LAST]` but that a more lenient SMTP reader would take for one. By RFC 5321 such a line is an
unknown command: the reply is `500` and the session goes on. This request makes it an error that ends the
connection.

The same sentence covers a `BDAT` whose size is missing, not decimal or too large to count. The framer has
always refused these as final errors, because it cannot know where the chunk ends; B5.1 does not say so
either. Under options 2 and 3 they stay final.

## The problem

After `BDAT <size>` the next `size` bytes are message content, not commands. If two readers of one stream
disagree on whether a line is `BDAT`, one of them reads as commands what the other reads as content. That is
the shape of SMTP smuggling (CVE-2023-51764), moved from the end of `DATA` to the start of a chunk.

Measured by the reviews of pull request 9, before the rule: `BDATA 5`, ` BDAT 5`, `<TAB>BDAT 5`,
`<NUL>BDAT 5`, `<VT>BDAT 5` and `<FF>BDAT 5` each gave "unknown command", and the lines after them were read
as commands.

Not measured: no second mail server and no real SMTP client was run. That another reader takes these lines
for `BDAT` is judgment.

## Proposed text for B5.1, under "Smuggling defence (MUST)"

> - a command line that starts with `BDAT`, in any case of letters, after zero or more leading bytes outside
>   printable ASCII (below `0x21` or above `0x7e`) is a chunk only if no such byte stands in front and the
>   line is exactly `BDAT`, one space, a decimal size that the edge can count and an optional ` LAST` in any
>   case of letters, with nothing after it but spaces and tabs. Any other such line → `501 5.5.4` and
>   disconnect. A CR or LF in front falls under the bare-CR and bare-LF rule above.

"A size that the edge can count": in the code, one that fits in 64 bits on both targets.

## What the code in pull request 9 does

- Such a line gives the error `BadChunkSize`, which is final: every later call gives the same error.
- `BDA`, `XBDAT 5`, `x BDAT 5`, ` NOOP` and `B<NUL>DAT 5` stay unknown commands. Bytes inside the verb are
  not considered: the list ends there.
- The reply code is the session's (T12). `501 5.5.4` is a proposal.

## Options

1. **Accept the text above.** Cost: a client that sends such a line loses its connection where RFC 5321
   would have it get `500` and go on. No correct client sends one.
2. **Keep RFC 5321's reading.** The lines are unknown commands. The framer change is taken out of pull
   request 9. The edge is the last reader of the inbound stream, so the risk exists only where another reader
   stands in front of it.
3. **Narrower:** only a wrong byte straight after `BDAT` (`BDAT5`, `BDAT<TAB>5`, `BDATA 1`) ends the
   connection; leading bytes give an unknown command.

The CTO recommends option 1 (judgment, medium confidence): it fails closed and costs no correct client
anything. What would change this: an interoperability run that shows a real client sending such a line.

## Effects elsewhere

- T12 (the session) maps `BadChunkSize` to the reply and closes the connection.
- The interop notes in `plan/status/T08.md` list what stays lenient: trailing white space, leading zeros,
  sizes above 32 bits.

## Open questions

- The reply code.
- Whether `DATA` and `STARTTLS` behind leading white space should get the same rule. Today they are unknown
  commands and the lines after them are read as commands (measured in the fourth review: ` DATA` and `NOOP`
  in one read give `unknown`, `NOOP`). The rule on early bytes does not apply to them.
