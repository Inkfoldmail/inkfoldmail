# SCR-020: May a message contain a NUL?

- Status: open; for the card of the SMTP session (T12)
- Date: 2026-12-28
- Author: backend engineer of task card T08 (Opus 5.6)
- Spec sections changed: B5.1, if option 2 or 3 is chosen
- Protected parts touched: the SMTP rules (B0.9)
- Human review needed: CEO only
- Sources: the review of pull request 9, ruling (b); task card T08, deliverable 6

## Summary

Should the SMTP session refuse a message that contains a NUL? B5.1 does not name NUL. This request records
the question and the options. It decides nothing, and T08 does not wait for it.

## The question

- **What B5.1 says**: "only CRLF terminates a line", "a bare LF or bare CR anywhere → `554 5.5.2` and
  disconnect" and "end-of-data is exactly `CRLF.CRLF`". Nothing about NUL.
- **What the framer does**: `inkfold-smtp-codec` passes a NUL on as message content, like any other byte. A
  NUL between CRLF and the dot, or between the dot and CRLF, means that this is not the end of the data. The
  smuggling corpus holds both cases, in `DATA` and in `BDAT`.
- **Why that is safe here**: the framer is the final reader of the SMTP stream. What it takes as text stays
  text.
- **The risk**: a later reader that drops NULs. If such a message were sent on over SMTP to one, it would
  see `CRLF.CRLF` where this framer saw none, and what follows as commands.

## Options

1. **Accept it as content.** No change to B5.1. Whatever later writes a message to another reader has to deal
   with the NUL itself.
2. **The session refuses the message**: it reads the message to its end, answers with a `5xx` code and goes
   on. B5.1 gains a line that names NUL and the code.
3. **The session treats it like a bare CR or LF**: `554 5.5.2` and disconnect. B5.1 gains NUL in that line.

The reviewer of pull request 9 proposed that the session refuse such a message. How often real mail contains
a NUL was not measured.

## What this does not change

- The framer: with any of the options it can keep passing the NUL, because the session sees every byte of the
  message.
- The rule for the end of the data.

## Effects elsewhere

- The card of the SMTP session (T12) carries the answer, and a test for it if the answer is 2 or 3.
- A NUL in a command line, for example in a path, is not part of this question. The framer passes it to the
  session in the same way.

## Open questions

The question itself.
