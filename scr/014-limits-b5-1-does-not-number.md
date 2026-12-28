# SCR-014: Limits of the MIME guard that B5.1 gives no number for

- Status: Draft
- Date: 2026-12-28
- Author: backend engineer (Opus 5.6), on the CTO's rulings for card T09
- Spec sections changed: B5.1
- Protected parts touched: none by the letter of B0.9, for the Limits list of B5.1 (the SMTP rules of
  B0.9 stay as they are; this adds limits and one rule where B5.1 is silent). If the CEO wants the reader
  rule of Change 2 as a coding rule, it belongs in B10, which B0.9 protects, and then a protected part is
  touched.
- Human review needed: CEO only
- Sources: card T09; the CTO's rulings of 2026-12-28; the review of pull request 7; INV-5; B9 (limits
  before parsing); the source of `mail-parser` 1.1.2

## Summary
B5.1 limits the length of a header line and the number of headers. That leaves three things unbounded:
a field folded over many lines, the headers of all parts together, and the names the guard returns.
INV-5 asks for a bound on each. A fourth thing is unsaid: for which later reader the limits hold. This
request records the numbers T09 built with (Change 1) and the rule for later readers (Change 2).

**A message can hold to every number of B5.1 and still be refused.** There are three ways:
1. a part has a content type or a file name longer than 1,024 bytes;
2. a header block is longer than 4,098,000 bytes, because its fields are folded over many lines;
3. the header blocks before some block hold 500,000 parsed values or more, because single fields have
   many parameters. (More than 500,000 fields is only possible beyond B5.1's own limits.)

## Changes

### Change 1: B5.1, limits
- **Now**: "- command line 512 bytes; header line ≤ 4,096 bytes; 1,000 headers;"
- **Proposed**: "- command line 512 bytes; header line ≤ 4,096 bytes without its line ending; 1,000 headers
  in each header block; a header block ≤ 4,098,000 bytes; all header blocks of a message together
  ≤ 500,000 fields; no further header block is read once the blocks before it hold 500,000 parsed
  values, so the bound on values is 500,000 plus those of one block; the content type and the file
  name of a part ≤ 1,024 bytes each;"
- **Why**:
  - The 1,024 bytes for a name **has no source in the spec. It is a starting value by judgment, to be
    set by the session card (T12).** It is one of the limits the caller passes in
    (`Limits::name_bytes`). The guard refuses and does not truncate, because a cut name can hide its
    extension.
  - 4,098,000 follows from B5.1's numbers: 1,000 fields of 4,096 bytes and a line ending. Without it,
    one folded field can be as long as the message.
  - 500,000 follows from B5.1's numbers: 1,000 fields in each of 500 parts. `mail-parser` counts fields
    and values (parameters and the names of unknown fields) for the whole message only, and compares
    the values before each block, not inside one. Past its limit it leaves out the headers of later
    parts, content types included, so the guard has to refuse there.
- **Invariants and tests**: INV-5. `inv_5_names_are_bounded`,
  `inv_5_a_header_block_is_bounded_to_the_byte`,
  `inv_5_folding_does_not_make_a_header_block_endless` and
  `inv_5_header_values_before_the_last_block_are_bounded`, which also states the "plus one block".

### Change 2: B5.1, later readers
- **Now**: nothing. B5.1 does not say for whom the limits hold.
- **Proposed**, after the list of limits: "The limits on a message hold for a reader that parses with the
  guard's settings of its MIME library, and for no other. Code that parses a message after the guard, on
  the edge, in the vault or in a client, MUST go through `inkfold-mime-guard` or pass its own result
  through the same checks;"
- **Why**: in messages the guard accepts with 2 parts or fewer, `mail-parser` with its default settings
  finds more than 5,000 parts at a depth above 40 (*measured* in the first review), because it drops
  header fields at other places.
- **Invariants and tests**: INV-5. `the_limits_hold_for_a_reader_with_the_settings_of_the_guard`. No test
  can hold a reader that does not exist yet to the rule. The settings are private to the crate today, and
  they must be exported before the first later reader is built.

## A limit that is the library's and not ours
`mail-parser` 1.1.2 keeps 1,000 parameters of one field. It drops the rest and sets no flag, and no
setting changes that. One header line of 4,096 bytes is enough to reach it. A sender can so hide the
boundary of a multipart or the name of an attachment. The guard does not refuse such a message; it says
what it cannot see:
- a multipart that was not opened is a leaf of its own kind, `Leaf::UnopenedMultipart`;
- the file name is `FileName::Undetermined` when a `Content-Type` or `Content-Disposition` field of the
  part holds 1,000 or more `=` and `'` bytes together. Each parameter the library counts costs one of
  these bytes, so a dropped name is never reported as "none". Counting `=` alone is not enough: a value
  with a language, such as `a*=b'c'`, counts twice;
- the file name is `FileName::Undetermined`, too, when the library gives none and yet a `Content-Type` or
  `Content-Disposition` field of the part holds the word `name`. The library uses the last field of a
  kind only, and none that has parameters but no type.

## What this does not change
The numbers that B5.1 has.

## Effects elsewhere
- **Every later reader**: Change 2. The first card that parses after the guard needs the settings from this
  crate.
- SCR-003 rewrites B5.1. If both are accepted, these lines go into its text.
- The session card (T12) sets the limit on names, chooses the SMTP reply for each refusal, and decides
  with the classifier what an unopened multipart or an undetermined file name means.

## Open questions
Whether 1,024 bytes refuses real mail. Recommendation: count refusals by reason in the pilot.
