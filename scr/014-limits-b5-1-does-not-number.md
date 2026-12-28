# SCR-014: Three limits of the MIME guard that B5.1 gives no number for

- Status: Draft
- Date: 2026-12-28
- Author: backend engineer (Opus 5.6), on the CTO's ruling for card T09
- Spec sections changed: B5.1
- Protected parts touched: none
- Human review needed: CEO only
- Sources: card T09; the CTO's ruling of 2026-12-28; INV-5; B9 (limits before parsing); the source of
  `mail-parser` 1.1.2

## Summary
B5.1 limits the length of a header line and the number of headers. That leaves three things unbounded:
a field folded over many lines, the headers of all parts together, and the names the guard returns.
INV-5 asks for a bound on each. This request records the numbers T09 built with.

**A message can hold to every number of B5.1 and still be refused.** There are three ways:
1. a part has a content type or a file name longer than 1,024 bytes;
2. a header block is longer than 4,098,000 bytes, because its fields are folded over many lines;
3. all header blocks together hold more than 500,000 parsed values, because single fields have many
   parameters. (More than 500,000 fields is only possible beyond B5.1's own limits.)

## Changes

### Change 1: B5.1, limits
- **Now**: "- command line 512 bytes; header line ≤ 4,096 bytes; 1,000 headers;"
- **Proposed**: "- command line 512 bytes; header line ≤ 4,096 bytes without its line ending; 1,000 headers
  in each header block; a header block ≤ 4,098,000 bytes; all header blocks of a message together
  ≤ 500,000 fields and 500,000 parsed values; the content type and the file name of a part ≤ 1,024
  bytes each;"
- **Why**:
  - The 1,024 bytes for a name **has no source in the spec. It is a starting value by judgment, to be
    set by the session card (T12).** It is one of the limits the caller passes in
    (`Limits::name_bytes`). The guard refuses and does not truncate, because a cut name can hide its
    extension.
  - 4,098,000 follows from B5.1's numbers: 1,000 fields of 4,096 bytes and a line ending. Without it,
    one folded field can be as long as the message.
  - 500,000 follows from B5.1's numbers: 1,000 fields in each of 500 parts. `mail-parser` counts fields
    and values (parameters and the names of unknown fields) for the whole message only. Past its limit
    it leaves out the headers of later parts, content types included, so the guard has to refuse there.
- **Invariants and tests**: INV-5. `inv_5_names_are_bounded`,
  `inv_5_folding_does_not_make_a_header_block_endless` and
  `inv_5_header_values_of_all_parts_together_are_bounded`.

## What this does not change
The numbers that B5.1 has.

## Effects elsewhere
- SCR-003 rewrites B5.1. If both are accepted, this line goes into its text.
- The session card (T12) sets the limit on names and chooses the SMTP reply for each refusal.

## Open questions
Whether 1,024 bytes refuses real mail. Recommendation: count refusals by reason in the pilot.
