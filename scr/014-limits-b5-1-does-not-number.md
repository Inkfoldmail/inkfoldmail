# SCR-014: Limits of the MIME guard that B5.1 gives no number for

- Status: accepted by the CEO on 2026-12-28 ("yes accept SCR-021 and SCR-014"). The CTO reads that plain yes as: all changes, with the numbers as written here, 64,000,000 for Change 3 among them; the B10 question in the next lines is not answered by it and stays as written. `spec/SPEC.md` is not edited: this file carries the text B5.1 gains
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
INV-5 asks for a bound on each. A fourth thing is unbounded because of a flaw in the parser library: the
memory it takes to decode the fields that describe content. A fifth is unsaid: for which later reader the
limits hold. This request records the numbers T09 built with (Change 1), the rule for later readers
(Change 2) and a new refusal that keeps the flaw out of reach (Change 3).

**A message can hold to every number of B5.1 and still be refused.** There are four ways:
1. a part has a content type or a file name longer than 1,024 bytes;
2. a header block is longer than 4,098,000 bytes, because its fields are folded over many lines;
3. the header blocks before some block hold 500,000 parsed values or more, because single fields have
   many parameters. (More than 500,000 fields is only possible beyond B5.1's own limits.);
4. the library could take more than 64,000,000 bytes to decode the `Content-Type`,
   `Content-Disposition` and `Content-Transfer-Encoding` fields of the message (Change 3).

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
  - **Memory cost of keeping these numbers.** They are above the library's own defaults (65,536 fields and
    1 MiB in a header block). For 52 MB of field names in invalid UTF-8, the check peaks at 210 MB in all,
    against 96 MB with the library's defaults, which drop most of the fields (*measured*). The defaults
    would refuse messages within B5.1.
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

### Change 3: B5.1, memory for decoding (accepted with the request, 2026-12-28)
- **Now**: nothing. B5.1 bounds the bytes received, not the memory that reading them takes.
- **Proposed**, in the list of limits: "the memory that the MIME library may take to decode the
  `Content-Type`, `Content-Disposition` and `Content-Transfer-Encoding` fields of a message, as the guard
  estimates it before the library runs, ≤ 64,000,000 bytes;"
- **The number was the CEO's to set, and the request was accepted with 64,000,000** (the engineer's judgment). It is `Limits::decoding_bytes`,
  marked in the code as proposed.
- **Why**: `mail-parser` 1.1.2, the newest release, has a flaw. After a parameter such as `;NAME*=x'y'`,
  each `'` in `;=a'b'` makes it store the name once more, up to 1,000 times for one field. A name can be a
  line long, and it triples if its bytes are invalid. So memory grows with a product and not with the
  message. *Measured* before this change, each message one part that the guard accepted:

  | Message | Reserved then | Peak above the message | Time |
  |---|---|---|---|
  | 181 KB | 36 MB | 309 MB | 0.25 s |
  | 362 KB | 72 MB | 615 MB | 0.50 s |
  | 724 KB | 100 MB | 1,228 MB | 0.99 s |
  | 724 KB, the name in plain ASCII | 100 MB | 411 MB | 0.32 s |

  Other ways of decoding are linear, and still took more than was reserved. *Measured* on 48 MB messages,
  each with about 384 MB reserved then:

  | Fields of the message | Peak above the message |
  |---|---|
  | `name` or `filename`, extended (`*0*=tis-620''`), in invalid bytes | 1,009 MB |
  | the same with base64 encoded words, all ASCII | 741 MB |
  | the same in `utf-16be`, all ASCII | 203 MB |
  | `Content-Transfer-Encoding` in invalid bytes | 144 MB |
  | encoded words in a plain `name`, or in `Content-Transfer-Encoding` | 115 MB, 109 MB |
  | a text body in a single-byte charset | 0 MB, bodies are not decoded |

- **How it works**: before the library runs, the guard looks at every line of the message and takes
  each that starts with one of the three names, behind blanks at most, up to the end of its field. The
  library starts a field nowhere else: in 10 million random messages it saw 5.6 million such fields, and
  the guard had counted every one (*measured*). For a field of n bytes with q marks `'` behind its first `*`, it
  reckons 3 x (33 x n + min(q, 1,000) x (3 x n + 9)) bytes. A `'` with no `*` before it does not count,
  because the library copies a name only in an extended parameter, which a `*` marks (*read*). The sum is
  refused above the limit, and else reserved and charged as steps, so that the time for copying is inside
  the budget.
- **How far ordinary mail is from the limit** (*measured*): the 209 sample messages that ship with
  `mail-parser` (208 `.eml` files and one mailbox file; the largest is 20 KB) need 13 KB in the median,
  57 KB at the 90th percentile, 66 KB at the 95th, 82 KB at the 99th and **107 KB at most**, which is
  about 1/600 of the limit. They are small test messages and not live mail, and the crate has no real mail of
  its own. By arithmetic, a field of 150 bytes needs 15 KB, so the limit is reached at about 4,300 such
  fields.
- **The cost the CEO is asked to accept: a mailbox file of 5,000 small messages, attached as text and not
  as base64 (12.9 MB), is refused, with an estimate of 114 MB.** The guard counts a line of a body that
  starts with one of the names, with the indented lines after it. *Measured* in the third review, on
  messages made up to look ordinary and not on real mail:

  | Message | Size | Estimate at the third review | Result then | Result now |
  |---|---|---|---|---|
  | **mailbox file of 5,000 small MIME messages, attached as text, 8bit** | 12.9 MB | **114 MB** | refused | **refused** |
  | the same with 2,500 messages | 6.4 MB | 56.8 MB | accepted, at 89% of the limit | accepted |
  | 450 attachments, each with a 900-byte file name in RFC 2231 sections | 2.9 MB | 123 MB | refused | **refused** |
  | OpenAPI description attached as `text/yaml`, 7bit, 30 paths, with a `Content-Type:` key and single-quoted strings | 13.7 KB | 63.3 MB | accepted, at 99% | accepted |
  | the same, 300 paths | 134 KB | 1,211 MB | refused | accepted, 13 MB |
  | text body: one `Content-Type:` line, then 1,500 indented lines of a stack trace with quotes | 105 KB | 953 MB | refused | accepted, 10 MB |

  "Now" is after a `'` without a `*` before it stopped counting; its two estimates are measured on messages
  rebuilt from the review's description. The library took under 6 KB for each refused text (*measured*).
  - **One `*` in front of the quotes is enough to bring the refusal back.** The same OpenAPI description
    with the media type `'*/*'` is still refused from 31 paths (13.5 KB): at 60 paths (26 KB) the estimate is
    232 MB, and at 30 paths (13.1 KB) it is 63.7 MB and accepted (*measured*; the threshold in the fourth
    review, after the CEO's acceptance, which was given on "26 KB refused, 13 KB accepted").
  - Accepted with room (*measured* in the review): a 5 MB web page in quoted-printable; 450 attachments with
    200-byte names in RFC 2231 sections (32.7 MB); a forwarded message with 100 attachments. A first version
    refused an ordinary 35 KB web page with a `<meta>` tag; a test holds that such a page is accepted.
- **Alternatives**:
  - *Reserve, and refuse nothing.* The reservation for one check would have to cover the 2 GiB that the
    library's text buffer can hold, and about 6 GB while it grows (*read*, not run). A message under 2 MB
    could really take over 2 GB. By extrapolation, 50 MB of such fields would keep a processor busy for
    about 70 s.
  - *Wait for a fixed library.* No fixed release exists, and there is no date for one. Until then the
    guard would not protect against a message of under 1 MB, and T12 could not use it. Whether and how to
    tell the library's author is the CEO's decision, and nobody has done it.
- **Invariants and tests**: INV-5. `inv_5_a_parameter_name_that_the_library_copies_many_times_is_refused`,
  `inv_5_decoding_is_bounded_to_the_byte`, `inv_5_each_kind_of_decoded_field_is_reserved_for`,
  `inv_5_a_decoded_field_is_found_behind_blanks_at_the_start_of_a_line`,
  `a_page_that_names_a_decoded_field_inside_a_line_is_not_a_field`,
  `text_with_a_line_like_a_field_and_many_apostrophes_is_accepted`,
  `inv_5_ordinary_messages_that_the_decoding_limit_refuses` (the cost above) and
  `inv_5_a_byte_that_is_not_ascii_reserves_more`.
- **What it rests on**: INV-5 for bytes holds as far as the estimate is right. The estimate is read from
  the library's source, and earlier readings of it were wrong. No message was found whose peak
  passed the reservation. *Measured* in the third review, with a growing buffer counted as the old one and
  the new one together:

  | Shape | Peak / reserved | Peak / estimate alone |
  |---|---|---|
  | random search, 1.5 million messages, worst | 0.84 | 0.87 |
  | aimed, one field under the default limit: 500 `'`, a name of 11,155 invalid bytes, in a part | 0.82 | 0.86 |
  | aimed, 300 `'`, a name of 20,500 | 0.78 | 0.84 |
  | aimed, **limit raised**: 1,000 `'`, a name of 179,711 invalid bytes | **0.95** | **0.97** |
  | a message accepted in full, worst | 0.45 | 0.46 |

  **The margin shrinks to a few percent when a caller raises the limit**, because the part of the estimate
  that is a product has no spare room, and only the 99 bytes for each byte of a field do. After the change
  to `'`, 3.5 million more random messages reached 0.85 at worst, and 1.5 million without any `*` 0.05
  (*measured*). That is evidence and not a proof. A new version of the library needs the search again.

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
- Answered on 2026-12-28: the new refusal of Change 3 is accepted, read by the CTO as with the proposed
  64,000,000 bytes.
- Whether 1,024 bytes for a name, or the limit of Change 3, refuses real mail. Recommendation: count
  refusals by reason in the pilot.
