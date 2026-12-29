# SCR-027: What "strict JSON" refuses, in four sentences

- Status: accepted by the CEO on 2026-12-28, option 1 ("yes accept SCR-027 and SCR-028"). Being built in card T02a (pull request 19, not merged). The third sentence gained "other than JSON white space" on 2026-12-28 (CTO, under the CEO's delegation, after the Fable 5.2 review of pull request 20): the first wording read literally refused a final newline. `spec/SPEC.md` is not edited here: the sentences below are the text B5.6 gains
- Date: 2026-12-28
- Author: CTO (Fable 5.2)
- Spec sections changed: B5.6, "JSON", four added sentences
- Protected parts touched: the JSON and error model (B0.9)
- Human review needed: CEO only
- Sources: task card T02 (`plan/tasks/T02.md`, on the branch of pull request 19), the sentences it marks *reading*; B9, row NF-002

## Summary

B5.6 says: "Strict `serde_json`: `deny_unknown_fields`, duplicate keys rejected, integers range-checked."
That sentence leaves four things open that decide which input a reader refuses. Card T02a builds the
reader, so it needs them. This request writes them down. It also records that T02 is split, and that T02a
is built before the contract files `spec/wire/*.rs` exist.

## Proposed text for B5.6, after the sentence quoted above

> - Two keys of one object are duplicates when they are equal after their escapes are decoded: `"a"` and
>   `"\u0061"` are the same key. A duplicate is refused in every object at every depth, also inside a
>   value that the reader's type does not keep.
> - An integer is checked against the type of its field. A value that is too large, a negative value for
>   an unsigned field, and a number written with a fraction or an exponent are refused. Nothing wraps,
>   rounds or saturates.
> - Bytes after the value other than JSON white space, a byte order mark, bytes that are not UTF-8, and a lone surrogate escape in a
>   string are refused.
> - Every reader takes limits for bytes, items and depth from its caller (INV-5). An item is one array
>   element or one object member.

## Why these four

- Keys: two readers that disagree on which of two values of one key counts is the fault the rule
  exists for. Comparing the raw bytes would let `"a"` and `"\u0061"` both through.
- Integers: the spec names no range (card T02, OP-6). The type of the field is the widest range that
  cannot be wrong. A narrower one, such as the largest integer JavaScript holds exactly, stays open in OP-6.
- The rest of the input: `serde_json` 1.0.157 does not refuse all four by itself. The T02a source on
  pull request 19 says it checks neither UTF-8 nor surrogates in a value it skips, so the reader checks
  them itself. The tests are on that branch, not on `main`.
- Limits: the spec gives no number for a JSON body, so the crate holds none. The type that carries
  them is `Budget`. Time, the fourth bound of INV-5, has no limit of its own: it is bounded through the
  byte limit (*judgment*; the review of pull request 19 timed the reader).

## What it costs

A client that sends `1.0` or `1e2` for an integer field, or a body that starts with a byte order mark,
is refused. Not measured: no client exists yet.

## Options

1. Accept the four sentences (recommended, *judgment*, high confidence). What would change it: a client
   library the pilot must use that cannot avoid one of the refused forms.
2. Compare keys as raw bytes. Simpler, and it lets an escaped duplicate through.
3. Leave B5.6 as it is and let each later card decide. The readers then differ.

## The split of T02

T02a (the reader and the seven error names B5.6 lists) is built now. T02b, T02c and T02d wait for the
contract files and for SCR-006 and SCR-009. Building T02a before `spec/wire/*.rs` exists is the CTO's
plan under the CEO's "code first" of 2026-12-28.
