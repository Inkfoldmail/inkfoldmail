# SCR-032: The names of the blob files on the vault's disk

- Status: accepted by the CEO on 2026-12-28, option 1 ("yes accept SCR-030 and SCR-032"). Being built in card T16a (branch `35-t16a-blobs`, no pull request yet). `spec/SPEC.md` is not edited here: the sentences below are the text B5.5 gains
- Date: 2026-12-28
- Author: CTO (Fable 5.2)
- Spec sections changed: B5.5, "Layout" and "Blobs", added sentences
- Protected parts touched: the commit ordering of B5.5 (B0.9), refined and not reordered (*judgment*): the second sentence says where step 1's temporary file is. It fixes what the vault stores, and a backup carries it
- Human review needed: CEO only
- Sources: the draft of task card T16 (`plan/tasks/T16.md`, on that branch), open point OP-3

## Summary

B5.5 writes the path of a blob with `<uuid>`, `<aa>`, `<bb>` and `<blob_id>` and gives no text form for
them. It does not say where a blob's temporary file is while it is written. Card T16a builds the blob
files, so it needs both.

## Proposed text for B5.5

> - In a path, the account id is written in lower-case hexadecimal in the 8-4-4-4-12 form with hyphens.
>   The blob id is written as 32 lower-case hexadecimal digits. `<aa>` is the first byte of the blob id
>   and `<bb>` the second, each as two lower-case hexadecimal digits.
> - A blob is first written to `blobs/tmp/<blob_id>` of its account and then renamed into place.

## Why

- Lower case and one form only: two spellings of one id must never name two files.
- `blobs/tmp/` is on the same file system as the final place, so the rename cannot be a copy. `tmp` is
  not two hexadecimal digits, so it cannot be taken for an `<aa>`.

## What it costs

Nothing known. No account exists yet, so no file has to be renamed.

## Options

1. Accept (recommended, *judgment*, high confidence). What would change it: a backup tool the operator
   must use that cannot hold these names.
2. Another text form, for example base32. Shorter names, and one more encoding in the project.

## The split of T16

T16a (the blob files: the `BlobStore` trait of B5.5, the write order, the sweep of leftover files) is
built now. T16b (the account database for mail from the edge) and T16c (the rest of `account.db`) wait
for `spec/account.sql`, the G3 check of `rusqlite` and the change requests the card lists.
