# SCR-197 — Pin more delivery status notification references for T24d

- Status — accepted by the CTO under the CEO's delegation, 2027-01-01, after independent Astra review
- Date — 2027-01-01
- Spec sections changed — none. References B5.4 and the lock procedure in B11.4.
- Protected parts touched — five additions and one digest update in `contracts.lock`
- Invariants changed — none
- Sources — [T24d](../plan/tasks/T24.md#t24d-bounces-notices-mail-inside-the-install), [SCR-188](188-t24d-pin-dsn-texts.md) and the [provenance table](../vectors/third-party/dsn/README.md)

## Requested change

Extend the local references for T24d with the original RFC Editor texts on MIME format and media types, the SMTP DSN extension, internationalized message headers, and internationalized delivery reports. Preserve each source file byte for byte, including notices, whitespace and pagination. The existing `vectors/** -text` attribute preserves line endings.

Add exactly these five entries to `contracts.lock` after approval:

- `vectors/third-party/dsn/rfc2045.txt`
- `vectors/third-party/dsn/rfc2046.txt`
- `vectors/third-party/dsn/rfc3461.txt`
- `vectors/third-party/dsn/rfc6532.txt`
- `vectors/third-party/dsn/rfc6533.txt`

Refresh the existing digest for `vectors/third-party/dsn/README.md` to cover the extended provenance table. The existing RFC 3464 and RFC 6522 texts and digests remain as approved in SCR-188. This request covers reference material alone.

## Acceptance

1. Verify the source URLs, notices, byte counts and SHA-256 digests in the provenance table. Compare the staged RFC blob bytes with the five supplied originals and the two earlier RFC blobs with the existing pins.
2. After independent review and CTO approval, stage the reference paths and run `cargo xtask contract-hash --update` followed by `cargo xtask contract-hash`.
3. Inspect `git diff HEAD -- contracts.lock` for exactly the five additions and the README digest update. Check that the previous RFC digests, all unrelated lock entries and the existing attributes are unchanged.
