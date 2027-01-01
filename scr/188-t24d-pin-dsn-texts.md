# SCR-188 — Pin the delivery status notification standards for T24d

- Status: accepted by the CTO under the CEO's delegation, 2027-01-01, after independent Astra review
- Date: 2027-01-01
- Spec sections changed: none. References B5.4 and the lock procedure in B11.4.
- Protected parts touched: three additions to `contracts.lock` for the reference files
- Invariants changed: none
- Sources: [T24d](../plan/tasks/T24.md#t24d-bounces-notices-mail-inside-the-install), [SCR-005](005-outbound.md), and the provenance table in [vectors/third-party/dsn/README.md](../vectors/third-party/dsn/README.md)

## Requested change

Make the two original RFC Editor texts available locally for T24d's delivery status report design and review. Follow the reference pin convention in commit `285789e0`. Preserve the files byte for byte, including notice text, whitespace, and pagination. Existing `.gitattributes` applies `-text` to `vectors/**`.

Approve exactly these additions to `contracts.lock`:

- `vectors/third-party/dsn/README.md`
- `vectors/third-party/dsn/rfc3464.txt`
- `vectors/third-party/dsn/rfc6522.txt`

The change adds reference material. Runtime behavior, wire formats, the report schema, and the authority to generate or send reports stay outside this request.

## Acceptance

1. Verify both source URLs, original notices, byte counts, and SHA-256 values in the provenance table. Compare the tracked blob bytes to the supplied originals.
2. After independent review and CTO approval, stage the three pin paths and run `cargo xtask contract-hash --update` followed by `cargo xtask contract-hash`.
3. Inspect `git diff HEAD -- contracts.lock`. It must contain exactly the three added paths above. Existing entries, attributes and source text remain byte-identical.
