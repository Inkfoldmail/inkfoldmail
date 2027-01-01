# SCR-247 — Add DeviceList to the independent EVP test inventory

- Status: accepted and released by the CTO under the CEO's delegation for the T24e3a test-only correction on 2027-01-01.
- Exact base: cached `origin/655-t24e3` at `1438dc62ddca7a7641b49ed657fd0fc385b80ae8` (#474).
- Scope: [SCR-215](215-t24e-device-list-flight.md) already assigns the vault-to-edge DeviceList type `0x8c` and the inclusive on-wire `len` bounds 250–7,849. This amendment extends the independently authored integration test inventory to include the accepted row.

## Released test grant

Add the test constant `DEVICE_LIST = 0x8c` to `crates/inkfold-evp/tests/frame/main.rs`. In `crates/inkfold-evp/tests/frame/refused.rs`, import it and append `(DEVICE_LIST, 250, 7_849)` to the vault-to-edge inventory. Adjust the fixed array size for the additional row. The expected values remain literal test values from SCR-215.

Keep every prior row and order. Preserve all 256 type iterations in both exhaustive tests, the neighboring frame-length cases, and every assertion. In particular, preserve the existing `0x8d` unknown-type witness and the standalone KeyBundle bounds.

## Evidence required

Reproduce the two exhaustive failures on the exact base with `cargo test --offline --locked -p inkfold-evp --test frame refused::each_`. Rerun both and the complete package suites with default, no-default and TLS feature configurations. Also verify the no-default library build, strict all-target Clippy, formatting, layer rules, contract hashes, test preservation and code ownership.

This is a test inventory correction. Runtime readers and writers, signed fields, the EVP wire and the contract lock are unchanged.
