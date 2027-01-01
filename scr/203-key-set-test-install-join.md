# SCR-203 — test-only Key/set write-path witnesses

Status: **accepted by the CTO under the CEO's delegation on 2027-01-01 after Astra review for T47b5 test-only dispatch**. Existing wire, schema, dependency, access and K2 rules remain in force. T17e2 activation and its fixture changes remain proposed.

- `crates/vault-core/src/start/tests/with_keys/clients.rs`: proposed for the separate T17e2 join. After K2 is wired and verified, replace the active private TLS listener's `Key/set` unknown-method expectation with an authenticated write/readback. Keep that witness in the default or non-opted-in dispatcher, and keep the startup TLS, account refusal, listener, and existing Key/get assertions. Keep Device/set and its witnesses owned by T47b4b.
- `crates/vault-core/src/methods/tests.rs`: keep the default unknown-method assertion. Add the opt-in Key/set witness rather than change the assertion for the default.
- If the ownership or completion seam changes a merged test fixture's caller construction, supply an explicit changed-test list before touching it. Preserve every existing assertion. This proposal does not cover unlisted test changes or approve the production activation.
