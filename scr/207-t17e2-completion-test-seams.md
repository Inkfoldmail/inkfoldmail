# SCR-207: Checked caller through T17e2a completion

- Status: accepted by the CTO under the CEO's delegation, 2027-01-01, after independent Astra review of `23035230`.
- Date: 2027-01-01
- Code basis: `75d51935` and T47b5 at `50fd5903`.
- Contract: [SCR-004 K2](004-sealing-spool-and-evp.md#k2-when-the-vault-sends-a-bundle), [SCR-105 C1](105-amendments-from-the-store-and-member-cards.md), [SCR-203](203-key-set-test-install-join.md), [T17e2a](../plan/tasks/T17.md#t17e2a-carry-the-checked-caller-through-publication-completion).
- Spec sections, invariants, access exceptions, wire, crypto and schema changes: none.

Retain the original checked caller while the handlers use its projections. If `Methods::of` borrows the caller, grant signature and call-site updates in these existing fixtures only:

| File under `crates/vault-core/src/` | Existing assertion retained |
|---|---|
| `callers/tests/fixture.rs` | The actual checked gate caller supplies the same account, role and device. |
| `administration/tests.rs:109` | Borrow the existing checked caller at `methods.of`; preserve the full administration request, response and assertions. |
| `http/tests/api.rs` | The handler compares the same account text, owning only that projection if necessary. |
| `http/tests/blobs.rs` | The route records method construction exactly as before. |
| `http/joining/tests.rs`, `http/open/tests/fixture.rs` | Existing named routes and their refusals retain every assertion. |
| `methods/tests.rs` and its submodules; `http/tests/push.rs` | Existing direct method calls borrow the fixture caller and preserve all dispatch, standing, member-origin, transaction and account assertions. |

Add separate completion tests for the once-only gate-derived caller, dropped reply, confirmed commit and actual successful `gate.log_out` in `Callers::log_out` with synthetic fixtures. Inject revocation only in the observer fixture. A request generation is captured before work can wait, invalidated results and stale cleanup cannot act, and a freshly checked generation of the same device can complete. Prove bounded tracking and cleanup as specified in the card; keep one K2 place per account, at most 250 × 16,384 bytes, and the 68-byte minimum. Run the default-feature all-targets check so the administration fixture is included. Leave existing startup TLS count and Key/set unknown-method witness intact. The request changes no gate authority, logout outcome, production dispatch, startup exposure, queue or link. The later activation grant still belongs to the parent card and SCR-203.
