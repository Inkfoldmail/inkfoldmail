# SCR-177: the merged test that card T18b2d changes

- Status: accepted by the CTO under the CEO's delegation, 2027-01-01.
- Card: [T18b2d](../plan/tasks/T18.md). Spec sections changed: none.

| File and test | Change | What it still proves |
|---|---|---|
| `crates/vault-core/src/http/tests/store.rs`, `a_method_that_is_not_built_is_unknown` | Collects the methods without a handler. If every method has a handler, the new assertion fails with the same sentence as the sibling test. Before, the test could pass without asking any method. | Each method without a handler returns `unknownMethod` for the revoked device, and the store receives no calls. The method name still appears in an assertion failure. |
