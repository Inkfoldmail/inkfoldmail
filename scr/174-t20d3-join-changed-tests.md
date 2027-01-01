# SCR-174: The tests that the T20d3 join changes

- Status: recorded by the builder of the T20d3 join, for the CTO to accept
- Date: 2027-01-01
- Spec sections changed: none
- Protected parts changed: none
- Sources: [SCR-161](161-t17d2-changed-tests.md), [SCR-166](166-t20d3-changed-tests.md),
  [SCR-169](169-t37e2-changed-tests.md), and the T20d3 join with trains 23 and 24

## What changes

The join keeps the Directory and the clients on the same start and serves the T37e2 enrolment
routes through that listener. Every affected test keeps its name.

| File under `crates/` | Change |
|---|---|
| `vault-core/src/start/tests.rs` | The shared setup has the clients and the configured Directory key. Step 6 fixtures feed the link key, client key and Directory seed in that order. The count cases cover empty, two, four, sixteen and over the budget. The key-kind and key-match cases use the three-item shape. |
| `vault-core/src/http/tls/tests.rs`, `vault-core/src/directory/tests.rs` | The fixtures supply the added key and configured Directory public key. The original wrong-input and key-match assertions stay. The read-error test tries one item and a complete three-item input followed by an error. |
| `vault-core/tests/main.rs`, `inkfold-testkit/tests/install.rs` | The host setup signs the configuration with the disposable fixture owner, adds the clients and Directory configuration, and feeds the three items. The install harness also feeds the same three items. |
| `vault-core/src/start/tests/with_keys/link.rs` | The Directory test checks that a live link waits for route confirmation, then verifies the Directory after confirmation. The client state starts and stays degraded, per decision E, until restart. |
| `vault-core/src/start/tests.rs`, `the_running_vault_sweeps` | Its exact redaction assertion includes the new fixed warning for a missing enrolment descriptor. The sweep and the rest of the log are checked as before. |
| `vault-core/src/clients/tests.rs` | The enrolment path raises the expected counts for the same store and database. The test also checks that enrolment owns one reference to the start's account locks and releases it on drop. |
| `vault-core/src/http/tests/api.rs` | The routing table asks the device, open-auth and enrolment routers about each joining path. The three enrolment calls belong to the enrolment router. |
| `vault-core/src/start/tests/with_keys/clients.rs`, `vault-core/src/http/joining/tests.rs` | The three enrolment calls reject a device token on a JSON request with `400 notRequest`. The log check includes enrolment paths. Other joining paths still match an unknown path. A genuinely signed joining proof on each device route gets the exact no-credentials challenge, with no nonce and an empty body. They also answer a signed proof from an unknown joining key through the joining check. The tests share the existing proof fixture. |

The caller fixture answers a recovery-key lookup for an unknown key. The start tests assert that the
link and Directory share the same log limits after binding, including a retry.

The changed runtime expectations follow [T20d3, deliverable 9 and OP-3](../plan/tasks/T20.md)
and the CTO's decision E. No test is deleted, renamed, moved or skipped.
