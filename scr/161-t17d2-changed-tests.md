# SCR-161: The merged tests that card T17d2 changes

- Status: accepted by the CTO under the CEO's delegation, 2027-01-01
- Date: 2027-01-01
- Author: written with the fix round of pull request 395, after its Fable 5.2 review
- Spec sections changed: none
- Protected parts touched: none
- Human review needed: none for this request
- Sources: card T17d2 ([T15](../plan/tasks/T15.md)); the diff of `crates/vault-core/src/start/tests.rs`, `crates/vault-core/src/start/tests/with_keys/link.rs`, `crates/vault-core/src/http/tls/tests.rs` `crates/vault-core/tests/main.rs` and `crates/inkfold-testkit/tests/install.rs` against the card's base

## What is asked

Deliverable 1 of card T17d2 gives step 6 a second item, the seed of the Directory key, and makes `vault.directory_key` part of the configuration. The link gains the vault's own frames. Merged tests follow. No test is renamed, so the gate `test-deletion` (B10.4) loses no name; this request records the changes.

| File | Test | Name |
|---|---|---|
| `crates/vault-core/src/start/tests.rs` | `each_refusal_of_step_6_ends_with_code_1_and_its_line` | unchanged |
| the same | `a_program_without_the_feature_refuses_at_step_6_and_reads_no_key`, and the started program and keys that the other tests share | unchanged |
| `crates/vault-core/src/start/tests/with_keys/link.rs` | `each_deadline_of_the_link_is_that_of_inkfold_evp`, and the fake edge that every test of the link uses | unchanged |
| `crates/vault-core/src/http/tls/tests.rs` | `an_input_that_cannot_be_read_to_its_end_gives_no_key` | unchanged |
| `crates/vault-core/tests/main.rs` | the tests that start the program with a configuration or with keys | unchanged |
| `crates/inkfold-testkit/tests/install.rs` | `start_vault`, the helper of the tests that start the real `vault-core` (card T31a2); the change is granted by the CTO | unchanged |

Nothing else is allowed by this request. No test is removed, renamed, moved or skipped.

## The link

| Test | Before | Now |
|---|---|---|
| the fake edge of `with_keys/link.rs` | Any frame but `Welcome`, `Ack` and `Nack` ends the test | A `Directory` is passed over by `hear`: **the helper takes more than before.** `next` gives it, and `the_start_sends_its_directory_once_the_routes_are_confirmed` (new) checks it |
| `each_deadline_of_the_link_is_that_of_inkfold_evp` | `serve` takes the socket and the insert call | It is also given `Quiet`, which sends nothing of the vault's own. No assert changed |

## Step 6 and the configuration

| Test | Before | Now |
|---|---|---|
| `each_refusal_of_step_6_ends_with_code_1_and_its_line` | 9 cases; "wrong count" is two items | 10 cases: one for a seed that is not `vault.directory_key`. The inputs with a key that is no key, with an ECDSA key and with the key of another link get the seed too, and "wrong count" is three items; the other inputs are as before. No expected line changed |
| the other tests of `start/tests.rs` | The input is the link's key | The input is the link's key and the seed, and the setup has the install id and the public half of the Directory key |
| `an_input_that_cannot_be_read_to_its_end_gives_no_key` | `unlock` takes the input and the link | It also takes a directory key of zeroes. The expected refusal is unchanged |
| the tests of `tests/main.rs` | Two configurations with `[link]` alone, signed by a disposable owner key; one item on standard input | The configurations have `[vault]` too, so they are signed anew by another disposable owner key, whose seed is published in the file; two items. No assert changed |
| `a_program_without_the_feature_refuses_at_step_6` of `tests/main.rs`, joined with pull request 370 | Its two starts, the one that refuses at `/data/auth` and the one after it, have the link's key on standard input | Both have the link's key and the seed, as every start of that file. This build reads neither, and `/data/auth` is refused at step 4, before the input. No assert changed |
| `start_vault` of `inkfold-testkit/tests/install.rs` | The real `vault-core` gets one item on standard input, the link's key | It gets two: the link's key, then the 32-byte seed of the install's Directory key. No assert changed |

## Open questions

None.
