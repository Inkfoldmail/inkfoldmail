# SCR-166: The merged tests that card T20d3 changes

- Status: accepted by the CTO under the CEO's delegation, 2027-01-01
- Date: 2027-01-01
- Author: an engineer, briefed by the CTO
- Spec sections changed: none
- Protected parts touched: none
- Human review needed: none for this request
- Sources: cards T20d3 and T28e3; the rulings OP-6 and OP-45 of card T20d3; SCR-091

## What is asked

The merged tests below change what they set up or assert. No test is renamed, moved, deleted or skipped. All but the last
row are in `crates/vault-core`.

## Behaviour that the cards change

| Test | Before | Now | Where what was lost is held |
|---|---|---|---|
| `a_link_that_cannot_listen_is_a_refusal` (`start/tests/with_keys/link.rs`) | The start ends with the link's refusal line | The start goes on: the line "the link cannot listen: it is tried again", health `degraded`, the process alive; with the port free it is `serving` and an edge is let in (OP-6) | The refusal is gone by the ruling. A certificate that the link refuses is still a refusal |
| `routes_of_later_cards_are_a_fault` (`http/tests/api.rs`) | `GET /jmap/ws` answers 500 | It answers 404, as a path that is not known (OP-45) | The 500 is not to be held. The test still asserts that nothing behind was called |
| `inv_11_one_file_stores_uploads` (`http/tests/store.rs`) | Only `upload_store.rs` names `UploadStore` | `clients.rs` names it too: it makes the one store of uploads of the running server | `put(` is still named by `upload.rs` alone, so `clients.rs` writes into no account |
| `only_the_port_of_the_link_is_bound` (`sandbox_tests/attempts.rs`) | Another port is refused, and from ABI 4 Landlock alone refuses two TCP connects | The clients' port is also bound; another port is still refused; without the filter a TCP connect is refused by Landlock from ABI 4, and with no confinement it is done (T28e3) | The same refusals, now from Landlock, since `connect` is on the list |
| `a_call_that_is_not_on_the_list_ends_the_process` (`sandbox_tests/attempts.rs`) | Three attempts with `connect` are among those that end the process | They are not: `connect` is on the list (T28e3) | `only_the_port_of_the_link_is_bound` and `only_the_socket_of_vault_auth_is_connected_to` |
| `each_version_of_landlock_has_its_line` (`sandbox_tests/starts.rs`) | Two lines below and above ABI 4 | Four, which name what is not enforced below ABI 9 | Nothing lost: one line for each range, and the levels are asserted |
| `the_list_has_no_call_twice_and_no_way_out` and the list itself (`sandbox_tests/starts.rs`) | `connect` is never on the list | It is on the list, and on the expected list (T28e3) | Every other call stays on the never list |
| `the_view_is_these_places_with_these_rights` (`sandbox_tests/starts.rs`) | The view has no folder of `vault-auth` and no port for clients | It has both, and the one right below that folder is asserted | Nothing lost |

## Set-up that gains what the start now needs

| Test | Before | Now | Where what was lost is held |
|---|---|---|---|
| `an_input_that_cannot_be_read_to_its_end_gives_no_key` (`http/tls/tests.rs`) | The second assert calls `unlock` on one item | It calls `unlock_both` on one item; the one-item `unlock` of a test install is gone | The same refusal of the same input |
| The step 6 refusals of `start/tests.rs` | The input has the link's key alone | It has the key for clients as a second item, and the input with one item too many has three | The same refusals for the same faults |
| The two host tests and the release host test (`tests/main.rs`) | A configuration signed by hand, with `[link]`; one key | Signed by the test with a disposable seed, with `access` and `[client]`; two keys; the folder `auth-core` | Every assert is as it was |
| The other tests of `sandbox_tests`, `sandbox_tests/login.rs`, `sandbox_tests/starts.rs` and `one_thread.rs` that build a view | No folder of `vault-auth` | They make `auth-core` and name it; the missing-folder list has it as a fifth name | Nothing lost |
| `start_vault` (`crates/inkfold-testkit/tests/install.rs`), which the delivery tests of that file use to start the real vault | `// One item: the listener for clients has nothing that starts it (card T20d3).` and `let keys = [pkcs8(&install.keys.vault_link)];` | The comment says the two items, and `let keys = [pkcs8(&install.keys.vault_link), CLIENT_KEY.to_vec()];` | No assert is changed or lost |
