# SCR-172: The merged test lines that T24f2a changes

- Status: accepted by the CTO under the CEO's delegation, 2027-01-01; change granted in the task
- Date: 2027-01-01
- Author: an engineer, briefed by the CTO
- Spec sections changed: none
- Protected parts touched: none
- Human review needed: none for this request
- Sources: card T24f2a, "Merged tests that change"; pull request 418

## What is asked

`connect::mail_by` takes the settled policy state, as `mail` does, and both give a stream of a type of its own (`MailStream`), so that a connection to port 443 cannot be handed to the mail conversation by mistake. Lines of three merged tests of `connect/tests.rs` change for the argument and the type. No assert changes. No test is renamed, moved, deleted or skipped.

| Test of `edge-out` `connect/tests.rs` | Before | Now | Where what was lost is held |
|---|---|---|---|
| `a_refused_address_gets_no_socket` | `mail_by(address, &own, \|to\| asked.open(to))` | `mail_by(address, &own, &Known, \|to\| asked.open(to))` | Nothing lost: the same error and the same empty list of asks are asserted |
| `mail_goes_to_port_25_and_the_policy_fetch_to_443` | `mail_by(address, &[], \|to\| asked.open(to))` | `mail_by(address, &[], &Known, \|to\| asked.open(to))` | Nothing lost: the same error and port are asserted |
| `a_connect_of_mail_and_of_the_policy_fetch_ends_at_30_s` | `25 => mail_by(address, &[], never).await,` | `25 => mail_by(address, &[], &Known, never).await.map(drop),` | Nothing lost: the opener gives `()`, and the same error and time are asserted |

## Open questions

None.
