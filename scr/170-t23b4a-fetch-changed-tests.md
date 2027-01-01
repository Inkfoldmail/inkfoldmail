# SCR-170: The merged test line that the fetch half of T23b4a changes

- Status: accepted by the CTO under the CEO's delegation, 2027-01-01; the change is granted in the task of 2027-01-01, after the review of pull request 402
- Date: 2027-01-01
- Author: an engineer, briefed by the CTO
- Spec sections changed: none
- Protected parts touched: none
- Human review needed: none for this request
- Sources: cards T23b4a and T23b4b; pull request 402

## What is asked

`connect::policy` returns a stream of a type of its own (`fetch::PolicyStream`), so that a connection to port 443 cannot be handed to the mail conversation by mistake. `connect::policy_by` returns the same type, so one merged test line changes. No assert changes. No test is renamed, moved, deleted or skipped.

| Test | Before | Now | Where what was lost is held |
|---|---|---|---|
| `edge-out` `connect/tests.rs`, `a_connect_of_mail_and_of_the_policy_fetch_ends_at_30_s` | `_ => policy_by(address, &[], never).await,` | `_ => policy_by(address, &[], never).await.map(drop),` | Nothing lost: the opener gives `()`, and the same error and time are asserted |

## Open questions

None.
