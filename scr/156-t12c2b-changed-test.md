# SCR-156: The merged tests that card T12c2b changes

- Status: accepted by the CTO under the CEO's delegation, 2027-01-01
- Date: 2027-01-01
- Author: the engineer of card T12c2b, on the CTO's ruling
- Spec sections changed: none
- Protected parts touched: none
- Human review needed: none for this request
- Sources: card T12c2b ([T12](../plan/tasks/T12.md)); SCR-111; `plan/status/T12c2b.md`; the review of pull request 393 and the CTO's ruling under it

## What is asked

The test install of `inkfold-testkit` now writes the certificate of port 25, and `DisposableKeys` has one more key, `port_25`, whose certificate that is. Two merged tests in `crates/inkfold-testkit/tests/install.rs` change: one counts the keys, so its assertion changes, and one gains a case. Their names stay.

| Test | Before | Now |
|---|---|---|
| `two_installs_share_no_key` | The four keys of two installs: 8 different ones | The five keys of two installs, `port_25` among them: 10 different ones |
| `inv_8_edge_smtpd_takes_the_right_files_and_refuses_the_five_others` | The right files, and five others refused | The same, and without the certificate file: exit 1 and the line |

Nothing else is allowed by this request. No test is renamed, moved, deleted or skipped.

## Why it is not weaker

Every key that was compared is still compared, and the new one with them. A key that two installs shared would still make the count smaller than the expected one. The other test keeps every assertion it had and gets one case more (the card's ruling 3).

## Open questions

None.
