# SCR-163: The merged tests that train 22 changes

- Status: accepted by the CTO under the CEO's delegation, 2027-01-01
- Date: 2027-01-01
- Author: an engineer, briefed by the CTO
- Spec sections changed: none
- Protected parts touched: none
- Human review needed: none for this request
- Sources: cards T26c2b and T32c8; pull requests 373 and 401

## What is asked

The merged tests below change what they set up. No assert changes. No test is renamed, moved, deleted or skipped by this request.

## The join of T26c2b and T32c8

Since T32c8 `invite_owner` gives `SystemError::NoDirectory` for an install without a directory key, so on the joined tree the 7 tests of `vault-core` `http::tests::push` failed in their fixture.

| Test | Before | Now | Where what was lost is held |
|---|---|---|---|
| The fixture of `vault-core` `http/tests/push.rs` (`Vault::new`) | `invite_owner`; logins `o` and `a` | `found(...)` with the domain `example.org`; logins `o@example.org` and `a@example.org` | Nothing lost: the same two accounts, roles and devices |

## Open questions

None.
