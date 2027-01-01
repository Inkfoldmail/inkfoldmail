# SCR-186: Finish T28c2 sandbox coverage after T28f

- Status: accepted by the CTO under the CEO's delegation after independent approval, 2027-01-01. Merging the implementation requires ordinary Linux regression evidence on both architectures.
- Scope: T28c2 and draft PR 294, refreshed against local main at `b1e6bce4`.
- Spec text: unchanged. INV-1 and INV-13 continue to apply.

## Production requirement

The three edge daemons must keep their normal socket operations working under confinement. T28c2 asks the tests to
hold the complete syscall allowlists and the argument restrictions used for sending. T28c2 already owns the
`sendto` entry in `edge-keyd` and `edge-smtpd`. Its `edge-gate` deliverable asks for the same coverage, but the
card grants only test and CI edits for that crate. The merged `edge-gate` policy accepts any flags for that call.
A test that rejects the unrestricted entry therefore needs a separately authorized runtime change.

## Requested decision

Authorize a change to only the `sendto` argument policy in `edge-gate` if ordinary Linux regression evidence
confirms the argument constraint supports the gateway's normal socket operations. Keep every other runtime
restriction and retain the existing termination behavior. If that evidence is unavailable or shows a compatibility
problem, leave the policy in place and return to the CTO for a revised criterion. The runtime delta is limited to the argument policy in the three sandbox files.

Permit edits to the existing argument-table assertions in the three crates solely to reflect an approved restriction.
Permit the existing `edge-keyd` and `edge-smtpd` thread harnesses to gain the card's new case while retaining their
existing cases and assertions. The equivalent `edge-gate/src/one_thread.rs` case has the same grant. Keep the
existing sandbox tests, including the confined-work tests, and add the `edge-gate` allowlist and process-termination coverage. Changes to test assertions outside these named parts need a
separate ruling.

## Evidence required before merge

Confirm the expected count from each Linux test binary and update each exact CI count in the same change. The
counts on `b1e6bce4` are 23 passed and one ignored for `edge-keyd`, 25 passed for `edge-smtpd`, and 15 passed and
one ignored for `edge-gate`. The historical draft adds one sandbox unit test each for `edge-keyd` and
`edge-smtpd`. Their separate thread harness cases and startup-view unit tests do not count in the CI
`sandbox_tests::` filter. Record the confirmed counts, the platforms tested, and the outcome of the existing
confined-work regression tests in the handoff.
