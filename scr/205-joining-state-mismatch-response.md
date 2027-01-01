# SCR-205: One HTTP stateMismatch response for device joining

- Status: **accepted by the CTO under the CEO’s delegation**, after independent Astra approval at `79f3e697`. T37f0 is released for the response mapping only.
- Date: 2027-01-01. Baseline: `75d51935`. Card: [T37f0](../plan/tasks/T37.md#t37f0-shared-http-statemismatch-response).
- Protected part: the closed standalone HTTP problem-name set and error mapping of B5.6.
- Sources: [SCR-071, decisions 5 and 6](071-device-link-and-recovery.md), [SCR-101, point 6](101-enrolment-wire-forms.md), the proposed shared-response paragraph of SCR-192, and [SCR-060, decision 3](060-http-binding.md).

## Decision

When a changed signed device list fails the accepted precondition in
`/link/approve` or `/recovery/device`, the standalone HTTP response is
`409 Conflict` with `Content-Type: application/problem+json` and exactly these bytes:

```json
{"type":"urn:ietf:params:jmap:error:stateMismatch","status":409}
```

The same response represents an equivalent authoritative late store precondition
failure. An equal list still passes this check regardless of the supplied
precondition. This decision assigns the response only. The existing call order,
exact-repeat behavior, durable writes and their failure rules stay with the
respective link and recovery cards. The JMAP method-level `stateMismatch` keeps its
existing short name and representation.

T37f0 adds the closed problem name and a single translation in the existing vault
HTTP responder. The serializer carries no list, hash, identifier, reason detail
or request text. The existing responder preserves cache and content-type headers,
and the nonce and connection behavior selected by the caller. The strict reader
recognizes the exact namespace and spelling. Existing general status validation
stays in place.

This decides only the shared HTTP response proposed in SCR-192
and T37f OP-7. The separate recovery storage and revocation confirmations already
approved in SCR-192 retain their own grants. The recovery routes and other open
rulings stay held. No new account data read, credential handling, schema, write,
dependency, authority policy, route, or release feature is requested.

## Ownership and merged tests

- Grant `crates/inkfold-wire/src/problem.rs` for one `ProblemName::StateMismatch` row.
- Grant `crates/inkfold-wire/tests/json/problem.rs` for one added name in the existing
  closed-name test matrix and one exact 409 round-trip test. Preserve every
  existing name and negative case.
- Grant `crates/vault-core/src/http/answer.rs` for one static `Refusal::StateMismatch`
  case and an additional response test. No existing vault test assertions change.
