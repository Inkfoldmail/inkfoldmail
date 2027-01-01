# Train 28

Local staging on Train 27 at `6c2455db`. Train 27 contributes #426 at `19aebea2`, #436
at `6c7ea9d2`, #437 at `3106d194`, #438 at `ef2385b1`, #439 at `fda1881a` and #440
at `76f91cc7`.

| Pull request | Head | Local merge |
|---|---|---|
| #441 | `142c00bd` | `fb913ac4` |
| #442 | `b12a45de` | `b1260282` |
| #443 | `2c32bd25` | `4a7bc2cc` |
| #444 | `13932d9751cda9d4741e231fd37cf9f70685a9e5` | `c239f4eb` |

## Hand joins

- #441, the plan: retain the newer SMTP prerequisites and add T24e6a.
- #442, the plan, the T44 card and the SCR index: add T44e1a and SCR-184 and retain the
  existing T44e2a status, the T44d1d card and the existing SCRs.
- #443, the endpoint guide and the SCR index: update the administration status for
  `Invite/set`, keep the remaining administration design references, and add SCR-185.
- #444, private startup and method dispatch: keep both builders and method state.
  Startup calls `with_key_get`, `with_device_get`, then `with_invites`. Device reads
  reuse the Key/get database reference. The invites join adds one reference, for the
  existing assertion of four store references and eight system references. Keep the
  private admin capability and the complete assertions from both TLS test parents.
  The plan and SCR index keep the earlier Key/get evidence and add T47b4a and SCR-187.

## Verification

- Run all 15 private TLS tests together. The Session test exercises `Key/get`,
  `Device/get` and `Invite/set` at the same listener. The matrix and revocation
  tests exercise account isolation and refusal. The existing invite assertions
  cover capability and install scope, role, persistence, audit and the browser-only refusal.
- Run the focused key and device dispatch, administration and invite handlers,
  one-pool ownership witness, DKIM split and disposable first-founder fixture.
- Run format, scoped Clippy and the layer, contract, test-deletion and ownership gates.
- Linux confinement and hosted CI are pending on the combined tree.
