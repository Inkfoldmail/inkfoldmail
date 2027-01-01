# SCR-185: Serve Invite/set on the private test-install listener

- Status: **accepted by the CTO under the CEO’s delegation**, 2027-01-01. The CTO read the whole text after independent Astra approval at `35637dd7`.
- Date: 2027-01-01. Baseline: Train 26, `79672e39`. Card: T37e4.
- Amends: [SCR-073, change 2](073-admin-methods.md#change-2-the-door), for Session timing, and the rollout ruling in [T34c](../plan/status/T34c.md), for runtime method recognition.
- Protected parts touched: B5.6 capability timing and which method reaches the administration door. Existing wire forms, method errors and invariants are unchanged.
- Sources: [SCR-070, decision 10](070-invites-and-enrolment.md), [SCR-101](101-enrolment-wire-forms.md), [T37e3](../plan/status/T37e3.md), [SCR-181](181-t47b1a-changed-tests.md).

## Staged availability

When the native/device test-install TLS listener serves `Invite/set`, its Session lists
`urn:x-inkfoldmail:admin` in top-level `capabilities` for every authenticated native
caller, including members. The capability stays out of `accountCapabilities`. A
capability in the Session advertises this method's availability. The method's own
authorization determines whether the caller may invoke it.

For this stage, `Handlers::administers` recognizes only `Invite/set` in the product.
The existing door requires exactly `accountId: "install"` and the admin capability
in the request's `using`. All other administration methods await their runtime joins.
`Device/revoke` keeps its normal account-method routing. With `"install"` it reaches
no administration handler in this stage. The existing fallback gives `unknownMethod`
with admin alone and `forbidden` when the crypto capability is present. An own-account
call continues through the existing crypto-method path.

The checked token supplies the caller's account and device. Retain the existing
table check of role before the count, then check current device standing before
decoding typed arguments. Count the entries in `create` and `destroy` together,
including repeated destroy IDs, up to 256. `update` is unknown to the typed
reader and does not add to this count. Pass the table's `Allowed` into the existing
`vault-core` handler. Its transaction still rechecks the caller's current device,
active state and role. The invite lifetime of 1–86,400 seconds and the existing
withdrawal, storage and audit rules continue to apply. A wall clock before the Unix
epoch or outside the timestamp range gives `serverFail` before writing anything.

Grant T37e4 the internal `allow vault-core inkfold-admin-api` layer edge and the
matching workspace manifest and lockfile edge. `InviteScope` stays confined to
`vault-core` under the existing named-access rule. The administration dispatcher
receives the startup's shared system database, the data directory and the wall
clock. The integrated T47b1a `Key/get` Arc and dispatch stay in place. This grant
adds no account-store authority, new storage operation or external dependency.

The staged listener is the private test install using disposable keys. It has no web
identity. A browser cookie without a device access token and DPoP proof receives the
existing HTTP 401 DPoP challenge at the native boundary. The existing
`NoEdge` authority still refuses enrolment when the edge's authority is unavailable.
The release, public-mode and restore holds still apply. Real enrolment and real
mail remain gated by their existing prerequisites.

## Merged tests this card may edit

| Test | Authorized change |
|---|---|
| `start::tests::with_keys::clients::a_session_and_an_api_call_over_tls` | Assert that admin is present at Session top level for the existing owner and member, and absent from account capabilities. Preserve the WebSocket absence and the existing mail, `Key/get`, `Key/set` and redaction assertions. Call the administration helper here for scope, authorization and persistence checks over the same confined TLS listener. |
| `clients::tests::one_store_and_one_pool` | Update additional system database references from seven to eight for the administration Arc. Keep the four account-store references, T47b1a reference, lock counts and teardown checks. |
| `invites::tests` fixture driver | Supply the handler's new `Allowed` parameter using the table. Keep authorization assertions inside storage tests by passing an allowed request role with the original actor and device whose stored state or role is refused. Preserve every existing expected outcome. |

Add separate unit cases for dispatch, device standing, authorization order and the
invite-specific object count. The confined test names and count stay at 15, with no
workflow edits. Acceptance records actual results from the independent checks and
the test-install suite.
