# SCR-211: Complete second-device linking in a private test install

- Status: **OP-11 concurrency admission only accepted by the CTO under the CEO’s delegation**, after the CTO’s full read and independent review. [T37f1a](../plan/tasks/T37.md#t37f1a-bound-existing-joining-first-step-work) records the exact build scope released by the CTO at `47b841d4`. The remaining decisions and all six new link routes remain held.
- Date: 2027-01-01. Baseline: `c2a3c741`. Card: [T37f1](../plan/tasks/T37.md#t37f1-link-a-second-device-on-the-private-test-server).
- Sources: [SCR-060](060-http-binding.md), [SCR-070](070-invites-and-enrolment.md), [SCR-071](071-device-link-and-recovery.md), [SCR-081](081-keys-devices-alias-labels.md), [SCR-101](101-enrolment-wire-forms.md), [T37c](../plan/status/T37c.md), [T37d](../plan/status/T37d.md), [T37e2](../plan/status/T37e2.md), SCR-195's disposable single-edge ruling, and [SCR-205](205-joining-state-mismatch-response.md).
- Protected parts: B5.6 HTTP admission and refusals, B5.7 caller and completion rules. INV-4, INV-7, INV-11 and INV-12 still apply. No new credential, account access, schema, algorithm, wire object or external dependency is requested.

## Proposed decisions for review

| Point | Decision requested |
|---|---|
| OP-1, delivery | Approve one functional test-install slice with service and HTTP changes reviewed together. Its acceptance is a running private vault where a checked trusted device completes the existing flow and the new device logs in. The complete-flow fixture may exercise the service before the listener is activated. |
| OP-2, approval origin | Add a narrow link-approval purpose to the existing device proof gate. A valid token from refresh gets `403 forbidden` in the caller/state stage before a body is read, as SCR-071 orders. Recheck with the ordinary second step. The existing password-change refusal stays as it is. No web principal is introduced. |
| OP-3, capacity | Use a count-only projection of the existing own-device read, through `MemberScope` and its caller check. It counts the same active own index rows as the final transaction, including a malformed ID that the ordinary device list drops. Share the existing SQL rule for `revoked IS 0` and the 16-device cap in those checks. An already registered same-account device with the same key is resumable without taking a new place. Keep the final independent recheck. Explicitly grant the internal projection and its tests only if the CTO confirms it fits the existing member read grant. |
| OP-4, handover | At `/link/device`, strictly read the existing five signed fields with the existing verifier and label, verify with the proved link public key, and bind the account field to the proof-derived account. Shape, signature or account mismatch gives `400 notRequest`. Use the fixed stored handover at approval, and keep the accepted new-device identity/refusal checks. The trusted client retains the accepted install-ID, human confirmation, list and approval checks. The server does not introduce an install-data read, ARK processing or a password try. |
| OP-5, lifetime and binding | Use the existing suspend-aware elapsed-time source for each operation, anchored once to the same `Instant` domain. Issue `expires` from the wall clock and the existing 15-minute lifetime. A lookup under the link mutex gets one live entry by key, without sweeping all entries. Carry its process-local generation and account through the existing verified link proof. At handover and collection, recheck both under that mutex before touching memory. At approval, carry the generation from the locked preflight to post-commit publication. A replaced or expired entry is `x:linkUsed` after proof; an unknown key at first proof has the existing unknown-proof response. The generation is server-local, absent from all protocol, logs and storage. |
| OP-6, creation | A duplicate key returns `403 x:linkUsed` and exhausted process-wide link capacity returns `503 serverUnavailable`. Four open links for the same account retains the existing `429 limit/maxLinks` without `Retry-After`. Reuse the existing expiry and served-entry rules. Three wrong confirmations end the client flow; the server link expires in memory under its existing rules. |
| OP-7, changed list | Reuse SCR-205 for a failed changed-list precondition or the authoritative equivalent late refusal. An equal stored list passes without a new hash match, as SCR-071 requires. |
| OP-8 and OP-10, HTTP work | Put the four token calls on a narrow existing-checks adapter with the existing `others` places and body ceiling, as for password changes. Keep the SCR-101 route-specific limits, original proof/shape order and ordinary saturation answers. Hold approval's place, charge and account lock through detached writes and publication. Closing the request or exceeding its work deadline stops waiting for the response. |
| OP-9, edge authority | Check edge authority at the existing approval step only, after checking that the link can be approved. Consume the eligible T37e5 single-pin authority port when joined to the target. Existing restore, public and release holds stay in force. |
| OP-11, peer and lookup work | Before activating the two proof-only routes, approve and land a first-step admission bound shared with existing enrolment. Proposed test-install starting bound is the existing 16 global stranger slots and one active first-step lookup per normalized transport peer (IPv4, IPv4-mapped IPv6 or IPv6 /64, as in T37d). Acquire both before invoking the lookup and return existing `503 serverUnavailable` on admission exhaustion without a nonce or wrong-try accounting. Hold the slots until the underlying proof/lookup work stops, including on timeout or disconnect; queued work may not accumulate outside the bound. Check a good proof after the wrong-try counter fills whenever work capacity is available. This is a concurrency and per-operation work bound; if the CTO requires a separate rate bound, decide that before activation. Use the transport peer actually observed by the listener, without trusting forwarded headers. |

## Accepted OP-11 scope on the existing listener

Apply the accepted concurrency bound only to the three existing enrolment POSTs.
The existing process-wide stranger semaphore (16 at private-test startup) and one
slot per canonical transport peer are acquired without waiting, after applicable
header checks and before the first proof or lookup. Saturation uses the existing
`503 serverUnavailable` problem and produces no nonce or wrong-try contribution.
Use the same IPv4/IPv4-mapped/IPv6-/64 grouping as the existing wrong-try counter.
The peer table contains only admitted work and frees its entry when work completes.

Hold both permits in the task that awaits the actual first-step proof and lookup.
A deadline or disconnect can stop waiting for that task. Its permits remain held
until the underlying work returns, including a blocking SQLite lookup. Keep the
existing deadline response and close/nonce behavior. After step one completes,
release these permits before starting body admission or the later write stages.
An available slot still sends a valid proof through the ordinary proof gate even
after the peer's wrong-try counter is full. This is a concurrency rule.

The GET descriptor and instruction routes take no joining proof slot. The ordinary
login and refresh admission rules remain in place and continue to use the same
global semaphore. No link or recovery route is enabled by this decision.

## Retained contracts and holds

The trusted device comes from the checked token and proof and can approve only its
own link. The new device's proof permits only its in-memory handover and collection.
Approval opens account data through the existing proof-bound
`MessageStore::account(auth)` path and keeps the shared account lock over all
preflight checks and the three writes. Use existing internal `AddDevice`, the
account-store device/list transaction, and account-bound
`Joining::further_device`, in that order. The final transaction independently
rechecks the approving device and membership. A new link for the same device ID,
key and list can resume existing partial writes. Expiry or replacement between
commit and publication leaves the durable result and sends the existing
`x:linkUsed`. The card adds no finish, revoke, key-bundle, recovery or password route.

The CTO must approve the exact touched merged-test list at implementation release.
The card's ownership inventory limits that review. Preserve every existing
assertion about unserved unrelated paths, remaining body limits and account
scope. T37g and SCR-192 remain independently held, as do real-account and
production gates. A tested disposable link is evidence for the server flow.
