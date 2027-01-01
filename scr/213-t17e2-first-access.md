# SCR-213 — T17e2 first access on a live link

Status: **accepted by the CTO under the CEO's delegation after Astra review of `1dd82da0` for test-only T17e2b**. Passwords are eligibility-only. The live route-ownership and password changes remain proposed. Clarifies occasion 2 of SCR-004 part b K2 against the actual routes at `50fd5903`. No new route, wire field, storage authority, or change to the cryptographic contract. Key/set stays off live startup until full T17e2 acceptance.

## Proposed route rulings

| Route | First-access read and boundary |
|---|---|
| Session and JMAP API | Yes, with the original accepted caller after both proof steps and any applicable readmission after a wait. JMAP work must be admitted and its bounded envelope parsed. An individual method refusal does not turn an admitted request into an unauthenticated one. A confirmed Key/set candidate takes the existing K2 completion path. |
| Upload | Yes, after the full bounded body and accepted second proof. Today `Piece::End` consumes the accepted caller. Keep the transfer completion in the existing owning worker, with no read after partial data, failed proof, or closure before admission. Do not read on the upload's preliminary opening or first proof. |
| Download | Yes, with the original accepted caller, after own-account comparison, valid blob id and admission to the worker. An absent blob may still yield a bundle offer from this checked account. A malformed id or foreign path may not. Reading the bundle must not wait for stream drain or change an HTTP result. |
| Password start and finish | Propose yes when admitted with a live original access token under `Purpose::NewPassword`. They carry a checked caller unlike login and refresh. Preserve their existing refusals, response and detached completion. This slice tests eligibility only. Both routes currently consume the caller inside `Checks`. A separate reviewed grant must authorize ownership, completion and any affected fixtures before either route reads or offers a bundle. An authentication or admission refusal contributes no offer. Do not reconstruct a caller to cover these routes. |
| Logout, login, refresh, unauthenticated enrolment/link/recovery, unknown path or currently unserved WebSocket | No. Logout owns invalidation. Login and refresh return tokens and no checked access request. The current WebSocket path returns `UnknownPath` even with a valid token. Propose treating it as unavailable work until a separate card serves it. A future supported route must be classified before release. |

K2 says the first member request with a token, so the recommendation includes an ordinary access request made with a token from refresh, as distinct from the refresh operation. It also distinguishes the rejected request envelope from the outcome of a correctly admitted method or blob lookup. The password and unserved WebSocket boundaries need explicit approval before threading caller ownership through those paths.

## Test ownership and outcome

Use `FirstAccessReservations` in `crates/vault-core/src/http/tests/first_access.rs` with its module entry in `http/tests.rs`. The base has no live bundle owner. The test owner has one current fixture link generation and at most 250 account entries. It accepts the exact request generation already registered by T17e2a and allocates at most one reservation per account. Reservations keep metadata only. Read and clean up through that exact identity. Capacity exhaustion, cancellation, link replacement and a stale or invalidated completion must preserve the request's result and the newer generation's state.

Keep account opening in `methods.rs` or `upload_store.rs` via their existing account helpers under `http/tests/store.rs:69–95`. HTTP hooks and the new reservation owner get no authority to open accounts. Keep the existing INV-11 file and constructor assertions intact.

- No stored bundle: mark served for the current generation.
- Short bundle (fewer than 68 bytes): no offer. Mark served and emit one redacted diagnostic, as T17e2 deliverable 4 requires. Test that another eligible request on the same link does not reread and a new link can retry.
- Store failure, including a missing enrolment row: leave unserved and allow retry.
- Valid bundle: leave unserved through read, offer, authorization and partial write. Mark served only on confirmed `written` for the matching bytes on the current generation. Test a partial write followed by link loss, a matching confirmation and a stale confirmation. The fixture simulates completion without sending any frames.

The CTO also authorized additive test-only `Observer::discard_offered(generation)` and the read-only offer occupancy bit under the existing ticket-validity lock in `http/api/completion.rs`. Reservation does not consume or replace an existing offer. The fixture uses transition → observer → link mutex order for publication. Link changes release the link mutex before discarding an exact offer. No fixture lock is held over store I/O. No merged assertion, password-check signature or public interface edit is authorized. Require the route eligibility matrix, password eligibility only, no read before a transfer's second proof, no read on Welcome alone, capacity, and exact-generation cleanup witnesses before review.
