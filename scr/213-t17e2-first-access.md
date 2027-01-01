# SCR-213 proposed — T17e2 first access on a live link

Status: **proposed for CTO review**. Clarifies occasion 2 of SCR-004 part b K2 against the actual routes at `50fd5903`. No new route, wire field, storage authority, or change to the cryptographic contract. Key/set stays off live startup until full T17e2 acceptance.

## Proposed route rulings

| Route | First-access read and boundary |
|---|---|
| Session and JMAP API | Yes, with the original accepted caller after both proof steps and any applicable readmission after a wait. JMAP work must be admitted and its bounded envelope parsed. An individual method refusal does not turn an admitted request into an unauthenticated one. A confirmed Key/set candidate takes the existing K2 completion path. |
| Upload | Yes, after the full bounded body and accepted second proof. Today `Piece::End` consumes the accepted caller. Keep the transfer completion in the existing owning worker, with no read after partial data, failed proof, or closure before admission. Do not read on the upload's preliminary opening or first proof. |
| Download | Yes, with the original accepted caller, after own-account comparison, valid blob id and admission to the worker. An absent blob may still yield a bundle offer from this checked account. A malformed id or foreign path may not. Reading the bundle must not wait for stream drain or change an HTTP result. |
| Password start and finish | Propose yes when admitted with a live original access token under `Purpose::NewPassword`. They carry a checked caller unlike login and refresh. Preserve their existing refusals, response and detached completion. Both currently consume the caller inside `Checks`; activation is held until a reviewed ownership seam preserves it and applies the same current-access and invalidation rules. An authentication or admission refusal contributes no offer. Do not reconstruct a caller to cover these routes. |
| Logout, login, refresh, unauthenticated enrolment/link/recovery, unknown path or currently unserved WebSocket | No. Logout owns invalidation. Login and refresh return tokens and no checked access request. The current WebSocket path returns `UnknownPath` even with a valid token. Propose treating it as unavailable work until a separate card serves it. A future supported route must be classified before release. |

K2 says the first member request with a token, so the recommendation includes an ordinary access request made with a token from refresh, as distinct from the refresh operation. It also distinguishes the rejected request envelope from the outcome of a correctly admitted method or blob lookup. The password and unserved WebSocket boundaries need explicit approval before threading caller ownership through those paths.

A successful no-bundle read may mark the account served for that link. A store failure, including a missing enrolment row, never does. Scope all read reservations and their cleanup to the existing link and request generations; late completion cannot alter another generation. The account comes from the checked caller and the read uses the existing own-account door. No new account enumeration, background read, cached authorization or link-trigger read.

No merged test or public interface edits are authorized by this proposal. Name and review any affected fixture or password-check signature in a narrower follow-up before implementation. Required new witnesses include each row above, no read before a transfer's second proof, no read on Welcome alone, and no state transition from a stale or invalidated read.
