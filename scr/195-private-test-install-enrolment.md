# SCR-195: Device enrolment on a connected private test install

- Status: **Accepted by the CTO under the CEO's delegation, 2027-01-01, after independent Astra review. T37e5 released.**
- Date: 2027-01-01
- Author: Engineering, Codex, for CTO review
- Sections affected: B3.2, B5.3, B5.7 and B5.10 through SCR-055, SCR-070 and SCR-071.
- Protected parts: rollout of the authority check in the CEO's outage directive and the internal EVP link lifecycle. Wire contracts and INV-1 through INV-16 stay in force.
- Review: The CEO delegated K-O2 to Astra, who ruled on its scope as CTO. The CTO recorded the independent Astra review and accepted this SCR. The existing B6.9 review remains owed before real mail.
- Sources: the [architecture directive](../docs/company/directives/2026-12-28-architecture-decision.md), [SCR-004 part b](004-sealing-spool-and-evp.md), [SCR-055](055-link-start-and-life.md), [SCR-070](070-invites-and-enrolment.md), [SCR-071](071-device-link-and-recovery.md), [SCR-074](074-start-order-and-test-keys.md), [SCR-078](078-restore-and-rollback.md), [SCR-083](083-link-pins-and-certificate-dates.md), and [SCR-101](101-enrolment-wire-forms.md). Source base: train 26, `79672e39`.

## Summary

SCR-004 K-O2 asks whether an established edge link may satisfy the existing authority check for a disposable test install. This proposal defines the single-edge case so the running private vault can exercise enrolment, device link and recovery through their existing checks. A live connection gives the vault evidence of transport liveness. The edge's current route and revocation state still requires the production authority mechanism.

## Decision record

- **CEO delegation, 2027-01-01.** Rushabh delegated the K-O2 decision to Astra in chat.
- **CTO ruling, 2027-01-01.** Astra answered yes for disposable private test installs with exactly one verified edge pin. The exception applies only while the selected EVP connection is fully authenticated and live after its compatible `Welcome`, with generation-safe teardown and existing restore holds taking precedence. Production authority, release behavior and real-account gates keep their existing requirements. This ruling settles K-O2. The CTO accepted this SCR after independent Astra review and released T37e5. See the [decisions log](../docs/company/decisions.md).

## Changes

### 1. Eligibility and call scope

SCR-070 decision 7 says, “Nothing can answer yes before the snapshot of ADR-016 is built, so the real vault answers `x:edgeUnreachable` until then, and tests use a fake.” On acceptance of this SCR, add this single exception to the edge condition there, and apply the same exception wherever SCR-071 asks for the edge's authority.

> A disposable `test-install` in private `tailnet` mode, with exactly one edge pin in its verified configuration, may use the established link for that pin at an existing authority check. This applies to every otherwise eligible invitation, device link and recovery. Each call still takes its own proof, body, state, account lock, limits, device checks and writes in its original order. The exception covers the three enrolment calls, `/link/approve` and `/recovery/device` where they check edge authority. It creates no route and grants no access to a caller by itself.

Keep using `NoEdge` for every installation outside this exception, including configurations with two edge pins until there is a separate policy. Existing release guards and the public-mode hold apply before the exception can be evaluated. The first implementation can join the three already served T37e/T37e2 routes at T20d3 startup. T37f and T37g retain ownership of the link and recovery routes and consume this condition at the checks in their own cards. `Invite/set` and its admin join are outside this change.

### 2. Start, replacement and ending

1. Vault startup owns one in-memory state, initially down. The private client listener reads it through the existing `enrol::Edge` port. The fact that the EVP socket is bound or that vault health is `serving` gives no authority for this check.
2. Set the state live only when the peer passes the configured pin and mutual TLS authentication, the existing EVP reader accepts a compatible `Hello` for that connection, SCR-055's connection ordering selects it, and the matching `Welcome` is written and flushed. In `inkfold-ingest/src/links.rs`, the existing `Own::start` point is after these checks. A Directory, Ping/Pong, an audit head, a TCP connection or a wrong-version `Welcome` supplies no substitute proof.
3. An accepted replacement clears the old connection before the replacement writes its `Welcome`. A fresh operation that reaches the edge check during the replacement gap is refused until the replacement reaches the live state. A rejected or older attempt cannot end a working connection. Cancellation or delayed cleanup for an older connection cannot clear its successor. Tie each live value and clearing action to one connection generation.
4. Clear status as soon as the running link reaches a terminal result under SCR-055, including EOF, protocol refusal or a second `Hello`, existing silence/stall deadlines, cancellation and replacement. The small authorized internal hook in `inkfold-ingest/src/{link,links}.rs` clears the status before the protocol reply drain or TLS shutdown wait. Cancellation also clears it if normal return is skipped. Drain and commit existing EVP records under their current rules. The hook adds no EVP frame, timer, version, socket or authority exchanged between daemons.
5. An existing authority check that observes down returns the existing `503 x:edgeUnreachable` after any earlier refusals or completion checks for that call. A call admitted while live uses the existing account lock and completion rules, including the treatment of partial or committed operations. Disconnect does not roll back its writes or cancel protected completion. A subsequent mutation must pass its own check wherever the accepted call order requires one. In particular, an already committed identical `/enrol/account` retry stays ahead of the edge check, a changed body for the used invite stays refused, and a fresh activation after disconnect waits for the live link.

### 3. Restore state takes precedence

Apply existing startup and client holds before any live-link condition. `restoring` keeps the vault from starting. Existing rules for `closing` and malformed marks still apply. `restored` or `routes-unconfirmed` keeps the client listener closed even if the edge establishes a link. Use `NoEdge` while any relevant hold applies. A link cannot clear a mark or authorize recovery or route confirmation on a restored vault. This applies to the existing stopped-process restore and startup checks. It adds no way to release those holds in a running process. A fresh eligible start after the existing restore procedure again begins down and needs its own authenticated link.

## Ownership and evidence required

The runtime join owns the narrow startup, client and edge join code in `vault-core`, the local termination hook in `inkfold-ingest` and focused tests for those files. The witness may extend `inkfold-testkit/tests/install.rs`, its existing install helper and the existing throwaway Linux CI step only as needed to run real `vault-auth` with `vault-core` and a configured EVP peer. Keep fixture setup limited to disposable databases, generated keys and the existing test-install inputs. Use the existing T31a1 process identities and `auth-core` Unix socket, provide generated `ServerSetup` through the existing stdin input and run the witness in an isolated machine. A dependency addition requires its own authorization. No test-only bypass of the authority, proof or sandbox checks may stand in for this witness.

| Case | Expected evidence |
|---|---|
| Empty invited first-owner fixture on private TLS, before the edge link comes up | A well-formed proof and request reaches the existing 503 with no writes. Binding, TCP, wrong pin and incompatible version cannot admit it. |
| Compatible peer and real auth service | Genuine OPAQUE registration over existing private TLS and proof routes gives 200, followed by 204 for account and activation. The invite is consumed once, with one login record, one first device and an active account. Login is refused before activation and succeeds after it. |
| EOF, silent peer, protocol refusal with a reply still in flight, cancellation, same-pin replacement | Each terminal event removes live status ahead of the reply drain or shutdown wait. An accepted replacement gives a down interval until its own welcome, and delayed cleanup cannot affect the replacement. Invalid competing handshakes preserve a valid current link. |
| Disconnect between registration/account/activation and retry after a committed write | Fresh calls with an edge check are refused while down. A refused call changes no relevant persistent state. Committed retries and earlier protocol errors retain their original precedence. |
| Future T37f/T37g route wiring | Verify the same liveness condition at their existing authority checks with genuine authorized callers, and preserve their existing refusal order and repeat rules. |
| Restore, public mode, two configured pins and release build | An otherwise valid link cannot raise enrolment authority outside the private single-pin eligibility rule or release a restore hold. The existing release guard still passes. |

Existing loopback fake-edge and fake-auth tests remain regression evidence for their own behavior. They do not substitute for running the daemons in the first-owner witness. T44e1 is needed for evidence that starts at the operator's `init` command. T51n is needed for evidence using the member's enrolment client. Neither is required to prove the server path with a generated founding fixture.

## A1. Disposable witness dependencies and fixture reads

Accepted by the CTO on 2027-01-01 after independent Astra review. The witness may add one development-only workspace dependency from `inkfold-testkit` to `inkfold-signed` to use the canonical `ENROLMENT_BINDING` label and its existing signing helpers. Record the same edge in the layer rules and lockfile. This adds no package, feature, production edge or reverse dependency.

After both vault daemons stop, the witness may use existing typed fixture reads against the generated databases under the original DATA then LOGINS locks. This is a read of a disposable test install by its fixture. The amendment adds no production access or account grants.

## A2. Exact Linux client startup test count

The CTO and independent Astra approved the one-line change to the exact count in the existing vault-core sandbox CI step. Running the `start::tests::with_keys::clients::` selection now requires 16 passed, 0 failed and 0 ignored. The additional test is `a_live_link_does_not_admit_enrolment_with_two_configured_pins`. The selection and the other exact counts are unchanged.

## Production prerequisite and present status

A production authority decision still needs an accepted snapshot acknowledgement and freshness contract with defined behavior for revocation, restoration and reconciliation. ADR-016 remains proposed, and SCR-087's proposed audit head covers different evidence. The edge's half of enrolment, recovery release conditions and all real-account and real-mail gates remain in force. This proposal authorizes no real account, release behavior or live operation.

Evidence at drafting: tracked code and rules reviewed at `79672e39`. Independent Astra review completed. Implementation and runtime evidence are pending.
