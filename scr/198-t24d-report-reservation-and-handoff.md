# SCR-198 — Reserve and hand off outgoing delivery reports

- Status: §1 accepted by the CTO under the CEO's delegation, 2027-01-01, after independent Astra review. T24d2 is released for fixtures only. §2 remains proposed and grants no transport authority. §3 was accepted by the CTO under the CEO's delegation after full read and independent Astra review. T24d3 is released for the queue caller only. §4 accepted by the CTO for T24d4 disposable fixtures only after review, on the T24d3 base `b652a213`.
- Date: 2027-01-01
- Spec sections affected: B2.4 and B3.1 for the proposed callers, B5.4 and SCR-005 E6 for the report handoff.
- Protected parts touched: the caller and socket authorization in SCR-051, SCR-057, SCR-059 and SCR-089. No frame number, frame body, record format, key material, signature construction or journal format changes.
- Invariants changed: none proposed. Keys stay in `edge-keyd`. Reports remain in memory until sealed. No new vault account-store capability.
- Sources: [SCR-005 §5 and E6](005-outbound.md), [SCR-051 §§6–11](051-ipc-frame-bytes.md), [SCR-057 decisions 2 and 5](057-dkim-request.md), [SCR-059](059-edge-sockets.md), [SCR-089](089-edge-seal-bytes.md), [SCR-194](194-t24d-report-format.md), [T23c](../plan/status/T23c.md), [T23d](../plan/status/T23d.md), [T24d](../plan/tasks/T24.md#t24d-bounces-notices-mail-inside-the-install).

## 1. Reservation and durable outcome

T24f2b's actual report caller is the owner of the accepted outgoing submission's journal and queue. `Reserve(report)` generates one delivery id of the existing type and syncs `Fact::Reserved { id, report }` through `Store::append`. Apply the fact returned by the store. Only the resulting `QueueStep::Report` may request report materialization and one handoff. The adapter takes the same id, account, and an already resolved sender mailbox/key binding from the authorized original submission. Header and recipient envelope use the resolved original return mailbox as SCR-194 requires. Use the existing SCR-004 part-a null sender and no sender host. The one spool record addresses the account that submitted the outgoing mail. Its recipient is independent of the addresses reproduced in the body. A lookup miss, nonmatching account, unavailable keys, empty obsolete delay or rendering refusal hands off nothing. No later directory mapping may redirect a replay to a different account. The caller uses the existing signed inputs and authorized account-to-return-mailbox binding for every attempt.

Only `Stored` from the authenticated spool connection for that attempt, read after its `Commit`, permits the caller to append and sync `Fact::Stored(id)`. Apply the fact returned by the store before querying the next queue step or publishing a terminal outcome. A failed append is reconciled through `Store::open` and its returned journal facts per T23d, because an append error can follow a durable write. A restored `Stored` fact suppresses rendering and another handoff. Before the cutoff, an outstanding bounce prevents the queue from becoming `Undelivered` until its `Stored` fact is committed. This is a rule for outstanding bounces only. Delays do not gate terminal state, and the existing cutoff can still produce `Lost`. Preserve T23d `JournalFull` handling: no report fact was written; the caller applies the existing end policy rather than treating the error as an uncertain append. Replays of a pending reservation reuse its id and account. A fresh report Message-ID per rendering attempt does not change the spool id. A bounce keeps its reserved recipient positions, while an obsolete delay with no remaining recipients remains a no-op under SCR-194. This grant covers both RFC reports and the plain-text uncertainty notice defined there.

| Handoff result | Caller decision |
|---|---|
| Authenticated `Stored` after `Commit` | Append and sync `Stored` for that same id before advancing. |
| `Refused(1)` or a retryable pre-commit close | Keep the reservation. Retry according to the existing queue wait policy. |
| `Refused(2)` / `NameInUse` | Keep the reservation. The name may belong to a pending writer or a ready record. This is not a durability receipt. Wait and retry the same id only. |
| `Refused(3)`, lost reply after `Commit`, or ambiguous drop | Keep the reservation. Wait and retry the same id and account; the first copy may already be durable. |
| `Refused(4)`, mismatched identity, or a caller invariant error | No `Stored` and no final result. Surface the existing redacted failure and leave the reservation intact for the existing wait or end policy. |

Run at most one in-flight handoff per reservation. The process scheduler owns retry waits and must prevent a tight loop. No second id is chosen after interruption. When the first committed record is still ready, `NameInUse` can delay settlement until the inbound spool drains normally. After it drains, a same-id handoff can succeed and the vault deduplicates by delivery id inside that same account transaction. This requires the existing single spool owner and functioning inbound delivery path. Do not introduce a spool tombstone, name lookup, speculative positive acknowledgment or new journal end. The existing queue cutoff may still produce `Lost` if no durable proof can be obtained before the key ends. This is the same conservative result as today when the queue cannot finish, not a new cause. The currently observed outbound store and inbound spool have different durability boundaries and neither is a transaction coordinator for the other.

## 2. B1(a), proposed transport authority for disposable installs

Use the existing seal and incoming record paths for one report and one account. This extends authority. The current `SignSeal` request carries the epoch and a digest, so the receiving daemon cannot verify the reservation, report content, source role's honest intent, or recipient from that request. The `edge-out` UID would be another trusted seal caller in the current install and epoch, not a daemon-enforced DSN-only signer. The report-only scope is enforced by the honest caller and by limiting the receiver to one record per handoff. Independent review and an explicit CTO ruling on that authority and shared rate budget are required before implementing the transport. Disposable test enablement cannot establish approval for real mail.

Apply the following deltas if B1(a) is accepted:

- **SCR-051 Parts 1–2, SCR-057 decisions 2 and 5, SCR-089 authorization.** On `/run/inkfoldmail/keyd-out/socket` the kernel-authenticated `edge-out` UID may send existing `SignSeal` (`0x12`) as well as its existing `SignDkim`. Reply with existing `SealSignature` (`0x92`) or `Refused`; update only that caller's answer reader. The former code-1-and-close rule for `edge-out` remains for `SignTls` and other ungranted calls, and for `SignSeal` outside the test-only release. No request or reply bytes are added. Keep the current `SignSeal` audit, epoch and key checks, request order, deadlines and one aggregate `SignSeal` rate budget. The aggregate budget means reports can consume opportunities also used for inbound seals; accept that limited fixture consequence explicitly rather than multiplying the existing allowance. Continue to use pre-first-byte peer authentication in both directions.
- **SCR-051 Part 3 §§10–11 and SCR-059 S1–S6.** Add the dedicated proposed `/run/inkfoldmail/spool-report/socket` for sealed report intake. `edge-spool` owns the directory and socket, the caller group is `edge-out` and the directory follows SCR-059's 0710 and lock rules. The server checks the distinct `edge-out` UID and the client checks the `edge-spool` UID before the first byte. The existing `spool-smtpd` remains restricted to its existing role. The existing `spool-out` remains the separate outgoing submission relay. Reuse the established `Record`, `Piece`, `EdgeSig`, `Commit`, `Stored` and `Refused` grammar only. The report listener accepts exactly one record before `Commit`. At a second otherwise in-order `Record`, undo and use existing `Refused(4)` for this listener's record-count limit. Existing ordering errors and stopped-store precedence retain their meanings. There is no plaintext on the socket and no direct access by `edge-out` to the inbound spool directory.
- **Deployment and owning code paths.** Add no unit, real host setup, runtime socket registration or key permission with the reservation card. A later transport card owns socket/sandbox/layer registration, existing record-construction reuse and the exact startup gate. The signed return-mailbox and account inputs depend on T24e. The existing `edge-smtpd::record::deliver` consumes inbound `Received` and `Staged`, and is not the report entry point. Reuse the existing approved record-building pieces and one spool handoff implementation when that card can name the smallest shared boundary. No second cryptographic implementation or duplicate frame writer. T24f2b owns the process join and E6 through the installed path.

**Alternative.** Keep seal and intake authority solely in `edge-smtpd`, with a dedicated report request carrying bounded readable content, recipient binding and reservation identity. That requires a new caller authorization and message path into `edge-smtpd`, and a decision on what the receiving service can verify. It avoids the extra digest-only seal caller but widens plaintext access and needs a separate contract. Recommend B1(a) only if the CTO accepts its exact trust expansion for disposable testing. This draft does not authorize either live path.

**Verification before transport release.** Exercise old and new role refusals, disabled mode, two-way peer checks before request bytes, one-record enforcement, shared seal rate accounting, retained ordering and existing inbound behavior. Verify `Stored` follows the real durable commit, spoofed/early responses cannot settle a journal, and a replay on the same id yields one vault delivery. For E6 use disposable fixtures and faults before reserve sync, before commit, after durable commit with no reply, and after `Stored` before journal sync. Restore tests and source changes to existing witnesses need the applicable named SCR and mandatory review before implementation.

## 3. Accepted T24d3: bind report steps to the outgoing store

T24d2 proves the journal transitions through injected append and handoff functions. T24d3 takes the journal half of
T24f2b's report caller. It supplies one production-compiled, internal entry point that holds the current
submission's `Queue` exclusively for one step and uses its actual `Store` and submission `Id`. This authorizes
the call to the existing `Store::append` only for the two report facts from §1. Use the existing dispatch and
persistence logic. The report caller remains disconnected from process startup until a separately approved join.

**Decision Q1.** Require a fallible reservation-ID input from the owning caller. Ask for it only while handling
`QueueStep::Reserve`. If it is unavailable, return without an append or handoff and let the owner take the existing
wait or stop path. The later process grant owns the approved source. The report module adds no dependency, direct
entropy call, fallback identifier, or second representation.

**Decision Q2.** The reservation and receipt use the same outgoing-store identity. A synced reserve is applied
from the line returned by the store before any materialization or adapter call. A handoff accepts the reserved
delivery ID and the report selected by the current queue. Only the adapter's same-attempt durable receipt can
authorize a synced `Stored` for that ID. Retry, name in use, ambiguity and refusal leave the reservation pending.
For a stale empty delay, re-evaluate with the current queue or report the SCR-194 invariant failure if there was
no state change. The durable queue path does not resolve identities from unverified or newer Directory data.

**Decision Q3.** Keep `JournalFull`, uncertain append and invariant errors distinct. After an uncertain append the
owner must discard the in-memory queue and reconcile through `Store::open` before another dispatch. Restore the
existing open-dot recovery and restart wait before any report step. A known full journal goes to the existing T23d
end policy. The report caller advances one step and returns control. It does not own scheduling, a retry timer,
queue publication, or other queue steps. The process join must keep one in-flight handoff per reservation and honor
the existing wait, MTA-STS bounce recheck and cutoff. Direct tests use real temporary outgoing stores and synthetic
adapter outcomes.

**Decision B1 remains separate.** §2 still needs explicit protected review of its proposed caller authority, shared
rate budget, intake listener and startup limits. No transport or authorization delta is requested by §3. T24e must
provide the original authorized sender/account binding before activation. The final T24f2b join must document the
approved adapter, identity provenance and E6 witness. Disposable fixtures grant no real-mail approval.

## 4. Accepted T24d4: keep the existing seal and intake roles

At `b652a213`, there is no authorized running path from the outgoing report queue to inbound sealed intake.
`edge-out` has the queue/journal entry point, and its existing spool connection is for relaying outbound
submissions. The sealed intake and seal client belong to `edge-smtpd`. Keep those roles for disposable fixture
work. The role sources are `edge-keyd/src/callers.rs`, `edge-spool/src/main.rs` and
`edge-spool/src/receive.rs`; the sending connections are in `edge-smtpd/src/seal.rs` and
`edge-smtpd/src/handover.rs`. The existing `edge-out` signing and submission-relay permissions remain in force.
A running report service
cannot use the fixture to cross this boundary.

| Composition | Reading at the reviewed base |
|---|---|
| Current roles, disposable fixture | Exercise construction of one sealed report by the existing SMTP-side seal and handover code with synthetic in-memory content, an approved fixture key binding and the queue's reserved delivery ID. This tests composition without giving another process a new ability. |
| Keep SMTP-side owner for a future installed path | The existing SMTP-to-keyd and SMTP-to-spool legs fit. The missing leg is an independently reviewed way for the SMTP owner to verify the sender/account and durable reservation binding before accepting a report. Its contract, authority and activation remain open. |
| Direct outgoing adapter from §2 | Depends on changing who can request seals and who can reach sealed intake. No current-role card can build this path. Keep §2 proposed and outside T24d4. |
| Reuse the existing outbound relay or call sealed intake directly | The relay has a different protocol and purpose. A direct call under the outgoing role has no current intake authorization. |

**Released implementation ownership.** Only `crates/edge-smtpd/src/record.rs` and
`crates/edge-smtpd/src/record/tests.rs` plus the task, SCR and status records. Reuse the smallest private
record-building seam beneath `record::deliver`, which today takes inbound `Received` and `Staged`. Preserve
inbound ID generation and receipt handling. The fixture-specific entry point can be compiled only for tests.
Provide the previously reserved ID and one synthetic account binding through that entry. Do not build a
second ciphertext writer or take the path through inbound SMTP envelope/authentication fabrication. Reuse
`seal.rs` and `handover.rs` as they stand. If the private extraction requires any other source or a changed
merged assertion, return for a named grant before editing it.

**Shared limits.** Reuse the existing seal operation window and connection/read limits, spool frame and answer
deadlines, and existing inbound capacity. There is no added window, bypass, or separate capacity pool. The fixture
submits one record for one account, keeps its bounded ASCII body in memory until sealing, and does not run parallel
attempts for its reservation. Any installed version sharing the limits must establish an explicit latency and
capacity budget before release. The existing handover result groups name collision and bad record under
`NotStored`. They can both remain unsettled in the fixture. The later adapter must preserve SCR-198 §1's
different retry and redacted refusal semantics before activation. The existing code only recognizes
`Stored` after a complete `Commit`, a condition this card preserves.

**Acceptance and outstanding evidence.** Use the existing disposable record and handover fixtures with synthetic
accounts. Use the existing SCR-194 definitive-failure golden report. Reopen the sealed body byte for byte and check one
account, its exact reserved ID, a null reverse path, no peer or authentication metadata, and one attempted handover.
A missing binding sends nothing. A connection that closes after Commit without a receipt yields no confirmation.
Keep the ordinary inbound tests and verify address/ID separation. Existing role checks, startup, workflows, test
install provisioning, and the spool receiver stay untouched. The current record harness uses local stand-ins.
Its receipt exercises the adapter contract. Installed peer identity, durable restart and vault deduplication still
require the separate E6 witness. The later installed card
must also retain both peer checks and document successful operation within shared limits. No real credentials or
mail belong to the card.
