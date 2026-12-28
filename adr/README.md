# Architecture decision records

One file per decision that is hard to reverse. Section numbers (B5.1, INV-16, E-1 and so on) point into
`spec/SPEC.md`.

## Status

- **Proposed**: a recommended default. It is not a decision until the CEO accepts it. Records marked
  "B6.9" also need the human cryptographer's review before production use.
- **Accepted**: decided. Changing it needs a new record that supersedes it.
- **Superseded**: replaced by the record it names.
- **Deferred from V1**: the feature it designs is not in the first version. The text is kept for later.

## Index

`000-decisions.md` is reserved for the human decisions of spec B12 (design artefact 1). Records 001 to 013
resolve the open items of spec Appendix E, one each, with the same number. Record 014 was added by the
step-0 review. Records 015 to 020 write down the CEO's architecture decision of 2026-12-28
(`docs/company/directives/2026-12-28-architecture-decision.md`).

**Nothing here is accepted.** The CEO's decision selects the direction; it says in its own words that it
does not accept record text it has not seen. Every record stays Proposed until the CEO accepts it, and
all of them are to be reviewed together before the protocol freeze.

Where a record changes a part of the spec that is settled (B0.9) or an invariant (B1.2), the change
takes effect only through a spec change request in `scr/`.

| # | Decision | Recommended default, in one line | Status |
|---|---|---|---|
| [001](001-aik-pin-bootstrap.md) | AIK pin bootstrap, receipt and persistence | Anchor pins in the owner key, not the vault; the edge returns a signed, fresh receipt; each account's pin history is a signed chain; only the member's recovery key can reset a pin | Proposed, B6.9 |
| [002](002-keybundle-lifetime.md) | KeyBundle lifetime | 90 days, refreshed by clients every 30; the edge acknowledges each version; a stolen device means new keys | Proposed, B6.9 |
| [003](003-device-list-key-and-aik.md) | Device-list key and AIK | One key, with a distinct signature label per use; the vault may revoke a device but never add one | Proposed, B6.9 |
| [004](004-spam-feedback-path.md) | Spam feedback path | Deferred. V1: nothing a member reports reaches the edge | Deferred from V1 |
| [005](005-push-payload-sizes.md) | Push payload sizes | Deferred. V1: a push is a wake-up with no content | Deferred from V1 |
| [006](006-submission-key-retention.md) | Submission-key retention | Holds capped at 7 days; each key kept 21 days, then destroyed; the edge refuses replays and early sends | Proposed, B6.9 |
| [007](007-backup-manifest-signing-key.md) | Signing key for backup manifests | The install identity key, with its own signature label; the newest backup is recorded outside the backup | Proposed |
| [008](008-spool-size.md) | Spool size | 1 GiB per account, at least 8 GiB; `doctor` checks 14 days of cover | Proposed |
| [009](009-enrolment-before-certificate.md) | Enrolment before a certificate exists | A one-time client certificate derived from the invite; later devices come in through a trusted device or the member's recovery secret, never through an admin or a password | Proposed, B6.9 |
| [010](010-previews-and-edge-seal.md) | Previews and the edge seal | Deferred. V1 has no previews to sign | Deferred from V1 |
| [011](011-local-mail-through-edge.md) | Local mail through the edge | Confirm the edge path for v1 and state the cost; keep the client-sealed path possible | Proposed |
| [012](012-single-vps-invariants.md) | Invariants on a single VPS | Deferred (architect's reading). V1 runs the edge and the vault on two hosts | Deferred from V1 |
| [013](013-rerouting-by-compromised-vault.md) | Rerouting by a compromised vault | The edge accepts a route only with a grant signed by the owner key or the receiving account, and never forgets who held an address | Proposed, B6.9 |
| [014](014-owner-key.md) | The owner key: origin, custody and rotation | One key per owner, born on a device kept for that purpose; a signed roster; a paper recovery key with a 72-hour delay; no access to members' keys | Proposed, B6.9, G5 |
| [015](015-edge-keys-at-rest.md) | Edge keys at rest | Sealed to a TPM under a signed boot policy; the edge restarts with nobody present; no fallback | Proposed, B6.9, G5 |
| [016](016-receiving-while-the-vault-is-away.md) | Receiving while the vault is away | A daily, receive-only routing snapshot valid 16 days; the promise is stated per account as a reception horizon | Proposed |
| [017](017-login-is-separate-from-decryption.md) | Login is separate from decryption | Keys live on trusted devices and under the member's recovery secret only; no password wrap, no organisation recovery | Proposed, B6.9 |
| [018](018-permission-to-send.md) | Permission to send, and what the edge checks | Every submission is signed by the sending device; the edge checks seven things before the domain signature; limits live on the edge | Proposed, B6.9 |
| [019](019-delivery-staging-commit-retention.md) | Delivery: staging, one commit, retention | Encrypted staging as bytes arrive; one durable commit per message; accepted mail is never deleted by age | Proposed, B6.9 |
| [020](020-v1-scope.md) | V1 scope and the pilot | What is deferred, what V1 does instead, and the conditions of the pilot | Proposed |

## Template

```markdown
# ADR-NNN: Title

- Status: Proposed | Accepted | Superseded by ADR-NNN
- Resolves: the spec item or finding
- Date: YYYY-MM-DD

## Context
## Decision
## Alternatives
## Consequences
## Revisit trigger
```
