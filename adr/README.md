# Architecture decision records

One file per decision that is hard to reverse. Section numbers (B5.1, INV-16, E-1 and so on) point into
`spec/SPEC.md`.

## Status

- **Proposed**: a recommended default. It is not a decision until the CEO accepts it. Records marked
  "B6.9" also need the human cryptographer's review before production use.
- **Accepted**: decided. Changing it needs a new record that supersedes it.
- **Superseded**: replaced by the record it names.

## Index

`000-decisions.md` is reserved for the human decisions of spec B12 (design artefact 1). Records 001 to 013
resolve the open items of spec Appendix E, one each, with the same number. Record 014 was added by the
step-0 review, which found that the key the other records lean on had no defined origin.

All 13 were amended on 2026-12-28 after the independent review; each record's header names the findings
that changed it, and `spec/review/step-0-findings.md` has the full list.

| # | Decision | Recommended default, in one line | Status |
|---|---|---|---|
| [001](001-aik-pin-bootstrap.md) | AIK pin bootstrap, receipt and persistence | Anchor pins in the owner key, not the vault; the edge returns a signed, fresh receipt; each account's pin history is a signed chain | Proposed, B6.9 |
| [002](002-keybundle-lifetime.md) | KeyBundle lifetime | 90 days, refreshed by clients every 30; the edge acknowledges each version; a stolen device means new keys | Proposed, B6.9 |
| [003](003-device-list-key-and-aik.md) | Device-list key and AIK | One key, with a distinct signature label per use; the vault may revoke a device but never add one | Proposed, B6.9 |
| [004](004-spam-feedback-path.md) | Spam feedback path | Counts live only on the edge, under a key that never leaves it; feedback is signed; the vault keeps an opaque backup | Proposed, B6.9 |
| [005](005-push-payload-sizes.md) | Push payload sizes | Confirm 3,072 base64url characters; fix the preview layout and its byte limits | Proposed |
| [006](006-submission-key-retention.md) | Submission-key retention | Holds capped at 7 days; each key kept 21 days, then destroyed; the edge refuses replays and early sends | Proposed, B6.9 |
| [007](007-backup-manifest-signing-key.md) | Signing key for backup manifests | The install identity key, with its own signature label; the newest backup is recorded outside the backup | Proposed |
| [008](008-spool-size.md) | Spool size | 1 GiB per account, at least 8 GiB; `doctor` checks 14 days of cover | Proposed |
| [009](009-enrolment-before-certificate.md) | Enrolment before a certificate exists | A one-time client certificate derived from the invite, or from a device link for an existing account; no HTTP before mutual TLS | Proposed, B6.9 |
| [010](010-previews-and-edge-seal.md) | Previews and the edge seal | Sign each preview inside its ciphertext | Proposed, B6.9 |
| [011](011-local-mail-through-edge.md) | Local mail through the edge | Confirm the edge path for v1 and state the cost; keep the client-sealed path possible | Proposed |
| [012](012-single-vps-invariants.md) | Invariants on a single VPS | Define what each invariant means there, and what is lost | Proposed |
| [013](013-rerouting-by-compromised-vault.md) | Rerouting by a compromised vault | The edge accepts a route only with a grant signed by the owner key or the receiving account, and never forgets who held an address | Proposed, B6.9 |
| [014](014-owner-key.md) | The owner key: origin, custody and rotation | One key per owner, born on that owner's device; a signed roster; a paper recovery key with a 72-hour delay | Proposed, B6.9, G5 |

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
