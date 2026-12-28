# SCR-021: sender authentication does no DNSSEC validation of its own

- Status: Draft
- Date: 2026-12-28
- Author: CTO (Fable 5.2)
- Spec sections changed: Appendix B
- Protected parts touched: none
- Human review needed: CEO only
- Sources: task card T10, "The DNS seam"; `spec/review/checks/mail-auth/report.md`

## Summary

Appendix B picks "hickory, DNSSEC-validating" for DNS and does not say which crates that binds. Task
card T10 builds `inkfold-authcheck` with a resolver that validates nothing itself: it asks the edge's
local resolver, the only one `edge-smtpd` may reach (B3.1), and that resolver may validate. No rule of
SPF, DKIM, ARC or DMARC needs a validated answer. This request asks for the row to say so.

## Changes

### Change 1: Appendix B, the DNS row
- **Now**: "| DNS | hickory, DNSSEC-validating |"
- **Proposed**: "| DNS | hickory. DNSSEC-validating where a rule needs a validated answer (DANE, in
  `inkfold-mta`); `inkfold-authcheck` asks the local resolver and validates nothing itself |"
- **Why**: validating in the crate would need trust anchors and a second resolver path beside the DNS
  seam, for no rule that uses the result. What is lost: a forged DNS answer on the path between the edge
  and its local resolver is not caught by this crate. That path is the edge host itself.
- **Invariants and tests**: none.

## Working reading

T10 is built as the card says. This changes no protocol, cryptography or schema, and it does not touch
DANE, which stays with the outbound card (T13) and needs validated answers there.
