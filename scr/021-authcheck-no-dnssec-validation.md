# SCR-021: sender authentication does no DNSSEC validation of its own

- Status: accepted by the CEO on 2026-12-28 ("yes accept SCR-021 and SCR-014"). `spec/SPEC.md` is not edited: this file carries the change to Appendix B
- Date: 2026-12-28
- Author: CTO (Fable 5.2)
- Spec sections changed: Appendix B
- Protected parts touched: none
- Human review needed: CEO only
- Sources: task card T10, "The DNS seam"; `spec/review/checks/mail-auth/report.md`

## Summary

Appendix B picks "hickory, DNSSEC-validating" for DNS and does not say which crates that binds. Task
card T10 builds `inkfold-authcheck` with a resolver that validates nothing itself: it asks the edge's
local resolver (B3.1 gives `edge-smtpd` "local DNS"), and that resolver may validate. No rule of
SPF, DKIM, ARC or DMARC needs a validated answer. This request asks for the row to say so.

## Changes

### Change 1: Appendix B, the DNS row
- **Now**: "| DNS | hickory, DNSSEC-validating |"
- **Proposed**: "| DNS | hickory. DNSSEC-validating where a rule needs a validated answer (DANE, in
  `inkfold-mta`); `inkfold-authcheck` asks the local resolver and validates nothing itself |"
- **Why**: validating in the crate would need trust anchors and a second resolver path beside the DNS
  seam, for no rule that uses the result. What is lost: this crate catches no forged DNS answer. If the
  local resolver does not validate either, nothing validates the answers that sender authentication
  uses. B3.1 does not say that the local resolver is on the edge host; if it is not, the path to it is
  unprotected too.
- **Invariants and tests**: none.

## Working reading

T10 is built as the card says. This changes no protocol, cryptography or schema, and it does not touch
DANE, which stays with the outbound card (T23, `inkfold-mta`) and needs validated answers there. Whether
this needs the CEO's yes before the T10 pull request merges: the CTO holds that merge until the CEO has
answered.
