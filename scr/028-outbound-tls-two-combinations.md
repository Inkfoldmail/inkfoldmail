# SCR-028: Two combinations the outbound TLS table does not settle

- Status: accepted by the CEO on 2026-12-28, option 1 ("yes accept SCR-027 and SCR-028"). Not built: no card that needs it is released. `spec/SPEC.md` is not edited here: the rows and the sentence below are the text B5.4 gains
- Date: 2026-12-28
- Author: CTO (Fable 5.2)
- Spec sections changed: B5.4, "TLS decision table", two added rows and one sentence
- Protected parts touched: the outbound TLS table (B0.9)
- Human review needed: CEO only
- Sources: the draft of task card T23, open point 2; RFC 7672 section 2.2; RFC 8461 section 2

## Summary

The table in B5.4 has four rows. It does not say whether the first row that matches wins or all matching
rows apply, and two combinations of its conditions have no clear answer. This request settles both.

## The two combinations

1. **The policy is `enforce` and the TLSA records are usable.** Rows 1 and 2 both match.
2. **The TLSA records are DNSSEC-valid and all unusable, and there is no `enforce` policy.** Row 2 says
   "DNSSEC-valid TLSA records" and not "usable". By that letter the behaviour is DANE, which cannot
   succeed. By "Otherwise" it is opportunistic STARTTLS.

## Proposed text for B5.4

Two rows added to the table:

> | `enforce` mode plus usable TLSA records | DANE and PKIX-valid TLS, both required |
> | DNSSEC-valid TLSA records, all unusable, no `enforce` mode | TLS required, certificate not checked |

One sentence under it:

> Every row whose condition holds applies. Row 2 means at least one usable TLSA record, in the sense of
> RFC 6698 section 4.1.

## What the texts say

- RFC 7672, section 2.2 (*observed*, read in the text): 'A "secure" non-empty TLSA RRset where all the
  records are unusable: Any connection to the MTA MUST be made via TLS, but authentication is not
  required.' This is row 2 of the proposal.
- RFC 8461, section 2 (*observed*, read in the text): "senders who implement MTA-STS validation MUST NOT
  allow MTA-STS Policy validation to override a failing DANE validation." So a DANE failure stops
  delivery under `enforce` too. That both checks must pass, and not DANE alone, is *judgment*: no
  protection the domain asked for is dropped.

## Known gap (found by the Fable 5.2 review of pull request 20)

RFC 7672 section 2.2 has a fourth outcome: a TLSA lookup error "MUST result in falling back to the next
SMTP server or delayed delivery". The table has no row for it, so a failed or bogus lookup falls under
"Otherwise: opportunistic STARTTLS", which is the downgrade DANE exists to stop. SCR-041 adds the row.
Card T23 is not released before SCR-041 is accepted. "At least one" was added to the sentence above on
2026-12-28 (CTO, under the CEO's delegation); the second new row already implied it.

## What it costs

A domain with `enforce` and usable TLSA records, where one of the two is broken, gets no mail from this
server until it is repaired. Not measured: how many domains publish both.

## Options

1. Accept both rows and the sentence (recommended, *judgment*, high confidence for the second row, medium
   for the first). What would change it: evidence that large providers publish both and keep one broken.
2. For combination 1, DANE alone. It follows RFC 8461's sentence to the letter and drops the PKIX check
   the policy asks for.
3. For combination 2, opportunistic STARTTLS. It goes against RFC 7672.
