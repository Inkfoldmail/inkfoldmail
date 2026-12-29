# SCR-041: A TLSA lookup that fails

- Status: Draft
- Date: 2026-12-28
- Author: drafted for the CTO (Opus 5.6)
- Spec sections changed: B5.4, "TLS decision table": one added row and four rules under it
- Protected parts touched: the outbound TLS table (B0.9)
- Human review needed: none beyond the CTO, who accepts it after a Fable 5.2 check
- Sources: SCR-028, "Known gap"; the draft of task card T23 (branch `20-card-t23`), open points 4 and 6; RFC 7672
  sections 2.1.1, 2.1.2, 2.1.3, 2.2, 2.2.1 and 2.2.2; RFC 8461 sections 2 and 5. The RFC texts are not in the
  repository. "Line" after an RFC section is the line in the plain text of the RFC

## Summary

The table in B5.4 has no row for a TLSA lookup that fails. Such a lookup falls under "Otherwise", which is
opportunistic STARTTLS. Someone who can block or spoil a DNS answer can so remove DANE. This request adds the
row: no connection to that host, try the next one, else delay.

## Changes

### Change 1: B5.4, TLS decision table, one row
- **Now** (spec line 553): "| Otherwise | opportunistic STARTTLS |". No row names a failed lookup.
- **Proposed**, above "Otherwise":

> | TLSA lookup error for an MX host, with or without `enforce` mode | no connection to that host; try the next MX host; if none is left, delay the message |

- **Why**: RFC 7672 section 2.2, below.
- **Invariants and tests**: no invariant. One test for each kind of error, with and without `enforce`: no
  connection to that host is opened. One test with a second MX host, and one without.

### Change 2: B5.4, under the table
- **Now**: nothing on lookups.
- **Proposed**, after the sentence SCR-028 adds:

> - A lookup error is a lookup that ends without a definite answer: a bogus or indeterminate DNSSEC status, a
>   timeout, a malformed reply, SERVFAIL or another DNS error, also while following a CNAME. An insecure
>   answer is not an error. Neither is a secure or insecure answer that no such record exists. For those the
>   other rows decide.
> - `edge-out` looks up the addresses of an MX host first. If the answer to the first address query is
>   insecure, it does not look for TLSA records, and the host counts as having none.
> - An address lookup error also means no connection to that host. An MX lookup error delays the message.
> - A delayed message follows the retry schedule, with new lookups at each attempt. A lookup error alone never
>   causes an earlier bounce.

- **Why**: the row needs a meaning for "error". Without the second rule it would stop mail to working hosts.
- **Invariants and tests**: no invariant. Tests: an insecure answer, "no such record" and "no such name" are not
  errors; an insecure address answer leads to no TLSA query; an error on a CNAME step is an error.

## How long before a bounce

The spec already says it (line 542): "Retry schedule: 2, 5, 10, 15, 30 minutes, 1 hour, then every 2 hours. Delay
DSNs at 1 and 3 days. Expiry at 5 days, following RFC 5321 §4.5.4.1." So the sender gets a notice at 1 and at 3
days and a bounce at 5 days. This request adds no number.

## What the texts say

All *observed*, read in the text.

RFC 7672 section 2.2 gives four outcomes (lines 711 to 745):

1. A secure answer with a usable record: 'Any connection to the MTA MUST employ TLS encryption and MUST
   authenticate the SMTP server using the techniques discussed in the rest of this document.' Row 2.
2. A secure answer with only unusable records: 'Any connection to the MTA MUST be made via TLS, but
   authentication is not required.' SCR-028.
3. An insecure answer, or proof that there is no record: 'A connection to the MTA SHOULD be made using
   (pre-DANE) opportunistic TLS'. "Otherwise", or row 1 under `enforce`.
4. 'Any lookup error: Lookup errors, including "bogus" and "indeterminate" as explained in Section 2.1.1, MUST
   result in falling back to the next SMTP server or delayed delivery.' **No row today.**

What an error is:

- Section 2.1.2 (from line 612) lists the causes: '(due to "bogus" or "indeterminate" records, timeouts,
  malformed replies, SERVFAIL responses, etc.)'. The client 'MUST treat that server as unreachable and MUST NOT
  deliver the message via that server. If no servers are reachable, delivery is delayed.'
- Section 2.1.1 (from line 581): 'All lookup errors are treated the same way by this specification'.
- Section 2.1.3 (from line 655): 'If at any stage of CNAME expansion an error is detected, the lookup of the
  original requested records MUST be considered to have failed.'

What is not an error:

- Section 2.1.1 (from line 589): 'an "insecure" DNSSEC response is not an error'. The same section says of an
  answer that no record exists, secure or insecure: 'the response is not a DNS error condition.'

Why the addresses come first:

- Section 2.2.2 (from line 887): if the first answer is insecure, 'the SMTP client SHOULD NOT proceed to search
  for any associated TLSA records.' The reason is name servers of some large providers that do not answer TLSA
  queries properly. For them 'TLSA queries would lead to DNS lookup errors and would cause messages to be
  consistently delayed and ultimately returned to the sender.'

MTA-STS:

- RFC 8461 section 2 (from line 256): 'senders who implement MTA-STS validation MUST NOT allow MTA-STS Policy
  validation to override a failing DANE validation.' It does not name a failed lookup. That it covers one is
  *judgment*. It is not needed for the result: RFC 7672 section 2.1.2 already forbids delivery to that host.
- RFC 8461 section 5 (from line 660) says under `enforce` where mail must not go. It asks for no delivery that
  the new row stops. The next MX host must still pass the `enforce` row itself.

## Options

1. **The row and the four rules (recommended, *judgment*, high confidence).** It is what RFC 7672 asks for.
   What would change it: measured mail loss to large providers in spite of the address rule.
2. The same row, but any lookup error delays the whole message and no other MX host is tried. Simpler. Mail waits
   although a good host is there.
3. The row without `enforce` only; with `enforce`, connect with PKIX-valid TLS. More mail gets through. It breaks
   the "MUST NOT" of RFC 7672 section 2.1.2, and drops a DANE check the domain may have asked for.
4. Leave the table as it is. It breaks RFC 7672 and leaves the downgrade open.

## What it costs

- Someone who can block DNS answers can now delay mail, and after 5 days it bounces. Today they can remove DANE.
- A domain with broken DNSSEC gets no mail from this server until it is repaired, unless another MX host works.
- Not measured: how many hosts give lookup errors.

## What this does not change

The four rows of B5.4, the two rows of SCR-028, the retry schedule, the DSN times and the MTA-STS cache.
SCR-028's "Every row whose condition holds applies" stays true: under `enforce` the new row applies too, and with
no connection there is no certificate to check.

## Effects elsewhere

- Card T23: the draft says "A lookup that failed has no input value", and its open point 4 recommends a temporary
  failure. This request agrees and adds the next MX host. The card is not released before this is accepted.
- T23b makes the lookups and T24 the queue. Both need these rules.
- B5.13 leaves the DSN format open. The text of a notice for this case belongs there.

## Open questions

1. **A resolver that can tell the cases apart.** The row works only if `edge-out` can tell secure, proved absent,
   insecure and failed apart. This is open point 6 of T23, to be checked at G3. Until then the row can be tested
   but not used. Not checked here: whether `hickory-resolver` can do it.
2. **MX records that are themselves insecure.** RFC 7672 section 2.2.1 says the client "MAY elect to use DANE TLS"
   for such hosts. Row 2 of the table has no condition on the MX records, so by its letter DANE applies, and then
   the new row does too. Recommendation (*judgment*): keep that reading.
3. **How long a lookup may take before it is a timeout.** The spec gives no number. Recommendation (*judgment*):
   T23b sets it with its other limits.
