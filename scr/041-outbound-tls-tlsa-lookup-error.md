# SCR-041: A TLSA lookup that fails

- Status: accepted by the CTO under the CEO's delegation on 2026-12-28, after two Fable 5.2 checks (the first text, then the corrected text) and the CTO's read of the whole text. The seven small fixes after the second check were read by the CTO only at acceptance, and independently in the review of pull request 28. Not used for real mail before gate G3 has chosen a resolver that validates DNSSEC itself. `spec/SPEC.md` is not edited here
- Date: 2026-12-28
- Author: drafted for the CTO (Opus 5.6); corrected after a Fable 5.2 check
- Spec sections changed: B5.4, "TLS decision table": one added row and the rules under it
- Protected parts touched: the outbound TLS decision table (B5.4), B0.9
- Human review needed: none beyond the CTO, who accepts it under the CEO's delegation (`CLAUDE.md`, the SCR rule) after a Fable 5.2 check
- Sources: SCR-028, "Known gap"; SCR-021; the draft of task card T23 at commit `4d9c75f`, deliverable 1 and open points
  4 and 6; RFC 7672 sections 2.1.1 to 2.1.3 and 2.2 to 2.2.3; RFC 8461 sections 2 and 5; RFC 6698 section 4.1; RFC
  5321 section 5.1. The RFC texts are not in the repository. "Line" after an RFC section is the line in the plain
  text of the RFC

## Summary

The table in B5.4 has no row for a TLSA lookup that fails. Such a lookup falls under "Otherwise", which is
opportunistic STARTTLS. Someone who can block or spoil a DNS answer can so remove DANE. This request adds the
row: no connection to that host, try the next one, else delay. It also says what counts as an error, and that an
MX host whose name is an alias is skipped.

## Changes

### Change 1: B5.4, TLS decision table, one row
- **Now** (spec line 553): "| Otherwise | opportunistic STARTTLS |". No row names a failed lookup.
- **Proposed**, above "Otherwise":

> | TLSA lookup error for an MX host, with or without `enforce` mode | no connection to that host; try the next MX host; if none is left, delay the message |

- **Why**: RFC 7672 section 2.2, below.
- **Invariants and tests**: no invariant. Tests 1 to 4 below.

### Change 2: B5.4, under the table
- **Now**: nothing on lookups.
- **Proposed**, after the sentence SCR-028 adds:

> - **States.** Secure and insecure are DNSSEC states that `edge-out` has validated itself from the root trust anchor.
>   An answer whose state it cannot prove is a lookup error; so are missing signatures without proof that the zone is
>   unsigned. An answer reached through a CNAME is secure only if every step is secure; if one step is insecure, the
>   answer is insecure.
> - **Errors.** A lookup error is a lookup that ends without a definite answer: a bogus or indeterminate state, a
>   timeout, a DNS message that cannot be read, SERVFAIL or another DNS error, also while following a CNAME of an MX
>   or TLSA lookup. Passing the limit on the length of a CNAME chain is a lookup error too. An insecure answer is not
>   an error, and neither is a secure or insecure answer that no such record exists. For a TLSA lookup the other rows
>   then decide.
> - **Unusable is not an error.** A secure TLSA record that can be read but has bad contents is unusable. Only secure
>   TLSA answers reach the row for unusable records.
> - **Hosts.** A domain without MX records is its own MX host, and all these rules cover it.
> - **MX lookup.** An MX lookup error delays the message. A domain that does not exist is not a lookup error: RFC 5321
>   section 5.1 decides (a bounce). So does it when every host was skipped because it has no address record. A host that
>   was tried and failed is not such a host; the retry schedule covers it.
> - **Addresses first.** `edge-out` asks for both the A and the AAAA records of an MX host before it asks for TLSA
>   records. An error on either is an error for the host, and the host is skipped. A host without address records is
>   skipped. If the address answers are insecure, `edge-out` does not ask for TLSA records, and the host counts as
>   having none. If only one of the two is insecure, it does ask.
> - **Aliases.** `edge-out` does not follow a CNAME at the name of an MX host. Such a host is skipped as unreachable,
>   and the next one is tried. The same holds for a domain without MX records whose own name is an alias. MX
>   records that the MX lookup finds behind such an alias are used, and then nothing is skipped. A counter counts the
>   hosts skipped for this reason, without a name or an address.
> - **Insecure MX records.** DANE is used for each MX host also when the MX records are insecure, and so is the row for
>   a lookup error. A delivery through an MX host that was found insecurely is never logged as a secure delivery to the
>   domain.
> - **Delay.** If no host is left, and at least one was skipped for a lookup error or an alias, the message is delayed.
>   It follows the retry schedule, with new lookups at each attempt, and expires at 5 days like any other. A lookup
>   error or an alias never causes an earlier bounce.

- **Why**: the row needs a meaning for "error" and for "insecure". Without the first rule an attacker who strips
  signatures gets "insecure", and DANE is gone. Without "addresses first" the row would stop mail to working hosts.
- **Resolver**: which crate validates stays with gate G3. The row is not used for real mail before that.
- **Invariants and tests**: INV-7 for the counter and the log. Tests 5 to 25 below.

## Tests

All run with no network: against a fake resolver, a fake connector and a fake clock, except test 16. Test 16 runs the
real validator on recorded DNS messages from a signed zone with the signatures removed, and belongs to the work of
gate G3. "No connection" means that the fake connector was not called for that host. T23b owns the tests of lookups
and hosts, and T24 those of the queue (5, 8, 9, 10, 22 and 23). The names can be improved; the cases cannot be dropped.

| # | Name | What it shows |
|---|---|---|
| 1 | `fr_5_a_tlsa_lookup_error_opens_no_connection` | one case for each kind of error, without `enforce` |
| 2 | `fr_5_a_tlsa_lookup_error_opens_no_connection_under_enforce` | the same with `enforce` |
| 3 | `fr_5_after_a_tlsa_lookup_error_the_next_host_is_tried` | two hosts, the first in error |
| 4 | `fr_5_a_tlsa_lookup_error_on_the_only_host_delays` | delayed, not failed. Also for a domain without MX records |
| 5 | `fr_5_each_attempt_makes_new_lookups` | an error at one attempt is not kept for the next |
| 6 | `fr_5_an_address_lookup_error_skips_the_host` | A fails and AAAA succeeds, the reverse, and both; no connection; the next host is tried |
| 7 | `fr_5_an_mx_lookup_error_does_not_use_the_domains_address` | the domain has an address record, and no connection is opened |
| 8 | `fr_5_an_mx_lookup_error_delays_the_message` | delayed, not failed |
| 9 | `fr_5_every_host_in_error_follows_the_schedule` | notices at 1 and 3 days, expiry at 5 days, no earlier bounce |
| 10 | `fr_5_an_alias_as_only_host_follows_the_schedule` | as 9, for a host that is an alias |
| 11 | `fr_5_an_mx_host_that_is_an_alias_is_skipped` | secure and insecure alias; no connection, no TLSA query, the next host is tried, the counter goes up by one. Also a domain without MX records whose name is an alias |
| 12 | `fr_5_a_definite_answer_is_no_error` | insecure TLSA records, "no such record" and "no such name", each secure and insecure: "Otherwise" |
| 13 | `fr_5_an_insecure_address_answer_asks_for_no_tlsa` | no TLSA query; opportunistic STARTTLS |
| 14 | `fr_5_enforce_holds_with_an_insecure_address_answer` | no TLSA query, and row 1 applies |
| 15 | `fr_5_enforce_holds_for_the_next_host_after_a_lookup_error` | the second host fails the PKIX check: no delivery |
| 16 | `fr_5_an_answer_without_proof_in_a_signed_zone_is_an_error` | not "insecure" and not "no such name"; for MX, address and TLSA answers with the signatures removed, and for "no such name" and "no such record" answers to an MX and an address lookup with the proof of absence removed |
| 17 | `fr_5_an_error_on_a_cname_step_is_an_error` | for MX and TLSA lookups; also a chain that is too long |
| 18 | `fr_5_an_unreadable_reply_is_an_error_and_a_bad_record_is_unusable` | the line to SCR-028 |
| 19 | `fr_5_dane_is_used_with_insecure_mx_records` | usable records: DANE. A lookup error: no connection. The log does not say "secure" |
| 20 | `fr_5_a_host_without_addresses_is_skipped` | the next host is tried; it is not a lookup error |
| 21 | `fr_5_only_one_insecure_address_answer_still_asks_for_tlsa` | A insecure and AAAA secure, and the reverse: a TLSA query is made |
| 22 | `fr_5_a_domain_that_does_not_exist_bounces_at_once` | not delayed; RFC 5321 section 5.1 |
| 23 | `fr_5_no_host_left_bounces_only_when_every_host_has_no_address` | all hosts without addresses: a bounce. One without addresses and one in error, or one an alias, or one that was tried and refused the connection: delayed |
| 24 | `fr_5_mx_records_behind_an_alias_of_the_domain_are_used` | nothing is skipped, and the counter does not move |
| 25 | `fr_5_an_insecure_cname_step_makes_the_answer_insecure` | for an MX lookup (the log does not say "secure") and for a TLSA lookup ("Otherwise", no DANE) |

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
- Section 2.2.2 (from line 945): 'errors, "bogus" results, or "indeterminate" results for any query in the process
  MUST result in delaying or abandoning delivery.' So one error among A and AAAA is enough.
- Section 2.1.2 on MX lookups (from line 601): if an error 'prevents an SMTP client from determining which SMTP server
  or servers it should connect to, message delivery MUST be delayed.' On addresses (line 607): 'delivery may proceed
  via any remaining MX hosts.'

What is not an error:

- Section 2.1.1 (from line 589): 'an "insecure" DNSSEC response is not an error'. The same section says of an
  answer that no record exists, secure or insecure: 'the response is not a DNS error condition.'
- RFC 6698 section 4.1 (line 651): 'If the comparison data for a certificate is malformed, the certificate association
  MUST be considered unusable.' That is a record with bad contents, and not a message that cannot be read.
- RFC 6698 section 4.1 (line 636) also calls insecure and indeterminate records "unusable". RFC 7672 is the later
  text for mail and splits them: insecure is outcome 3, indeterminate is outcome 4. SCR-028's row says
  "DNSSEC-valid", so neither reaches it.

Who proves the state:

- RFC 7672 section 2.1.1 (from line 529): 'a security-aware DNS resolver MUST be able to determine whether a given
  non-error DNS response is "secure", "insecure", "bogus", or "indeterminate".' From line 542: 'Security-oblivious stub
  resolvers [RFC4033] MUST NOT be used.'
- From line 546 it quotes RFC 4035: a stub resolver 'MUST NOT place any reliance on signature validation allegedly
  performed on its behalf, except when the security-aware stub resolver obtained the data in question from a trusted
  security-aware recursive name server via a secure channel.' `edge-out` validates itself, so it needs no such
  channel. SCR-021 already gives that to `inkfold-mta`.

Why the addresses come first:

- Section 2.2.2 (from line 880): 'the SMTP client MUST perform any A and/or AAAA queries for the destination before
  attempting to locate the associated TLSA records.'
- From line 887: 'If no address records are found, the destination is unreachable.' If the first answer is insecure,
  'the SMTP client SHOULD NOT proceed to search for any associated TLSA records.' The reason is name servers of some
  large providers that do not answer TLSA queries properly. For them 'TLSA queries would lead to DNS lookup errors and
  would cause messages to be consistently delayed and ultimately returned to the sender.'
- *Judgment*, not read in a text: a host that is not an alias has its A and AAAA records in one zone. So both answers should have the same state, and
  no order matters. That `edge-out` asks for TLSA when they differ is *judgment*: it is the side that keeps DANE.

Domains without MX records, and domains that do not exist:

- RFC 7672 section 2.2.2 (from line 867): 'the domain's name is implicitly also its sole SMTP server name.'
- RFC 5321 section 5.1 (from line 3839): 'If a non-existent domain error is returned, this situation MUST be reported
  as an error.' And: 'If MX records are present, but none of them are usable, or the implicit MX is unusable, this
  situation MUST be reported as an error.' These are bounces, and they stay.

Insecure MX records, section 2.2.1:

- From line 805: 'If the MX RRset is "insecure" and DANE TLS is not mandatory, the SMTP client is free to use pre-DANE
  opportunistic TLS (possibly even cleartext).' From line 810: 'the SMTP client MAY elect to use DANE TLS (as described
  in Section 2.2.2 below), even with MX hosts obtained via an "insecure" MX RRset.' Both are allowed. This request
  picks DANE (*judgment*): it protects hosted domains. It gives an attacker nothing new, since whoever can forge the MX
  records already chooses the host.
- From line 826: 'Any successful authentication via an insecurely determined MX host MUST NOT be misrepresented in the
  mail logs as secure delivery to the intended next-hop domain.'

MTA-STS:

- RFC 8461 section 2 (from line 256): 'senders who implement MTA-STS validation MUST NOT allow MTA-STS Policy
  validation to override a failing DANE validation.' It does not name a failed lookup. That it covers one is
  *judgment*. It is not needed for the result: RFC 7672 section 2.1.2 already forbids delivery to that host.
- RFC 8461 section 5 (from line 660) says under `enforce` where mail must not go. It asks for no delivery that
  the new row stops. The next MX host must still pass the `enforce` row itself.

## An MX host whose name is an alias

RFC 7672 has three cases for such a name. There are two ways to deal with them.

**(b) Do not follow it (chosen).**
- RFC 7672 section 2.2.2 (from line 862) allows it: 'MTAs are not required to support CNAME expansion of next-hop names
  found via MX lookups.' RFC 5321 section 5.1 says that an MX name which returns a CNAME record 'lies outside the scope
  of this Standard.'
- It is less code. There is one TLSA base name for each host, the host's own name, and not two (section 2.2.3).
- **The cost**: mail to a domain whose hosts are all aliases never leaves this server. The sender gets notices at 1 and
  3 days and a bounce at 5 days. How many such domains exist is not measured.
- **A domain without MX records whose own name is an alias.** RFC 7672 section 2.2.2 (from line 915) calls a host
  unreachable when its lookup gives no address 'nor a CNAME (or CNAME expansion is not supported)'. But both RFCs
  replace the domain's name before that. RFC 5321 section 5.1: 'If a CNAME record is found, the resulting name is
  processed as if it were the initial name.' RFC 7672 section 2.2.1 (from line 796): 'the MTA replaces the initial name
  with the resulting name and performs a new lookup with the new name.' So for such a domain this rule departs from RFC
  5321 section 5.1 and from RFC 7672 section 2.2.1, to keep one rule. It fails closed: no connection is made, so it
  costs mail and no security. If the MX lookup finds MX records behind the alias, nothing is skipped: those are used.
- Delayed and not bounced at once: RFC 5321 calls a domain with no usable MX host an error. The delay is *judgment*. The
  owner can repair the name within the 5 days.
- An alias made by a DNAME record is an alias too (RFC 7672 section 2.1.3).
- A CNAME at the TLSA name itself, `_25._tcp.<host>`, is followed. Section 2.2.3 describes it as normal use.

**(a) Follow it, with the three cases of section 2.2.2 (not taken).**
- Not an alias: TLSA records are looked up at the host's name if its addresses are secure.
- Insecure alias (from line 927): 'The input domain is a CNAME alias, but the ultimate network address RRset is
  "insecure" (see Section 2.1.1). If the initial CNAME response is also "insecure", DANE TLS does not apply. Otherwise,
  this case is treated just like the non-CNAME case above, where a search is performed for a TLSA record with the
  original input domain as the candidate TLSA base domain.'
- Secure alias: 'Two candidate TLSA base domains are tried: the fully CNAME-expanded initial name and, failing that, the
  initial name itself.'
- It needs one more query. Section 2.1.3 (from line 687): 'when "insecure" A or AAAA records are found for an SMTP
  server via a CNAME alias, the SMTP client will need to perform an additional CNAME query in order to determine whether
  or not the DNS zone in which the alias is published is DNSSEC signed.' An engineer who misses this drops DANE for a
  host in a signed zone.

What would change the choice: the counter on the real install. If it shows such hosts, a later request takes over (a).

## Options for the row

1. **The row and the rules (recommended, *judgment*, high confidence).** It is what RFC 7672 asks for.
   What would change it: measured mail loss to large providers in spite of the address rule.
2. The same row, but any lookup error delays the whole message and no other MX host is tried. Simpler. Mail waits
   although a good host is there.
3. The row without `enforce` only; with `enforce`, connect with PKIX-valid TLS. More mail gets through. It breaks
   the "MUST NOT" of RFC 7672 section 2.1.2, and drops a DANE check the domain may have asked for.
4. Leave the table as it is. It breaks RFC 7672 and leaves the downgrade open.

## What it costs

- Someone who can block DNS answers can now delay mail, and after 5 days it bounces. Today they can remove DANE.
- A domain with broken DNSSEC gets no mail from this server until it is repaired, unless another MX host works.
- A domain whose only hosts are aliases gets no mail from this server.
- If the lookup for one host is blocked and the next host has no TLSA records, mail goes to that one with opportunistic
  TLS. RFC 7672 section 2.2.1 allows it (from line 791): 'Domains that want secure inbound mail delivery need to ensure
  that all their SMTP servers and MX records are configured accordingly.'
- Not measured: how many hosts give lookup errors, and how many are aliases.

## What this does not change

The four rows of B5.4, the two rows of SCR-028, the retry schedule, the DSN times and the MTA-STS cache.
SCR-028's "Every row whose condition holds applies" stays true: under `enforce` the new row applies too, and with
no connection there is no certificate to check. Two cases are not decided here: a DANE handshake that fails, and an
MTA-STS policy that cannot be fetched. Both are in open point 4 of card T23.

## Effects elsewhere

- **Card T23 (draft, `4d9c75f`), T23a**: the decision function gains no input and no result. The card says "A lookup
  that failed has no input value" and 'There is no "none" or "skip" value', and both stay. The caller handles a lookup
  error, and a skipped host, before it calls the function. The card is not released before this is accepted.
- **T23b** makes the lookups and picks the hosts. It sets two things that this request leaves to it: how long a lookup
  may take before it is a timeout, and whether the resolver tries again or changes to TCP before it reports an error.
  It also sets the limit on a CNAME chain, with its other limits. The spec has no number for any of them.
- **T24** has the queue. It needs the rule on delay.
- **Gate G3**: the resolver must tell secure, proved absent, insecure and failed apart (T23, open point 6). Not checked
  here: whether `hickory-resolver` can do it.
- B5.13 leaves the DSN format open. The text and the status code of a notice for this case belong there.

## Open questions

None for the CTO. What is left to T23b, T24 and gate G3 is under "Effects elsewhere".
