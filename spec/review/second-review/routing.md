# Second review: routing
Reviewer: Fable 5.2, fresh context. Date: 2026-12-28.
Read in full: the directive (`docs/company/directives/2026-12-28-architecture-decision.md`); ADR-001 to ADR-020; `adr/README.md`.
Consulted: `spec/SPEC.md` (B0.3 to B0.9, B1, B2, B3, B5.1 to B5.5, B5.10 to B5.13, Appendix E and F); `spec/review/step-0-findings.md` (AF-01 to AF-19, AF-28, and the Part 2 table); `spec/review/step-0-reviewer-report.md` (R-01 to R-03, R-08 to R-12, R-34); `adr/000-decisions.md` (it appeared in the tree during this review; searched for routing terms, H9 and H10 read).

## Summary

15 findings: 0 critical, 5 high, 8 medium, 2 low. Read strictly, a vault acting alone cannot move a member's mail to another account; what remains runs through ambiguous text or through an owner or delegated signature.
- **RT-01, RT-02.** A reassignment carries `may_send`. ADR-013 lets a delegated admin sign one; ADR-017 says owner only. A move away and back does not show in the receipt. Demonstration 3 is undetermined for "administrator privileges".
- **RT-03, RT-04.** Under a catch-all, ADR-013 points 3 and 9 disagree on a stopped, killed or suspended address; one reading lets the vault redirect mail unsigned. "Reconcile before reassigning" cannot be built as written.
- **RT-05.** The reception horizon omits the sender-network cap and the per-account limits. On the records' own figures a network sending 20% of the mail is cut off on day 5, and demonstration 1 from one load source stops there.

## Findings

### RT-01 · High · ADR-013 points 1, 4, 6; ADR-017 point 8; ADR-018 points 4, 9; ADR-014 point 8

**Problem.** Three statements cannot all be true.
- ADR-013 point 4: "Give an address to an account other than the last one that held it | Owner key, or an admin under a delegation". Point 6: the scope "may allow creating member accounts and moving addresses between member accounts".
- ADR-017 point 8: an admin or an owner may "suspend it; revoke its devices ...; and, for an owner, reassign its addresses to another account". "They cannot read its mail, ... or send as its member."
- ADR-013 point 1: an `address` grant "says whether its account may send from it". ADR-018 point 4: "The signer rules are those of ADR-013."

Steps, by an admin M who holds the delegation ADR-013 defines:
1. M signs an `account` grant for a new member account S and enrols S on M's own device. The inviter's client makes the invite secret (ADR-001 point 2), so M can.
2. M signs an `address` grant: `alice@` to S, `may_send` true. Both are member accounts, so the edge accepts it.
3. New mail for `alice@` is sealed to S. M reads the password-reset mail.
4. S's device submits a message from `alice@`. All seven checks of ADR-018 point 3 pass and the edge applies the domain signature.
5. M moves the address back. Alice's client shows nothing (RT-02).

In the two-account pilot the administrator is the owner, so steps 2 to 5 need no delegation.

**Breaks.** Directive, decision R-36: the administrator role "confers no authority to read its mail, enroll devices for it or send as its owner". Demonstration 3: "administrator privileges cannot authorize a submission as another member". ADR-017 point 8. ADR-018 point 9: "Nobody sends as a member but that member's device". ADR-014 point 8: an owner key cannot "send as a member".

**Smallest fix.**
1. Make ADR-013 and ADR-017 agree. Either delete "or an admin under a delegation" from the second row of ADR-013 point 4 and "and moving addresses between member accounts" from point 6, or change ADR-017 point 8 to allow a delegated admin and put that to the CEO as a departure from the R-36 decision.
2. Add to ADR-013 point 4: "A grant that gives an address to a different account is refused if `may_send` is true. Permission to send from a moved address is a second grant, signed by an owner key only."
3. In ADR-018 point 9 and its demonstration-3 sentence, define "as another member": from an address whose holder is another account.

**Confidence.** High that ADR-013 and ADR-017 contradict each other. Medium that the CEO counts an owner-signed reassignment followed by a submission as "administrator privileges". If so, this is critical for the pilot.

### RT-02 · High · ADR-001 point 4; ADR-013 point 11; Consequences of ADR-001 and ADR-014

**Problem.** `routes_head` is "the count and hash of the addresses routed to the asking account", and a client checks it "at least daily". Steps, by a thief with an unlocked owner device or by the admin of RT-01:
1. Move `alice@` away at 02:00.
2. Trigger a password reset at another service and read it.
3. Move `alice@` back at 02:05.
4. At Alice's next check the set of addresses is the same, so the count and the hash are the same. No warning.

This is the five-minute reroute that the Context of ADR-013 names as the threat. Its own Alternatives say a check of this kind "does not catch one that lasts five minutes between checks".

Two more blind spots in the same field. It does not say whether a catch-all counts as an address, so a moved catch-all may not show. It does not cover the stop flag, so a vault that stops an address (a permanent `550` to every sender) is invisible to the member, whose feed the vault writes.

**Breaks.** ADR-013 point 11: "a client notices within a day when one of its addresses has been moved". ADR-001 Consequences: "The member's client reports a lost address within a day". ADR-014 Consequences: "Each affected member's client reports a moved address within a day".

**Smallest fix.** ADR-001 point 4: "`routes_head` is the count and hash of, for each address and catch-all whose holder is the asking account: its commitment, its highest serial, its state, its stop flag and `may_send`." Add to the warning list: "a serial is higher than the client last saw, and the client did not sign the change". A move away and back raises the serial twice (ADR-013 point 1), so it shows.

**Confidence.** High.

### RT-03 · High · ADR-013 points 3, 4, 9; ADR-016 point 6

**Problem.** Point 3: "strip the `+tag`, then look for an exact match, then use the domain's catch-all." Point 9: "An address that is killed, stopped, or not in the table at all gets `550 5.1.1`". Under a catch-all the second sentence is false for "not in the table at all", so point 9 cannot be read literally. Nothing then says whether a record that exists but is not active is "an exact match".

Read as "an active match", these steps work for someone with root on the vault whose account is the catch-all (in a household, the admin):
1. Set a stop flag on `alice@`. No signature is needed (point 4, last row).
2. The edge finds no active match and seals Alice's mail to the catch-all account.
3. Lift the stop.

The same reading sends to the catch-all account the mail of:
- a suspended account (an administrator may suspend with no signature);
- an alias its member killed (FR-8);
- an account whose KeyBundle expired during an outage (ADR-016 point 6);
- an address left out of the newest snapshot (RT-12);
- an address still waiting for confirmation after a rebuild (RT-09).

**Breaks.** ADR-013 point 4: "The vault may always stop mail; it may never redirect it." ADR-013's closing claim: "it cannot send an address's mail to another account". Directive, R-36: suspension confers no authority to read mail.

**Smallest fix.** Add to point 3: "An address that has a holder record is never resolved through the catch-all, whatever its state. Killed, stopped or suspended gives `550`. Expired, unverified or absent from the snapshot gives `451`." In point 9 change "not in the table at all" to "with no holder record, in a domain with no catch-all". Add the case to the list of refused tests.

**Confidence.** High that the two points disagree as written. Medium that an engineer picks the unsafe reading.

### RT-04 · High · ADR-013 point 10; ADR-016 point 8

**Problem.** The rule cannot be built as written, in four places.
1. Point 8 has the edge first install "every revocation, stop flag and newer grant the vault holds", and "only then" accept a reassignment. A reassignment is a newer grant. The text does not say which grants belong to the first step.
2. "the edge delivers its spool" has no end. Demonstration 1 drains "while new traffic continues". A record for a full mailbox is refused for as long as the mailbox is full, and ADR-019 point 7 gives it no end date. The vault withholds acknowledgements during a migration (B5.3). One full mailbox then blocks every reassignment in the install.
3. "After an outage" (ADR-013 point 10) has no threshold. A dropped connection and a 14-day absence are not told apart.
4. "a reassignment of any address" is not defined for changes that move mail without an `address` grant naming a new holder: setting, clearing or moving a catch-all; an owner-signed grant for an address the catch-all account was receiving; an `account` grant whose first address another account held; retiring a domain.

Also not said: where a reassignment waits meanwhile (held by the vault, or parked on the edge), and how the edge knows it has "every revocation the vault holds" other than by the vault saying so.

One part is determined and sound. Mail is sealed to an account's keys when it is accepted, and the commit record names the account (ADR-019 point 4). A queued message cannot usefully reach a new owner, whatever the order.

**Breaks.** Directive: "Reconcile before reassigning any address." Two engineers build different gates, and a test of "a reassignment is refused until reconciliation is done" has no pass condition.

**Smallest fix.** In ADR-016 point 8:
- replace "newer grant" by "newer grant that does not change the holder of an address or of a catch-all";
- replace "the edge delivers its spool" by "every record committed before the reconnection has been acknowledged by the vault or has failed for good (ADR-019 point 7)". ADR-019 must then say when a record the vault keeps refusing fails for good;
- add "An outage is any period in which the edge installed no snapshot for 36 hours" (the alert threshold of point 3), or say the rule applies after every reconnection;
- list the grant types that count as a reassignment;
- say the vault holds a reassignment until the edge reports the backlog cleared.

**Confidence.** High.

### RT-05 · High · ADR-016 point 4; ADR-008 point 6; ADR-019 point 3

**Problem.** The horizon is "the earliest of: the snapshot's expiry; the expiry of that account's KeyBundle (ADR-002); the expiry of its own TLS certificate; and the day the spool would fill at the measured rate of the last 7 days (ADR-008)". The promise is "the edge receives for an account until its reception horizon". Three limits that stop reception sooner are not in it.

1. **The sender-network cap.** "One sender network may hold 5% of the spool or 512 MiB, whichever is larger" (ADR-008 point 6). With the vault connected the spool is near empty and the cap never binds. In an outage it is cumulative. The spool limit is 1 GiB per account and the planning load is 200 records of 256 KiB per account per day (ADR-008). A network that sends a share *s* of the bytes therefore reaches 5% on about day 1.05 / *s*.

   | Share of inbound bytes from one network | Cut off on |
   |---|---|
   | 20% | day 5 |
   | 10% | day 10 |
   | above about 7.5% | before day 14 |

   From then on its mail gets a temporary refusal, and senders "give up after about 5 days" (ADR-008, Alternatives). In the two-account pilot (8 GiB spool, 512 MiB cap), one load source at that rate and size reaches the cap on day 5.
2. **The per-account share of the spool** (ADR-019 point 3). It has no number, and the horizon uses the whole spool and the whole install's rate.
3. **The "mailbox full" flag** (ADR-019 point 3; "quota state" in ADR-016 point 1). It is frozen at its last value for the whole outage. An account that was full when contact was lost gets `452 4.2.2` for up to 16 days while its horizon reads day 16.

The fourth term is also a forecast, from a rate that "any sender can lower ... by sending a week of large mail" (ADR-008 point 4). The record does not say when the horizon is recomputed. So "receives until its horizon" cannot be tested: either the date moves as the spool fills, or it is fixed and a burst breaks it.

**Breaks.** Directive: "Qualify the guarantee against the shortest remaining lifetime of all required grants, keys and credentials, plus measured traffic and storage limits." Demonstration 1: "Receive through hour 336 at published load."

**Smallest fix.** In ADR-016 point 4:
- add two terms: "the day the account's own share of the spool (ADR-019 point 3) would fill at that account's rate" and "now, for an account flagged full";
- add: "The horizon is recomputed at least hourly. The spool terms are forecasts and are reported as such. The promise does not cover a sender network that reaches the cap of ADR-008 point 6; `doctor` reports the largest network's share over the last 7 days against that cap." The other way is to raise that cap while the vault is away.

Give ADR-019's share a number. The published load for demonstration 1, which `adr/000-decisions.md` (H9) already lists as unsettled, must say how many sender networks it comes from.

**Confidence.** High on the arithmetic, which uses only the records' figures. Medium on how much real mail comes from one /24.

### RT-06 · Medium · ADR-016 points 2, 6; ADR-018 point 8; ADR-007 point 8

**Problem.** "Current authority" is used and never defined.
- ADR-016 point 2: a snapshot "carries no authority to send mail".
- ADR-018 point 8: the edge cannot establish current authority "for example [when] its routing snapshot has expired". That makes an unexpired snapshot, up to 16 days old, enough to send.

Engineers will choose between "the EVP session is up", "the snapshot has not expired" and "a snapshot was installed in the last day".

Second, the third bullet of ADR-016 point 6 ("accepts no submissions, no enrolment and no route change" while the vault is away) cannot fail. All three reach the edge only through the vault. The directive's sentence bites on the other side: the vault is up, members reach it, and the edge is out of reach. No record says whether the vault then refuses `Alias/set`, `Address/set` and a device link (ADR-009 point 8), or queues them. If it queues a new alias, the edge answers `550` for an address the member has already given out, or sends it to the catch-all account.

**Breaks.** Directive: "Suspend new user submissions, device enrollment and route changes when current authority cannot be established."

**Smallest fix.** Define it once, in ADR-016: "The edge has current authority when it installed and acknowledged a snapshot issued in the last 36 hours, is not in a rebuild (ADR-013 point 9), and the vault has not declared itself restricted (ADR-007 point 8)." Point ADR-018 point 8 at that sentence in place of "has expired". Add to ADR-016: "While the vault holds no acknowledgement younger than 36 hours it refuses route changes, enrolment and device links, and holds submissions."

**Confidence.** High that it is undefined. Medium on the threshold.

### RT-07 · Medium · ADR-013 points 4, 9; ADR-016 points 4, 6; ADR-008 point 2; ADR-019 point 7

**Problem.** The edge's answer is not determined for the cells marked "not stated".

| Recipient | Snapshot fresh | Vault away, snapshot valid | Snapshot expired | Rebuild |
|---|---|---|---|---|
| Exact match, active, pin and KeyBundle valid | accept | accept (016 point 6) | `451` implied by 016 point 7, not written; B3.2 says the edge does not listen at all after a restart | `451 4.3.0` until verified (013 point 9) |
| Resolved through a catch-all | accept | accept | not stated | `451` by the letter of 013 point 9; not stated once the catch-all grant is verified |
| No holder record, no catch-all | `550 5.1.1` (013 point 9) | `550` by 013 point 9; `451` by "It never answers `550` because it is unsure" if the vault took a new alias meanwhile (RT-06) | not stated | `451 4.3.0` |
| Killed by its member | `550` | `550` | not stated | `451` by the letter |
| Stopped by the vault | `550` | `550` | not stated | not stated |
| Account suspended | not stated: point 4 groups it with a stop, point 9 does not list it | not stated | not stated | not stated |
| No pin, or KeyBundle expired | `451 4.7.0` (001 point 3, 002 point 5) | `451` | `451` | `451` |
| Mailbox flagged full, or the account's spool share used | `452 4.2.2` (019 point 3) | `452 4.2.2`, flag frozen (RT-05) | not stated | not stated |

Also: ADR-019 point 7 says fourteen days "bounds how long the edge receives without the vault", and ADR-008 point 2 calls it "how long the edge goes on receiving while the vault is away". ADR-016 has no 14-day stop, only the snapshot's expiry, 15 to 16 days after contact is lost. Spec B3.3 and B5.3 answer `452 4.3.1` at 14 days. An engineer cannot tell whether reception ends at hour 336 or at expiry.

**Breaks.** Directive: "Defer mail for expired or uncertain routes." A `550` where `451` is meant loses mail for good.

**Smallest fix.** Put this table in ADR-016 with every cell filled. Add: "Reception ends at the horizon, not at 14 days. The 14-day rule of B3.3 and B5.3 is removed."

**Confidence.** High.

### RT-08 · Medium · ADR-013 points 1, 4; ADR-018 point 4

**Problem.** Permission to send is "explicit, per address", but:
1. The `account` grant is `{account_uuid, addr_commit, salt, invite_pub, role, expires}`. It has no `may_send`. Whether a new account may send from its first address is not stated.
2. The table in point 4 has no row for changing `may_send`. The nearest row lets the account's own AIK "Revive an address the same account held last". If that row covers any new grant by the last holder, a member turns a receive-only address the owner gave them into a sending one with their own signature.
3. "The owner-signed configuration may forbid members from giving themselves send permission on aliases they claim" has no default. If the default allows it, the holder of the catch-all account can give itself permission to send from every unclaimed address in the domain, because ADR-013 point 3 lets its AIK sign those claims. "A catch-all grants reception only" is then true in form only.

**Breaks.** Directive: "Require explicit permission to send from each address, including aliases." Demonstration 3: the baseline is not determined.

**Smallest fix.** Add `may_send` to the `account` grant. Add a row to point 4: "Set `may_send` to true | Owner key; or the account's AIK, only for an alias it claimed itself and only where the configuration allows. Set it to false | The account's AIK, or an owner key." State the default of the configuration switch. Forbidding is the reading closest to "explicit".

**Confidence.** High on 1 and 2. Medium on 3: it is a design choice, but the default must be written.

### RT-09 · Medium · ADR-013 points 5, 9; ADR-001 point 7

**Problem.** "The edge never forgets a holder ... for the life of the install" holds only as far back as the owner's last matched list. Steps, by someone with root on the vault and one enrolled account, after the edge loses its volume or its machine is replaced (ADR-015 point 6):
1. Alice claimed `alice-bank@` three hours before the loss, after the owner client's last daily fetch.
2. The vault replays every grant except that one.
3. The owner signs the list. The address is not in it, so nothing is "missing from the list".
4. Member-signed claims open again: the edge refuses them only "Until then".
5. The attacker's account claims `alice-bank@` as "never routed". Alice's own grant, shown later, is refused, because another account now holds the address. Her client warns within a day; the address stays with the attacker until an owner moves it.

The window is the age of the owner's list, and it has no bound. "keeps the newest list that matched" allows a list weeks old, and ADR-014 point 1 keeps the owner key on a device "not used for daily mail".

Two gaps in the same step:
- The third bullet of ADR-001 point 7 covers a record "missing from the list, shorter than the list says, or newer than the list". It does not cover a record that is in the list and that the vault did not replay. That address must get `451`, never the catch-all, and must not be claimable.
- No record says in what form a holder record enters `store_head` and the owner's list. The edge indexes addresses under "a lookup key of its own", which changes at a re-key, so a list in that form cannot be matched afterwards.

**Breaks.** ADR-013 point 5, and its closing claim "it cannot send an address's mail to another account".

**Smallest fix.** ADR-013 point 9: "After a rebuild the edge refuses member-signed claims until every account in the owner-signed list has completed a receipt check, or for 7 days. An owner key may sign a claim meanwhile. An address that is in the owner-signed list and has no replayed grant gets `451`." ADR-001 point 7: "A holder record is listed as `(addr_commit, salt, account_uuid, serial)`", and "`doctor` and the owner client warn when the newest matched list is older than 48 hours".

**Confidence.** Medium. The steps follow from the text, but they need a volume loss at the right time.

### RT-10 · Medium · ADR-013 points 1, 3, 4, 6 and Consequences

**Problem.** The edge needs these rules before it accepts a grant, and the record does not give them.
1. **No bound on a serial jump.** A member signs, for an address their account holds, a grant with the highest serial the field can carry. The edge "keeps the highest and rejects a lower one", so no owner can ever reassign that address. A vault that lies to an owner's client about the current serial gets the same result. ADR-002 point 7 closes the same hole for KeyBundle versions ("more than 1,000 above").
2. **An equal serial** with different content is neither "higher" nor "lower".
3. **No tie to an active domain.** Point 8 says the snapshot does not decide "which domains are served". A member can claim addresses in a domain the owner has not added yet and hold them when it is added. A member can also claim an address at a domain the install does not own, with `may_send` true; ADR-018 point 3 checks the address and not its domain.
4. **No bound on holder records per account.** The Consequences say the alias limit "must count deleted ones or be paired with a cap on records" and decide neither. If only the vault enforces it, a compromised vault with one account grows the table without end.
5. **`kind` has no list of values.** The spec's address table has `catchall` as a kind. An `address` grant with that kind must be refused.
6. **Delegation under a catch-all.** "A claim there needs an owner key or the AIK of the catch-all's account." It is not said whether an `account` grant signed under a delegation, for a first address in that domain, is a "claim". If it is, a delegated admin cannot create any account in a domain that has a catch-all.

**Breaks.** ADR-013 point 4, second row (an owner can always move an address). INV-5 in spirit: state that grows from untrusted input has no bound.

**Smallest fix.** Add to point 1: "The edge rejects a serial more than 1,000 above the one it holds, and an equal serial unless the grant is byte-identical. `kind` is `primary` or `alias`." Add to point 3: "A grant for an address is refused unless its domain is active under a `domain` grant", "An account holds at most N records, killed ones included" with a number, and one sentence on item 6.

**Confidence.** High on 1 to 3. Medium on 4 to 6.

### RT-11 · Medium · ADR-013 points 3, 5

**Problem.** "For every address it has ever routed, the edge keeps the last account". The record does not say whether mail delivered through a catch-all "routes" the address.
- If it does, any outside sender creates a permanent holder record for each address it invents, and the table that "only grows" has no bound.
- If it does not, every address the catch-all account was receiving becomes "never routed" the moment an owner clears or moves the catch-all. Any member can then claim, on their own AIK, the `billing@` that the owner has used for years.

**Breaks.** ADR-013 point 5: two engineers build different tables. INV-5 under the first reading.

**Smallest fix.** Add to point 5: "An address is routed when a grant names it. Mail delivered through a catch-all creates no record. After a catch-all is cleared or moved, a claim in that domain needs an owner key." If the last sentence is not wanted, say in the admin guide that clearing a catch-all releases every address it covered.

**Confidence.** Medium.

### RT-12 · Medium · ADR-013 points 5, 8; ADR-016 points 1, 3; ADR-007 point 8

**Problem.** The snapshot and the stop flag are not defined closely enough to build.
1. **Whole or delta.** "Once a day the vault sends the edge a snapshot", and it "is the carrier" of grants. Nothing says how a kill, a stop or a new alias travels in between, although FR-8's kill switch and ADR-018 point 7's device stop are meant to act at once. Nothing says whether an address missing from the newest snapshot is still routed, stopped or unverifiable (RT-03 shows why it matters).
2. **Lifting a stop.** A stop is unsigned and has no serial. If each snapshot carries the full set, a vault restored from an old backup sends a set without the newest stops and the edge lifts them. The retired address and the revoked device of demonstration 4 come back with no signature involved. ADR-007 point 8 says the edge then "defers mail for any route it cannot confirm". ADR-013 and ADR-016 never say how the edge knows which routes those are. Its own state is the newer one.
3. **The longest expiry.** The spec's rule that the edge "rejects a Directory whose expiry is more than 7 days ahead" has no successor. ADR-016 says the expiry is "16 days after issue" and does not make the edge refuse a later one. The 16-day bound on a stale route then rests on the vault.
4. **The signature.** The vault "signs it as the carrier", but the key and the label are not named. ADR-003 point 2 asks for a label per use.

**Breaks.** Directive: "Apply known revocations immediately"; "a 16-day lifetime"; demonstration 4, on the edge's side.

**Smallest fix.** ADR-016 point 1: "Changes between snapshots travel as single grants and stop frames, at once. The route table is cumulative: leaving an address out of a snapshot changes nothing. The edge rejects a snapshot whose expiry is more than 16 days ahead, or whose version is not higher than the one it holds. It is signed with the install identity key under `inkfoldmail/v1/sig/routing-snapshot`." ADR-013 point 5: "A stop is lifted only by an explicit lift. A snapshot that omits a stop the edge holds does not lift it, and the edge reports the difference in its receipt and to the operator."

**Confidence.** Medium. Item 2 overlaps the restore review.

### RT-13 · Medium · ADR-016 point 5 and Consequences; ADR-015 point 3; ADR-018 points 8, 9

**Problem.** The operator notice is "signed as the install", and it must go out "when key unsealing fails". When unsealing fails `edge-keyd` "does not start" (ADR-015 point 3). The edge then has no DKIM key and no TLS key, so the notice cannot be signed. An unsigned message from the install's domain is likely to be refused or filed as junk under the domain's own DMARC policy.

Also:
- The trigger list has no entry for the states in which routes are actually deferred: the snapshot has expired; a rebuild is in progress (ADR-013 point 9); the vault is restricted after a restore (ADR-007 point 8).
- "At most 4 notices a day" has no order of priority.
- The record does not say whether a "horizon is short" notice names the account. If it does, an account identifier leaves the install in clear. If it does not, the operator cannot act.
- ADR-018 point 8 says that without current authority the edge "sends nothing". Read literally, that includes the notice.

**Breaks.** Directive: "alert the operator independently of the vault".

**Smallest fix.** ADR-016 point 5: "When unsealing fails the notice is sent unsigned by a process that needs no key, and the operator guide says to allow it at the receiving end", or name a second channel in the configuration. Add the three triggers. Add "an unsealing failure and an expiry come first within the 4". Add "the notice names no account and gives a count". ADR-018 point 8: change "sends nothing" to "sends no submission".

**Confidence.** High on the contradiction. Low on the best remedy.

### RT-14 · Low · ADR-011 point 4

**Problem.** `KeyLookup` returns "the route grant for that address ..., the KeyBundle, and the edge's pin receipt", and the record says this lets the client-sealed path be added later "without breaking" the M0 contracts. The three do not show that the grant is the current one. A vault can answer with a genuine earlier grant, from before a reassignment, and the earlier holder's genuine bundle and receipt: `routes_head` in a receipt covers "the asking account" only. For an address resolved by `+tag` or a catch-all there is no grant for that address at all, and the absence of an exact grant cannot be shown.

**Breaks.** ADR-011 point 4's own claim. Not in V1.

**Smallest fix.** Add: "and an edge-signed statement, under the asker's nonce, of the current holder and serial of the looked-up address". Or strike "without breaking them".

**Confidence.** Medium.

### RT-15 · Low · wording, several records

**Problem.**
- ADR-013 point 5 says "a flag in the Directory"; point 8 says the snapshot "replaces the Directory". ADR-001 point 6 says "the highest Directory ... versions".
- ADR-016 point 4: "at least 14 days after the last daily refresh". By point 1 it is exactly 16 days after the last refresh. Fourteen is what remains from the loss of contact when the last snapshot is up to 48 hours old.
- ADR-016 point 1: "Once a day" is not an interval. Two refreshes on consecutive days can be 47 hours apart.
- ADR-016 point 6: "a destination whose grant ... has expired". An `address` grant has no expiry field. Nothing says whether a grant signed under a delegation outlives the delegation; ADR-013 point 7 covers key rotation only.
- ADR-016 point 6, last bullet: "applies at once every revocation and stop flag it already holds" cannot fail as worded.
- ADR-011 point 3: "the sender address is routed to that account by a grant". Since ADR-018, reception does not imply sending.
- ADR-018 does not say whether permission to send from `a@` covers `a+tag@`.
- ADR-013 point 10: "mail the edge accepts after installing it". A message whose `RCPT` was answered before the install and whose `DATA` ended after it has no stated holder.

**Breaks.** Nothing by itself. Each is a place where a reader must guess.

**Smallest fix.** Write "snapshot" for "Directory" in both records. Point 4: "16 days after the last refresh, and at least 14 days after contact is lost when refreshes are at most 24 hours apart." Point 6: name what expires, or drop the word. ADR-011 point 3: "is an address that account has permission to send from (ADR-018 point 4)". ADR-018: one sentence on tags. ADR-013 point 10: "the holder is the one at the time of the commit record".

**Confidence.** High.

## Directive coverage

| Directive sentence (shortened) | Record and point | Covered? | Note |
|---|---|---|---|
| Keep 14 days of inbound reception | 016 points 1, 4, 9; 008 points 1, 2 | Partly | RT-05, RT-07 |
| Install and acknowledge a signed, receive-only routing snapshot daily, with a 16-day lifetime | 016 points 1 to 3; 013 point 8 | Partly | The edge does not enforce the 16 days and the signing key is unnamed (RT-12). "Receive-only" is contradicted by 018 point 8 (RT-06) |
| Qualify the guarantee against the shortest lifetime of grants, keys and credentials, plus traffic and storage limits | 016 point 4 | Partly | RT-05 |
| Explicit permission to send from each address, including aliases | 018 point 4; 013 point 1 | Partly | RT-08 |
| Catch-all routing grants reception only | 013 point 1 (catch-all row); 018 point 4 | Fully | The default for self-granted send permission is unstated (RT-08) |
| Accept only previously authorized destinations | 016 point 6, first bullet | Fully | |
| Suspend new submissions, device enrollment and route changes when current authority cannot be established | 016 point 6; 018 point 8; 001 point 9; 007 point 8 | Partly | RT-06 |
| Apply known revocations immediately | 016 point 6; 018 point 7; 003 point 4 | Partly | How a stop travels between snapshots is not stated (RT-12) |
| If a revocation cannot reach the edge, it may keep accepting for the old route until its receiving authority expires | 016 point 7 | Fully | The bound depends on RT-12, item 3 |
| Defer mail for expired or uncertain routes | 016 point 6; 013 point 9; 002 point 5 | Partly | RT-03, RT-07 |
| Alert the operator independently of the vault | 016 point 5; 015 point 3 | Partly | RT-13 |
| Reconcile before reassigning any address | 016 point 8; 013 point 10 | Partly | RT-04 |
| Never redirect queued mail to a new owner | 013 point 10; 016 point 8; 019 points 4, 6 | Fully | Sound: mail is sealed to the account when accepted |
| R-36: an administrator may suspend an account; no authority to read its mail or send as its owner | 017 point 8; 013 points 4, 6; 018 point 9 | Partly | RT-01, RT-03 |
| Demonstration 1 | 016 points 1 to 9; 015; 019 | Partly | Walk-through below |
| Demonstration 3 | 018 points 3, 4, 7, 9; 013 points 3, 4; 017 point 8 | Partly | Walk-through below |
| Demonstration 4: defer uncertain routes until trust is restored | 007 point 8 | Partly | The edge's side is undefined (RT-12) |

## Demonstration walk-through

### Demonstration 1

1. **Disconnect just before the refresh.** The edge holds a snapshot about 24 hours old. It expires about 15 days after the disconnect, at hour 360 (016 point 1). Determined, if "once a day" means at most 24 hours apart (RT-15). At 6 hours the edge sends the operator notice (016 point 5). Determined.
2. **Receive, days 0 to 3.** Known recipients are accepted. Each message is staged, sealed to the KeyBundle in the snapshot and committed once (016 point 6; 019 points 1 to 4). Determined. Unknown recipients get `550` or `451`: not determined (RT-07).
3. **Reboot on day three.** Keys unseal from the TPM (015 points 1, 2). Staged, uncommitted messages are discarded and their senders retry (019 point 1). Committed records stay. The edge resumes from the snapshot on its volume (016 point 9). Determined. Not stated: whether the time contact was lost, the 7-day rate and the notice counter survive the restart.
4. **Receive through hour 336.** The snapshot is valid until about hour 360, so the first term of the horizon allows it. **The records stop determining the outcome here.** Whether the edge still answers `250` at hour 336 depends on the sender-network cap, the per-account share and the published load, and none is settled (RT-05). With one load source at 200 messages per account per day and 256 KiB per record, the 512 MiB cap is reached on day 5 and that source gets `452` from then on. ADR-008 point 2 and ADR-019 point 7 also read as if reception ends at 14 days. Built that way, the edge stops at hour 336 exactly (RT-07).
5. **Reconnect.** The first step of 016 point 8 installs revocations, stops and newer grants. Not stated: where the fresh snapshot comes in that order.
6. **Drain while new traffic continues.** Each record goes to the account it was accepted for, under an id that stays the same, and the vault recognises a repeat (019 points 5, 6). Determined. **The records stop again:** "delivers its spool" never completes while mail keeps arriving, so the moment reconciliation ends is undefined (RT-04). The order of delivery is not stated.
7. **Account for every accepted message.** The mechanism exists: one commit record per message lists its recipients, and a record leaves the spool only on acknowledgement or final failure (019 points 4, 7). No record names the counter or report that the test compares: commits against acknowledgements, failures and records still queued.

### Demonstration 3

Setup: accounts A and B. In a two-account pilot A is the owner and the administrator. The domain's catch-all goes to A, signed by the owner key (013 point 4).

1. **Baseline: each account sends from its own first address.** **Not determined:** the `account` grant has no `may_send` (RT-08).
2. **Receive-only alias.**
   - The domain has a catch-all, so B cannot claim an alias with its own AIK (013 point 3). The owner signs `x@` to B with `may_send` false.
   - B's device submits from `x@`: check 3 or 4 of 018 point 3 fails. Refused. Determined.
   - B submits from `a@`, or from an unclaimed address under the catch-all: refused (018 point 4). Determined.
   - A submits from an unclaimed address under its own catch-all: refused until A claims it. A may sign that claim itself (013 point 3). Whether with `may_send` depends on a default that is not stated (RT-08).
   - B signs a new grant for `x@` with `may_send` true: not determined, because no row covers it (RT-08).
3. **Revoked device.**
   - The vault stops the device and relays the stop; the edge refuses its submissions (018 point 3 check 1, point 7; 003 point 4). Determined once the stop has reached the edge. How fast it travels is not stated (RT-12).
   - A revoked device of B submitting as A fails checks 2 and 3 in any case. Determined.
   - A stolen device still holds B's AIK (017 point 6). With a cooperating vault it can sign a new device list and send as B until B's recovery key resets the pin. The records say so (002 point 6) and leave the procedure to `spec/crypto.md`. Whether "revoked" in the demonstration includes that reset is not stated.
4. **Administrator privileges.**
   - A's device submits from `b@`: refused (check 3). Determined.
   - An admin or owner signature on a submission: refused (018 point 9). Determined.
   - A adds a device to B's account: not possible without B's device or recovery secret (009 points 8, 9; 017 point 8). Determined.
   - **The records stop here.** A's owner key signs `b@` to A with `may_send` true. A's device then submits from `b@`, and all seven checks pass (RT-01). The records allow it and do not say whether the demonstration counts it as "a submission as another member". With a delegated admin in place of the owner, ADR-013 allows it and ADR-017 forbids it.

## Not checked

- Demonstrations 2, 4 and 5, beyond the points where routing touches them.
- The cryptography of grants, receipts and the pin chain: signature formats, labels, the commitment construction.
- The owner roster, the recovery key and the seal-key confirmation (ADR-014 points 2, 4, 5); the TPM policy (ADR-015); enrolment (ADR-009). The deferred records 004, 005, 010 and 012 were read and not analysed.
- The optional second MX (B3.3; ADR-001 point 4). No record says whether it is in V1. If it is, the holder table of ADR-013 point 5 and the reconcile rule of ADR-016 point 8 exist once per edge, and nothing keeps two edges in step.
- Whether the pin store changes atomically on a power cut (a route moved, its holder record not).
- Sender allowlists on aliases, still open from AF-13.
- `adr/000-decisions.md` appeared during the review and was not reviewed.
- Nothing was run. No code exists.
