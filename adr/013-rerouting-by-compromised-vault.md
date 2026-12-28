# ADR-013: Rerouting by a compromised vault

- Status: Proposed (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
  It adds scope to the M0 contracts, so it should be decided before they are drafted.
- Resolves: spec Appendix E, item E-13. Related: ADR-001, ADR-003, ADR-012, ADR-014.
- Date: 2026-12-28. Amended the same day after the independent review (R-02, R-03, R-10, R-34). Revised the same day for the CEO's architecture decision. Amended
  on 2026-12-28 after the second review: RT-01, RT-02, RT-03, RT-04, RT-08, RT-09, RT-10, RT-11, RT-12,
  RT-15, RC-01, RC-14, RC-18, SG-01, SG-05, SG-08, SG-11, SG-12, SG-16, SG-19, ST-06, ST-18, RS-03,
  RS-04, RS-13, RS-15, RS-17.

## Context

INV-16 stops a compromised vault from swapping an account's keys. It does not stop the vault from
changing where an address goes, because routing is signed by the vault alone. Someone with root on the
vault can create an account of their own and point a member's address at it.

This is not a small residual. The usual value of a mailbox to an attacker is the password-reset mail of
every other service. An attacker could reroute an address for five minutes, trigger a reset, read it,
and put the route back. The member's feed of admin actions would not show it, because the vault writes
that feed. The spec's history calls vault-signed keys a critical flaw (D8). Vault-signed routes reach the
same result through the next door, so closing one and not the other leaves the flaw open.

The review accepted this risk. The merge author proposed an owner signature on new accounts and
reassignments. Applied literally, that would also demand an owner signature each time a member creates a
hide-my-email alias (FR-8), which would break the feature.

The first draft of this record let the vault remove a route with no signature and let a member claim any
address "assigned to nobody". The independent review showed that the two together defeat the record: an
attacker with vault root and one enrolled account removes the victim's route, claims the address, reads
the reset mail and puts the old grant back. The decision below closes that.

## Decision

**The edge accepts a route only with a grant it can verify without trusting the vault, and it never
forgets who held an address.**

1. **Typed grants.** Every grant is `{v, type, serial, signer, signer_ref, body, sig}`, signed under the
   label `inkfoldmail/v1/sig/route-grant`. A delegation has a label of its own (point 6). The signature
   follows ADR-003 point 2: the label, then length-prefixed fields, covering every field except `sig` and
   including `install_id`. `serial` rises with every change to the same address or
   domain; the edge keeps the highest and rejects a lower one. It also rejects a serial more than 1,000
   above the one it holds, so that nobody can jump the counter to its maximum and lock the address, and
   an equal serial unless the grant is byte-identical. A rejected grant's refusal carries the highest
   serial the edge holds for that address, and the signer signs again above it. `signer_ref` is the
   roster serial (ADR-014) or the pin-chain length (ADR-001) the signature was made under. The types:

   | Type | Body | Use |
   |---|---|---|
   | `account` | `{account_uuid, addr_commit, salt, invite_pub, role, expires, may_send}` | Creates an account with its first address, and says whether the account may send from it. This is the invite authorisation of ADR-001. |
   | `address` | `{addr_commit, salt, account_uuid, kind, state, may_send}` | Assigns, kills or revives one address, and says whether its account may send from it (ADR-018). `kind` is `primary` or `alias`; any other value is refused. |
   | `allowlist` | `{addr_commit, salt, account_uuid, senders}` | The allowed senders of an alias: at most 64 commitments. |
   | `catch-all` | `{domain, account_uuid}` | Sets or clears a domain's catch-all. Reception only: it never gives permission to send. |
   | `domain` | `{domain, state}` | Adds or retires a domain. |
   | `delegation` | point 5 | Lets an admin sign some grants. |

2. **Address commitments survive a lookup-key rotation.** `addr_commit = SHA-256(salt ‖ LP(address))`, over the
   normalised address, with a random 16-byte `salt` beside it in the grant body. The vault sends each grant
   together with its address. The edge checks the commitment and then indexes the address under a lookup
   key of its own, which only `edge-keyd` holds and which the edge may change whenever it likes. This
   change is called *lookup-key rotation*. It rebuilds the index from the same grants. Nobody signs
   anything again. It is not an edge re-key, which point 9 covers.
3. **Address rules, enforced by the edge.**
   - *Resolution order:* strip the `+tag`, then look for an exact match, then use the domain's catch-all.
     A tagged address is never a route of its own, so nobody can claim one.
   - *A holder comes before the catch-all.* An address that has a holder record is never resolved through
     the catch-all, whatever its state. Killed or stopped gives `550 5.1.1`. Expired, unverified, or
     without a valid KeyBundle gives `451`.
   - *Active domains only.* A grant for an address is refused unless its domain is active under a `domain`
     grant.
   - *Reserved local parts:* `postmaster`, `abuse`, `admin`, `administrator`, `hostmaster`, `webmaster`,
     `root`, `security` and `mailer-daemon`. A grant for one of these needs an owner key. Certificate
     authorities accept mail to several of them as proof of control over the domain.
   - *Under a catch-all,* no address counts as unclaimed. A claim there needs an owner key or the AIK of
     the catch-all's account. After a catch-all is cleared or moved, a claim of an address in that domain
     needs an owner key. Whether an `account` grant signed under a delegation, for a first address under a
     catch-all, counts as a claim is not settled yet (finding RT-10).
   - *Limits on aliases.* An install holds at most 5,000 aliases (B0.3), and deleted ones count. One
     account holds at most its *per-account alias limit*, deleted ones included. The edge refuses a claim
     beyond either limit.
4. **Who may sign,** enforced by the edge:

   | Change | Signature required |
   |---|---|
   | Create an account, with its first address | Owner key, or an admin under a delegation. If another account held the address, the next row applies |
   | Give an address to an account other than the last one that held it | Owner key only. A delegation cannot cover it. The grant carries `may_send` false, and the edge refuses it otherwise |
   | Set `may_send` to true | Owner key; or the holder's AIK, only for an alias it claimed itself, only where the owner-signed configuration allows it, and never for an address resolved through a catch-all. For a moved address, the last holder's AIK as well (below) |
   | Set `may_send` to false | The holder's AIK, or an owner key |
   | A catch-all, a domain, a reserved local part, a delegation | Owner key only |
   | Claim an address the edge has never routed, as an alias | The AIK of the account that receives it |
   | Revive an address the same account held last; kill one's own alias; change its allowlist | The AIK of that account |
   | Stop mail for an address | No signature. The vault may always stop mail; it may never redirect it. |
   | Suspend an account | No signature. It does not change routing: mail for the account's addresses is still accepted, sealed to the member's keys and stored (ADR-017 point 8). To refuse mail for an address, use a stop |

   *Sending from a moved address.* In V1 the edge accepts `may_send` true on an address whose last holder
   was another account only if that last holder's AIK also signed the grant. Without that signature the
   address stays receive-only in its new account. This holds for every later grant for the address. An
   owner key alone is not enough.

   *Members and `may_send`.* When the owner-signed configuration is silent, a member may not set
   `may_send` to true. A claim that the catch-all's account signs for an address under its own catch-all
   (point 3) carries `may_send` false. Reviving an address follows the `may_send` rows like any other
   grant, so a member cannot turn a receive-only address that an owner assigned into a sending one.

5. **The edge never forgets a holder.** Stopping an address deletes nothing. For every address it has
   ever routed, the edge keeps the last account and the highest serial, for the life of the install,
   rebuilt after a loss as point 9 describes. An address is routed when a grant names it. Mail delivered
   through a catch-all creates no holder record. An
   address is "never routed" only when no such record exists. A stop by the vault is a flag, not a grant:
   it halts mail and changes no record, and lifting it restores the same account. It travels at once in a
   stop frame, and in every snapshot. A stop is lifted only by an explicit lift. A snapshot that omits a
   stop the edge holds does not lift it; the edge reports the difference in its receipt and to the
   operator.
   So removing a route and then claiming the address fails: the address still belongs to its last
   holder, and only that account's AIK can revive it, or an owner key move it.
6. **Delegation, with limits.** `{admin_account_uuid, scope, expires, serial}`, signed by an owner key
   under the label `inkfoldmail/v1/sig/delegation`, valid for at most 90 days. The scope may allow
   creating member accounts. It never covers giving an address to an account other than the last one that
   held it, setting `may_send` to true, a reserved local part, a catch-all, a domain or another
   delegation. An `account` grant signed under a delegation therefore carries `may_send` false. A
   delegated admin signs with the AIK of the admin account, which every device of that admin holds, a
   stolen one included. A delegation ends at its expiry, with a higher serial and an empty scope, or when
   a roster removes the owner key that signed it. Without one, an admin's request waits for an owner's
   device to sign it. In a household the owner is the admin, so this is one confirmation on their phone.
7. **A signer's later rotation does not undo a grant.** The edge verifies a grant when it arrives: an
   owner signature against the current roster, an AIK signature against the current pin. A grant is
   accepted if its signer is in the current roster or is the current pin, whatever `signer_ref` says. An
   accepted grant stays valid when that key is later replaced. A delegation does not: it ends when a
   roster removes the key that signed it (point 6). `signer_ref` is used only in a rebuild. There a grant
   is verified again against the roster chain or the account's pin chain, at the position `signer_ref`
   names. A confirmation made in a rebuild is never verified at that position (point 9).
8. **The routing snapshot is the carrier** (ADR-016), signed by the vault with the install identity key
   under the label `inkfoldmail/v1/sig/routing-snapshot`. Its contents are those of ADR-016 point 1: the
   grants with their addresses, each account's pin and KeyBundle, stop flags, each account's quota state,
   a version and an expiry. It also carries the minimum client version.
   It replaces the Directory, and it does not decide where mail goes or which domains are served. The
   route table is cumulative: leaving an address out of a snapshot changes nothing. Changes between
   snapshots travel at once, as single grants and stop frames, and the edge acknowledges them.

   After a vault restore the edge is the side with the newer state. From the moment the vault says it was
   restored until the owner-signed lift, the edge keeps its own table, accepts no snapshot content that
   lowers a serial or a version or removes a stop, and answers `451` for every address on which the two
   tables still differ (ADR-007 point 8).
9. **Reply codes.** An address that is killed or stopped, or that has no holder record in a domain with no
   catch-all, gets `550 5.1.1`, as today. ADR-016 carries the full table of answers, for each kind of
   recipient in each state. During a rebuild (after a re-key or the loss of the edge's volume) the edge
   does not yet know which addresses exist, so every address without a verified grant gets `451 4.3.0`, never `550`,
   until an owner has signed the restored table against the copy their client holds, exactly as for
   pins (ADR-001, point 7). That copy was checked against an edge-signed head before the loss, so the
   vault cannot have removed a holder from it.

   The edge refuses member-signed claims after a rebuild, because a vault that withholds old grants could
   make a held address look unclaimed. It refuses them until every account in the owner-signed list has
   completed a receipt check, or for 7 days (starting value, judgment). An owner key may sign a claim
   meanwhile.

   A restored route is treated by case, as a pin is (ADR-001 point 7):
   - *It matches the list:* it is served again at once.
   - *It is in the list, and no grant for it was replayed:* it gets `451`. It is never resolved through the
     catch-all and cannot be claimed.
   - *It is behind the list* (a lower serial): no device can release it. It stays at `451` until the missing
     grant is supplied.
   - *It is newer than the list:* it stays at `451` until it is confirmed. The confirmation must be signed
     by a key in the current roster or by the account's current AIK, never by a key at the position
     `signer_ref` names. A key that was replaced cannot confirm.
   - *It is missing from the list:* a device of the account releases it only after 24 hours in which no
     other claim for it arrives (starting value, judgment).

   If the list the owner signs is older than the *list age limit* of ADR-001 point 7, every record is
   treated as newer than the list. What remains: a change made after the owner's last daily check can
   still be cut off.

10. **A reassignment never moves mail that is already accepted.** It applies to mail the edge accepts
    after installing it. The holder of a message is the one at the time of its commit record (ADR-019).
    Mail in the spool goes to the account it was accepted for. After any loss of contact longer than 36
    hours the edge reconciles in the order of ADR-016 point 8. First it installs every stop, revocation
    and grant that does not move an address to another account. For an address that a grant moves, it
    installs the move once no record committed before the reconnection remains spooled for that address's
    previous account, or once those records have failed for good. It reports held moves to the vault. The
    gate is per address and its previous account, so one full mailbox does not block every reassignment.
    A move is any of these: an `address` grant that names a new holder; setting, clearing or moving a
    catch-all; an `account` grant whose first address another account held; retiring a domain.
11. **A member can see their own routes.** The receipt of ADR-001 carries `routes_head`: the count and
    hash of, for each address and catch-all whose holder is the asking account, its commitment, its
    highest serial, its state, its stop flag and `may_send`. A client warns when a serial is higher than
    it last saw and it did not sign the change. A move away and back raises the serial twice, so it
    shows. A client therefore notices within a day when one of its addresses has been moved.

**What a compromised vault can still do:** delay or drop mail, stop mail for an address, see routing
metadata, withhold updates until a KeyBundle expires (ADR-002), and lie in its own audit feed. It cannot
read new mail or old mail, and it cannot send an address's mail to another account.

**Numbers still to set**

- *Per-account alias limit* (point 3), deleted aliases included. A claim beyond it is refused. Set from
  the number of aliases, deleted ones included, that each account holds in the pilot.
- *List age limit* (point 9). Beyond it, every record is treated as newer than the list. Set with ADR-001
  point 7, from the age of the newest matched list that owner clients hold in the pilot.

## Alternatives

- **Accept the risk,** as the review did. No extra work. A vault compromise then silently yields new mail
  for any address, which is most of what INV-16 was added to prevent.
- **Detect, don't prevent.** Clients ask the edge, through the vault, for a signed and fresh statement of
  where their own addresses route. This catches a standing reroute. It does not catch one that lasts five
  minutes between checks.
- **Owner signature on every change,** the merge author's proposal taken literally. Sound, but it removes
  self-service aliases.
- **Commit grants to the edge's keyed hash** (this record's first draft). Every grant then has to be
  signed again after each lookup-key rotation, by the owner and by every member's device, and until they
  are, mail bounces permanently.
- **Let an owner key allow sending from a moved address.** Rejected by the CTO (H32). In the two-account
  pilot the administrator is the owner, so this would let the administrator send as the other member,
  which demonstration 3 forbids. It is a two-way door: the rule can be relaxed later without changing a
  format.

## Consequences

- **Scope.** New contract elements at M0: the grant types, their EVP carriage, the route table and its
  permanent holder records in the pin store, and grants in `Address/set` and `Alias/set`. About one large
  task card on the edge and the vault, plus signing prompts in the client. This is the main cost.
- **An owner must be reachable** to create accounts, unless they delegated that, and always to move an
  address to another account. The admin guide must say so.
- **An alias address is never recycled to another member** without an owner. A member who deletes an
  alias leaves a record that keeps the address theirs. That is the point, and it also means the holder
  table only grows. It stays small, because deleted aliases count toward the 5,000 (point 3).
- **The address lookup key is the edge's own.** It is not in the snapshot, and members and the
  vault do not hold it (finding AF-06). Monthly lookup-key rotation becomes possible again, and cheap.
- **The edge sees addresses in clear when grants arrive.** It already sees them at every `RCPT`.
- **On a single host,** grants protect against a compromise of the vault's user account, not against
  root on the host (ADR-012).
- Tests, each refused: a route with no grant; a grant with a lower serial; a reassignment signed by the
  receiving account instead of the owner; a claim on an address that is assigned; a claim on an address
  the vault has just stopped (remove-then-claim); a claim on a tagged or a reserved address; a claim under
  a catch-all; a delegated grant that moves any address or is past its expiry. And one accepted
  case: after a re-key the same grants rebuild the table, with `451` and no `550` in between.
- More tests, from the second review.
  - *Grants, each refused:* a grant that moves an address with `may_send` true; a later grant that sets
    `may_send` true on a moved address with an owner key alone; `may_send` true signed by the holder's AIK
    for an alias an owner assigned, for an address under a catch-all, or with a silent configuration; an
    `account` grant under a delegation with `may_send` true; a serial more than 1,000 above the one held; an
    equal serial with different content; a `kind` other than `primary` or `alias`; an address in a domain
    that is not active; an alias beyond a limit of point 3, deleted ones counted; a grant whose `type` or
    `serial` was changed after signing; a grant under a delegation whose signer a roster has removed.
  - *Grants, accepted:* `may_send` true on a moved address when the last holder's AIK also signed; a grant
    signed again above the serial that a refusal carried; a grant whose `signer_ref` is old and whose
    signer is still in the current roster.
  - *Catch-all:* mail for a killed or stopped address gets `550 5.1.1`, and mail for an expired or
    unverified one, or one without a valid KeyBundle, gets `451`. None of it reaches the catch-all account.
    Mail through a catch-all creates no holder record. A member's claim in a domain whose catch-all was
    cleared or moved is refused.
  - *Stops and suspension:* a snapshot that omits a stop does not lift it, and the difference is reported. A
    snapshot that omits an address changes nothing. A suspended account still receives.
  - *Moves:* after more than 36 hours without contact, a move waits for the previous account's records and
    is reported as held, while a move of another address goes through. An address moved away and back
    between two receipt checks raises the member's warning.
  - *Rebuild:* a member's claim is refused while point 9 says so. An address in the list with no replayed
    grant gets `451`. A route behind the list is not released by any device. A confirmation signed by a
    removed owner key or a replaced AIK is refused. A route missing from the list is not released before 24
    hours, or while another claim for it has arrived.

## Revisit trigger

The cryptographer's review; the first install with several admins; any plan to let the vault add routes
on its own, for example an automated alias service.
