# ADR-013: Rerouting by a compromised vault

- Status: Proposed (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
  It adds scope to the M0 contracts, so it should be decided before they are drafted.
- Resolves: spec Appendix E, item E-13. Related: ADR-001, ADR-003, ADR-012, ADR-014.
- Date: 2026-12-28. Amended the same day after the independent review (R-02, R-03, R-10, R-34). Revised the same day for the CEO's architecture decision.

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
   label `inkfoldmail/v1/sig/route-grant`. `serial` rises with every change to the same address or
   domain; the edge keeps the highest and rejects a lower one. `signer_ref` is the roster serial
   (ADR-014) or the pin-chain length (ADR-001) the signature was made under. The types:

   | Type | Body | Use |
   |---|---|---|
   | `account` | `{account_uuid, addr_commit, salt, invite_pub, role, expires}` | Creates an account with its first address. This is the invite authorisation of ADR-001. |
   | `address` | `{addr_commit, salt, account_uuid, kind, state, may_send}` | Assigns, kills or revives one address, and says whether its account may send from it (ADR-018). |
   | `allowlist` | `{addr_commit, salt, account_uuid, senders}` | The allowed senders of an alias: at most 64 commitments. |
   | `catch-all` | `{domain, account_uuid}` | Sets or clears a domain's catch-all. Reception only: it never gives permission to send. |
   | `domain` | `{domain, state}` | Adds or retires a domain. |
   | `delegation` | point 5 | Lets an admin sign some grants. |

2. **Address commitments survive an edge re-key.** `addr_commit = SHA-256(salt ‖ LP(address))`, over the
   normalised address, with a random 16-byte `salt` beside it in the grant body. The vault sends each grant
   together with its address. The edge checks the commitment and then indexes the address under a lookup
   key of its own, which only `edge-keyd` holds and which the edge may change whenever it likes. A
   re-key rebuilds the index from the same grants. Nobody signs anything again.
3. **Address rules, enforced by the edge.**
   - *Resolution order:* strip the `+tag`, then look for an exact match, then use the domain's catch-all.
     A tagged address is never a route of its own, so nobody can claim one.
   - *Reserved local parts:* `postmaster`, `abuse`, `admin`, `administrator`, `hostmaster`, `webmaster`,
     `root`, `security` and `mailer-daemon`. A grant for one of these needs an owner key. Certificate
     authorities accept mail to several of them as proof of control over the domain.
   - *Under a catch-all,* no address counts as unclaimed. A claim there needs an owner key or the AIK of
     the catch-all's account.
4. **Who may sign,** enforced by the edge:

   | Change | Signature required |
   |---|---|
   | Create an account, with its first address | Owner key, or an admin under a delegation |
   | Give an address to an account other than the last one that held it | Owner key, or an admin under a delegation |
   | A catch-all, a domain, a reserved local part, a delegation | Owner key only |
   | Claim an address the edge has never routed, as an alias | The AIK of the account that receives it |
   | Revive an address the same account held last; kill one's own alias; change its allowlist | The AIK of that account |
   | Stop mail for an address, or suspend an account | No signature. The vault may always stop mail; it may never redirect it. |

5. **The edge never forgets a holder.** Stopping an address deletes nothing. For every address it has
   ever routed, the edge keeps the last account and the highest serial, for the life of the install. An
   address is "never routed" only when no such record exists. A stop by the vault is a flag in the
   Directory, not a grant: it halts mail and changes no record, and lifting it restores the same account.
   So removing a route and then claiming the address fails: the address still belongs to its last
   holder, and only that account's AIK can revive it, or an owner key move it.
6. **Delegation, with limits.** `{admin_account_uuid, scope, expires, serial}`, signed by an owner key,
   valid for at most 90 days. The scope may allow creating member accounts and moving addresses between
   member accounts. It never covers an address of an owner's account, a reserved local part, a catch-all,
   a domain or another delegation. A delegation ends at its expiry or with a higher serial and an empty
   scope. Without one, an admin's request waits for an owner's device to sign it. In a household the
   owner is the admin, so this is one confirmation on their phone.
7. **A signer's later rotation does not undo a grant.** The edge verifies a grant when it arrives: an
   owner signature against the current roster, an AIK signature against the current pin. An accepted
   grant stays valid when that key is later replaced. In a rebuild it is verified again against the
   roster chain or the account's pin chain, at the position `signer_ref` names.
8. **The routing snapshot is the carrier** (ADR-016), signed by the vault: version, expiry, the minimum
   client version, stop flags, and the grants with their addresses. It replaces the Directory, and it
   does not decide where mail goes or which domains are served.
9. **Reply codes.** An address that is killed, stopped, or not in the table at all gets `550 5.1.1`, as
   today. During a rebuild (after a re-key or the loss of the edge's volume) the edge does not yet know
   which addresses exist, so every address without a verified grant gets `451 4.3.0`, never `550`,
   until an owner has signed the restored table against the copy their client holds, exactly as for
   pins (ADR-001, point 7). That copy was checked against an edge-signed head before the loss, so the
   vault cannot have removed a holder from it. Until then the edge also refuses member-signed claims,
   because a vault that withholds old grants could make a held address look unclaimed. A grant newer
   than the owner's copy waits for its signer to confirm it.

10. **A reassignment never moves mail that is already accepted.** It applies to mail the edge accepts
    after installing it. Mail in the spool goes to the account it was accepted for. After an outage the
    edge accepts a reassignment only once it has installed every revocation the vault holds and has
    delivered its spool (ADR-016, point 8).
11. **A member can see their own routes.** The receipt of ADR-001 carries the count and hash of the
    addresses routed to the asking account, so a client notices within a day when one of its addresses
    has been moved.

**What a compromised vault can still do:** delay or drop mail, stop mail for an address, see routing
metadata, withhold updates until a KeyBundle expires (ADR-002), and lie in its own audit feed. It cannot
read new mail or old mail, and it cannot send an address's mail to another account.

## Alternatives

- **Accept the risk,** as the review did. No extra work. A vault compromise then silently yields new mail
  for any address, which is most of what INV-16 was added to prevent.
- **Detect, don't prevent.** Clients ask the edge, through the vault, for a signed and fresh statement of
  where their own addresses route. This catches a standing reroute. It does not catch one that lasts five
  minutes between checks.
- **Owner signature on every change,** the merge author's proposal taken literally. Sound, but it removes
  self-service aliases.
- **Commit grants to the edge's keyed hash** (this record's first draft). Every grant then has to be
  signed again after an edge re-key, by the owner and by every member's device, and until they are, mail
  bounces permanently.

## Consequences

- **Scope.** New contract elements at M0: the grant types, their EVP carriage, the route table and its
  permanent holder records in the pin store, and grants in `Address/set` and `Alias/set`. About one large
  task card on the edge and the vault, plus signing prompts in the client. This is the main cost.
- **An owner must be reachable** to create accounts and reassign addresses, unless they delegated. The
  admin guide must say so.
- **An alias address is never recycled to another member** without an owner. A member who deletes an
  alias leaves a record that keeps the address theirs. That is the point, and it also means the holder
  table only grows: at the 5,000-alias ceiling it is small, but the limit on aliases must count deleted
  ones or be paired with a cap on records.
- **The address lookup key is the edge's own.** It is no longer in the Directory, and members and the
  vault do not hold it (finding AF-06). Monthly rotation becomes possible again, and cheap.
- **The edge sees addresses in clear when grants arrive.** It already sees them at every `RCPT`.
- **On a single host,** grants protect against a compromise of the vault's user account, not against
  root on the host (ADR-012).
- Tests, each refused: a route with no grant; a grant with a lower serial; a reassignment signed by the
  receiving account instead of the owner; a claim on an address that is assigned; a claim on an address
  the vault has just stopped (remove-then-claim); a claim on a tagged or a reserved address; a claim under
  a catch-all; a delegated grant that moves an owner's address or is past its expiry. And one accepted
  case: after a re-key the same grants rebuild the table, with `451` and no `550` in between.

## Revisit trigger

The cryptographer's review; the first install with several admins; any plan to let the vault add routes
on its own, for example an automated alias service.
