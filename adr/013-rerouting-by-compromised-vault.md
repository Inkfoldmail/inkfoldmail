# ADR-013: Rerouting by a compromised vault

- Status: Proposed (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
  It adds scope to the M0 contracts, so it should be decided before they are drafted.
- Resolves: spec Appendix E, item E-13. Related: ADR-001, ADR-003, ADR-012.
- Date: 2026-12-28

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

## Decision

**The edge accepts a route only with a grant it can verify without trusting the vault.**

1. **Route grant.**
   `{v, addr_commit, account_uuid, kind, state, serial, signer, sig}`, signed under the label
   `inkfoldmail/v1/sig/route-grant`. `addr_commit` is the keyed hash of the normalised address that the
   edge already uses as its lookup key. `serial` rises with every change to that address. The edge keeps
   the highest serial per address in the pin store (ADR-001) and rejects a lower one.
2. **Who may sign,** enforced by the edge:

   | Change | Signature required |
   |---|---|
   | Create an account, with its first address | Owner key. This is the invite authorisation of ADR-001. |
   | Point an address that is already assigned at another account | Owner key |
   | Assign or change a catch-all, or add a domain | Owner key |
   | Claim an address that is assigned to nobody, as an alias | The AIK of the account that receives it |
   | Kill or revive one's own alias; change its sender allowlist | The AIK of the account that holds it |
   | Remove a route, or suspend an account | No signature. The vault may always stop mail; it may never redirect it. |

3. **Delegation.** An owner may sign a delegation that lets a named admin's AIK sign account creation for
   members and reassignment. Without one, an admin's request waits for an owner's device to sign it. In a
   household the owner is the admin, so this is one confirmation on their phone.
4. **The Directory stays,** signed by the vault, as the carrier: version, expiry, domains, the minimum
   client version, and the list of routes with their grants. It no longer decides where mail goes.
5. **A route with no valid grant** is treated as absent: `550 5.1.1` at `RCPT`, plus a vault alert and an
   entry in the edge audit chain.
6. **The lookup key becomes long-lived.** A grant commits to `addr_commit`, so the key under it cannot
   change monthly as B2.3 suggests for `dir_key`. It changes only when the edge is re-keyed, and every
   grant is then signed again. This key is held by owner and member devices, the vault and `edge-keyd`.

**What a compromised vault can still do:** delay or drop mail, see routing metadata, withhold updates
until a KeyBundle expires (ADR-002), and lie in its own audit feed. It cannot read new mail or old mail.

## Alternatives

- **Accept the risk,** as the review did. No extra work. A vault compromise then silently yields new mail
  for any address, which is most of what INV-16 was added to prevent.
- **Detect, don't prevent.** Clients ask the edge, through the vault, for a signed and fresh statement of
  where their own addresses route. This catches a standing reroute. It does not catch one that lasts five
  minutes between checks.
- **Owner signature on every change,** the merge author's proposal taken literally. Sound, but it removes
  self-service aliases.

## Consequences

- **Scope.** New contract elements at M0: the grant type, its EVP carriage, the route table in the pin
  store, and grants in `Address/set` and `Alias/set`. About one large task card on the edge and the
  vault, plus signing prompts in the client. This is the main cost.
- **An owner must be reachable** to create accounts and reassign addresses, unless they delegated. The
  admin guide must say so.
- **Monthly rotation of the address key goes away.** A live compromise of the edge reads the key in any
  case, so rotation protected little; the threat model should say this plainly.
- **Members hold the address key,** so a member can test whether a guessed address exists. The edge
  already answers that question to anyone on port 25 with a `550`.
- **On a single host** the grant is the only protection root cannot bypass (ADR-012).
- Tests: a route with no grant, a grant with a lower serial, a reassignment signed by the receiving
  account instead of the owner, and a claim on an address that is already assigned, all refused.

## Revisit trigger

The cryptographer's review; the first install with several admins; any plan to let the vault add routes
on its own, for example an automated alias service.
