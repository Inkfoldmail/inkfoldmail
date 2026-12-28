# ADR-013: Rerouting by a compromised vault

- Status: Proposed (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
  It adds scope to the M0 contracts, so it should be decided before they are drafted.
- Resolves: spec Appendix E, item E-13. Related: ADR-001, ADR-003, ADR-012, ADR-014.
- Date: 2026-12-28. Amended the same day after the independent review (R-02, R-03, R-10, R-34). Revised the same day for the CEO's architecture decision. Amended
  on 2026-12-28 after the second review: RT-01, RT-02, RT-03, RT-04, RT-08, RT-09, RT-10, RT-11, RT-12,
  RT-15, RC-01, RC-14, RC-18, SG-01, SG-05, SG-08, SG-11, SG-12, SG-16, SG-19, ST-06, ST-18, RS-03,
  RS-04, RS-13, RS-15, RS-17, FX-01 to FX-12, FX-19, FX-30, FX-32, FX-38, FX-39,
  FX-42 to FX-44, FX-51 to FX-55, FX-60.

> **Not sound yet (2026-12-28).** An independent review of this record after its fixes
> (`spec/review/second-review/fix-review-identity.md`, findings VA-01 to VA-25) found that the rules for
> an edge rebuild, for a delayed roster and for first setup do not hold. Those rules are being designed
> again. Do not build on them; the rules for normal running stand.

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

1. **Typed grants.** Every grant is `{v, install_id, type, serial, signer, signer_ref, body, sig}`,
   signed under the label `inkfoldmail/v1/sig/route-grant`. A grant may carry one optional field more: a
   release, which has the label `inkfoldmail/v1/sig/send-release` and which point 4 defines. A delegation
   has a label of its own (point 6). Every signature follows ADR-003 point 2: the label, then the fields,
   each with its own length prefix, covering every field except `sig` and including `install_id`. Where
   another object names the hash of a grant, the hash is taken over the signed bytes, the label and the
   fields, without the signature. `serial` rises with every change to the same address or domain; the
   edge keeps the highest and rejects a lower one. It also rejects a serial more than 1,000 above the one
   it holds, so that nobody can jump the counter to its maximum and lock the address, and an equal serial
   unless the grant is byte-identical. A rejected grant's refusal carries the highest serial the edge
   holds for that address, and the signer signs again above it. `signer_ref` is the roster serial
   (ADR-014) or the pin-chain length (ADR-001) the signature was made under. The types:

   | Type | Body | Use |
   |---|---|---|
   | `account` | `{account_uuid, addr_commit, salt, invite_pub, role, expires, may_send}` | Creates an account with its first address, and says whether the account may send from it. This is the invite authorisation of ADR-001. |
   | `address` | `{addr_commit, salt, account_uuid, kind, state, may_send}` | Assigns, kills or revives one address, and says whether its account may send from it (ADR-018). `kind` is `primary` or `alias`; any other value is refused. |
   | `allowlist` | `{addr_commit, salt, account_uuid, senders}` | The allowed senders of an alias: at most 64 commitments. |
   | `catch-all` | `{domain, account_uuid}` | Sets or clears a domain's catch-all. Reception only: it never gives permission to send. |
   | `domain` | `{domain, state}` | Adds or retires a domain. |
   | `delegation` | point 6 | Lets an admin sign some grants. |

2. **Address commitments survive a lookup-key rotation.** `addr_commit = SHA-256(salt ‖ LP(address))`,
   over the normalised address, with a random 16-byte `salt` beside it in the grant body. The vault sends
   each grant together with its address. The edge checks the commitment and then indexes the address
   under a lookup key of its own, which only `edge-keyd` holds and which the edge may change whenever it
   likes. This change is called *lookup-key rotation*. It rebuilds the index from the same grants. Nobody
   signs anything again. It is not an edge re-key, which point 9 covers.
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
   - *Under a catch-all,* no address counts as unclaimed. A claim of an address in a domain that has, or
     ever had, a catch-all needs an owner key, whoever asks. The claim takes mail that the catch-all's
     account was receiving. This covers the catch-all's own account, and an `account` grant for a first
     address in such a domain, which a delegation then cannot sign.
   - *Limits on aliases.* An install holds at most 5,000 aliases (B0.3), and deleted ones count. One
     account holds at most its *per-account alias limit*, deleted ones included. The edge refuses a claim
     beyond either limit.
4. **Who may sign,** enforced by the edge:

   | Change | Signature required |
   |---|---|
   | Create an account, with its first address | Owner key, or an admin under a delegation. Owner key only, if the domain has, or ever had, a catch-all (point 3). If another account held the address, the next row applies |
   | Give an address to an account other than the last one that held it | Owner key only. A delegation cannot cover it. The grant carries `may_send` false, and the edge refuses it otherwise. Two exceptions: an address moved back to the account that is its `send_holder`, and a grant that carries the release (below) |
   | Set `may_send` to true | Owner key; or the holder's AIK, only for an alias it claimed itself, only where the owner-signed configuration allows it, and never for an address resolved through a catch-all; or an admin under a delegation, only in an `account` grant whose first address has no holder record and never had one. In every case the `send_holder` rule below applies as well |
   | Set `may_send` to false | The holder's AIK, or an owner key |
   | A catch-all, a domain, a reserved local part, a delegation | Owner key only |
   | Claim an address the edge has never routed, as an alias | The AIK of the account that receives it. Owner key only, if the domain has, or ever had, a catch-all (point 3) |
   | Revive an address the same account held last; kill one's own alias; change its allowlist | The AIK of that account |
   | Stop mail for an address | No signature. The vault may always stop mail; it may never redirect it. |
   | Suspend an account | No signature. It does not change routing: mail for the account's addresses is still accepted, sealed to the member's keys and stored (ADR-017 point 8). To refuse mail for an address, use a stop |

   *Sending from a moved address.* Each holder record has a field `send_holder`: the account that holds the
   say over sending from the address. It is the first account the address was given to, whether or not that
   account may send. It changes only when the edge accepts a grant that carries a release, and it then
   becomes that grant's account. Moving the address, changing `may_send`, killing it and reviving it leave
   `send_holder` as it is. The edge accepts `may_send` true for an account only if that account is
   `send_holder`, or the grant carries a release from the account that is `send_holder`. An owner key alone
   is not enough. Without a release the address stays receive-only in its new account. The grant that moves
   an address back to its `send_holder` may itself carry `may_send` true.

   *Sending as another member* means sending from an address whose holder is another account, or whose
   `send_holder` is another account.

   *The release* is `{label, install_id, addr_commit, from_account, to_account, serial}` under
   `inkfoldmail/v1/sig/send-release`, signed by the AIK at the head of `from_account`'s pin chain as the
   edge holds it. `serial` is the serial of the grant the release travels in, so one release serves one
   grant. The client asks for the password before it signs a release. The vault relays a release only on
   a connection that has completed a password login, as for a device link (ADR-009).

   The rule holds in these cases:
   - *A second owner-signed grant* that sets `may_send` to true after a move is refused, because
     `send_holder` is still the earlier account.
   - *An alias that only received.* One member held it receive-only, and an owner moves it to another
     account. `send_holder` is still the first member, so the new account cannot send from it without that
     member's release.
   - *A move away and back.* The address returns to the account that is `send_holder`, which may send again
     with nobody else's signature. The account in between never becomes `send_holder` without a release.
   - *A vault restore.* `send_holder` lives on the edge, and the edge keeps its own table until the lift
     (point 8).
   - *An edge rebuild.* The owner's list carries `may_send` and `send_holder` for every holder record
     (point 9). The signing tool takes them from the receipt that matched.

   *Members and `may_send`.* When the owner-signed configuration is silent, a member may not set
   `may_send` to true. Reviving an address follows the `may_send` rows like any other grant, so a member
   cannot turn a receive-only address that an owner assigned into a sending one.

5. **The edge never forgets a holder.** Stopping an address deletes nothing. For every address it has
   ever routed, the edge keeps a holder record for the life of the install, rebuilt after a loss as point
   9 describes. The record holds the last account, the highest serial, the state, the stop flag,
   `may_send` and `send_holder` (point 4). An address is routed when a grant names it. Mail delivered
   through a catch-all creates no holder record. An address is "never routed" only when no such record
   exists. A stop by the vault is a flag, not a grant: it halts mail and changes no holder, and lifting
   it restores the same account. It travels at once in a stop frame, and in every snapshot. A stop is
   lifted only by an explicit lift. A snapshot that omits a stop the edge holds does not lift it; the
   edge reports the difference in its receipt and to the operator. So removing a route and then claiming
   the address fails: the address still belongs to its last holder, and only that account's AIK can
   revive it, or an owner key move it.
6. **Delegation, with limits.** `{install_id, admin_account_uuid, scope, expires, serial}`, signed by an
   owner key under the label `inkfoldmail/v1/sig/delegation`, valid for at most 90 days. The scope may
   allow creating member accounts. The `account` grant may carry `may_send` true for a first address that
   has no holder record and never had one: such an address was never another member's. A delegation never
   covers giving an address to an account other than the last one that held it, an address in a domain
   that has, or ever had, a catch-all, setting `may_send` to true in any other case, a reserved local
   part, a catch-all, a domain or another delegation. A delegated admin signs with the AIK of the admin
   account, which every device of that admin holds, a stolen one included. A delegation ends at its
   expiry, with a higher serial and an empty scope, or when a roster removes the owner key that signed
   it. Without one, an admin's request waits for an owner's device to sign it. In a household the owner
   is the admin, so this is one confirmation on their phone.
7. **A signer's later rotation does not undo a grant.** The edge verifies a grant when it arrives: an
   owner signature against the current roster, an AIK signature against the current pin. A grant is
   accepted if its signer is in the current roster or is the current pin, whatever `signer_ref` says. An
   accepted grant stays valid when that key is later replaced. A delegation does not: it ends when a
   roster removes the key that signed it (point 6). A grant is judged when the edge first verifies it. If
   the delegation it was signed under later expires or ends, records already installed stay. After a
   rebuild the owner's list vouches for them. `signer_ref` is used only in a rebuild. There a grant that
   the list vouches for is verified again against the roster chain or the account's pin chain, at the
   position `signer_ref` names. Any other grant needs a current key (point 9). A confirmation made in a
   rebuild is never verified at that position (point 9).
8. **The routing snapshot is the carrier** (ADR-016), signed by the vault with the install identity key
   under the label `inkfoldmail/v1/sig/routing-snapshot`. Its contents are those of ADR-016 point 1: the
   grants for every address, each account's pin and KeyBundle, stop flags, suspensions, each account's
   "mailbox full" flag (ADR-019 point 3), the minimum client version, a version and an expiry 16 days
   after issue.
   It replaces the Directory, and it does not decide where mail goes or which domains are served. The
   route table is cumulative: leaving an address out of a snapshot changes nothing. Changes between
   snapshots travel at once, as single grants and stop frames, and the edge acknowledges them. A route
   change is done when the edge has acknowledged it. Until then the vault reports it as pending and the
   client shows it so. An alias made while the edge is out of reach is not yet in use.

   After a vault restore the edge is the side with the newer state. From the moment the vault says it was
   restored until the owner-signed lift, the edge keeps its own table, accepts no snapshot content that
   lowers a serial or a version or removes a stop, and answers `451` for every address on which the two
   tables still differ (ADR-007 point 8).
9. **Reply codes.** An address that is killed or stopped, or that has no holder record in a domain with
   no catch-all, gets `550 5.1.1`, as today. ADR-016 carries the full table of answers, for each kind of
   recipient in each state. During a rebuild (after a re-key or the loss of the edge's volume) the edge
   does not yet know which addresses exist, so every address without a verified grant gets `451 4.3.0`,
   never `550`, until an owner has signed the restored table against the copy their client holds, exactly
   as for pins (ADR-001, point 7). That copy was checked against an edge-signed head before the loss, so
   the vault cannot have removed a holder from it.

   During a rebuild the edge has no authority for the install (ADR-016 point 10). It accepts only what the
   rebuild itself consists of: the owner's list, replayed grants and chain links, confirmations, resets,
   KeyBundles and device lists, and grants signed by an owner key in the current roster. It refuses new
   claims signed by a member or under a delegation, because a vault that withholds old grants could make a
   held address look unclaimed. It refuses them until every account in the owner-signed list has completed
   a receipt check, or for 7 days (starting value, judgment). It relays no submission for an account until
   that account is released.

   The owner's list covers every kind of record an owner key can sign, each with its serial and its state,
   ended ones included:
   - each holder record, as `(addr_commit, salt, account_uuid, serial, state, stop, may_send,
     send_holder)`. Stops on routes therefore survive a rebuild without the vault's help;
   - each domain: whether it is served or retired, the catch-all's account and serial if it has one, and
     whether it ever had one;
   - each delegation, in force or ended.

   A replayed grant whose serial is not above the list's serial for the same record is refused, unless it
   is the very grant the list describes. So an old catch-all grant or an ended delegation cannot be
   brought back, and a domain's catch-all history cannot be hidden. "Not in the list" then means made
   after the list. Suspensions are not in the list. The vault's word sets and lifts one, so the vault
   sends them again after a rebuild.

   A restored holder record is treated by case:
   - *In the list, and the vault replays its grant:* it is installed.
   - *In the list, with no replayed grant:* it gets `451`. It is never resolved through the catch-all and
     cannot be claimed.
   - *Not in the list, signed by an owner key:* it is installed at once.
   - *Not in the list, signed by a member or under a delegation:* it is held at `451` until every account
     in the list has completed a receipt check, or for 7 days (the same starting value). It is then
     installed only if no other grant for the same address arrived meanwhile. If one did, both stay held
     until an owner key signs. So a new claim cannot pass as an old grant by waiting.

   A grant that the list does not vouch for must be signed by a key in the current roster or by the
   account's current AIK, or be confirmed by one of them. This covers a grant that is not in the list and
   one with a higher serial than the list gives, which stays at `451` until then. It is never enough that
   the key was valid at the position `signer_ref` names. A key that was replaced cannot confirm.

   Pin chains follow rules of their own (ADR-001 point 7). The roster that the edge uses after a re-key is
   settled in ADR-014. What remains: a change made after the owner's last daily check can still be cut
   off.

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
    highest serial, its state, its stop flag and `may_send`. With the receipt the edge returns the entries
    behind that hash. The client recomputes the hash and compares the entries with its last copy. The
    per-account alias limit (point 3) bounds the list. The client warns on every difference it did not
    sign: a higher serial; a changed state, stop flag or `may_send`; and an address that is no longer in
    its list. A move away and back raises the serial twice, so it shows. A client therefore notices within
    a day when one of its addresses has been moved.

**What a compromised vault can still do:** delay or drop mail, stop mail for an address, see routing
metadata, withhold updates until a KeyBundle expires (ADR-002), and lie in its own audit feed. It cannot
read new mail or old mail, and it cannot send an address's mail to another account.

**Numbers still to set**

- *Per-account alias limit* (point 3), deleted aliases included. A claim beyond it is refused. Set from
  the number of aliases, deleted ones included, that each account holds in the pilot. Records are never
  deleted, so without this limit one account could use up the 5,000 for good.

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
  which demonstration 3 forbids. It is a two-way door: relaxing the rule later removes a check and no
  field.
- **Let a release take effect after a delay unless the earlier holder objects.** Rejected for V1 by the CTO
  (H42). It would cover the member who lost everything, but it would let an owner key send as a member who
  is away for the length of the delay. It is a two-way door. Revisit before primary mail, or before the
  first install that is not one household.
- **Let members claim aliases under a catch-all.** Rejected for V1 by the CTO (H44). It lets a member take
  any address whose mail the catch-all's account was receiving.
- **A reserved prefix for member aliases** in a domain with a catch-all. Rejected for V1 by the CTO
  (H44). It adds a rule to the routing format while it is being frozen.

## Consequences

- **Scope.** New contract elements at M0: the grant types, their EVP carriage, the route table and its
  permanent holder records in the pin store, and grants in `Address/set` and `Alias/set`. About one large
  task card on the edge and the vault, plus signing prompts in the client. This is the main cost.
- **An owner must be reachable** to create accounts, unless they delegated that, and always to move an
  address to another account or to claim one in a domain that has, or ever had, a catch-all. The admin
  guide must say so.
- **Hide-my-email aliases need a domain without a catch-all** (H44). In a domain that has, or ever had, a
  catch-all, a member cannot make an alias alone: each needs an owner key. That limits the aliases of FR-8
  to domains without a catch-all. It is a two-way door.
- **An address can lose its permission to send for good** (H42). When the account that is `send_holder` can
  no longer sign, because every device and the recovery words are lost, or because the member has left and
  will not sign, the address can still be given to another account to receive mail. It can never send again
  in V1. The onboarding text and the operator guide say so. They also say that an address meant to pass
  from one person to another is handed over with a release while the earlier holder can still sign.
- **Residuals of the `send_holder` rule.**
  - The owner's list is owner-signed. An owner who alters the signing tool and forces a rebuild of the edge
    can write a false `send_holder`. That takes control of the edge host as well as an owner key.
  - An address that was made, or moved, after the owner's last list is not vouched for by it. If the edge
    is rebuilt before the next list, an owner key working with a compromised vault can withhold the
    earlier grant and so rewrite `send_holder`. This is what point 9 already states, a change made after
    the owner's last daily check, and the daily list bounds it.
  - Whoever has root on the edge host can use the domain signing key directly and send as any address. No
    rule inside the edge software prevents that; it is the live edge compromise that the spec already lists
    among the risks it accepts. The rule binds an owner key, a delegation and the vault, and demonstration
    3 tests those.
  - A founded-again install is a new install with an empty store. Nothing carries `send_holder` over, and
    the owner assigns every address anew. That is the power the owner of a domain always has. At the
    re-anchor the client shows the member which addresses the account holds in the new install, and which
    it held before and no longer holds.
  - A release is signed with the AIK, so that a member who has lost the words but still has a device can
    hand an address to a new account of their own. Every device holds the AIK. An unlocked device in the
    wrong hands, together with an owner key, can therefore release and move that member's address, and a
    later reset does not undo it. Two things limit this: the password login of point 4, and the member's
    other devices, which warn at once (point 11).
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
  - *Grants, each refused:* a grant that moves an address with `may_send` true to an account that is not
    its `send_holder`; a second owner-signed grant that sets `may_send` true after a move, with no
    release; the same for an alias that its first holder held receive-only; a release relayed on a
    connection with no password login; a release signed by any account but the `send_holder`, for another
    address or account, or with another grant's serial; `may_send` true signed by the holder's AIK for an
    alias an owner assigned, for an address under a catch-all, or with a silent configuration; an
    `account` grant under a delegation for an address that has a holder record, or in a domain that has,
    or ever had, a catch-all; a serial more than 1,000 above the one held; an equal serial with different
    content; a `kind` other than `primary` or `alias`; an address in a domain that is not active; an
    alias beyond a limit of point 3, deleted ones counted; a grant whose `type` or `serial` was changed
    after signing; a grant made for another `install_id`; a grant that first arrives under a delegation
    that has expired or whose signer a roster has removed.
  - *Grants, accepted:* `may_send` true on a moved address with a release from its `send_holder`;
    `may_send` true for an address moved away and back to its `send_holder`, with no release; an
    `account` grant under a delegation with `may_send` true for an address that never had a holder; a
    record installed under a delegation that has since expired, which stays; a grant signed again above
    the serial that a refusal carried; a grant whose `signer_ref` is old and whose signer is still in the
    current roster.
  - *Catch-all:* mail for a killed or stopped address gets `550 5.1.1`, and mail for an expired or
    unverified one, or one without a valid KeyBundle, gets `451`. None of it reaches the catch-all account.
    Mail through a catch-all creates no holder record. A member's claim in a domain that has, or
    ever had, a catch-all is refused, the catch-all's own account included.
  - *Stops and suspension:* a snapshot that omits a stop does not lift it, and the difference is
    reported. A snapshot that omits an address changes nothing. A suspended account still receives. An
    alias made while the edge is out of reach shows as pending until the edge acknowledges it.
  - *Moves:* after more than 36 hours without contact, a move waits for the previous account's records
    and is reported as held, while a move of another address goes through. An address moved away and back
    between two receipt checks raises the member's warning, and so do a stop, a changed state or
    `may_send`, and a missing address.
  - *Vault restore:* a second owner-signed grant with `may_send` true and no release is refused before and
    after the lift.
  - *Rebuild:* a member's claim is refused while point 9 says so, and an owner-signed grant is accepted. An
    address in the list with no replayed grant, or with only an older one, gets `451`. A stop in the list
    holds although the vault does not send it. `send_holder` comes back from the list, so a second
    owner-signed grant with `may_send` true and no release is still refused. A member's grant that is not
    in the list is held, and stays held when another grant for the same address arrives. An old catch-all
    grant and an ended delegation are refused when replayed. A member's claim is refused in a domain whose
    catch-all was cleared before the rebuild, although the vault hides that it had one. A reset and a
    KeyBundle are accepted during the rebuild. A submission for an account that is not released is not
    relayed. A grant or a
    confirmation signed by a removed owner key or a replaced AIK is refused.

## Revisit trigger

The cryptographer's review; the first install with several admins; any plan to let the vault add routes
on its own, for example an automated alias service.
