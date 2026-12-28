# ADR-013: Rerouting by a compromised vault

- Status: Proposed (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
  It adds scope to the M0 contracts, so it should be decided before they are drafted.
- Resolves: spec Appendix E, item E-13. Related: ADR-001, ADR-003, ADR-012, ADR-014, ADR-016.
  Mechanisms: designs A, B and C in `spec/review/second-review/redesign/`.
- Date: 2026-12-28. Amended the same day after the independent review (R-02, R-03, R-10, R-34). Revised
  the same day for the CEO's architecture decision. Amended on 2026-12-28 after the second review:
  RT-01, RT-02, RT-03, RT-04, RT-08, RT-09, RT-10, RT-11, RT-12, RT-15, RC-01, RC-14, RC-18, SG-01,
  SG-05, SG-08, SG-11, SG-12, SG-16, SG-19, ST-06, ST-18, RS-03, RS-04, RS-13, RS-15, RS-17, FX-01 to
  FX-12, FX-19, FX-30, FX-32, FX-38, FX-39, FX-42 to FX-44, FX-51 to FX-55, FX-60. Points 1 and 4 to 9
  changed the same day from the redesigns (see "History").

> **Still open (2026-12-28).** The rules for an edge rebuild and the account end are rewritten from the
> redesigns. Do not build on these parts yet:
>
> - *Point 9, the rebuild list,* awaits the CEO (WA-10), and so does the `allowlist_serial` in the
>   owner's daily list (points 5 and 9; part 4).
> - *What reaches a host as a file* awaits the CEO (WB-09): the list of *point 9*, an account end by file in *point 4*,
>   and what an owner device hands to the vault in *point 6* (VA-14).
> - *Point 4, the account end,* rests on WA-10, part 1, for an end by the signers of the owners' list.
> - *Point 4, the exception for one absent member,* is **not in force**. It awaits the CEO (WA-10, part
>   3, and WB-09).
> - *Whether V1 has delegations and catch-alls* is the CEO's (points 3, 4, 6 and 9).
> - *Smaller:* VA-11, VA-12, VA-22 and VA-24 in part, VA-13, ZC-02, the label of the account end, and the
>   list under "Open".
>
> The rules for normal running stand.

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

1. **Typed grants.** Every grant is
   `{v, install_id, type, serial, seal_epoch, signer, signer_ref, body, sig}`, signed under the label
   `inkfoldmail/v1/sig/route-grant`. A grant may carry one optional field more: a release, which has the
   label `inkfoldmail/v1/sig/send-release` and which point 4 defines. A delegation has a label of its
   own (point 6). Every signature follows ADR-003 point 2: the label, then the fields, each with its own
   length prefix, covering every field except `sig` and including `install_id`. Where another object
   names the hash of a grant, the hash is taken over the signed bytes, the label and the fields, without
   the signature. `serial` rises with every change of its kind to the same address or domain; the edge
   keeps the highest and rejects a lower one. It also rejects a serial more than 1,000 above the one it
   holds, so that nobody can jump the counter to its maximum and lock the address, and an equal serial
   unless the grant is byte-identical. A rejected grant's refusal carries the highest serial the edge
   holds for that address, and the signer signs again above it. `signer_ref` is the roster serial
   (ADR-014) or the pin-chain length (ADR-001) the signature was made under.

   *A serial for each type.* For an address, `address_serial` counts `address` and `account` grants, and
   `allowlist_serial` counts `allowlist` grants. Neither moves the other. Zero in the second means that
   the alias has no filter. For a domain, `domain_serial` counts `domain` grants, and where V1 has
   catch-alls `catchall_serial` counts `catch-all` grants. So a filter is never lost, or brought back,
   by a change of the address.

   *`seal_epoch` tells a new grant from an old one replayed.* The signer takes the number from the
   owner-signed configuration. The *rebuild epoch* is the epoch the edge's list was signed for (ADR-001
   point 7). The edge accepts a grant, a release or a delegation only if it names an epoch from the
   rebuild epoch up to the edge's current epoch. So changing a seal key without a loss ends nothing.
   There is one exception: an `allowlist` grant from before a loss is taken if its serial is exactly
   the listed `allowlist_serial` and the AIK at the head of the account's live chain signed it. An app
   whose account was reset after the filter was made signs the filter again, with the next serial.
   Until the filter has arrived the alias answers `451`, so it never opens without it.

   The types:

   | Type | Body | Use |
   |---|---|---|
   | `account` | `{account_uuid, addr_commit, salt, invite_pub, role, expires, may_send}` | Creates an account with its first address, and says whether the account may send from it. This is the invite authorisation of ADR-001. |
   | `address` | `{addr_commit, salt, account_uuid, kind, state, may_send}` | Assigns, kills or revives one address, and says whether its account may send from it (ADR-018). `kind` is `primary` or `alias`; any other value is refused. |
   | `allowlist` | `{addr_commit, salt, account_uuid, senders}` | The allowed senders of an alias: at most 64 commitments. |
   | `catch-all` | `{domain, account_uuid}` | Sets or clears a domain's catch-all. Reception only: it never gives permission to send. Whether V1 has it is the CEO's (point 3). |
   | `domain` | `{domain, state}` | Adds or retires a domain. |
   | `delegation` | point 6 | Lets an admin sign some grants. Whether V1 has it is the CEO's (point 6). |

2. **Address commitments survive a lookup-key rotation.** `addr_commit = SHA-256(salt ‖ LP(address))`,
   over the normalised address, with a random 16-byte `salt` beside it in the grant body. The vault sends
   each grant together with its address. The edge checks the commitment and then indexes the address
   under a lookup key of its own, which only `edge-keyd` holds and which the edge may change whenever it
   likes. This change is called *lookup-key rotation*. It rebuilds the index from the same grants. Nobody
   signs anything again. It is not an edge rebuild, which point 9 covers.
   The edge keeps the text of each address for this. If a rebuilt edge lacks a text, point 9 says how it
   finds it.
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
     authorities accept mail to several of them as proof of control over the domain. No grant can give
     `mailer-daemon` `may_send` (ADR-018 point 9).
   - *Under a catch-all,* no address counts as unclaimed. A claim of an address in a domain that has, or
     ever had, a catch-all needs an owner key, whoever asks. The claim takes mail that the catch-all's
     account was receiving. This covers the catch-all's own account, and an `account` grant for a first
     address in such a domain, which a delegation then cannot sign.
   - *Whether V1 has catch-alls is the CEO's decision.* With them, the rules of this record on
     catch-alls hold, and the domain entry has the three catch-all fields of point 9. Without them, a
     domain has no catch-all, those rules and fields fall away, and an unknown address gets `550 5.1.1`
     once an install is open. Design A recommends "without" for the pilot. Nothing
     in the rebuild depends on the choice.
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
   | End an account for good | The threshold of owner keys. The account end (below) |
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

   *The release* is `{label, install_id, addr_commit, from_account, to_account, serial, seal_epoch}`
   under `inkfoldmail/v1/sig/send-release`, signed by the AIK at the head of `from_account`'s pin chain
   as the edge holds it. `serial` is the serial of the grant the release travels in, so one release
   serves one grant. Its `seal_epoch` follows the rule of point 1. Serials come back through the list,
   so without the epoch an unused release from before a loss would still fit a new grant. The client
   asks for the password before it signs a release. The vault relays a release only on a connection that
   has completed a password login, as for a device link (ADR-009). A compromised vault can skip the
   password check.

   The rule holds in these cases:
   - *A second owner-signed grant* that sets `may_send` to true after a move is refused, because
     `send_holder` is still the earlier account.
   - *An alias that only received.* One member held it receive-only, and an owner moves it to another
     account. `send_holder` is still the first member, so the new account cannot send from it without that
     member's release.
   - *A move away and back.* The address returns to the account that is `send_holder`, which may send again
     with nobody else's signature. The account in between never becomes `send_holder` without a release.
   - *A vault restore.* `send_holder` lives on the edge, and no choice at a lift can set it (point 8).
   - *An edge rebuild.* The owners' list carries `may_send` and `send_holder` for every address (point 9).
     The tool takes `send_holder` from a verified receipt, since no member or owner key signs it.

   *Members and `may_send`.* When the owner-signed configuration is silent, a member may not set
   `may_send` to true. Reviving an address follows the `may_send` rows like any other grant, so a member
   cannot turn a receive-only address that an owner assigned into a sending one. The edge knows which
   those are from `kind` and `assigned_by` in the holder record (point 5).

   *The account end.* One owner-signed record, `{install_id, account_uuid, chain_head, serial}`, under a
   label of its own (to be named in `spec/crypto.md`) and by the rule of ADR-003 point 2. It is usable
   at any time and is signed by the threshold, because nothing undoes it. An end by the signers of the owners' list
   rests on WA-10, part 1, where design A places it.
   - *What it does.* The account is *ended* for the life of the install. The edge keeps its chain. Every
     address it holds answers `550`, because its holder has ended and not through the stop flag. So the
     vault cannot lift that. An owner can move such an address to another account, where it is
     receive-only for good, since nobody can sign a release (H42). No `account` grant ever brings the
     account back.
   - *When the edge takes it.* `chain_head` must be the head the edge holds: that of the live chain, or
     the listed `head_hash` of a held account, which may be empty. Otherwise the edge refuses and
     returns the head it holds, and the owners sign again with the next `serial`. The signers must meet
     the threshold of the roster in force when the end arrives. The end names no roster. So if the
     roster changes first, the owners may have to sign again, and the tool names each such end. Another
     end for the same account changes nothing. The end names no epoch: an ended account stays ended
     after a loss.
   - *How it travels.* Through the vault like an owner-signed grant, or by file (ADR-014 point 6).
   - *Offboarding.* `Account/offboard` is complete only when the edge has acknowledged the end. An admin
     can start it, and an owner device signs the end. Until then the account is suspended, its addresses
     are stopped and the mailbox is kept (design C, section 3.7). With the end the edge may take "the
     account no longer exists" as final (ADR-019 point 7).

   > **Not in force: one absent member.** Awaits the CEO (WA-10), part 3, and awaits the CEO (WB-09).
   > The exception needs a "yes" to both, and to part 1 of WA-10.
   >
   > *On a "no" to either, and until both are answered,* a grant that names an account or an address
   > outside the edge's table is refused while the install is *rebuilding,* whoever signed it, by file
   > too. One member who gave no card then stops every new alias and account. The owner can end that
   > account, or rebuild again with the card.
   >
   > *On a "yes" to both,* while the install is *rebuilding* the edge takes such an `account` or `address`
   > grant if the threshold of owner keys signed it, under the roster in force, and it came in a file
   > placed on the edge. For an alias, the threshold's signature stands in the place of the receiving
   > account's AIK, and `assigned_by` is `owner`. The same grant through the vault is refused. It changes
   > no held account and no address in the table. The residual: the owners can give away an alias of the
   > absent member that nobody reported. The owner can move the alias back, but the member can send from it only
   > with a release. Design A, section 3, the box "Only if WA-10 and WB-09
   > are both yes", has the rest. Still open even then: how a serving vault learns of an alias added in
   > this way (design C, "Open after round 2", item 3).

5. **The edge never forgets a holder.** Stopping an address deletes nothing. For every address it has
   ever routed, the edge keeps a holder record for the life of the install, rebuilt after a loss as
   point 9 describes. The record is the *address entry*,
   `{addr_commit, salt, account_uuid, kind, assigned_by, address_serial, state, stop, may_send, send_holder, allowlist_serial}`.
   The same fields stand in four places: this record, the receipt (point 11), the owner's daily list and
   the rebuild list (ADR-001 point 7). The serial in the daily list awaits the CEO (WA-10, part 4).
   `assigned_by` says who gave the address to its present holder:
   `owner`, for an owner key or a delegation, or `holder`, for the member's own claim. A move by an
   owner sets it to `owner`. An address is routed when a grant names it, or an entry of the rebuild list
   does. Mail delivered through a catch-all creates no holder record. An address is "never routed" only
   when no such record exists. A stop by the vault is a flag, not a grant: it halts mail and changes no
   holder, and lifting it restores the same account. It travels at once in a stop frame, and in every
   snapshot. A stop is lifted only by an explicit lift. A snapshot that omits a stop the edge holds does
   not lift it; the edge reports the difference in its receipt and to the operator. So removing a route
   and then claiming the address fails: the address still belongs to its last holder, and only that
   account's AIK can revive it, or an owner key move it.
6. **Delegation, with limits.** Whether V1 has delegations is the CEO's decision. *Without them,* which
   design A recommends for the pilot, an owner key signs every new account, every request of an
   administrator goes to an owner device, and the rest of this point falls away. *With them:*
   `{install_id, admin_account_uuid, scope, expires, serial, seal_epoch}`, signed by an
   owner key under the label `inkfoldmail/v1/sig/delegation`, valid for at most 90 days. The scope may
   allow creating member accounts. The `account` grant may carry `may_send` true for a first address that
   has no holder record and never had one: such an address was never another member's. A delegation never
   covers giving an address to an account other than the last one that held it, an address in a domain
   that has, or ever had, a catch-all, setting `may_send` to true in any other case, a reserved local
   part, a catch-all, a domain or another delegation. A delegated admin signs with the AIK of the admin
   account, which every device of that admin holds, a stolen one included. A delegation ends at its
   expiry, with a higher serial and an empty scope, when a roster removes the owner key that signed
   it, or with an edge rebuild: none is in the list, and an owner signs a new one.

   *An admin's request that no delegation covers* waits for a signature on the owner device. The owner's
   mail app holds the request and writes it to a file. The owner device reads the file, shows in words
   what the signature will do, and signs. The signed grant goes back to the mail app, which sends it to
   the vault as an ordinary call (ADR-014 point 6). In a household the owner is the admin, and this is
   still a step on the owner device, which is not the daily phone.
7. **A signer's later rotation does not undo a grant.** The edge verifies a grant when it arrives: an
   owner signature against the current roster, an AIK signature against the current pin. A grant is
   accepted if its signer is in the current roster or is the current pin, whatever `signer_ref` says. An
   accepted grant stays valid when that key is later replaced. A delegation does not: it ends when a
   roster removes the key that signed it (point 6). A grant is judged when the edge first verifies it.
   If the delegation it was signed under later expires or ends, records already installed stay. After a
   rebuild the owners' list vouches for them.

   *`signer_ref` is not used by the edge.* The edge replays no old grant after a rebuild. The owner's
   tool uses it when it builds the list: it verifies each grant that a member's card or the owner device
   holds under the key at the place `signer_ref` names, in the card's chain or in the roster chain (point
   9).
8. **The routing snapshot is the carrier** (ADR-016), signed by the vault with the install identity key
   under the label `inkfoldmail/v1/sig/routing-snapshot`. Its contents are those of ADR-016 point 1: the
   grants for every address, each account's pin and KeyBundle, stop flags, suspensions, each account's
   "mailbox full" flag (ADR-019 point 3), the minimum client version, a version and an expiry 16 days
   after issue. It replaces the Directory, and it does not decide where mail goes or which domains are
   served. The route table is cumulative: leaving an address out of a snapshot changes nothing. Changes
   between snapshots travel at once, as single grants and stop frames, and the edge acknowledges them. A
   route change is done when the edge has acknowledged it. Until then the vault reports it as pending
   and the client shows it so. An alias made while the edge is out of reach is not yet in use.

   After a rebuild the edge ignores any grant in a snapshot that is older than the rebuild epoch, since
   the list's entry stands in its place, and names it in the acknowledgement (ADR-016 point 3).

   After a vault restore the edge is the side with the newer state. It installs no snapshot, compares the
   vault's report with its own table and defers the addresses on which they differ, until the owners'
   lift. The rules are in ADR-007 point 8, from design C, sections 3.1 to 3.6. No choice at a lift can
   replace a pin, revive an address its member killed, or set `may_send`.
9. **Reply codes, and the addresses after a rebuild.** An address that is killed or stopped, or that has
   no holder record in a domain with no catch-all, gets `550 5.1.1`, as today. ADR-016 point 11 has
   the table of answers, for each kind of recipient in each state. It still lacks three rows (X-53, not in force).

   *After a rebuild the list is the authority.* The edge starts with nothing and is filled from one list
   that the owners sign (ADR-001 point 7). All address and domain entries are installed as they stand,
   when the list is accepted. No old grant is replayed, no time window runs and no receipt check ends
   anything. Awaits the CEO (WA-10): ADR-001 point 7 gives what holds on a "yes" and on a "no". Under part
   4 of the same question, *on a "yes"* the owner's daily list shows each alias's `allowlist_serial`,
   which tells that the alias has a filter and when it changes, and not whom the member allows. *On a
   "no"* the serial is left out, and a rebuild could let an old filter come back.

   *What the edge answers meanwhile:*
   - an address of a *live* account: the ordinary table;
   - an address of a *held* account: `451`, never `550`, never the catch-all, with no time limit;
   - an address of an *ended* account: `550 5.1.1`, until an owner moves it to a live account;
   - an address not in the list: `451`, never `550`, never the catch-all, while the install is *rebuilding,* and the
     ordinary table once it is *open*.

   *What the edge refuses while* rebuilding:
   - a grant for an account or an address that is not in the table, from everyone, an owner key and a
     file included (point 4 has the one exception, not in force);
   - a grant from an owner key that adds a domain or sets a catch-all, by file too: it would take mail for an
     address that may only be missing;
   - a grant, release or delegation that names an epoch outside the range of point 1.

   Everything else follows its ordinary rule. A grant for an address in the table needs its ordinary
   signer (point 4), and an AIK counts only if its account is live. An owner key may move a held
   account's address to a live account, where it is receive-only without a release. A stop and a
   suspension are applied whether the install is *rebuilding* or *open*, but none from the vault while the edge is
   HOLDING (ADR-016 point 8). The vault sends stops made after the daily list again, and
   until then the edge accepts mail for the account that holds the address.

   *The domain entry* is `{domain, state, domain_serial}` and, where V1 has catch-alls, also
   `{catchall_account, catchall_serial, ever_catchall}`. So a domain's catch-all history cannot be
   hidden.

   *How the owner's tool builds the address entries.* This is step 7 of design A, section 2.
   - (a) *Signed grants first.* The tool gathers the grants in the compared cards and those the owner
     device signed, and verifies each. An entry of the last rebuild list counts as a grant, since the
     owners signed it. One whose `assigned_by` is `holder` counts only as that member's own claim.
   - (b) *Who was allowed to sign gives the holder. The serial alone does not.* The tool applies the
     grants for one address in the order of their serials, under the signer rule of point 4. **Between
     two accounts, only an owner-signed grant decides.** A member's grant never takes an address from
     another account. If the last owner-signed grant, or an entry with `assigned_by` `owner`, gives the
     address to somebody else, the member's grant is shown as refused, with its signer. If two members
     each claim an address and nothing an owner signed settles it, neither the higher nor the lower
     serial proves anything, and (d) applies. Among the grants that count for the holder, the last one
     gives `kind`, the serial, the state and `may_send`. A grant by a replaced AIK or a removed owner key
     can be made up late, so against a receipt or another grant it decides nothing.
   - (c) *Receipts give only what no key signs:* `send_holder`, `assigned_by`, the stop flag and, where
     V1 has catch-alls, whether a domain ever had one. A receipt alone refuses no grant, since a
     compromised edge can sign a false one.
   - (d) *The owner chooses in doubt.* Where a receipt and the grants disagree, where two members claim
     one address, or where only a receipt proves it, the tool shows what there is and writes nothing
     until the owner chooses. It says which claim a receipt or the last list supports, and that a later
     grant by a member is not a move. The choice stands in the signed list with `assigned_by` `owner`.
     The price: that member can no longer set `may_send` to true alone (point 4).
   - (e) *An alias that a card proves by the member's own grant,* and that nothing else gives to anybody
     else, goes in with that member as holder and `assigned_by` `holder`. A grant shown as refused is no
     such claim. A grant by an AIK that a later reset replaced still counts if a receipt agrees, and
     otherwise the owner is asked. **While any account that has not ended has no card, an alias that only
     a member's own grant proves, with no receipt, is put before the owner as in (d).** The tool names
     the accounts with no card and says that the alias might be theirs. The owner may also leave it out.

   *The text of an address.* The list holds commitments. The vault, or the file, supplies the text, and
   the commitment proves it. Until then, for any address at `RCPT` or in a claim that the index does not
   know, the edge hashes it with the salt of each entry that has no text and compares. When one fits, it
   stores the text.

   *When the install is open,* an alias that the list misses, or a new account, needs a new grant for the
   current epoch and its ordinary signer.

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
    hash of the entries (point 5) of each address whose holder or `send_holder` is the asking account,
    and of its catch-alls where V1 has them. With the receipt the edge returns the entries behind that
    hash. The client recomputes the hash and compares the entries with its last copy. The per-account
    alias limit (point 3) bounds the list. The client warns on every difference it did not sign: a
    higher serial; any other changed field; and an address that is no longer in its list. Because the
    `send_holder` gets the entry too, a member can tell the two moves apart: after a move without a
    release the entry stays, with another holder, and after one with a release it is gone. A move away
    and back raises the serial twice, so it shows. A client therefore notices within a day when one of
    its addresses has been moved. A route change is done for the client when a receipt shows it (ADR-001
    point 4).

**What a compromised vault can still do:** delay or drop mail, stop mail for an address, see routing
metadata, withhold updates until a KeyBundle expires (ADR-002), and lie in its own audit feed. It cannot
read new mail or old mail, and it cannot send an address's mail to another account. One exception is
stated under Consequences: together with a member, after an edge rebuild, for an alias that nobody
reported to the owner.

**Numbers still to set**

- *Per-account alias limit* (point 3), deleted aliases included. A claim beyond it is refused. Set from
  the number of aliases, deleted ones included, that each account holds in the pilot. Records are never
  deleted, so without this limit one account could use up the 5,000 for good.
- *How long a change may stay pending before the app warns,* and *the largest bundle and card:* ADR-001.
- Three figures in use are starting values, judgment (ruling X-38), and none goes into a wire type before it is
  set. *A jump of at most 1,000 in a serial* (point 1): set by the most changes to one address between two
  contacts with the edge in the pilot. *90 days for a delegation* (point 6): set by how often the owners are
  willing to sign one. *64 senders in an allowlist* (point 1): set by the longest list a member keeps in the pilot.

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
- **Replay old grants after a rebuild, and hold members' claims for a window.** This record's rule until
  the redesign. The vault could end the window with receipt questions of its own, and a withheld grant
  stayed withheld (VA-06). The window was also longer than senders retry (VA-20).
- **Let the highest serial give the holder.** Rejected (XA-01): each member writes their own serials, so a
  member could take another's alias inside the owners' list.
- **A hash of the allowed senders in the list** (`allowlist_hash`). Dropped (WA-11): it lets an owner test
  guesses about whom a member allows.
- **A reserved prefix for member aliases** in a domain with a catch-all. Rejected for V1 by the CTO
  (H44). It adds a rule to the routing format while it is being frozen.

## Consequences

- **Scope.** New contract elements at M0: the grant types with their epoch and serials, their EVP
  carriage, the account end, the route table and its permanent holder records in the pin store, and
  grants in `Address/set` and `Alias/set`. About one large task card on the edge and the vault, plus
  signing prompts in the client. This is the main cost.
- **An owner must be reachable** to create accounts, unless they delegated that, to end one, and always
  to move an address to another account or to claim one in a domain that has, or ever had, a catch-all.
  The admin guide must say so.
- **Hide-my-email aliases need a domain without a catch-all** (H44). In a domain that has, or ever had, a
  catch-all, a member cannot make an alias alone: each needs an owner key. That limits the aliases of FR-8
  to domains without a catch-all. It is a two-way door.
- **An address can lose its permission to send for good** (H42). When the account that is `send_holder` can
  no longer sign, because every device and the recovery words are lost, or because the member has left and
  will not sign, the address can still be given to another account to receive mail. It can never send again
  in V1. The onboarding text and the operator guide say so. They also say that an address meant to pass
  from one person to another is handed over with a release while the earlier holder can still sign.
- **Residuals of the `send_holder` rule.**
  - The rebuild list is owner-signed, so its signers can write a false `send_holder`, and any other entry
    (ADR-001 point 7, the residual that awaits the CEO).
  - *Facts that only the edge made:* `send_holder`, `assigned_by`, stops, and whether a domain ever had a
    catch-all. If the lost epoch ended as *compromised*, the owner confirms them all, for each address. A
    compromise that nobody noticed can still leave a false one behind.
  - *An alias that nobody reported* is not in the list. When the install is *open,* a member working with
    the vault can claim it and is then its `send_holder`. The same holds for an account that nobody
    listed.
  - *A claim with no receipt,* against another member's claim or while a member is absent, goes to the
    wrong member if the owner believes the wrong one.
  - *A member can leave out of their own card* a grant or a receipt that shows a stop or a move, if the
    daily list and the owner's copies lack it too. The address then comes back as it was.
  - Whoever has root on the edge host can use the domain signing key directly and send as any address. No
    rule inside the edge software prevents that; it is the live edge compromise that the spec already lists
    among the risks it accepts. The rule binds an owner key, a delegation and the vault, and demonstration
    3 tests those.
  - A founded-again install starts from one list with an entry for every old address (ADR-001 point 3). Its
    signers can write any holder and any `send_holder`. At the
    re-anchor the client shows the member which addresses the account holds in the new install, and which
    it held before and no longer holds.
  - A release is signed with the AIK, so that a member who has lost the words but still has a device can
    hand an address to a new account of their own. Every device holds the AIK. An unlocked device in the
    wrong hands, together with an owner key, can therefore release and move that member's address, and a
    later reset does not undo it. Two things limit this: the password login of point 4, which a
    compromised vault can skip, and the member's devices, which warn at the next receipt check, within a day
    (point 11).
  - A move is visible to the member unless an owner key and the vault forge the receipt (ADR-014 point 8).
    That pair then also reads new incoming mail for the address.
  - *The account end.* The threshold of owner keys can end any account for good, at any time. In a
    household that is one key. It destroys no key and no stored mail by itself. Its addresses can then
    only receive, in another account.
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
  a catch-all; a delegated grant that moves any address or is past its expiry.
- More tests, from the second review.
  - *Grants, each refused:* a grant that moves an address with `may_send` true to an account that is not
    its `send_holder`; a second owner-signed grant that sets `may_send` true after a move, with no
    release; the same for an alias that its first holder held receive-only; a release relayed on a
    connection with no password login; a release signed by any account but the `send_holder`, for
    another address or account, or with another grant's serial; `may_send` true signed by the holder's
    AIK for an alias an owner assigned, for an address under a catch-all, or with a silent
    configuration; an `account` grant under a delegation for an address that has a holder record, or in
    a domain that has, or ever had, a catch-all; a serial more than 1,000 above the one held; an equal
    serial with different content; a grant, a release or a delegation that names an epoch before the
    rebuild epoch or after the current one; `may_send` true signed by the holder's AIK where
    `assigned_by` is `owner`; a `kind` other than `primary` or `alias`; an address in a domain that is
    not active; an alias beyond a limit of point 3, deleted ones counted; a grant whose `type` or
    `serial` was changed after signing; a grant made for another `install_id`; a grant that first
    arrives under a delegation that has expired or whose signer a roster has removed.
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
  - *Account end:* one below the threshold, one with another head, and one whose signers no longer meet the
    threshold of the roster in force are refused; the vault cannot lift the `550` of an ended account; a new
    `account` grant for its id is refused; it stays ended after a rebuild; an owner can move its address,
    receive-only.
  - *Allowlist:* a change of the address does not move `allowlist_serial`; after a rebuild a filter with a
    lower serial, or signed by a replaced AIK, is refused, and the alias answers `451` until the listed one
    arrives.
  - *Vault restore:* a second owner-signed grant with `may_send` true and no release is refused before and
    after the lift.
  - *Rebuild:* the tests at the end of design A, section 6, on claims, on grants outside the table and on
    the sequence of YA-01. An address in the list is installed with no grant from the vault. One of a held
    account gets `451` for as long as the account is held. A stop in the list holds although the vault does
    not send it. `send_holder` comes back from the list, so a second owner-signed grant with `may_send`
    true and no release is still refused. An old catch-all grant and an old delegation are refused. A
    member's claim is refused in a domain whose catch-all was cleared before the rebuild, although the
    vault hides that it had one. A new domain is refused while *rebuilding*. An address whose text is
    missing is found by its commitment, and is not taken for unknown. A member's claim is refused while
    one account is held, and accepted when the install is *open*.

## Open

1. *How a grant's signature covers the release it carries,* and so who signs first and whether a vault can
   strip the release (VA-24). Point 1 says that the signature covers every field except `sig`; no text says
   it of the release by name. Working reading (X-55); needs the CEO's yes through SCR-003; not in force: the
   release is a field of the grant, and the holder signs it first.
2. *The label and encoding of the account end,* the epoch field in the release, and whether the end gains a
   `roster_serial`, for the cryptographer and the contracts (design A, open point 7). Without the last, the
   edge cannot refuse an end only because its roster is an earlier one. ADR-014 point 3 says that every
   signature names its roster serial; the account end is the exception.
   Working reading (X-54); needs the CEO's yes through SCR-009; not in force: no field is added.
3. *The owner's choice* (point 9 (d)) when no receipt exists: which `send_holder` it writes. And (e)
   sends an honest member's own alias through (d) whenever a colleague has given no card, so that member
   too loses the right to set `may_send` alone (design A, open point 9).
4. *A delay before a release takes effect,* cancelled by a reset (VA-11), and the withdrawal of a release
   (VA-24). Put to the CEO (`resolutions.md`, list C).
5. *Role addresses.* A member who claims a free name such as a sales address keeps the say over sending
   from it for good (VA-13). The reviewer proposes reserved names in the configuration.
   Put to the CEO (`resolutions.md`, list C).
6. *An omitted stop in a snapshot* (point 5) is reported "in its receipt", and the receipt has no field for
   it (VA-22). Working reading (X-52); needs the CEO's yes through SCR-004; not in force: the words "in
   its receipt" go. The stop stays in force either way.
7. *A delegation names neither its signer nor a roster serial* (VA-22), so the edge must learn in another
   way which key signed it. Working reading (X-54); needs the CEO's yes through SCR-009; not in force: the edge
   records the key that verified it. It falls away without delegations.

## Findings against this record

| Finding or ruling | State |
|---|---|
| VA-01 | Answered in ADR-001 point 7. The residual awaits the CEO (WA-10) |
| VA-06, VA-20, VB-35 | Answered here in point 9: no window, no replay. Residual: an alias that nobody reported |
| VA-07 | Answered here in points 4 and 5: `kind` and `assigned_by` |
| VA-08 | Answered here in points 1 and 9: a serial for each type |
| VA-10 | Answered here in the Consequences: an owner key with the vault can forge the receipt, and then reads the incoming mail too (ruling X-34) |
| VA-11 | First part: answered here in point 4 and the Consequences (ruling X-35). The `send_holder` gets the entry (point 11), and a release names an epoch (point 4). Second part, the delay: put to the CEO (`resolutions.md`, list C) |
| VA-12 | Partly. No old address is without a holder, so a delegation cannot take one (ADR-001 point 3). The vault's check on a re-anchor: working reading X-51, not in force |
| VA-13 | Put to the CEO (`resolutions.md`, list C) |
| VA-14 | Answered here in point 6 and in ADR-014 point 6; awaits the CEO (WB-09) |
| VA-15 | Answered here in point 9: what is refused is listed |
| VA-21 | Answered in `adr/000-decisions.md`, rows H32, H35 and H42 (ruling X-36). Point 4 here has the rule |
| VA-22 | Partly. The confirmation of a grant is gone, and reply codes are ADR-016's. `mailer-daemon`: answered here in point 3 (ruling X-37). Items 6 and 7 above: working readings X-52 and X-54, not in force |
| VA-23 | Answered here: the 1,000, the 90 days and the 64 senders are marked and listed under "Numbers still to set" (ruling X-38) |
| VA-24 | Partly. The epoch bounds a release. Item 1 above: working reading X-55, not in force. The withdrawal of a release: put to the CEO (`resolutions.md`, list C) |
| VB-06, WC-05, XA-07 | Answered here in point 4, "The account end" |
| VB-08 | Answered in ADR-001 point 7 and ADR-014 point 5: the edge first, from the list. Rests on WA-10 and WB-09 |
| VB-11 | Answered in design C, sections 3.4 and 3.6: a stop on one side is decided at the lift and stored on both |
| VB-27 | Its remaining cell of ADR-016's table is not this record's. The domain's state is in the list (point 9) |
| VB-37 | Its item on suspensions after a rebuild is answered in ADR-001 point 7. The rest is not about this record |
| WA-03, WA-05 | Answered here in point 9, with the residuals stated |
| WA-04, WA-13 | Answered in ADR-001 point 7 |
| WA-07 | Answered here in point 4 (the account end) and in ADR-014 point 3, for a threshold above 1 |
| WA-09, WC-16 | Answered here in point 4 and in ADR-001 point 7 |
| WA-10, YA-03 | Awaits the CEO |
| WA-11 | Answered here in points 1 and 9: a serial only. That serial awaits the CEO (WA-10, part 4) |
| WA-14 | Answered here in points 4 and 9 |
| WC-06, XC-07, YC-02 | Answered in design C, section 3.4, "The account frame". ZC-02, on the same frame, is open there |
| WC-20 | Not about this record's rules: design C |
| XA-01, YA-01 | Answered here in point 9 (a), (b), (d) and (e), with the residual |
| XA-04, YA-02, YB-02 | Awaits the CEO (WA-10 and WB-09). Written only in the marked paragraph of point 4 |
| YA-05, YA-06 | Answered in ADR-001 point 7 and ADR-016 |
| YA-04 | Answered here in point 4. `roster_serial` in the end: working reading X-54, not in force |
| WB-09 | Awaits the CEO |
| X-1, X-17, X-29 points 2, 12 and 17 | Answered here in point 4 |
| X-2, X-18 | Answered here in points 3, 4 and 6, where V1 has catch-alls and delegations |
| X-5 | Answered here in points 1 and 3 |
| X-6 | Answered here in point 4 |
| X-9, X-20, X-24 point 2, X-29 points 3, 11 and 16 | Replaced by design A; answered here in point 9 |
| X-12 | Answered here in points 5 and 8 |
| X-14, X-27 | Answered here in points 1 and 4. Open: the label of the account end (item 2 above) |
| X-15 point 3 | Replaced by design C; ADR-007 point 8. Its points 8 and 9 are answered here in points 1 and 10 |
| X-16 | Point 1 replaced by design A. Point 8: "for the life of the install, rebuilt after a loss" stands in point 5 |
| X-19 | Answered here in point 11, with more fields |
| X-24 point 4 | Answered here in point 8 |
| X-29 point 8 (H44) | Answered here in points 3 and 4 |
| X-29 point 10 | Changed: the list for a founded-again install carries every old address (ADR-001 point 3) |

## Spec changes owed (SCR)

| Section | The spec says | Proposed |
|---|---|---|
| "The critical rule" (before B0) | "The vault signs routing, never keys." | "The vault carries routing and signs neither routes nor keys: owners and members sign grants, and the edge verifies them." |
| Terms | "**Directory:** the vault-signed routing table pushed to the edge. It holds no keys." | "**Routing snapshot:** the vault-signed carrier of grants, pins and KeyBundles. It does not decide where mail goes." |
| B5.1 | "An unknown or killed alias → `550 5.1.1` at `RCPT`, never after `DATA`, which avoids backscatter." | "An unknown, killed or stopped address, or one whose account has ended → `550 5.1.1` at `RCPT`, never after `DATA`. On a rebuilt edge, an address of a held account, or one that is not in the owners' list while any account is held, → `451`." |
| B5.1 | "The edge looks up `HMAC-SHA256(dir_key, normalised address)` in the Directory." | "The edge looks the address up in its own route table, under a lookup key that only `edge-keyd` holds." |
| B5.1 | `expires_at (≤ 7 days ahead)` and `dir_key` in the Directory | The routing snapshot expires 16 days after issue (point 8) and carries no lookup key |
| B5.1 | "**Directory (vault-signed, routing only)** (M-2), a postcard structure", with `entries: { hmac_addr → { account_uuid, kind, state, allowlist_hmac } }` | Routes come from grants, each with a commitment, a serial and a `seal_epoch`, and the edge keeps the address entry of point 5 |
| B5.10 | "`Address/get\|set` (alias, catch-all, reassign)", with a tick for owner, one for admin and "own aliases" for member | The call asks; the grant decides. A reassignment and a catch-all need an owner key's signature |
| B5.10 | "`Domain/get\|set`", with a tick for owner and one for admin; "`Invite/set`", with a tick for owner and "members only" for admin | `Domain/set` needs a grant signed by an owner key. An invite needs an `account` grant: by an owner key, or by an admin under a delegation if V1 has them |
| B5.10 | "`Account/offboard`", with a tick for owner and one for admin | "An admin may start it. It is complete when the edge has acknowledged the account end, signed by the threshold of owner keys." |
| B5.10, offboarding step 2 | "reassign it to a successor (new mail only, audited, and the successor is told)" | Add: "by an owner key. The address is receive-only there unless the earlier holder signs a release" |
| B2, row A9 | "with host root: availability, and routing new mail to a successor (audited); never past mail (E-13)" | "with host root: availability. Routing new mail to a successor needs an owner key; never past mail" |
| B2.5 | "rerouting of new mail by someone with vault root (E-13)" | "rerouting of new mail by the threshold of owner keys, through a grant or through the list at an edge rebuild". The last part only on a "yes" to WA-10 |
| Appendix E, E-13 | "The review accepts this as a residual risk." | "Closed by ADR-013: the edge accepts a route only with a grant it can verify without trusting the vault." |

## History

- 2026-12-28, redesigns. Where this record and a design differed, the design won. The edge no longer
  replays old grants (points 7 and 9). Each grant names a seal epoch and each type has its own serial
  (point 1). The account end is new (point 4). A claim is no longer ranked by its serial (point 9).
- Removed with the old point 9: the 7-day window, the wait for receipt checks, "held" grants and their
  confirmation, and ended delegations in the list.
- Cut from V1 by the designs, so not in this record: supplements (a second list in one epoch); the
  `finished` mark; the words-only path and `recovery_hash`; `allowlist_hash`; configurations stored behind
  a waiting roster; a snapshot carried by file. Organisation recovery is not in V1 (ADR-017).

## Revisit trigger

The cryptographer's review; the first install with several admins; any plan to let the vault add routes
on its own, for example an automated alias service.
