# ADR-001: AIK pin bootstrap, receipt and persistence

- Status: Proposed (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
- Resolves: spec Appendix E, item E-1. Related: ADR-003, ADR-009, ADR-012, ADR-013, ADR-014.
- Date: 2026-12-28. Amended the same day after the independent review (R-04, R-05, R-17, R-18, R-35). Revised the same day for the CEO's architecture decision. Amended on 2026-12-28 after the second review: RT-02, RT-09, RT-15, RC-03, RC-05, RC-06, RC-07, RC-10, RC-13, RC-17, RC-21, SG-01, SG-05, SG-06, SG-07, SG-11, SG-18, SG-19, RS-03, RS-04, RS-06, RS-08, RS-10, RS-11, RS-16, RS-17. Then for what was found while fixing: FX-01, FX-02, FX-03, FX-06, FX-07, FX-08, FX-09, FX-12, FX-13, FX-14, FX-18, FX-19, FX-34, FX-37, FX-38, FX-40, FX-41, FX-42, FX-43, FX-44, FX-45, FX-46, FX-52, FX-53, FX-54, FX-55.

> **Not sound yet (2026-12-28).** An independent review of this record after its fixes
> (`spec/review/second-review/fix-review-identity.md`, findings VA-01 to VA-25) found that the rules for
> an edge rebuild, for a delayed roster and for first setup do not hold. Those rules are being designed
> again. Do not build on them; the rules for normal running stand.

## Context

INV-16 says the edge seals only to KeyBundles signed by the account identity key (AIK) it has pinned.
The pin is therefore the root of every new message's confidentiality. The spec leaves three gaps:

1. The first AIK reaches the edge through the vault. A vault compromised at that moment can substitute
   it.
2. A device has no way to learn what the edge actually pinned.
3. The edge image is re-provisioned monthly (B5.12), and nothing says where pins live.

The step-0 review found two more:

4. `KeyBundle` carries no AIK public key, and the edge↔vault protocol (EVP) has no frame for a first
   pin. The mechanism INV-16 depends on is not on the wire.
5. A receipt signed with the edge seal key proves nothing if the device learned that key from the vault.
   Today clients learn it from the install descriptor, which is signed by the install identity key, and
   that key lives on the vault. A compromised vault can forge the seal key and then the receipt.

## Decision

1. **A trust anchor outside the vault.** The *owner key* is the root for pins. ADR-014 defines it: a
   signed roster of per-owner keys, born on owner devices and never on a server. The fingerprint of the
   first roster is added to the invite link as `ck=`, and `inkfoldmail init` writes it into the edge's
   provisioning. Clients and the edge pin it and follow the roster chain from there. The edge writes
   that pin to its pin store once, and later provisioning never replaces it (point 6). In the direct
   check of ADR-014 point 5 the owner's tool reads back the fingerprint the edge has pinned. The edge
   seal public key of every epoch is listed in the owner-signed configuration, and clients accept an
   edge seal key only from there. The configuration lists every edge and ties each `edge_id` to its seal
   key. An owner signs a seal key only after reading it from the edge over a channel that does not pass
   through the vault (ADR-014, point 5). That point also gives the order of the first setup.
2. **An invite key.** The inviter's client generates the invite secret `s` and derives an Ed25519 key
   pair from it (HKDF label `inkfoldmail/v1/invite/sig`). The vault stores only `invite_pub` and never
   sees `s`. `invite.secret_hash` in `system.sql` becomes `invite_pub`. The secret travels only in the
   `inkfoldmail://` link or its QR code, never in an `https` URL (ADR-009, point 5).
3. **First pin.** The edge pins an AIK only when it receives both of these:
   - an account-creation grant (ADR-013, point 1), signed by an owner key or under an owner's
     delegation. It names the account, its first address, whether the account may send from that address
     (`may_send`), `invite_pub`, the role and an expiry. This is the invite authorisation: one
     structure, not two;
   - an enrolment binding `{install_id, account_uuid, aik_pub, recovery_pub, created}`, signed by the
     invite key under the label `inkfoldmail/v1/sig/enrolment-binding`. `recovery_pub` is the public
     half of the member's recovery signing key (ADR-017), called the *member recovery key* in this
     record.

   The device sends the binding only after the member has entered the recovery words again and they have
   reproduced the member's recovery keys (ADR-017 point 4).

   The vault relays both unchanged in a new EVP frame, `AikPin`. The edge accepts one binding per grant
   and refuses a second. Without a valid chain the edge pins nothing, and mail for that account gets
   `451 4.7.0`.

   The edge refuses an `account` grant whose `account_uuid` has, or ever had, a pin chain, for the life
   of the install, whoever signs it. Founding the install again (ADR-014 point 7) needs no exception to
   this rule: it is a new install, with a new `install_id` and an empty pin store. It uses a re-anchor
   invite. The invite names the existing account. The client signs a new binding with its existing
   `aik_pub` and `recovery_pub`, so the re-anchor itself keeps every key, and it tells the member that
   the install's root is changing. It also shows which addresses the account holds in the new install,
   and which it held before and no longer holds.

   The wrap under the recovery secret still holds the old root (ADR-009 point 9), and a vault can
   always serve an old wrap. So the re-anchor is followed by a reset (point 8): the client asks for the
   recovery words and makes new ones, and the member destroys the old sheet. A member without the words
   has no working recovery afterwards, is told so, and must not use an old sheet if it turns up.
4. **Pin receipt, with freshness.** A client asks with a fresh 16-byte nonce. The edge answers with
   `PinReceipt {install_id, edge_id, account_uuid, sha256(aik_pub), chain_len, chain_head, keybundle_version, pinned_at, seal_epoch, config_version, sha256(configuration), roster_serial, sha256(roster), pending_roster, effective_at, store_head, routes_head, issued_at, nonce}`,
   signed with the edge seal key under the label `inkfoldmail/v1/sig/pin-receipt`. The vault relays the
   question and the answer.
   - `chain_len` is the length of the account's pin chain (point 6), and `chain_head` is the hash of
     its newest link. Every hash of a signed object in this record covers the signed bytes without the
     signatures (ADR-003 point 2).
   - `config_version` and `roster_serial` are the newest owner-signed configuration and roster the edge
     holds. The hash of each stands beside its number, so two documents with one number do not look the
     same.
   - `pending_roster` and `effective_at` report the roster that is waiting out its 72 hours, if there
     is one, and the moment it takes effect. One roster waits at a time. Clients and the vault take
     that moment from the receipt (ADR-014 point 4).
   - `store_head` is the count and hash of everything the list of point 7 states.
   - `routes_head` is the count and hash of, for each address and catch-all whose holder is the asking
     account: its commitment, its highest serial, its state, its stop flag and `may_send`. The edge
     returns these entries with the receipt. The client recomputes the hash and compares the entries
     with its last copy. The per-account alias limit (ADR-013 point 3) bounds the list.
   - The receipt also returns, under the same signature, the record of the newest backup: the install
     manifest's `(backup_seq, sha256)` together with the manifest's signature (ADR-007 point 6).

   The enrolling device verifies the receipt against the owner-signed epoch key, checks that the first
   link of the chain is its own binding, and does not finish enrolment without both. Every client asks
   again when it publishes a KeyBundle and at least daily. It warns the user if any of these is true:
   - the fingerprint is not its own AIK;
   - `chain_len` is lower than one it has already seen;
   - `chain_len` has risen and this client did not make the change;
   - the entries behind `routes_head` do not match it;
   - an entry differs from the client's last copy and the client did not sign the change: a higher
     serial; a changed state, stop flag or `may_send`; or an address or catch-all that is no longer in
     its list. A move away and back raises the serial twice, so it shows;
   - a seal epoch appears that this client has not seen;
   - the version lags its latest KeyBundle by more than 24 hours;
   - `config_version` or `roster_serial` differs from the client's own: higher at once (the vault is
     holding something back from the client), or lower for more than 24 hours (the vault is holding
     something back from the edge, for example the roster that removes a stolen owner key);
   - `config_version` or `roster_serial` equals the client's own and the hash beside it does not;
   - no receipt carrying its nonce arrives within 24 hours. If the vault reports that it cannot reach
     the edge, the client does not repeat this warning every day. It shows the state "edge unreachable",
     with the date of its last receipt, until a receipt with a fresh nonce arrives. The vault's report
     alone never clears that state.

   Where a second edge exists (the optional second MX), the client checks a receipt from each `edge_id`.
5. **Rotation** is unchanged: the old AIK signs the new one, and the edge issues a new receipt. The link
   is `{install_id, account_uuid, sha256(previous link), new_aik_pub}`, signed by the current AIK under
   the label `inkfoldmail/v1/sig/aik-rotation`. This replaces a healthy key. It does not recover from a
   stolen one, because the thief can sign a rotation too. Revoking a lost or stolen device ends with a
   reset signed by the member recovery key (point 8, and ADR-017 point 6). When a member revokes a
   device as stolen, the client asks for the words and makes the reset in the same step. If the edge is
   out of reach, the vault's stop applies at once and the reset is pending (ADR-003 point 4, decision
   H43).
6. **Persistence and the pin chain.** Pins, the highest snapshot and KeyBundle versions, each account's
   device list and device stops, the roster pin and roster chain of point 1, and the route table of
   ADR-013 live in one *pin store* on a persistent volume (`/var/lib/inkfoldmail`), next to the
   sealed key file. Re-provisioning replaces the OS image and never that volume. The roster pin is
   written once, and provisioning never replaces it or the roster chain. `edge-spool`, which
   terminates EVP, is the only writer. `edge-smtpd` reads the store read-only and checks every KeyBundle
   against it again before sealing. Every pin change is appended to the edge audit chain.

   For each account the store keeps the whole signed history, not only the current pin: the
   account-creation grant and the enrolment binding, then every rotation (signed by the previous AIK)
   and every reset (signed by the member recovery key). This *pin chain* verifies itself from the owner
   roster, through its first link, which is the enrolment binding. Every later link names the hash of
   the link before it, and the edge accepts one link per position. The EVP frame that carries a rotation
   or a reset is fixed in `spec/evp.md`. The vault keeps a copy of every chain. A chain is public data,
   and the vault cannot forge a link in it.

   *The holder record.* For every address the route table keeps a holder record. One of its fields is
   `send_holder`: the account that holds the say over sending from the address. It is the first account
   the address was given to, whether or not that account may send. It changes only when the edge
   accepts a grant that carries a release, and it then becomes that grant's account. Moving the
   address, changing `may_send`, killing it and reviving it leave it as it is. The edge accepts
   `may_send` true for an account only if that account is `send_holder`, or the grant carries a release
   from the account that is `send_holder`. The grant that moves an address back to its `send_holder`
   needs no release and may itself carry `may_send` true (ADR-013 point 4).

   *The release* is `{label, install_id, addr_commit, from_account, to_account, serial}` under the
   label `inkfoldmail/v1/sig/send-release`, signed by the AIK at the head of `from_account`'s pin chain
   as the edge holds it. `serial` is the serial of the grant the release travels in, so one release
   serves one grant. The client asks for the password before it signs a release, and the vault relays a
   release only on a connection that has completed a password login.

   A vault restored from a backup holds older copies than the edge. The edge then keeps its own store,
   accepts nothing that lowers a serial or a version or removes a stop, and sends the vault every
   pin-chain link, roster, configuration, KeyBundle, device list and stop it holds (ADR-007 point 8).
7. **Loss of the volume or of the TPM** is an edge re-key event: a new seal epoch in the
   owner-signed configuration, and the pin store rebuilt by replaying the chains the vault holds. A
   pin store that has lost its TPM is discarded, not reused. The configuration says how the old epoch
   ended: *retired* (the hardware was lost) or *compromised*. Clients distrust the results of a
   compromised epoch (spec B5.1), not those of a retired one. In one step the owner confirms the edge's
   new seal key, EVP certificate key and WireGuard key, and the owner's tool gives the edge the current
   roster directly (ADR-014 point 5). The vault pins the edge from the owner-signed configuration only.
   The edge accepts no older roster. The roster handed over is in force at once only if owner keys
   signed it and it leaves the recovery keys alone, or if it is a delayed roster that a receipt already
   showed as in force. Any other delayed roster waits 72 hours at the rebuilt edge, counted from the
   hand-over, and the edge serves only after that. ADR-014 point 5 gives the detail.

   The edge verifies every link, so the vault can withhold links but cannot invent them. Withholding the
   newest links would roll an account back to a key its member had rotated away from. A list that an
   owner signs catches that:
   - *What the list holds.* For every account: its chain head, its KeyBundle version, its
     `device_list_hash` and its device stops. For every address: its holder record, as
     `(addr_commit, salt, account_uuid, serial, state, stop, may_send, send_holder)`. For every domain:
     whether it is served or retired, the account and serial of its catch-all if it has one, and
     whether it ever had one. Every delegation, in force or ended. Each record stands with its serial
     and its state, ended ones included, so the list covers every kind of record an owner key can sign.
     And the hashes of the roster and the configuration. `store_head` covers all of it. Suspensions are
     not in the list: the vault's word sets and lifts one, so the vault sends them again after a
     rebuild.
   - *Who keeps it.* Owner clients fetch the list daily. An *owner client* is the mail app of an
     owner's account, not the device that holds the owner key. The list comes through the vault, so the
     client checks it against the edge-signed `store_head` in a fresh receipt and keeps the newest list
     that matched, together with that receipt. That list is the owner's own copy of what the edge held,
     and the vault could not have altered it. `doctor` and the owner client warn when the newest matched
     list is older than 48 hours.
   - *How it is signed.* After a rebuild an owner signs
     `{label, install_id, seal_epoch, roster_serial, count, hash}` under the label
     `inkfoldmail/v1/sig/rebuild-list`. The signing tool first checks the list against the receipt kept
     with it. The edge accepts the signed list only for its current seal epoch, so a list signed after
     an earlier rebuild cannot be replayed.

   *What the edge accepts during a rebuild.* It accepts what the rebuild consists of: the owner's list,
   replayed grants and chain links, confirmations, resets, KeyBundles and device lists, and grants
   signed by an owner key in the current roster. It refuses new claims signed by a member or under a
   delegation. It relays no submission for an account until that account is released.

   Until the signed list arrives every record stays at `451`. Then pin chains and the records that
   grants make are released by different rules.

   *Pin chains,* one for each account:
   - *It equals the list:* it is served again at once.
   - *It is longer than the list says* (a change made since the owner's last daily check): it stays at
     `451` until it is confirmed by a signature of the AIK at the head of the chain over
     `{label, install_id, account_uuid, sha256(head link), seal_epoch}` under the label
     `inkfoldmail/v1/sig/rebuild-confirm`.
   - *It is shorter than the list says:* no device can release it, however old the list is, because the
     device that holds the superseded key is the one a shortened chain favours. It stays at `451` until
     the missing links are supplied or the member recovery key signs a new reset (point 8).
   - *It is missing from the list:* a device of the account releases it, but only after 24 hours in
     which no other chain for the same account arrives (starting value, judgment).

   If the list the owner signs is older than the limit on its age (see "Numbers still to set"), one
   thing changes: a chain equal to the list is no longer accepted on the list's word. It needs the same
   confirmation as a longer chain.

   *Holder records,* one for each address (ADR-013 point 9). The 24 hours above do not apply to them:
   - *in the list, and the vault replays its grant:* installed;
   - *in the list, with no replayed grant:* `451`;
   - *in the list, with a newer grant:* `451` until a key in the current roster or the account's
     current AIK signs or confirms it;
   - *not in the list, signed by an owner key of the current roster:* installed at once;
   - *not in the list, signed by a member or under a delegation:* held until every account in the list
     has completed a receipt check, or for 7 days (starting value, judgment). It is then installed only
     if no other grant for the same address arrived meanwhile. If one did, both stay held until an
     owner key signs.

   So a new claim cannot pass as an old grant by waiting a day. Because the list carries `stop` and
   `send_holder`, stops on routes and the rule of point 6 survive a rebuild without the vault's help.

   *Every record in the list,* a domain, a catch-all and a delegation included: a replayed grant whose
   serial is not above the list's is refused, unless it is the very grant the list states. So an old catch-all grant or an ended delegation cannot be brought back, and a
   domain's catch-all history cannot be hidden. "Not in the list" then means made after the list.

   Three more rules apply after a rebuild:
   - An account is served only when its KeyBundle version is at least the one in the owner's list, or
     when one of its devices has published a bundle since the rebuild.
   - The device stops in the list are applied. Outbound counters start at the daily cap, not at zero,
     until the next day (ADR-018 point 5).
   - Each client keeps its own account's chain and re-sends any link the edge lacks at every receipt
     check. In this way the member's own device repairs a chain that a stale vault cut short.

   *The residual.* A change made after the owner's last daily check can still be cut off. Between a
   rebuild and the member's next check, a chain cut short behind a stale list can be served under its
   older key.

   *A volume put back to an older state.* If the vault sees the edge's audit head go backwards, or a
   receipt's `store_head` behind the vault's own copy, it alerts every owner, and the edge is treated as
   re-keyed.
8. **Pin reset** (a stolen device, or keys replaced for any other reason) is signed by the member
   recovery key: the `recovery_pub` in the latest link of the chain that names one (ADR-017). The link
   is `{install_id, account_uuid, sha256(previous link), new_aik_pub, new_recovery_pub}`, under the label
   `inkfoldmail/v1/sig/pin-reset`. No owner or admin key can reset a pin, and neither can an AIK or the
   vault. After a reset the device list starts again under the new AIK, and the edge refuses the old
   AIK's bundles and device lists. A reset adds a link to the chain, so every client of the account sees
   `chain_len` rise (point 4). It is complete when the edge has acknowledged it. Every other device of
   the account is then linked again from the device that made it (ADR-003 point 4).

   The member recovery key is a key of its own, derived from the recovery words under the label
   `inkfoldmail/v1/recovery/reset`. It signs resets and nothing else. Calls to the vault are signed
   with the recovery identity key (ADR-009 points 3 and 9). The recovery secret is replaced only by a
   reset, which needs the old words. The vault changes the registered recovery identity and the wrapped
   account key only when it is shown that link. After a loss, recovery is followed by a reset while the
   words are in memory. `spec/crypto.md` gives the full procedure.

   V1 has no way to replace recovery words that are lost while devices remain (decision H34). A member
   in that position, or one who believes the words were copied and cannot reset first, moves to a new
   account. While a device remains, the old account can sign a release for its addresses, so that the
   new account can send from them (point 6). The onboarding text says so. Every other device of the
   account shows a notice when a device is added through recovery or a reset is made.

   A member who has lost every device and the recovery secret cannot reset. The owner can then only
   create a new account and move the address to it (ADR-013), which is a visible reassignment and gives
   no access to the old mailbox. The new account can receive mail for the address. If the old account
   is the address's `send_holder` (point 6), the address can never send again in V1, because nobody can
   sign the release (decision H42). The onboarding text and the operator guide say so. They also say
   that an address meant to pass from one person to another is handed over with a release while the
   earlier holder can still sign.
9. **If the edge cannot be reached during enrolment,** enrolment does not finish. No account exists on
   the edge, the invite stays unused until it expires, and the owner issues a new one. The vault removes
   the half-created account when the invite expires. An enrolment that stops before the member has
   entered the recovery words again leaves nothing to remove: no binding has been sent, the invite is
   unused, and a restart begins again with new words (ADR-017 point 4).

**Numbers still to set**

- The age beyond which the owner's list no longer releases a pin chain that equals it (point 7). It is
  set from the age of the newest matched list on owner clients, as `doctor` reports it during the
  pilot.

## Alternatives

- **A. The merge author's proposal:** a receipt signed by the edge seal key, pins on a persistent
  volume, and re-pinning after loss from an AIK-signed attestation. Cheaper. But the vault can forge the
  receipt unless the seal key is anchored outside it (gap 5), and re-pinning after loss is trust on
  first use again.
- **B. The inviter confirms a short authentication string and signs the binding itself.** Stronger
  against an intercepted link, but the inviter must be online to finish every enrolment. The spec names
  a 6-digit SAS for public mode (B5.10) and does not define it. The pin decision here does not depend on
  it. `spec/invite.md` must either define it (a commit-then-reveal over both keys, which the inviter
  signs into the binding) or remove it.
- **C. Accept trust on first use,** as the spec text does today. This leaves the flaw recorded as D8
  open for every new account.
- **D. Restore pins from receipts the owner's client collected at enrolment** (this record's first
  draft). Those receipts predate every later rotation, so a restore would re-pin keys that members had
  replaced, and it has nothing for accounts a delegated admin created.
- **E. New recovery words signed in by a device,** for a member who lost the words and still has
  devices. Rejected (decision H34): it would let a stolen device take the reset key.
- **F. A release that takes effect after a delay** unless the earlier holder objects, for an address
  whose `send_holder` can no longer sign. Rejected for V1 (decision H42): it would let an owner key
  send as a member who is away for the length of the delay. This is a two-way door, revisited before
  primary mail or before the first install that is not one household.

## Consequences

- New contract elements at M0: `ck` in the invite grammar; the `AikPin` and `PinReceipt` EVP frames;
  `invite_pub` in `system.sql`; edge seal keys in the configuration schema; `Key/get` returns the
  receipt; the pin chain with its three kinds of link, the owner-signed list and the confirmation after
  a rebuild; `send_holder` in the holder record, and the release.
- The invite link becomes the root of trust for a new account. Someone who reads the link before the
  member does, and who also controls the vault, can still substitute keys, so adversary A14 stands.
- An invite can no longer be an ordinary web link that works before the app is installed. The member
  installs the app, then scans the code or opens the `inkfoldmail://` link. This is a usability cost.
- An owner key alone cannot re-pin an account, read its stored mail or reach its mailbox keys. A
  compromised owner device can still create accounts and reassign addresses, which sends *new* mail for
  an address elsewhere. The member's client reports a moved address within a day, also one that was
  moved away and back (point 4). ADR-014 says when a stolen owner key can be removed.
- A residual: an owner key together with control of the vault can list a seal key of its own. With it
  that party can forge receipts and read outgoing mail that a member's device seals to a false
  submission key. Clients warn when a seal epoch appears that they have not seen (point 4).
- Residuals on sending from an address that another member held (ADR-013, ADR-018):
  - The rebuild list is owner-signed. An owner who alters the signing tool and forces a rebuild of the
    edge can write a false `send_holder`. That takes control of the edge host as well as an owner key.
  - An address that was made, or moved, after the owner's last list is not vouched for by it. If the
    edge is rebuilt before the next list, an owner key working with a compromised vault can withhold
    the earlier grant and so rewrite `send_holder`. The daily list bounds this.
  - Founding the install again makes a new install with an empty store. Nothing carries `send_holder`
    over, and the owner assigns every address anew. That is the power the owner of a domain always has.
    The client shows the member at the re-anchor which addresses the account holds now, and which it
    held before and no longer holds (point 3).
  - Whoever has root on the edge host can use the domain signing key directly and send as any address.
    No rule inside the edge software prevents that; it is the live edge compromise the spec already
    lists among the risks it accepts.
  - Every device holds the AIK. An unlocked device in the wrong hands, together with an owner key, can
    release and move that member's address, and a later reset does not undo it. The password asked for
    a release limits this (point 6), and the member's other devices warn (point 4).
- On a single host the separation this relies on is gone. See ADR-012.
- Tests: a forged binding gives `451`; a second binding under one grant is refused; a receipt for
  another AIK stops enrolment; a receipt with a stale nonce or a lower `chain_len` raises the warning;
  after a re-key, a chain with a missing or forged link is refused, and an account missing from the
  owner-signed list stays at `451` until point 7 releases it.
- Tests for enrolment: a second `account` grant for an existing account is refused, whoever signs it; a
  binding that carries the member's AIK and another `recovery_pub` stops enrolment; an enrolment that
  skips the re-entry of the words leaves no pin on the edge.
- Tests for the chain: a reset signed by an owner key, an admin, the current AIK or the vault is
  refused; a replayed reset, or a second link for one position, is refused; after a reset the old AIK's
  bundles and device lists are refused.
- Tests for the receipt: an address moved away and back between two checks raises the warning, and so
  do a moved catch-all, a stop, a changed state or `may_send`, an address gone from the list, entries
  that do not match `routes_head`, a rise in `chain_len` that the client did not make, an unseen seal
  epoch, and a roster or configuration with the same number and another hash; with the edge unreachable
  the client shows that state until a fresh receipt arrives.
- Tests for a moved address: a second owner-signed grant that sets `may_send` to true without a release
  is refused, also when the first holder only ever received on the address; one with a release is
  accepted, and the same release in another grant is refused; an address moved away and back can send
  again with no release; a release on a connection with no completed password login is not relayed.
- Test for a re-anchor: the client shows an address that the account held before and no longer holds;
  it ends with a reset and new words; a member without the words is told that no recovery works any
  more.
- Tests for a rebuild: a list signed for an earlier seal epoch is refused; a roster older than the one
  the owner's tool gave is refused; a handed-over roster that owner keys signed and that leaves the
  recovery keys alone is in force at once; a sheet-signed roster that no receipt showed as in force
  waits 72 hours from the hand-over, and one that a receipt showed as in force does not wait; an old
  catch-all grant and an ended delegation, replayed, are refused; a reset is accepted, a member's new
  claim is refused, and no submission is relayed for an account that is not released; a device under a
  superseded key cannot release a chain shorter than the list, also when the list is older than its
  limit, and the member's own device repairs the chain by re-sending the missing link; with a list past
  its limit, a chain equal to it is served only after the confirmation; a longer chain is released only
  by the AIK at its head; a missing chain is not released within 24 hours, or when a second chain for
  the account arrives; a member's grant that is not in the list is still held after 24 hours, and a
  second grant for the same address keeps both held until an owner key signs; a stopped address is
  still stopped and `send_holder` is unchanged, although the vault sends neither; an account whose
  KeyBundle is older than the list says is not served; a stopped device is still stopped; outbound
  counters start at the cap; a pin store without its TPM is discarded; re-provisioning with another
  roster fingerprint does not change the pin; an audit head that goes backwards alerts every owner.
- A test this record first listed, "an older pin store is rejected", is withdrawn. The edge alone cannot
  tell a restored snapshot of its volume from the current state. The client-side `chain_len` check and
  the vault's check of the edge's audit head and `store_head` (point 7) are what detect a rollback.

## Revisit trigger

The cryptographer's review; the first usability test of enrolment; any change to who holds the owner
keys.
