# ADR-001: AIK pin bootstrap, receipt and persistence

- Status: Proposed (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
- Resolves: spec Appendix E, item E-1. Related: ADR-003, ADR-009, ADR-012, ADR-013, ADR-014.
  Mechanisms: designs A, B and C in `spec/review/second-review/redesign/`.
- Date: 2026-12-28. Amended the same day after the independent review (R-04, R-05, R-17, R-18, R-35).
  Revised the same day for the CEO's architecture decision. Amended on 2026-12-28 after the second
  review: RT-02, RT-09, RT-15, RC-03, RC-05, RC-06, RC-07, RC-10, RC-13, RC-17, RC-21, SG-01, SG-05,
  SG-06, SG-07, SG-11, SG-18, SG-19, RS-03, RS-04, RS-06, RS-08, RS-10, RS-11, RS-16, RS-17. Then for
  what was found while fixing: FX-01, FX-02, FX-03, FX-06, FX-07, FX-08, FX-09, FX-12, FX-13, FX-14,
  FX-18, FX-19, FX-34, FX-37, FX-38, FX-40, FX-41, FX-42, FX-43, FX-44, FX-45, FX-46, FX-52, FX-53,
  FX-54, FX-55. Points 1, 3, 4, 6, 7 and 8 rewritten the same day from the redesigns (see "History").

> **Still open (2026-12-28).** The rules for an edge rebuild, a delayed roster and first setup are
> rewritten from the redesigns. Do not build on these parts yet:
>
> - *Point 7, the rebuild list,* awaits the CEO (WA-10): may the owners' list name a member's key? So
>   does its use when an install is founded again (point 3).
> - *Points 1 and 7, files placed on a host,* await the CEO (WB-09).
> - *Point 1, an app that receives several delayed rosters at once* (gap (f)): "one wait for the whole chain" is not in
>   force. Working reading X-70, for the CEO.
> - *Point 4, the serial of an alias's filter in the daily list,* awaits the CEO (WA-10, part 4).
> - *Point 7, when the device list goes into a card:* what counts as a lost vault is not settled (ZA-01).
> - *Point 7, step 4:* a reset made during a rebuild is not settled (YC-01, ZA-01, ZA-02, ZA-03, ZC-01).
>   WA-02 and XA-05 are answered only by that step, and step 5 rests on it.
> - *Point 8:* nothing says how the vault ties a new wrap and recovery identity to a reset (WC-02,
>   request 5), or how long a device may hold what a pending reset needs (VA-19).
> - *Smaller:* VA-11 to VA-13 in part, VA-22, XA-08, and the list under "Open".
>
> The rules for normal running stand.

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
   signed roster of per-owner keys, born on owner devices and never on a server. Every party pins one
   roster and follows the signed chain from there. A party that already holds a roster counts the 72
   hours of a delayed one alone, by its own clock, and never by a receipt (ADR-014 point 4).

   *How an app gets its pin.* It starts from the first roster it pinned:
   - *a new account:* the invite link carries `ck=`, the fingerprint of the roster **in force when the
     invite is made**. So a new member does not wait;
   - *a recovery:* the fingerprint in the wrap under the recovery words. It may be an older roster. The
     app then receives the chain. A quick roster in it takes force at once, and a delayed one waits 72 hours by the
     app's own clock. Design B's rule that several delayed ones wait once, together, is not in force. Working
     reading (X-70); needs the CEO's yes through SCR-009: they wait one after another. The app can read stored
     mail meanwhile;
   - *a second device:* the sealed link message.

   *Setting the roster by hand.* An app on a wrong branch, or one that would have to wait, can be set by
   its member. The owner's tool shows the fingerprint of the roster in force as a code. The member scans
   it from that screen with the camera, with the owner present. The app also needs a chain that contains
   that fingerprint, from any carrier, and verifies every link **from the first roster this app
   pinned**. Setting by hand does not change that first pin. The app shows which owners leave and which
   join. If the member agrees, the named link is in force at this app at once. Design B, section 3.2,
   "Setting the roster by hand", says when it is offered and when it is refused.

   *How the edge gets its pin.* A blank edge is told: root on the host places a file with the roster
   chain, a mark for the link in force, and a configuration valid under it. The edge writes the pin to
   its pin store. A host that is not blank refuses to be provisioned (ADR-014 point 5). The owner's
   tool then reads back what the edge holds: the hash of the roster in force, of a waiting link, of the
   configuration and of the list. A file placed on a host awaits the CEO (WB-09): ADR-014 point 6 gives
   what holds on a "yes" and on a "no".

   *Edge seal keys.* The seal public key of every epoch is listed in the owner-signed configuration, and
   clients accept an edge seal key only from there. The configuration lists every edge and ties each
   `edge_id` to its keys. An owner signs a seal key only after reading it from the edge over a channel
   that does not pass through the vault (ADR-014 point 5, which also gives the order of the first
   setup).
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

   The edge refuses an `account` grant whose `account_uuid` has a line in the rebuild list, or has or
   ever had a pin chain, for the life of the install, whoever signs it. An ended account never comes
   back.

   *Founding the install again* (ADR-014 point 7) makes a new install, with a new `install_id` and a
   blank edge. It uses a re-anchor invite, which names the existing account. The client signs a new
   binding with its existing `aik_pub` and `recovery_pub`, so the re-anchor itself keeps every key, and
   it tells the member that the install's root is changing. That binding is the whole new chain. The
   member enters the words, they match it, and the member's card carries it (point 7). A member who has
   lost the words hands over a card without them. The owners sign **one list** with a line naming that
   head for every member and an entry for every old address. The `account` grant of a re-anchor never
   reaches the edge: the line stands for the first link, as after any rebuild. Each account goes live
   when its chain matches. No address is ever without a holder, so a delegation cannot take one. All
   members must bring their cards before the owners sign, or a new rebuild epoch follows. The client
   shows which addresses the account holds in the new install, and which it held before and no longer
   holds.

   Awaits the CEO (WA-10), part 2. *On a "yes"* the list may be used in this way. *On a "no"* an install
   whose root was lost or stolen cannot carry its members over, and every member starts again with a new
   account.

   The wrap under the recovery secret still holds the old root (ADR-009 point 9), and a vault can
   always serve an old wrap. So once the account is live it makes a reset (point 8): the client asks for
   the recovery words and makes new ones, and the member destroys the old sheet. For a member without
   the words the account works and has no recovery. The member is told so, and must not use an old sheet
   if it turns up.
4. **Pin receipt, with freshness.** A client asks with a fresh 16-byte nonce. The edge answers with
   `PinReceipt {install_id, edge_id, account_uuid, sha256(aik_pub), chain_len, chain_head, keybundle_version, pinned_at, seal_epoch, config_version, sha256(configuration), roster_serial, sha256(roster), pending_roster, effective_at, store_head, routes_head, sha256(install manifest), issued_at, nonce}`,
   signed with the edge seal key under the label `inkfoldmail/v1/sig/pin-receipt`. The vault relays the
   question and the answer.
   - `chain_len` is the length of the account's pin chain (point 6), and `chain_head` is the hash of
     its newest link. Every hash of a signed object in this record covers the signed bytes without the
     signatures (ADR-003 point 2).
   - `config_version` is the newest owner-signed configuration the edge holds. `roster_serial` is the
     roster **in force** at the edge, never one that is waiting. The hash of each stands beside its
     number, so two documents with one number do not look the same.
   - `pending_roster` and `effective_at` report a roster that is waiting at the edge, and the end of
     **the edge's own** wait. They are for warnings. No app and no vault uses the edge's time as its own,
     and no roster is in force anywhere because a receipt says so (ADR-014 point 4).
   - `store_head` is the count and hash of everything the daily list of point 7 states: every field of
     design A, section 6, that the edge holds for accounts, addresses and domains, the account ends
     included, and the hashes of the roster and the configuration. The `allowlist_serial` in the daily list
     awaits the CEO (WA-10, part 4).
   - `routes_head` is the count and hash of the *address entries* of the asking account: one for each
     address whose holder **or** `send_holder` is that account. An entry has the fields of ADR-013
     point 5. The edge returns the entries with the receipt. The client recomputes the hash and compares
     the entries with its last copy. The per-account alias limit (ADR-013 point 3) bounds the list.
     Where V1 has catch-alls, the account's catch-alls are in it too.
   - `sha256(install manifest)` names the newest install manifest the edge holds. The edge keeps the
     manifest whole, and its body travels beside the receipt (ADR-007 point 6). The vault hands the body
     to owner clients only, because it shows the number of accounts. Before the first backup the field
     is empty.

   *For an account that is held* after a rebuild (point 7) the edge answers with a signed receipt whose
   chain fields are empty, and with the account's address entries. The app shows "waiting for the
   owner".

   *A receipt after each change.* A route change, a rotation or a reset is done when the app holds a
   receipt that shows it. So the app asks for one after each of these, and shows the change as pending
   until then. It warns the member if a change stays pending for longer than a number to set (below).

   The enrolling device verifies the receipt against the owner-signed epoch key, checks that the first
   link of the chain is its own binding, and does not finish enrolment without both. Every client asks
   again when it publishes a KeyBundle and at least daily. It warns the user if any of these is true:
   - the fingerprint is not its own AIK;
   - `chain_len` is lower than one it has already seen;
   - `chain_len` has risen and this client did not make the change;
   - the entries behind `routes_head` do not match it;
   - an entry differs from the client's last copy and the client did not sign the change: a higher
     serial; any other changed field, `send_holder` included; or an address or catch-all that is no
     longer in its list. A move away and back raises the serial twice, so it shows;
   - a seal epoch appears that this client has not seen;
   - the version lags its latest KeyBundle by more than 24 hours;
   - `config_version` or `roster_serial` differs from the client's own: higher at once (the vault is
     holding something back from the client), or lower for more than 24 hours (the newest
     file was never placed on the edge, for example the roster that removes a stolen owner key);
   - `config_version` or `roster_serial` equals the client's own and the hash beside it does not;
   - no receipt carrying its nonce arrives within 24 hours. If the vault reports that it cannot reach
     the edge, the client does not repeat this warning every day. It shows the state "edge unreachable",
     with the date of its last receipt, until a receipt with a fresh nonce arrives. The vault's report
     alone never clears that state.

   *While a roster waits at the app,* the app looks at the next fresh receipt of an edge it already
   trusts. If that receipt shows the link neither in force nor waiting, or if no fresh receipt comes, the
   app says: "your server has not been told of this change; speak to an owner before you go on". This is
   a warning and never a gate, so no wait depends on a receipt.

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
   device list and device stops, the roster pin and roster chain of point 1, the state of a rebuild
   (point 7), the account ends (ADR-013 point 4), the newest install manifest and the route table of
   ADR-013 live in one *pin store* on a persistent volume (`/var/lib/inkfoldmail`), next to the
   sealed key file. The table in design A, section 6, lists every stored fact. Replacing the OS image
   never touches that volume, and is not a rebuild. Only a blank edge can be provisioned with a roster:
   one with a roster in its store refuses. `edge-spool`, which terminates EVP, is the only writer while
   the edge runs. `edge-smtpd` reads the store read-only and checks every KeyBundle
   against it again before sealing. Every pin change is appended to the edge audit chain.

   For each account the store keeps the whole signed history, not only the current pin: the
   account-creation grant and the enrolment binding, then every rotation (signed by the previous AIK)
   and every reset (signed by the member recovery key). This *pin chain* verifies itself from the owner
   roster, through its first link, which is the enrolment binding. After a rebuild the owners' list
   vouches for that first link instead (point 7). Every later link names the hash of the link before it,
   and the edge accepts one link per position. A member whose reset lost the race to a thief's rotation
   signs the reset again over the newer link with the same words, because a rotation names no recovery
   key. The EVP frame that carries a rotation or a reset is fixed in `spec/evp.md`. The vault keeps a
   copy of every chain. A chain is public data, and the vault cannot forge a link in it.

   *The holder record.* For every address the route table keeps a holder record, with the fields of
   ADR-013 point 5. One of them is `send_holder`: the account that holds the say over sending from the
   address. It is the first account the address was given to, whether or not that account may send. It
   changes only when the edge accepts a grant that carries a release, and it then becomes that grant's
   account. Moving the address, changing `may_send`, killing it and reviving it leave it as it is. The
   edge accepts `may_send` true for an account only if that account is `send_holder`, or the grant
   carries a release from the account that is `send_holder`. The grant that moves an address back to its
   `send_holder` needs no release and may itself carry `may_send` true (ADR-013 point 4).

   *The release* is `{label, install_id, addr_commit, from_account, to_account, serial, seal_epoch}`
   under the label `inkfoldmail/v1/sig/send-release`, signed by the AIK at the head of `from_account`'s
   pin chain as the edge holds it. `serial` is the serial of the grant the release travels in, so one
   release serves one grant. `seal_epoch` follows the rule for grants (ADR-013 point 1), so an unused
   release from before a rebuild fits no later grant. The client asks for the password before it signs a
   release, and the vault relays a release only on a connection that has completed a password login.

   A vault restored from a backup holds older copies than the edge. What the edge then keeps, what it
   shows the vault and how the difference is settled is ADR-007 point 8, from design C, sections 3.3 to
   3.6. No vault lowers a serial or a version on the edge there.
7. **Loss of the volume or of the TPM: the edge is rebuilt from one signed list.** A rebuilt edge knows
   nothing. The owners give it one signed list that says, for every account and every address, exactly
   what must come back. The vault may only supply bytes that the list fixes. No clock releases anything,
   and a wrong list is replaced only by starting again. The state table and the events 1 to 17 of design
   A, section 3, its attacker table (section 4) and its stored facts (section 6) are part of this
   record, except its event 9 on a "yes", which ADR-013 point 4 carries as a condition, and except step 4
   below and every row, fact and test that rests on step 4.

   Awaits the CEO (WA-10), part 1: may the owners' list name the key of every member? It touches INV-11
   and the CEO's decision that an administrator may not enrol a device for a member or send as one. *On
   a "yes"* this point holds, with the residual stated below, through a change request that names
   INV-11. *On a "no"* an edge that loses its volume cannot be rebuilt for existing accounts: every
   member starts again with a new account, and the old addresses are receive-only for good. The list
   reaches the edge as a file, so this point also awaits the CEO (WB-09); ADR-014 point 6 has both
   answers.

   *When it applies.* The edge's volume or its TPM is lost: a pin store that has lost its TPM is
   discarded, not reused. Or an owner decides that the edge was compromised. Or the volume was put back
   to an older state. Or a live line of the list proves wrong, or a member who was left out must come
   in. The only way into a new rebuild epoch is that root on the host wipes the pin store and the key
   file. The configuration says how the old epoch ended: *retired* (the hardware was lost) or
   *compromised*. Clients distrust the results of a compromised epoch (spec B5.1), not those of a
   retired one.

   *A volume put back to an older state* is valid in itself, so the edge does not notice. The proof is
   two receipts of the same edge and epoch in which the later one shows the older state. The alert to
   the owners carries both, and the owner's tool verifies both before it advises a rebuild.

   *The daily list.* Owner clients fetch the list behind `store_head` every day. An *owner client* is
   the mail app of an owner's account, not the device that holds the owner key. The list comes through
   the vault, so the client checks it against the edge-signed `store_head` in a fresh receipt. It keeps
   the newest list that matched, with that receipt, and the newest install manifest, whole. `doctor`
   and the owner client warn when the newest matched list is older than 48 hours. The daily list never
   gives a head: it gives device stops, ended accounts, receipt facts and a witness.

   *The bundle.* A file with three signed parts: the roster chain, the configuration that lists the new
   edge's keys, and the list. The list is signed under `inkfoldmail/v1/sig/rebuild-list` by the
   threshold of the roster in force, over
   `{install_id, edge_id, seal_epoch, sha256(roster), sha256(configuration), sha256(backup manifest), count, hash}`.
   At a first setup the manifest field is empty, and so is the list. The file also carries the newest
   install manifest, whole, and the pin chain and newest KeyBundle of every account that has a card. So
   the vault can neither keep such an account held nor hold back the keys that reception needs.

   *What the list holds:*
   - for each account a line: `account_uuid`; `head_hash`, the hash of the last link of its pin chain,
     or empty; `keybundle_floor` (ADR-002 point 7); its device stops; and `ended`, the hash of the
     owner signature that ended the account, or empty;
   - for each address its entry, with every field of ADR-013 point 5. The entry is the authority after a
     rebuild: the edge replays no old grant;
   - for each domain its state and serial and, where V1 has catch-alls, the fields of ADR-013 point 9;
   - no delegation. Every one ends at a rebuild, and an owner signs a new one where V1 has them.

   Suspensions are not in the list: the vault's word sets and lifts one, so the vault sends them again.

   *The card.* The list must be fresh when it is signed, by a party that is not the vault. That party is
   the member. A card is a file that the member's app writes: the account's whole pin chain, with a link
   not yet acknowledged; its newest receipt from the lost edge, with the entries; the newest signed
   grant for each of its addresses; and its newest KeyBundle. The device list goes in only when the vault
   is lost too, because INV-11 names devices. What counts as lost is not settled (ZA-01), and the part that touches
   INV-11 is the CEO's.
   - *The words come first.* The app writes a card only after the member enters the current recovery
     words. It derives the member recovery key and compares it with the one at the head of its own
     chain. If they differ it says "this device is out of date, or these are not your current words" and
     writes no card. This protects an honest member from an old device. It stops no thief, whose own
     program need not ask.
   - *A member who has lost the words* can still hand over a card, marked "words not checked". The tool
     accepts it only when its code was compared, the owner has confirmed with the member that the words
     are lost, and the owner has asked for a card from every device the member has. It keeps the longest
     chain and says that it cannot check whether a reset is missing. If the newest receipt names a head
     that the chain lacks, or the cards fork, the account is ended (ADR-013 point 4).
   - *The code.* Both screens show a code taken from the hash of the card file, and the owner and the
     member compare it in person or on a call the owner recognises. It is at least 80 bits of the
     existing hash (the reviewer's figure, for the cryptographer to confirm). The app also says how many
     resets the chain has and when the receipt was issued, and the member confirms both.

   *How the owner's tool builds the list.* The numbers are those of design A, section 2.
   1. A card counts for nothing until its code was compared. An uncompared card changes no line.
   2. The tool verifies the chain in the card, link by link.
   3. It verifies the receipts it has for the account, and accepts one only under a seal key that stands
      in a configuration the owners signed after reading that key back from that edge. It takes the
      newest by `issued_at`. If the owner device itself was lost, the tool takes that configuration from the owner
      client or a running host and verifies it under the roster chain. A false one then needs an owner key together
      with the vault, which is the residual of ADR-014 point 8.
   4. Not settled; see design A, section 9. This point is not rewritten.
   5. `head_hash` is the last link of the chain in the card. It may be newer than the receipt. This step rests on
      step 4: until that is settled, no head is taken from a card whose chain does not contain the head that the
      newest receipt names.
   6. Of two compared cards for one account, if one chain contains the other the tool keeps the longer
      and names the other as a warning. If they fork it uses neither. How a member who has the words then
      settles the fork rests on step 4.
   7. Address entries are built from signed grants first: ADR-013 point 9.
   8. The floor, and with it the device list, is set as ADR-002 point 7 says. Device stops come from the
      daily list, and the vault sends later ones as stop frames.
   9. An account with no card gets an empty `head_hash`. Its addresses still go in. Before signing, the
      tool names each such account and says that it stays held until the next rebuild, and that until
      then, or until it is ended, nobody can add an alias or an account, the owners included. The owner
      may wait for the card, sign without it, or end the account.
   10. An account that the daily list, an account end or the last rebuild list calls ended gets a line
       that says `ended`, with no head. That includes an end that the edge never acknowledged, and one signed
       under an earlier roster. A card for it is refused.

   With a threshold above 1, each signing owner's tool runs these steps again against that owner's own
   daily list and shows every line that differs. A line whose chain does not contain that list's head
   needs that owner's own comparison with the member. The threshold is that of the roster which root marked as in
   force on the blank edge. So it protects only as far as the person who provisions the edge is honest. Whether V1
   has thresholds above 1 is the CEO's (ADR-014 point 2).

   *Held and live.* The edge takes one list for each rebuild epoch, from a file placed on the host, and
   only if the roster in force, this `edge_id`, this seal epoch and the hash of the configuration in
   force all fit. Any other list is refused, and the edge tells the operator. Each account starts *held*,
   or *ended* if its line says so. A held account becomes *live* by one event: the edge holds a chain
   whose last link has exactly the listed hash and whose links verify. Any carrier may bring the chain,
   the vault or the file, because the hash decides. Everything else offered for a held account, a longer
   or shorter chain, a link, a reset, a rotation, a KeyBundle or a confirmation, is refused, and nothing
   of it is stored. A device cannot release an account, and neither can an owner key alone.

   *The first link.* The edge verifies from the enrolment binding onwards. The `account` grant is
   neither needed nor judged, since its signer may have been removed. The owners' signature on the list
   stands in its place, for the binding's own signature too. An account made after the list has its
   grant, and point 3 applies to it.

   *When it ends.* The install is *rebuilding* while at least one line is held, and *open* when every
   line is live or ended. The edge works this out from what it stores. Nobody declares it, no time runs
   and the vault cannot bring it about. While *rebuilding,* a grant for an account or address outside
   the list is refused for everyone, an owner key and a file included (ADR-013 point 9, and the
   conditional paragraph in its point 4). So one member with no card stops every new alias and account.

   *What works meanwhile.* The accepted list stands in for the routing snapshot, for reception only, for
   at most 16 days from the moment the edge accepted it (ADR-016). Mail for a live account is taken at
   once, with or without a vault. A held account's address answers `451`, an ended one's `550`. A live
   account sends only once the vault has declared that it has sent every suspension it holds, and only
   with the snapshot authority of ADR-016 point 10. A stop or a suspension is applied in every state.
   Outbound counters start at the daily cap, not at zero, until the next day (ADR-018 point 5). While
   the edge is holding for a restricted vault, stops, suspensions and the declaration wait for the lift
   (design C).

   *Afterwards* the owner's app compares the first list it fetches with the bundle the tool kept, and
   warns on any difference. Each member's app compares its new receipt with its last copy.

   *The residual, proposed and not accepted* (WA-10). Whoever holds the threshold of owner keys, which in
   a household is one key, and can place a file on the edge can write a head of their own for any
   account, any `send_holder`, any `may_send` and any stop. They then receive that account's new mail
   and send as it, and they can end any account. They read no stored mail and obtain none of the
   member's keys. The member's app shows a foreign chain head at its next receipt, unless that person
   also forges receipts. The only repair is a new rebuild epoch with an honest list. The same person can
   do as much with root on the edge, and that leaves no trace.
8. **Pin reset** (a stolen device, or keys replaced for any other reason) is signed by the member
   recovery key: the `recovery_pub` in the latest link of the chain that names one (ADR-017). The link
   is `{install_id, account_uuid, sha256(previous link), new_aik_pub, new_recovery_pub}`, under the
   label `inkfoldmail/v1/sig/pin-reset`. No owner or admin key can sign a reset, and neither can an AIK
   or the vault. Awaits the CEO (WA-10): *on a "yes"* every sentence that says an owner key cannot reset
   a pin carries the words "except through the list that the owners sign at an edge rebuild" (point 7).
   *On a "no"* there is no such list and no exception. After a reset the device list starts again under
   the new AIK, and the edge refuses the old AIK's bundles and device lists. A reset adds a link to the
   chain, so every client of the account sees `chain_len` rise (point 4). It is complete when the edge
   has acknowledged it. Every other device of the account is then linked again from the device that made
   it (ADR-003 point 4).

   The member recovery key is a key of its own, derived from the recovery words under the label
   `inkfoldmail/v1/recovery/reset`. It signs resets and nothing else. Calls to the vault are signed
   with the recovery identity key (ADR-009 points 3 and 9). The recovery secret is replaced only by a
   reset, which needs the old words. The vault changes the registered recovery identity and the wrapped
   account key only when it is shown that link. What proves that the wrap and the identity belong to the
   link is open (see "Open"). After a loss, recovery is followed by a reset while the
   words are in memory. `spec/crypto.md` gives the full procedure.

   V1 has no way to replace recovery words that are lost while devices remain (decision H34). A member
   in that position, or one who believes the words were copied and cannot reset first, moves to a new
   account. While a device remains, the old account can sign a release for its addresses, so that the
   new account can send from them (point 6). The onboarding text says so. Every other device of the
   account shows a notice when a device is added through recovery or a reset is made.

   A member who has lost every device and the recovery secret cannot reset. The owner can then only end
   the account (ADR-013 point 4), create a new one and move the address to it, which is a visible
   reassignment and gives no access to the old mailbox. The new account can receive mail for the
   address. If the old account is the address's `send_holder` (point 6), the address can never send
   again in V1, because nobody can sign the release (decision H42). The onboarding text and the operator
   guide say so. They also say that an address meant to pass from one person to another is handed over
   with a release while the earlier holder can still sign. *During an edge rebuild,* a reset is refused
   for a held account (point 7). Whether and how a member can make one before the list is signed is step
   4 of point 7, which is not settled.

9. **If the edge cannot be reached during enrolment,** enrolment does not finish. No account exists on
   the edge, the invite stays unused until it expires, and the owner issues a new one. The vault removes
   the half-created account when the invite expires. An enrolment that stops before the member has
   entered the recovery words again leaves nothing to remove: no binding has been sent, the invite is
   unused, and a restart begins again with new words (ADR-017 point 4).

**Numbers still to set** (design A, section 7)

- The age of the receipt in a card, on the day the edge was lost, above which the tool no longer takes
  the card as fresh. It belongs to step 4 of point 7 and is not settled with it.
- How long a change may stay pending before the app warns the member (point 4).
- The largest bundle the edge will parse and the largest card the tool will parse (INV-5, point 7).
- The length of the code that owner and member compare: at least 80 bits is the reviewer's figure
  (WA-06). The cryptographer confirms it.
- Two figures in use are starting values, judgment (ruling X-38), and neither goes into a wire type before it is
  set. *24 hours* before the app's warnings on a version, a configuration or a missing receipt (point 4): set by
  the longest ordinary time to a fresh receipt in the pilot. *48 hours* for the age of the newest matched daily
  list (point 7): set by how often owner clients are online in the pilot.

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
- **G. Release chains by a confirmation of the AIK at their head, or after a time.** This record's rule
  until the redesign. Whoever extended a chain chose the key at its head, so the confirmation proved
  nothing (VA-03), and a replaced sheet could reset a shortened chain (VA-02).
- **H. Exact match against the owner's daily list alone.** A vault that cuts the chain at the head of an
  old list matches it, and the replaced key is live again. Hence the card (point 7).

## Consequences

- New contract elements at M0: `ck` in the invite grammar; the `AikPin` and `PinReceipt` EVP frames;
  `invite_pub` in `system.sql`; edge seal keys in the configuration schema; `Key/get` returns the
  receipt; the pin chain with its three kinds of link; the rebuild list with its bundle, and the states
  *held*, *live* and *ended*; the address entry of ADR-013 point 5, and the release with its epoch.
- The invite link becomes the root of trust for a new account. Someone who reads the link before the
  member does, and who also controls the vault, can still substitute keys, so adversary A14 stands.
- An invite can no longer be an ordinary web link that works before the app is installed. The member
  installs the app, then scans the code or opens the `inkfoldmail://` link. This is a usability cost.
- A rebuild asks every member to act: open the app, enter the words, hand over a card and read a code to
  the owner. A second mistake or a member who returns late means the whole rebuild again (design A,
  section 8). In a two-account household: do not sign before both cards are there.
- An owner key alone cannot sign a reset, read stored mail or reach mailbox keys. What the threshold can
  do through a rebuild list is the residual of point 7. A compromised owner device can still create
  accounts and reassign addresses, which sends *new* mail for an address elsewhere. The member's client
  reports a moved address within a day, also one that was moved away and back (point 4). ADR-014 says
  when a stolen owner key can be removed.
- A residual: an owner key together with control of the vault can list a seal key of its own. With it
  that party can forge receipts and read outgoing mail that a member's device seals to a false
  submission key. It can also hide a moved address in this way, and so read its new incoming mail
  too (ruling X-34). Clients warn when a seal epoch appears that they have not seen (point 4).
- Residuals on sending from an address that another member held (ADR-013, ADR-018):
  - The rebuild list is owner-signed, so its signers can write a false `send_holder`, as they can write
    everything else in it (the residual of point 7).
  - `send_holder`, `assigned_by` and stops are facts that only the edge made. No member or owner key
    signs them. If the lost epoch ended as *compromised*, the owner confirms them all, for each address.
    A compromise that nobody noticed can still leave a false one behind.
  - An alias that nobody reported is not in the list. When the install is *open* another member can claim
    it.
  - Founding the install again uses such a list too (point 3). Its signers can write any holder and any
    `send_holder`. The client shows the member at the re-anchor which addresses the account holds now, and
    which it held before and no longer holds.
  - Whoever has root on the edge host can use the domain signing key directly and send as any address.
    No rule inside the edge software prevents that; it is the live edge compromise the spec already
    lists among the risks it accepts.
  - Every device holds the AIK. An unlocked device in the wrong hands, together with an owner key, can
    release and move that member's address, and a later reset does not undo it. The password asked for
    a release limits this (point 6), and the member's other devices warn (point 4).
- On a single host the separation this relies on is gone. See ADR-012.
- Tests: a forged binding gives `451`; a second binding under one grant is refused; a receipt for
  another AIK stops enrolment; a receipt with a stale nonce or a lower `chain_len` raises the warning.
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
  the client shows that state until a fresh receipt arrives; an address moved
  away without a release still shows to its `send_holder`, with another holder, and one moved with a
  release is gone from that account's entries; a member's app never receives the body of the
  install manifest.
- Tests for the app's roster: a new member under an invite made after a roster change does not wait; an
  app recovered from an older wrap waits 72 hours by its own clock, whatever `effective_at` says; setting
  by hand is refused for a typed fingerprint and for a chain that does not start at the first roster the
  app pinned (design B, end of section 6).
- Tests for a moved address: a second owner-signed grant that sets `may_send` to true without a release
  is refused, also when the first holder only ever received on the address; one with a release is
  accepted, and the same release in another grant is refused; an address moved away and back can send
  again with no release; a release on a connection with no completed password login is not relayed.
- Test for a re-anchor: the client shows an address that the account held before and no longer holds;
  it ends with a reset and new words; a member without the words is told that no recovery works any
  more.
- Tests for a rebuild: those at the end of design A, section 6, except the ones that rest on step 4 of
  point 7, and these. A second list in one epoch is refused, and so is one for another `edge_id`, epoch,
  roster or configuration, or one signed below the threshold. A chain one link shorter or one link longer
  than the listed head leaves the account held and stores nothing, whoever signed the extra link: a
  replaced AIK, a replaced recovery key or the current one. The listed chain is accepted from the vault
  and from the file. A card is not written for words that do not fit the chain. An uncompared card
  changes no line. A card for an ended account is refused. A KeyBundle below the floor is not served. A
  stop and a suspension are applied while the install is *rebuilding*. No submission goes out before the
  vault's declaration. Outbound counters start at the cap. A pin store without its TPM is discarded. A
  host that is not blank refuses a provisioning file. A restart in the middle of a rebuild loses no
  state.
- A test this record first listed, "an older pin store is rejected", is withdrawn. The edge alone cannot
  tell a restored snapshot of its volume from the current state. The client-side `chain_len` check and
  two receipts of one epoch that show a step backwards (point 7) are what detect a rollback.

## Open

1. *A reset at a rebuild (point 7, step 4).* Not settled; see design A, section 9. Design A's own status
   tables call WA-02 and XA-05 closed by that same step, while its section 9 says that no record is
   rewritten from the path. This record follows section 9, and ruling X-40 confirms it.
2. *What ties a wrap and a recovery identity to a reset link (point 8).* Design C, request 5, states a
   minimum and its residual, and leaves the question to the cryptographer. Put to the CEO (`resolutions.md`, list E).
3. *How long a device may hold what a pending reset needs* (VA-19; design A, open point 8). It belongs to
   ADR-017 point 6. In ordinary running: left unruled by the CTO (`resolutions.md`, list D).
4. *Recovery while the edge is lost or rebuilding* (design A, open point 5, and XA-08). A healthy vault
   must allow it (ADR-009 point 2), but not before WB-09 and WC-11 are answered. A closed account on a restored
   vault runs none until the owners'
   approval has a form.
5. *Founding again (point 3).* Design A has the owners list every old address in the new install. It does
   not say under which roster chain and which `install_id` the tool verifies the old grants and receipts.
   Nor does any text say what the vault checks on a re-anchor binding (VA-12).
   Working reading (X-51); needs the CEO's yes through SCR-009; not in force.
6. *The owner's choice of an address (ADR-013 point 9)* when no receipt exists: which `send_holder` it
   writes (design A, open point 9).
7. *Which process writes the pin store when a file is placed.* Point 6 makes `edge-spool` the only
   writer while the edge runs. Design B's command writes what it accepts, and names no process.
   Working reading (X-69); needs the CEO's yes through SCR-002; not in force: `edge-spool` stays the only writer.
8. *A second edge* that survives the loss of the first is better evidence than any list. Not designed.
   VB-23: put to the CEO (`resolutions.md`, list E).
9. *Names for `spec/evp.md`:* the frame of the vault's declaration on suspensions, and the frame by which
   the edge tells the vault that an account is live or ended. That document names them (ruling X-39).

## Findings against this record

| Finding or ruling | State |
|---|---|
| VA-01 | Answered here in point 7 (file only, threshold, one list per epoch). The residual awaits the CEO (WA-10) |
| VA-02 | Answered here in point 7: a reset on a held chain is refused. How the member then repairs the account rests on step 4, not settled |
| VA-03 | Answered here in points 6 and 7: no confirmation exists; a lost race is signed again |
| VA-04 | Answered here in point 1 and in ADR-014 point 4 |
| VA-05 | Answered in ADR-014 points 5 and 6; awaits the CEO (WB-09) |
| VA-06, VA-20, VB-35 | Answered here in point 7 and in ADR-013 point 9: no time window is left |
| VA-07 | Answered in ADR-013 point 5; the entry is in the receipt here (point 4) |
| VA-08 | Answered in ADR-013 points 1 and 9 |
| VA-10 | Answered: the household in point 7, item 1 in the Consequences, and item 3, that a reset reaches the edge through the vault, in ADR-003, ADR-017 and ADR-018 (ruling X-34) |
| VA-11 | Partly. The entries go to the `send_holder` too, so a move without a release and one with it look different (point 4), and a release names an epoch (point 6). The sentence that a compromised vault can skip the password check is in ADR-013, ADR-017 and ADR-018 (ruling X-35). A delay before a release takes effect: put to the CEO (`resolutions.md`, list C) |
| VA-12 | Partly, in point 3. The vault's own check on a re-anchor: working reading X-51, not in force |
| VA-13 | Put to the CEO (`resolutions.md`, list C). It includes an enrolment that the edge has pinned and that never finishes (point 9), and a device with neither words nor password (point 8) |
| VA-14 | Answered in ADR-014 point 6; awaits the CEO (WB-09) |
| VA-15 | Answered here in point 7: what is refused is listed, and the rest follows its ordinary rule |
| VA-16 | Answered here in point 7 as an attack. A needless rebuild still costs an outage |
| VA-17 | For rosters: answered in ADR-014 point 4. For facts only the edge made: the residual stands in the Consequences, put to the CEO (`resolutions.md`, list C) |
| VA-18 | Answered in ADR-002 point 7 |
| VA-19 | Left unruled by the CTO (`resolutions.md`, list D). ADR-017 |
| VA-22 | Partly. The confirmation of a grant is gone, and reply codes are left to ADR-016. Point 3 still gives `451 4.7.0` where no chain is held. Working reading X-53, not in force: ADR-016 point 11 is to become the only place where a reply at `RCPT` is stated |
| VA-23 | Answered here: the 24 hours and the 48 hours are marked and listed under "Numbers still to set" (ruling X-38) |
| VA-24 | Partly. The list's signers and `roster_serial` are answered here (points 7 and 4). The rest is in ADR-013 and ADR-014 |
| VB-08 | Answered here in point 7 and in design A section 5, VB-08: the edge first, from the list and the cards |
| VB-23 | Put to the CEO (`resolutions.md`, list E). A second edge is not designed |
| WA-01 | Answered here in point 7, "The words come first". Residual: old words in an old device |
| WA-02, XA-05 | Answered in design A section 2 step 4, which is not settled and is not written here. Open in this record: "Not settled (step 4)" (ruling X-40) |
| WA-03 | Answered here in point 7, steps 3 and 7. Residual in the Consequences |
| WA-04 | Answered here in point 7, "When it applies" |
| WA-05, XA-01, YA-01 | Answered in ADR-013 point 9, with the residual stated there |
| WA-06, YA-07 | Answered here in points 4 and 7; numbers to confirm and to set |
| WA-07 | Answered here in point 7, for a threshold above 1 |
| WA-08 | Answered here in point 7, steps 1 and 6. The way out of a fork rests on step 4, and so does step 5 |
| WA-09, WC-14, WC-16 | Answered here in points 4 and 7: `ended`, and the whole install manifest |
| WA-10, YA-03 | Awaits the CEO |
| WA-11 | Answered in ADR-013 points 5 and 9. The serial in the daily list awaits the CEO (WA-10, part 4) |
| WA-12 | Answered here in point 7, "The card", except what counts as a lost vault (ZA-01, not settled) |
| WA-13 | Answered here in point 7, "What works meanwhile" |
| WA-14 | Answered here in point 6 (the release) and in ADR-013 point 9 (address texts) |
| XA-02 | Answered here in point 7, "The card" |
| XA-03, YA-05 | Answered here in point 7 and in ADR-016 |
| XA-04, YA-02 | Awaits the CEO (WA-10 and WB-09). Not in force: ADR-013 point 4 |
| XA-06, YC-01, ZA-01, ZA-02, ZA-03, ZC-01 | Open: not settled (design A, section 9) |
| XA-07, YA-04 | Answered here in point 7, step 10, and in ADR-013 point 4 |
| XA-08 | Open: the form of the owners' approval (designs A and C, "Open after round 2") |
| WB-01, XB-01 | Answered here in point 1. Residual: a member talked into scanning a false code |
| WB-03 | Answered here in points 1 and 7, and in ADR-014 point 5 |
| WB-09 | Awaits the CEO |
| WB-10 | Answered here in points 1 (reading back) and 4 (the louder warning) |
| WC-02 | Open: request 5, on point 8 |
| X-1 point 7, X-19 | Answered here in point 4, with more fields in the entry |
| X-7 | Answered here in points 3, 5 and 8 |
| X-8 | Points 2 and 4 replaced by design B. Point 8 (the roster pin) changed by point 1. Point 9 stands in the Consequences |
| X-9; X-16 points 1 and 2; X-20 points 1 to 4; X-24 point 2; X-29 points 3, 11 and 16 | Replaced by design A; answered here in point 7 |
| X-16 point 4 | Answered here in point 7, now with two receipts as the proof |
| X-16 point 5; X-20 point 5; X-23; X-29 points 1 and 15 | Replaced by design B; answered in ADR-014 points 4 to 6 |
| X-15, X-25 | Replaced by design C where they deal with a restored vault; ADR-007 |
| X-17, X-29 points 2, 12 and 17 | Answered here in point 6 and in ADR-013 point 4 |
| X-27 | Answered here in points 3 to 6. The confirmation of its point 1 is gone |
| X-28 point 6, X-29 point 10 | Answered here in point 3. The list now carries every old address, so the store is not empty |
| X-29 point 4 | Answered here in points 5 and 8, for normal running |

## Spec changes owed (SCR)

| Section | The spec says | Proposed |
|---|---|---|
| B5.1 | "The edge pins each account's AIK at enrolment and accepts a new AIK only when the old AIK signs the rotation (E-1)." | "The edge pins each account's AIK at enrolment, from an owner-signed grant and a binding signed by the invite key. It accepts a new AIK when the old AIK signs the rotation or the member recovery key signs a reset." *On a "yes" to WA-10, also:* "On a rebuilt edge it accepts the chain whose last link the owners' signed list names." |
| B6.10 | "It signs the KeyBundle and its own rotations. The edge pins it (B5.1)." | "It signs the KeyBundle, the device list, its own rotations, route grants and releases. The edge pins it, and a reset signed by the member recovery key replaces it (B5.1)." |
| Appendix E, E-1 | "After loss, the edge re-pins only from a fresh AIK-signed attestation sent by a device." | *On a "yes" to WA-10:* "After loss, the edge takes a pin chain only if its last link is the one the owners' signed list names. The list is built from cards that members hand to the owner." |
| B1.2, INV-11 | "No member or admin can read, enumerate or modify another account's mail, keys, devices or metadata" | *On a "yes" to WA-10,* a written exception: "except that the list which the owners sign at an edge rebuild, or when an install is founded again, names the key of every member". *On a "yes" to part 4,* the exception also names each alias's `allowlist_serial` in the owner's daily list |
| B5.2 step 7 | "Its fingerprint is pinned through the signed device list." | "Clients accept it only from the owner-signed configuration." |
| B5.3 | The frames of `EdgeToVault` and `VaultToEdge` have none for a pin, a receipt or an account's state | Add them in `spec/evp.md` (points 3, 4 and 7) |
| B5.5 | "CREATE TABLE invite(id BLOB PRIMARY KEY, secret_hash BLOB NOT NULL, …" | `invite_pub` in the place of `secret_hash` |
| B5.10 | The invite link has "`iid=<b64u install pub>&s=<b64u 128-bit secret>`" and no roster, and is an `https` URL | Add `ck=`, the fingerprint of the roster in force when the invite is made. The secret travels only in the `inkfoldmail://` form (ADR-009 point 5) |

## History

- 2026-12-28, redesigns. Where this record and a design differed, the design won. Point 1: the invite
  names the roster in force, not roster 1, and the edge is told its roster by file. Point 4: the entry
  fields, the manifest's hash, `roster_serial` as the roster in force. Point 7: replaced whole.
- Removed with the old point 7: the confirmation under `inkfoldmail/v1/sig/rebuild-confirm` (label
  retired), the 24 hours for a missing chain, the 7-day window, the limit on the list's age, "has
  published a bundle since the rebuild", and the replay of old grants.
- Cut from V1 by the designs, so not in this record: supplements (a second list in one epoch); the
  `finished` mark; the words-only path and `recovery_hash`; `allowlist_hash`; configurations stored behind
  a waiting roster; a snapshot carried by file. Organisation recovery is not in V1 (ADR-017).

## Revisit trigger

The cryptographer's review; the first usability test of enrolment; any change to who holds the owner
keys.
