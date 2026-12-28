# ADR-014: The owner key: origin, custody and rotation

- Status: Proposed (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
  Under gate G5, production and signing keys are the CEO's.
- Resolves: finding R-04 and R-05 of the step-0 review (`spec/review/step-0-reviewer-report.md`). It is
  not an Appendix E item. Related: ADR-001, ADR-010, ADR-013.
- Date: 2026-12-28. Revised the same day for the CEO's architecture decision. Amended on 2026-12-28 after
  the second review: RC-04, RC-08, RC-09, RC-10, RC-16, RC-17, RC-21, SG-03, SG-07, SG-11, SG-12, SG-16,
  SG-19, RS-05, RS-06, RS-08, RS-11, RS-12, RS-17. After the fixes: FX-12, FX-13, FX-14, FX-17, FX-18,
  FX-19, FX-20, FX-41, FX-46, FX-47, FX-52, FX-58.

> **Not sound yet (2026-12-28).** An independent review of this record after its fixes
> (`spec/review/second-review/fix-review-identity.md`, findings VA-01 to VA-25) found that the rules for
> an edge rebuild, for a delayed roster and for first setup do not hold. Those rules are being designed
> again. Do not build on them; the rules for normal running stand.

## Context

ADR-001, ADR-010 and ADR-013 make the owners' config-signing key the root of trust for pins, routes,
edge seal keys and pin resets. The independent review found that the spec does not give that key what a
root needs:

- **Origin.** `inkfoldmail init` "generates keys and signed configuration" (B5.12). The key is then born
  on the machine that runs `init`, normally the vault host, which is the machine the key is meant to be
  independent of.
- **Custody.** B5.9 calls the key hardware-backed and also gives it a printed recovery sheet. A key that
  can be printed is not held by hardware. "The owners'" key is pinned as one fingerprint, so several
  owners would share one exportable secret, and one of them could never be removed.
- **Rotation.** Nothing says how the key is replaced after loss or theft, or how the edge and the clients
  learn the replacement.
- **What it signs.** An owner must sign each edge seal key, but nothing says how the owner's device
  learns the true key. If it arrives through the vault, the vault can substitute its own.

## Decision

1. **One key per owner, born on a device kept for that purpose.** Each owner has an Ed25519 signing
   key, generated on a device the owner controls and dedicates to this role: a hardware security key, or
   a spare phone or computer that is not used for daily mail. It is never generated on, copied to or
   stored on the vault host or the edge.
   `inkfoldmail init` takes owner *public* keys as input and never sees a private one.
   In these records an "owner device" is a device that holds an owner key, or the computer a hardware
   owner key is used with. An "owner client" is something else: the mail app of an owner's account. It
   is the owner client that keeps the daily list of ADR-001 point 7 and the backup record of ADR-007
   point 6.
   - *What matters about the device* is that the key asks for a PIN or a passphrase at every use, so that
     a stolen device is not an unlocked one. A hardware security key does that. It has to be bought,
     which is the CEO's decision. A spare computer that keeps the key file under a passphrase does it at
     no cost.
   - *An owner key is never copied.* An owner who wants a spare makes a second owner key on a second
     device, and the roster lists both. The roster counts keys, not people.
2. **A signed roster.**
   `{v, install_id, serial, sha256(previous link), owners: [owner_pub], recovery_pub, recovery_enc_pub, threshold, created}`,
   signed under `inkfoldmail/v1/sig/owner-roster` by the rule of ADR-003 point 2. In a roster,
   `recovery_pub` is the *owner* recovery key. The member recovery key of ADR-017 is a different key.
   Roster 1 is signed by every key it lists. The invite link's `ck=` is the SHA-256 of roster 1. A
   roster's hash, here and everywhere, is taken over the bytes that are signed, without the signatures.
   Every link in the roster chain, a roster or a cancellation (point 4), names the SHA-256 of the link
   before it. The successor of roster *n* carries exactly serial *n+1*. A cancelled roster keeps its
   serial, and the next roster takes the next serial. A roster is valid if `threshold` owners of the
   roster in force signed it, or if the owner recovery key of that roster did (point 4).
   The default threshold is 1 with one or two owners and 2 with three or more. Clients and the edge pin
   roster 1 and follow the chain.
   - A roster signed by owner keys takes effect at once, unless it changes `recovery_pub` or
     `recovery_enc_pub`. Then it takes effect after the 72 hours of point 4, and the owner recovery key
     of the current roster may cancel it.
   - One roster waits at a time. While one waits, the edge refuses another successor. After a
     cancellation the next may follow.
   - When two valid successors of the same link exist, the edge and clients keep the first they verified
     and alert on the other.
3. **What owner keys sign.** Any one owner in the current roster may sign configuration (which lists the
   edge seal keys), account-creation grants, reassignments and delegations. A change to the roster needs
   the threshold. Every signature names the roster serial it was made under. An owner key cannot reset
   an account's pin (ADR-001 point 8).
   - Any one owner may also sign the lift of a restored vault's restriction, under
     `inkfoldmail/v1/sig/restore-lift` (ADR-007 point 8).
   - A configuration is signed under `inkfoldmail/v1/sig/config`. The edge rejects one whose version is
     more than 1,000 above the version it holds.
   - A delegation ends when a roster removes the key that signed it.
   - A configuration signed by a key that has since been removed stays in force until a remaining owner
     signs the next version. No seal epoch it added is trusted until then.
4. **A separate owner recovery secret, on paper.** At setup the owner's tool generates one more secret
   and shows it once, as 24 words, for the printed recovery sheet. The owner device that runs the tool
   shows the words. A hardware security key has no screen, so there it is the computer the key is used
   with. It is never the vault host or the edge. No device stores the words. Two key pairs are derived
   from them, and only their public halves go into the roster:
   - a *signing* key, the *owner recovery key* (`recovery_pub`). It has two powers: to sign a new
     roster, and to cancel an owner-signed roster that changes the recovery keys (point 2). A roster
     signed by it alone takes effect 72 hours (starting value, judgment) after the edge first
     receives it. During that time every owner is alerted, through the vault and by the edge's own
     notice (ADR-016 point 5), and any owner key of the current roster can cancel it;
   - an *encryption* key (`recovery_enc_pub`), to which the vault seals the backup of its install
     identity key (ADR-007, point 7). The vault needs only the public half, so it can do this
     unattended. Opening that backup needs the sheet.

   This settles the conflict in B5.9: device keys never leave their devices, and the sheet holds other
   keys. It holds two, not one. The signing key works only after 72 hours and in the open. The encryption
   key opens the backup of the install identity key at once and silently.

   *The 72 hours.* The edge counts them once, from the moment it first receives the roster. It writes
   that moment to its audit chain and reports it in every `PinReceipt` (`pending_roster`,
   `effective_at`). Clients and the vault take `effective_at` from the receipt. The roster's own
   `created` field is never used as a clock. A delayed roster that a receipt of the current edge shows
   as in force is accepted on replay with no delay, so a restored vault does not wait again. Having a
   successor in the chain gives no such right: a thief with the sheet could sign roster *n+1* and then
   *n+2* with the owner key that *n+1* lists. A delayed roster is in force when a receipt of an edge the
   verifier already trusts shows it in force, and in no other way. Point 5 says when it is in force at
   a re-key, and when it waits.

   *A cancellation* is `{label, install_id, sha256(roster), serial}` under
   `inkfoldmail/v1/sig/roster-cancel`. The roster it names is the link before it. It is itself a link in
   the roster chain, so a replay meets it.

   *Where the words are used.* They are entered only into the owner's tool on an owner device, never on
   the vault host or the edge. To restore a vault, the owner device opens the identity backup and hands
   the identity key to the new host. Setup is not complete until the owner has entered the words again
   and the tool has reproduced `recovery_pub` and `recovery_enc_pub`.

   An owner who is also a member holds two sheets of 24 words: this one, and the member's own
   (ADR-017 point 3).
5. **An owner confirms each edge seal key directly with the edge.** `edge-keyd` generates every seal key
   on the edge, so INV-2 holds. Before signing a configuration that lists a seal key, the owner's tool
   reads the public key from the edge itself, in one of two ways:
   - over SSH from the owner's computer, with the edge's host key confirmed when the edge was first
     provisioned. The host key's fingerprint is read from the edge's console, at provisioning and again
     after a hardware replacement, before SSH is used; or
   - from the fingerprint that `edge-keyd` shows on the edge's console. The owner types or scans it into
     the signing tool, and the tool compares.

   The signing step refuses a seal key that was not confirmed in one of those ways. The key is never
   taken from the vault or from EVP.

   *Three keys, one step.* In the same step and the same way the owner confirms the edge's seal key, its
   EVP certificate key and its WireGuard key. The owner-signed configuration lists every edge, and all
   three keys for each `edge_id`. The vault pins the edge from there only. When a seal epoch ends, the
   configuration says whether it ended as *retired* (hardware lost) or *compromised*.

   *The other direction.* In the same check the tool reads back the roster fingerprint the edge has
   pinned, and refuses to sign if it is not that of roster 1.

   *The first setup, in order.* It uses two versions of the configuration, so that no process starts
   without a signed one. INV-8 holds as written.
   - The owner makes the owner key and the sheet, and signs roster 1. `init` builds configuration version
     1 and the owner signs it. It names the install, the domains and roster 1, and lists no edge keys.
   - The edge starts under version 1, with the fingerprint of roster 1 in its provisioning. `edge-keyd`
     makes the edge's keys and shows their fingerprints on the console. An edge whose keys the current
     configuration does not list accepts no mail and no link from the vault.
   - The owner makes the check above and signs version 2, which lists the three keys. From then on the
     edge and the vault serve.

   *At a re-key* the owner's tool also hands the edge the current roster chain directly, over the same
   channel. The edge accepts no older roster.
   - *In force at once:* a roster signed by owner keys that leaves the recovery keys alone, and a
     delayed roster that a receipt already showed as in force. The edge has no earlier state to protect,
     and the direct check is the anchor.
   - *Waits:* a delayed roster that no receipt shows as in force. It waits 72 hours at the rebuilt edge,
     counted from the hand-over, and the edge serves only after that. This is one rule for three cases:
     the edge was lost while the roster waited; its time ran out after the last receipt; or it was
     signed after the edge was lost. The lost edge's `effective_at` is not used, so the first two cases
     wait again.
   - *Meanwhile* an honest vault passes the waiting roster to clients, so that an owner key can cancel
     it. A cancellation signed in that time is part of the chain. So a stolen sheet with access to the
     edge's console gains no shortcut.
   - Senders' servers defer mail while the edge is down, as in any outage.
6. **Distribution.** Rosters and configuration travel through the vault: over JMAP to clients and in an
   EVP `Config` frame to the edge (finding AF-15). Each end verifies them against its pinned chain, so the
   vault can delay them but cannot forge them. The receipt of ADR-001 point 4 carries the edge's
   `config_version` and `roster_serial`, with the hash of each document, so a client notices when the
   vault holds one back or shows it a different one.
   - The roster pin and chain are part of the edge's pin store (ADR-001 point 6). The pin is written
     once, and provisioning never replaces it.
   - A restored vault first takes the newest roster and configuration from the edge or an owner client,
     and verifies them from roster 1. It refuses a lift made under an older roster (ADR-007 point 8).
7. **Loss and theft.**
   - *An owner loses a device, and other owners remain:* they sign a roster without that key.
   - *The only owner loses every device:* the owner recovery key signs a new roster, which takes effect
     after the 72 hours. During the 72 hours of a pending roster no seal epoch can be signed and no
     restore can be lifted. An edge re-key or a vault restore that falls in them waits. If the edge is
     lost too, the 72 hours run at the rebuilt edge from the hand-over (point 5). The operator guide
     says to keep a second owner key, made on a second device and listed in the roster (point 1).
   - *An owner key is stolen, and other owners remain:* they remove it. The edge's audit chain lists
     every grant that key signed, for review. With two owners and a threshold of 1, the thief can sign a
     roster too, and the first one verified stands (point 2).
   - *A sole owner's key is stolen, on an unlocked device:* the sheet cannot remove it. The stolen key is
     a current owner key, so it cancels the roster that the sheet signs. The remedy is to found the
     install again, as in the last case.
   - *Only the recovery sheet is stolen:* the owners can still change owner keys. They cannot replace the
     sheet, because the thief can cancel an owner-signed roster that changes the recovery keys. Every
     roster the thief signs must be cancelled within its 72 hours. While rosters keep waiting, no seal
     epoch can be signed and no restore lifted. Nothing is taken over, but the owners cannot remove the
     stolen sheet. The remedy is to found the install again.
   - *The recovery sheet and every owner device are lost:* the root is gone. Members keep their mail,
     because their keys do not depend on it. No account can be created, no address reassigned and no seal
     key rotated. The install must be founded again with a new roster 1, which every member's client
     accepts only through a re-anchor invite. The operator guide must say this before setup, in plain
     words.

   *Founding again* makes a new install, with a new `install_id` and an empty pin store on the edge. A
   re-anchor invite names the member's existing account. The client signs a new binding with its existing
   `aik_pub` and `recovery_pub`, keeps every key, and tells the member that the install's root is
   changing (ADR-001 point 3).
   - *Every address is assigned anew.* Nothing carries `send_holder` (ADR-013) over from the old install,
     so the owner may give a member's address to another account that may send from it. That is the power
     the owner of a domain always has, and it is stated as a residual. At the re-anchor the client shows
     the member which addresses the account holds in the new install, and which it held before and no
     longer holds.
   - *A reset follows.* The member's recovery wrap still holds the old root, and a vault can always serve
     an old wrap. So the client then asks for the recovery words and makes a reset with new ones
     (ADR-017 point 6), and the member destroys the old sheet. Every other device of the account is then
     linked again from the device that made the reset.
   - *A member without the words* has no working recovery afterwards. The client says so, and says that
     an old sheet must not be used if it turns up.

8. **Succession gives no access to stored mail or mailbox keys.** A new owner is added by a roster
   change. Nothing an owner key alone can sign reaches a member's keys or stored mail: it cannot unwrap a
   key, add a device to an account, reset an account's pin or send as a member (ADR-017, ADR-018).

   *The residual.* An owner key together with control of the vault can list a seal key of its own. With
   it that party can forge receipts, and can read outgoing mail that a member's device seals to a false
   submission key. The threat model states this. The edge checks that the signed `key_id` is the key that
   opened the message (ADR-018), so such a message cannot be passed on to the real edge unnoticed.

## Alternatives

- **One shared key,** as B5.9 reads today. Simplest. Several owners then share one exportable secret, an
  owner who leaves keeps it, and theft has no remedy short of founding the install again.
- **The key on the vault host,** as `init` implies today. Then the root is the vault, and ADR-001 and
  ADR-013 protect against nothing.
- **Threshold signatures** (FROST), so that the roster is one public key. Nothing new on the wire, but an
  interactive signing ceremony and a crate that Appendix B does not list. A later option.
- **No delay on the owner recovery key.** Faster recovery. A stolen sheet then takes over the install at
  once and silently.
- **The sheet prevails over a stolen owner key.** Rejected (CTO decision H35). It would make a stolen
  sheet the stronger threat, since paper has no lock. The decision was widened after the fixes: neither
  key prevails, so the owners cannot remove a stolen sheet against its holder's objection either (point
  7).

## Consequences

- **Setup changes.** The owner creates their key on the dedicated device before the vault is
  initialised, and `init` asks for the public key. One more step, and one more device, for a product
  that promises a short setup.
- **A household has one owner.** Its protection is the device's lock and the recovery sheet. A thief with
  the unlocked owner device can create accounts and reassign addresses. With a sole owner that key cannot
  be removed, and this lasts until the install is founded again (point 7). Each affected member's client
  reports a moved address within a day (ADR-001 point 4).
- **Two keys that can veto each other.** When a sole owner's key or the sheet is stolen and its holder
  keeps objecting, the other side cannot remove the stolen key or sheet. No seal epoch can be signed and
  no restore lifted while rosters keep waiting. Founding the install again is the only way out (point 7,
  CTO decision H35).
- **The pilot should keep the owner key where it asks for a PIN or a passphrase at every use,** so that an
  unlocked theft is unlikely (point 1). Which device it is stays the CEO's choice (H21).
- **A thief who also controls the vault can do more.** An owner key together with the vault can publish a
  false seal key, and so read outgoing mail and forge receipts (point 8).
- **A residual on the 72 hours.** The vault's alert and the cancellation travel through the vault.
  Someone who holds the recovery sheet and also controls the vault can suppress both. The delay protects
  against a stolen sheet alone, not against that pair. Only the edge's own notice to the operator address
  does not pass through the vault (ADR-016 point 5).
- **Key type.** Apple's Secure Enclave holds only P-256 keys, so an Ed25519 owner key on iOS is protected
  by the keychain, not by the enclave (finding AF-25). Whether owner keys should be P-256 for that reason
  is a question for the B6.9 review and the T41 spike.
- **No organisation recovery in V1** (ADR-017). Finding R-36 closes with it.
- New contract elements at M0: the roster, the owner recovery key, the roster cancellation,
  `pending_roster` and `effective_at` in the receipt, the roster serial in every owner signature, the
  edge's three keys in the configuration, and the `Config` frame.
- Tests: a roster signed by fewer than the threshold is refused; a recovery-signed roster is refused
  before 72 hours and after a cancellation; a configuration whose seal key was not confirmed cannot be
  signed; a new signature under a removed owner key is refused from the next roster on.
- Tests for the roster chain: a roster that skips a serial, or carries the wrong hash of the one before
  it, is refused; of two valid successors the first verified is kept and the other raises an alert; a
  recovery-signed roster with a `created` date in the past still waits 72 hours from the edge's first
  receipt; an owner-signed roster that changes a recovery key waits 72 hours, and the owner recovery key
  can cancel it; a delayed roster with a successor, replayed to a rebuilt edge with no receipt that shows it in force,
  still waits its 72 hours; a restored vault accepts one that a receipt of the current edge shows in
  force; it
  refuses a cancelled one; while one roster waits, another successor is refused; after a cancellation the
  next roster names the cancellation's hash and takes the next serial; a cancellation made for another
  install is refused.
- Tests for a re-key: an owner-signed roster that leaves the recovery keys alone, handed over directly,
  is in force at once, and so is a delayed roster that a receipt showed as in force; an older roster is
  refused; a sheet-signed roster made after the edge was lost gets no shortcut: it waits 72 hours from
  the hand-over, the edge serves nothing meanwhile, and an owner key can cancel it; a roster that was
  still waiting in the last receipt also waits 72 hours from the hand-over, even when its old
  `effective_at` has passed; a cancelled roster is never in force on the new edge.
- Tests for the first setup: no process starts without a signed configuration; under version 1 the edge
  accepts no mail and no link from the vault; it serves after version 2.
- Tests for loss and theft: a sole owner loses every device and recovers with the sheet; with a sole
  owner, the stolen key cancels the roster the sheet signs; the sheet cancels an owner-signed roster
  that replaces it, and does not stop one that changes only owner keys; during the 72 hours a new seal
  epoch and a restore lift are refused; after the install is founded again, a member's client keeps its
  keys through a re-anchor invite, and shows that the root is changing and which addresses the account
  no longer holds; the reset that follows makes new words, and a member without the words is told that
  recovery no longer works; setup with a wrongly copied word does not complete.
- Tests for configuration: a version more than 1,000 above the current one is refused; after its signer
  is removed, the standing configuration stays in force and a seal epoch it added is not trusted; the
  signing tool refuses when any of the edge's three keys does not match the console, and when the edge
  has pinned another roster; the vault refuses an edge whose EVP or WireGuard key is not in the
  configuration; a lift signed under an older roster is refused.

## Revisit trigger

The cryptographer's review; the first install with more than one owner; the T41 result on hardware key
storage; any wish to run `init` with no owner device at hand.
