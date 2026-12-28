# ADR-014: The owner key: origin, custody and rotation

- Status: Proposed (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
  Under gate G5, production and signing keys are the CEO's.
- Resolves: finding R-04 and R-05 of the step-0 review (`spec/review/step-0-reviewer-report.md`). It is
  not an Appendix E item. Related: ADR-001, ADR-007, ADR-010, ADR-013, ADR-015. Mechanisms: design B in
  `spec/review/second-review/redesign/B-owner-material.md`, with designs A and C.
- Date: 2026-12-28. Revised the same day for the CEO's architecture decision. Amended on 2026-12-28 after
  the second review: RC-04, RC-08, RC-09, RC-10, RC-16, RC-17, RC-21, SG-03, SG-07, SG-11, SG-12, SG-16,
  SG-19, RS-05, RS-06, RS-08, RS-11, RS-12, RS-17. After the fixes: FX-12, FX-13, FX-14, FX-17, FX-18,
  FX-19, FX-20, FX-41, FX-46, FX-47, FX-52, FX-58. Points 1 to 8 changed the same day from the
  redesigns (see "History").

> **Still open (2026-12-28).** The rules for a delayed roster, for first setup and for replacing a host
> are rewritten from design B. Do not build on these parts yet:
>
> - *Points 5 and 6: owner-signed files placed on a host* await the CEO (WB-09). ZB-01, the wording of the
>   new sentence for INV-4, is open under it.
> - *Points 3, 7 and 8: what the owners' list may do* awaits the CEO (WA-10).
> - *Point 2: whether V1 has thresholds above 1* is the CEO's, and so is *whether V1 has delegations* (point 3).
> - *Points 2 and 4: a link signed under a waiting roster* (gap (f)). Design B's "stored behind it" and "one wait for a
>   chain received whole" are not in force. Working reading X-70, for the CEO.
> - *Smaller:* VA-12, VA-22 and VA-25 in part, VB-23, and the list under "Open".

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

1. **One key per owner, born on a device kept for that purpose.** Each owner has an Ed25519 signing key,
   generated on a device the owner controls and dedicates to this role: a hardware security key, or a
   spare phone or computer that is not used for daily mail. It is never generated on, copied to or
   stored on the vault host or the edge. `inkfoldmail init` takes owner *public* keys as input and never
   sees a private one. In these records an "owner device" is a device that holds an owner key, or the
   computer a hardware owner key is used with. The *owner's tool* is the program on it that signs. An
   "owner client" is something else: the mail app of an owner's account. It is the owner client that
   keeps the daily list of ADR-001 point 7 and the backup record of ADR-007 point 6, and it holds the
   requests that wait for a signature (point 6 here).
   - *It never connects to anything.* It has no address, no certificate and no connection to the vault or
     the edge. Files pass between it and the world, and it treats every file as hostile (point 6).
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
   Roster 1 is signed by every key it lists. A roster's hash, here and everywhere, is taken over the
   bytes that are signed, without the signatures. The invite link's `ck=` is the hash of the roster **in
   force when the invite is made**. Every link in the roster chain, a roster or a cancellation (point
   4), names the SHA-256 of the link before it. The successor of roster *n* carries exactly serial
   *n+1*. A cancelled roster keeps its serial, and the next roster takes the next serial. A roster is
   valid if `threshold` owners of the roster before it signed it, or if the owner recovery key of that
   roster did (point 4). Every verifier (the edge, the vault and each app) pins one roster and follows
   the chain from there: a host from the chain it was provisioned with, an app from the first roster it
   pinned (ADR-001 point 1).
   - *A quick roster* is signed by the threshold of owner keys and leaves both recovery keys alone. It is
     in force at a verifier at once.
   - *A delayed roster* is signed by the owner recovery key, or changes `recovery_pub` or
     `recovery_enc_pub`. It waits the 72 hours of point 4 at each verifier.
   - *A second valid successor of the same link* is refused with an alert. The first one verified stands.
   - *A link signed under a waiting roster.* Working reading (X-70); needs the CEO's yes through SCR-009: every
     verifier refuses it and stores nothing. It can be offered again when the waiting roster is in force. *Not in
     force:* design B's rule, "Stored behind it. It takes force when it does, never before".
   - *The threshold.* The default is 1 with one or two owners and 2 with three or more. **Whether V1 has
     thresholds above 1 is the CEO's decision.** *With them,* two owners sign a roster, a rebuild list, an
     account end, a restore lift and the configurations that point 3 names. *Without them,* which design B
     recommends for the pilot, the threshold is 1, one owner signs everything, and one owner device is
     named as the one that signs rosters. A second owner *key* on a second device is worth having either
     way: it saves the 72 hours.
3. **What owner keys sign.** Each signature names the roster it was made under, by its serial or, in the rebuild
   list, by its hash. Three objects do not, and that is open: the account end, a cancellation and a delegation (see
   "Open").

   | Object | Signatures needed |
   |---|---|
   | An account-creation grant, a reassignment and the other owner grants of ADR-013; a delegation, if V1 has them | Any one owner of the roster in force |
   | A configuration, unless the next row applies | Any one owner |
   | A configuration that, compared with the one in force at the verifier, changes or removes a listed key: a vault link key, the identity key, or a key of an edge. Also one that adds the vault's link keys or an identity key where the one in force names none | The threshold. Each verifier makes the comparison itself |
   | A roster | The threshold, or the owner recovery key (point 4) |
   | The list for an edge rebuild (ADR-001 point 7) | The threshold. Awaits the CEO (WA-10) |
   | An account end (ADR-013 point 4) | The threshold |
   | The lift of a restored vault's restriction, under `inkfoldmail/v1/sig/restore-lift` (ADR-007 point 8) | The threshold |

   Without the third row, one stolen key of three and a login on the edge could cut off the true vault,
   or link a vault of the thief's own while none is named (WB-05, XB-02). With a threshold of 1 the rows
   ask nothing more, and one stolen key can do all of it.
   - A configuration is signed under `inkfoldmail/v1/sig/config`. A verifier refuses a lower version, one
     more than 1,000 above the version it holds, and, with an alert, the same version with another hash.
   - A delegation ends when a roster removes the key that signed it.
   - A configuration signed by a key that has since been removed stays in force until a remaining owner
     signs the next version. No seal epoch it added is trusted until then. The owner's tool signs a new
     configuration together with every roster that removes a key.
   - An owner key cannot reset an account's pin in normal running (ADR-001 point 8).
4. **A separate owner recovery secret, on paper.** At setup the owner's tool generates one more secret
   and shows it once, as 24 words, for the printed recovery sheet. The owner device that runs the tool
   shows the words. A hardware security key has no screen, so there it is the computer the key is used
   with. It is never the vault host or the edge. No device stores the words. Two key pairs are derived
   from them, and only their public halves go into the roster:
   - a *signing* key, the *owner recovery key* (`recovery_pub`). It has two powers: to sign a new
     roster, and to cancel an owner-signed roster that changes the recovery keys. A roster signed by it
     alone waits 72 hours (starting value, judgment) at each verifier. During that time any owner key of
     the roster in force can cancel it. Every app that holds the link shows a notice, and an edge that
     holds it sends its own (ADR-016 point 5);
   - an *encryption* key (`recovery_enc_pub`), to which the vault seals the backup of its install
     identity key (ADR-007, point 7). The vault needs only the public half, so it can do this
     unattended. Opening that backup needs the sheet.

   This settles the conflict in B5.9: device keys never leave their devices, and the sheet holds other
   keys. It holds two, not one. The signing key works only after 72 hours and in the open. The encryption
   key opens the backup of the install identity key at once and silently.

   *The 72 hours: each party counts alone.* The table of states and events in design B, section 3.2, is
   part of this record, except its row on a roster link signed under a waiting roster (X-70, below).
   - *The start* is the moment this verifier first verified the link. It stores that moment before the link
     counts as received. The roster's `created` field is never a clock, and no receipt puts a roster in
     force anywhere.
   - *The clock.* The wait ends when two things both show 72 hours: the verifier's wall clock since the
     stored moment, and the time its machine has been up since then, added up across restarts. **The wall
     clock can lengthen the wait and never shorten it.** If it is found earlier than the stored moment, the
     wait starts again. Time with the machine off does not count.
   - *A successor shortens nothing.* A thief with the
     sheet who signs roster *n+1,* and then *n+2* with the owner key that *n+1* lists, gains no time.
   - *Not in force: one wait for a chain received whole.* Design B has a verifier that receives several delayed
     links at once start all their clocks at once. Working reading (X-70); needs the CEO's yes through SCR-009: the
     second is refused until the first is in force, and then waits its own 72 hours. The reason is a copy of a sole
     owner's sheet: a link made with it under the waiting roster could be cancelled by nobody, because the roster in
     force lists only the lost key (`resolutions.md`, X-70). The cost is one wait for each delayed link at a device
     that was away.
   - *Waiting stops nothing.* The roster in force keeps all its powers. Seal epochs, rebuild lists and
     lifts are signed under it. A configuration, list, lift or account end signed under the waiting roster
     is refused and not stored. It is placed again when that roster is in force.
   - *A blank host does not count.* It has no memory to check a claim with, so root tells it which roster is
     in force (point 5). Every party that already holds a roster still counts.

   *A cancellation* is `{label, install_id, sha256(roster), serial}` under
   `inkfoldmail/v1/sig/roster-cancel`. The roster it names is the link before it, and it is itself a link
   in the chain. It is signed by an owner key of the roster in force, for a link signed with the sheet, or
   by the owner recovery key of the roster in force, for an owner-signed link that changes a recovery key.
   It voids the waiting link. Design B adds "Everything behind it is void"; on a
   "yes" to X-70 (point 2, not in force) nothing is stored behind a waiting link. **Where the link is already in force, a cancellation
   is refused with an alert.** It is placed on every host that has the waiting link before it goes anywhere
   else, and the tool reads each host back.

   *At an app.* It takes a link or a cancellation from the vault, or as a file or a code that the owner
   hands over. While a link waits it shows "the owners of this install are changing", with the time
   left, and goes on under the old roster. If its configuration does not list the present edge, it shows
   new mail as "not verified yet" and sends nothing until the wait is over and a newer configuration has
   come. If a fresh receipt of an edge it trusts shows the link neither in force nor waiting, or no
   fresh receipt comes, it says that the server has not been told and that the member should speak to an
   owner. That is a warning and never a gate. A member can also set the roster by hand, with the owner
   present (ADR-001 point 1).

   *Forks.* Two verifiers can end up on different branches, and nothing merges them. An app is then set by
   hand, a vault is wiped and restored, and an edge is wiped and rebuilt with a card from every member. So
   the tool refuses to sign a roster while a running host has not reported the last one in force, or
   reports one waiting. The exceptions are a cancellation, and a roster signed with the sheet when the old
   keys are gone.

   *Where the words are used.* They are entered only into the owner's tool on an owner device, never on
   the vault host or the edge. To restore a vault, the owner device opens the identity backup, and the
   identity key goes to the new host (ADR-007 point 7). Setup is not complete until the owner has entered
   the words again and the tool has reproduced `recovery_pub` and `recovery_enc_pub`.

   An owner who is also a member holds two sheets of 24 words: this one, and the member's own
   (ADR-017 point 3).
5. **An owner confirms each host's keys with the host itself, and a new host is told its roster.**
   `edge-keyd` generates every seal key on the edge, so INV-2 holds. Before signing a configuration that
   lists a key, the owner reads the public key from the host itself, in one of two ways:
   - over SSH from the owner's computer, with the host key confirmed when the host was first provisioned.
     The host key's fingerprint is read from the console, at provisioning and again after a hardware
     replacement, before SSH is used; or
   - from the fingerprint that the host shows on its console (`edge-keyd` on the edge). The owner types or
     scans it into the signing tool, and the tool compares.

   Here the channel is what authenticates the key. The signing step refuses a key that was not confirmed
   in one of those ways. The edge's keys are never taken from the vault or from EVP.

   *What the configuration lists.* For each `edge_id`, the edge's seal key, its EVP certificate key and its
   WireGuard key. For the vault, its two *link keys* (its EVP certificate key and its WireGuard key), or
   **no vault**: the edge then accepts no link, for the time when the old vault is lost or stolen and the
   new one has no keys. And the public half of the install identity key, with which the edge checks
   snapshots and reports, and a restored vault checks the private key it is handed. The vault and the edge
   pin each other from there only (INV-9). When a seal epoch ends, the configuration says whether it ended
   as *retired* (hardware lost) or *compromised*.

   *Blank, keyed, serving.* The table of design B, section 3.1, is part of this record. In short:
   - *Blank:* no configuration, and nothing starts (INV-8). Root *provisions* the host with a file: the
     roster chain, a mark for the link in force, and a configuration valid under it. The host checks every
     signature and takes the mark on root's word. Root on a new host already has everything that a false
     roster there would give. If that link is a delayed roster, the vault, the apps and any other
     host with a memory refuse it until their own 72 hours are over.
   - *Keyed* (the edge): it has made its keys and shows their fingerprints. It has no listener and accepts
     no link.
   - *Serving:* a configuration lists exactly its keys, and an edge also has the list for this epoch. For a
     vault, `init` or the restore tool makes the link keys first, and provisioning with a configuration
     that lists them makes it serve.
   - *Always new keys.* Provisioning an edge makes new keys and needs a new seal epoch. A key file found on
     a blank edge is destroyed. On a vault, provisioning keeps only the link keys of the last run of `init`
     or the restore tool.
   - *A host that is not blank refuses to be provisioned.* The only way back is the *wipe:* root removes
     the pin store, or on the vault the roster and configuration in `system.db`, and the key file.

   *Reading back.* After each file the tool compares what the host reports with what was signed: the hash
   of the roster in force, of a waiting link, of the configuration, and of the list. The edge signs its
   report with its seal key and the vault with the install identity key. Before the owner has checked that
   key, the report is read on the console.

   *The first setup, in order.*
   1. On the owner device: make the owner key and the sheet, enter the words again, sign roster 1.
   2. On the vault host: `init` takes the owner's public keys, makes the vault's keys and writes a request
      file with the domains, the vault's link keys and the public identity key. It then ends. Nothing runs.
   3. The owner compares those keys with the vault host itself. The tool signs configuration 1: the
      install, the domains, the vault's keys, and no edge.
   4. Provision both hosts with roster 1, marked in force, and configuration 1. The vault is *serving*. The
      edge is *keyed*.
   5. The owner checks the edge's three keys with the edge itself.
   6. The tool signs configuration 2, which lists them, and an empty list for epoch 1.
   7. Place that file **on the edge first**. It is *serving*. Then place the configuration on the vault,
      which pins the edge from it and dials.

   No configuration travels over the link that it opens. INV-8 holds as written. A re-key uses the same
   steps with the newest configuration in the place of configuration 1.

   *Replacing a host,* the edge, the vault or both, whether or not a roster is waiting:
   - *Step 0, if anything was stolen:* point 7.
   - *Step 1, settle the roster.* If the keys of the roster in force can still sign, go on under it, and
     first cancel a waiting roster or put it in the file as waiting. If they cannot, sign a roster with the
     sheet and place it on every host that is still running.
   - *Step 2, provision* each missing host with that roster marked in force and the newest configuration.
   - *Step 3, check* the new host's keys with the host itself.
   - *Step 4, sign and place* the next configuration on every host, the edge first. A new edge also needs
     its list, and a restored vault its lift. If the old vault was stolen and the new one has no keys yet, this
     configuration names no vault. The later one that names the new vault needs the threshold.

   A new edge may be provisioned at once while the vault still counts. It receives and spools under its
   list, for at most the life of a snapshot, and the vault refuses the new configuration until its own 72 hours
   end. It is then placed again,
   and nobody can send before that. If the old key was *lost,* the owner goes on at once. If it *may be in
   other hands,* the owner waits until every running host reports the new roster in force. Otherwise a
   cancellation at the vault would leave the new edge on another branch, to be rebuilt a second time. No
   host can check this last rule. Senders' servers retry for about 5 days (ADR-002, Context).
6. **Distribution: a file that the operator places.** Everything that the owners sign for a host travels
   as a *hand-over file*. The operator copies it to a fixed path on the host and runs one command that
   reads it. The signatures authenticate the file, against the roster the host has in force. The way it got
   there does not. The `Config` frame from the vault to the edge is gone. The vault still serves rosters
   and configurations to apps, over JMAP, and the owner may hand them to an app directly.

   *What a file may hold:* roster links, a configuration, a list for a rebuild, an account end, and a
   restore lift with its decisions, each signed on its own. Also unsigned bodies that a list fixes by hash,
   and KeyBundles and device lists that members' keys signed. The file has no signature of its own and is
   no new kind of record. If WA-10 and WB-09 are both yes, it may also hold the grant of ADR-013 point 4,
   "Not in force: one absent member". No file carries a routing snapshot.

   *How a file is judged.* Roster links first, then the configuration, then the rest. Each item is accepted
   or refused alone, and the command prints which. Each accepted item is written, synced and renamed into
   place. The size and the number of links have a limit (INV-5).

   *What the command does without an owner's signature:* three things only. On a blank host it takes root's
   mark for the roster in force. It takes bodies that an owner-signed list fixes by hash, and KeyBundles
   and device lists signed by the account key that such a list fixes. And it takes the install identity key
   on a restored vault, checked against the public half in the configuration.

   > **Awaits the CEO (WB-09):** may a file that an owner signed, placed on a server by its operator,
   > change that server's state without a registered device key? INV-4 says: "Every state-changing call is
   > bound to a registered, non-revoked device key".
   >
   > *On a "yes",* points 5 and 6 hold as written. A change request adds one sentence to INV-4: "A command
   > run on the host changes state only on an owner signature, or on a blank host." It names two narrow
   > cases beside it: the bodies that an owner-signed list fixes, by hash or by the account key that signed
   > them, and the identity key. It must also cover acts that no owner signs: the restore tool on data in
   > place, the wipe, and the daily list with its receipt copied to the vault host (YB-01). That list is not
   > whole, and the wording is open (ZB-01). *The residual:* whoever has a login on a host can place files
   > there, only the owner's signature decides, no device can be revoked to stop that person, and the audit
   > trail names only the login.
   >
   > *On a "no",* points 5 and 6 cannot be built as written. The owner device becomes a fifth identity that
   > the vault accepts, beside the four of ADR-009 point 2, and a way for the edge must be designed too.
   > With neither, the deadlocks VA-04, VA-05, VB-05 and VB-08 return.

   *How the owner device gets what it must sign.*

   | What | The request comes from | The signed result goes to |
   |---|---|---|
   | A grant, an account end, or a delegation if V1 has them | The owner's mail app, which holds the request and who asked, as a file | Back to that mail app, which sends it to the vault as an ordinary call. An account end may also go to a host by file |
   | A roster, a cancellation, a configuration | The tool itself, or a host's request file with its public keys | The hosts, by file. The owner may hand a roster or a cancellation to an app |
   | A list for a rebuild | The owner's mail app and the members' cards | The edge, by file |
   | A restore lift | The restored vault, which writes the differences to a file | The restored vault and the edge, by file |

   Before it signs, the tool shows in words what the signature will do. It verifies every signed object in
   the request itself, marks the rest "not proven", and never shows only a hash. Every file it reads has a
   size limit, and every parser in it takes a budget, as INV-5 asks of a server.

   *Signed means in force.* The tool treats every object as in force from the moment it is signed, since
   anyone with a copy and a login could place it later. It keeps a list of what was signed and not yet read
   back from a host, and shows it at every start. A roster or configuration is withdrawn by signing and
   placing a successor. A list is withdrawn by wiping the edge again. A lift no longer fits once the edge's
   table has changed. Until then, destroy the copies or let a new report be made. A cancellation and an account
   end cannot be withdrawn, and the tool says so first.

   *What apps see.* The receipt of ADR-001 point 4 carries the edge's `config_version` and the
   `roster_serial` in force, with the hash of each document, and a waiting link as `pending_roster` with
   the end of the edge's own wait (`effective_at`), which no app uses as its own. So an app notices when
   the vault holds one back or shows it a different one.

   *A restored vault* starts blank. The restore tool clears the roster, the configuration and the link keys
   that came with the backup, and takes none of them from the edge or an app. The rest is ADR-007 points 7
   and 8.
7. **Loss and theft.**
   - *Step 0 after any theft, before anything is signed.* On the edge host, block the vault link by the
     host's own means, for example its firewall, in a way that lasts through a restart. Change the logins
     of every host that is still running. A stolen vault otherwise takes the spool, and carries what a
     stolen owner key signs.
   - *An owner loses a device, and other owners remain:* they sign a roster without that key.
   - *The only owner loses every device:* the owner recovery key signs a new roster, which waits 72 hours
     at every party that already holds a roster. If a host is lost too, "Replacing a host" in point 5
     applies, and a new edge can receive in the meantime. Nobody can send until the vault has counted too.
     The operator guide says to keep a second owner key, made on a second device and listed in the roster
     (point 1). It removes the wait.
   - *An owner key is stolen, and other owners remain:* they remove it. The edge's audit chain lists
     every grant that key signed, for review. With two owners and a threshold of 1, the thief can sign a
     roster too, and the first one verified stands (point 2).
   - *A sole owner's key is stolen, on an unlocked device:* the sheet cannot remove it while the thief can
     place files or reach an app. The stolen key is in the roster in force, so it cancels the roster that
     the sheet signs (H35), and until then it keeps all its powers. After step 0 the sheet's roster may win.
     If the thief still has a login, the remedy is to found the install again.
   - *Only the recovery sheet is stolen:* the owners can still change owner keys. They cannot replace the
     sheet, because the thief can cancel an owner-signed roster that changes the recovery keys. Every
     roster the thief signs must be cancelled within its 72 hours. Nothing is taken over and nothing else
     is blocked, but the owners cannot remove the stolen sheet. The remedy is to found the install again.
   - *The recovery sheet and every owner device are lost:* the root is gone. Members keep their mail,
     because their keys do not depend on it. No account can be created, no address reassigned, no seal
     key rotated and no restore lifted. The install must be founded again with a new roster 1, which every
     member's client accepts only through a re-anchor invite. The operator guide must say this before setup,
     in plain words.

   *Founding again* makes a new install, with a new `install_id` and blank hosts. It uses the first setup
   of point 5, with one difference: the list is not empty. ADR-001 point 3 has the re-anchor invite and the
   order.
   - *One list, signed by the threshold,* names the new chain head of every member and an entry for every
     old address. All members bring their cards before it is signed. Awaits the CEO (WA-10), part 2. *On a
     "yes"* the list may be used in this way. *On a "no"* the members cannot be carried over, and every
     member starts again with a new account.
   - *The owners can write any holder and any `send_holder`* into that list (ADR-013). It is a residual,
     and part of the same question. The client shows the member which addresses the account holds in the
     new install, and which it held before and no longer holds.
   - *A reset follows.* The member's recovery wrap still holds the old root, and a vault can always serve
     an old wrap. So the client then asks for the recovery words and makes a reset with new ones
     (ADR-017 point 6), and the member destroys the old sheet. Every other device of the account is then
     linked again from the device that made the reset.
   - *A member without the words* is carried over by a card without them. The account works and has no
     recovery. The client says so, and says that an old sheet must not be used if it turns up.

8. **Succession gives no access to stored mail or mailbox keys.** A new owner is added by a roster
   change. Nothing an owner key alone can sign reaches a member's keys or stored mail: it cannot unwrap a
   key or read stored mail. In normal running it cannot add a device to an account, reset an account's pin
   or send as a member (ADR-017, ADR-018). **The exception is the list that the owners sign at an edge
   rebuild, or when an install is founded again.** Its signers can write a chain head, a `may_send` or a
   `send_holder` of their own, and so read an account's new mail and send as it, though no stored mail.
   Awaits the CEO (WA-10). *On a "yes"* this stands as an accepted residual. *On a "no"* no such list
   exists, and ADR-001 point 7 says what is lost with it.

   *A residual in normal running.* An owner key together with control of the vault can list a seal key of
   its own. With it that party can forge receipts, and can read outgoing mail that a member's device seals
   to a false submission key. The threat model states this. The edge checks that the signed `key_id` is the
   key that opened the message (ADR-018), so such a message cannot be passed on to the real edge
   unnoticed. The same pair can move a member's address to an account of its own and hide it behind forged
   receipts, and then read the incoming mail for that address (VA-10). The one trace is the notice of a new
   seal epoch.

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
- **One clock, on the edge, reported in receipts.** This record's rule until the redesign. Everyone else
  had to trust a receipt of an edge that only the new roster vouches for, so replacing the edge deadlocked
  the install (VA-04).
- **Rosters and configurations through the vault to the edge.** The configuration that opens the link would
  have to travel over it (VA-05), and a restricted vault passes nothing on (VB-05).
- **The owner device as a fifth identity on the vault.** It keeps INV-4 as written and lets the device be
  revoked. It also makes the device that holds the owner key connect to a party that may be in doubt, and
  it does not reach the edge. It is the way that remains if the CEO says "no" to WB-09.

## Consequences

- **Setup changes.** The owner creates their key on the dedicated device before the vault is
  initialised, and `init` asks for the public key. One more step, and one more device, for a product
  that promises a short setup.
- **Every change of a roster or a configuration is one file, placed on both hosts,** with a report read
  back from each. First setup needs two placements on each host. For a household that changes rarely this is
  small. For an organisation with many changes it is not.
- **A household has one owner.** Its protection is the device's lock and the recovery sheet. A thief with
  the unlocked owner device can create accounts and reassign addresses, and with a login on the hosts can
  do everything the owners can: list any keys, end accounts, remove other owners. With a sole owner that key
  may be impossible to remove, and this lasts until the install is founded again (point 7). Each affected
  member's client reports a moved address within a day (ADR-001 point 4). In a household one person usually
  holds the owner key and runs both hosts, so for that person the edge is no second bar.
- **Two keys that can veto each other.** When a sole owner's key or the sheet is stolen and its holder
  keeps objecting, the other side cannot remove the stolen key or sheet. The roster in force goes on
  working meanwhile, for both sides. Founding the install again is the only way out (point 7, CTO decision
  H35).
- **A machine that is often off waits longer than 72 hours** (point 4). For an app, setting the roster by
  hand is the way out.
- **The pilot should keep the owner key where it asks for a PIN or a passphrase at every use,** so that an
  unlocked theft is unlikely (point 1). Which device it is stays the CEO's choice (H21).
- **A thief who also controls the vault can do more.** An owner key together with the vault can publish a
  false seal key, and so read outgoing mail and forge receipts (point 8).
- **Residuals of a delayed roster.**
  - *The sheet and the vault together* can show the apps a new roster and withhold the cancellation. The
    edge is not touched. A member who asks the owner gets the cancellation directly. One who ignores the
    notice for 72 hours follows the thief until the roster is set by hand. The edge's own notice does not
    fire, since the edge never sees that link.
  - *A removed owner key and the vault* can keep an app on the old roster if it has not seen the new one: a
    recovering app, or one that was offline. That app then seals outgoing mail to false edge keys. The way
    out is setting the roster by hand, and a member can be talked into scanning a false code.
  - *Whoever makes an invite* gives the new member's app its first roster, and is trusted for that.
- **Key type.** Apple's Secure Enclave holds only P-256 keys, so an Ed25519 owner key on iOS is protected
  by the keychain, not by the enclave (finding AF-25). Whether owner keys should be P-256 for that reason
  is a question for the B6.9 review and the T41 spike.
- **No organisation recovery in V1** (ADR-017). Finding R-36 closes with it.
- New contract elements at M0: the roster, the owner recovery key, the roster cancellation, the hand-over
  file, the request files, the host's signed report, the roster serial in owner signatures, the edge's
  three keys, the vault's two link keys or "no vault" and the public identity key in the configuration, and
  `pending_roster` and `effective_at` in the receipt. The `Config` frame goes.
- Tests: those of design B, section 6, "Tests this revision adds", and these.
  - *Signatures:* a roster signed by fewer than the threshold is refused; each kind of file is refused when
    unsigned, signed by a removed key, made for another install, too old or too large; where the threshold
    is 2, a configuration that replaces or removes a listed key, or names a vault after none, is refused
    with one signature.
  - *The roster chain:* a roster that skips a serial, or carries the wrong hash of the link before it, is
    refused; of two valid successors the first verified is kept and the other raises an alert; after a
    cancellation the next roster names the cancellation's hash and takes the next serial; a cancellation
    made for another install is refused, and so is one for a roster already in force.
  - *The 72 hours, at each kind of verifier:* a roster signed with the sheet, or one that changes a recovery
    key, waits, whatever its `created` date says; a receipt that shows it in force changes nothing; a
    successor signed under it gives it nothing and, on a "yes" to X-70, is refused and not stored; a
    cancellation voids it; a configuration, list, lift or account end under it is refused and not stored;
    under the roster in force a new seal epoch and a lift are accepted meanwhile.
  - *Hosts:* no process starts without a signed configuration; a keyed edge has no listener and accepts no
    link; it serves after configuration 2 and the empty list are placed on it, with no link up; a serving
    host refuses to be provisioned; a key file on a blank edge is destroyed; an edge refuses a vault whose
    link keys the configuration does not list, and any vault where it names none.
  - *Replacing a host:* the sole owner's key and the edge are lost together, and the new edge receives while
    the vault still counts; both hosts are lost, and neither asks the other for anything; a restored vault
    takes no roster or configuration from its backup, the edge or an app.
  - *Loss and theft:* a sole owner loses every device and recovers with the sheet; the stolen key cancels
    the roster that the sheet signs; the sheet cancels an owner-signed roster that replaces it, and does not
    stop one that changes only owner keys; after the install is founded again a member's client keeps its
    keys through a re-anchor invite, and shows that the root is changing and which addresses the account no
    longer holds; the reset that follows makes new words, and a member without the words is told that there
    is no recovery; setup with a wrongly copied word does not complete.
  - *The tool:* it refuses to sign a configuration with a key that was not confirmed with the host, a
    roster while a running host has not reported the last one, and a request over its size limit; after
    a signer is removed, the standing configuration stays in force and a seal epoch it added is not
    trusted; a configuration more than 1,000 above the current one is refused, and one with the same
    version and another hash raises an alert.

**Numbers still to set**

- *Links and size of one hand-over file, and the size of each file that the owner's tool reads* (point 6,
  INV-5). Too low, and an install with a long roster history cannot be provisioned.
- *How long an app that cannot check the present edge waits for a newer configuration* before it tells the
  member to call the owner.
- *How often a verifier stores the time its machine has been up* (point 4).

Three figures in use are starting values, judgment (ruling X-38), and none goes into a wire type before it is set:

- *72 hours for a delayed roster* (point 4): set by how long the owners take to see a notice and cancel, in the pilot's
  theft exercise;
- *a jump of at most 1,000 in a configuration's version* (point 3): set by how many configurations the owners sign in a
  year of the pilot;
- *default thresholds of 1 and 2* (point 2): set by how often the owners of an install with three or more can sign
  together.

## Open

1. *The label of the host's signed report* (point 5), for the cryptographer and the contracts.
2. *How the identity key travels to a restored vault host* (point 4, ADR-007 point 7): in the clear on a
   removable medium, or sealed to the new host's key, which would be a new use of a key. For the
   cryptographer.
3. *`roster_serial` in the account end* (design A, open point 7). Design A gives the record without it.
   Point 3 names it as an exception. Working reading (X-54); needs the CEO's yes through SCR-009; not in force:
   no field is added.
4. *A cancellation and a delegation name neither their signer nor a roster serial* (VA-22).
   Working reading (X-54); needs the CEO's yes through SCR-009; not in force.
5. *Two owners with a threshold of 1* who ignore the rule in "Forks" can still fork the install.
6. *A second edge* needs its own file at every change (VB-23). Not designed. Put to the CEO (`resolutions.md`, list E).
7. *The wording an app uses* when a member sets the roster by hand, for the cryptographer and the CPO.
8. *Which computer reads a host's keys over SSH* (point 5). Design B says that the owner device never
   connects to anything, and also keeps the reading over SSH. Where the owner device is itself the owner's
   computer, the two do not fit. The comparison on the console fits both.
   Working reading (X-68); needs the CEO's yes through SCR-009; not in force: another computer fetches the file.
9. *What the vault checks on a re-anchor* (VA-12; working reading X-51, not in force), and under which roster chain the tool verifies old grants
   when an install is founded again (ADR-001, "Open").
10. *The wording of the new sentence for INV-4* (ZB-01), if the CEO says "yes" to WB-09.
11. *A link signed under a waiting roster* (points 2 and 4; gap (f)). Working reading (X-70); needs the CEO's yes through
    SCR-009; not in force.

## Findings against this record

| Finding or ruling | State |
|---|---|
| VA-01 | Answered in ADR-001 point 7. The sentences here on what an owner key cannot do are conditional (point 8). Awaits the CEO (WA-10) |
| VA-04, VA-17 | Answered here in points 4 and 5: each party counts alone, and no receipt shows a roster in force. For facts that only the edge made, ADR-013's Consequences |
| VA-05, VB-05, VB-08, VB-09 | Answered here in points 5 and 6 and in ADR-007; all rest on WB-09 |
| VA-10 | Items 1 and 2 are stated in point 8 and the Consequences. The table in the threat model that the reviewer asks for goes into SCR-002 (ruling X-34) |
| VA-11 | Its item on when a member sees a move is settled as "within a day" (Consequences). The rest is ADR-013's |
| VA-12 | Partly. Founding again uses a list with every old address (point 7). Item 9 above: working reading X-51, not in force |
| VA-14 | Answered here in point 6; awaits the CEO (WB-09) |
| VA-15 | Answered in ADR-001 point 7 and ADR-013 point 9 |
| VA-22 | Partly. Item 4 above: working reading X-54, not in force |
| VA-23 | Answered: marked and listed under "Numbers still to set" (ruling X-38) |
| VA-24 | Answered here for its two items on this record: a version that is lower, or equal with another hash (point 3), and `roster_serial` as the roster in force (point 6) |
| VA-25 | Its item on the stolen sheet is answered here in point 5: a waiting roster is cancelled or handed over as waiting, and stops nothing. Its other items belong to ADR-001, ADR-006 and ADR-018 |
| VB-23 | Put to the CEO (`resolutions.md`, list E). A second edge is not designed |
| VB-06, WA-09, WC-05, WC-16, XA-07 | Answered in ADR-013 point 4. The threshold for the account end is in point 3 here |
| WC-14, WC-17 | Answered in design C, and in ADR-001 points 4 and 7 for the whole install manifest |
| WA-07 | Answered here in point 3, for a threshold above 1 |
| WA-10, YA-03 | Awaits the CEO |
| WB-01, WB-10, XB-01 | Answered here in points 4 and 5 and in ADR-001 point 1. Residual: a member talked into scanning a false code |
| WB-02 | Answered here in point 4, "Forks". Open: item 5 above |
| WB-03, XB-03 | Answered here in point 5, "Always new keys" |
| WB-04 | Answered here in point 7, step 0. Residual: a thief who cancels in time (H35) |
| WB-05, XB-02 | Answered here in point 3, for a threshold above 1 |
| WB-06, XA-03 | Answered here in point 5, "Replacing a host". No snapshot travels by file |
| WB-07, WB-08 | Answered here in point 6. WB-08 has a number to set |
| WB-09, YB-01 | Awaits the CEO |
| ZB-01 | Open: item 10 above |
| WB-11, XB-04 | Answered here in points 4 (the clock) and 5 ("no vault", the vault's first start) |
| XA-04, YA-02, YB-02 | Awaits the CEO (WA-10 and WB-09). Not in force; point 6 only points to ADR-013 point 4 |
| YA-04 | Answered in ADR-013 point 4. Open: item 3 above |
| X-5 | Answered here in point 3 (1,000) |
| X-8 | Points 2 and 4 replaced by design B; points 2 and 4 here. Points 1, 3 and 5 to 7 stand |
| X-14, X-27 | Answered here in points 2 to 4. Open: item 1 above |
| X-15 | Replaced by design C where it deals with the lift; ADR-007 point 8 |
| X-16 points 3 and 8 | The key confirmation stands in point 5. Of point 8, that the sheet holds two keys stands in point 4; the rest is ADR-013's |
| X-16 point 5, X-20 point 5, X-23, X-29 points 1 and 15 | Replaced by design B; answered here in points 4 to 6 |
| X-21 | Points 1 and 3 stand. Point 2, "one roster waits at a time", and design B's table differ (see "History"). Working reading (X-70); needs the CEO's yes through SCR-009; not in force: point 2 stands, for every verifier. In point 4 the veto stands (H35), and the part that blocks seal epochs and lifts is gone |
| X-25 point 1 | Replaced by design C; ADR-007 point 8. The lift needs the threshold (point 3) |
| X-28 points 5, 6 and 8 | Answered here in points 1 and 7 |
| X-29 points 5, 9 and 10 | Point 5 in point 7. Point 9 in points 2 and 3. Point 10 changed: the list for a founded-again install carries every old address |

## Spec changes owed (SCR)

| Section | The spec says | Proposed |
|---|---|---|
| B1.2, INV-4 | "Every state-changing call is bound to a registered, non-revoked device key" | *On a "yes" to WB-09,* add: "A command run on the host changes state only on an owner signature, or on a blank host." With the cases of point 6. The final wording is open (ZB-01) |
| B1.1, FR-11 | "configuration signed by the owners' config-signing key" | "configuration signed by owner keys of the roster in force, and by the threshold where it changes a listed key" |
| B3.2 | "Every process verifies the signed configuration." | Add: "A host with no configuration is blank and starts nothing. An edge whose keys the configuration does not list opens no listener and accepts no link." |
| B5.7 | "`inkfoldmail-admin unlock` must be signed by an owner's config-signing key." | "... by an owner key of the roster in force." |
| B5.7 | "`ServerSetup` is sealed under a key that is unlocked by the owner key or a TPM." | The owner key is never on the vault, so it cannot unlock this. What does is open in ADR-017 |
| B5.9 | "TOML signed with Ed25519 by the owners' config-signing key, with an increasing `version`. The key is hardware-backed on owner devices, with a printed recovery sheet." | "TOML signed with Ed25519 by owner keys of the roster in force, with an increasing `version`. Each owner has a key of their own that never leaves its device. The printed sheet holds a separate recovery secret." |
| B5.12 | "It generates keys and signed configuration, emits cloud-init for the edge, and prints the DNS records." | "It takes the owners' public keys, generates the vault's keys, writes a request file for the owner's tool and ends. The owner's tool signs the configuration. It emits cloud-init for the edge and prints the DNS records." |

## History

- 2026-12-28, redesigns. Where this record and a design differed, the design won. Each party counts its own
  72 hours, and a receipt decides nothing (point 4). Owner-signed material reaches a host by file (point 6).
  A waiting roster blocks nothing (points 4 and 7).
- This record and ruling X-21 point 2 let one roster wait at a time and refused any other successor. Design
  B's table stores a link signed under the waiting roster behind it, and does not mention that ruling. The CTO
  reads it as ruling X-21 has it (X-70, a working reading, for the CEO), and design B's text is marked not in force.
- Cut from V1 by the designs, so not in this record: configurations stored behind a waiting roster; a second
  list in one epoch (supplements) and the `finished` mark; the words-only path and `recovery_hash`;
  `allowlist_hash`; a snapshot carried by file. Organisation recovery is not in V1 (ADR-017).

## Revisit trigger

The cryptographer's review; the first install with more than one owner; the T41 result on hardware key
storage; any wish to run `init` with no owner device at hand.
