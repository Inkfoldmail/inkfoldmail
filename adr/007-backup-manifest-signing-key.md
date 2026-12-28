# ADR-007: Backup manifests, and a vault restored from a backup

- Status: Proposed (recommended default). Needs the CEO's decision and the B6.9 cryptographer review.
- Resolves: spec Appendix E, item E-7. Related: findings AF-08 and AF-17 in `spec/review/step-0-findings.md`;
  ADR-003, ADR-006, ADR-014, ADR-016, ADR-019.
- Date: 2026-12-28. Amended the same day after the independent review and the second review. Points 3, 6, 7
  and 8 rewritten on 2026-12-28 from designs A, B and C in `spec/review/second-review/redesign/`.

> **Still open (2026-12-28).** Points 1 to 5 can be read as they stand, and point 7 on a "yes" to WB-09. Point 8
> is not to be built
> on yet:
> - the hand-over list has no settled home or moment of writing (VB-12), and point 8 (c) and every list
>   of missing mail rest on it;
> - what a lift does for a member whose device is in no adopted list is not settled (YC-01, ZA-01 to
>   ZA-03, ZC-01);
> - the signed list in the place of an account end is not settled (ZC-02);
> - the owners' approval for recovery on a closed account has no form (XA-08);
> - five requests to other records are unanswered (WC-02);
> - WB-09 and WC-11 await the CEO. The files of point 7 and point 8 (d), (h), (i) and (m) rest on WB-09, and the
>   check at every start, in point 8 (a) to (c) and (i), on WC-11;
> - WA-10 awaits the CEO. What points 6 and 8 (e), (j) and (m) say about a rebuilt edge or the owners' list rests
>   on it.
>
> The restore drill cannot pass before the five requests and VB-12 are settled (design C, section 9).

## Context

Each account's backup carries a manifest `{db_sha256, blob_ids, created}`, signed and checked in the
restore drill (B5.5). The review said to sign it with "the audit key". No such key exists: the audit log
is a hash chain with no signature. The signature has to be made unattended, every night, on the vault. It
must be checkable after the vault host is gone, on a new machine.

A backup is also old. A vault that runs from one has forgotten what it signed, stored and stopped since:
a revoked phone is admitted again, a cancelled message goes out, and mail for a new account is refused.
The same happens when the vault's volume is put back without any restore tool, and then the vault does
not know it. What does not go back with the vault is the edge. It holds two objects that the vault
itself signed (the newest snapshot and the newest install manifest) and the ids of what it handed over and
accepted. That is the independent trusted record that demonstration 4 of the CEO's five asks for.

## Decision

1. **Sign with the install identity key** (Ed25519), as the merge author proposed, under its own label,
   so the signature can never be mistaken for another object signed by the same key. An account manifest is
   signed under `inkfoldmail/v1/sig/backup-manifest` and the install manifest under
   `inkfoldmail/v1/sig/install-manifest`, so neither can pass for the other. As ADR-003 point 2 requires of
   every signature, it covers the label and then every field of the manifest except the signature itself,
   `install_id` included, each with its own length prefix. A hash of a manifest is taken over those signed
   bytes, without the signature.
2. **Account manifest:**
   `{v, install_id, account_uuid, backup_seq, created, schema_version, db_sha256, db_bytes, blobs: [(blob_id, bytes)], prev_manifest_sha256}`.
   `backup_seq` rises by one per backup, and `prev_manifest_sha256` chains each manifest to the last.
3. **Install manifest:** one per backup run, signed with the same key under its own label. It carries
   `install_id`, `backup_seq` and `created`. It lists every account manifest's hash, the hashes of
   `system.db` and `auth.db`, and the audit chain head `(seq, hash)` at snapshot time. The first one after a
   lifted restore also carries `restored_from`, the number of the backup that was restored. It is a signed
   field like the others.
4. **Blob content.** A stored message that carries an edge seal is not hashed again: the seal covers its
   body, and the seal is in the database that `db_sha256` covers. The restore drill runs `fsck`, which
   checks it. A blob with no such signature (a sent copy, a draft, imported mail) is listed in the
   manifest with its SHA-256, until the client signature of finding AF-08 exists.
5. **Restore** verifies the signatures against the install identity public key that owner devices have
   pinned, not against a key read from the backup itself. The operator gives the restore tool that key's
   fingerprint, as shown by the mail app of an owner's account.
6. **The newest install manifest is known outside the backup, whole.** The signature covers every field, so
   it cannot be verified from a number, a hash and a signature.
   - *Who holds it.* After each run the vault sends it to the edge, in a frame whose name is fixed in
     `spec/evp.md`. The edge keeps the newest one whole, beside the pins. The receipt (ADR-001 point 4) signs
     its hash, and the body travels beside the receipt. The vault hands the body to owner clients only, since
     it shows how many accounts there are. An owner client (the mail app of an owner's account, not the
     device with the owner key) keeps the newest. The rebuild bundle of design A carries it too.
   - *What it proves.* A vault that finds its own signature on a manifest it does not remember has been put
     back to an older state (point 8 (c)). The number names an older backup put in the place of the newest.
     It cannot show that nothing changed after the newest backup, so a restore is always restricted.
   - *Numbers.* The edge refuses a manifest numbered more than 1,000 above the one it holds. After a lift the
     next backup is numbered above the lift's `newest_backup_seq` and carries `restored_from`.
7. **The identity key's own backup** is not readable by someone who holds only the repository password.
   The vault seals it (HPKE, `info = "inkfoldmail/v1/identity-backup"`) to the recovery encryption key
   in the owner roster (ADR-014, point 4) and stores the result in the repository. The vault holds only
   the public half, so the nightly run needs nobody present. Restoring a vault from nothing therefore
   needs the printed recovery sheet. Its words are entered only into the owner's tool on an owner device,
   never on the vault host or the edge (ADR-014, point 4). That device opens the identity backup.
   - *The key goes to the new host* on the medium that carries the hand-over file, and never inside that
     file, because it is a secret (design B, VB-09). The host checks it against the public half in the
     owner-signed configuration.
   - *The vault's link keys are not in the backup.* These are its EVP certificate key and its WireGuard key.
     The restore tool makes new ones. The owner reads their public halves from the host itself, and a
     configuration that lists them, signed by the threshold, is placed on both hosts, the edge first. INV-9
     then holds both ways. A thief with the repository password can start a host, and the edge refuses it.
8. **The restricted vault.** Design C, sections 3 to 8, is part of this record, with its tables of states
   (3.1), events on the vault (3.2) and on the edge (3.3), differences and checks (3.4), and its tests
   (section 5). The other records cite this point. ADR-016 point 8 states the edge's side of it for reception, and
   where the two differ this point and design C decide. The rules:

   **(a) States.** The vault is CHECKING, SERVING or RESTRICTED. Every start enters CHECKING, except that a
   RESTRICTED vault returns to RESTRICTED, which is stored. The edge is NORMAL or HOLDING toward the vault,
   and HOLDING is stored. Nothing in the software leads from RESTRICTED to SERVING except a lift and then
   CHECKING.

   **(b) CHECKING.** The vault serves nobody, accepts and relays no submission, defers any delivery, issues no
   snapshot and takes no backup. At each handshake the edge shows: its snapshot and its newest manifest, by
   number and hash; for each account that has not ended, the newest delivery id it handed over and the
   newest submission id it accepted; and its own state. If the vault knows every one of them and the edge is
   NORMAL, the vault serves (V3). An edge that has no hand-over list says so; the vault alerts and goes on.
   - *Awaits the CEO (WC-11):* may the vault serve members after a restart while the edge is out of reach?
     On a "no", which design C recommends, this rule stands, and the operator guide and the product text say
     "after a restart, the vault serves nobody until it has reached the edge". On a "yes", the vault would
     serve members from CHECKING while the edge cannot be reached, and a device revoked before an
     accidental rollback could read mail in that time. No text is designed for a "yes".

   **(c) What makes a vault RESTRICTED.** Four events:
   - the restore tool ran (V2, cause `restored`). It writes the state before the first start and clears the
     roster, the configuration and the link keys that came with the backup. It can also be run on data that
     is already in place;
   - the edge shows a snapshot or a manifest that carries the vault's own signature, is not in the vault's
     log, and is numbered above the lift floor (V4, cause `rolled back`);
   - the edge shows a delivery id or a submission id that the vault lacks (V10, `rolled back`). An account
     that the vault holds as `deleted` counts as known;
   - the edge is HOLDING and the vault did not know of it (V11, cause `edge holding`).

   V4, V10 and V11 hold in SERVING as well as in CHECKING. On V4 and V10 all sessions end at once. A
   faulty object, or one at or below the lift floor, restricts nothing: V5 says what is done with it.

   **(d) RESTRICTED.** The vault serves no account to any device: no login, enrolment, device link, recovery,
   invite or certificate renewal. It acknowledges no delivery and refuses none for good. It relays no
   submission and acknowledges no outcome. It issues no snapshot, takes no backup and removes none. It
   sends the edge one thing beside its handshake, its report. Files that the owners signed are still taken, by file.

   **(e) HOLDING.** The edge enters it when the vault's handshake says that it is restricted and names a
   report with no applied lift over it (E1), or when a configuration comes into force that lists other link
   keys for the vault, or names a vault after none (E2). The edge hands over nothing, relays no submission,
   installs no snapshot, accepts no manifest and trims no list. It goes on receiving:
   - before the report arrives, every address keeps its ordinary row;
   - after it, an address on which the two tables agree keeps its row, and so does one of an account that is
     live on the edge and that only the vault lacks. Any other address that differs gets `451`. Design C, 3.4,
     defines "agrees";
   - the snapshot in force runs to its expiry and is not renewed. On a rebuilt edge the owners' list stands
     in for it, for reception only, for at most 16 days from the moment it was accepted (design A, section 3).
     Awaits the CEO (WA-10): on a "no" there is no such list.

   **(f) The report** is the vault's table, signed by the identity key under
   `inkfoldmail/v1/sig/restore-report`:
   `{install_id, cause, restored_backup_seq, restored_state_time, issued, count, sha256(body)}`. The body
   holds each address with its grant, each account's pin chain, KeyBundle, device list and state, and all
   stops and suspensions. The vault makes one for each restriction, stores it, and sends the same one after
   every restart. The last one to arrive counts. The *edge report* goes back: the edge's own table, its
   snapshot and manifest, and its two lists.

   **(g) The differences.** Both hosts compute them. Those that a signature or a stop settles have no choice:
   the newer signed object stands, a device stop on one side holds on both, an account end is applied again, an
   account in state `invited` with no pin on the edge is removed, and an `active` account with no live pin on
   the edge is kept and closed. The owner decides the rest, each with exactly one value, and the tool fills in
   none:
   - an account that the edge holds and the vault lacks or shows as deleted: `create empty` or `end`;
   - an account suspended on one side only: `suspended` or `released`;
   - an address stopped on one side only: `stopped` or `released`;
   - the stored mail of an account that has ended on the edge and is alive on the vault: `keep as ciphertext`
     or `delete`.

   A command on the vault host writes them to one file for the owner's tool, with counts and account ids and
   nothing about a member's messages, submissions, devices or keys (INV-11). The command compares the edge
   report with the owner client's newest daily list and its receipt. The owner's tool compares the number of the
   owner client's manifest with the edge's, and the ended accounts with the ends it has signed itself. It refuses
   when the edge has less than that list or an older manifest. The tool looks up the account id of each `end`
   and `create empty` in that
   list itself. It offers no `end` while a newer backup than the restored one is known.

   **(h) The lift** is
   `{install_id, sha256(vault report), sha256(edge report), restored_backup_seq, newest_backup_seq, handed_over_count, unknown_count, decision_count, sha256(decisions), roster_serial, config_version, issued}`,
   signed under `inkfoldmail/v1/sig/restore-lift` by the **threshold** of the owner keys in the roster in
   force. The decisions travel beside it. Each host checks it against its own table by the list in design C,
   3.4, and refuses one that leaves a difference undecided, that names another roster or configuration than
   the ones in force there, or that was made for other tables. A roster that is waiting blocks nothing.
   - *Awaits the CEO (WB-09):* the lift, like every owner-signed object for a host, is a file that the operator
     places on the host. On a "yes", that holds, with one sentence added to INV-4. On a "no", the owner device
     becomes a fifth identity that the vault accepts, and that way has to be designed, for the edge too. Until
     one of them holds, no lift can reach a host.

   **(i) Applying it.** The edge goes first, in one durable write, and is NORMAL. It stays NORMAL if the link
   drops before the vault has finished, because it keeps the hash of the report that was lifted (E6). The
   vault goes second, through `intent` rows that can each be run twice. For each account it:
   1. adopts the newer signed objects, the stops and the decisions. An account that has ended loses its
      devices, sessions, password record, recovery identity, wrap and queue. Its stored mail is kept or
      deleted as decided;
   2. builds the device index from the adopted device list, less the stopped devices. A list that the AIK at the
      head of the adopted chain did not sign counts as none. What this costs a member whose device is then in no
      list: Not settled; see design A, section 9. This point is not rewritten for it;
   3. deletes every session, refresh token, open invite and open device link that came from the backup;
   4. settles the submission queue (ADR-006 point 9);
   5. stores each delivery id on the hand-over list that the account lacks, marked *missing*, with its time.
      The member's list of lost mail is made from these;
   6. if the adopted chain has a reset that the backup lacks, removes the restored recovery identity and sets
      the restored wrap of the account key aside.

   If the cause is `edge holding` and the vault knew everything that the edge showed, nothing was lost, and
   steps 3 to 6 are skipped: sessions, invites, links and queued messages go on. Design C, 3.6, lists the
   conditions. The vault works this out before the first row and stores the answer. Whether this or (j) governs an
   account that is held on the edge is a contradiction in design C ("Open").

   The last transaction ends RESTRICTED, stores the lift floor and the raised counters, and logs the snapshot
   and the manifest that the edge report names. The vault is then CHECKING, and serves only after V3. It then
   issues a snapshot and takes a backup.

   **(j) Closed accounts.** An `active` account for which the edge has no live pin is closed: no device of it
   has a session and nothing is deleted. Such accounts, and accounts that the vault lacks, are opened, created
   empty or ended later by the account frame that a NORMAL edge sends (design C, 3.4). An account that was created
   empty is closed too. It has no password record and takes no login, and the way to open it is request 3
   ("Open"), not the account frame.

   **A closed account runs no recovery** until the owners' signed approval for that one account has a form (XA-08).
   Four things will be needed: the vault serves; the edge holds the account as *held*; the account's own chain
   ends in the head that the owner client's daily list names, which the vault checks at the lift; and that approval.

   *A member whose keys were reset after the backup,* where the reset was made with a vault in reach (design C, 3.6).
   No second reset is made. The device that made it is in the adopted device list and logs in with the password.
   The member enters the present words once, and the device registers the wrap and the recovery identity of that
   reset. Until then the account works on its listed devices and has no recovery. What proves that the two belong to
   the reset is request 5, and a member who does not know the password that the backup holds needs request 3.
   Not settled, see design A, section 9: a reset made with no vault in reach, and a device that is in no adopted
   list. This point is not rewritten for them.

   **(k) The log and the numbers.** The vault logs each snapshot and install manifest that it signs, with
   number and hash, and syncs the entry before the object leaves the process. It signs a snapshot once a day
   and after each change, only while the link is up and the edge has acknowledged the last one. No snapshot
   travels by file. The lift floor is the edge report's snapshot number and `newest_backup_seq`.

   **(l) Mail acknowledged after the backup is lost** (CTO decision H38, accepted for the pilot). The lift names
   the count for the install. Each member sees their own missing messages, by hour, after the lift.

   **(m) The vault and the edge both lost.** Awaits the CEO (WA-10 and WB-09): the owners' bundle exists only on a
   "yes" to both. The order is: settle the roster; rebuild the edge from the owners'
   bundle (design A), which needs nothing from the vault; restore the vault; then report, decisions and lift.
   A restricted vault may send its report to an edge that is rebuilding. Every submission with no final outcome
   is "outcome unknown". Design C, section 5, VB-08, lists what is lost for good.

   **(n) A rollback without the tool,** `inkfoldmail-admin rollback` (B3.3) included, needs no rule of its own.
   The vault starts in CHECKING, and V4 or V10 applies if anything was signed, handed over or accepted since.

## Alternatives

- **The owners' config-signing key** for manifests. It lives on owner devices and needs a person, so it
  cannot sign a nightly backup.
- **A separate backup-signing key on the vault.** It would sit beside the identity key, exposed to the
  same attacker, and add one more key to manage. The label gives the separation that matters.
- **Rely on the backup tool's own integrity.** restic authenticates data with the repository password, so
  anyone who holds that password can forge a backup. A signature from a key outside the repository
  catches that.
- **Restrict a restored vault only when the backup number shows a gap,** as this record first said. A
  device revoked after the newest backup would then be let back in, because the number shows no gap.
- **The restricted vault takes deliveries before the lift.** If the operator then finds a newer backup and
  restores it, everything the first one acknowledged is in neither place (VB-03).
- **The owner decides each pending submission.** INV-11 forbids showing them. One rule settles them, and the
  owner sees a count.
- **A smaller signed form of the manifest,** so that the edge can keep less. It would change what is signed.
  Keeping the whole manifest needs no such change.
- **One owner key signs the lift.** It is the way out of HOLDING and can end an account, so it takes the
  threshold (WB-05). In a household that is one key.

## Consequences

- An attacker who controls the vault can sign any manifest. This protects against tampering in the backup
  store, not against the vault. A restore does not cure a vault whose identity key is known.
- A valid older backup can still be substituted for the newest. Point 6 makes that visible. It does not
  prevent it. A wrong backup that is noticed only after the lift loses the mail taken since (H38).
- **Some rollbacks stay silent:** changes that only the vault knew (a cancelled held message, drafts, read
  marks, a changed password), a stop that had not reached the edge, and mail handed over when the edge's
  list no longer shows it. Design C, section 4, "What is still silent", is the statement of this residual.
- **A compromised edge host can restrict the vault** as often as it likes, and an owner must then sign. The same
  edge host must also apply that lift, and can decline. So a forced restriction ends only when it chooses, or when
  the edge is rebuilt (design C, section 4, row 17). It can already stop all mail.
- **A long restriction costs mail.** An address that differs bounces after about 5 days (how long senders
  retry, B3.3). Reception ends when the snapshot expires, 16 days after its issue (ADR-016 point 1).
- Every restore needs the threshold of owner keys, a file on each host and a visit to each. Until the vault
  serves, members cannot read mail or send, and only the owner can tell them why.
- If the edge is down when the vault restarts, members cannot read old mail either (WC-11).
- The manifest format joins the M0 contracts as a fixture under `vectors/`.
- An operator who runs a retention job on the repository's own host stops it before a restore. The vault cannot.
- Tests: those of design C, section 5, "VB-11" with the lists after it, and those of design B, section 6, on
  provisioning a vault. Beside them:
  - an account manifest's signature is refused on an install manifest, and the reverse;
  - a restore names the gap to the newest manifest, from the edge's copy and from the owner client's;
  - a restricted vault acknowledges no delivery, and the spool is whole after the wrong backup is replaced
    by the right one;
  - a volume put back without the tool restricts the vault, by a snapshot, a manifest, a delivery id and a
    submission id, each alone;
  - the first backup after a lift is numbered above `newest_backup_seq` and carries `restored_from`;
  - a vault is restored from nothing with the sheet, and its words are never entered on the vault host;
  - a host started with the repository password alone is refused by the edge.

## Open

- **VB-12:** the home of the hand-over list and its moment of writing (ADR-019 point 7).
  Working reading (X-60); needs the CEO's yes through SCR-004; not in force.
- **A reset with no vault in reach, and a device in no adopted list** (YC-01, ZA-01 to ZA-03, ZC-01). Design A,
  section 9. It includes whether `rolled back` counts as a lost vault.
- **Two sentences of design C contradict each other** for an account that is held on the edge, after a lift with the
  cause `edge holding` in which nothing was lost. Section 3.6 says "Sessions, invites and device links go on". Section 3.4
  says "No device of it has a session". Point 8 (i) carries the first and point 8 (j) the second. Neither is chosen here
  (design A, section 9, question 2).
- **ZC-02:** when the edge was rebuilt after an account ended, the account frame proves the end by the owners'
  list. Not stated: under which roster the vault verifies that list, what the `ended` hash holds when only the
  daily list says so, and why the mailbox is then deleted with no choice of `keep as ciphertext`.
- **The owners' approval** for recovery on a closed account: a decision of the lift, or a permit with a label of
  its own (design C, "Open after round 2", item 1).
- **The five requests of design C, section 9:** 1 and 2 to ADR-017 point 6 and `spec/crypto.md`, 3 to ADR-009
  and ADR-017, 4 to `spec/crypto.md`, 5 to ADR-009 point 9 and ADR-001 point 8. All five: put to the CEO (`resolutions.md`, list E).
- **An alias given by file on a rebuilding edge.** Awaits the CEO (WA-10) and (WB-09). It exists only if both are
  "yes", and then nothing says how a serving vault learns of it. On a "no" to either, there is no such alias.
- **How the identity key travels:** in the clear on the medium, or sealed to the new host's key, which would be a
  new use of a key. For the cryptographer (design B, section 9, open 2).
- **The label of the report that a host signs for the owner's tool** (design B, section 9, open 1).
- **Client synchronisation.** After a lift the vault must make every client start afresh. No record says how.
- **What unlocks `ServerSetup`,** which this design assumes comes back with `auth.db` (ADR-017).
- **Frames for `spec/evp.md`:** the handshake that names the report, what the edge shows, the account frame with the
  signed list before it, and the edge report with its lists.

## Numbers to set

- How long the vault waits in CHECKING before it alerts the operator. Design C says minutes.
- The shortest pause between two snapshots that follow a change. None is needed for safety.
- The largest report, edge report, lift and signed list that a host will parse (INV-5).
- The jump of at most 1,000 in a manifest's number (point 6) is a starting value, judgment (ruling X-38). Set by the
  number of backups made in the longest time for which an edge can miss them.

## Findings against this record

| Finding or ruling | State |
|---|---|
| VB-03 | Answered here, point 8 (d), and design C, section 5 |
| VB-04 | Answered here, point 8 (b), (c) and (n). Residual: Consequences, "Some rollbacks stay silent" |
| VB-05 | Answered here, point 8 (d) and (h), by file; rests on WB-09, which awaits the CEO |
| VB-06 | Answered here, point 8 (g) and (i), with ADR-019 point 7. How the member of an account created empty gets in is request 3, put to the CEO (`resolutions.md`, list E) |
| VB-08 | Answered here, point 8 (m), and designs A and C. The parts on a reset with no vault in reach are open |
| VB-09 | Answered here, point 7; rests on WB-09. How the identity key is protected on its way is open |
| VB-10 | Answered here, point 8 (e) and (f) |
| VB-11 | Answered here, point 8 (g) and (i), and the tests after the lift |
| VB-12 | Working reading X-60, not in force. Point 8 (c), (i) and (l) rest on it |
| VB-13 | Answered in ADR-006 point 9 |
| VB-14 | Partly: what a restore marks is settled (ADR-006 point 9), and the table of states is in ADR-018 point 6 (ruling X-42, marking). The state "outcome unknown": put to the CEO (`resolutions.md`, list E) |
| VB-17, VB-20, VB-21, VB-29 | In ADR-019. VB-17 and VB-20: working readings X-62 and X-64, not in force. VB-21: the tool shows "unknown" and not zero when the hand-over list is lost; put to the CEO. VB-29: ruling X-45, the hour |
| VB-33 | Answered for the restricted state, point 8 (d), and for the device index after the lift, point 8 (i), step 2, and ADR-003 point 4. What becomes of a member whose device is in no adopted list is not settled |
| VB-34, `restored_from` | Answered here, point 3 |
| VB-34, no change request named | Answered here, "Spec changes owed" |
| VB-37, first item | Partly: after both are lost, the lift settles suspensions. A rebuild with a healthy vault is design A, event 16 |
| VA-14 | Answered in design B, section 3.5; awaits the CEO (WB-09) |
| VA-25, old backups | Answered in ADR-006 point 9 |
| WA-09 | Answered here, point 6, and design A |
| WB-05 | Answered here, point 8 (h), for a threshold above 1 |
| WB-09, ZB-01 | Awaits the CEO. The list of acts that INV-4's new sentence must cover is not whole (ZB-01, open) |
| WC-01, WC-03, WC-06 to WC-10, WC-12, WC-13, WC-15 to WC-18, WC-20 | Answered in design C, by its status table, which point 8 makes part of this record |
| WC-02 | The five requests: put to the CEO (`resolutions.md`, list E). The rest is answered in design C, 3.6 |
| WC-04 | Answered here, point 8 (c), only as far as VB-12 is |
| WC-05 | Answered in design C, 3.7, and ADR-019 point 7 |
| WC-11 | Awaits the CEO. Point 8 (b) |
| WC-14 | Answered here, point 6 |
| WC-19 | Answered in part in design C, 3.5. The rest is a stated residual (Consequences) |
| XC-01, XC-03 to XC-07 | Answered in design C, by its status table |
| XC-02 | Request 3, in ADR-009 and ADR-017: put to the CEO (`resolutions.md`, list E) |
| XC-08 | Answered in design C, except the mark for a mailbox kept as ciphertext, which the schema lacks |
| XA-03, XA-07, XB-02, YA-04, YA-05, YC-02, YC-03 | Answered in designs A, B and C, by their status tables. ZC-02 is what YC-02 leaves open |
| XA-08 | **Open:** the form of the owners' approval. Point 8 (j) |
| YC-01, ZA-01 to ZA-03, ZC-01 | **Not settled.** Design A, section 9 |
| ZC-02 | **Open.** Above |
| X-3 | Stands: a restricted vault has no current authority to give. Now also while CHECKING, point 8 (b) and (d) |
| X-12 point 5 | Replaced by point 8 (d) and (i) |
| X-14, X-27 point 5 | Applied, points 1 and 3 |
| X-15 points 1 to 5 and 7 | Replaced by point 8 |
| X-15 point 6 (H38), points 8 and 9 | Stand: point 8 (l), ADR-013, ADR-016 |
| X-16 point 5, X-21 point 4 | Replaced where they block a lift while a roster waits: point 8 (h) |
| X-25 points 1, 2, 4 and 5 | Replaced by point 8 (d) to (h) |
| X-29 point 6 | Replaced for a restored vault by ADR-006 point 9 |
| X-31 | Relied on, ADR-006 point 9 |

## Spec changes owed (SCR)

| Section | Words of the spec | Proposed |
|---|---|---|
| B1.2, INV-4 | "Every state-changing call is bound to a registered, non-revoked device key" | Awaits the CEO (WB-09). On a "yes", add design B's sentence: "A command run on the host changes state only on an owner signature, or on a blank host." It must also cover the acts listed in design B, section 9. On a "no", the invariant stays, and an exception for a fifth identity has to be designed |
| B3.2, step 3 | "No account is served until it has been migrated." | Add: "or before the vault has compared notes with the edge and found nothing that it signed, stored or sent and does not remember (CHECKING)." Awaits the CEO (WC-11): on a "no" as written here, on a "yes" with an exception for an edge that is out of reach |
| B3.3 | "`inkfoldmail-admin rollback <timestamp>` restores the pre-upgrade snapshot." | Add: "The vault then starts in CHECKING. If it had served since that snapshot, it may be restricted until the owners lift it." |
| B5.3 | "`Hello { proto: u16, edge_id: [u8; 16] }`" and "`Welcome { proto: u16 }`" | The edge's frame also shows its snapshot, manifest, newest ids for each account, state and applied lift. The vault's says whether it is restricted and names its report. Add the frames for the install manifest, the two reports and the account frame |
| B5.5, Backup | "Each account gets a manifest `{db_sha256, blob_ids, created}`, signed (E-7) and verified in the restore drill." | "Each account gets the manifest of ADR-007 point 2, and each run an install manifest (point 3), both signed with the install identity key. A restored vault is restricted until the owners lift it." |
| B5.5, `address` | "`state TEXT NOT NULL CHECK(state IN('active','killed'))`" | Add the stop flag, the serial, `send_holder` and the grant for each address |
| B5.5, `account` | "`CHECK(state IN('invited','active','suspended','offboarding','deleted'))`" | A state or a mark for a mailbox that is kept as ciphertext after an end. Until then only `delete` can be built |
| B5.5, `system.db` | The schema as a whole | Rows for the state of the vault, the log of signed snapshots and manifests, the lift with its floor and decisions, the closed accounts and the account ends; a home for the pin chains (design C, section 6) |
| Appendix E, E-7 | "Sign with the install identity key." | Resolved by points 1 to 3 |

## History

- 2026-12-28: point 6 no longer has the edge keep "number, hash and signature": the design keeps the whole
  manifest.
- 2026-12-28: point 8 was replaced whole. Gone with it: a restricted vault that acknowledges deliveries; the
  "four things and nothing else"; the renewal of the snapshot by a restricted vault; reconciliation calls for
  owner devices; the rule that an account stays suspended if either side says so, in favour of a decision;
  `store_head` as a field of the lift; the lift by one owner key; the rule that no lift is possible during a
  roster's 72 hours; and the reason `restored` for submissions.
- 2026-12-28: cut from V1 by the designs, and not in this record: a snapshot by file, and organisation recovery.
- 2026-12-28: the title was "Signing key for backup manifests".

## Revisit trigger

An object-store blob backend (the manifest would then need blob hashes); a decision to keep the identity key on
hardware; how often members were locked out by point 8 (b) in the pilot.
