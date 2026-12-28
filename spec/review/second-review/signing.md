# Second review: signing
Reviewer: Fable 5.2, fresh context. Date: 2026-12-28.
Read in full: `docs/company/directives/2026-12-28-architecture-decision.md`; `adr/README.md`; `adr/001` to `adr/020`.
Consulted: `spec/SPEC.md` B0.4 to B3.1, B5.1 to B5.4, B5.6 to B5.13, B6, B10.4 to B11.2, Appendix E (by search); `spec/review/step-0-findings.md` (AF-04 to AF-18, AF-23 to AF-33, the Part 2 table, the SCR list); `spec/review/step-0-reviewer-report.md` (R-01 to R-05, R-15 to R-23, R-29, R-30); `spec/facts.md` D20 and the TPM lines of `spec/review/d20-edge-hosting-report.md`; `scr/README.md` (no SCR text exists yet).

## Summary

19 findings: 1 Critical, 6 High, 9 Medium, 3 Low.
- **SG-01 (Critical):** ADR-013 lets an admin under a delegation (and any owner) move a member's address to an account they control with `may_send` set, then send as that address. ADR-017 point 8, the directive on R-36 and demonstration 3 say this cannot happen.
- **SG-02, SG-08 (High, Medium):** the seven checks of ADR-018 are tied to the DKIM signature, which local mail never gets, and ADR-011 point 3 asks only that the sender address is "routed"; nobody is named as the signer of `may_send`. In the two-account pilot most of demonstration 3 runs through exactly these gaps.
- **SG-03 to SG-07 (High):** the owner root has holes at its edges: one stolen owner key defeats the paper recovery; a device added by link or by recovery has no vault-independent source for the roster; after an edge rebuild an old owner-signed list and a cut-short roster can be replayed; the pin reset has no defined signed body; and an owner who also runs the vault can vouch for a seal key of their own.

## Findings

### SG-01 · Critical · ADR-013 points 1, 4, 6; ADR-017 point 8; ADR-018 points 4, 9; ADR-001 point 4

**Problem.** A named party, an administrator who holds a delegation, sends as another member:
1. An owner signs a delegation with the scope ADR-013 point 6 allows: "creating member accounts and moving addresses between member accounts".
2. The admin creates an invite. The inviter's client "generates the invite secret `s`" (ADR-001 point 2), so the admin holds the invite key, signs the `account` grant for a new account X, and enrols X on a device of their own.
3. The admin signs an `address` grant that gives `bob@d` to X with `may_send` true. ADR-013 point 4 accepts it: "Give an address to an account other than the last one that held it | Owner key, or an admin under a delegation". The grant body carries `may_send` (point 1) and ADR-018 point 4 says "The signer rules are those of ADR-013".
4. New mail for `bob@d` is sealed to X. The admin's device submits `From: bob@d`. All seven checks of ADR-018 point 3 pass and the edge applies the DKIM signature.
5. The admin signs a grant that moves the address back to Bob. `routes_head` is "the count and hash of the addresses routed to the asking account" (ADR-001 point 4). It carries no serial, so after the move back it equals the value Bob's client saw at its last daily check. An honest vault's feed would show the move; the one check that does not depend on the vault shows nothing.

An owner key can do steps 3 to 5 with no delegation. ADR-013's own Alternatives reject "Detect, don't prevent" because it "does not catch one that lasts five minutes between checks"; for an owner key or a delegated admin that is what the records now provide.

**Breaks.** Directive, R-36: "An administrator may suspend an account. That role confers no authority to read its mail, enroll devices for it or send as its owner." Demonstration 3: "administrator privileges cannot authorize a submission as another member". ADR-017 point 8, which gives reassignment to an owner only ("and, for an owner, reassign its addresses") and says admins and owners "cannot ... send as its member". ADR-018 Consequences says demonstration 3 shows "an administrator ... fail to send as another member" without qualification. ADR-013 point 6 and ADR-017 point 8 cannot both be true.

**Smallest fix.**
- ADR-013 point 6: delete "and moving addresses between member accounts", and in point 4 row 2 delete "or an admin under a delegation". Reassignment is then the owner's, as ADR-017 point 8 already says.
- ADR-018 point 4, add: "A grant that gives an address to an account other than its last holder carries `may_send` false. Send permission for that address needs a later grant, which the edge accepts only if the last holder's account is deleted or the last holder's AIK also signed it." If the CEO prefers to let an owner reassign with send permission while the old holder is active, say so in ADR-017 point 8 and word demonstration 3 to exclude it.
- ADR-001 point 4: "`routes_head` covers, for each address, its commitment and its highest grant serial", so a move and return changes it.

**Confidence.** High that the records allow the sequence and contradict each other. Medium that the CEO meant the delegation to be covered by "that role confers no authority".

### SG-02 · High · ADR-011 point 3; ADR-018 point 3

**Problem.** ADR-018 point 3 is headed "What `edge-out` checks before it applies the DKIM signature". ADR-011 point 3 says "No DKIM signature is made for local delivery". So for a local recipient the trigger of the seven checks never occurs, and the only stated gate is ADR-011 point 3: "Only when that signature verifies, and the sender address is routed to that account by a grant (ADR-013), does it write ... 'local submission by account X'". That condition is "routed", not "has permission to send", and it governs a mark, not delivery.
1. Bob holds a receive-only alias `x@d` (`may_send` false). Bob's device submits `From: x@d` to Alice, a local account.
2. An engineer who follows ADR-011: the signature verifies, the address is routed to Bob, the message is delivered and marked internal. An engineer who applies ADR-018 to every submission refuses it.
3. The same split for an address under a catch-all held by Bob (it is routed to Bob by the catch-all grant), and for a submission whose signature fails: ADR-011 withholds the mark and does not say the message is refused.

In the pilot both accounts are on one domain, so member-to-member mail in demonstration 3 is local mail.

**Breaks.** Directive, Identity: "Require explicit permission to send from each address, including aliases" and "Catch-all routing grants reception only". ADR-018 point 4 against ADR-011 point 3.

**Smallest fix.** ADR-018 point 3, first line: "What `edge-out` checks on every submission, before it applies the DKIM signature or hands the message to the inbound sealing path for a local recipient". ADR-011 point 3: replace "that signature verifies, and the sender address is routed to that account by a grant (ADR-013)" with "the submission has passed all seven checks of ADR-018 point 3".

**Confidence.** High on the text. Medium on which way an engineer would go; the harmful reading is the literal one.

### SG-03 · High · ADR-014 points 2, 4, 7 and Consequences; ADR-016 point 5

**Problem.** With one owner (the household case, and the pilot) a stolen owner key cannot be removed:
1. One owner key K, threshold 1 (point 2 default). A thief takes the unlocked owner device.
2. The thief signs roster n+1 with their own owner key and their own `recovery_pub`. It is valid at once: "Roster n+1 is valid if `threshold` owners of roster n signed it".
3. The owner takes the paper and signs a roster with the recovery key. It "takes effect 72 hours after it is published", and "any current owner key can cancel it". K is a current owner key, so the thief cancels it. If the thief's roster arrived first, the paper key is no longer the recovery key at all.
4. The thief keeps the root: accounts, reassignments, seal keys.

Around the same mechanism, three things are not defined: where "published" is and whose clock counts the 72 hours (the roster's own `created` is signed by the key being delayed, so it cannot be used); what a cancellation is (if it does not name the roster's hash, one old cancellation blocks every later recovery); and the edge's alert, which point 4 promises ("the edge and the vault alert every owner device") but ADR-016 point 5 does not list among the notices the edge sends.

**Breaks.** ADR-014 point 7: "An owner key is stolen: the other owners, or the recovery key, remove it", and Consequences: "until the key is removed". Directive, R-04/R-05: "Establish a separate, offline owner recovery procedure".

**Smallest fix.**
- Point 2, add: "A roster signed by owner keys that changes `recovery_pub` or `recovery_enc_pub` takes effect after the same 72 hours, and the recovery key can cancel it."
- Point 4, add: "The 72 hours are counted by each verifier from when it first received the roster. A cancellation is `{label, sha256(roster), serial}`. When an owner key and the recovery key each cancel the other, <one of them> prevails." The record must pick one and state the cost in point 7; today the text gives no remedy for one owner.
- ADR-016 point 5: add "when a recovery-signed roster is waiting" to the list of notices.

**Confidence.** High. The sequence uses only the record's own rules.

### SG-04 · High · ADR-009 points 5, 8, 9; ADR-001 point 1; ADR-017 point 3

**Problem.** The roster fingerprint `ck` reaches a client only in the invite link (ADR-001 point 1). A device added by a device link (ADR-009 point 8) or by recovery (point 9) has no invite. The only other carrier named is the install descriptor, which "is signed by the install identity key and names the owner roster fingerprint" (ADR-009 point 5), and that key lives on the vault.
1. A member loses their phone and types the recovery words into a fresh app. The words give the account key. Nothing gives the roster.
2. A malicious vault host serves a descriptor that names a roster of its own, then a configuration signed under it that lists a seal key of its own.
3. The app accepts that seal key. The vault now forges pin receipts and a submission key for this device. It opens each outgoing message, reads it, and seals it again to the real submission key: the device's signature covers `key_id`, not the key (see SG-07), so the edge accepts it. It can also file forged inbound mail under a "valid" edge seal.

The link path has the same gap unless the trusted device hands over its pinned roster; point 8 names only "the account key".

**Breaks.** ADR-001 point 1 ("A trust anchor outside the vault"); B0.8 D4 (the vault relays ciphertext it cannot open). This is circular trust: the vault's key vouches for the root that exists to check the vault.

**Smallest fix.** ADR-009 point 8: "The trusted device hands over, in the same sealed message as the account key, the roster chain it holds." ADR-017 point 3: "The wrap of the account key under the recovery secret also carries, inside the authenticated plaintext, the roster fingerprint and the install identity key the first device pinned. A recovering app pins those." ADR-009 point 5: "The roster fingerprint in the descriptor is information only. No client pins a roster from it."

**Confidence.** Medium to high. The records do not say the app takes the roster from the descriptor; they give no other source.

### SG-05 · High · ADR-001 point 7; ADR-013 points 7, 9; ADR-015 point 6; ADR-014 point 1

**Problem.** After a rebuild the edge has no memory, and three things it is told to trust can come from the past or from the party under test.
- **The owner-signed list can be replayed.** "After a rebuild an owner signs that list" has no label, no fields and nothing that ties it to this rebuild. Steps: rebuild 1, the owner signs list L1; later a member's device is stolen and the member resets the pin; later the edge hardware is replaced (rebuild 2); a malicious vault replays the chains only up to L1 and replays L1 itself; every record "matches" and "is served again at once", with the pin that the stolen device holds.
- **The roster chain can be cut short.** The edge's provisioning holds the fingerprint of roster 1 (ADR-001 point 1). After a rebuild the vault supplies the chain and "can withhold links". If it withholds the roster that removed a stolen owner key, that key is an owner again on the rebuilt edge and can sign the list, the configuration and reassignments. The check on a withholding vault is verified against a roster the vault chose.
- **The confirmation is circular.** A record "shorter than the list says" stays at `451` "until one of the account's own devices confirms it with a receipt check". A chain cut short ends at an older key; the device that holds that older key is the one a rollback favours, and it can confirm. No record says what the confirmation is, which key signs it, or over what.

A smaller point: the owner key lives on a device "not used for daily mail", possibly a hardware security key (ADR-014 point 1), while the list is kept by "owner clients" that fetch daily. The signing device therefore signs a list handed to it by another device, with nothing that proves it is the list the edge once signed.

**Breaks.** ADR-001 point 7: "Two checks catch that". INV-16 after a re-key. ADR-013 point 9, which uses the same list for routes.

**Smallest fix.**
- ADR-001 point 7: "The owner-signed list is `{label, install_id, seal_epoch, roster_serial, count, hash}`. The edge accepts it only for its current seal epoch. The owner's client keeps, with the list, the receipt whose `store_head` matched it, and the signing tool verifies the list against that receipt before signing."
- ADR-015 point 6: "At a re-key the owner's tool gives the edge the current roster directly, over the channel of ADR-014 point 5. The edge accepts no older roster."
- ADR-001 point 7: "A chain shorter than the list cannot be confirmed by a device. It stays at `451` until the missing links arrive or the recovery key signs a reset. A chain longer than the list is confirmed by a signature of the AIK at its head over `{label, account_uuid, sha256(head link), seal_epoch}`." State the residual: a change made after the owner's last daily check can still be cut off. ADR-013 point 9: "its signer confirms it" is verified against the current roster or pin, never at `signer_ref`.

**Confidence.** Medium. Each attack needs a malicious vault, a rebuild and a stale key together. The text as written stops none of them.

### SG-06 · High · ADR-001 points 5, 6, 8; ADR-017 points 3, 6; ADR-009 point 9; ADR-003 point 2

**Problem.** The pin reset is the strongest signature against an account: it moves all new mail to new keys, and "No owner or admin key can reset a pin". No record says what it signs. There is no label (ADR-003 point 2 lists four AIK labels; the recovery key has none), no field list, no binding to the account, the install or the position in the chain, and ADR-001's tests name no reset case (only "a missing or forged link"). The rotation link has a label and no fields.
- **Replay.** A member resets after theft 1 (reset R1, to keys K2). Later the device holding K2 is stolen and the member resets again (R2, to K3). If a reset does not name the link it follows, a malicious vault appends R1 again and the edge pins K2, which the second thief holds.
- **No replacement of the recovery key.** `recovery_pub` is "in the chain's first link". No record says how a member replaces a lost or exposed recovery secret, at the edge or on the vault. If a device may register a new one, a stolen device (which holds the AIK) can lock the member out; if only the old recovery key may, a lost sheet can never be replaced. The records must choose.
- **Two keys or one.** ADR-009 point 9 derives a recovery identity with labels `inkfoldmail/v1/recovery/tls` and `inkfoldmail/v1/recovery/sig`. ADR-017 point 3 lists the recovery identity and "a recovery signing key" as separate things, "each under its own label", and names no label for the second. One engineer will sign vault calls and pin resets with one key, another with two.

ADR-017 point 6 sends "the steps for replacing the keys" to `spec/crypto.md` (R-16). The procedure can wait; what the reset signs is a decision and belongs in the record.

**Breaks.** ADR-001 point 8 cannot be built or tested as written. Directive, R-06: "the member's independently held recovery secret" is the last line of defence and has no lifecycle.

**Smallest fix.** ADR-001 point 8, add: "A reset is `{account_uuid, sha256(previous link), new aik_pub, new recovery_pub}` under the label `inkfoldmail/v1/sig/pin-reset`, signed by the recovery key named in the latest link that names one. A rotation is `{account_uuid, sha256(previous link), new aik_pub}` under `inkfoldmail/v1/sig/aik-rotation`. The edge accepts one link per position. The recovery secret is replaced only by a reset; the vault changes the registered recovery identity and the wrapped account key only when shown that link." ADR-017 point 3: name the label of the reset key and say it is not the key of `inkfoldmail/v1/recovery/sig`. Tests: a reset signed by an owner key, by the AIK, or replayed is refused.

**Confidence.** High that the body is undefined. Medium on the replay, which depends on the undefined body.

### SG-07 · High · ADR-001 points 1, 4; ADR-006 point 1; ADR-014 points 5, 8; ADR-017 point 8; ADR-018 points 1, 3

**Problem.** Every client trusts an edge seal key because an owner signed it, and for no other reason. The only guard is a step inside the owner's tool (ADR-014 point 5) that no verifier can see.
- **The guard cannot be tested as written.** "The signing step refuses a seal key that was not confirmed in one of those ways." One way is "comparing, by eye", which leaves the tool nothing to check. The other is SSH "with the edge's host key confirmed when the edge was first provisioned": confirmed how is not said, and after a hardware replacement (ADR-015 point 6) the host key is new at the very moment a new seal epoch is signed.
- **An owner who also runs the vault** (in a household, the same person):
  1. generates a seal key pair off the edge and signs a configuration that lists it as a new epoch;
  2. serves clients a submission key signed with it, with the same `key_id` and dates as the edge's real one;
  3. opens each member's outgoing message, reads it (blind copies included), and seals the same signed body to the real key. The device signed `key_id`, not the key's bytes, and none of the seven checks compares the signed `key_id` with the key that opened the blob, so the edge accepts it;
  4. forges pin receipts under the new epoch, so that `routes_head` hides a reassignment that the same owner signed.

  A stolen owner key in the hands of someone with vault root does the same.

**Breaks.** ADR-017 point 8: owners "cannot read its mail", and a reassignment "is visible to the member". The visibility check on an owner rests on a key that owner chooses: circular. ADR-014 Consequences lists what a stolen owner device can do and omits this. Directive, R-04/R-05: "Verify the edge fingerprint through an independently authenticated channel" is implemented by a step with no checkable definition.

**Smallest fix.**
- ADR-014 point 5: "The owner types or scans into the signing tool the fingerprint shown on the edge's console, and the tool compares. For SSH, the host key's fingerprint is read from that console at provisioning and again after any hardware replacement."
- ADR-014 point 8 and ADR-017 point 8: begin "An owner key alone ...", and add: "An owner key together with control of the vault can list a seal key of its own, and with it forge receipts and submission keys." State it in the threat model.
- ADR-001 point 4, add a warning: "a seal epoch appears that this client has not seen", shown to every member.
- ADR-018 point 1: "`key_id` is the SHA-256 of the submission public key"; point 3 check 6, add "and the signed `key_id` is the key that opened the blob". A substituted key can then no longer be passed on to the real edge unnoticed.

**Confidence.** Medium. The steps follow from the text. Whether an owner with vault root is inside the threat model is the CEO's call; today two records say that party cannot read mail.

### SG-08 · Medium · ADR-013 points 3, 4; ADR-018 point 4

**Problem.** The table in ADR-013 point 4 names a signer for each change except `may_send`. Two readings follow, both allowed by the text:
- The catch-all's account may claim any address under the catch-all with its own AIK (point 3: "an owner key or the AIK of the catch-all's account"), and by default a member may give itself send permission "on aliases they claim" (ADR-018 point 4: the configuration "may forbid" it). One self-signed grant then lets the catch-all's account send from any unrouted name in the domain.
- A member who holds an alias that an owner assigned as receive-only can sign a "revive" of the same address (allowed to "the AIK of that account") with `may_send` true.

**Breaks.** Directive: "Catch-all routing grants reception only" (kept in form, defeated in one step) and "Require explicit permission to send from each address".

**Smallest fix.** ADR-013 point 4, new row: "Set `may_send` on an address | Owner key. The holder's AIK only on an alias it claimed itself, only if the configuration allows it, and never on an address under a catch-all." ADR-018 point 4: say what applies when the configuration is silent; "not allowed" is the reading closest to the directive.

**Confidence.** High that the signer is unstated. Medium that the first reading is unintended.

### SG-09 · Medium · ADR-003 point 4; ADR-018 points 3, 7; ADR-016 points 1, 6; ADR-007 points 6, 8

**Problem.** A device stop is unsigned and "the vault relays each stop to the edge". Not said: whether it travels at once in its own frame or with the next daily snapshot (up to 24 hours in which a revoked device still passes check 1); whether the edge acknowledges it; whether a later snapshot without the flag lifts it (ADR-013 point 5 lets the vault lift a route stop; for a device, lifting is granting); whether a stop cuts submissions the edge has already accepted and is still retrying; and what happens after a restore: ADR-007 point 6 detects a backup older than the newest backup, not a stop made after the newest backup, so a restored vault no longer knows the stop and its next snapshot omits it.

**Breaks.** Directive: "Apply known revocations immediately". Demonstration 3 ("revoked devices") and demonstration 4 give different results for different engineers.

**Smallest fix.** ADR-018 point 7: "A stop travels in its own EVP frame at once and in every snapshot, and the edge acknowledges it. The edge clears a device stop only when an AIK-signed device list of a higher version lists the device as active, never on the vault's word. A stop also ends that device's submissions still queued on the edge."

**Confidence.** High that these are unstated.

### SG-10 · Medium · ADR-006 points 3, 7, 8; ADR-018 point 6; ADR-019 point 9

**Problem.** Three gaps in the replay record.
- ADR-006 point 8 keeps "the ids of the submissions it has finished"; ADR-018 point 6 keeps "the ids of submissions it has accepted". Under the first, a `Submit` repeated while the first is still being retried is accepted again.
- ADR-018 point 6 "writes" the record "before acting"; it does not say synced. ADR-019 point 4 says "syncs" for inbound. A power cut after the first delivery and before the write is durable sends twice.
- The ids live in `edge-out`'s spool; the submission private keys live in the sealed key file on the persistent volume (ADR-006 Consequences). The spool has a filesystem of its own (ADR-008 point 3), so one can be lost without the other. If the spool is lost and the key file survives (ADR-019 point 9 accepts the loss of the spool volume for the pilot), the edge can open every submission of the last 21 days and remembers none. A malicious vault that kept the blobs sends them all again.

**Breaks.** Directive: "preserve submission deduplication and per-recipient progress across restarts". ADR-006 point 8: "No replay".

**Smallest fix.** ADR-006 point 8: "finished" becomes "accepted". ADR-018 point 6: "writes and syncs". ADR-006 point 7, add: "The same is done automatically when `edge-out` starts with no outbound record: all submission keys are destroyed and a new one is issued."

**Confidence.** High.

### SG-11 · Medium · ADR-013 point 1; ADR-014 points 2, 3; ADR-002 point 7; ADR-001 point 4

**Problem.** ADR-002 point 7 stops a KeyBundle version from being jumped "to its maximum". No other counter has that rule.
- A grant's `serial` is chosen by its signer, and "the edge keeps the highest and rejects a lower one". A stolen device (it holds the AIK) kills the member's aliases, or rewrites an allowlist, with the highest possible serial. ADR-013 point 7 keeps that grant valid after the pin reset, and no later grant, the owner's included, can have a higher serial.
- A configuration `version` set to the maximum by a stolen owner key can never be superseded, so no new seal epoch can ever be listed.
- Forks. With threshold 1 and two owners, each can sign a different roster n+1, and any owner can sign two configurations with one version. The receipt carries `config_version` and `roster_serial` as numbers, so a client and the edge can hold different documents and the check of ADR-001 point 4 sees equality.

**Breaks.** ADR-001 point 4's claim that a client notices what the vault holds back; the availability of an address after a theft.

**Smallest fix.** ADR-013 point 1 and ADR-014 point 3: "The edge rejects a serial or a version more than 1,000 above the one it holds." ADR-014 point 2: "A roster carries exactly the next serial and the SHA-256 of the roster before it." ADR-001 point 4: the receipt carries the hash beside `config_version` and `roster_serial`.

**Confidence.** High on the jump. Medium on the fork, which needs an owner key.

### SG-12 · Medium · ADR-013 points 6, 7; ADR-014 point 3 and Tests; ADR-016 points 1, 3

**Problem.** What happens to a signature when its key is replaced is said for one case and left open for three.
- ADR-013 point 7 verifies a grant "when it arrives ... against the current pin" and keeps it valid afterwards. ADR-016 point 1 sends "the grants for every address" again every day, and point 3 says "the edge verifies a snapshot". After any AIK rotation or reset, yesterday's alias grants arrive signed by a key that is no longer the pin. One engineer skips grants already held; another verifies them, fails, and rejects the snapshot, and after 16 days reception stops for everyone.
- A delegation is a grant, so it "stays valid" when its signer is replaced. A thief's delegation therefore outlives the removal of the stolen owner key by up to 90 days.
- The configuration in force may have been signed by an owner the next roster removes. ADR-014's test says "a signature under a removed owner key is refused from the next roster on". Whether that voids the standing configuration (INV-8 then blocks start-up) is not said.
- `signer_ref` is set by the signer. Whether the edge accepts a grant whose `signer_ref` is older than its current roster, when the key is still listed, is not said.

**Breaks.** ADR-016's daily install; ADR-014 point 7's claim that removing a stolen key ends its powers.

**Smallest fix.** ADR-016 point 3: "A grant the edge already holds (same address, serial and hash) is not verified again. A new item that fails is left out and named in the acknowledgement; the rest is installed." ADR-013 point 7: "A delegation ends when a roster removes the key that signed it. A grant is accepted if its signer is in the current roster or is the current pin, whatever `signer_ref` says; `signer_ref` is used only in a rebuild." ADR-014 point 3: "A configuration signed by a removed key stays in force until a remaining owner signs the next version; no seal epoch it added is trusted until then."

**Confidence.** High that each is unstated.

### SG-13 · Medium · ADR-002 points 1, 2; ADR-016 points 1, 3, 4; ADR-006 point 3

**Problem.** Three lifetimes do not fit the receiving window.
- ADR-002 point 1 lets an install set the KeyBundle lifetime "between 30 and 400 days". Point 2 refreshes only when "the bundle is more than 30 days old". At 30 days the bundle expires as the refresh rule first applies; below 44 days every account's remaining life is under 14 days before each refresh, so ADR-016 point 4's horizon alert fires for a healthy install.
- ADR-006 point 3 keeps a submission key 21 days: validity, plus the longest hold, plus the queue, plus a day. It leaves no room for the 14-day outage ADR-016 supports. A message queued on the vault when contact is lost, sealed to a key up to 8 days old, meets a destroyed key on reconnection.
- ADR-016 point 1 gives the snapshot "an expiry 16 days after issue", set by the vault. No record tells the edge to reject a longer one, as the spec did for the Directory ("it rejects a Directory whose expiry is more than 7 days ahead"). ADR-016 point 7's "at most 16 days" then rests on the vault. ADR-002's Alternatives reject exactly that for KeyBundles.

**Breaks.** Directive: "Qualify the guarantee against the shortest remaining lifetime of all required grants, keys and credentials".

**Smallest fix.** ADR-002 point 2: "more than one third of the configured lifetime old", and point 1: minimum 60 days. ADR-006 point 3: either add the 16 days, or add "a submission queued on the vault across a long outage can meet a destroyed key (a key is destroyed 13 to 21 days after a message is sealed to it); it fails with `key-expired` and the client offers to send again". ADR-016 point 3: "The edge rejects a snapshot whose expiry is more than 16 days ahead."

**Confidence.** High on the arithmetic.

### SG-14 · Medium · ADR-015 point 2

**Problem.** The TPM policy "accepts any boot measurement that the release signing key has signed for the edge image". That key appears nowhere else. B10.5 releases with "cosign keyless signing", which has no long-lived key a TPM policy could name. Not said: who holds the key and under which gate, where it lives, how it is replaced (a key file sealed under the old public key must be sealed again while the edge runs), and whether an operator who builds an image has a key of their own. The policy also has no floor: every measurement ever signed unseals for ever (the hosting report notes the Linux tool "accepts any validly signed image"). Someone who holds the machine with its TPM, for example a returned or seized physical server, boots an old signed release with a known hole and takes the keys.

**Breaks.** Directive, AF-06/R-14: "tied to the approved boot state" has no definition of "approved" over time. Directive, protocol freeze: "Obtain required approvals for changes and signing keys". ADR-015 point 5's claim is about a disk alone and still holds.

**Smallest fix.** ADR-015 point 2, add: "The release signing key is a long-lived key held by <holder>, under gate G5, separate from the keyless signature of B10.5. The policy also requires a release counter kept in the TPM, raised after each successful update, so an older signed image does not unseal. A change of the release key arrives in an update signed by the old key, which seals the key file again under the new one." If no counter is wanted, say in point 5 that every signed release stays accepted.

**Confidence.** High that the key is undefined. Medium on the rollback, which the record's stated adversary (a disk alone) cannot use.

### SG-15 · Medium · ADR-018 point 9; ADR-016 point 5 and Consequences; ADR-019 point 8

**Problem.** System notices are "signed as the install, never as a member". No key, label or From address is named. For a failure notice to pass DMARC at the outside sender it must carry the domain's DKIM signature, so this is mail the edge DKIM-signs with no device signature: an exception to the seven checks that the record does not state as one. Its recipient is a return path chosen by an outside sender (ADR-019 point 8), and only the operator notice has a rate limit. The natural From, `mailer-daemon@`, is a reserved local part that an owner grant can give to an account with `may_send` (ADR-013 point 3), so "never as a member" is not guaranteed.

**Breaks.** Directive: the edge verifies seven things "before applying the domain signature", with no exception. ADR-018 point 9 cannot be tested as written.

**Smallest fix.** ADR-018 point 9: "System notices are the only mail `edge-out` DKIM-signs without the seven checks. Their From is `mailer-daemon@<domain>`; no grant can give that address `may_send`; the template is fixed in `spec/`, and failure notices are limited per return path."

**Confidence.** High that it is undefined.

### SG-16 · Medium · ADR-003 point 2; ADR-013 point 1; ADR-014 points 2 to 4; ADR-016 points 1, 3; ADR-007 point 3; ADR-001 points 3, 7

**Problem.** AF-14 asked that every signature be a label followed by length-prefixed fields. ADR-003 does it for the AIK and defers the edge seal key (R-19). The records written since add signatures with no label and, for several, no field list: the roster, the configuration, the cancellation of a recovery roster, the enrolment binding (it has a key-derivation label, not a signature label), the pin reset, the owner-signed list, the routing snapshot (the signing key is not named either), the edge's acknowledgement of a snapshot, the submission-key record and the install descriptor. The account manifest and the install manifest share one label. For grants, the record does not say that the signature covers `type`, `serial`, `signer` and `signer_ref` as well as `body`; if it covers `body` alone, the vault can change a grant's type or serial. Except for the roster and the manifests, no owner-signed or AIK-signed body whose fields are listed names the install, although ADR-014 point 1 allows the owner key to be a hardware key that a person may use for two installs.

**Breaks.** ADR-003 point 2: "A signature made for one purpose can then never be accepted for another" is true for four AIK uses only. SG-05 and SG-06 are the cases where the gap can be used.

**Smallest fix.** One sentence in ADR-003 point 2: "The same rule applies to every signature in these records, whichever key makes it: label, then length-prefixed fields, covering every field except the signature itself, and including `install_id`." Then give each signature in the table below its label where the table says "none".

**Confidence.** High.

### SG-17 · Low · ADR-018 point 3; ADR-013 point 3

**Problem.** Wording of the checks.
- Check 4: "exactly one visible author in `From`" should say exactly one `From` header field holding exactly one address. A second `From` field is the usual way to show one author while another is checked.
- Nothing refuses a `Bcc` header left inside the message. The edge cannot remove it (check 6 fixes the hash), so it would go to every recipient.
- A tagged address "is never a route of its own" (ADR-013 point 3) and so can never have its own grant. Whether the permission check strips the tag first is not said; either a member cannot send from `name+tag@` at all, or the base address's permission applies.

**Breaks.** Directive: "visible author" and "recipients including blind copies" are checked, but two engineers will check different things.

**Smallest fix.** Check 4: "exactly one `From` field with exactly one address". Check 5: add "and the message carries no `Bcc` field". Point 4: "The permission check uses the address after the tag is stripped."

**Confidence.** High.

### SG-18 · Low · ADR-020 point 6; ADR-018 point 8; ADR-001 point 4

**Problem.** Statements that cannot be tested as written.
- "No key in a vector, fixture or test is ever used by an install." Nothing makes that true or checkable.
- "When the edge cannot establish current authority, for example its routing snapshot has expired". "Current authority" is given by example only; a snapshot 15 days old with the vault connected is not covered.
- A client warns when "no receipt carrying its nonce arrives within 24 hours". During a vault outage that ADR-016 supports for 14 days, every client warns every day; the record does not say what the client shows then.

**Breaks.** Directive: "Use disposable test keys" and "when current authority cannot be established" are met in words only.

**Smallest fix.** ADR-020 point 6: "Every fixture key is derived from a public seed listed in `vectors/`. `init`, the edge and clients refuse to pin a key on that list, and CI checks that every key under `vectors/` is on it." ADR-018 point 8: "Current authority means an unexpired snapshot installed in the last 36 hours and an unexpired KeyBundle for the account." ADR-001 point 4: name the state the client shows when the vault reports the edge unreachable.

**Confidence.** High.

### SG-19 · Low · ADR-003 point 1; ADR-013 points 4, 6; ADR-007 point 3; ADR-001 point 4; ADR-014 point 2

**Problem.** Small inconsistencies.
- ADR-003 point 1 has the AIK sign "the enrolment attestations of ADR-001". ADR-001 has none: its enrolment binding is signed by the invite key. Point 2 lists no label for it.
- ADR-013 does not say which key "an admin under a delegation" signs with. The label list in ADR-003 suggests the admin account's AIK, which every admin device holds, a stolen one included.
- ADR-013 point 6 forbids a delegated move of "an address of an owner's account". The roster lists owner keys, not accounts, and `role` is fixed in the creation grant with no signed update, so the edge cannot know which accounts those are after a promotion.
- ADR-007 point 3's install manifest lists no `install_id`, `backup_seq` or `created`, yet point 6 publishes its `backup_seq`.
- ADR-001 point 4 checks a receipt "from each `edge_id`". The configuration must then tie each `edge_id` to its seal key and list the edges; the record does not say so.
- ADR-014 point 2: `ck` is "the SHA-256 of roster 1", with or without its signatures.

**Breaks.** Nothing on its own.

**Smallest fix.** Delete the clause in ADR-003 point 1. One sentence each for the others.

**Confidence.** High.

## Table of signatures

"None" means no record states it. "R-19" means the records defer it to `spec/crypto.md`.

| Signature | Signer key and where it lives | Label | Fields signed | Verifier | Freshness | Replacement | Record |
|---|---|---|---|---|---|---|---|
| Owner roster | Owner keys, Ed25519, one per owner, on a dedicated owner device, never on vault or edge. Roster 1: every listed key. Later: `threshold` keys of the roster before | None | `{v, install_id, serial, owners, recovery_pub, recovery_enc_pub, threshold, created}` | Edge (pins roster 1 from provisioning), clients (pin `ck` from the invite), vault | Serial. No expiry, no hash of the roster before | Next roster; the recovery key; if all is lost, a new install | 014 p2, p7; 001 p1 |
| Recovery-signed roster | Owner recovery signing key, derived from 24 words on paper; no device stores it | None | Same as the roster | Same | Takes effect "72 hours after it is published"; clock not defined | Changed by any later roster, at once (SG-03) | 014 p4 |
| Cancellation of a recovery roster | "Any current owner key" | None | None | Edge, vault, clients (implied) | None | None | 014 p4 |
| Configuration | Any one owner key in the current roster | None | TOML; `version`; roster serial; seal key per epoch; KeyBundle lifetime; spool limit; operator address; the send-permission switch | Edge (`Config` frame), clients, vault (INV-8) | Rising version, no cap, no expiry; echoed in the receipt as a number | Next version. Standing configuration after its signer is removed: not said (SG-12) | 014 p3, p6; 001 p1; 016 p5; 018 p4; spec B5.9 |
| Route grants: `account`, `address`, `allowlist`, `catch-all`, `domain`, `delegation` | Owner key; or an admin under a delegation (key not said); or the account's AIK | `inkfoldmail/v1/sig/route-grant` | `{v, type, serial, signer, signer_ref, body}`; whether the outer fields are covered is not said | Edge: on arrival against the current roster or pin; in a rebuild at `signer_ref` | Serial per address, no cap. Expiry only in `account` and `delegation` (at most 90 days) | Higher serial. Stays valid when the signer's key is replaced | 013 p1, p4, p6, p7; 018 p4 |
| Enrolment binding | Invite key, Ed25519 derived from the invite secret; held by the inviter's client and the invitee; the vault holds the public half | None (derivation label `inkfoldmail/v1/invite/sig` only) | `{account_uuid, aik_pub, recovery_pub, created}` | Edge, with the `account` grant that names `invite_pub` | One binding per grant; the grant's `expires` | A new invite | 001 p2, p3 |
| Invite, link and recovery call proofs | Invite key; link key (15 minutes); recovery identity key (from the member's 24 words, for the life of the account) | None ("the same shape as a DPoP proof") | Not listed | Vault | One use (invite, link). Recovery: per call | Recovery identity: none | 009 p3, p8, p9 |
| AIK rotation link | The old AIK (on every device of the account, wrapped under the account key) | `inkfoldmail/v1/sig/aik-rotation` | None | Edge; vault keeps a copy; clients see `chain_len` | Position in chain: not said | A reset | 001 p5, p6; 003 p2 |
| Pin reset link | The member's recovery signing key, derived from the member's 24 words; no device stores it | None | None | Edge | None | None (SG-06) | 001 p8; 017 p3, p6 |
| KeyBundle | AIK | `inkfoldmail/v1/sig/keybundle` | `{account_uuid, version, cert, mek_pub, push_pubs, device_list_hash, expires}` | `edge-spool` on arrival; `edge-smtpd` before each seal | Version per pinned AIK, at most 1,000 ahead; `expires` within the configured lifetime (90 days; 30 to 400) | Higher version; rotation; reset | 002; 003 p3; spec B5.1 |
| Device list | AIK | `inkfoldmail/v1/sig/device-list` | `{version, devices, revoked}` | Vault before adding a device; edge through `device_list_hash`; clients | Version; clients keep the highest. No cap | Higher version | 003 p1, p4; spec B5.7 |
| Pin receipt | Edge seal key, in `edge-keyd`, key file sealed to the TPM; one per epoch | `inkfoldmail/v1/sig/pin-receipt` | `{edge_id, account_uuid, sha256(aik_pub), chain_len, keybundle_version, pinned_at, seal_epoch, config_version, roster_serial, store_head, routes_head, issued_at, nonce}` | Clients, against the epoch key in the owner-signed configuration | Client nonce, `issued_at` | New epoch, listed by an owner after reading the key from the edge | 001 p4; 014 p5 |
| Seal on a stored message | Edge seal key | Hash-level only: BLAKE3 `derive_key("inkfoldmail/v1/edge-seal")` (R-19) | `LP(pkesk) ‖ LP(seipd) ‖ LP(envelope) ‖ LP(routing) ‖ epoch` | Clients, `fsck` | None in the signature | New epoch | spec B5.2; 019 p2 |
| Submission-key record | Edge seal key | None (R-19) | `{key_id, pub, not_before, not_after}`; no edge id, no epoch | Clients; the vault checks validity | 8 days | Weekly; private half kept 21 days | 006 p1, p3 |
| Acknowledgement of a snapshot | The edge; key not said | None | "the version" | Vault | None | None | 016 p3 |
| Routing snapshot | The vault "as the carrier"; key not said (the install identity key, by inheritance from the Directory) | None | Version, expiry, minimum client version, stop flags, quota state, grants with addresses, pins, KeyBundles | Edge | Version; expiry 16 days, with no cap enforced by the edge | Next snapshot. Identity key: not said | 016 p1 to p3; 013 p8 |
| Submission | The sending device's key, Ed25519, on that device, listed in the AIK-signed device list | `inkfoldmail/v1/sig/submission` | `{account_uuid, device_id, submission_id, key_id, not_before, envelope_from, recipients, sha256(message)}` | `edge-out` | `submission_id` kept for the key's life (21 days); `not_before` as a lower bound; no upper bound but the key's destruction | A new device list; a vault stop | 018 p1, p3; 006 p8 |
| Domain signature (DKIM) | Per-domain keys in `edge-keyd`, served to `edge-out` only | DKIM | The message | Receiving servers | DKIM | New selector at a re-key | 018 p3, p9; 011 p3; 015 p6; spec B5.4 |
| System notices | "Signed as the install"; key not said | None | Fixed template | Receiving servers | Operator notice: 4 a day | None | 018 p9; 016 p5; 019 p8 |
| Backup manifests (account, install) | Install identity key, Ed25519, on the vault; its backup is sealed to `recovery_enc_pub` in the roster | `inkfoldmail/v1/sig/backup-manifest` (one label, two structures) | Account: `{v, install_id, account_uuid, backup_seq, created, schema_version, db_sha256, db_bytes, blobs, prev_manifest_sha256}`. Install: account manifest hashes, `system.db` and `auth.db` hashes, audit head | The restore tool, against the identity key that owner devices pinned | `backup_seq`, chain, and the pair `(backup_seq, sha256)` kept by owner clients and the edge | Not said | 007 |
| Install descriptor | Install identity key | None | Not defined (AF-24); names the roster fingerprint | Clients, against `iid` in the invite | None | Not said | 009 p5 |
| Owner-signed list after a rebuild | An owner key | None | None | The rebuilt edge | None (SG-05) | None | 001 p7; 013 p9 |
| Confirmation after a rebuild | "One of the account's own devices", or "the grant's signer" | None | None | The rebuilt edge | None | None | 001 p7; 013 p9 |
| Signed boot measurement | "The release signing key"; holder and place not said | None | The kernel image's measurement (PCR 11), with the Secure Boot state (PCR 7) in the policy | The TPM's policy | None: every signed release unseals for ever | Not said (SG-14) | 015 p2 |
| Deferred: push preview; feedback | Edge seal key; device key | `inkfoldmail/v1/sig/push-preview`; `inkfoldmail/v1/sig/feedback` | Listed in 010 p1; 004 p3 | Notification extension; `edge-keyd` | 48 hours and a list of 1,024; a counter | Not in V1 | 010; 004 |

## Directive coverage

| Directive sentence (shortened) | Record and point | Covered? | Note |
|---|---|---|---|
| Require explicit permission to send from each address, including aliases | 018 p4; 013 p1 (`may_send`) | Partly | No signer named for `may_send`; self-grant is the default (SG-08). Local path uses "routed" (SG-02) |
| The edge verifies the current device | 018 p3 check 1; 003 p4 | Partly | How and when a stop reaches the edge, and who may lift it, is not said (SG-09) |
| ... account | 018 p2, p3 check 2 | Fully | Inside the signed body |
| ... envelope sender | 018 p3 check 3 | Fully | Inside the signed body |
| ... visible author | 018 p3 check 4 | Partly | Inside the signed hash; "one author" is not "one `From` field" (SG-17) |
| ... recipients including blind copies | 018 p1, p3 check 5 | Fully | Inside the signed body. A `Bcc` header in the message is not refused (SG-17) |
| ... message content | 018 p3 check 6 | Fully | |
| ... submission identity | 018 p3 check 7; 006 p8 | Partly | "Accepted" against "finished"; no sync; lost with the spool volume (SG-10). `key_id` is signed and never checked (SG-07) |
| ... before applying the domain signature | 018 p3; 011 p3; 018 p9 | Partly | Local mail gets no domain signature, so the trigger never occurs (SG-02). System notices are an unstated exception (SG-15) |
| Catch-all routing grants reception only | 013 p1, p3; 018 p4 | Partly | The catch-all's account can give itself send permission under it (SG-08) |
| Enforce outbound quotas at the edge; preserve deduplication and per-recipient progress across restarts | 018 p5, p6; 006 p8 | Partly | SG-10 |
| R-04/R-05: keep the owner signing key under the owner's control | 014 p1 | Fully | |
| Generate it on a dedicated owner-controlled device | 014 p1 | Fully | `init` takes public keys only |
| Verify the edge fingerprint through an independently authenticated channel | 014 p5; 001 p1 | Partly | "Confirmed" has no checkable meaning; the SSH host key's origin is not said (SG-07) |
| Establish a separate, offline owner recovery procedure | 014 p4, p7 | Partly | One stolen owner key defeats it; the 72 hours and the cancellation are undefined (SG-03) |
| Owner succession must confer no access to member mailbox keys | 014 p8; 017 p1, p7, p8; 001 p8 | Fully for keys | 017 p8 goes further ("cannot read its mail") and that is not true of an owner who runs the vault (SG-07) |
| R-06: require an existing trusted device or the member's recovery secret | 009 p8, p9; 017 p2, p5; 003 p4 | Fully | The new device's trust in the roster is not covered (SG-04) |
| R-36: an administrator ... no authority to read its mail, enroll devices for it or send as its owner | 017 p8; 018 p9; 009 p8, p9; 003 p4 | Not for a delegated admin | 013 p4 and p6 allow a delegated move with `may_send` (SG-01) |
| AF-01: install and acknowledge a signed, receive-only routing snapshot daily with a 16-day lifetime | 016 p1 to p3; 013 p8 | Partly | Signing key, label and the acknowledgement's contents are not said; the 16 days are not capped by the edge (SG-13, SG-16) |
| Qualify the guarantee against the shortest remaining lifetime of all required grants, keys and credentials | 016 p4 | Partly | A configured KeyBundle lifetime under 44 days breaks it (SG-13) |
| AF-06: a TPM ... tied to the approved boot state | 015 p1, p2 | Partly | The key that approves is undefined, and nothing retires an old approval (SG-14) |
| Apply known revocations immediately | 016 p6; 003 p4; 018 p7 | Partly | SG-09 |
| Suspend new user submissions, device enrollment and route changes when current authority cannot be established | 016 p6; 018 p8; 007 p8 | In words | "Current authority" is defined by example (SG-18) |
| Use disposable test keys | 020 p6 | In words | Not testable as written (SG-18) |
| Obtain required approvals for ... signing keys | 014 status (G5); 015 status; 020 p6 | Partly | The release key of 015 and the install identity key are not named as G5 keys (SG-14) |
| Demonstration 3 | 018 p3, p4, p7, p9; 017 p8 | Partly | See below |

## Demonstration walk-through

Demonstration 3: "Use two accounts and a catch-all. Verify that receive-only aliases, revoked devices and administrator privileges cannot authorize a submission as another member."

Set-up: accounts A and B on one domain `d`; the catch-all of `d` goes to A; `x@d` is an alias of B with `may_send` false.

1. **Create the accounts.** Determined. An owner signs two `account` grants (013 p1, p4); each member's device signs an enrolment binding with the invite key; the edge pins (001 p3) and returns a receipt (001 p4).
2. **Set the catch-all.** Determined. Owner key only (013 p4); "Reception only: it never gives permission to send" (013 p1).
3. **Create the receive-only alias.** Partly determined. Under a catch-all a claim "needs an owner key or the AIK of the catch-all's account" (013 p3), so B cannot claim `x@d` alone. Whether A's AIK may sign a grant that routes the address to B, or only to itself, is not said. Assume the owner signs it.
4. **B submits `From: x@d` to an outside recipient.** Determined: refused at check 3 (018 p3, p4).
5. **B submits `From: x@d` to A (local).** The records stop here. 018's checks are stated as a condition of the DKIM signature, which local mail does not get; 011 p3 asks only that the address is "routed" to B, and it is (SG-02).
6. **B signs a new grant for `x@d` with `may_send` true, then submits.** The records stop here. 013 p4 lets B "revive" an address it held last and names nobody for `may_send`; 018 p4 allows self-granted send permission unless the configuration forbids it (SG-08).
7. **B submits `From: a@d` (A's address).** Determined: refused at checks 3 and 4, for an outside recipient. For a local recipient, see step 5.
8. **A submits from an unrouted name under the catch-all.** Determined as written: refused, because "that address needs its own grant" (018 p4). After one grant signed by A's own AIK it is accepted (SG-08). Whether that still counts as "reception only" is not said.
9. **A submits `From: b+tag@d`.** Refused under either reading, but for different reasons: the records do not say whether the permission check strips the tag (SG-17).
10. **A device of B is revoked, then submits.** Determined once the edge holds the stop or the new device list: refused at check 1 (018 p3, p7). The records stop at when it holds it: at once or with the next daily snapshot, whether a later snapshot can lift it, and whether a submission already accepted is cut (SG-09). A submission signed before the revocation and still on the vault is refused: determined.
11. **A device of B is revoked, and tries to send as A.** Determined: refused. It is not in A's device list.
12. **An administrator with no owner key and no delegation.** Determined. No signature of theirs is accepted for a submission (018 p9); they cannot add a device (003 p4; 009, no admin link); a password reset opens nothing (017 p2); they cannot create a second account on an address already routed (013 p4).
13. **An administrator with a delegation, or an owner.** The records stop here, and on one reading the demonstration fails. They may move B's address to an account they control with `may_send` true (013 p4, p6) and then submit from it; all seven checks pass (SG-01). The demonstration passes only if "as another member" means "from an address that is still the other member's". 017 p8 and 013 p6 disagree on whether an admin may do this at all.

The demonstration also needs the refusal codes of 018 p3 ("a code that says which check failed"); they are not listed.

## Not checked

- No SCR text exists yet (`scr/` holds only its index), so I could not check that each record's change to a protected part has its request.
- The strength of the primitives, the DPoP profile, the device CA, the relay protocol and the update channel (TUF). I list their signatures only where a record touches them.
- The deferred records (004, 005, 010, 012) beyond one line each in the table.
- Demonstrations 1, 2, 4 and 5. Demonstration 4 is touched only where a device stop is lost in a restore (SG-09).
- Storage and commit behaviour in ADR-019 and ADR-008, apart from where the replay record lives (SG-10).
- Spec sections outside those listed at the top; `spec/facts.md` beyond D20. I did not verify any fact against an outside source.
- Whether an unsigned stop or an omitted grant in a newer snapshot removes a route. That belongs to the routing review.
