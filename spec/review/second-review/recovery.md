# Second review: recovery
Reviewer: Fable 5.2, fresh context. Date: 2026-12-28.
Read in full: the directive of 2026-12-28; ADR-001 to ADR-020; `adr/README.md`; `scr/README.md`. Consulted: `spec/SPEC.md` B0.5, B0.6, B0.8, B0.9, B1.1, B1.2, B2, B5.7, B5.9 to B5.12, B6; `step-0-findings.md` (AF-17, AF-18 and the table of R-findings); `step-0-reviewer-report.md` (R-04 to R-06, R-09, R-15 to R-18, R-35, R-36).

## Summary
21 findings: 1 critical, 5 high, 13 medium, 2 low.
- **RC-01 (critical):** an administrator with a delegation can move a member's address to an account they control, with permission to send, and then send as that address under the domain signature. ADR-013 allows it, ADR-017 forbids it, and demonstration 3 does not say which it tests.
- **RC-02 and RC-03 (high):** two unstated checks decide whether the rules hold. The trusted device is never told to verify whose key it seals the account key to (the vault host can take it), and the edge is never told to refuse a second account grant for an account that exists (an owner or delegated admin can re-pin it).
- **RC-04 to RC-06 (high):** a sole owner's stolen key can cancel its own removal; a member's recovery secret can never be replaced; "verify recovery during onboarding" has no order, no state and no test.
- Sound: no live record still assumes a password wrap, a passkey unlock, an admin-made recovery link or organisation recovery, and no path from owner succession or owner recovery to stored mail or mailbox keys was found.

## Findings

### RC-01 · Critical · ADR-013 points 1, 4, 6; ADR-017 point 8; ADR-018 points 3, 4, 9; ADR-002 Consequences
**Problem.** An administrator with a delegation can take a member's address, with permission to send from it, by their own signature alone.
1. Admin M holds a delegation. ADR-013 point 6: its scope "may allow creating member accounts and moving addresses between member accounts".
2. M signs an `account` grant for a new member account X with an `invite_pub` whose secret M keeps, and enrols M's own device in X. No record stops an inviter from being the invitee.
3. M signs an `address` grant: `alice@d` to X, `may_send` true. ADR-013 point 4 asks only for "Owner key, or an admin under a delegation" to "Give an address to an account other than the last one that held it", and the same grant "says whether its account may send from it" (point 1).
4. New mail for `alice@d` is sealed to X's keys. M reads it.
5. M's device in X signs a submission with `alice@d` as envelope sender and author. All seven checks of ADR-018 point 3 pass. The edge applies the domain signature.
6. M may sign the address back to Alice's account. Alice's client warns only if a receipt check falls inside the window: ADR-001 point 4 checks "at least daily" and warns when "`routes_head` shows that an address has left the account". ADR-013's own Alternatives say such a check "does not catch one that lasts five minutes between checks".

An owner key can do the same, and "In a household the owner is the admin" (ADR-013 point 6).

**Breaks.** Directive, R-36: "An administrator may suspend an account. That role confers no authority to read its mail, enroll devices for it or send as its owner." Demonstration 3: "administrator privileges cannot authorize a submission as another member." ADR-017 point 8 gives reassignment to "an owner" only and says an admin or owner cannot "send as its member". ADR-018 point 9: "Nobody sends as a member but that member's device." ADR-002 Consequences still says "an admin reassigns the address".

**Smallest fix.**
- ADR-013 point 6: strike "and moving addresses between member accounts" from what a delegation may cover, which makes it agree with ADR-017 point 8. Or change ADR-017 point 8 to name the delegated admin, and put that to the CEO as a departure from the directive. Correct ADR-002 Consequences to match.
- ADR-013 point 4 and ADR-018 point 4: "A grant that gives an address to an account other than the last one that held it carries `may_send` false. Send permission on a moved address needs a second grant signed by an owner key, never under a delegation."
- ADR-017 point 8 and ADR-018 Consequences: state that an owner key can still move an address and later allow sending from it, as the organisation's authority over its addresses; and that demonstration 3 runs with an administrator who holds the widest delegation and includes the move-then-send attempt.

**Confidence.** High that ADR-013 and ADR-017 contradict each other and that steps 1 to 5 pass every stated check. Medium on the severity: it is critical if "send as its owner" covers the member's address, which is how a recipient sees it. If the CEO reads a moved address as no longer the member's, this is a high contradiction and not a broken promise.

### RC-02 · High · ADR-009 point 8; ADR-017 point 5
**Problem.** The trusted device has no stated way to know that the key it seals the account key to belongs to the new device.
1. The member's trusted device T creates a link. The new device N scans it.
2. N sends, through the vault, "a key the new device made for this link" and its device key.
3. The vault host replaces both with keys of its own.
4. T seals the account key to the vault's key and "signs the new device list" with the vault's device key in it.
5. The vault host holds the account key and reads all stored mail. Its device is in an AIK-signed list, so the edge accepts its submissions (ADR-018 point 3, check 1).

ADR-009 point 3 has link calls signed with the link signing key, but the only verifier the record names is the vault's. No sentence makes T check anything. "The vault relays ciphertext it cannot open" is true only if T does.

A second gap in the same point: the link identity "may reach two things only: login, and the call that adds the new device". The record does not say that login must succeed before the add call. If it need not, anyone who photographs the code within its 15 minutes enrols a device with no password.

**Breaks.** Directive, R-06: "Require an existing trusted device or the member's independently held recovery secret"; the vault host is neither. INV-3. ADR-017 point 1 ("two places only") and its Consequences ("R-06 is closed").

**Smallest fix.** Add to ADR-009 point 8: "The new device signs its hand-over key and its device key with the link signing key. The trusted device verifies that signature against the link key it derived itself before it seals the account key or signs the device list, and refuses otherwise. The add call is refused unless the same connection has completed a password login." Add a test: "a vault that swaps the hand-over key or the device key obtains no key and no device".

**Confidence.** Medium to high. The gap is in the text. The author may mean the point-3 signature to serve, but nothing says the trusted device checks it.

### RC-03 · High · ADR-001 points 3, 8; ADR-013 points 1, 4, 6; ADR-014 points 3, 8
**Problem.** Nothing makes the edge refuse a second `account` grant for an account that already has a pin chain.
1. An owner key, or an admin under a delegation that "may allow creating member accounts", signs an `account` grant that names Alice's existing `account_uuid`, a never-routed first address and a new `invite_pub`.
2. The same party signs an enrolment binding `{account_uuid, aik_pub, recovery_pub, created}` with that invite key, carrying its own keys.
3. ADR-001 point 3: "The edge pins an AIK only when it receives both of these", and it "accepts one binding per grant and refuses a second". This is a new grant, so this is its first binding. The serial rule of ADR-013 point 1 is per "address or domain", and the address is new.
4. The edge now holds the attacker's AIK and `recovery_pub` for Alice's account. Mail for every address routed to that account is sealed to the attacker's bundle. With an honest vault Alice's new mail is unreadable to her. With a cooperating vault the attacker reads it, and the attacker's devices pass ADR-018 point 3.

Only the heading "First pin" suggests otherwise. No listed test covers it.

**Breaks.** ADR-001 point 8: "No owner or admin key can reset a pin." ADR-014 points 3 and 8. ADR-017 point 8 ("reset its keys"). Directive, R-36 and demonstration 3.

**Smallest fix.** ADR-001 point 3: "The edge refuses an `account` grant whose `account_uuid` has, or ever had, a pin chain, for the life of the install." Test: "a second account grant for an existing account is refused, whoever signs it."

**Confidence.** Medium. An implementer would probably add the check. The records do not require it, and the rule it guards is a protected one.

### RC-04 · High · ADR-014 points 2, 4, 7
**Problem.** With one owner, a stolen owner key cannot be removed, although point 7 says it can.
1. "A household has one owner" (Consequences). A thief takes the unlocked owner device.
2. The owner uses the sheet. Point 7: "*An owner key is stolen:* the other owners, or the recovery key, remove it." There are no other owners.
3. Point 4: a recovery-signed roster "takes effect 72 hours after it is published ... and any current owner key can cancel it". The stolen key is a current owner key. The thief cancels, every time.
4. Or faster: the default threshold is 1 (point 2), so the stolen key alone signs roster n+1 with itself as owner and a new `recovery_pub`. It takes effect at once, because the delay applies only to recovery-signed rosters. The sheet is then void.
5. If both sides sign a roster n+1, two valid successors exist. No rule says which the edge and clients follow.

With two owners at threshold 1 the outcome is whoever publishes first.

**Breaks.** Directive, R-04/R-05: "Establish a separate, offline owner recovery procedure"; it recovers from loss and not from theft. Point 7's third case contradicts point 4. The record's Alternatives reject a shared key because "theft has no remedy short of founding the install again"; with one owner the same is true here.

**Smallest fix.** No single rule protects against both a stolen device and a stolen sheet, so the record must choose and say so. The least change: rewrite point 7's third case as "the other owners remove it. With a sole owner the sheet cannot: the stolen key can cancel the recovery roster (point 4) and can replace `recovery_pub` (point 2). The remedy is to found the install again." Add to point 2: "When two valid successors of one roster exist, the edge and clients keep the first they verified and alert on the other." If the CEO wants the sheet to win over a stolen device ("a cancellation counts only from a key the pending roster keeps"), that gives up the protection against a stolen sheet, and it is the CEO's choice.

**Confidence.** High on the text.

### RC-05 · High · ADR-017 points 3, 6; ADR-001 points 3, 8; ADR-009 point 9 and Consequences
**Problem.** A member's recovery secret can never be replaced, and no record says so. `recovery_pub` sits "in the chain's first link" (ADR-001 point 8). The recovery identity is accepted "for as long as the account exists" (ADR-009 Consequences). The words are shown "once" and "No server and no device stores them".
- *Lost, devices intact.* The member cannot make new words. The next stolen device cannot be answered, because a reset needs the lost key. ADR-001 point 8 names only "every device and the recovery secret" as the case that cannot reset.
- *Copied, and the member still has them.* The thief fetches the wrapped account key, adds a device and can sign resets. The member's own reset is no stronger: two resets under one key, and the edge takes whichever arrives. The member cannot shut the thief out, and nothing tells the member's devices that the words were used.
- In both cases the only exit is a new account and an address move by the owner, which leaves the old mailbox behind.

**Breaks.** Directive, R-06: "Explain that losing both can mean permanent loss of access." The records explain only that case. Losing the words alone, or having them copied, is also final for the account's keys and is not explained.

**Smallest fix.** State the V1 rule in ADR-017 point 3 and ADR-001 point 8: "V1 has no way to replace a recovery secret. A member who has lost the words, or believes they were copied, moves to a new account (ADR-013). The onboarding text says this. Every other device of the account shows a notice when a device is added through recovery." If a replacement link is wanted instead, the record must say who signs it. One signed by a device would hand a stolen device the reset key, which ADR-017 point 6 exists to prevent.

**Confidence.** High that the text is silent. Medium that no replacement is intended; `spec/crypto.md` is not written.

### RC-06 · High · ADR-017 point 4; ADR-001 points 3, 4, 9; ADR-009 points 4, 9
**Problem.** "Verify recovery during onboarding" has no place in the enrolment order, no defined state and no observable result. The text: "Enrolment is not complete until the member has entered the words again and the app has used them to unwrap the ARK."
1. *Order.* The edge pins on the enrolment binding, which carries `recovery_pub`, and "accepts one binding per grant and refuses a second" (ADR-001 point 3). A used invite is removed (ADR-009 point 4). If the binding is sent before the member re-enters the words, and the power fails or the member cannot reproduce them, the words are gone, the binding cannot be redone and the invite is spent. The account then has a recovery wrap and a reset key that nobody holds. ADR-001 point 9 cleans up only "If the edge cannot be reached".
2. *State.* No record says whether such an account receives mail (the edge has pinned), whether its device may read or send, or what the vault shows.
3. *What is proved.* Unwrapping proves the wrap key only. ADR-009 point 9 says the recovery identity's "public halves were registered ... and proved during onboarding", which reads as a proof to the vault. ADR-017 describes a check inside the app. The pin-chain `recovery_pub` is proved by neither.
4. *Test.* A check inside the app is invisible to a protocol test, and ADR-017 lists no test.

**Breaks.** Directive, R-06: "Verify recovery during onboarding."

**Smallest fix.** ADR-017 point 4: "The device sends the enrolment binding only after the member has entered the words again and they have reproduced the wrap key, the recovery identity and `recovery_pub`. Until then nothing has left the device, the invite is unused, and a restart begins again with new words. The vault marks the account active only after one call signed with the recovery signing key." Test: "an enrolment that skips the re-entry leaves no account on the vault and no pin on the edge; a wrong word is refused."

**Confidence.** High.

### RC-07 · Medium · ADR-001 points 3, 4, 8
**Problem.** The receipt does not cover the reset key, and a rising chain raises no warning.
1. Someone who read the invite link and controls the vault (adversary A14) replaces the member's binding with one that carries the member's real `aik_pub` and the attacker's `recovery_pub`, signed with the invite key.
2. `PinReceipt` shows `sha256(aik_pub)` and `chain_len`. The fingerprint is the member's own, the length is 1, and enrolment finishes.
3. The attacker holds the only key that can reset this account. Later it signs a reset to its own AIK, collects mail through the vault, and signs a second reset back to the member's AIK.
4. The client's checks in point 4: the fingerprint is its own again, and `chain_len` is higher. Only "lower than one it has already seen" warns. Point 8 says every client "sees `chain_len` rise (point 4)", but point 4 has no rule for a rise.

**Breaks.** ADR-001's test "a receipt for another AIK stops enrolment" covers the AIK and not the reset key. Point 8 assumes the key in the first link is the member's.

**Smallest fix.** Add `chain_head`, the hash of the newest link, to `PinReceipt`. The enrolling device checks that the first link is its own binding. Add to the warning list: "`chain_len` rises and this client did not make the change."

**Confidence.** Medium. It needs A14 with vault control, which ADR-001 accepts as a residual. What is new is that this substitution is silent and permanent, where a swapped AIK is caught.

### RC-08 · Medium · ADR-014 point 4; ADR-007 point 7
**Problem.** The owner's sheet has no stated place of use and is never checked.
1. "Restoring a vault from nothing therefore needs the printed recovery sheet" (ADR-007 point 7). The words derive both the encryption key and the roster-signing recovery key (ADR-014 point 4). No record says on which machine the words are entered. If it is the new vault host, that host learns the roster-signing key. A host compromised at that moment signs a roster and suppresses the alert and the cancellation: the pair that ADR-014 Consequences says the delay does not protect against.
2. ADR-017 point 4 makes a member re-enter their words. ADR-014 has no such step, and its tests never run "The only owner loses every device". A mis-copied sheet is found only when the root or the vault is already lost.

**Breaks.** Directive, R-04/R-05: "Keep the owner signing key under the owner's control"; "Establish a separate, offline owner recovery procedure".

**Smallest fix.** ADR-014 point 4: "The words are entered only into the owner's tool on an owner device, never on the vault host or the edge. To restore a vault, the owner device opens the identity backup and hands the identity key to the new host. Setup is not complete until the owner has entered the words again and the tool has reproduced `recovery_pub` and `recovery_enc_pub`." Test: a sole owner loses every device and recovers with the sheet.

**Confidence.** High that the text is silent. Medium that an engineer would choose the vault host.

### RC-09 · Medium · ADR-014 points 4, 6 and Consequences; ADR-016 point 5
**Problem.** The 72 hours cannot be tested as written.
- "takes effect 72 hours after it is published": published where, and timed by whose clock? If by the roster's `created` field, the signer backdates it and the delay is zero. If by each verifier's first sight, the edge and clients disagree, and a client that enrols later cannot tell whether a recovery-signed roster in the chain was cancelled.
- The cancellation has no format, signer rule, serial or carrier, and is not part of the roster chain.
- "the edge and the vault alert every owner device": the edge reaches owner devices only through the vault. The edge's direct notice (ADR-016 point 5) lists four triggers, and a pending roster is not one.

**Breaks.** ADR-014's test "a recovery-signed roster is refused before 72 hours and after a cancellation".

**Smallest fix.** ADR-014 point 4: "The 72 hours run from the time the edge first verifies the roster, recorded in its audit chain. A cancellation is a signed object naming the roster's hash, under an owner key of the current roster, kept in the roster chain. Receipts report a pending roster." ADR-016 point 5: add "when a recovery-signed roster is pending".

**Confidence.** High.

### RC-10 · Medium · ADR-001 points 1, 6; ADR-014 points 1, 5
**Problem.** The edge receives its root of trust from the vault's host, and nobody reads it back.
- "`inkfoldmail init` writes it into the edge's provisioning" (ADR-001 point 1). `init` runs "normally [on] the vault host" (ADR-014 Context). ADR-014 point 5 checks one direction only: the owner reads the seal key from the edge.
- The roster pin is not among the contents of the pin store (ADR-001 point 6). Nothing says it survives the monthly re-provisioning, or that re-provisioning cannot replace it.
- The receipt carries `roster_serial`, a number. A client cannot tell that the edge follows the same roster.
- A vault host compromised at `init`, or at a later re-provisioning, writes its own roster fingerprint. The edge then accepts that party's account grants and reassignments.
- The first setup has no written order: INV-8 needs a signed configuration to start, the configuration must list a seal key that `edge-keyd` makes after it starts, and `init` no longer holds a key to sign with.

**Breaks.** ADR-001 point 1, "A trust anchor outside the vault". Directive, R-04/R-05: "Verify the edge fingerprint through an independently authenticated channel" is met in one direction.

**Smallest fix.** ADR-001 point 6: add the roster pin and chain to the pin store, "written once and never replaced by provisioning". ADR-014 point 5: "In the same direct check the owner's tool reads back the roster fingerprint the edge has pinned, and refuses to sign if it is not roster 1." Carry the roster's hash in the receipt. Add one paragraph that orders the first setup.

**Confidence.** Medium. This crosses into the edge and routing areas.

### RC-11 · Medium · ADR-009 points 8, 9; ADR-017 point 3; ADR-001 point 1
**Problem.** A device admitted by a link or by recovery has no stated source for its trust anchor. The first device takes `ck`, the host and the vault's key pin from the invite link. ADR-009 point 9 has the member type "their recovery words into a fresh app" and nothing else. If the fresh app takes the roster fingerprint from the vault it reaches, that vault chooses the device's root. It can then give that device its own seal key, receipts and submission keys: it reads that device's outgoing mail and hides a re-pin. The account key stays safe. The recovery kit of spec B6.7 lists the words, the account id, the install name and a QR code, and no anchor. The spec's derivation uses `salt = account_uuid` (B6.1), so the app needs the account id before it can derive anything.

**Breaks.** ADR-001 point 1 for every device after the first.

**Smallest fix.** ADR-017 point 3: "The recovery sheet also carries the account id, the host, the vault's key pin and `ck`. A fresh app refuses to recover without them." ADR-009 point 8: "The link carries the same values from the trusted device."

**Confidence.** Medium.

### RC-12 · Medium · ADR-017 points 2, 8; ADR-009 points 8, 9
**Problem.** The password's place in three flows is not stated.
- *Link:* whether login must succeed before the add call (see RC-02).
- *Recovery:* words alone, or words and password? ADR-009 point 9 lists no login. ADR-017 point 2 says a session starts with the password.
- *Forgotten password:* no record says who replaces it. Spec B5.7 says "An admin can reset authentication factors"; ADR-017 point 8's list of admin powers does not include it. If a trusted device alone can set a new one, the password adds nothing against a stolen, unlocked device.
- *Passkeys:* ADR-017 removes the passkey as a way to unwrap and says nothing on the passkey as a way to log in. Spec B5.4's auto-hold requires "passkey re-authentication", and FR-6 lists it.

**Breaks.** Nothing yet. Two engineers would build different flows, and the test "a password ... enrols nothing" (ADR-009) does not pin them down.

**Smallest fix.** ADR-017 point 2, one sentence each: recovery needs the words only, and the recovered device then sets a new password under the recovery signing key; who may replace a forgotten password, and that an admin cannot; passkey login is in or out of V1.

**Confidence.** High that it is unspecified.

### RC-13 · Medium · ADR-001 points 5, 6, 8; ADR-002 point 6; ADR-003 points 1, 2; ADR-009 points 3, 9; ADR-017 points 3, 6; ADR-014 point 2
**Problem.** The reset and its key are named in five records and defined in none. Finding R-16 is not fixed. The records defer the steps to `spec/crypto.md`, but these parts shape the M0 contracts and are missing or disagree:
- *Which key.* ADR-017 point 3 lists three derived things "each under its own label": a wrap key, "a recovery identity" and "a recovery signing key". ADR-009 point 9 gives the recovery identity two labels, `recovery/tls` and `recovery/sig`, and point 3 signs recovery calls with "the ... recovery signing key". Whether the pin-chain `recovery_pub` is the `recovery/sig` key or a fourth key is not stated. `recovery_pub` is also the name of the owner's roster field in ADR-014 point 2.
- *The reset link.* Its fields, its signature label (ADR-003 point 2's list has none for a reset or for an enrolment binding) and its EVP frame (ADR-001 names `AikPin` for the first pin only).
- *What follows it.* Whether the device list starts empty, what the vault does with `account.aik_pub`, what happens to the recovery wrap and to held submissions signed by old devices.
- ADR-009 point 9 says recovery changes no pin because "the account's keys are the same". ADR-002 point 6 says a lost device "must therefore end with new account keys and a pin reset". For a member who lost every device both apply, and no record joins them.
- ADR-003 point 1 has the AIK sign "the enrolment attestations of ADR-001". ADR-001 no longer has any.
- No record lists a test for "No owner or admin key can reset a pin".

**Breaks.** Demonstration 3's "revoked devices", for a stolen device. ADR-001 point 8 has no test.

**Smallest fix.** ADR-001 point 8: give the link as `{account_uuid, prev_link_hash, new_aik_pub, created}`, its label `inkfoldmail/v1/sig/pin-reset` and its frame, and say "the device list starts again under the new AIK". ADR-017 point 3: name the labels and say which key is `recovery_pub`. ADR-009 point 9: "After a loss, recovery is followed by the reset of ADR-001 point 8 while the words are in memory." Strike "the enrolment attestations" from ADR-003 point 1. Tests: a reset signed by an owner key, an admin, the current AIK or the vault is refused; after a reset the old AIK's bundles and device lists are refused.

**Confidence.** High.

### RC-14 · Medium · ADR-017 point 8; ADR-003 point 4; ADR-013 points 4, 5, 9; ADR-018 point 3
**Problem.** "Suspend" and "revoke" are not defined. Suspension is the one power the directive gives an administrator, and the records define it in one word. Not stated: whether a suspended member can still log in, read or export stored mail; whether mail is refused with `550` (ADR-013 point 9 gives a stopped address `550 5.1.1`) or deferred; whether the edge refuses a suspended account's submissions (the seven checks test only that "the device is not stopped"); whether the member is told. For devices: whether a revocation made by the server can be lifted, and by whom. ADR-003 point 4 says the vault "may never grant" access, yet ADR-013 point 5 lets the vault lift a stop on an address. If an admin revokes every device of a member, no device is left to sign the list. The member returns only through recovery, and a member without the words is locked out for good by an admin's action.

**Breaks.** Directive, R-36: "An administrator may suspend an account" cannot be tested.

**Smallest fix.** ADR-017 point 8, one sentence each: what suspension blocks; the reply code; that lifting it restores the same state; that a device revoked by the server is never restored by the server and returns only through a link or recovery; that the member's devices show both.

**Confidence.** Medium to high.

### RC-15 · Medium · ADR-007 points 6, 8; ADR-003 point 4; ADR-016 point 6
**Problem.** Restoring an old backup lets a revoked device back in.
1. A member's phone is stolen and revoked.
2. The vault is restored from a backup made before the revocation.
3. The restricted vault "accepts no route change, no enrolment and no submission" (ADR-007 point 8). The revoked phone is not stopped from opening a session and fetching mail. It is not stopped from creating a device link, "an ordinary signed call", unless "enrolment" includes links and recovery, which no record says; ADR-009 treats them as three sets of endpoints.
4. This lasts "until an owner has compared the two states". The record of point 6 holds only `(backup_seq, sha256)`, so the owner has no list of which devices were revoked. The edge does hold each account's device list and stops (ADR-018 Consequences, ADR-003 point 4).

**Breaks.** Demonstration 4 ("restrict sensitive actions"). Directive: "Apply known revocations immediately."

**Smallest fix.** ADR-007 point 8: "... no enrolment, device link or recovery, and no session for a device that is absent from, or stopped in, the device list the edge holds for its account. The vault takes those lists and stops from the edge before it admits any device."

**Confidence.** Medium. The restore reviewer owns this.

### RC-16 · Medium · ADR-014 point 7; ADR-009 Alternatives; ADR-001 point 3
**Problem.** Founding the install again contradicts the invite rule. ADR-014 point 7, sheet and every owner device lost: "Members keep their mail", and the new roster 1 is one "which every member's client accepts only through a fresh invite". ADR-009: "An invite creates an account and makes a first pin, so it cannot serve an account that exists." Both cannot hold. Not stated: whether the member's account, AIK and `recovery_pub` go into a new first link; what the edge does with chains rooted in the old roster; how a client shows that its root is being replaced. As written, whoever can hand a member a fresh invite asks that client to change its root.

**Breaks.** ADR-009 against ADR-014; ADR-001 point 1 (the pinned root).

**Smallest fix.** ADR-014 point 7: "Founding again uses a re-anchor invite. It names the existing account; the client signs a new binding with its existing `aik_pub` and `recovery_pub`, keeps every key, and tells the member that the install's root is changing." The rule of RC-03 then allows this one case, under a new roster 1, and no other.

**Confidence.** Medium.

### RC-17 · Medium · ADR-001 point 1 and Consequences; ADR-014 points 3, 5, 8 and Consequences; ADR-017 point 8; ADR-006 point 1
**Problem.** What the owner key cannot do is stated too widely. "An owner key cannot re-pin an account or read its mail" (ADR-001 Consequences). An admin or owner "cannot read its mail" (ADR-017 point 8). "Nothing an owner key can sign reaches a member's keys or stored mail" (ADR-014 point 8). But an owner key signs configuration, "which lists the edge seal keys"; clients take a seal key "only from there"; and submission keys are "signed with the edge seal key" (ADR-006 point 1). An owner key that signs a false seal key, with the vault's help, gives members' clients a false submission key. That party reads every member's outgoing mail from then on, and forged receipts hide it. The refusal in ADR-014 point 5 lives in the owner's own tool. ADR-014 Consequences list, for a stolen owner device, only "create accounts and reassign addresses".

**Breaks.** The three sentences above. No test can assert "an owner cannot read mail".

**Smallest fix.** Narrow the three sentences to "stored mail and mailbox keys". Add to ADR-014 Consequences: "An owner key together with the vault can also publish a false seal key, and so read outgoing mail and forge receipts."

**Confidence.** Medium. The same person often has root on the edge, which sees mail in flight anyway. The point is that the claims and the residual list are wrong as written.

### RC-18 · Medium · ADR-013 points 7, 9; ADR-001 point 7; ADR-014 tests
**Problem.** A key that was replaced can sign again during a rebuild. In a rebuild a grant "is verified again against the roster chain or the account's pin chain, at the position `signer_ref` names" (ADR-013 point 7). "A grant newer than the owner's copy waits for its signer to confirm it" (point 9), and "the grant's signer may sign it again" (ADR-001 point 7). The holder of an owner key since removed, or of an AIK since reset, working with the vault during a rebuild, signs a new grant with an old `signer_ref` and a serial above the owner's list, and confirms it with the same key. No sentence requires the confirming key to be valid now. Separately, a reset made after the owner client's last daily fetch is not in the owner's list, so a vault that withholds it has the stolen key served again "at once" (ADR-001 point 7, second check).

**Breaks.** ADR-014's test "a signature under a removed owner key is refused from the next roster on". The purpose of a pin reset.

**Smallest fix.** ADR-013 point 9: "The confirmation must be signed by a key in the current roster, or by the account's current AIK."

**Confidence.** Low to medium. It depends on how "confirm" is read. The routing and restore reviewers own it.

### RC-19 · Medium · ADR-017 Consequences; ADR-009 point 5
**Problem.** "A browser is a device ... and gets the ARK from a trusted device each time its storage is cleared." No record says who serves the web client's code. ADR-009 point 5 keeps the invite secret away from any served page, because "A page served by the vault or the edge could read a secret from its own URL". The same holds for a page that receives the account key: if the vault or the edge serves it, that host can take the key at the next hand-over.

**Breaks.** ADR-017 Consequences ("nothing on the vault unwraps"); INV-3.

**Smallest fix.** ADR-017 Consequences: either "The web client is not in V1", or "Its code is not served by the vault or the edge", or state the residual.

**Confidence.** Low to medium. The records are silent on who serves it, and the spec treats clients as separate work.

### RC-20 · Low · ADR-017 Consequences
**Problem.** ADR-017 names INV-3, INV-4, INV-12, B5.7, B6.1 and B5.10 as the spec text it changes. Removing the password wrap, the passkey wrap and organisation recovery also changes: FR-6 and FR-19; B0.2 ("Admin access to mail without a disclosed organisation recovery key"); B0.6 ("four ways to unwrap the ARK"); B2.3 (the ORK row; "useless without a factor"); B5.5 (the `org_recovery` table); B5.7 (`ServerSetup` "unlocked by the owner key"); B6.2 (three labels); B6.7 (Shamir); B8 (two rows); T22, T36 and WS13; H10. `scr/README.md` lists only FR-3, FR-7 and FR-9 for B1.1. `CLAUDE.md` forbids reading a table that V1 will not have. ADR-017 also has no test list; points 1, 4, 7 and 8 each need one.

**Breaks.** The rule that a record says which spec text it changes.

**Smallest fix.** Extend the list in ADR-017 Consequences and add a "Tests:" line.

**Confidence.** High.

### RC-21 · Low · ADR-009 point 5; ADR-001 points 5, 6, 8; ADR-014 points 1, 4
**Problem.** Wording.
- ADR-009 point 5, last bullet: tailnet mode names "The enrolment and link endpoints" and not the recovery endpoints. Tailnet is the default mode.
- "The recovery key" means the member's key in ADR-001 and the owner's in ADR-014. An owner who is also a member holds two 24-word sheets, and no record says so.
- ADR-014 point 1 allows "a hardware security key" as the owner's device; point 4 has "the owner's device" generate and show 24 words. A security key has no screen.

**Smallest fix.** Add "and recovery" in ADR-009 point 5. Write "member recovery key" and "owner recovery key" throughout. Say in ADR-014 point 4 which device shows the words.

**Confidence.** High.

## Directive coverage

| Directive sentence (shortened) | Record and point | Covered? | Note |
|---|---|---|---|
| Keep the owner signing key under the owner's control | ADR-014 points 1, 3; ADR-001 point 1 | Partly | Per-owner keys never touch a server. The sheet's place of use is unstated (RC-08). A sole owner's stolen key cannot be removed (RC-04). |
| Generate it on a dedicated owner-controlled device | ADR-014 point 1 | Fully | `init` takes public keys only. The setup order is not written (RC-10). |
| Verify the edge fingerprint through an independently authenticated channel | ADR-014 point 5; ADR-001 point 1 | Partly | Owner reads the seal key from the edge. The edge's roster pin arrives from the vault's host and is not read back (RC-10). "Confirmed when the edge was first provisioned" does not say how. |
| Establish a separate, offline owner recovery procedure | ADR-014 points 4, 7 | Partly | Defined. Not verified at setup (RC-08); the 72 hours are untestable (RC-09); it fails against theft with one owner (RC-04). |
| Owner succession must confer no access to member mailbox keys | ADR-014 point 8; ADR-017 points 1, 7, 8; ADR-001 point 8 | Partly | No path to stored mail or mailbox keys found. A second account grant re-pins an account (RC-03). No test. Claims too wide for outgoing mail (RC-17). |
| Separate login from decryption | ADR-017 points 1, 2 | Fully | The export key is unused; no wrap under a password. |
| A password alone cannot unlock historical mail or enroll a trusted device | ADR-017 point 2; ADR-009 points 8, 9 and its test | Fully | With RC-12 open: the password's part in link and recovery is unstated. |
| Require an existing trusted device or the member's recovery secret | ADR-017 points 3, 5; ADR-009 points 8, 9 | Partly | The link hand-over is not bound to the link secret, so the vault host can stand in (RC-02). |
| Verify recovery during onboarding | ADR-017 point 4; ADR-009 point 9 | Partly | No order, state or test (RC-06). |
| Explain that losing both can mean permanent loss | ADR-017 point 4 and Consequences; ADR-009 Consequences; ADR-001 point 8 | Fully | The text is not a tested string. Losing the words alone is also final for the keys and is not explained (RC-05). |
| Exclude organization recovery from V1 | ADR-017 point 7; ADR-020 point 1; ADR-014 Consequences | Fully | The list of spec text to change is incomplete (RC-20). |
| Create no administrator-held copies of member recovery keys | ADR-017 points 1, 3, 7 | Fully | The vault holds only the account key wrapped under 24 random words. |
| An administrator may suspend an account | ADR-017 point 8; ADR-013 point 4 | Partly | "Suspend" is undefined (RC-14). |
| That role confers no authority to read its mail, enroll devices for it or send as its owner | ADR-017 point 8; ADR-003 point 4; ADR-009 test; ADR-018 point 9 | Not for sending | A delegated admin moves the address with send permission (RC-01) or re-pins the account (RC-03). Enrolling: covered, given RC-02. |
| Suspend ... device enrollment ... when current authority cannot be established | ADR-016 point 6; ADR-007 point 8 | Partly | "Enrolment" does not say whether links and recovery are included (RC-15). |
| Demonstration 3: administrator privileges cannot authorize a submission as another member | ADR-018 Consequences; ADR-017 Consequences | Partly | See the walk-through. |

## Demonstration walk-through

### Demonstration 3
Setup: two accounts are made by `account` grants (ADR-013 point 1, ADR-001 point 3); the catch-all by a `catch-all` grant, owner key only.

1. *Receive-only alias.* Account B holds alias `x@d` with `may_send` false. B's device signs a submission from `x@d`. Check 3 of ADR-018 point 3 refuses it. With `x@d` only in `From`, check 4 refuses it. Sending from A's address fails check 3. Sending from an unassigned address under the catch-all fails: "that address needs its own grant" (ADR-018 point 4). **Determined.** One condition: by default a member may give themselves send permission on an alias they claimed, since the configuration only "may forbid" it. The demonstration must fix the configuration it runs under.
2. *Revoked device, signed.* B's AIK signs a list without device D2; the new bundle reaches the edge; D2's submission fails check 1. A submission D2 signed earlier and held also fails, because check 1 uses the "current device list". **Determined.**
3. *Revoked device, by the server.* The vault "relays each stop to the edge" (ADR-003 point 4), and check 1 refuses a stopped device. **Determined**, with an honest vault. The honest vault refuses D2's session first, so the test reaches the edge's check only by injecting a `Submit` frame. No record says so.
4. *Revoked device, stolen.* D2 still holds the AIK. With a cooperating vault it signs itself back into the list. The remedy is the reset, which no record defines (RC-13). **The records stop here.**
5. *Administrator, direct.* An admin's device signs a submission naming B's account: checks 1 and 2 refuse. An admin or owner signature on a submission: refused (ADR-018 point 9). An admin adds a device to B: refused by the vault (ADR-003 point 4), and no link or recovery identity can be made for B (ADR-009 test). **Determined.**
6. *Administrator, by reassignment.* With a delegation, or with the owner key, the administrator moves `b@d` to an account they control with `may_send` true, then submits. Every check passes (RC-01). **The records stop determining the outcome.** ADR-017 says only an owner may reassign; ADR-013 says a delegated admin may; ADR-018 does not say whether the administrator in the test holds a delegation, or whether a moved address still counts as "another member". With exactly two accounts the step can pass for an empty reason: a delegation "never covers an address of an owner's account", so if the two accounts are an owner and an admin there is no member address to move, and if they are an owner-admin and a member, the administrator holds the owner key.
7. *Administrator, by a second account grant.* Undetermined (RC-03).

### A member who has lost every device and holds the recovery secret
1. The member types the words into a fresh app (ADR-009 point 9). **The records run out at once:** the app also needs the account id, the host, the vault's key pin and `ck`, and no record says where they come from (RC-11).
2. The app derives the recovery identity and connects. In public mode the verifier accepts it (ADR-009 point 2). In tailnet mode the record names only the enrolment and link endpoints (RC-21), and the new device must first be let onto the tailnet by whoever runs it.
3. It fetches "the account key wrapped under the recovery secret", unwraps it, makes a device key, signs a new device list with the AIK and adds the device. Consistent with ADR-003 point 4.
4. Whether the password is needed, and what the member does if it is forgotten: not stated (RC-12).
5. The lost devices are still in the list and hold the AIK. ADR-009 point 9 says no pin changes. ADR-002 point 6 and ADR-001 point 5 say a lost device ends with new keys and a reset signed by the recovery key. The reset is undefined, and no record says the recovery flow starts it (RC-13). **The records run out.**
6. If the vault was restored from an older backup in the meantime, whether recovery is allowed in the restricted state is not stated (RC-15).

### A member who has lost every device and the recovery secret
1. Nobody can recover the account: ADR-017 Consequences, ADR-001 point 8, ADR-009 Consequences. **Determined.**
2. The owner creates a new account and moves the address (ADR-013). Whether the `account` grant may itself name an address another account holds, or a separate `address` grant is needed, is not stated. Whether a delegated admin may do the move is the contradiction of RC-01.
3. Mail already in the spool for the old account is delivered to it and stays unreadable (ADR-013 point 10). **Determined.**
4. The old account's other addresses keep accepting mail, sealed to keys nobody holds, until the bundle expires at 90 days or someone stops them. No record tells the owner to stop them.
5. The old mailbox stays as ciphertext. Who decides to keep or delete it is in the spec (B5.10) and in no record.

### Who can do what, from the records' text

| Party | Unlock old mail | Enrol a device for a member | Send as a member |
|---|---|---|---|
| A password alone | No (ADR-017 points 1, 2) | No (ADR-009 test) | No |
| An administrator | No | No (ADR-003 point 4, ADR-009) | Yes, with a delegation (RC-01, RC-03) |
| An owner | No | No, except by re-pinning (RC-03) | Yes, by moving the address (RC-01) |
| The vault host | Yes, if the link hand-over is built as written (RC-02); perhaps through a web client (RC-19) | Yes, by the same path (RC-02) | Only after RC-02 |
| A thief with a device | Yes, until the reset, which is undefined (RC-13) | Yes, by a link | Yes |
| A thief with the words | Yes, for good (RC-05) | Yes | Yes |

## Not checked
- The ten spec change requests: only `scr/README.md` exists, so the spec changes the records announce could not be read.
- `spec/crypto.md`, `spec/invite.md` and `spec/threat-model.md` do not exist. The reset procedure, the SAS and the restated adversaries could not be read.
- The soundness of deriving P-256 and Ed25519 keys from 24 words, and every other cryptographic detail, is left to the B6.9 review.
- `spec/facts.md` and the D20 hosting report were not read.
- ADR-004 to ADR-006, ADR-008, ADR-010 to ADR-012, ADR-015, ADR-016 and ADR-019 were read in full but checked only where they touch recovery.
- Whether the SSH host key of ADR-014 point 5 is itself confirmed through a channel that does not pass the vault's host.
- Old backups of the install identity key stay sealed to an old owner sheet after the sheet is replaced. Left to the restore reviewer.
- Client behaviour beyond what the records state, and the pilot's command-line client.
