# ADR-017: Login is separate from decryption

- Status: Proposed. It writes down the CEO's decisions of 2026-12-28 on R-06 and R-36. The text here has
  not been accepted. Needs the B6.9 cryptographer review.
- Resolves: findings R-06, R-36, R-16 (in part). Related: ADR-001, ADR-003, ADR-009, ADR-014.
- Date: 2026-12-28. Amended on 2026-12-28 after the second review: RT-01, RC-01, RC-02, RC-05, RC-06,
  RC-11, RC-12, RC-13, RC-14, RC-17, RC-19, RC-20, RC-21, SG-01, SG-04, SG-06, SG-07, RS-02.
  After the fixes: FX-03, FX-14, FX-15, FX-16, FX-30, FX-34, FX-40, FX-42, FX-45, FX-46,
  FX-52, FX-55. Points 2, 3, 4, 6 and 8 amended on 2026-12-28 from designs A, B and C in
  `spec/review/second-review/redesign/`.

> **Still open (2026-12-28).** Points 1 to 3, 5, 7 and 9, and points 4, 6 and 8 for normal running, can be read as they
> stand, except as listed. Not to be built on yet:
> - a reset made at an edge rebuild, with or without a vault in reach, when its words are shown, and what a device
>   holds while a reset waits (YC-01, XA-06, ZA-01 to ZA-03, ZC-01, VA-19). Not settled; point 6 leaves it out;
> - whether a reset replaces the account key and the reading keys, and how long a device keeps the old ones (design C,
>   requests 1 and 2; WC-02), and how a member with a device but not the restored password gets in (request 3;
>   XC-02). **These block the restore drill;**
> - recovery while the edge is lost or rebuilding (point 2): not in force. It waits for WB-09 and WC-11;
> - recovery on a closed account, shut until the owners' approval has a form (XA-08);
> - the residuals of VA-11 (no delay before a release) and VA-13, put to the CEO;
> - WA-10, WB-09 and WC-11 await the CEO. The owners' list, the account end by file and the lift (point 8) reach a host
>   as placed files (WB-09).

## Context

In the spec a member's password does two jobs. It logs them in, and its OPAQUE export key unwraps the
account root key (ARK). The independent review showed that whoever has root on the vault's host can then
guess passwords offline and unwrap the keys of any member whose password is weak, although the spec says
stored mail is safe from that party (R-06). The spec also offers an organisation recovery key that lets
owners unwrap a member's keys (B5.10), whose safeguards members cannot check (R-36).

The CEO decided: a password alone cannot unlock historical mail or enrol a trusted device; that takes an
existing trusted device or the member's independently held recovery secret; recovery is verified during
onboarding; organisation recovery is out of V1; an administrator may suspend an account and nothing more.

## Decision

1. **The account key exists in two places only:** in the key store of each trusted device, and wrapped
   under the member's recovery secret. V1 has no password wrap, no organisation wrap and no wrap held by
   an owner or an admin.
2. **The password logs in, and that is all.** OPAQUE proves the password to the vault and starts a
   session. Its export key is not used for anything. A session still needs a registered device key
   (INV-4), so a password alone opens nothing: no key, no mail and no enrolment. Its place in each flow:
   - *A device link* needs a password login before the call that adds the device (point 5).
   - *Recovery* needs the words only. The recovered device then sets a new password. The vault refuses
     recovery while it holds no acknowledgement from the edge younger than 36 hours (ADR-016), because
     recovery adds a device and may be followed by a reset, and the edge must record both. That holds while the
     edge is lost or rebuilding too. Design A would have a healthy vault allow recovery then, and this waits for
     WB-09 and WC-11: not in force (ADR-009 point 2). A closed account runs none
     (ADR-009 point 9).
   - *A forgotten password* is replaced only with the recovery secret. An administrator cannot reset it.
     For a member who has a device but has lost the words, nothing replaces it. The device keeps working,
     and no new device can be added. The remedy is a new account.
   - *A release* of an address (point 8) needs the password. The client asks for it before it signs, and
     the vault relays a release only on a connection that has completed a password login. A compromised vault can
     skip the password check.
   - *Passkeys* are out of V1, both to log in and to unlock mail.
   - *No login at all* is possible while the vault is CHECKING or RESTRICTED (ADR-007 point 8). *Awaits the CEO
     (WC-11):* on a "no" to serving without the edge, that includes every restart until the vault has reached the edge.
     On a "yes", it would hold for a RESTRICTED vault only.
   - *After a restore* the password that the backup holds is the valid one again. It still opens nothing without a
     registered device key. The member is told to change it again.
3. **The recovery secret.** The member's first device generates 24 words and shows them once. No server
   and no device stores them. Three things are derived from them, each under its own label:
   - a key that wraps the ARK (`inkfoldmail/v1/recovery/wrap`); the wrapped ARK is stored on the vault;
   - a recovery identity, which lets a fresh app reach the vault's recovery endpoints (ADR-009). It has
     two labels, `inkfoldmail/v1/recovery/tls` and `inkfoldmail/v1/recovery/sig`;
   - a recovery signing key (`inkfoldmail/v1/recovery/reset`), whose public half, `recovery_pub`, is
     written into the account's pin chain at enrolment (ADR-001). It is the only key that can replace an
     account's keys after a theft (point 6). These records call it the *member recovery key*. It is a key
     of its own: it is not the key that signs recovery calls to the vault, and it is not the *owner
     recovery key* of ADR-014.

   *The trust anchor.* The wrap of the ARK also carries, inside the authenticated plaintext, the roster
   fingerprint and the install identity key that the first device pinned. A recovering app pins those. The
   recovery sheet also carries the account id and the host. The wrap may hold an older roster than the one in force.
   The app then verifies the chain from there and counts the 72 hours itself, or the member sets the roster by hand with
   the owner present (ADR-009 point 9; design B, section 3.2).

   *The words check at an edge rebuild.* To bring an account into a rebuilt edge, the member hands the owner a card (design
   A, section 2). The app writes one only after the member enters the current words. It derives the member recovery key from
   them and compares it with the recovery key at the head of its own pin chain, where a reset that the edge has not
   acknowledged counts as the head. If they differ, the app says "this device is out of date, or these are not your
   current words" and writes no card. The check protects an honest member from an old device. It stops no thief, whose own
   program need not ask. A member who has lost the words can hand over a card marked "words not checked". The tool takes it
   only when its code was compared, the owner has confirmed the loss with the member, and the owner has asked for a card from
   every device the member has.

   *No replacement of lost words in V1.* A member's recovery secret is replaced only by a reset (point
   6), which needs the old words. A member who has lost the words while devices remain moves to a new
   account. So does one who believes the words were copied and cannot reset first. The onboarding text
   says so (point 4). Every other device of the account shows a notice when a device is added through
   recovery or a reset is made.
4. **Recovery is proved during onboarding.** Enrolment is not complete until the member has entered the
   words again and the app has used them to unwrap the ARK.

   *The onboarding text.* The app then says, in plain words:
   - losing every device and the words means losing the mailbox for good;
   - words lost while devices remain cannot be replaced, and the remedy is a new account (point 3);
   - a member who has a device but neither the words nor the password can keep using that device, and can
     add no other. The remedy is a new account (point 2);
   - revoking a device as stolen asks for the words. Without them the revocation depends on the vault
     being honest, and the sure remedy is a new account (point 6);
   - after new words are made, for a stolen device or after the install is founded again, every other
     device of the account must be linked again (point 6);
   - if the server is restored from a backup made before your account, you need your device and your words to get back in;
     with the device alone, the account is lost;
   - after the server restarts, nobody can read mail until it has reached the edge. *Awaits the CEO (WC-11):* on a "no" to
     serving without the edge the line stands, and on a "yes" it goes;
   - whoever signs for the owners and runs the edge can, by rebuilding it, receive your new mail and send as you. They cannot
     read the mail that is already stored. *Awaits the CEO (WA-10), part 1:* on a "yes" the line stands, and on a "no" it goes,
     because no list may then replace a member's key;
   - someone who has a member's unlocked device and also an owner key can give that member's address away,
     and making new words does not bring it back. That is why the app asks for the password before it
     hands over an address (point 8). A server that has been taken over can skip that check;
   - an address whose first holder can no longer sign can be given to another account to receive mail,
     and can never send again in V1. An address meant to pass from one person to another is handed over
     with a release while the one who can sign it still can (point 8).

   *Order and state.* The device sends the enrolment binding (ADR-001 point 3) only after the member has
   entered the words again and they have reproduced the wrap key, the recovery identity and
   `recovery_pub`. Until then nothing has left the device, the invite is unused, and a restart begins
   again with new words. The vault marks the account active only after one call signed with the signing
   key of the recovery identity (`inkfoldmail/v1/recovery/sig`).
5. **A second device** gets the ARK from a device the member already trusts, sealed to a key the new
   device made for that hand-over. The vault relays ciphertext it cannot open (ADR-009 point 8).
   - The new device signs its hand-over key and its device key with the link signing key. The trusted
     device verifies that signature against the link key it derived itself before it seals the ARK or
     signs the device list, and refuses otherwise.
   - The call that adds the device is refused unless the same connection has completed a password login.
   - In the same sealed message as the ARK, the trusted device hands over the roster chain it holds. The
     new device takes its roster from there, never from the install descriptor.
6. **A stolen or lost device.** Every device holds the ARK and so the signing key (AIK). A thief can
   therefore sign whatever the member can sign with it. Replacing the account's keys is signed by the
   recovery signing key, which no device stores. This is the reset of ADR-001 point 8, under the label
   `inkfoldmail/v1/sig/pin-reset`. It names a new AIK and a new `recovery_pub`, so the member gets new
   words with it. After a loss, recovery is followed by a reset while the words are in memory. After a
   reset the device list starts again under the new AIK, and the old AIK's bundles and device lists are
   refused. The steps for replacing the keys and re-wrapping stored mail keys belong in `spec/crypto.md`, and so does the
   question which keys a reset replaces ("Open", requests 1 and 2).
   - *What a revocation alone does.* It holds against a device that is lost, locked or honest. It holds
     against any device while the vault is honest. A device whose keys were copied, working with a
     compromised vault, can sign a device list that lists itself or a new device as active, and the edge
     accepts it. It can also sign a rotation. Only a reset ends that, and in ordinary running the reset reaches
     the edge through that vault.
   - *Revoking a device as stolen* therefore asks for the recovery words, and the client makes a reset
     in the same step. If the edge is out of reach, the vault's stop applies at once, and the client shows the
     reset as pending until the edge has acknowledged it. A member who has no words is told that the
     revocation then depends on the vault being honest, and that the sure remedy is a new account.
   - *A reset is complete* when the edge has acknowledged it. After any reset, every other device of the
     account is linked again from the device that made the reset, because the device list starts again
     under the new AIK. That is a cost, and the onboarding text says so.
   - *A reset made in front of the owner at an edge rebuild, with or without a vault in reach; when the new words are shown;
     what a device holds while a reset waits; what waiting costs the member; and whether an old daily list alone asks for a
     reset.* Not settled; see design A, section 9. This point is not rewritten.
   - *After a restore* the vault adopts a reset that the backup lacks. The words that it replaced recover nothing, and the old
     wrap is set aside (ADR-007 point 8 (i), step 6). How the member then gets back in: Not settled; see design A, section 9.
     This point is not rewritten.
   - *After the install is founded again* (ADR-014 point 7) the wrap of the ARK still holds the old
     root, and a vault can always serve an old wrap. So the re-anchor is followed by a reset: the client
     asks for the words and makes new ones, and the member destroys the old sheet. The other devices are
     linked again, as after any reset. *Awaits the CEO (WA-10), part 2:* on a "yes"
     the owners' list carries the members over, as this paragraph says. On a "no" it may not (ADR-009 point 1). At
     the re-anchor the client also shows which addresses the account holds in the new install, and which it held
     before and no longer holds. A member without the words is carried over by a card without them, has no working
     recovery afterwards, is told so, and must not use an old sheet if it turns up.
7. **No organisation recovery in V1.** No organisation recovery key is created, no member key is wrapped
   to an owner or admin, and the related table, label and policy setting are left out of the V1
   contracts.
8. **What an admin or an owner may do to an account:** suspend it; revoke its devices, which only denies
   access (ADR-003); and, for an owner, reassign its addresses to another account, which affects new mail
   only and is visible to the member unless an owner key and the vault forge the receipt, and that pair then also reads new
   incoming mail (ADR-013). The owners, by the threshold of their keys, may also end it. Neither an
   administrator nor an owner key alone can read its stored mail, unwrap a key, add a device, reset its keys, reset its
   password or send as its member.
   - *Awaits the CEO (WA-10), part 1.* On a "yes", three of these have an exception, and the sentence reads: neither can add a
     device, reset its keys or send as its member "except through the list that the owners sign at an edge rebuild". Whoever
     holds the threshold and can place a file on the edge can name a key of their own there. They then receive the
     member's new mail and can send as the member. They read no stored mail and obtain none of the member's keys. The app shows
     a foreign key at its next check, unless the receipts are forged too. On a "no", the sentence stands without the exception,
     and an edge that loses its volume cannot be rebuilt for existing accounts.
   - *In a household* one person holds the owner key, is the threshold and runs both hosts. That person can do the same with root
     on the edge, and it leaves no trace. No rule here prevents it. What the other member keeps is their stored mail and
     their keys.
   - *Ending an account* takes a record that the owners sign, the account end (ADR-019 point 7). An admin can revoke the
     devices, suspend the account and stop its addresses, and cannot finish the deletion alone. An end cannot be undone. The
     account then has no login and no recovery, and its addresses can only receive, in another account.
   - *Suspending* blocks the account's sessions on the vault and its submissions on the edge. It does not
     change routing: mail for the account's addresses is still accepted, sealed to the member's keys and
     stored. To refuse mail for an address, the separate stop flag exists (ADR-013). Lifting a
     suspension restores the same state, except for submissions that failed at the queue's time limit meanwhile.
     The member's devices show it.
     - It travels to the edge as a device stop does: in its own frame at once, and in every snapshot. It
       ends only by an explicit lift. A snapshot that omits it does not lift it.
     - Submissions of the account still queued on the edge are held, neither sent nor failed, and go out
       when the suspension is lifted. If the outbound queue's ordinary time limit runs out first, they
       fail as any queued message does.
     - It is not signed. The vault's word sets one and lifts one.
   - *Revoking a device* on the server is never undone by the server. The device returns only through a
     device link or recovery. The member's devices show it as revoked by the server (ADR-003 point 4).
     Point 6 says what this does not do against a device whose keys were copied, and when the member's own
     revocation of a stolen device is complete.
   - *Reassigning* takes an owner key. A delegation cannot cover it. For every address the edge keeps
     `send_holder`, the account that holds the say over sending from it. It is the first account the
     address was given to, whether or not that account may send, and it passes on only with a release. The
     edge accepts `may_send` true for an account only if that account is `send_holder`, or the grant
     carries a release from the `send_holder`. Any other grant that moves an address carries `may_send`
     false, and the address stays receive-only in its new account (ADR-013).
   - *A release* is signed by the AIK of the `send_holder`, under `inkfoldmail/v1/sig/send-release`. So a
     member who has lost the words but still has a device can hand an address to a new account of their
     own. The client asks for the password before it signs a release, and the vault relays one only on a
     connection that has completed a password login. A compromised vault can skip the password check. The
     member's other devices warn at the next receipt check, within a day (ADR-001 point 4).
     The residual: every device holds the AIK, so an unlocked device in the wrong hands, together with an
     owner key, can release and move that member's address, and a later reset does not undo it.
   - *When the `send_holder` can no longer sign,* because every device and the recovery words are lost, or
     because the member has left and will not sign, the address can still be given to another account to
     receive mail. It can never send again in V1.
   - *Sending as another member* means sending from an address whose holder is another account, or whose
     `send_holder` is another account.
   - *After a restore or a rollback* the vault serves no account to any device until the owners' lift and the check after it
     (ADR-007 point 8). A device stop on either side holds on both, and the owner has no choice there. An account that only one
     side holds suspended is a difference that the owner decides, `suspended` or `released`, and both hosts store the answer.
     An end is applied again. An owner can by none of these admit a device, replace a pin or give permission to send.
   - *The residual.* An owner key together with control of the vault can list a seal key of its own, and
     with it forge receipts and read outgoing mail that a member's device seals to a false submission key
     (ADR-014 point 8). The threat model states this.
9. **At most 16 devices per account** (carried over from ADR-005, which is deferred).

## Alternatives

- **Keep the password wrap, with a strength rule and a costlier KDF.** The architect's recommendation in
  step 0. Overruled: a password alone must not unlock mail.
- **A passkey as a third way to unwrap** (the spec's passkey-PRF wrap). Not named by the CEO's decision,
  which lists a trusted device and the recovery secret. Left out of V1 as the architect's reading; fact
  D6 about it is still open in any case. The CEO may add it back. The CTO settled it on 2026-12-28:
  passkey login and passkey unlock are both out of V1 (CTO decision H18).
- **Organisation recovery, off by default, with each member's consent.** The architect's recommendation
  in step 0. Overruled: out of V1.
- **An owner key allows sending from a moved address.** Rejected (CTO decision H32). In the two-account
  pilot the administrator is the owner, so this would let the administrator send as the other member,
  which demonstration 3 forbids. Relaxing the rule later removes a check and no field.
- **A release that takes effect after a delay unless the earlier holder objects.** Rejected for V1 (CTO
  decision H42). It would cover the member who lost everything, but it would let an owner key send as a
  member who is away for the length of the delay. Revisit before primary mail, or before the first
  install that is not one household.
- **A signing key for each device, certified by a key that no device holds.** Rejected for V1 (CTO
  decision H43). It would let one device be cut off without the words, but it changes the identity design
  while it is being frozen. Revisit after V1.
- **A suspension also refuses the account's mail.** Rejected (CTO decision H33). A suspension can be
  undone, and bounced mail cannot. Suspension would also become a way to disturb or divert a member's
  incoming mail.
- **A device signs a replacement for lost recovery words.** Rejected (CTO decision H34). A stolen device
  could then take the reset key.
- **The words check as proof of a fresh card.** It is none: old words typed into an old device pass. The code that the owner and
  the member compare, and the number of resets that the app shows, stand beside it (design A, rows 9 and 10).
- **An administrator resets a forgotten password.** Rejected (CTO decision H36).
- **A web client that is an installed extension.** Recommended by the CTO, because whoever serves a page can take a member's
  key (RC-19). Not taken: the CTO reads the CEO's words of 2026-12-29 (ADR-020, point 8) as a page. CTO decision H40 had rejected every web
  client in V1. A page that the edge serves stays rejected.
- **The password alone opens mail on the web page.** Not decided. It would reverse this record. The CEO was asked on
  2026-12-29 and has not answered, so points 1 and 2 stand for the page too (SCR-082, part 3).

## Consequences

- **Losing both is final.** A member who loses every device and the recovery words cannot be recovered
  by anyone. The owner can only create a new account and move the address to it. The address can receive
  there and can never send again in V1, because the lost account's AIK cannot sign the release that point
  8 asks for (CTO decision H42). The onboarding text and the operator guide say so. They also say to hand
  over an address with a release while the one who can sign it still can.
- **Recovery needs the edge.** A member cannot recover while the edge has been out of reach for 36 hours
  (point 2), whether or not it is lost. The exception for a lost edge is not in force (WB-09, WC-11).
- **A removed owner key with the vault** can keep a recovering app on an old roster until somebody compares the fingerprint
  (design B, row 8).
- **A stolen device whose keys were copied is cut off only by a reset,** and a reset needs the words (point
  6, CTO decision H43). After it, every other device of the account is linked again.
- **The web page never has the account key** (*proposed*, SCR-066 and SCR-082; ADR-020, point 8). The vault serves it. It
  needs, at the first login on a browser, the password and more. The directive of 2026-12-28 has "an existing trusted device or
  the member’s independently held recovery secret"; a confirmation on a device of the member is the first of the two. Twelve
  *web words* on paper are a proposal, and whether they count as the second is not settled. The page is handed the keys that
  read and send mail, never the ARK, the AIK's secret half or the 24 words. The browser then stays signed in (the CEO, 2026-12-29:
  "stay signed in like gmail"). It is a device of its own kind in the signed list, confirmed by a device of the member and one of
  the 16, so it opens mail as an "existing trusted device" (*the CTO's reading*). It keeps those keys encrypted, and they open
  only with a half that the vault holds and deletes when the browser is revoked. On a shared computer the member can choose a
  session that keeps nothing.
  **Whoever controls the vault can change the page and take those reading keys from a member who logs in, or whose browser is remembered, each time the page is opened.** So INV-3 and
  INV-12 need new words for members who switch the page on, and they are told first. Native apps are not affected. Until
  both requests are accepted no such page is built.
- **R-06 is closed:** nothing on the vault unwraps under a password, so guessing passwords yields only a
  login that still needs a device key. INV-12 loses its organisation-recovery clause.
- **Open: what unlocks `ServerSetup`.** Spec B5.7 seals the login service's secret under a key "unlocked
  by the owner key or a TPM". The owner key is no longer on the vault (ADR-014), and what unlocks this
  secret instead is not decided. With login separate from decryption, a stolen copy lets an attacker
  guess passwords offline, which yields logins and no mail keys. Owner: `scr/007`.
- The spec text changes through `scr/001` (INV-12), `scr/007` (B5.7, B6) and `scr/009` (B5.10). The full list is under "Spec
  changes owed".
- Demonstration 3 of the CEO's five covers point 8: an administrator cannot authorise a submission as
  another member. It is run with a receive-only alias, a catch-all, a revoked device, an administrator
  holding the widest delegation, and an owner key attempting to move an address and then send from it.
  The revoked-device case is run three ways: an honest vault refuses the revoked device; the edge refuses
  a submission from a stopped device that a vault relays; and after a reset the edge refuses a device list
  and a submission signed under the old AIK, even when the vault relays them.
- Tests for keys and login: the vault holds exactly one wrap of an account's ARK, the one under the
  recovery secret (points 1 and 7); no organisation recovery key, table or setting exists (point 7); a
  password alone opens no mail and adds no device; a device link without a password login is refused; an
  administrator's attempt to reset a password is refused.
- Tests for recovery: an enrolment that skips the re-entry leaves no account on the vault and no pin on
  the edge; a wrong word is refused; a recovering app pins the roster and the identity key from the wrap
  and refuses a vault that shows others; the account's other devices show a notice after a recovery and
  after a reset; a reset signed by an owner key, an administrator, the current AIK or the vault is
  refused, and so is a replayed one; after a reset the old AIK's bundles and device lists are refused;
  revoking a device as stolen asks for the words and makes a reset, and without words shows the warning;
  with the edge out of reach, that device is stopped on the vault at once and the reset shows as pending
  until the edge acknowledges it; after a reset the account's other devices have no access until they
  are linked again; recovery is refused when the vault's last acknowledgement from the edge is older
  than 36 hours, and on a "yes" to WB-09 and WC-11 allowed by a healthy vault while the edge is lost or
  rebuilding; after a re-anchor and its
  reset, a recovering app pins the new root.
- Tests for a device link: a vault that swaps the hand-over key or the device key obtains no key and no
  device.
- Tests for point 8: a suspended account has no session and no submission, and mail for it is still
  accepted and stored; lifting the suspension restores the same state, except for submissions that failed at the
  queue's time limit meanwhile; a snapshot that omits a suspension does not lift it; queued submissions of a
  suspended account are held, and go out after the lift; after a lift an account that only one side held suspended
  is as the owner decided, on both hosts; an admin who is not an owner cannot finish a deletion; a device revoked
  by the server comes back only through a link or recovery; a reassignment signed under a delegation is refused; a
  moved address with `may_send` true and no release from its `send_holder` is refused, also in a second
  owner-signed grant, and also when that `send_holder` only ever received on the address; a release on a connection
  without a password login is not relayed; after a restore from a backup older than a revocation, the revoked
  device gets no session.
- Tests for the words check: words that do not fit the head of the app's own chain write no card; a card without the words is
  refused until the owner has confirmed the loss, and refused when its chain does not contain the head of the newest receipt.

## Open

- **Not settled: a reset at an edge rebuild, and one with no vault in reach** (XA-06, YC-01, ZA-01 to ZA-03,
  ZC-01). Design A, section 9, with its three questions. Point 6 names what is left out.
- **VA-19.** The time limit for what a device holds while a reset waits, and when the member may destroy the old sheet. The answer
  belongs in point 6. In ordinary running: left unruled by the CTO (`resolutions.md`, list D).
- **Request 1 of design C,** to `spec/crypto.md` and point 6. Does a reset replace the account key and the reading keys, or only the
  AIK and the words? The records lean to "replaced" (ADR-002 point 6), and design C calls that the expected case. Requests 1 to 3: put to
  the CEO (`resolutions.md`, list E).
- **Request 2.** How long the device that made a reset keeps the earlier reading keys, and whether a device that is linked again gets
  them too. Design C asks for 35 days, the life of a backup (B5.5). That is asked for and not decided. Without it, a restore
  makes all mail stored before the reset unreadable.
- **Request 3,** with ADR-009 points 2 and 9. It would be the one exception to "a forgotten password is replaced only with the
  recovery secret" in form: a listed device sends a reset made with the present words, and then a new password.
- **Recovery on a closed account:** the form of the owners' approval (XA-08).
- **VA-10.** Closed by ruling X-34, in points 6 and 8.
- **VA-11.** The password check: closed by ruling X-35, in points 2, 4 and 8. The delay that the review proposes: put to the CEO (`resolutions.md`, list C).
  Design A shows `send_holder` in the receipt and gives a release an epoch.
- **VA-13.** A member with a device and neither words nor password cannot release an address, so a new account can never send from
  it. Point 4 does not say so for this case. Put to the CEO (`resolutions.md`, list C).
- **WA-10, WB-09 and WC-11,** as marked in points 2, 4, 6 and 8. **`ServerSetup`,** in the Consequences.

## Numbers to set

- How long a device keeps the old reading keys after a reset (request 2).
- How long a device may hold the new words of a reset that no vault has taken (design A, open point 8; VA-19).
- The 16 devices of point 9: starting value, judgment (ruling X-38). Set by the most devices that one account has in the pilot, and by
  the cost of sealing for each. Not in a wire type before it is set.

## Findings against this record

| Finding or ruling | State |
|---|---|
| VA-01 | Answered in design A (section 3, events 1 to 5; section 5). The residual is stated here in point 8 and awaits the CEO (WA-10) |
| VA-02 | Answered in design A, section 5; the words check here, point 3 |
| VA-03 | Answered in design A, section 5: a member whose reset lost the race to a rotation signs it again with the same words. What the device keeps for that is VA-19 |
| VA-04 | Answered in design B, sections 3.1 to 3.4; the recovering app here, point 3 |
| VA-10 | Answered here, points 6 and 8 (ruling X-34) |
| VA-11 | First part: answered here, points 2, 4 and 8 (ruling X-35). Second part: put to the CEO. Above |
| VA-13 | Put to the CEO. Above |
| VA-19 | Left unruled by the CTO. Point 6 leaves the old text out |
| VA-23 | Answered: marked and listed under "Numbers to set" (ruling X-38) |
| VB-06 | Answered in ADR-007 point 8 (g) and ADR-019 point 7 |
| VB-11 | Answered here, point 8, and ADR-007 point 8 (g) |
| VB-34, lifting a suspension | Answered here, point 8, in the reviewer's words |
| WA-01 | Answered here, point 3. Residual: old words typed into an old device, or a card without the words |
| WA-02, WA-08, XA-05 | Closed by the status table of design A, through its section 2, step 4. Section 9 marks that step "Not settled", so it is not carried here and point 6 does not answer them |
| WA-10 | Awaits the CEO. Points 4, 6 and 8 |
| WB-01, XB-01 | Answered in design B, 3.2; point 3 here refers to it |
| WC-02 | Requests 1, 2 and 3: put to the CEO. Above |
| WC-05, XA-07 | Answered in ADR-019 point 7; point 8 here |
| WC-11 | Awaits the CEO. Points 2 and 4 |
| XA-02 | Answered here, point 3, "words not checked" |
| XA-06, YC-01 | **Not settled.** Design A, section 9 |
| XA-08 | **Open:** the form of the approval |
| XC-02 | Request 3: put to the CEO. Above |
| YC-03 | Answered in design C, section 9; the cost is in WC-11 |
| ZA-01 to ZA-03, ZC-01 | **Not settled.** Design A, section 9 |
| X-1 (H32), X-17 (H42) | Applied, point 8 |
| X-6 (H33), X-25 point 3 | Applied, point 8 |
| X-7 points 2 to 4 (H34) | Applied, points 3 and 6 |
| X-10 (H36, H18) | Applied, points 2, 3 and 5 |
| X-15 points 2 and 3, X-25 point 4 | Replaced by point 8, "After a restore or a rollback" |
| X-22 (H43) | Applied, point 6 |
| X-24 point 3 | Applied, point 2. Design A's exception while the edge is lost or rebuilding is not in force |
| X-27 point 8 | Applied, points 3 and 4 |
| X-28 points 6 and 7 | Applied, points 4 and 6 |
| X-29 points 2, 10, 12 and 17 | Applied, points 4, 6 and 8 |
| X-29 point 4 | Applied, point 6, except what the client keeps to sign a waiting reset again (VA-19) |

## Spec changes owed (SCR)

| Section | Words of the spec | Proposed |
|---|---|---|
| B0.2 | "Admin access to mail without a disclosed organisation recovery key (B5.10)." | "Admin access to mail." |
| B0.6 | "four ways to unwrap the ARK" | "two places for the ARK: the member's trusted devices and the member's recovery words" |
| B1.1, FR-6 | "OPAQUE plus passkey (PRF) authentication, invite enrolment and a signed device list." | "OPAQUE authentication, invite enrolment and a signed device list." |
| B1.1, FR-19 | "an optional organisation recovery key, off by default." | Removed from V1 |
| B1.2, INV-11 | "No member or admin can read, enumerate or modify another account's mail, keys, devices or metadata" | Awaits the CEO (WA-10). On a "yes", a written exception for the edge rebuild and for founding an install again, and for nothing else. On a "no", unchanged |
| B1.2, INV-12 | "Without an enabled and disclosed ORK, no role can obtain another account's ARK. When enabled, the ORK is shown permanently to every member, and each use is audited and notified" | "No role can obtain another account's ARK." |
| B2.1, A9 | "with host root: availability, and routing new mail to a successor (audited); never past mail (E-13)" | Awaits the CEO (WA-10). On a "yes", add: "and, through the list signed at an edge rebuild, receiving and sending as a member; never past mail" |
| B2.3 | "Wrapped ARKs, OPAQUE records \| vault database \| account life \| useless without a factor" | "The wrapped ARK is useless without the member's recovery words. An OPAQUE record yields a login at most, and no key" |
| B2.3 | "ORK private key \| split 2-of-3 across owners and paper" | Row removed |
| B5.4 | "require passkey re-authentication" | "require a password login" |
| B5.5, `system.db` | "`CREATE TABLE org_recovery(`" | Table removed, with the rules in B11 on reading it |
| B5.7, OPAQUE | "`ServerSetup` is sealed under a key that is unlocked by the owner key or a TPM." | Open: what unlocks it instead is not decided |
| B5.7, OPAQUE | "A password change is a re-registration plus an ARK re-wrap, done in one client transaction, because the OPAQUE export key changes." | "A password change is a re-registration. No key is wrapped under the password." |
| B5.7, WebAuthn | "`webauthn-rs`. PRF salt = `SHA-256("inkfoldmail/v1/prf-salt" ‖ account_uuid)`." | Removed from V1 |
| B5.7, Recovery | "An admin can reset authentication factors but can never read data, unless the organisation recovery key is enabled (B5.10)." | "Only the member's recovery words replace a forgotten password. An admin can never read data." |
| B5.10, Roles | "admins, the ORK, install settings" | "admins, install settings" |
| B5.10, Admin methods | "`OrgRecovery/get\|set`" | Row removed |
| B5.10, Offboarding, step 3 | "Without an ORK, the admin can only retain the ciphertext (legal hold) or delete it." | "The ciphertext is retained or deleted, as the owners choose when they sign the account end." |
| B5.10, Offboarding, step 4 | "With an ORK, an owner runs `inkfoldmail-admin recover --account` on an owner device and transfers the ARK to the successor's client." | Removed |
| B5.10 | "**Organisation recovery key (ORK).** Off by default." and the list after it | Removed from V1 |
| B6.1 | "Factors: the OPAQUE export key, a passkey PRF output, the recovery key, the device keychain, and optionally the ORK (an HPKE wrap, B5.10)." | "Factors: the recovery key and the device keychain." |
| B6.2 | "`inkfoldmail/v1/ark-wrap/{opaque,prf,recovery,device,org}`" | "`inkfoldmail/v1/ark-wrap/device`" and the four labels `inkfoldmail/v1/recovery/{wrap,tls,sig,reset}`. `inkfoldmail/v1/prf-salt` goes |
| B6.7 | "Optional Shamir 2-of-3." | Removed from V1 |
| B6.9 | "recovery, Shamir and the ORK ceremony" | "recovery" |
| B8 | "Passkey-PRF unlock" and "Organisation recovery key" | Both rows leave V1 |
| B11, WS13; T22; T36 | "admin, roles, ORK"; "WebAuthn PRF, device list, tokens, DPoP"; "ORK ceremony and wrap" | Without the ORK and WebAuthn PRF; T36 removed |
| B12, H10 | "off; `optin` and `required` available, always disclosed" | Out of V1 |

## History

- 2026-12-28: point 6 no longer has the client keep "what it needs to sign it again over a newer link", and says nothing about a reset
  made at an edge rebuild or without the vault. Both wait for design A, section 9.
- 2026-12-28: point 8 had an account stay suspended after a restore if either side said so. The owner now decides, and the answer is
  stored (design C).
- 2026-12-28: the confirmation that a device signed after an edge rebuild is gone (design A). An account goes live
  when its chain ends in the head that the owners' list names.
- 2026-12-28: cut from V1 by the designs: the words-only path of a rebuild and `recovery_hash` (a member with the words and no device
  recovers in a fresh app first), and supplements to the owners' list. Organisation recovery stays out (point 7).

## Revisit trigger

The cryptographer's review; pilot evidence on how often members lose both; a decision on passkeys;
primary mail, or the first install that is not one household (H42); the end of V1, for a signing key for
each device (H43).
