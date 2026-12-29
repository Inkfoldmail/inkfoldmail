# ADR-020: V1 scope: what waits, and what the pilot is

- Status: Proposed. It writes down the CEO's "Scope" rules and pilot decision of 2026-12-28. The text
  here has not been accepted.
- Resolves: finding AF-07; parts of AF-06, AF-20, R-13, R-14, R-33, R-36, R-38. Related: ADR-004,
  ADR-005, ADR-010, ADR-012, ADR-017.
- Date: 2026-12-28. Amended on 2026-12-28 after the second review: RC-19, SG-18, ST-12, RS-09, FX-03,
  FX-34, FX-42, FX-46, FX-51, and the CTO decisions H14 and H18. Amended by rulings X-46 and X-47. Amended on 2026-12-29:
  the CEO named a browser among the platforms of the UI (point 8). Whether V1 has it was not said.

## Context

The CEO decided to proceed with design and a two-account prototype, to make 28 June 2027 a controlled
pilot, to hold production approval, and to cut optional features before moving the date. The directive
names what is deferred.

## Decision

1. **Deferred from V1.** For each, what V1 does instead, and what is kept so that adding it later does
   not break the first contracts.

   | Deferred | V1 does this instead | Kept for later |
   |---|---|---|
   | Password-protected mail to outside recipients (FR-9) | Not offered | Nothing on the edge |
   | Push previews (ADR-005, ADR-010) | A push is a wake-up with no content; the device shows "New message" and fetches | The relay field stays in the schema. The field keeps its fixed size and carries padding only (INV-14) |
   | Remote image fetching through the vault | Clients do not load remote content | Nothing |
   | Content-based spam feedback to the edge (ADR-004) | The edge classifies with rules and a prior shipped with the release; a member's "junk" only moves the message | The `Feedback` frame number is reserved |
   | Organisation recovery (ADR-017) | No copy of any member key outside the member's devices and recovery secret | Nothing |
   | Passkey login, and a passkey as a way to unwrap keys (CTO decision H18, ADR-017) | A password logs in. Keys are unwrapped with a trusted device or the recovery secret only | The wrap list stays extensible |
   | Edge and vault on one host (H14, proposed by the CTO, awaits the CEO, ADR-012) | Two hosts | ADR-012 stays as the later design |
   | A delayed release for an address when the account that is its `send_holder` can no longer sign, because every device and the recovery words are lost, or because the member has left and will not sign (CTO decision H42, ADR-013) | The address can still be given to another account to receive mail. It can never send again in V1. The onboarding text and the operator guide say so | A two-way door. Revisited before primary mail, or before the first install that is not one household |
   | A signing key for each device, certified by a key that no device holds (CTO decision H43) | When a member revokes a device as stolen, the client asks for the recovery words and makes a reset in the same step. Every other device of the account is then linked again from the device that made the reset. A member who has no words is told that the revocation then depends on the vault being honest, and that the sure remedy is a new account | Nothing. Revisited after V1 |
   | Hide-my-email aliases (FR-8) that a member makes alone in a domain that has, or ever had, a catch-all (CTO decision H44, ADR-013) | In such a domain each member's alias needs an owner key. In a domain that never had a catch-all, members make aliases themselves | A two-way door |

   H18, H40, H42, H43 and H44 are CTO decisions of 2026-12-28. They were taken under the CEO's
   instruction that the CTO decide the review findings. The CEO reviews them after the fact. H14 is
   proposed by the CTO as the working basis and awaits the CEO.

2. **The key service does key operations only.** Message parsing and spam classification stay outside
   `edge-keyd`.
3. **The pilot.** A separate domain, two controlled accounts and non-sensitive messages. Primary family
   mail stays on its current service. The command-line client is built in M2, and the pilot uses it. The
   pilot runs with `durability` set to `pilot` (ADR-019 point 9). The pilot may run before
   the external audit only if the spec permits it; `scr/010` proposes the wording. Otherwise it stays in
   the lab.
4. **Production approval is held.** Carrying primary mail needs the external audit and the
   cryptographer's review, their fixes retested, proof of recovery after the loss of the edge volume
   (ADR-019 point 9), and an explicit decision by the CEO. The install then runs with `durability` set to
   `primary`. Everything that ADR-019's table under "Numbers still to set" marks "before primary mail" comes
   before that. So do two items that the table lacks: whether and how `edge-out`'s record is kept in the second
   store (ADR-018 point 6, "Primary mail"), and what ADR-019 point 9 lists as not designed yet. And so do two
   designs:
   - the second store is designed and built, and it also keeps the return path (ADR-019 point 9, ADR-015
     point 7);
   - a rule is designed under which the edge keeps a record until a signed backup covers it (ADR-019
     point 7).

   *The CTO's condition of 2026-12-29, not the CEO's words:* before real mail, every member of an install whose operator also
   makes or hands out the client, native or for a browser, has been told in plain words that this person could take their
   key. The web page is such a client: the vault sends it. The operator guide repeats this when it is written (SCR-066, "A limit to tell the members").
5. **What the product says about itself.** The running edge processes ordinary SMTP mail in plaintext.
   The vault keeps some metadata. The product is never described as universal end-to-end encryption.
6. **Keys in design and test are disposable.** No key in a vector, fixture or test is ever used by an
   install. Every fixture key is derived from a public seed listed in `vectors/`. `init`, the edge and
   clients refuse to pin a key on that list, and CI checks that every key under `vectors/` is on it. Live
   signing keys stay under gate G5.
7. **If the schedule slips,** optional features are cut before the date moves, and the date moves if the
   safety tests still fail. The five demonstrations in the directive are the safety tests for the pilot.
8. **The platforms of the UI.** The CEO, on 2026-12-29: "UI is for a browser and a native app for mac/windows/ios/android". The CTO
   reads this as ending the first half of H40 (no web client). The second half, that the pilot uses the command-line client,
   stands until somebody decides otherwise. **What was not said:** whether V1 has the browser client, and whether the pilot
   waits for it or for a native app.
   The CEO, the same day, on whether the browser app may be an extension or must be a page: "no user needs to login using web app everytime the way we do for gmail or other email providers"; and: "UI will be on same server, however, the apps can be installed on other devices as well so not sure how that will work".
   Later that day, asked "the web page: stay signed in on the same browser like Gmail, or log in each time it's opened?": "stay signed in like gmail".
   *The CTO's reading, not the CEO's words:* the browser app is a page and not an extension, and the install serves it itself. A
   browser on which a member has logged in stays signed in, with a session that forgets as the choice for a shared computer. The
   page works from any computer, so from the public Internet. (The first reading, a login each time, was wrong.)
   *Proposed and not in force (SCR-066 and SCR-082):* the vault serves the page on a name of its own, off by default for the
   install and for each member; Web Push comes later. *Open:* whether the password alone opens mail there. Until the CEO
   answers, the decision of 2026-12-28 stands: it does not. SCR-066, point i, lists what is missing for each native platform.

## Alternatives

- **Keep push previews,** signed as ADR-010 proposes. A better notification, at the cost of a sealing
  path, a signature per device and a contract surface before the pilot.
- **Keep the single-host shape.** The CEO's text does not name it. Leaving it out is a CTO decision of
  2026-12-28 (H14), and the CEO may restore it.
- **Keep passkeys for login or unlock.** Left out by CTO decision H18. The CEO may restore them.
- **A browser client as an installed extension.** The CTO's recommendation, because a host that serves the client's code can
  take a member's keys. Not taken: the CTO reads the CEO's words of 2026-12-29 as a page (point 8). The reason still holds, and members are told (point 4).
- **Serve the page from the edge.** Rejected: the edge would end the browser's TLS (INV-13) and could read stored mail (INV-10).
- **A release that takes effect after a delay unless the earlier holder objects.** It would cover the
  member who lost everything, but it would let an owner key send as a member who is away for the length of
  the delay. Rejected for V1 by CTO decision H42.
- **A signing key for each device.** It would let one device be cut off without the words, but it changes
  the identity design while it is being frozen. Rejected for V1 by CTO decision H43.
- **Let members claim aliases under a catch-all.** A member could then take any address whose mail the
  catch-all's account was receiving. **Or reserve a prefix for member aliases.** That adds a rule to the
  routing format while it is being frozen. Both rejected for V1 by CTO decision H44.

## Consequences

- ADR-004, ADR-005, ADR-010 and ADR-012 are marked deferred. Their text is kept for the later version.
- Several findings close because their feature is gone from V1: R-13 (feedback), R-38 (previews), R-36
  (organisation recovery), the remote-content half of AF-20 and R-33, and the password-mail half of R-14.
- The spec text changes through `scr/008` (the relay and the feature table) and `scr/010` (the plan).
- `CLAUDE.md` states the goal as "one real install sending and receiving real mail". The CEO's decision
  makes that a pilot on a separate domain. Only the CEO decides what that file says (ADR-000, H19).
- Tests: `init`, the edge and a client each refuse to pin a key from the list in `vectors/`; CI fails on a
  key under `vectors/` that is not on the list; the pilot's configuration carries `durability` set to
  `pilot`.

## Revisit trigger

Any feature the CEO restores; the pilot's results; the CEO's answer on the password (SCR-082), and the CTO's ruling on SCR-066 and SCR-082.
