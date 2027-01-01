# SCR-210 — T24e4a verifies one supplied device-list pair

- Status: proposed. Independent protected review and CTO release pending.
- Date: 2027-01-01
- Affected scope: SCR-108 decision 8 and Q10(a), only the validation of a supplied KeyBundle and DeviceList. The remaining SCR-108 proposal stays held.
- Protected boundary: authorization evidence for the outbound path in B5.4. No change to signed formats, labels, algorithms, lookup rules, account access, or invariant wording.
- Sources: [SCR-108 decision 8](108-opening-a-submission.md#8-how-the-device-list-reaches-the-edge-and-how-old-it-may-be), [SCR-049](049-keybundle-format.md), SCR-004 part b K7, [SCR-069 decisions 2–4](069-device-list-bytes.md), and [T24e1 status](../plan/status/T24e1.md).

## Scope and proposed decision

Accept a pure verifier that takes two supplied byte slices and a caller-provided account pin, time and maximum read budgets. This is the validation portion of the approved owner scope for a signed device list. The scoped owner decision permits the member's list to be sent while signed in. It does not authorize this proposal, list transmission, vault reads, account lookup, or storage. This card can precede the later reviewed DeviceList flight, because it accepts supplied bytes and leaves `0x8c` unknown.

1. Reuse `inkfold_keybundle::check(&Reader, ...)` under the caller's existing trusted `Pinned`. It must succeed for the pin's account and install, highest bundle version and current time. Reject a bundle expiring more than the existing `MOST_AHEAD` (90 days) ahead, as the edge worker does. The caller supplies an actual usable time and does not turn unreadable version state into `None`. The caller selects the pin from trusted context before either signed input is read. No list field selects an account, pin or clock.
2. If the bundle passes, use `device_list::read` with the same pin's AIK. Require `SignedList::list().install == pinned.install` and `SignedList::hash() == ValidBundle::keys().device_list_hash`, using the existing hash of the list's signed part without the signature. Use one existing `Budget` per supplied part, with the format limits already enforced by each reader. The maximum supplied raw parts remain 16,384 and 7,846 bytes. Reuse existing decoding, allocation limits and signature verification. Return failures without identifiers or raw fields.
3. Return one private-construction proof holding the two validated values. A caller receives neither value through this new verifier on failure. This proves the supplied pair for this pinned account and this time. It does not validate each device public key for a submission, check continuity against a stored list, confirm durable installation, or authorize a send. The later stored-pair writer still owns `may_follow`, monotonic update, equality and repair rules. An equal bundle version satisfies `check`; the existing storage rule rejects equal-version different bytes. The later `edge-out` checker owns freshness of held state and projection into T24e1's validated caller-supplied device view. Do not add a dependency between `inkfold-keybundle` and `inkfold-signed`.

This choice reuses the current independent readers and centralizes the account/install/hash checks that both the eventual edge writer and read path need. Doing the checks separately at each call site would duplicate the binding and could let a future consumer accidentally use one valid object independently of the other. The pair verifier does not depend on a new frame, an opening service or access to a device list.

## Boundaries after acceptance

Fixture-only caller evidence with disposable test keys. No `0x8c` allocation, `contracts.lock` update, disk format, pin-directory change, network, socket, vault hook, memory-opening, or real mail. Later cards retain the adjacent live-session pair, two signed-in occasions, nothing interposed on the link, checked pair persistence, no logged-out list read, whole-memory locking and startup refusal before opening, and human cryptographer review before real use. Existing unknown-frame and independent-reader tests remain intact.
