# ADR-015: Edge keys at rest: sealed to a TPM

- Status: Proposed. It writes down the CEO's decision of 2026-12-28 on AF-06 and R-14
  (`docs/company/directives/2026-12-28-architecture-decision.md`). The text here has not been accepted.
  Needs the B6.9 cryptographer review. The choice of host falls under gate G5.
- Resolves: findings AF-06 (b) and R-14. Related: ADR-001, ADR-016, ADR-019.
- Date: 2026-12-28. Amended on 2026-12-28 after the second review: SG-05, SG-14, ST-05, ST-11, ST-17,
  RS-09, RS-11, RS-16, FX-12, FX-22, FX-23, FX-41, FX-48, FX-56. Amended after the review of the
  fixes: VB-02. Rewritten on 2026-12-28 from the redesigns (see "History"). "Design A", "design B" and
  "design C" are `A-edge-rebuild.md`, `B-owner-material.md` and `C-restricted-vault.md` in
  `spec/review/second-review/redesign/`.

> **Open in this record (2026-12-28).** The rules for an edge rebuild come from the redesigns now. Do not
> build on these parts before they are settled:
>
> - *Point 6* rests on two answers of the CEO: WA-10 (the owners' list may name every member's key) and
>   WB-09 (a file that an owner signed may change a host).
> - *Point 6, a member whose card cannot be shown to be fresh:* not settled (design A, section 9).
> - *Point 7* rests on H41, which awaits the CEO.
> - *Not in force, or put to the CEO:* VB-12, VB-14, VB-21 and VB-30, as the table at the end says.
>
> Points 1 to 5 stand, except that no process is named yet that sends the notice of point 3 (VB-30).

## Context

The edge holds private keys: TLS, DKIM, the edge seal key, the submission keys and its EVP credentials.
The spec says there are "no keys at rest on the edge" (B2.1, adversary A3) and also has `edge-keyd` read
"the sealed key file" (B3.1) without saying what seals it. On an ordinary VPS the unsealing secret would
sit on the same disk, so a copy of the disk would yield every key.

The CEO decided: one restart-capable deployment in V1; a TPM, or a qualified virtual TPM, tied to the
approved boot state; the edge must restart without the vault; a disk copy alone must not unlock it; no
vault-only boot and no plaintext fallback in V1; operator recovery after hardware replacement is tested.

## Decision

1. **The key file is sealed to a TPM 2.0.** `edge-keyd` unseals it at start, with no network and nobody
   present. The TPM may be physical, or a virtual TPM that qualifies under point 4.
   The key file changes every week, when a submission key is added or dropped (ADR-006). It is replaced
   only by writing a new file, syncing it and renaming it over the old one, so a power cut never leaves a
   file that does not unseal. The old file's blocks stay on the disk until they are overwritten, and the
   TPM may still unseal an old copy. Destroying a key by dropping it from the file therefore holds only
   against a later reader of memory, not against someone who controls the running host and can read its
   raw disk (ADR-006 point 3).
2. **Bound to the approved boot state, through a signed policy.** The sealing policy does not name raw
   measurement values, which change with every kernel update. It accepts any boot measurement that the
   release signing key has signed for the edge image. A signed update keeps the keys usable. Any other
   change to the boot chain does not unseal them. Linux documents one way to do this: bind the seal to
   a signing key over the measurement of the kernel image (PCR 11), together with the Secure Boot state
   (PCR 7), and leave out the firmware measurements (PCRs 0 and 2), which change with firmware updates
   (`spec/facts.md`, D20). `spec/crypto.md` fixes the exact policy.
   The release signing key that signs boot measurements is a long-lived key under gate G5, separate from
   the keyless signature of B10.5. Who holds the live key is the CEO's decision (H39). The build uses
   disposable test keys. A change of this key arrives in an update signed by the old key, which seals the
   key file again under the new one.
3. **No fallback.** There is no key released by the vault, no key in plain form on disk, and no
   passphrase prompt. If unsealing fails, `edge-keyd` does not start, the edge answers nothing on port
   25 (senders retry), and the edge alerts the operator directly (ADR-016, point 5).
4. **What makes a virtual TPM qualify.** All of: it is a TPM 2.0 visible to the guest; measured boot is
   documented; its state survives stop and start; and its state is not contained in a disk snapshot,
   backup or image that someone with only the disk could copy. `inkfoldmail init` refuses a host with no
   TPM, and `doctor` proves seal and unseal across a reboot before the edge goes live. `doctor` cannot
   see from inside the guest whether a snapshot carries the TPM's state. That property is taken from the
   host's own documentation and recorded in a list of supported hosts; a host that does not document it
   is not on the list.
5. **What this does and does not protect.** It protects against a copied, seized or discarded disk. It
   does not protect against the hosting provider, which runs a virtual TPM and can read the memory of a
   running guest. The threat model says so in those words.
   Every signed release stays accepted. There is no release counter, so an older signed image still
   unseals the keys. That is within this record's stated adversary, a disk alone: a disk without its TPM
   unseals nothing, whichever image is started. Someone who holds the whole machine with its TPM is
   outside it, and could start an old signed release that has a known hole.
6. **Hardware replacement loses the keys, by design.** A new machine has a new TPM. Recovery is an edge
   rebuild: new keys, a new seal epoch in an owner-signed configuration (ADR-014), a new DKIM selector in
   DNS, and a store filled from the list that the owners sign. No backup of the edge's private keys exists
   anywhere in V1. Design B says how the host is set up and how files reach it (sections 3.1 and 3.4).
   Design A says what the list holds and what the edge then does (sections 2 and 3, with its table of
   events, which is part of this record).
   - *When it applies.* In four cases:
     - the edge's volume or its TPM is lost. A pin store that outlived its TPM is discarded;
     - an owner decides that the edge was compromised;
     - the edge's volume was put back to an older state. The edge cannot notice this itself. The proof is
       two receipts of the same edge and epoch, in which the later one shows the older state. The alert to
       the owners carries both, and the owner's tool verifies both before it advises a rebuild. The
       vault's word alone is not enough;
     - a live line of the last list turned out to be wrong, or a member who was left out must come in.

     Re-provisioning the image with the volume kept is not a rebuild.
   - *Three states of a host.* It is *blank* with no configuration: nothing starts, and there is no
     listener. It is *keyed* once it is provisioned: it has made its own keys and shows their
     fingerprints, still with no listener and no link. It is *serving* when it holds a configuration that
     lists exactly these keys, and the owners' list for this epoch. The state follows from the pin store.
     A key file alone counts for nothing.
   - *Always new keys.* Provisioning an edge always makes new keys and needs a new seal epoch. A key file
     found on a blank host is destroyed. So a host that lost its pin store and kept its key file is
     *blank*, and a list or a configuration from an earlier epoch does not fit it. An edge that is not
     blank refuses to be provisioned. The only way to start again is that an operator with root wipes the
     pin store and the key file.
   - *The roster.* Root on the blank host places the roster chain and marks the link that is in force. The
     host checks every signature in the chain and takes the mark on root's word. It does not wait 72
     hours: a blank host has no memory to check the mark with, and root there could read all mail that
     reaches it in any case. Every party with a memory, the vault and the apps, still counts its own 72
     hours. A vault that is still counting refuses the new configuration. The edge receives meanwhile,
     and nobody can send. If the old owner key may be in other hands, the owner waits until every running
     host reports the new roster in force (design B, section 3.4).
   - *What the owner confirms.* The fingerprints of the edge's seal key, its EVP certificate key and its
     WireGuard key, checked with the host itself (ADR-014 point 5). The owner signs a configuration that
     lists all three, and the vault pins the edge from there only. After a hardware replacement the SSH
     host key is confirmed again from the console before it is used. After each file the owner's tool
     reads back what the host holds and compares it with what was signed.
   - *The list and the store.* The operator places one signed list for each epoch. It fixes every
     account, address and domain that comes back. The vault, or the file, may only supply bodies that the
     list fixes, and the KeyBundles and device lists that the accounts' own keys signed. The edge replays
     no old grant. A second list is refused.
   - *Mail meanwhile.* Before the list is accepted senders' servers defer. From that moment the edge
     receives for every live account, with or without a vault (ADR-016 point 2). Mail for a *held*
     account, one whose chain has not matched its line, stays deferred.
   - *A member whose card cannot be shown to be fresh.* Not settled; see design A, section 9. This point
     is not rewritten.
   - *The old seal epoch* ends as *retired* when the hardware was lost, or as *compromised*. The
     configuration says which. If it ended as compromised, the owner confirms, for each address, every
     fact in the list that only the lost edge had made (design A, section 9, open point 1).

   Awaits the CEO (WA-10): may the owners' list name the key of every member? On a "yes" this point holds
   as written, and the residual is stated: whoever holds the threshold of owner keys and can place a file
   on the edge can put a key of their own in a member's place. On a "no" an edge that loses its volume
   cannot be rebuilt for existing accounts. Every member starts again with a new account, and the old
   addresses are receive-only for good.

   Awaits the CEO (WB-09): may a file that an owner signed, placed on a host by its operator, change that
   host's state? On a "yes" the files above work as written. On a "no" the owner device must become an
   identity that the hosts accept, which must still be designed for the edge as well as the vault. With
   neither, a new edge cannot be told anything while its vault is missing.
7. **Mail already accepted survives the loss of the TPM.** A spooled record can be delivered to the vault
   without any key from the lost TPM (ADR-019 point 9). If the volume is lost, the spool is lost with it,
   which is accepted for the pilot only (ADR-019 point 9). When an operator starts again on purpose and
   the link is up, the vault first takes the spool until it is empty. If the link is down, the spool files
   are kept and this point applies as after the loss of a TPM. Two things are lost with the TPM:
   - *The protected return path of records still in the spool.* If such a record later fails for good, no
     failure notice can be sent. Awaits the CEO (H41): on a "yes" this is an exception, for the pilot, to
     the CEO's rule to preserve protected return-path data for failure notices. Before primary mail, the
     design of the second store (ADR-019 point 9) must then also keep the return path. On a "no" the
     return path has to survive the loss of the TPM in the pilot too. The way known is to seal it to a
     vault key, which changes the sealing format (Alternatives).
   - *`edge-out`'s record of submission ids and of each recipient's outcome* (ADR-018 point 6). It is
     encrypted under a key in the key file, so the edge can no longer read the ids and reports nothing
     about them. The vault splits them:
     - *Relayed, with no final outcome on the vault.* The vault marks it "outcome unknown" and does
       not send it again. The client shows that the message may or may not have gone out, and the
       sender chooses whether to send again. A `Submit` that got no answer counts as relayed.
     - *Never put in a `Submit`.* It is sealed to a submission key the edge no longer holds, so it
       fails with `key-expired`, and the client seals it again to the new key (ADR-006 point 4).
       That is safe, because no edge ever had it.

     The vault makes the same split whenever a seal epoch ends, as retired or as compromised, and in
     ordinary running when a submission key has been destroyed (ADR-006 point 4). It also marks
     relayed submissions "outcome unknown" when the edge reports that it has lost its outbound
     record while the seal epoch goes on.

     The split needs a vault that knows what it relayed. A vault that was itself restored does not. If
     both hosts were lost, every submission in the restored queue with no final outcome is "outcome
     unknown" (design C, section 3.6).

## Alternatives

- **The vault releases the unsealing key when the edge starts.** This was the architect's recommendation
  in step 0. Excluded by the CEO: an edge that reboots while the vault is away would stop receiving,
  which breaks the 14-day promise.
- **Keys on disk, and a corrected threat model.** Excluded by the CEO.
- **A backup of the key file sealed to the owner's recovery sheet.** Would avoid the DNS change after a
  hardware swap. It would also make that sheet unlock the edge's keys, which widens what one piece of
  paper can do. Left out of V1.
- **An attested confidential VM** (SEV-SNP). The spec places this later (B8).
- **Seal the return path to a vault key.** It would survive the loss of the TPM. Rejected for now, because
  it changes the sealing format while that format is being frozen (H41, which awaits the CEO: point 7).
- **A release counter in the TPM,** so that an older signed image does not unseal. Not added: the stated
  adversary is a disk alone, and a disk alone cannot use an older image (point 5).

## Consequences

- **Fewer hosts qualify, and none is free.** The edge needs port 25, reverse DNS and a qualifying TPM
  together. The check of 2026-12-28 (fact D20, from documentation only) found no host that offers all
  three without a request or an open question, and no free offer. The nearest: AWS EC2 (the virtual TPM
  is fully documented; port 25 needs an approval that can be refused; about 41 USD a month at 4 GB),
  Exoscale (measured boot and snapshots are undocumented; about 12 to 42 EUR a month) and OVHcloud
  dedicated servers (port 25 open by default; the TPM is reported in a forum post only; from about 65 EUR
  a month). Exoscale does not qualify under point 4 until it documents measured boot and what a snapshot
  carries. Two cheap and common choices, Hetzner Cloud and netcup, have no virtual TPM at all. The host
  is the CEO's decision under the money rules, and no qualifying host fits the current cap of 0 dollars.
  Until there is one, a lost edge is not a rare case (design C, section 9, "For the CEO").
- **Vendor advice is not followed on one point, on purpose.** Hosts and Linux guides advise keeping a
  recovery key outside the machine. Point 6 keeps none: recovery is an edge rebuild. The reason is
  point 3, no fallback.
- **A rebuild costs every member an act.** Each member hands the owner a card from the app, and the two
  compare a code. An account with no card is held until the next rebuild. Design A, section 8, has the
  whole cost, and section 4 has the table of attackers.
- **Reaching the TPM needs software this project does not have yet.** Either a crate or the operating
  system's own tools. That is a dependency decision for gate G3 and is not made here.
- **Updates need signed measurements.** Every edge image release carries its signed boot measurements,
  and the release process gains that step.
- **A runbook and a test for hardware replacement.** The test replaces the TPM under a running install
  and shows that mail flows again and that every accepted message is accounted for. "Accounted for" means
  delivered, still spooled, bounced, or removed with an audit entry and no notice. The count is made
  against the list of what the edge handed over and the edge audit chain (ADR-019 point 7).
- More tests: a power cut at each step of replacing the key file leaves a file that unseals; a pin store
  that outlived its TPM is discarded; a key file found on a blank host is destroyed, and a bundle from an
  earlier epoch is refused after it; a host that is keyed or serving refuses to be provisioned; a keyed
  edge has no listener and accepts no link; a roster chain cut short on a blank host shows when the tool
  reads the host back; an edge provisioned with a roster that the vault still counts receives, and the
  vault refuses its configuration until its own 72 hours are over; the vault refuses an edge whose EVP or
  WireGuard key is not in the owner-signed configuration; an alert that an edge went backwards carries two
  receipts, and the tool advises no rebuild if either does not verify or they do not show it; after a TPM
  loss, and after the edge reports a lost outbound record, the vault marks each submission it had relayed
  without a final outcome as "outcome unknown", none of those is sent again unasked, and one it had never
  put in a `Submit` fails with `key-expired` after a TPM loss and is sealed again; a relayed submission
  that gets `key-expired` from a new edge is "outcome unknown". The tests at the end of section 6 of
  designs A and B are part of this record where they concern the edge.
- The spec text changes through `scr/002` (threat model and architecture) and `scr/007` (cryptography).
- Demonstration 1 of the CEO's five (reboot on day three of a vault outage) depends on this record.

## Revisit trigger

A host that documents all of point 4 and offers port 25 without a request; a host that offers
attestation with port 25; the first seal and unseal proved on a real machine; a first real hardware
replacement.

## Open

1. *What happens when a card is not fresh and the vault cannot take a reset* (point 6): design A, section
   9, "Not settled: a reset with no vault in reach (step 4)".
2. *Facts that only the lost edge made* (`send_holder`, `assigned_by`, stops, and whether a domain ever had
   a catch-all) are signed by no member or owner key. A compromise that nobody noticed can leave a false
   one in the list (design A, section 9, open point 1). VA-17: put to the CEO (`resolutions.md`, list C).
3. *The label of the report that a host signs* for the read-back in point 6 (design B, section 9, open
   point 1). For the cryptographer and the contracts.
4. *A second edge* and its own bundle are not designed (design A, section 9, open point 3).

## Numbers left to set

Point 6 uses these. The designs hold them, without a value: the largest hand-over file and the number of
links in it (design B, section 7), and the largest bundle and card (design A, section 7).

## Spec changes owed (SCR)

| Section | The spec says | Proposed |
|---|---|---|
| B2.1, A3 | "no keys or mail at rest on the edge; optional SEV-SNP" | "keys at rest only in a file sealed to a TPM 2.0 under a signed boot policy; mail at rest only as ciphertext; optional SEV-SNP later". The residual becomes "live memory of a running guest, which the host can read" |
| B2.3 | "`edge-keyd` RAM; a sealed file" | "`edge-keyd` RAM; a file sealed to the edge's TPM" |
| B3.1 | "read the sealed key file" | "read and replace the key file sealed to the TPM; use the TPM" |
| B5.2 step 7 | "Its fingerprint is pinned through the signed device list." | "Its fingerprint is listed in the owner-signed configuration, and is pinned from there only." |
| B5.12 | "How AIK pins survive re-provisioning is open (E-1)." | "Re-provisioning keeps the volume with the pins and the key file. If the volume or the TPM is lost, the edge is rebuilt with new keys from a list that the owners sign." |
| B10.5 | "edge compromise (revoke the seal key, rotate the submission key, re-image)" | "edge compromise or loss (block the link, wipe the host, provision it with new keys and a new seal epoch, place the owners' list)" |
| B1.2, INV-4 | "Every state-changing call is bound to a registered, non-revoked device key" | Only on a "yes" to WB-09: the added sentence that design B proposes in section 9, "A command run on the host changes state only on an owner signature, or on a blank host.", with the further cases that the question names. Its wording is open (ZB-01) |
| B1.2, INV-11 | "No member or admin can read, enumerate or modify another account's mail, keys, devices or metadata" | Only on a "yes" to WA-10: a written exception for the list that the owners sign at an edge rebuild, or when an install is founded again, and for nothing else |

## Findings against this record

| Finding | State |
|---|---|
| VA-01 | Answered in design A, sections 3 (events 1 and 2) and 5. What remains awaits the CEO (WA-10) |
| VA-04 | Answered here in point 6, "The roster"; design B, section 5 |
| VA-05 | Answered in design B, section 5: the configuration that lists the keys is placed on the edge itself |
| VA-16 | Answered here in point 6, "When it applies". A needless rebuild still costs an outage (design A, section 5) |
| VA-17 | Answered in design B, section 5, for rosters: no receipt is needed. For facts that only the edge made: put to the CEO (`resolutions.md`, list C) ("Open", item 2) |
| VB-02 | Answered here in point 7 (ruling X-31) |
| VB-08 | Answered in design A and design B, section 5: each host is set up without asking the other |
| VB-12 | Working reading (X-60); needs the CEO's yes through SCR-004; not in force. The test of hardware replacement counts against a list and an audit chain whose home is not stated. If they are with the pin store they go with the TPM |
| VB-14 | The table of states: ADR-018 point 6 (ruling X-42, marking). "Outcome unknown" (point 7) has no place in B5.5's list of states: put to the CEO (`resolutions.md`, list E) |
| VB-21 | First part: working reading X-65 (ADR-006), not in force. Second part: put to the CEO (`resolutions.md`, list C). The edge has two stores, and points 6 and 7 speak of "the volume" |
| VB-29 | Answered in ADR-019 point 7: the list has the hour only (ruling X-45). A copy of the disk also shows who received mail and in which hour. SCR-002 names it |
| VB-30 | Put to the CEO (`resolutions.md`, list E). No process is named that sends the notice of point 3 when unsealing fails |
| VB-37, fourth item | Superseded: no moment written by a lost edge is used (point 6, "The roster") |
| WA-04 | Answered here in point 6, "When it applies" and "Always new keys", and point 7 for the spool; design A, section 3, event 8 |
| WA-10 | Awaits the CEO. Point 6 |
| WB-03, XB-03 | Answered here in point 6, "Always new keys" |
| WB-06 | Answered here in point 6, "The roster"; design B, section 3.4 |
| WB-09, YB-01 | Awaits the CEO. Point 6 |
| WB-10 | Answered here in point 6, "What the owner confirms"; design B, section 3.1 |
| ZB-01 | Open. The wording of the sentence for INV-4 |
| XA-05, XA-06, YC-01, ZA-01, ZA-02, ZA-03, ZC-01 | A stale card. XA-05 is not settled, like step 4 of design A, section 2, that would answer it (ruling X-40). The others are open or not settled (design A, section 9). Point 6 is not rewritten for them |
| X-8 (points 2 and 8), X-9 (point 2), X-16 (points 1, 2 and 5), X-20 (point 5), X-23, X-29 (points 1 and 15) | Replaced by designs A and B for a rebuild, a delayed roster and first setup |
| X-13 (points 2, 3 and 6) | Applied in points 2, 5 and 7 |
| X-16 (point 3) | Applied in point 6. Design B keeps it |
| X-16 (point 4) | Replaced in part: the two receipts are the proof (point 6) |
| X-16 (point 6) | Awaits the CEO (H41). Point 7 |
| X-26 (point 1), X-29 (points 6 and 13), X-31 | Applied in point 7. For a restored vault, design C, section 3.6, replaces them |

## History

*2026-12-28, from the redesigns.* Where the record and a design differed, the design won. Removed from
point 6:

- the wait of 72 hours at the rebuilt edge for a delayed roster, and the exception for one that a receipt
  showed as in force. Root tells a blank host which roster is in force;
- the rebuild from replayed grants and chains, with confirmations. The store comes from one owner-signed
  list;
- the rule that the edge is treated as re-keyed on the vault's word that its audit head went backwards;
- from the designs' own drafts, cut from V1: a second list in one epoch (*supplements*), the *`finished`*
  mark, the *words-only path* and `recovery_hash`, `allowlist_hash`, *configurations behind a waiting
  roster link*, and the *routing snapshot by file*. This record names none of them as a mechanism.
