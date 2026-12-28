# Private mail | CEO architecture decision

**28 December 2026 · Step 0 decision for the architect, CTO and product lead**

**Proceed with design and a two-account prototype. Keep the edge and vault split. Target June 28, 2027 for a controlled pilot. Hold production approval.**

The product must receive mail while the home vault is offline, keep accepted mail safe, and give each member control over their own mailbox. If the schedule comes under pressure, cut optional features first. Move the pilot date if the safety tests still fail.

## Seven decisions

| Finding | Decision |
|---|---|
| AF-01 / R-08 | **Keep 14 days of inbound reception.** Install and acknowledge a signed, receive-only routing snapshot daily with a 16-day lifetime. Qualify the guarantee against the shortest remaining lifetime of all required grants, keys and credentials, plus measured traffic and storage limits. |
| AF-06 / R-14 | **Support one restart-capable deployment in V1.** Use a TPM or qualified virtual TPM tied to the approved boot state. The edge must restart without the vault. A disk copy alone must be unable to unlock it. Exclude vault-only boot and plaintext key fallback from V1. Test operator recovery after hardware replacement. |
| AF-07 | **Make June 28 a pilot milestone.** Build the command-line client in M2. Use a separate domain, two controlled accounts and non-sensitive messages. Keep primary family mail on its current service. |
| AF-26 | **Adopt a clean-room review process.** The architect and CTO may review authorized reports, skip source excerpts and record provenance. Implementers receive source-free requirements and test cases. Record prior incidental exposure. |
| R-04 / R-05 | **Keep the owner signing key under the owner’s control.** Generate it on a dedicated owner-controlled device. Verify the edge fingerprint through an independently authenticated channel. Establish a separate, offline owner recovery procedure. Owner succession must confer no access to member mailbox keys. |
| R-06 | **Separate login from decryption.** A password alone cannot unlock historical mail or enroll a trusted device. Require an existing trusted device or the member’s independently held recovery secret. Verify recovery during onboarding. Explain that losing both can mean permanent loss of access. |
| R-36 | **Exclude organization recovery from V1.** Create no administrator-held copies of member recovery keys. An administrator may suspend an account. That role confers no authority to read its mail, enroll devices for it or send as its owner. |

## Engineering rules

**Identity.** Require explicit permission to send from each address, including aliases. The edge verifies the current device, account, envelope sender, visible author, recipients including blind copies, message content and submission identity before applying the domain signature. Catch-all routing grants reception only. Enforce outbound quotas at the edge and preserve submission deduplication and per-recipient progress across restarts.

**During an outage.** Accept only previously authorized destinations. Suspend new user submissions, device enrollment and route changes when current authority cannot be established. Apply known revocations immediately. If a revocation cannot reach the edge, it may continue accepting mail for the old route until its receiving authority expires. Defer mail for expired or uncertain routes and alert the operator independently of the vault. Reconcile before reassigning any address. Never redirect queued mail to a new owner.

**Delivery.** Stream into private encrypted staging. Bound memory, storage, work per message and per-account consumption. Publish one durable commit covering all accepted recipients before returning final SMTP success. Delivery workers may consume only committed work. Retain accepted messages through recovery and backlog clearance. Day 14 never triggers automatic deletion. Preserve protected return-path data for required failure notifications and suppress notifications to a null return path.

**Durability.** Accept the risk of one encrypted spool volume only for the non-sensitive pilot. For primary mail, require storage that survives loss of the edge volume, even with the vault offline. Persist the encrypted payload and recoverable delivery state in independent storage before acknowledgment. If redundancy is unavailable, temporarily defer new mail. Accept the extra storage cost and write latency.

**Scope.** Defer external password-protected mail, push previews, remote image fetching and content-based feedback to the edge. Keep message parsing and spam classification outside the key service. Document that the running edge processes ordinary SMTP plaintext and that the vault retains some metadata. Do not advertise universal end-to-end encryption.

## Release decisions and evidence

| Milestone | Responsible lead | Evidence required |
|---|---|---|
| Design starts now | Architect | Submit formal specification change requests for protected rules. Map all critical and high findings to an owner, requirement, test and disposition. Use disposable test keys. |
| Protocol freeze | CTO | Obtain an independent second review of all 14 revised or new decision records together. Resolve contradictions across routing, recovery, signing, storage and restore. Obtain required approvals for changes and signing keys. |
| Pilot | Engineering and product | Demonstrate the five scenarios below on the selected hardware. Resolve release blockers. Confirm that the governing specification permits the isolated pilot before the external audit. Otherwise keep it in the lab. |
| Primary mail | CTO and owner | Complete the external audit and cryptographic review, remediate and retest blockers, then prove recovery after loss of the edge volume. Make an explicit production decision. |

### Five required demonstrations

1. Disconnect the vault just before daily refresh. Reboot the edge on day three. Receive through hour 336 at published load. Reconnect, drain while new traffic continues, and account for every accepted message.
2. Interrupt a two-recipient write at every commit boundary. A definitive rejection must leave no delivery work. An acknowledged message must recover both recipients. A lost vault acknowledgment must create no duplicate mailbox entry.
3. Use two accounts and a catch-all. Verify that receive-only aliases, revoked devices and administrator privileges cannot authorize a submission as another member.
4. Restore an old backup after revoking a device and retiring an address. Detect the older state using an independent trusted record. If freshness cannot be established, restrict sensitive actions and defer uncertain routes until trust is restored.
5. Fill one mailbox while slow, large messages arrive. Confirm the other account still receives mail within measured limits. Restart during partial outbound delivery and verify that recorded successes survive.

**Authority and scope.** This directive selects the product direction. It does not amend the repository, accept unseen ADR text, authorize live signing keys under G5 or certify the system. The B0.9 change process remains in force.

**Protocol references.** [SMTP responsibility after DATA](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.2.5) · [Delivery failure notifications](https://www.rfc-editor.org/rfc/rfc5321.html#section-6.1) · [Submission permissions](https://www.rfc-editor.org/rfc/rfc6409.html#section-6.1) · [OPAQUE security considerations](https://www.rfc-editor.org/rfc/rfc9807.html#section-10)
