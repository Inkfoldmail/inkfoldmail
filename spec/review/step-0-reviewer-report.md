# Step 0: the independent reviewer's report

This is the report of the one fresh reviewer that spec B11.3 step 0 asks for, exactly as it was handed
back on 2026-12-28. One local file path in its first line was shortened; nothing else was edited.

- **Who:** a Fable 5.2 subagent with a fresh context. It could read the repository and nothing else: no
  network, no write access. It was not shown the architect's own findings.
- **What it read:** `spec/SPEC.md`, `adr/README.md`, ADR-001 to ADR-013 as first drafted, and
  `spec/facts.md`.
- **What happened next:** `step-0-findings.md`, Part 2, says what was done with each finding. The records
  it criticises have since been amended, and ADR-014 was added, so the record text it quotes is the
  first draft.
- **Numbering:** it cites the architect's findings as S-nn. They are now AF-nn.

---

# Adversarial review: inkfoldmail SPEC v1.1 and ADR-001 to ADR-013

Coverage: I read all of `spec/SPEC.md`, `adr/README.md`, `adr/001` to `adr/013` and `spec/facts.md` in the review worktree. Nothing was left unread. Nothing was changed and the network was not used. The advisor tool timed out twice, so this report has had no second read. (This is a resend of the report first handed back earlier; the content is the same.)

### R-01: Outbound mail has no authenticated sender
- Severity: critical
- Kind: cross-account
- Where: B5.4 (Submission), B5.3 `Submit` frame, B5.5 `submission` table, ADR-011 point 3
- Problem: The client seals `{mail_from, rcpt[], mime}` with HPKE base mode to a published key, and `Submit {submission_id, sealed_to_edge}` names no account. The vault cannot read `mail_from` and the edge does not know who submitted, so any member can send DKIM-signed mail as any other member or any address in a hosted domain. A compromised vault needs no member at all: it seals its own blob to the public key and sends `Submit`. ADR-011 point 3 then marks such mail "local submission by account X" on the vault's word, so a forged internal message arrives under a valid edge seal.
- Fix: The client signs every submission with a key the edge already pins (the AIK or an AIK-certified device key). `edge-out` verifies it, and checks that `mail_from` routes to that account, before it DKIM-signs or marks anything local.
- Confidence: high

### R-02: ADR-013 is bypassed by remove-then-claim
- Severity: high
- Kind: cross-account
- Where: ADR-013 points 1, 2, 5, 6; ADR-001 point 7
- Problem: Removing a route needs no signature, and an address "assigned to nobody" can be claimed with only the receiving account's AIK. Someone with vault root who also holds any enrolled account (a malicious admin always does) removes the victim's route, relays a claim signed by their own AIK, reads the password-reset mail and restores the old grant: the five-minute attack this record exists to stop. An unsigned removal carries no serial, so the edge keeps nothing that says the address ever had an owner. After an edge re-key the route table starts empty, so every address is in that state at once.
- Fix: Make removal a signed tombstone that keeps the address bound to its last account, kept permanently. Moving a previously assigned address to a different account always needs the owner key.
- Confidence: high

### R-03: Alias claims can capture `+tag`, catch-all and role addresses
- Severity: high
- Kind: cross-account
- Where: B5.1 (Recipients), FR-1, FR-8, B5.10 (`Address/set`, member "own aliases"), ADR-013 point 2
- Problem: Lookup is an exact keyed hash of the normalised address; nothing defines how `+tag` and catch-all addresses resolve, or which local parts a member may take. `bob+bank@` has no table entry of its own, so it counts as unassigned: another member can claim it as an alias and receive Bob's mail, and likewise any address a catch-all covers. A member can also claim `postmaster@`, `admin@` or `hostmaster@` and pass an email-validated certificate request for the organisation's domain. Under ADR-013 the edge accepts each of these on the claimant's own signature, so the vault's policy (itself unspecified) is the only check.
- Fix: Define the resolution order (strip tag, exact, catch-all) in the one address parser. Have the edge refuse member-signed claims for tag variants of another account's address, catch-all-covered addresses and a reserved role list unless owner-signed.
- Confidence: medium

### R-04: The owner key becomes the root of trust with no defined origin, custody or rotation
- Severity: high
- Kind: crypto
- Where: ADR-001 points 1, 7, 8; ADR-013; B5.9; B5.12 (`init`); B5.10 (ORK)
- Problem: ADR-001 and ADR-013 make the config-signing key the root for pins, routes, seal keys and pin resets, but B5.12 has `init` generate "keys and signed configuration", so the key is born on whatever host runs `init`, normally the vault host it is meant to be independent of. B5.9 calls it hardware-backed yet gives it a printed recovery sheet, and "the owners'" key is pinned as one fingerprint (`ck=`), so several owners must share one exportable secret. No record says how it is rotated after loss or theft, how the edge and every client learn the replacement, or how new owner-signed configuration reaches the edge (EVP has no frame for it). One stolen owner key re-pins every account, reroutes every address and can switch on an ORK.
- Fix: Specify the ceremony (generated on an owner device, never on a server), a signed roster of per-owner keys, and a rotation and revocation statement that the edge and clients verify.
- Confidence: high

### R-05: The owner learns each edge seal key through the vault
- Severity: high
- Kind: crypto
- Where: ADR-001 point 1 and gap 5; B6.11; B5.12; INV-2
- Problem: ADR-001 has clients take seal keys only from owner-signed configuration, but does not say how the owner's device learns the true public key before signing it. If `edge-keyd` generates the key, the only path back is EVP through the vault, which can hand over its own key at setup or at any rotation, and rotation happens exactly when something is suspected. Once the owner signs it, the vault can forge pin receipts, Authentication-Results, preview signatures and submission keys, and the last of these exposes all outbound mail. If `init` generates it off the edge instead, the private key exists outside `edge-keyd` and travels in cloud-init, against INV-2.
- Fix: Specify an owner-to-edge channel that does not cross the vault (the owner's tool reads the fingerprint over SSH with a pinned host key, or a manual compare). The signing step refuses a key not confirmed that way.
- Confidence: high

### R-06: Password guessing by host root contradicts INV-12 and A9
- Severity: high
- Kind: contradiction
- Where: INV-12; B2.1 A9; B2.3 (wrapped ARKs); B5.7 (OPAQUE, `ServerSetup`); B6.1; ADR-012
- Problem: The OPAQUE export key alone unwraps the ARK, and a running vault must hold `ServerSetup` to serve logins. Root on the vault host can therefore test password guesses offline, one Argon2id (64 MiB, t=3) per guess with no rate limit, and unwrap the ARK, and so the past mail, of every member whose password can be guessed. B5.7 accepts this only for "a disk thief who also obtains that key", while INV-12, A9 ("never past mail") and B2.3 ("useless without a factor") state the opposite without qualification. ADR-012's "holds even against root on the host" repeats it for the single-VPS shape, where the provider is that root.
- Fix: State the residual in B2 and INV-12. Either mix a device-held secret into the password wrap, or enforce a minimum password strength with a much costlier KDF for the wrap key.
- Confidence: high

### R-07: The edge memory budget cannot hold
- Severity: high
- Kind: unbounded input
- Where: B1.3 (edge RSS), B5.1 (limits), B5.2 step 1, INV-1, ADR-010 point 5 and Consequences
- Problem: `M = Authentication-Results ‖ message` puts a header that depends on DKIM and DMARC results in front of the plaintext, so the whole message must be in RAM before sealing can begin; INV-1 and "swap off" leave nowhere else. The budget allows 1.5 MB per session, but each of up to 300 sessions may hold a 50 MiB message for the 10-minute DATA timeout: about 15 GiB against 546 MB. Work per message is also unbounded: no cap on DKIM or ARC signatures verified or on DNS queries, and one message to 100 recipients costs 100 body encryptions, about 1,800 KEM encapsulations and 1,700 signatures. ADR-010 budgets this as "a few hundred signatures per second", which assumes one recipient per message.
- Fix: Move authentication results out of the plaintext prefix (envelope only, or a trailer) so sealing streams. Add a global in-flight byte budget and per-message caps on signatures, DNS queries and recipient seals.
- Confidence: high

### R-08: FR-3's 14 days cannot be reached
- Severity: high
- Kind: contradiction
- Where: FR-3, B3.3, B5.1 (Directory `expires_at ≤ 7 days`), B3.2, ADR-008 Consequences
- Problem: The edge must spool for at least 14 days while the vault is down, but only the vault issues a Directory, a Directory may expire at most 7 days ahead, and without a valid one the edge answers `451` and will not listen after a restart. So acceptance stops between 0 and 7 days into an outage, and the spool is sized for a period the design cannot reach. ADR-008 notes this and leaves it undecided.
- Fix: Decide it now. Since ADR-013 moves routing authority to grants, let Directory expiry stop gating acceptance, or set its lifetime above the spool age and state the freeze window that follows.
- Confidence: high

### R-09: ADR-009 gives no path for a second device or for recovery
- Severity: high
- Kind: gap
- Where: ADR-009 points 2 and 7; B5.11; B5.7; B0.6 (Recoverability); ADR-001 points 3 and 8
- Problem: The verifier accepts a device certificate or a new-account invite identity and nothing else. A member adding a second device, or one who has lost every device and holds the recovery words, has neither, so in public mode they cannot reach the vault to fetch the wrapped ARK and the "four ways to unwrap the ARK" of B0.6 are unreachable. Point 7 says such a device "enrols again with a new invite", but an invite is an owner-signed authorisation to create an account and make a first pin, and re-pinning an existing account needs an owner signature under ADR-001 point 8.
- Fix: Define a device-link identity for existing accounts (issued by an existing device, or by an admin for recovery) that reaches only login and key-fetch endpoints and never changes the pin.
- Confidence: high

### R-10: An edge re-key hard-bounces every address
- Severity: high
- Kind: gap
- Where: ADR-013 points 5 and 6; ADR-001 point 7; B6.11
- Problem: Grants commit to a hash under a key that changes when the edge is re-keyed, after which "every grant is then signed again", and a route without a valid grant gets a permanent `550 5.1.1`. A re-key (suspected compromise, or just a lost volume under ADR-001 point 7) therefore hard-bounces mail for every address until the owner re-signs each account and every member's device comes online to re-sign its aliases, up to 5,000 of them. Permanent failures make senders and mailing lists drop the address.
- Fix: Commit grants to something that survives an edge re-key, such as a salted hash under a key held by owner devices. Answer `451` for a route whose grant is merely stale.
- Confidence: medium

### R-11: Outbound limits sit where they cannot be enforced
- Severity: high
- Kind: contradiction
- Where: B5.4 (limits, auto-hold), B5.5 (`outbound_counter`, `submission.rcpt_count`), T42, B2.1 A10
- Problem: The limits count recipients, new recipients, bounces and consumer-provider domains, all of which are inside the blob sealed to the edge. The counters are in the vault, which sees none of that and must take `rcpt_count` from the member's client; the edge sees recipients but not the account. A member can declare one recipient and send to a hundred, and the auto-hold signals cannot be computed where the spec puts them. A compromised vault can send without limit under the organisation's DKIM key, which B2 lists as an asset.
- Fix: Enforce every outbound limit in `edge-out`, keyed by the authenticated account from R-01, with the install-wide cap held on the edge.
- Confidence: high

### R-12: Accepted mail that can never be committed
- Severity: high
- Kind: unbounded input
- Where: B5.3 (spool limits), B3.3, B5.5 (quota `CHECK`, commit), B5.1 (5% rule), ADR-008
- Problem: The edge answers `250` before the vault checks quota, and the Directory carries no quota state, so mail for a full, suspended or deleted account is Nacked indefinitely. The spec does not say what happens to such a file at 14 days, and the edge cannot bounce it, because the sender's address exists only inside the envelope sealed to the member. There is no per-account share of the spool, and padding stores up to four times the bytes sent, so one sender can fill a victim's quota cheaply and then the shared spool, after which every account gets `452`.
- Fix: Give the edge a per-account "accepting or full" flag and a per-account spool share, both checked at `RCPT`. Define the end state of an undeliverable file (a sealed return path in the spool header for a DSN, or a stated loss).
- Confidence: high

### R-13: ADR-004 feedback is unauthenticated and sends content to the edge
- Severity: high
- Kind: cross-account
- Where: ADR-004 points 3 and 4; B5.3 `Feedback` frame; INV-10
- Problem: A feedback blob is sealed with HPKE base mode and the `Feedback` frame carries no account, so the table that gets updated is whatever the blob or the vault says. Any member, or the vault, can train another account's table (mark a victim's real correspondents as junk, or whitelist a phishing run), and the vault can replay one blob up to the daily cap. The record also sends raw tokens of reported messages to the edge, so content of stored mail returns to the rented host, where the spec sent only keyed hashes. The record is not marked for the B6.9 review although it adds a decryption operation to `edge-keyd`.
- Fix: Sign feedback with the account's AIK-certified key, with the account and a counter in the signed body, verified by the edge against its pin. Say in B2.3 that reported content is readable on the edge.
- Confidence: high

### R-14: Keys and mail are at rest on the edge
- Severity: high
- Kind: contradiction
- Where: B2.1 A3; B2.3; B3.1 (`edge-keyd`); ADR-001 point 6; ADR-004 points 2 and 5; ADR-006 Consequences; B8 (password-protected mail)
- Problem: A3's mitigation is "no keys or mail at rest on the edge", but TLS, DKIM, seal and submission private keys sit in a "sealed file" there and nothing says what seals it. On an ordinary VPS with no TPM the unsealing secret is on the same disk or in cloud-init, so a seizure or provider snapshot yields every key. The records add `model_key`, 21 days of submission keys and the pin store to that volume. FR-9 also appears to have `edge-public` serve password-encrypted messages for up to 30 days, open to offline guessing, behind a "static" page that cannot enforce the promised view limit.
- Fix: Name the sealing root (released by the vault at boot, or a TPM or SEV where present) and state what a disk seizure yields when there is none. Move password-mail ciphertext off the edge or correct A3.
- Confidence: high

### R-15: ADR-003 point 4 blocks admin and automatic revocation
- Severity: medium
- Kind: contradiction
- Where: ADR-003 point 4; B5.10 (`Device/revoke` for others, offboarding step 1); B5.7 (refresh-token reuse)
- Problem: The vault may change `device_index` only against a device list signed by the account's AIK. An admin revoking another member's device, offboarding ("revoke all devices"), and automatic revocation on refresh-token reuse all happen without that member's AIK, so they are either impossible or leave the signed list and the index in disagreement. A member whose only device is stolen cannot revoke it either until they recover the ARK.
- Fix: Separate the two facts: the vault may always deny access without a signature (as with route removal), while only an AIK-signed list may add a device or change keys.
- Confidence: high

### R-16: A lost device keeps the AIK, and rotation cannot recover from that
- Severity: medium
- Kind: crypto
- Where: B2.1 A5; B5.1 (KeyBundle rules); B6.10; ADR-001 point 5; ADR-002 points 1 and 6; ADR-003
- Problem: Every device unwraps the same ARK and so holds the AIK, and nothing says which keys change when a device is revoked. A revoked or stolen device can still sign a higher KeyBundle version or an AIK rotation, and with a cooperating vault the edge accepts whichever arrives first; a version set to the maximum locks the real owner out. "Old key signs new key" therefore gives no recovery from a compromised AIK, only from a healthy one. The edge is also not told to reject an `expires` beyond the configured lifetime, so ADR-002's 90-day bound on a freeze is a client habit, not a rule.
- Fix: On revocation require a new ARK, subkey, MEK and AIK, with the pin moved by an owner-signed reset. The edge caps `expires` and keeps the version counter per pinned AIK.
- Confidence: medium

### R-17: Receipts and configuration have no freshness
- Severity: medium
- Kind: crypto
- Where: ADR-001 point 4; ADR-002 point 3; ADR-011 point 4; B5.9 (config `version`); B3.3 (twin-VPS MX)
- Problem: `PinReceipt` carries `pinned_at` but no issue time, nonce or edge id, so the vault can replay an old genuine receipt indefinitely. The daily re-check then cannot reveal a later owner-key pin reset or a competing rotation, and a colleague's client given an old KeyBundle with its receipt cannot see the rollback. Owner-signed configuration has a version but no expiry, so the vault can hold clients on a configuration that still lists a compromised seal epoch and the submission keys it signed. With the optional second MX there are two pin stores, and a receipt does not say which edge issued it.
- Fix: Receipts answer a client nonce and carry issue time and edge id. Configuration carries a short expiry, or clients require a recent edge-signed statement of the current version.
- Confidence: high

### R-18: Pin restore uses stale data, and the rollback test cannot pass
- Severity: medium
- Kind: untestable
- Where: ADR-001 points 6 and 7, and its test list
- Problem: After volume loss, pins come from a set the owner's client builds from receipts it verified at enrolment. Those receipts predate every later AIK rotation, so the restore re-pins keys members rotated away from, possibly because they were stolen, and it has nothing for accounts a delegated admin created (ADR-013 point 3). The listed test "an older pin store is rejected" cannot pass: the store is a file on a volume with no counter outside it, so a restored snapshot is indistinguishable from current state.
- Fix: Keep each account's full signed pin chain, which verifies itself from the owner-signed first pin. Have an owner device, or the vault's copy of the edge audit head, attest the latest chain head so truncation and rollback show.
- Confidence: high

### R-19: One edge seal key signs four object types, and the key process is a loose oracle
- Severity: medium
- Kind: crypto
- Where: B5.2 step 7; B5.4; B2.4 (`edge-keyd`); ADR-001 point 4; ADR-004 Consequences; ADR-006 point 1; ADR-010 points 1 and 5; ADR-003 point 2
- Problem: One Ed25519 key signs sealed records (a bare 32-byte hash with no label at the signature level), submission keys (no label defined), pin receipts and previews. `edge-keyd` is described as rate-limiting requests, not as building each signed message itself per caller, so a compromised `edge-smtpd` allowed to ask for "seal signatures" may obtain one over a submission key or receipt of its choosing. The limit "twice the accepted-message rate" refers to a rate `edge-keyd` cannot observe, and ADR-010 raises the real need to 17 per recipient. B5.4 has `edge-keyd` "decapsulate" for `edge-out`; if the new feedback operation for `edge-spool` works the same way, the `info` label is applied outside the key process and separates nothing.
- Fix: One label per object type on every signature; `edge-keyd` builds the signed bytes from typed fields, binds each type to one caller UID, and performs the whole HPKE open with `info` fixed per caller. Also fix the byte order of `LP` and the width of `epoch`.
- Confidence: medium

### R-20: Client-sealed mail has no authenticated origin
- Severity: medium
- Kind: crypto
- Where: B5.4 step 2 (sent copy); B5.5 (`email.edge_sig NOT NULL`, fsck, `EncryptedEmail/import`); ADR-007 point 4; ADR-011 point 4
- Problem: Sent copies, drafts and imported mail are sealed by the client to public keys and have no edge signature, yet the schema requires one and fsck checks it. Anyone holding the account's public keys, which the vault does, can fabricate a "sent" or imported message that decrypts cleanly. ADR-007 and ADR-011 lean on a client signature that is defined in no file in the tree.
- Fix: Add an origin field and a device-key signature over the same fields the edge seal covers, and make the schema and fsck accept either.
- Confidence: high

### R-21: Re-wrapping an envelope breaks the edge seal
- Severity: medium
- Kind: contradiction
- Where: B0.8 D2; B6.6; B5.2 step 7; B5.5 (fsck)
- Problem: Envelopes "MUST be re-wrappable" by clients when the HPKE suite changes, but the edge seal signature is computed over the envelope ciphertext. A re-wrapped envelope no longer verifies, so the client loses the authenticated origin and Authentication-Results binding for every migrated message, and weekly fsck reports them all as failures.
- Fix: Sign a hash of the envelope plaintext (carried inside the envelope) and the routing bytes instead of the ciphertext, or define a client re-wrap signature that chains to the verified original.
- Confidence: high

### R-22: ADR-011's key check does not bind an address, and sender-supplied result headers are not stripped
- Severity: medium
- Kind: cross-account
- Where: ADR-011 points 3 and 4; B5.1 (Sender authentication); B5.2 step 1
- Problem: Point 4 lets a client "check a colleague's keys without trusting the vault" by returning the KeyBundle with its pin receipt, but a receipt binds an AIK to an account id, not to an address. The vault can answer a lookup for bob@ with another member's genuine bundle and receipt, and client-sealed mail would then go to that member. Separately, nothing says the edge removes Authentication-Results headers supplied by the sender, so a forged `dkim=pass` or "local submission" line sits under a valid edge seal beside the real one.
- Fix: Return the signed route grant for the address with the lookup and have the client verify it. Strip or rename inbound Authentication-Results headers that carry the edge's id.
- Confidence: medium

### R-23: Submissions can be replayed and duplicated, and outbound sizes are unbounded
- Severity: medium
- Kind: unbounded input
- Where: B5.4 (Submission, Delivery); B5.3 (`Submit`, `OutStatus`); B3.1 (`edge-out` spool); ADR-006 points 2, 3, 4, 6
- Problem: A sealed submission is bound to no id, time or hold, and the edge keeps no replay record, so the vault can send the same message again for the 21 days the key lives, send a held message early, or send one the user cancelled. `edge-out` "drops its local state" on restart and has no durable per-recipient progress, so each restart re-sends to recipients already served. No limit is stated for outbound message size, queued submissions per account, the outbound spool, or the rate of vault-to-edge frames. The per-recipient status ADR-006 requires would show recipients to the vault unless it is sealed to the sender.
- Fix: Put a message id and `not_before` inside the sealed body and keep a replay set on the edge for the key lifetime. Persist per-recipient state in the ciphertext spool, cap size and queue depth, and seal delivery status to the sender's account.
- Confidence: high

### R-24: The envelope is uncapped and unpadded
- Severity: medium
- Kind: unbounded input
- Where: B5.2 steps 3 and 5; B5.3 (`SealedRecord`); B5.5 (`email.envelope`, `size_bytes`); B2.3
- Problem: Only the snippet has a limit; `to`, `cc`, `references` and up to 500 attachment names can make an envelope several megabytes, and `routing`, `pkesk` and `envelope` have no cap below the 72 MiB frame. Envelopes are rows in the account database, so a sender on port 25 (or a compromised edge) can bloat every recipient's database and make a 256-object `/get` return gigabytes. The envelope is not padded, so its length tells the vault roughly how many recipients and attachments a message has, which the size buckets were meant to hide.
- Fix: Cap each field and the whole envelope (for example 64 KiB, truncating lists), cap `pkesk` and `routing`, pad the envelope to a few sizes, and define `size_bytes` as the padded size.
- Confidence: high

### R-25: JMAP has no request-size limit and many unbounded stored fields
- Severity: medium
- Kind: unbounded input
- Where: B5.6; B5.5 (`keyset`, `submission.sealed`, `email_keyword`, `mailbox`, quota); B0.3; B5.1 (KeyBundle)
- Problem: The capability list has no `maxSizeRequest`, and the limits on calls and objects are "checked before body parsing", which cannot be done because they are in the body. A member can store unbounded keywords, mailbox names, a KeyBundle with an arbitrarily large `cert`, a device list, `wrapped_arks` and sealed submissions as database rows, none of which the quota is said to charge. An oversized KeyBundle is then relayed to the edge's Internet-facing process. One member can also take all 5,000 install-wide aliases.
- Fix: Add `maxSizeRequest` enforced on the stream, a byte cap per stored field and per KeyBundle, and per-member alias and mailbox counts. Charge database bytes to quota.
- Confidence: high

### R-26: Counting an IPv6 /64 as one network defeats the SMTP limits
- Severity: medium
- Kind: unbounded input
- Where: B5.1 (sessions, 5% rule); B5.13 (IPv6); B5.11 (`/48`)
- Problem: Session and spool-share limits count an IPv6 /64 as one network, while a single customer commonly holds a /48, which is 65,536 of them. A household install has 25 sessions in total, so five /64s each holding five slow sessions (5 minutes per command, 10 for DATA) block all inbound mail indefinitely, and twenty of them defeat the 5% spool rule. `edge-gate` already counts by /48, so the document is inconsistent.
- Fix: Count IPv6 by /48 with a wider ceiling, add a minimum transfer rate for DATA, and reserve a share of sessions for networks with delivery history.
- Confidence: high

### R-27: Size caps contradict the padding buckets and the advertised `SIZE`
- Severity: medium
- Kind: contradiction
- Where: B5.1 (`SIZE`, 100 recipients, 512 MiB, 5%); B5.2 step 5; ADR-008 points 1, 5, 6
- Problem: Padding rounds a message over 16 MiB up to 64 MiB and one over 4 MiB up to 16 MiB per recipient, so the 512 MiB cap allows 8 and 32 local recipients, not the 100 advertised. With the 8 GiB default one network may hold 410 MiB, less than the 512 MiB one message may need; at ADR-008's 1 GiB minimum it may hold 51 MiB, less than a single 64 MiB record, although `SIZE` advertises 50 MiB. All of these get `452`, a temporary code for a condition that never clears, so the sender retries for days and then bounces.
- Fix: Derive the caps from the buckets (minimum spool at least 20 times the largest record; a recipient limit that depends on size). Answer a deterministic oversize with `552`.
- Confidence: high

### R-28: `edge-gate` limits rates but not open connections, and per-address limits cannot work behind it
- Severity: medium
- Kind: unbounded input
- Where: B5.11 (`edge-gate` limits); B5.7 (rate limiting per IP address); INV-13
- Problem: The gate limits new connections per minute but not open connections, and no handshake or idle timeout is given, so 2,000 a minute held open exhaust descriptors on the gate and pre-authentication handshake state on the vault at home. The gate does not terminate TLS, so it cannot see a "failed handshake" to ban on. The vault sees every public-mode client as the edge's WireGuard address, so "30 attempts per hour per IP address" cannot be applied there.
- Fix: Add caps on concurrent connections and a handshake deadline. Pass the client address in a fixed-size header before the splice, and have the vault report failures back for banning.
- Confidence: high

### R-29: ADR-007's rollback claim is false as written, and the signing key's backup is circular
- Severity: medium
- Kind: contradiction
- Where: ADR-007 points 2, 3, 4, 5 and Consequences
- Problem: The record says a substituted older backup is "visible at restore" through the sequence number, chain and audit head, but all three are inside the backup set; once the vault host is gone nothing outside it holds the latest values, so a truncated repository looks complete. The signing key must itself be restored from somewhere, and if that is the same repository, whoever has the repository password can sign a forged manifest, which is the attack the signature exists to stop. Blobs with no edge seal (sent copies, imports) are covered by no hash.
- Fix: Have owner devices or the edge store the latest install-manifest sequence and hash. Keep the identity key's backup outside the repository under an owner-held secret, and hash unsigned blobs in the manifest.
- Confidence: high

### R-30: The vault's audit chain is anchored nowhere
- Severity: medium
- Kind: untestable
- Where: FR-12; B5.9 (Audit); B2.1 A9; INV-12; B5.10 (offboarding, reassignment)
- Problem: The vault's audit log is a plain hash chain that only the vault holds; the edge ships its head to the vault, not the reverse. Root on the vault can rewrite the whole chain consistently, so "tamper-evident", "audited" and "the member is notified" all rest on the party being audited. INV-12's "each use is audited and notified" cannot be enforced at all, because an ORK recovery is a decryption on an owner device using a wrap that can come from a backup.
- Fix: Send the vault's chain head to the edge and to clients, which keep the last one seen and alert on a fork. Reword INV-12 to what can be checked.
- Confidence: high

### R-31: The relay cap is far below the tested load and uses a number the relay cannot know
- Severity: medium
- Kind: contradiction
- Where: B5.8 (protocol, limits); INV-14; B0.3; FR-7
- Problem: The relay allows `1,000 + 20 × accounts` pushes a day, 6,000 at 250 accounts, while the tested load is 50,000 messages a day to about three devices per account, so over 95% of notifications are dropped at the ceiling and most at 50 accounts. The formula uses an account count the relay never receives. `POST /v1/handles` has no authentication, proof of work, expiry or binding to an install, so the handle table grows without limit and an install the user has left can keep pushing to their phone. INV-14 lists four fields while the protocol also sends `install_id` and a signature.
- Fix: Size the limit from the tested envelope and a value the relay can verify. Bind each handle to an install with a device-signed registration and an expiry, and correct INV-14.
- Confidence: high

### R-32: The Web Push endpoint is an unguarded server-side request
- Severity: medium
- Kind: cross-account
- Where: B5.8 (Web Push); B5.6 (`PushSubscription/set`); B8 (SSRF guard)
- Problem: For Web Push the vault posts to an endpoint URL the member supplies. The SSRF guard is specified only for KeyLookup and the remote-content proxy, so a member can aim the vault at the router, the NAS admin page or other hosts on the home network the vault sits in.
- Fix: Apply the same guard to push endpoints and restrict them to an allowlist of known push services.
- Confidence: medium

### R-33: The KeyLookup and remote-content proxies show the vault what D4 hid
- Severity: medium
- Kind: contradiction
- Where: B8 (proxies); B0.8 D4; B2.3; B0.2
- Problem: The vault fetches remote content and recipient keys on the client's behalf. It thereby learns URLs taken from inside decrypted messages (tracking links carry recipient and campaign ids) and the addresses a member is about to write to, which D4 sealed to the edge so the vault would not see them. It also exposes the home IP address to every sender's image host, and B2.3 lists none of this.
- Fix: Route these fetches through the edge under a sealed request, or make them client-direct, and list what remains in B2.3.
- Confidence: medium

### R-34: ADR-013's grant cannot express its own table, and delegation has no limits
- Severity: medium
- Kind: gap
- Where: ADR-013 points 1, 2, 3, 4; ADR-001 point 3; ADR-003 point 2
- Problem: The grant `{addr_commit, account_uuid, kind, state, serial, signer, sig}` cannot express three changes its own table lists: adding a domain, a catch-all, and a sender allowlist; domains stay in the vault-signed Directory although the table requires the owner key. ADR-001's invite authorisation `{account_uuid, invite_pub, role, expires}` is said to be the account-creation grant but has no address or serial. A delegation has no expiry, scope or revocation and lets an admin's AIK reassign any address, the owner's included, which restores the admin-reroute risk (A9) for exactly the installs with several admins. Grants signed by an AIK that later rotates are not addressed.
- Fix: Define typed grants for domain, catch-all and allowlist, one structure for account creation, and delegations with expiry, serial and a ban on reassigning owner addresses.
- Confidence: high

### R-35: The invite secret is exposed to the server, and the SAS and enrolment states are undefined
- Severity: medium
- Kind: crypto
- Where: ADR-001 points 2, 3, 4 and Consequences; ADR-009 points 4 and 5; B5.10 (invites, SAS)
- Problem: The invite secret is the root for a new account, yet the `https` link opens a page served by the vault (tailnet mode) or the edge (public mode), and the "no script" rule is a header that same server sets, so the party being defended against can read the secret. The 6-digit SAS that ADR-001 keeps as hardening is undefined (who compares, over what, with what commitment), and the edge's pin decision does not depend on it. Nothing says the edge refuses a second binding under one authorisation. Enrolment cannot finish without a receipt, so with the edge down the invite, its 24-hour expiry and the half-created account are in an undefined state.
- Fix: Use only the app-scheme or QR form, or a project-hosted universal link. Specify the SAS as a commit-then-reveal over both keys that the inviter signs into the binding, and accept one binding per authorisation.
- Confidence: medium

### R-36: ORK safeguards cannot be verified
- Severity: medium
- Kind: untestable
- Where: B5.10 (ORK); INV-12; B2.3 (ORK row); ADR-001 Consequences
- Problem: B2.3 says the ORK private key is readable by "owners acting together", but the 2-of-3 split happens on one owner's device and nobody can check that it happened, so a single owner can keep the whole key. The spec does not say what existing members' clients do when the policy moves from `off` to `required`; if they wrap automatically, one owner (or one stolen owner key, now the root under ADR-001) obtains every ARK and all past mail, with a banner as the only safeguard. "Disabling deletes the wraps" is a deletion the vault performs on itself.
- Fix: Require explicit consent from each existing member, generate the ORK in a verifiable threshold ceremony or state that one owner suffices, and rotate member ARKs on disable.
- Confidence: medium

### R-37: Crypto-shredding leaves the envelope and has unbounded snapshots
- Severity: medium
- Kind: contradiction
- Where: B0.8 D3; B5.5 (crypto-shredding, snapshots, migrations); B5.12 (test matrix)
- Problem: Shredding nulls the PKESK and deletes the blob, but the envelope stays in the row and is sealed to the long-lived MEK, so the subject, addresses, attachment names and a 200-character body snippet remain decryptable. Pre-upgrade `VACUUM INTO` snapshots under `/data/snapshots` have no retention limit and keep the PKESK, so the 35-day completion promise does not hold. `secure_delete` does not clear old pages on the copy-on-write filesystems of the listed platforms (ZFS, btrfs) when filesystem snapshots exist.
- Fix: Shred the envelope too (a per-message envelope key stored with the PKESK, or delete the row), bound snapshot retention to the backup window, and document the filesystem caveat.
- Confidence: high

### R-38: ADR-005 and ADR-010 disagree on the preview, and the replay list is too short
- Severity: medium
- Kind: contradiction
- Where: ADR-005 point 3; ADR-010 points 1, 3, 4; B5.2 step 6
- Problem: The preview signature covers `epoch` and is checked "against the edge seal key for that epoch", but the plaintext in ADR-005 has no epoch field, so the extension cannot pick the key and the "wrong epoch" vector cannot be built. Replay protection is a 256-entry list and a 48-hour window; an account at the tested 200 messages a day passes 256 in about 30 hours, so the vault or relay can replay older previews inside the window.
- Fix: Add `seal_epoch: u32` to the preview plaintext (it fits in the 398 bytes) and size the replay list to the window, or sign a per-device counter.
- Confidence: high

### R-39: `rcpt_to` in the envelope may disclose blind copies, and `delivery_id` links accounts
- Severity: medium
- Kind: cross-account
- Where: B5.2 steps 3 and 4; B5.3 (one file per `(delivery_id, account)`)
- Problem: Each recipient's envelope contains `rcpt_to`, and nothing says it is cut down to that recipient's own addresses. If it is the SMTP recipient list, every local recipient learns who else received the message, including blind-copied colleagues. The plaintext routing record also carries one `delivery_id` shared by all recipients of a message, so the vault and a disk thief can permanently link accounts that received the same mail.
- Fix: Define `rcpt_to` as the addresses of this account only, and derive a per-recipient delivery id from the message id and the account.
- Confidence: medium

### R-40: Three invariants cannot be tested as worded
- Severity: medium
- Kind: untestable
- Where: INV-3, INV-10, INV-11 (B1.2); B4; B5.10 (admin table); B10.4 (`spec-trace`)
- Problem: INV-11 forbids an admin to "enumerate or modify another account's ... devices or metadata", while the admin table grants `Device/revoke` on others, `Account/set` for quota and `AuditLog/query` on all entries, so the cross-account matrix has no defined expected result for those cells. INV-3 is checked by `check-layers` over `cargo metadata`, but ARK wrap and unwrap live in `inkfold-crypto`, which the vault links through `inkfold-envelope` and `inkfold-keybundle`; a crate-level check cannot show the unwrap function is absent. INV-10 is verified by "protocol review", which is not a test, although CI requires one per invariant.
- Fix: Reword INV-11 with the exact admin exceptions, move unwrap into a client-only crate, and give INV-10 a test (no EVP frame returns stored bytes to the edge).
- Confidence: high

### R-41: Exact arrival times are stored beside the coarse ones
- Severity: low
- Kind: contradiction
- Where: B2.1 A4; B2.3 (`received_hour`); B5.5 (`ingest_dedupe.at`, blob files, `push_outbox.created`)
- Problem: The threat model says a disk thief sees only coarse timing, but `ingest_dedupe` keeps an exact ingest time per delivery id for 30 days and every blob file has a modification time for the life of the message. `received_hour` therefore hides nothing from the adversary it is listed against.
- Fix: Round stored times and set blob file times to the hour, or drop the claim.
- Confidence: high

### R-42: ADR-012 overstates what survives root on a single host
- Severity: low
- Kind: contradiction
- Where: ADR-012 (INV-10 and INV-16 rows; "Owner signatures matter more here")
- Problem: The INV-16 row says the invariant does not hold against root on the host, yet the record then calls owner signatures "the only barrier that root on the host cannot cross". Root controls the edge process that checks those signatures and can read in-flight mail directly, so the signatures stop only a compromise limited to the vault's user account. The INV-10 row's "holds even against root" ignores the password guessing in R-06.
- Fix: State that in shape B owner signatures protect against a vault-user compromise only, and add the password-guessing residual to the warning text.
- Confidence: high

### R-43: ADR-008's cover check lets a sender block start-up
- Severity: low
- Kind: gap
- Where: ADR-008 point 4; B0.6; B2.1 A16; B5.12 (`doctor`)
- Problem: `doctor` is to FAIL when measured spool cover drops under 3 days, and a FAIL blocks start. The measure is the last week's inbound bytes, which any sender can inflate, so a week of large mail followed by a restart (the edge is re-provisioned monthly) leaves the install refusing to start.
- Fix: Make low cover a WARN with an alert, never a start-blocking FAIL.
- Confidence: medium

### R-44: Several acceptance criteria cannot fail
- Severity: low
- Kind: untestable
- Where: T11; B5.4 (auto-hold, limits); B1.3; B5.5 (pool); B5.8 (proof of work)
- Problem: T11 asks for "precision ≥ 0.95" with no corpus, threshold or recall. Auto-hold triggers are undefined for a new account (ten times a median of zero; "new recipients" with no history) and "00:00 to 05:00" has no time zone; the outbound caps do not say whether they count messages or recipients, which decides whether the per-provider 4,000 means anything beside the install-wide 4,000. The vault budget is computed at 250 open accounts while the pool allows 128, and "p95 < 50 ms on HDDs", "idle CPU < 1%" and "about 30 s" of proof of work name no hardware.
- Fix: Attach a corpus, units, reference hardware and cache state to each, and define trigger behaviour for accounts younger than 7 days.
- Confidence: high

### R-45: Five records depend on a findings file that is not in the tree
- Severity: low
- Kind: gap
- Where: ADR-004, ADR-007, ADR-008, ADR-009, ADR-011
- Problem: These records cite findings S-01, S-05, S-06, S-08, S-17 and S-18 in `spec/review/step-0-findings.md`, which does not exist in the worktree; `spec/review/` holds only `step-0-merge-decisions.md`, which I did not read. ADR-011 point 3 depends on a wire change (S-05 adds the account to `Submit`) and ADR-007 point 4 on a client signature (S-08) that a reader cannot check anywhere. It may simply not be committed yet.
- Fix: Commit the findings file with the records, or restate each dependency inside the record that needs it.
- Confidence: high

**Fix first:** R-01 (unauthenticated sender, the only critical), R-02 (the reroute ADR-013 was written to stop still works) and R-04 with its twin R-05 (the owner key that ADR-001, ADR-010 and ADR-013 all stand on has no defined origin, and the vault can feed it a seal key). **Unsound as written:** ADR-013 (R-02, R-03, R-10, R-34), ADR-001 (R-04, R-05, R-17, R-18), ADR-004 (R-13), ADR-009 (R-09), ADR-011 point 3 (R-01, R-22), ADR-003 point 4 only (R-15), and ADR-007's rollback claim (R-29). ADR-005 and ADR-010 need a one-field fix (R-38); ADR-002, ADR-006, ADR-008 and ADR-012 are sound in direction with the gaps noted in R-16, R-23, R-27, R-43 and R-42.
