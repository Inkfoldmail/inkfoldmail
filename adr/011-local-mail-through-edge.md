# ADR-011: Local mail through the edge

- Status: Proposed (recommended default). Needs the CEO's decision.
- Resolves: spec Appendix E, item E-11. Related: ADR-001, findings S-05 and S-08 in
  `spec/review/step-0-findings.md`.
- Date: 2026-12-28

## Context

Mail from one local account to another takes the same road as mail to the outside: the client seals it
to the edge, the vault relays it, `edge-out` opens it, sees a local domain and hands it to the inbound
sealing path (B5.4, B5.5). Two costs follow:

- **Internal mail is plaintext in the edge's memory,** briefly. The edge is the one machine the operator
  does not own. Adversary A3's residual, "live memory of in-flight mail", then covers a family's or an
  office's internal mail too, although that mail never needed to leave their own devices.
- **An edge outage delays internal mail** as well as external mail. It queues on the vault.

The alternative is a *client-sealed local path*: the sender's client seals directly to the recipient's
KeyBundle, signs the result with its own key, and the vault files it in the recipient's account. The
edge is never involved and no server ever sees plaintext.

## Decision

1. **For v1, confirm the edge path.** It is one code path, it is the one the rest of the spec assumes
   (no transaction ever spans two account databases), and every message a client sees then carries the
   same edge seal. The project's goal, a real install by 2027-06-28, is served by the smaller design.
2. **State the cost** in the threat model: internal mail is exposed to a live edge compromise exactly as
   inbound mail is. A member who needs more can apply OpenPGP to the message before sending; the client
   may offer this for local recipients.
3. **Mark local mail as local.** `edge-out` knows which account submitted a message (finding S-05 adds
   the account to the `Submit` frame). For a local recipient it writes an `Authentication-Results` line
   and an `auth_summary` that say "local submission by account X", so the client can show "internal".
   No DKIM signature is made for local delivery.
4. **Keep the client-sealed path possible.** Two things it needs are needed anyway, and both go into the
   M0 contracts so that the path can be added later without breaking them:
   - a stored message has an *origin*, edge-sealed or client-sealed, with the matching signature
     (finding S-08: sent copies and imported mail already need this);
   - `KeyLookup` for a local account returns the KeyBundle together with the edge's pin receipt
     (ADR-001), so that a client can check a colleague's keys without trusting the vault.
5. **Decide at the end of M3** whether to build the client-sealed path for v1, with real numbers on how
   much internal mail an install carries.

## Alternatives

- **Build the client-sealed path now.** The strongest privacy: internal mail would be end-to-end in the
  strict sense, which is a headline feature for a household or an office. It adds a second sealing path,
  on the client, on the critical route for keys, before the first path has been audited.
- **Edge path with OpenPGP always applied inside** for local recipients. The edge then sees only
  ciphertext, but the edge is still required, every message is encrypted twice, and the recipient's keys
  must still be checked as in point 4.

## Consequences

- No new wire element is needed for v1 beyond those other findings already ask for.
- The threat model's data table gains a row: internal mail, plaintext in `edge-out` and `edge-smtpd`
  memory for seconds.
- If the client-sealed path is built later, it is an additive method under `urn:x-inkfoldmail:crypto`,
  not a contract change.

## Revisit trigger

M3 exit; an install whose mail is mostly internal; a request to run with no edge at all for internal use.
