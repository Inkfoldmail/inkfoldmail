# ADR-011: Local mail through the edge

- Status: Proposed (recommended default). Needs the CEO's decision.
- Resolves: spec Appendix E, item E-11. Related: ADR-001, findings AF-05 and AF-08 in
  `spec/review/step-0-findings.md`.
- Date: 2026-12-28. Amended the same day after the independent review (R-01, R-22). Revised the same day for the CEO's architecture decision. Amended
  on 2026-12-28 after the second review: SG-02, RT-14, RT-15.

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
3. **Mark local mail as local, and only on proof.** `edge-out` learns which account submitted a message
   from the device signature inside the sealed submission, checked against its own pin (ADR-018).
   It never takes the account from the vault's word. It makes the seven checks of ADR-018 point 3 on
   every submission, before it hands the message to the inbound sealing path for a local recipient. This
   record has no rule of its own. A submission that fails a check is refused as ADR-018 point 3 says: it
   is not delivered, with or without a mark. Only for a submission that has passed all seven does it
   write, for a local recipient, an `Authentication-Results` line and an `auth_summary` that say "local
   submission by account X", so the client can show "internal". No DKIM signature is made for local
   delivery.

   The edge also removes any `Authentication-Results` header that arrives from outside carrying its own
   identifier, so that a sender cannot plant a "pass" or a "local submission" line under the edge's seal.
4. **Keep the client-sealed path possible.** Two things it needs are needed anyway, and both go into the
   M0 contracts so that the path can be added later:
   - a stored message has an *origin*, edge-sealed or client-sealed, with the matching signature
     (finding AF-08: sent copies and imported mail already need this);
   - `KeyLookup` for a local address returns three things: the route grant for that address (ADR-013),
     the KeyBundle, and the edge's pin receipt (ADR-001). The grant ties the address to an account, and
     the receipt ties the account to its key. A receipt alone would not do: the vault could answer a
     lookup for one member with another member's genuine bundle and receipt. The three together do not
     prove that the grant is the current one. The client-sealed path would have to settle that before it
     is built.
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
- If the client-sealed path is built later, it is an additive method under `urn:x-inkfoldmail:crypto`. It
  also needs proof that a grant is current (point 4).
- Tests, each refused and not delivered to the local recipient: a submission from a receive-only alias; a
  submission from an address under the sender's own catch-all that has no grant of its own; a submission
  whose device signature fails. And one accepted case: a submission that passes all seven checks is
  delivered with the "local submission" mark and no DKIM signature.

## Revisit trigger

M3 exit; an install whose mail is mostly internal; a request to run with no edge at all for internal use.
