# SCR-111: The certificate file of port 25

- Status: **proposed**, 2026-12-30. Nothing here is in force. The CTO answered yes to all six sentences as recommended on
  2026-12-30; accepting the request is a later step, with the check that `CLAUDE.md` asks for a protected part. Not reviewed by
  a cryptographer
- Date: 2026-12-30
- Author: agent for the CTO (Sonnet 5.6)
- Spec sections changed: B5.1 (when `STARTTLS` is offered)
- Protected parts touched (B0.9): "the SMTP state machine, extensions and smuggling rules": one extension is left out of the
  `EHLO` reply in one state (sentence 5)
- Human review needed: none beyond the CTO
- Sources: SCR-029 (rows 3, 14, 15; rule 14), SCR-033 (the two certificates outside the signed file), SCR-051 (section 7),
  SCR-058, T13 (D-5), cards T12c2a and T12c2b in `plan/tasks/T12.md`

## Summary

SCR-033 puts the certificate of port 25 "outside the signed file, in a file of its own beside the service's data", and says no
more. These six sentences say where, in what form, and what happens without it.

## Changes

Each sentence is added to SCR-033's text on the two certificates. The other choice and why it was not taken is in the table of
card T12c2b.

1. "The chain of port 25 is the file `/var/lib/inkfoldmail/certificate/smtp.pem`. No setting moves it."
2. "It is PEM with only `CERTIFICATE` blocks, 1 to 5 of them, the leaf first, at most 65,536 bytes, read with a `Budget`. Any
   other block, a private key above all, refuses the whole file."
3. "It is a regular file and not a link, owned by root, not writable by group or others (0644). `edge-smtpd` cannot write it."
   Looked at again with the request for the certificate (T13, D-5), because whoever renews it must be able to write it.
4. "It is read once, at start, before the sandbox. A new chain takes effect at the next start; the writer replaces the file by
   rename."
5. "If the file is missing or refused, the process starts and takes mail without TLS. It writes one warning with a reason from a
   closed list. `STARTTLS` is neither offered in the `EHLO` reply nor accepted (`454 4.7.0`)."
6. "Neither the dates nor the names nor the match with the daemon's key are checked here; `doctor` sees them by a handshake."

### Sentence 5, in full

- **Now** (SCR-029, row 3 and rule 14): the `EHLO` reply before TLS has `STARTTLS`. A state without a certificate is not named.
- **Proposed:** in that state the reply has no `STARTTLS`, and the command gets row 14. A daemon that is down is another state:
  there is a certificate, `STARTTLS` stays in the reply and gets `454` for that session.
- **Why start at all.** Port 25 takes mail in the clear from a sender that does not ask for TLS, with or without this request.
  Refusing to start would stop all incoming mail, the mail that was going to arrive in the clear included, because of a file
  that a renewal job writes. A sender retries for some days and then gives the mail back to its author (*recalled*).
- **Why not offer it and answer `454`.** It tells every sender that TLS is there when it is not, and lasts until a restart. Some
  senders would put the mail off instead of sending it (*recalled*).
- **Why not a self-signed certificate.** `edge-keyd` has the key, the chain is public, and a self-made chain would need a new
  maker in this process. A sender that checks names refuses it all the same.
- **What it costs.** While the file is missing or bad, mail arrives in the clear and anyone on the way can read it. A sender
  that requires TLS (`REQUIRETLS`, an enforced MTA-STS policy, DANE) does not deliver it, which is the right outcome for that
  sender. An attacker who can remove the file downgrades port 25; he already needs root on the edge.
- **So that nobody misses it:** the warning at start, and `doctor` (T44) reports a port 25 without `STARTTLS` as a failure
  before real mail.
- **Invariants and tests:** none of INV-1 to INV-16 changes; incoming SMTP may be in the clear by the protocol. Tests are in
  card T12c2b: each way to a bad file gives a start, no `STARTTLS` in the reply, `454` for the command, one warning.

## What this does not change

The signed configuration; the frames of SCR-051; row 14 for a daemon that cannot be reached; row 15; TLS 1.3 only.

## Effects elsewhere

Card T12c2b builds it. T13, D-5, writes the file. T45 holds the directory in a volume. T44's `doctor` does the handshake.

## Open questions

None of this request's own. Who asks a certificate authority for the chain stays T13's (D-5).
