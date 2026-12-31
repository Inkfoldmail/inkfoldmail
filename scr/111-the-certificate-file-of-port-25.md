# SCR-111: The certificate file of port 25

- Status: **proposed**, 2026-12-30. Nothing here is in force. The CTO answered yes to all six sentences as recommended on
  2026-12-30, and later that day changed sentence 5: without a certificate the edge takes no incoming mail. Accepting the
  request is a later step, with the check that `CLAUDE.md` asks for a protected part. Not reviewed by a cryptographer
- Date: 2026-12-30
- Author: agent for the CTO (Sonnet 5.6)
- Spec sections changed: B5.1 (when port 25 is listened on)
- Protected parts touched (B0.9): "the SMTP state machine, extensions and smuggling rules": no reply and no extension
  changes; sentence 5 says when the edge does not listen
- Human review needed: none beyond the CTO
- Sources: SCR-029 (rows 3, 14, 15; rule 14), SCR-033 (the two certificates outside the signed file), SCR-051 (section 7),
  SCR-058, SCR-074 (which build is a test install), T13 (D-5), cards T12c2a and T12c2b in `plan/tasks/T12.md`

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
5. "`edge-smtpd` does not start without a chain. If the file is missing or refused, it writes one constant line with a reason
   from a closed list and ends with its failure code, and port 25 is never listened on."
6. "Neither the dates nor the names nor the match with the daemon's key are checked here; `doctor` sees them by a handshake."

### Sentence 5, in full

- **Now** (SCR-029, row 3 and rule 14): the `EHLO` reply before TLS has `STARTTLS`. A state without a certificate is not named.
- **Proposed:** the state does not exist. The process ends at its start, so no reply is added and no row of SCR-029 changes. A
  daemon that is down is another state: there is a certificate, `STARTTLS` stays in the reply and gets `454` for that session.
- **Until card T12c2b is merged:** a test-install build may start with an empty chain, and `STARTTLS` then gets `454 4.7.0`
  (card T12c5b1, test 5). The allowance ends with T12c2b, so that test and the swaks case for an empty chain are read again
  there.
- **Why not start.** Ruled by the CTO on 2026-12-30: an edge that has no certificate takes no incoming mail. A sender queues
  the message and retries, for at least 4 to 5 days as a rule (RFC 5321, 4.5.4.1). The file is read at each start and the
  container is restarted always (card T45), so a repaired file takes effect by itself.
- **Why not start and answer `421`.** The process reads the file once. It would go on answering `421` after the file was
  repaired, until somebody restarted it, and it needs a new row in a protected part.
- **Why not start and refuse at `MAIL`.** `STARTTLS` cannot be offered without a chain, so the effect is a closed port with
  more steps, and RFC 3207 forbids a public server to require `STARTTLS`.
- **Why not a self-signed certificate.** `edge-keyd` has the key, the chain is public, and a self-made chain would need a new
  maker in this process. A sender that checks names refuses it all the same.
- **What it costs.** While the file is missing or bad, the edge takes no mail at all, mail for `postmaster` and senders that
  would not use TLS included. A bad file is noticed at the next start, not when it is written. A sender that gives up returns
  the message to its author. An attacker who can remove the file and restart the process stops incoming mail; he already needs
  root on the edge.
- **So that nobody misses it:** the line at each start and the unit that does not stay up. Owed to `doctor` (T44d4e, not
  built): "Certificate of port 25" fails without the file.
- **Invariants and tests:** none of INV-1 to INV-16 changes. Tests are in card T12c2b: each way to a bad file gives no
  listener, a failure code and one line.

## What this does not change

The signed configuration; the frames of SCR-051; row 14 for a daemon that cannot be reached; row 15; TLS 1.3 only.

## Effects elsewhere

Card T12c2b builds it. T13, D-5, writes the file, and has to have written it before the first start of an install. T45 holds
the directory in a volume. Owed to T44d4e: `doctor` reads the file for its certificate line; a handshake needs a running port,
so it says nothing without a file.

## Open questions

None of this request's own. Who asks a certificate authority for the chain stays T13's (D-5).
