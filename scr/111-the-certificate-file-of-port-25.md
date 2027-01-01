# SCR-111: The certificate file of port 25

- Status: **accepted by the CTO under the CEO's delegation, 2026-12-31**, after the CTO read it whole and a Fable 5.2 check of it,
  with the nine amendments of that check, which are in the text below. **Not reviewed by a human cryptographer** (B6.9); that
  review stays owed before real mail. **Owed before real mail:** `doctor`'s handshake check of the certificate (T44d4e).
  History: proposed on 2026-12-30; the CTO answered yes to all six sentences that day and changed sentence 5 (without a
  certificate the edge takes no incoming mail)
- Date: 2026-12-30
- Author: agent for the CTO (Sonnet 5.6)
- Spec sections changed: B5.1 (when port 25 is listened on); B3.2, by one step in SCR-074, part 1 (the read of the file)
- Protected parts touched (B0.9): "the SMTP state machine, extensions and smuggling rules": no reply and no extension
  changes; sentence 5 says when the edge does not listen
- Human review needed: none beyond the CTO
- Sources: SCR-029 (rows 3, 14, 15; rule 14), SCR-033 (the two certificates outside the signed file), SCR-051 (section 7),
  SCR-058, SCR-074 (part 1, the start order; which build is a test install), SCR-086 (`doctor`'s sets), T13 (D-5), cards T12c2a
  and T12c2b in `plan/tasks/T12.md`

## Summary

SCR-033 puts the certificate of port 25 "outside the signed file, in a file of its own beside the service's data", and says no
more. These six sentences say where, in what form, and what happens without it.

## Changes

Each sentence is added to SCR-033's text on the two certificates.

1. "The chain of port 25 is the file `/var/lib/inkfoldmail/certificate/smtp.pem`. No setting moves it."
2. "It is PEM, at most 65,536 bytes long. The read stops at 65,537 bytes, so a longer file is never held, and it is refused.
   `edge-smtpd` itself looks at every `BEGIN` line: each is `-----BEGIN CERTIFICATE-----`, and there are 1 to 5 of them.
   Outside the blocks stand only line ends. Any other block, a private key above all, any other text, and a block that is cut
   or does not decode refuse the whole file. The first block must parse as a certificate. The writer puts the leaf first; the
   order and the content of the other blocks are not checked. The pass takes a `Budget` of bytes and blocks. The bytes read
   are held in a `Zeroizing` buffer until the file is accepted."
3. "The file is opened without following a link and without waiting, and every check is made on the opened file, not on its
   name: it is a regular file, owned by root, with no write bit for group or others (for example 0644). Anything else at the
   path, and a file that cannot be opened, is refused. `edge-smtpd` does not check the directory, and cannot write the file."
   Looked at again with the request for the certificate (T13, D-5), because whoever renews it must be able to write it.
4. "It is read once, at start, in a step of its own in the order of SCR-074, part 1: after step 3 (the port is bound, no
   capability is left) and before step 4 (the sandbox). A refusal there is the constant line of SCR-074 for a refusal before
   step 5. A configuration that is refused leaves the file unopened. By the step, this refusal comes before the one for a
   missing Directory, in every build. A new chain takes effect at the next start: the writer replaces the file by rename, and then
   restarts `edge-smtpd`."
5. "`edge-smtpd` does not start without a chain. If the file is missing or refused, it writes one constant line with a reason
   from the closed list below and ends with its failure code, and port 25 is never listened on."
6. "Neither the dates nor the names nor the match with the daemon's key are checked here. `doctor` reads the dates and names
   from the file and sees the match with the key by a handshake (T44d4e, owed before real mail)."

### Sentence 4: who restarts

Whoever replaces the file also restarts `edge-smtpd`: the writer of T13, D-5, with the planned stop of T12c5c (for a test
install a stop is a crash; a handler waits for SCR-139). Until then the old chain is served. The restart of card T45 ("always")
takes up only a process that has ended.

### Sentence 5, in full

- **Now** (SCR-029, row 3 and rule 14): the `EHLO` reply before TLS has `STARTTLS`. A state without a certificate is not named.
- **Proposed:** the state does not exist. The process ends at its start, so no reply is added and no row of SCR-029 changes. A
  daemon that is down is another state: there is a certificate, `STARTTLS` stays in the reply and gets `454` for that session.
- **The reasons**, each a constant word or phrase: no file; not a regular file; not root's; writable by group or others; cannot
  be read; too long; no certificate; more than 5; another block or text; a block that does not decode; the first block is not a
  certificate. The line holds no path and no byte of the file.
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
  root on the edge. `edge-smtpd` does not notice that a certificate has expired: the alert below 14 days (B3.3) is `doctor`'s
  (T44d4e, not built).
- **So that nobody misses it:** the line at each start and the unit that does not stay up. Owed to `doctor` (T44d4e, not
  built): "Certificate of port 25" fails without the file. From T12c2b on a test install needs the file too; the harness writes
  it (T31).
- **Invariants and tests:** none of INV-1 to INV-16 changes. Tests are in card T12c2b: each way to a bad file gives no
  listener, a failure code and one line.

### What sentence 6 leaves open

A file that passes the reader but cannot work (a chain for another key than the daemon's, an expired one, a wrong name) lets
the edge start and offer `STARTTLS`. Every handshake then fails (SCR-029, row 15). A sender without a policy that requires TLS
may then deliver in plain text; a strict one defers, and in the end returns the mail. The edge shows it only by its line for
failed handshakes (card T12c5b1, not built).

- **Ruled by the CTO, 2026-12-31: (a).** The debt before real mail is `doctor`'s handshake check, in the active set, where
  SCR-086 (decision 1) has the certificate line (T44d4e, not built): no domain becomes `active` with a chain that cannot work.
  The active set does not stop the port from listening.
- **(b), recorded and not taken now:** `edge-smtpd` asks the daemon for one signature at its start and refuses to listen if the
  leaf's key does not verify it. It is the stronger way. It needs a request of its own: it spends one of the daemon's
  signatures and an audit entry at each start, and a daemon that is down at the start must be told apart.

## Other ways not taken

| Sentence | Other way, and why not |
|---|---|
| 1 | A field of the configuration: SCR-033 has no paths in it |
| 2 | DER files, one each: more files to keep in step |
| 3 | Owned by the job that renews it: decided with T13's request for the certificate |
| 4 | Read again while running: a read right in the view and code for a swap, for a renewal every few weeks |
| 5 | `421` at the greeting: see above |
| 6 | Refuse an expired chain: the sender decides that already. No frame gives the key's public half |

## What this does not change

The signed configuration; the frames of SCR-051; row 14 for a daemon that cannot be reached; row 15; TLS 1.3 only.

## Effects elsewhere

- **T12c2b** builds it.
- **T12c5b1,** deliverable 13 and "Ruled" 1: the refusal of an empty chain stands there after `Routes::open` and before
  `listen`. When T12c2b merges it is the step of sentence 4, before the sandbox, and the test-install allowance ends; its test 5
  and the swaks case for an empty chain are replaced. `plan/status/T12c2a.md`, "For T12c5b", second point, no longer differs.
- **T13, D-5,** writes the file, has to have written it before the first start of an install, and restarts `edge-smtpd` after
  each new one.
- **T31:** the harness writes the file for a test install.
- **T45** holds the directory in a volume.
- **T44d4e** (owed): `doctor` reads the file for the dates and names, which needs no running port, and makes a handshake with the
  running port for the match with the key. Without a file there is no running port.

## Open questions

None left. The handshake check stands in `doctor`'s active set (ruled on 2026-12-31; the words "start set" of the first
ruling were wrong, because no port listens when that set runs). The directory is root's, 0755 (card T12c2b, ruling 2); T45b
and the harness make it.

Who asks a certificate authority for the chain stays T13's (D-5).
