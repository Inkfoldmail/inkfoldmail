# SCR-079: The web address of an install: its name, certificate and DNS records

- Status: **accepted by the CTO under the CEO's delegation on 2026-12-29, after a Fable 5.2 check and its delta reads (the last of 20b5da0) and the CTO's whole read of 20b5da0; for building with disposable test keys only. Not reviewed by a cryptographer.** What the CEO keeps is in "Human review needed". Nothing is built. `spec/SPEC.md` is not edited here
- Date: 2026-12-29
- Author: drafted by an agent (Opus 5.6) for the CTO. A Fable 5.2 check of pull request 125 at `5e992209`: "accept after changes". The changes and the CTO's rulings on them are worked in; a delta check at `13151b0` says "accept", its points are worked in too, and two more, at `91bfaff` and `20b5da0`, say "accept"
- Spec sections changed: B2.4 (a new bullet on `edge-gate`; there is none today), B3.1 (the row of `vault-core`), B5.12 (`init` and `doctor`), B5.13 (the ACME line), B11.6 (who owns T48). **B5.11 is changed by SCR-082** and not here
- Protected parts touched: none in B0.9. INV-13 is applied, and change 5 says against whom it does not hold. INV-2 is kept: the key is the vault's and not the edge's. INV-3 speaks of members' keys ("private key, ARK, AIK or MEK", read as for K-42 and K-43): the web key and the account key are the vault's own and open no mail
- Human review needed: the CTO. **The CEO's:** the domain, its DNS records, the account at a certificate authority and its terms, a paid DNS service
- Sources: B3, B3.1, B3.3, B5.11, B5.13; card T39; [SCR-066](066-browser-client.md); SCR-082 (**accepted** on 2026-12-29, pull request 117, read at `b49065b`); RFC 8737, 8555, 8659 and 8657 (`vectors/third-party/web-certificate/`)

*Worked out* is a step of logic. *Judgment* is an opinion. *Recalled* marks what was not looked up. Nothing was run.

## Summary

A browser accepts only a certificate that a public authority made for the name in the address bar. The spec puts ACME into `edge-public`, on the edge. There it would end the members' TLS on the edge, against INV-13. This request puts the key, the certificate and its renewal into `vault-core`, behind the splice of `edge-gate`, and lists the name and its records.

**SCR-082 decides the login, the listener without a client certificate and the limits. This request decides the name, the certificate and the DNS.** The two agree; the table is below.

## Changes

### 1. The name

- There is one *web name* for each install: the `web_name` of SCR-082, 1.1, in the signed configuration. `edge-gate` splices it as raw TCP to `vault-core:8444`. It serves the page and the calls that the page makes, on one origin.
- **`init` proposes `mail.<domain>`,** because people type it. It is not the name of the MX host, so that the SMTP certificate and this one never meet. It becomes public in certificate logs (*recalled*), so it holds no person's name.
- It is absent unless the operator switches the page on. Without it no web certificate is ordered, no record of change 4 is printed, and nothing listens on `:8444`.
- Native apps stay at `mail-api.<domain>` and `vault-core:8443`, with their device certificates. They pin the server's key through the invite's `spki` (B5.10), so that name needs no certificate of a public authority (*worked out*).

### 2. The key

ECDSA P-256 (*judgment*: every browser takes it, *recalled*). `vault-core` makes it once, with the system's random source, and keeps it in `/data/tls/web.key`, owner `vault-core`, mode 0600, directory 0700. **It never leaves the vault.** It is not the key that native apps pin. A renewal keeps it: then `doctor` and the check of a new chain compare with one key (*judgment*). It is in the backup set (SCR-078), which is encrypted before it leaves the machine. **It is a new key, with no number in `spec/crypto.md` yet.** K-43, the key that native apps pin, stays open, and so does the rest of O-31.

**The account key at the authority.** The defence of change 5 is the binding to this account, so its key matters as much. ECDSA P-256 (RFC 8555, 6.2, has `ES256` as the one that a server must implement). `/data/tls/account.key`, owner `vault-core`, mode 0600, **on the vault only**, in the backup set. Whoever has it can order a certificate for the web name, if the name leads to them.

Both keys are PKCS#8 on disk, and `Zeroizing` in memory from the read on.

### 3. The certificate: `vault-core` proves the name itself

- **Method: TLS-ALPN-01 only.** The authority connects to port 443 of the name with "the single protocol name 'acme-tls/1' and an SNI extension containing only the domain name" (RFC 8737, 3). `edge-gate` routes by SNI alone, so this connection arrives at the vault like any other, and **the edge needs no key and no special case** (*worked out*). HTTP-01 needs port 80 on the edge; DNS-01 needs a password for the DNS zone on the vault.
- **The order at the listener on `:8444`,** after the PROXY header of SCR-082, 1.4:
  1. SNI is not the web name: close.
  2. The client offers `acme-tls/1`: if it offers nothing else and an order of ours is open, answer with the challenge certificate, else close. After the handshake send no byte and close (RFC 8737, 4: the client "MUST immediately close").
  3. There is no certificate yet: close.
  4. Otherwise: the newest certificate, **also when it has expired**, and SCR-082.
- **The challenge certificate** has a key of its own, one `dNSName`, and the critical `acmeIdentifier` with the SHA-256 of the key authorization (RFC 8737, 3). It lives in memory.
- **The first order is a command of the operator,** given after the two lines of `doctor` on the web address and the CAA records read PASS. (The whole run cannot pass yet: the certificate is missing.) So no page is served before those two are right, and nothing has to tell `vault-core` that `doctor` ran.
  - *The channel:* `inkfoldmail-admin web-certificate account` (makes the account, prints its address) and `web-certificate order`, over the admin socket of `vault-core`. **No accepted request has that socket yet:** SCR-073 (accepted, not on `main`, pull request 124) leaves "the command line's way in" to T30. It gets one of its own, **SCR-093** (reserved, not written), and is built by card T30f. It is no HTTP call, and no web session and no app can reach it. T48a2 waits for it.
- **Renewal** begins when a third of the certificate's life is left (30 of 90 days), **or up to one day earlier, by a random time and never later**; then one try a day at a random time (*judgment*; authorities limit failures, *recalled*). The new chain is checked before it is used: our key, our name, valid now. It is written as a temporary file, sync, rename, sync of the directory. New connections get it at once. A failed renewal keeps the old one and logs a constant line. B3.3 stays: "alert below 14 days, page below 3".
- **V1 supports certificates of 90 days.** Shorter ones, such as six days, are out of V1: with them the 14 days of B3.3 and B5.12 could never be met. **The code refuses one of less than 43 days** (*ruled by the CTO, 2026-12-29, judgment*): a third of 42 days is 14, so a shorter one would be in the alert before the first try, with no failure at all. A third of 43 days is 14 days and 8 hours.
  - **From 43 to 89 days** a certificate is taken and used, with the same renewal, and one constant line in the log says that it is shorter than V1 is made for. `doctor` passes in a cycle without failures. What shrinks is the time for further tries before the alert (*worked out*): 8 hours at 43 days, one day at 45, 7 at 64, 16 at 90. So near 43 days one failed try is enough for the alert.
  - **Look up the authority's schedule at G3:** at least one large authority has said that it will make its certificates shorter than 90 days in 2027 and 2028 (*recalled*).
- **When it has expired** it is still served, the alert stays, and `doctor` says FAIL. *What a member with only the browser sees:* the browser's warning in place of the page. A browser that was on the page before does not even offer to go on, because of `Strict-Transport-Security` (SCR-082, 1.3; *recalled*). **They have no mail in the browser until the certificate is renewed;** nothing is lost, and a remembered browser goes on afterwards if that is within its 30 days. Apps are not touched. Closing the connection would show less and help nobody.
- **Network:** `vault-core` calls the authority on 443 (B3.1 has "443 out"). `edge-gate`, WireGuard and the public DNS record must be up.

### 4. The DNS records of the web name

For `example.org`, addresses of RFC 5737 and 3849, an authority and account that do not exist:

```
mail.example.org.  A      192.0.2.10
mail.example.org.  AAAA   2001:db8::10
mail.example.org.  CAA    0 issue "authority.example; validationmethods=tls-alpn-01; accounturi=https://authority.example/acct/1"
mail.example.org.  CAA    0 issuewild ";"
```

`AAAA` only if the edge has IPv6. The CAA records stand at the web name, so other names of the domain keep their rules (RFC 8659, 3: the search climbs from the name). **Order:** the vault makes its account at the authority (**an account with somebody else's terms: the CEO's, G5**, and no authority is the default); `init` prints the CAA line with the account; the operator sets the records; `doctor`; then the first order.

### 5. What INV-13 does not cover

The name points at the edge. **So whoever takes over the edge can get a certificate of their own for the web name** and end the members' TLS there: they pass every check but the one for `accounturi`. SCR-082, 1.3, says what that costs a member who uses the page. Native apps are not affected: they use another name and pin its key.

The CAA record with `accounturi` forbids it to an authority that honours RFC 8657. Against somebody on the path of all checks it "does not confer additional security" unless the zone is signed with DNSSEC and the authority validates (RFC 8657, 5.6). The edge host is on the path to its own address and not to the zone's name servers, so there it helps without DNSSEC too, as long as the authority obeys and **the domain's DNS does not run on the edge** (*worked out*, medium confidence). To check before an authority is chosen: that it honours both parameters.

- **Proposed for B2.4, `edge-gate`:** "It never ends client TLS. A taken-over edge can obtain a certificate for the web name unless the authority honours the CAA account binding; `doctor` compares the key that the web name shows with the vault's own, which finds a wrong setting and not an edge that lies."
- **What that check proves.** That the name leads through an honest edge to this vault. A taken-over edge knows where the vault's own test comes from and can pass that one connection on (*worked out*). A test from another network, such as a phone, or a look into the public lists of certificates shows more; both are by hand.

### 6. `init` and `doctor`

`init` asks whether the page is to be on, and then for the web name. `doctor` gains four checks, run on the vault host. How they count is in [SCR-086](086-doctor-sets-and-first-dns-records.md).

| Check | PASS |
|---|---|
| Web address | A and AAAA of the web name are exactly the edge's; no other address |
| Web certificate | A connection from the vault to the public address ends at **the vault's own key**, with a chain a browser takes, for this name, valid for more than 14 days |
| CAA | The records of change 4, with this vault's account. The text says that DNSSEC was not checked (SCR-021) |
| Port 443 | That connection came through at all. Many home networks reach their own public name only from outside; here the name is the edge's, so the test holds (*worked out*) |

### 7. B3.1, B5.13, B11.6

- `vault-core`, filesystem: add "`/data/tls`".
- "ACME: `instant-acme` with TLS-ALPN-01" becomes "ACME: TLS-ALPN-01. For the web name in `vault-core`; for the public sites, when they are built, by `edge-public`, with the key in `edge-keyd` (INV-2)."
- T48 is split by its card, [T48](../plan/tasks/T48.md).

## Where this and SCR-082 meet

SCR-082 as accepted. **No difference is left.**

| Point | SCR-082 | Here |
|---|---|---|
| Names | `web_name`, beside `mail-api.<domain>` (1.1) | The same |
| The proposal | "`init` proposes `mail.<domain>`" | The same |
| A browser without a device certificate | Only on `:8444` (1.2) | The same |
| The key at a renewal | "It stays the same at a renewal" (1.3) | The same |
| Before the first certificate | The port is open, answers the challenge "**and nothing else**" (1.2, 1.3) | The same |
| CAA | Both records; "`doctor` fails without them" | The same, and the same example |
| Which card fetches and renews | T48a1 and T48a2, "Not T20c5" | The same |
| **The browser that stays signed in** (1.10) | It has no longest life and ends after 30 days without a visit. Whoever gets a certificate for the name can take the stored keys "each time the page is opened" | So change 5 weighs more than for a page that forgets, and an expired certificate shuts these members out (change 3) |
| **`edge-gate` in tailnet mode** | It runs there too when a web name is set (1.1), against B3.1's "In tailnet mode `edge-gate` does not run" | Needed: the authority must reach port 443. `init` says that the page opens a port to the Internet. T39's card has it |
| `edge-gate` on `:8444` | A PROXY header first (1.4) | The listener reads it before step 1, also for the authority's connection |

## Options for who holds the certificate

| | Cost |
|---|---|
| **`vault-core` (recommended)** | A second use of the process that opens the databases; outbound calls to the authority |
| `edge-public` gets it and hands it over | The edge would answer the challenge for the members' name every time: the right to do so would be ordinary, and the CAA line would name the edge's account |
| The operator renews by hand | No code. Fails some night. Usable for the first weeks |

*Judgment*, high confidence. What would change it: an authority that validates by a persistent DNS record (*recalled*: under discussion), which would remove the challenge.

## Tests

1. Through a real `edge-gate` process and a test authority (which one: G3): first order, renewal, and the public key is the same before and after.
2. `acme-tls/1` with no open order; with another name; together with `h2`: closed without a byte. An ordinary connection before the first certificate: closed. After the last one has expired: served, and the alert is there.
3. Packets at the gate during 1: it holds no key and links no TLS (T39's INV-13 test stays as it is).
4. A certificate of 42 days is refused. One of 43, 45, 64 and 90 days, each renewed at the first try with every offset: never below 14 days left. A renewal that fails for days: the old certificate is served; the number of orders stays below the limit; one line a day.
5. A returned chain over another key, for another name or expired is refused and the old one stays.
6. A crash at each step of the replacement.
7. `doctor` against an edge that shows a valid certificate over another key: FAIL.
8. Neither key and no part of one is in a log or an error; both files are 0600.
9. Without a web name: no key is made, no order, nothing on `:8444`.

## What it does not decide

The page, its login and its limits (SCR-066, SCR-082); the certificate of port 25 (a self-signed one is taken by most senders, *recalled*; T13d); MTA-STS and its site; which authority; the device CA (T38); the admin socket (T30f).
