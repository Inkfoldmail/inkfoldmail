# SCR-112: The key of `vault-core`'s listener for clients, in a test install

- Status: **proposed**, 2026-12-30. Nothing is built. **Disposable keys only, never real mail. Not reviewed by a human cryptographer.** `spec/SPEC.md` is not edited here
- Date: 2026-12-30
- Author: drafted for the CTO by an agent (Sonnet 5.6)
- Spec sections changed: B3.1, one sentence under the table (decision 5); B5.11, one paragraph on tailnet mode
- Accepted requests changed: SCR-074 (part 2, rule 6, and its worked list), SCR-033 (the working list of fields, and the sentence on certificates outside the file), SCR-088 (the position of the Directory's key on standard input)
- Contract files: none
- Protected parts touched: the cryptographic design (B0.9) is taken as touched: this request names the key, its type and the TLS of one listener. INV-13 is kept: `edge-gate` still only splices. INV-3 is read as SCR-088, decision 5, reads it: a server key of the vault's own opens no member's mail. No invariant changes, and none is read in a new way
- Human review needed: the CTO. The CEO: nothing new. It rests on two readings that are marked as not the CEO's word: that a test-only build with throwaway keys is no plain-key fallback (SCR-074, header), and the reading of INV-3 in SCR-088, decision 5
- Sources: OP-36 of card T20 (on the branch `378-cards-vault-intake` at `e43f742e`, not on `main`); SCR-033, 045, 055, 058, 059, 060, 070, 074, 079, 082, 083, 084, 088, 101 (on `main`); ADR-020 (proposed); cards T20, T28 (E-4), T31, T45, T51; `spec/SPEC.md` B1.2, B3, B3.1, B5.11, Appendix A; `spec/crypto.md`, K-43 and O-31; `crates/edge-keyd/src/unlock.rs` and `key.rs`, `crates/inkfold-config/src/fields.rs`, `crates/inkfold-evp/src/pinned.rs`, `crates/inkfold-testkit/src/install.rs` and `certificate.rs`

*Read* is in a file of this repository. *Worked out* is a step of logic. *Judgment* is an opinion. *Recalled* was not looked up. Nothing was run.

## Why

`vault-core` can be built as far as its start, and a client still cannot reach it over TLS. SCR-074, part 2, rule 6: "No key for clients is in this list: who makes it is open (O-31)". This is the one contract missing between "the vault starts" and "a client gets an answer over TLS" (OP-36).

**Ruled by the CTO, 2026-12-30** (given to the drafter; on no text of `main` before this one): for test installs only, under the feature `test-install`, a second item on standard input is the private key of the client listener, and its certificate stands in the signed configuration, as the link's key and certificate are handled today. A real install refuses to start until O-31 is settled, as before. *Refused:* all of it waits for O-31 and T38; then no test reaches a client before them.

## Decision 1: standard input of `vault-core`

The form is that of SCR-074, part 2, rule 6: each item is 4 bytes of length, big-endian, and then its bytes; then the end of the input. At most 16 items of at most 4,096 bytes, in one `Zeroizing` buffer.

| Item | What | Encoding | Size |
|---|---|---|---|
| 1 | the link's key, Ed25519 | PKCS#8, DER | 48 bytes as the harness writes it (*read*, `pkcs8`) |
| 2 | **the key for clients,** ECDSA P-256 (decision 4) | PKCS#8 (RFC 5958), DER, the curve named in the key's algorithm field (*recalled*) | not fixed; at most 4,096 |

- **Exactly two,** in this order, in both access modes. Fewer or more is a wrong count.
- **The key that signs the Directory** (SCR-088), when T17d adds it, is the **third** item. SCR-088, decision 5, calls it "a second item"; that changes here.
- *Why before the Directory's:* this one is likely built first (*judgment*), and no program reads either yet.

## Decision 2: the field `client.certificate`

| Field | Form | Who reads it |
|---|---|---|
| `client.certificate` | a string of lower-case hex digits, an even number of them: one certificate in DER, 1 to 4,096 bytes. **Optional** in the table `client` | `vault-core` |

- **What `inkfold-config` checks:** the hex and the two bounds, else `Value`. The DER is not looked into, as for the two certificates of the link (*read*, `fields.rs`). `ed25519::usable` checks a raw Ed25519 public key and nothing about a certificate, so it is not used here. The crate gets no certificate parser and no TLS library: `edge-gate` links it.
- **The upper bound is new** (*judgment*): the link's certificates have none but the file's.
- **Absent:** the file is good. `vault-core` of a test install refuses it with `Value` when it takes its fields (step 2). So is a file without the table `client`. A release reads no certificate and refuses at step 6 as before. So a real install needs no certificate that nobody can make yet.
- **The `Budget`** of SCR-033, decision 1: 2 items more, so the largest working list goes from 330 to 332 (*worked out*), below 512 and below the 2,048 of pull request 253, which is not on `main`.
- **This changes a ruling of SCR-033:** "Two certificates are left out: those of port 25 and of the vault's HTTPS, which a public authority renews." The certificate here is renewed by no authority: a client pins its key (decision 6; SCR-079, change 1). The sentence stays true for port 25 and for the web certificate of `web_name` (SCR-079).
- **The certificate of a test install** has the form of SCR-084, decision 4: version 3, no extension, a filler in the place of its signature, which no client of ours checks. What the harness's `certificate()` writes today names Ed25519 as the signature's algorithm whatever key it holds (*read*).

## Decision 3: the start, and what is refused

Each refusal is one constant line, a failure code, and no port opened (SCR-074: `listen` is step 8). No line, error or `Debug` has a byte of an item or of the key (INV-7). The order at step 6 is that of SCR-074, rule 7.

| Step | What is found | Line |
|---|---|---|
| 2 | no `client` table or no `certificate` in it; the field out of its form | that of `Value` |
| 6 | too many or too long items | as today's in `edge-keyd` |
| 6 | a cut item | the same |
| 6 | not two items, so also **a missing second item** | "not as many keys on standard input as the configuration needs" |
| 6 | an item that the library does not load, or a key of another kind for its place: item 1 is Ed25519, item 2 is ECDSA on P-256. P-384 is another kind, so the check is of the whole head of the `SubjectPublicKeyInfo`, not only of "ECDSA" | "a key on standard input is not of the kind for its place" |
| 6 | the link's key is not that of `link.vault_certificate` | as today's |
| 6 | **new:** the key for clients is not that of `client.certificate`, or the library cannot read the certificate. An answer "unknown" is a refusal too | "refusing to start: the key for clients is not that of the configured certificate" |
| 6 | **new:** the certificate for clients is past its end (`notAfter` before the vault's clock). See "For the CTO", 2 | "refusing to start: the certificate for clients has expired" |

**The key.** The bytes are read into the one `Zeroizing` buffer. The copy for the TLS library is made at its final size and given to it, as `edge-keyd` does; `edge-keyd`'s code says that the library wipes it (*read*, `key.rs`; not checked in the library). The loaded key lives in the library's memory and has no `Debug` of ours. **The program writes it to no file and no log.** Step 1 of SCR-074 gives `vault-core` no core file and no dump, and does not lock its memory, so the host's swap is not covered.

**A release** (no `test-install`) reads nothing and ends with "this version has no way to unlock its keys" (SCR-074, rule 1).

**The key serves nothing else.** SCR-055, condition 3: the link's keys are used for nothing else, "not `wg0:8443`". A P-256 key cannot be a link key, which is Ed25519 (*worked out*). If the CTO rules Ed25519, `vault-core` also refuses a key for clients that is its own link key or a pin of an edge.

## Decision 4: the TLS of the listener

| | |
|---|---|
| Version | **TLS 1.3 only** (`spec/SPEC.md:234`, A6; T51j, deliverable 1) |
| Provider | `rustls` with `aws-lc-rs`, as ruled for the workspace (T51j) |
| Key exchange | the provider's groups, with X25519MLKEM768 preferred (`spec/SPEC.md:1410`). A test reads the group that was negotiated |
| Signature | ECDSA P-256 with SHA-256. B5.11 names ECDSA P-256 for device certificates, and SCR-079 takes it for the web key ("For the CTO", 1) |
| Resumption, early data | none: no tickets, no session store, as on the link (SCR-055, condition 2). One rule less to think about when a key is replaced |
| Client certificate | not asked for in tailnet mode. Who the caller is stays the token and proof of SCR-045 and SCR-060 |
| SNI, ALPN | the vault looks at neither and sets no ALPN list (*judgment*) |
| Key logging | off |

The handshake runs in the connection's own task and has a deadline (card T20, "The listener is handed in"; the number is T20c5's).

**Access mode.** In **tailnet** mode this listener is `client.listen`. In **public** mode B5.11 wants a device certificate "before it reads any HTTP byte", which needs T38. Until T38 is built, `vault-core` of a test install in public mode makes all the checks above and **does not open `client.listen`**; it logs one constant line. It never serves a public client without that check ("For the CTO", 4). The web listener of SCR-082 (`client.web_listen`, `:8444`) has a key of its own (SCR-079) and is not part of this request.

**What a client pins.** `spki` is the SHA-256 of the DER `SubjectPublicKeyInfo` of the key in `client.certificate` (B5.10; SCR-070, decision 2; the exact bytes: "For the CTO", 5). The client refuses any other key and checks the handshake signature with that key. It trusts no name and no date (T51j, deliverable 1: "the names and dates of the certificate are not what is trusted"). The keys are new in each run, so ADR-020's refusal of published test keys is not touched.

## Decision 5: the port

*Read:*

- B3.1, row `vault-core`: "tailnet 443 or `wg0:8443`". B5.11 says of tailnet mode only that the API listens "only on the private network", and names no port there.
- The deployment card T45c publishes 8443, 7443 and 8444 on the WireGuard address.
- `client.listen` is already a signed field with a port (SCR-033).
- The base address has no port when it is 443 (SCR-070, `base`), and card T20 makes `htu` from `client.api_name` alone. The invite of SCR-101's example has `port=443`.
- B3.1: `vault-core` has "no capabilities". SCR-074, step 3, binds a port below 1024 before the sandbox for edge processes only. T28, E-4: "settle it in T20d3's card".

| Option | Cost |
|---|---|
| **(a) (recommended, medium) `vault-core` listens on what `client.listen` says, 8443 in our files. In tailnet mode the client dials 443, and the deployment maps the private network's 443 to that port** | No capability. The base address, `htu` and `port=443` stay. The mapping is work of the deployment, and T45c does not have it |
| (b) `vault-core` binds 443 itself | `NET_BIND` and step 3 of SCR-074 for `vault-core`, against B3.1's "no capabilities" |
| (c) Clients dial 8443 | The base address, the invite and `htu` carry `:8443`; `client.api_name` no longer gives the base address alone, and public mode dials 443 all the same |

This is not decided here ("For the CTO", 3).

## Text the spec gains

**B3.1, under the table** (if 5 is (a)):

> `vault-core` binds no port below 1024. Where clients dial 443 on the private network, the host or the container maps it to the port of `client.listen`.

**B5.11, under "Tailnet mode":**

> The vault shows a certificate of its own, and a client trusts it by the pin of its key (B5.10), not by its name or dates. TLS 1.3 only, without resumption. In a test install the key comes on standard input and its certificate is `client.certificate` of the signed configuration; a release refuses to start until the vault's keys at rest are settled.

## Changes to accepted requests

- **SCR-074, part 2, rule 6,** the row of `vault-core` becomes: "the link's key, then the key for clients, both PKCS#8. The key that signs the Directory joins with T17d (SCR-088) as the third." The sentence "No key for clients is in this list: who makes it is open (O-31)" is replaced for test installs; who makes it in a release stays open (O-31).
- **SCR-033,** the working list: the row of decision 2 here; and its sentence on the two certificates, as decision 2 says.
- **SCR-088,** decision 5: "a second item" is the third.

## Tests owed

| Test | The fault it must notice |
|---|---|
| Configuration: `certificate` absent is good for `load`; upper case, an odd count, empty and 4,097 bytes are `Value`; the largest working list with it loads | a field that is not checked, or a budget that breaks |
| One item, three items, the two swapped | a wrong count or order taken |
| Item 2 of Ed25519, P-384 or RSA | another key type served |
| Another P-256 key; a certificate of junk | a listener that shows a certificate which it cannot sign for |
| A certificate past its end (if "For the CTO", 2, keeps it) | as the ruling says |
| In each refusal: nothing listens on `client.listen`, and no byte of either key is in any output (markers planted) | a port before the keys; a key in a log |
| A right pin gets an answer over TLS; a wrong pin does not; a TLS 1.2 client does not; a second connection is a full handshake; the group is X25519MLKEM768 | the settings of decision 4 |
| Public mode: nothing listens on `client.listen` | a public client served without its certificate |
| The release build refuses at step 6 with anything on standard input | the test seam in a release |
| After the harness's run no file of the install holds either key | a key written to disk |

## Effects elsewhere: the cards

| Card | What |
|---|---|
| the next part of T27c (not written; T27c3 is in pull request 264) | the field `client.certificate` |
| **T20c5** (outline) | the TLS listener, the second item and its checks. Its wait for T38 then holds for the public part only. It needs a full card |
| T20d1a | step 6 says "one item"; it becomes two, or T20c5 adds the second. Whoever merges first says which |
| **T31a2** | the harness makes the key and its certificate, gives the second item and plants its search. Today it writes `access = "public"`, `client.listen = "127.0.0.1:8444"` and `public.gate_listen = "127.0.0.1:8443"`. For the listener to open, the card needs tailnet mode and a port that is not the gate's, and says what that changes in the runs of `edge-gate` and `edge-public` |
| T28e3 | the filter lets `vault-core` bind, listen and accept on `client.listen` |
| T51j | a test dials a loopback address while the base address stays `https://mail-api.example.org`: its file or its test needs the address to connect to |
| T45c | the mapping of decision 5, if (a) |

**SCR-111** (proposed, on the branch `383-card-t12c2`, not on `main`) adds sentences on the certificate file of **port 25** to the same passage of SCR-033. It leaves that certificate outside the signed file and says nothing of the vault's, so the two do not reword each other (*read*).

## For the CTO

1. **The key type.** *a)* ECDSA P-256. B5.11 and SCR-079 use it, and the system TLS of native apps and browsers takes it (*recalled*; not checked). Cost: the harness needs a P-256 key generator. *b)* Ed25519, as the link has it: the harness has all of it today; whether the system TLS of each app platform takes such a server key is not checked. **Recommendation: a**, medium. O-31 still sets the real type of K-43.
2. **An expired certificate.** The task of this request says refuse to start, and the text above does. *But* the link does not look at dates (SCR-083), no client of ours does (T51j), and the CTO's ruling says "as the link's". Refusing needs a reader of the dates in `vault-core`, which `rustls` does not give (*recalled*): a small DER walk of our own, with a `Budget` and a fuzz target, or a new crate. *a)* Do not look at dates: drop the last row of decision 3. *b)* Keep it. **Recommendation: a**, medium.
3. **The port.** Decision 5. **Recommendation: a**, medium.
4. **Public mode before T38.** *a)* No client listener, one line, the rest runs. *b)* Refuse to start. **Recommendation: a**: a test install in public mode still runs the link and the gate's side of its tests.
5. **The bytes of `spki`.** SCR-070 says "the SHA-256 of the vault's public key". *a)* Over the DER `SubjectPublicKeyInfo`, which the word means. *b)* Over the raw key bytes. **Recommendation: a**, high.
6. **Session resumption and early data** (decision 4). *a)* Neither. *b)* Tickets, for a shorter handshake on a phone. **Recommendation: a**, medium: a measured need can change it.
7. **ALPN and SNI.** *a)* The vault sets no ALPN list and looks at no SNI. *b)* It offers `http/1.1` alone and closes a wrong name. **Recommendation: a**, medium: one listener, one protocol, and the client pins the key.
8. **Dependencies, at G3; none is granted here.** T20c5 would ask `rustls` 0.23.49 (in `Cargo.lock`) and `tokio-rustls` 0.26.6 (not in it) for `vault-core`, with their lines in `xtask/layers.txt`. With 1 (a), `inkfold-testkit` would also ask for a key generator: `aws-lc-rs`, which is in the lock file (*judgment*: no new package).

## What this does not decide

Where the key lies in a release, and who makes it (O-31); the public mode's device certificates (T38); the web certificate (SCR-079); the real login of a client (T22d4). Nothing here is for real mail.

## Not checked

Nothing was run. SCR-045, 058, 059, 060, 070, 082, 083 and 101 and ADR-020 were read in parts or through searches, not whole; of SCR-079 and 084 some long lines were read cut. Whether `rustls` loads a P-256 key of each PKCS#8 form, gives the `SubjectPublicKeyInfo` of a loaded key, and accepts a certificate with a filler signature of another algorithm is not checked: T20c5 and T31a2 show it, and stop if it cannot. How a client on the private network reaches a port that is published on the WireGuard address was not looked at.
