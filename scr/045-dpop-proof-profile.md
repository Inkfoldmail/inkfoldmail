# SCR-045: The DPoP proof profile

- Status: accepted by the CTO under the CEO's delegation on 2026-12-29, after one Fable 5.2 check ("accept after
  fixes"), the drafter's fixes with the CTO's rulings, a Fable 5.2 read of that diff ("accept") and the CTO's read of
  the whole text. The lines for `xtask/layers.txt` below are accepted with it. Not reviewed by a cryptographer: B6.9
  stays owed before real mail. `spec/SPEC.md` is not edited here: the block below is the text B5.7 gains. Amended on
  2026-12-29 after the Fable review of pull request 42 (the key at step 2; the limits fixed with the cache), with a
  second Fable read of that diff done on 2026-12-29 ("accept"). The wording of tests 13, 24 and 25 and the one note on
  comparing the keys at step 2 that followed are the checker's own words.
- Date: 2026-12-29
- Author: CTO (Fable 5.2), drafted by an agent (Opus 5.6)
- Spec sections changed: B5.7, "Devices and tokens", one added block. No sentence is changed or removed
- Protected parts touched: B0.9, "the cryptographic design in B6.1–B6.8", because B6.5 says nothing on how strict an
  Ed25519 check is and decision 5 says it for this one signature; and "JSON strictness and the error model (B5.6)",
  because decisions 3 and 8 apply its rules to a proof. The text lands in B5.7, which B0.9 does not list
- Human review needed: the CTO accepts it under the CEO's delegation (`CLAUDE.md`, the SCR rule), after a Fable 5.2
  check. B6.9 lists "the DPoP profile", so that review stays owed before real mail. **Not reviewed by a cryptographer**
- Sources: the draft of card T22 (branch `48-card-t22`, which is local), OP-1 to OP-5, OP-9 and OP-14; the CTO's fact
  sheet on T22a, 2026-12-29; `spec/SPEC.md` B0.9, B1.2, B5.6, B5.7, B6.5, B6.9, B10.1 and B11.6; SCR-027; SCR-037 part
  1, group A, and part 2, group H; `crates/inkfold-wire` on `main` at `2f77901`; `plan/status/T02a.md`; `spec/crypto.md`
  (draft), 4.17 and O-35; finding AF-25; RFC 9449, RFC 7515, RFC 7638, RFC 8037, RFC 4648 and RFC 8032, placed with this
  request under `vectors/third-party/dpop/`; RFC 7517, 4, RFC 7519, 2, and RFC 3986, 6.2.2 and 6.2.3, read and not
  placed; the Fable 5.2 check of this request, 2026-12-29, and the CTO's rulings on it; the source of `ed25519-dalek`
  3.0.0, `subtle` 2.6.1 and `serde` 1.0.230

## Summary

B5.7 asks for a DPoP proof with every request and does not say exactly what a proof is. Two engineers would accept
different ones. This request fixes the members of a proof, how each is written, how it is checked, in which order, and
the name of each refusal. It adds no algorithm and no key.

*Observed* marks what was read in a file; words in quotation marks are copied from it. *Worked out* marks a sum, which
is shown. *Judgment* marks an opinion. A sentence of an RFC is quoted with its section. The decisions
were recommendations until this request was accepted; the options stay as the record of what was weighed.

## The problem

*Observed*, B5.7:

> Every request carries a DPoP proof (RFC 9449): a JWS signed with `EdDSA` by the device key, bound to the token by
> `cnf.jkt`, with a private claim `bh` holding the SHA-256 of the request body, and a `DPoP-Nonce`.
>
> The server keeps a `jti` cache for 120 s, sharded per account. On overflow it demands a fresh nonce.

| Missing | Decision |
|---|---|
| How `bh`, a hash, is written as text, and what it is without a body | 1 |
| Whether the hash of the access token, `ath`, is needed | 2 |
| Which members a proof has, and what happens to others | 3 |
| What a missing or wrong nonce gives | 4 |
| How strict the Ed25519 check is | 5 |
| How old a proof may be. The 120 s is the life of the cache | 6 |
| How the URL is compared | 7 |
| Whether one value may have several spellings | 8 |
| What T22a does not settle | 9 |

## The decisions

### 1. `bh` is unpadded base64url, and it is always there

**`bh` is the base64url text, without padding, of the 32 bytes of the SHA-256 of the request body. The body is the bytes
of the content as the client sent them, after HTTP's own framing is taken off and before any content coding is undone. A
request without a body has the hash of no bytes. `bh` is never left out.**

- *Why this text form.* RFC 9449, 4.2, writes its own hash so: "The value MUST be the result of a base64url encoding (as
  defined in Section 2 of [RFC7515]) the SHA-256 [SHS] hash of the ASCII encoding of the associated access token's
  value." One encoder then serves `ath`, `bh` and the thumbprint (*judgment*).
- *What the body is.* B5.7 says "the request body" and no more. That content coding stays on is *judgment*: the device
  signs what it sends, and nothing is unpacked before the hash is checked.
- *Why always.* An optional `bh` would need a rule for when it may be missing, and that rule could be got wrong
  (*judgment*).
- *That a proof may hold it.* RFC 9449, 11.7: "additional information to be signed can be added into DPoP proofs."
- *Computed:* for no body, `bh` is `47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU`.
- *Worked out:* 32 bytes are 256 bits. 256 / 6 is 42 with 4 bits left, so the text has 43 characters.

| Option | For an engineer | For a later version |
|---|---|---|
| **(a) Unpadded base64url, always there (recommended)** | One encoder for three values, no special case | Another hash needs another claim name |
| (b) Hexadecimal | A second encoding in one object, and 64 characters | The same |
| (c) (a), but left out when there is no body | A case for "no body", and a downgrade to test | Making it required later refuses old clients |

*Judgment*, high confidence. What would change it: a decision that uploads carry no `bh`, which changes B5.7.

### 2. `ath` is required

**Every proof that T22a checks has `ath`: the unpadded base64url of the SHA-256 of the access token, over the bytes of
the token as it stands in the `Authorization` field, without the scheme and the spaces after it. T22a has no form
without it.**

- *It is not our choice.* RFC 9449, 7: "The DPoP proof MUST include the ath claim with a valid hash of the associated
  access token." B5.7 names `cnf.jkt` only, and Appendix A has "9449 M".
- *What it adds to `cnf.jkt`.* The same section: "Without the ath field to bind it, a captured signature applied to AT1
  could be replayed with AT2 instead, changing the rights and access of the intended request."
- *Calls that have no token yet* (login, refresh and others) are T22's OP-9. They are refused by T22a, because it has no
  way to accept them.

| Option | For an engineer | For a later version |
|---|---|---|
| **(a) Always required (recommended)** | One shape | The calls without a token need a second entry, with a list of their own |
| (b) Optional, and the caller says whether there is a token | One flag, which can be set wrongly | The door for OP-9 is open before anyone has listed those calls |
| (c) Not used, `cnf.jkt` only | One claim fewer | Breaks the MUST above |

*Judgment*, high confidence. What would change it: nothing for calls with a token.

### 3. The members of a proof are a closed list

**A proof has exactly the members of the two tables below, and each object has each of its members once. Anything else
is refused, `crit` and `kid` among them. Order and JSON white space are free, because the signature covers the bytes as
sent.**

| Protected header | Value |
|---|---|
| `typ` | the string `dpop+jwt` |
| `alg` | the string `EdDSA` |
| `jwk` | an object with `kty` = `OKP`, `crv` = `Ed25519`, and `x` = the 32 bytes of the device key in unpadded base64url, and no other member |

| Claim | Type | Value |
|---|---|---|
| `jti` | string | not empty; no longer than the caller's limit |
| `htm` | string | the method, compared byte for byte |
| `htu` | string | the URL (decision 7) |
| `iat` | whole number | seconds since 1970 (decisions 6 and 8) |
| `ath` | string | decision 2 |
| `nonce` | string | decision 4 |
| `bh` | string | decision 1 |

Strings are compared after JSON escapes are decoded and in no other way: no change of case, and no `application/` in
front of `typ`.

*Observed*, for the list:
- RFC 9449, 4.2, names `typ`, `alg` and `jwk` for the header, and `jti`, `htm`, `htu` and `iat` for the claims. `ath`
  and `nonce` are from the same section.
- RFC 8037, 2: 'The parameter "kty" MUST be "OKP".' On `d`, the private key: "This parameter MUST NOT be present for
  public keys."
- RFC 8037, 3.1, defines the algorithm name: 'algorithm "EdDSA" is defined here'.

**This is stricter than the RFCs in three places here: unknown members, `typ`, and the members of `jwk`. Decisions 5, 7
and 8 have three more: small order, `htu` without normalising, and `iat` as a whole number. All are on purpose.**

- *Unknown members.* RFC 7515, 4: "all Header Parameters not defined by this specification MUST be ignored when not
  understood." RFC 9449, 7.2, says of claims: "JWT [RFC7519] says to ignore unrecognized claims". We refuse both. RFC
  9449, 4.2, lets a profile add members: "A DPoP proof MAY contain other JOSE Header Parameters or claims as defined by
  extension, profile, or deployment-specific requirements." Our profile adds `bh` and no more. B5.6 has
  `deny_unknown_fields` for the API behind it. Only our own clients sign these proofs: a general RFC 9449 client has no
  `bh` and is refused in any case. So no foreign client is shut out by this rule (*judgment*).
- *`typ`.* RFC 7515, 4.1.9: "all media type values, subtype values, and parameter names are case insensitive", and a
  recipient treats a value without a slash "as if "application/" were prepended". RFC 9449, 4.3, asks for less freedom:
  "The typ JOSE Header Parameter has the value dpop+jwt." We take that sentence as it is written.
- *Extra members of `jwk`.* RFC 7517, 4: "Additional members can be present in the JWK; if not understood by
  implementations encountering them, they MUST be ignored." We refuse them, `kid`, `use` and `alg` among them, for the
  same reason as other unknown members.

**The algorithm.** `EdDSA` with an Ed25519 key is the only one. `none`, `ES256` and another case of the letters are
refused. RFC 9449, 4.3, allows this: an algorithm must be one that "is acceptable per local policy".

**The examples of RFC 9449** (B11.6, T22: "RFC 9449 examples"). *Observed*: figures 4 and 14 show `"alg":"ES256"`. The
four proofs of figures 2, 5, 7 and 13 were decoded by a script, and the header of each has `ES256` with a `P-256` key.
So none can be accepted under B5.7. They are used in three ways, and no `ES256` code is written, not even in a test:
1. Each of the four proofs is **refused as `Algorithm`**. Nothing before that line stops them: each part has the one
   spelling of decision 8 and each signature has 64 bytes (*computed*), and the values in `jwk` are all strings.
2. The token of figure 13 gives the `ath` of figure 14 through our encoder. *Computed:* it does,
   `fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo`.
3. The `htm` and `htu` of figure 14 match the request of figure 13 through our comparison.

RFC 8037, Appendix A, then shows that our signature check and our thumbprint are right.

| Option | For an engineer | For a later version |
|---|---|---|
| **(a) A closed list (recommended)** | Two types with `deny_unknown_fields` | A new member needs a server that knows it before a client sends it |
| (b) Ignore unknown members, as the RFCs say | The same types without the attribute, against the rule of `inkfold-wire`. `crit` needs code of its own | New members can be sent early, and an old server passes over them in silence |
| (c) (b) for claims, (a) for the header | Two rules in one object | Mixed |

*Judgment*, medium confidence for unknown members, high for the algorithm. What would change it: a client that we do not
write.

### 4. A nonce is in every proof

**Every proof has `nonce`, and it must be one of the nonces that the caller says are valid now. A missing nonce, a wrong
nonce and an empty list of valid nonces all give `FreshNonce`: the proof is not accepted, and the client is to be given
a new nonce. No nonce that was valid before the `jti` cache was lost may be valid after it.**

- *Observed*, B5.7: "Every request carries a DPoP proof … and a `DPoP-Nonce`."
- *Observed*, RFC 9449, 11.3: "A server MUST NOT accept any DPoP proofs without the nonce claim when a DPoP nonce has
  been provided to the client." And 8, which 9 applies to a resource server: the authorization server "MUST reject the
  request" if the nonce "does not exactly match" a recent one.
- *How 9 applies it:* "They provide the nonce using the DPoP-Nonce header in the same way that authorization servers do
  as described in Sections 8 and 8.2."
- *The last sentence* closes a restart, and it is the caller's to keep ("What the caller must do"). The cache is in
  memory. After a restart it is empty, and a proof of a few seconds before would pass a second time if its nonce were
  still valid (*judgment*, from decision 6).
- *A nonce may be used many times.* RFC 9449, 11.1: "it is acceptable for clients to use the same nonce multiple times".
  The `jti` stops the replay.
- *`FreshNonce` comes after every other check of the claims.* So a client is told to try again only when a new nonce, a
  new `jti` and a new `iat` are all it needs (*judgment*).

| Option | For an engineer | For a later version |
|---|---|---|
| **(a) In every proof (recommended)** | One rule. The first request of a client costs one more round trip | T22b chooses how nonces are made, and T22a does not change |
| (b) Only after the server has sent one | The module must know what each client was sent | A downgrade to watch for |
| (c) None, only `iat` and `jti` | Less code | Breaks B5.7, and a restart opens a window for replay |

*Judgment*, high confidence. What would change it: a change of B5.7.

### 5. The signature is checked strictly, with the registered key

**The signature is Ed25519, checked by `VerifyingKey::verify_strict` of `ed25519-dalek`, over the first part of the
proof, the dot and the second part, as they were received. The key is the 32 bytes that the caller has for the
registered device, and never the key in the header. The header's `x` must be the text of that key, and the thumbprint of
that key must be the `jkt` of the token.**

- **B6.5 asks for no strictness.** It says: "Ed25519 now." This decision is about the proof only. How strict the checks
  of the KeyBundle, the device list and the edge seal are stays open (T33, OP-6), and B6.5 keeps its words.
- *What strict means here.* *Observed* in the source of version 3.0.0, `src/verifying.rs`:
  - all its checks refuse a scalar `s` that is not reduced;
  - `verify_strict` also refuses an `R` or a public key of small order. Of such a key the source says: "A weak public
    key can be used to generate a signature that's valid for almost every message."
  - the source calls the method "technically non-RFC8032 compliant", because it refuses more. RFC 8037, 3.1.2, wants
    "the verification algorithm defined in [RFC8032]".
- *Compared with RFC 8032, 5.1.7* (both read, neither run): the strict check refuses every signature that the RFC
  refuses, uses the equation without the factor 8, which the RFC calls "sufficient, but not required", and refuses in
  addition an `R` or a key of small order. An honest signer makes neither.
  - *One exception, on the key and not on the signature.* RFC 8032, 5.1.3, refuses a `y` that is not below p: "If the
    resulting value is >= p, decoding fails." The source of `from_bytes` says that it follows ZIP-215 there and that the
    criteria of RFC 8032 "are currently unsupported". The key is the registered one, so this belongs to what may be
    registered, which is not decided here.
- *Cost.* An honest signer loses nothing (*judgment*, for the cryptographer to confirm).
- *Whose key.* RFC 9449, 4.3, checks the signature "with the public key contained in the jwk JOSE Header Parameter".
  Here the header's key must equal the registered one before the signature is checked, so it is the same key. Taking the
  caller's copy means that no mistake in the comparison can let a stranger's key in (*judgment*).
- *The thumbprint.* RFC 8037, 2: 'the three public key fields are included in the hash input in lexicographic order:
  "crv", "kty", and "x".' RFC 7638, 3: "with no whitespace or line breaks before or after any syntactic elements". So it
  is the unpadded base64url of the SHA-256 of `{"crv":"Ed25519","kty":"OKP","x":"<the key>"}`. RFC 9449, 6.1, fixes
  SHA-256 for `jkt`.
- *A stored key that cannot be used*, because it is no point or is weak (`is_weak`), is an error of our own store. It is
  not a refusal, and the client must not be told that its proof was wrong.
- *A replay does not depend on this.* The cache goes by `jti`, so a second valid signature for the same claims is still
  a replay.

| Option | For an engineer | For a later version |
|---|---|---|
| **(a) `verify_strict` (recommended)** | One call. The published examples of RFC 8037 are to pass it (test 1) | Loosening later refuses no client |
| (b) `verify` | One call | Tightening later could refuse a signature that passed before |
| (c) Checks of our own | Cryptography by hand | Ours to keep |

*Judgment*, medium confidence. What would change it: the cryptographer of B6.9, or a platform whose signatures the
strict check refuses. AF-25: "Apple's Secure Enclave cannot hold" an Ed25519 key, so clients there sign in software.
That is not changed here.

### 6. A proof never outlives its entry in the cache

**A cache is made with two limits in whole seconds: how old a proof may be, and how far ahead its time may lie. Their
sum is at most 120. Limits with a larger sum cannot be made. The two limits are fixed when the cache is made and hold
for its life; no call gives them. With `now` the later of the time given in this call and the latest time given to this
cache in any earlier call, whatever that call's outcome: a proof is too old if `now` − `iat` is more than the first
limit, and too far ahead if `iat` − `now` is more than the second. An entry is made with that `now` as its time. It
counts while `now` − that time is at most 120, and it is dropped only when it no longer counts by this rule.**

*Worked out*, for a proof first accepted when `now` is *t*, by a cache made with age limit *A* and limit ahead *F*,
which hold for every call:

| Step | Value |
|---|---|
| The largest `iat` accepted at *t* | *t* + *F* |
| The last second at which that proof is young enough | *t* + *F* + *A* |
| The last second at which its entry counts | *t* + 120 |
| The entry covers the proof when | *F* + *A* ≤ 120 |

At *F* + *A* = 120 both end in the same second, and both count that second, so no second is left open.

- *Why.* The only number in the spec is B5.7's: "keeps a `jti` cache for 120 s". RFC 9449, 11.1: "servers MUST only
  accept DPoP proofs for a limited time after their creation (preferably only for a relatively brief period on the order
  of seconds or minutes)." On time ahead: "the server MAY accept DPoP proofs that carry an iat time in the reasonably
  near future".
- *The two numbers stay the caller's*, who chooses them once, when it makes the cache. The crate has no default.
  **Starting values: 60 and 60** (*judgment*: no source gives them; both directions alike, and together the 120 of
  B5.7).
- *Why the later time.* If the clock were set back, a proof whose entry had gone would be young again (*judgment*). Two
  shorter readings leave that open: an entry made with the time given instead of `now` ends too early, and a latest time
  that a refused call does not keep lets a dropped entry's proof come back. Tests 13 and 24 have both.
- *Cost.* A device whose clock is wrong by more than the limits is refused, and a new nonce does not help it. If the
  server's clock jumps ahead and is corrected, the account is refused until the time catches up or the process restarts.

| Option | For an engineer | For a later version |
|---|---|---|
| **(a) The rule on the sum (recommended)** | One check when the limits are made | The numbers change without a change of the wire |
| (b) Two fixed numbers in the crate | A little less | A change of code to change a number |
| (c) No use of `iat`; the server's time inside the nonce, which RFC 9449, 11.1, allows | A nonce with a format and a MAC, so a key and a label (B6.2) | Helps devices with wrong clocks |

*Judgment*, high confidence for the rule, low for 60 and 60. What would change them: measured clock errors of real
devices.

### 7. `htu` is compared as bytes

**`htu` and the URL of the request are each cut at the first `?` or `#`. What is left must be equal byte for byte.
Nothing is parsed and nothing is normalised. The caller gives the URL.**

- *Observed*, RFC 9449, 4.3: "The htu claim matches the HTTP URI value for the HTTP request in which the JWT was
  received, ignoring any query and fragment parts."
- **We do not follow one SHOULD.** The same section: "To reduce the likelihood of false negatives, servers SHOULD employ
  syntax-based normalization (Section 6.2.2 of [RFC3986]) and scheme-based normalization (Section 6.2.3 of [RFC3986])
  before comparing the htu claim." Its reason is false refusals, not safety. Our clients take the address from our
  server and can write it the same way. A URL parser in this place is code that an attacker reaches (*judgment*).
- *What the client must do:* use the address as the server gives it, and sign the path exactly as it sends it.
  `https://a.example` and `https://a.example/` are two different texts.
- *Where the caller takes its own address from* is ruling 5.
- **The query is not signed.** A proof says nothing about it, so whoever could change a request could change its query.
  See ruling 2.

| Option | For an engineer | For a later version |
|---|---|---|
| **(a) Bytes after the cut (recommended)** | Two searches and one comparison | Normalising later refuses no client that passes today |
| (b) Normalise first, as the RFC suggests | A URL parser, which needs a crate, and rules for each part | Going back would refuse clients |
| (c) (a), and refuse an `htu` that has a `?` or `#` | One check more | Loosening is possible |

*Judgment*, medium confidence. What would change it: a proxy that must rewrite paths, or a client library that spells
the URL another way.

### 8. One value has one spelling

**Base64url in a proof has no padding, no white space and no character outside the alphabet. A length that no bytes can
have is refused, and so are last bits that are not zero. `iat` is an unsigned whole number: no sign, no fraction, no
exponent. The JSON of the header and of the claims obeys the four sentences of SCR-027.**

- *Observed*, RFC 7515, 2: "with all trailing '=' characters omitted (as permitted by Section 3.2) and without the
  inclusion of any line breaks, whitespace, or other additional characters." Its Appendix C: "if the length mod 4 is 1,
  the input is malformed." The alphabet is that of RFC 4648, 5. Its 3.3: "Implementations MUST reject the encoded data
  if it contains characters outside the base alphabet".
- *The last bits.* A text of 86 characters has 516 bits for the 512 of a signature, so 4 are left over. If they could be
  anything, one signature would have 16 texts (*worked out*: 86 × 6 = 516; 516 − 512 = 4; 2⁴ = 16). That they must be
  zero follows RFC 4648, 3.5: "These pad bits MUST be set to zero by conforming encoders", and "decoders MAY chose to
  reject an encoding if the pad bits have not been set to zero."
- *Our own values are never decoded from the proof.* `x`, `ath` and `bh` are compared as texts with our own encoding. So
  the decoder runs over the three parts of the proof only.
- *`iat`.* SCR-027 (accepted): "a negative value for an unsigned field, and a number written with a fraction or an
  exponent are refused." JWT is wider: RFC 7519, 2, says of a time "that non-integer values can be represented". (That
  sentence was read for this request. RFC 7519 is not placed.)

| Option | For an engineer | For a later version |
|---|---|---|
| **(a) One spelling (recommended)** | One more check in a small decoder | Loosening later refuses no client |
| (b) Take any last bits | One check less | Tightening could refuse a client |
| (c) A base64 crate | A new dependency, for G3 | The rules of that crate |

*Judgment*, high confidence. What would change it: a client library that cannot write whole seconds.

### 9. What T22a takes as given, and what waits for T22b

**T22a takes the valid nonces, all limits and the size of the cache from its caller. The two limits of decision 6 and
the size are given once, when the cache is made. It treats a nonce as a text without meaning. When the cache is full of
entries that still count, the proof is refused as `CacheFull`, which the caller answers as it answers `FreshNonce`, and
no entry is dropped. How a nonce is made, how long it lives, whose it is, how large the cache is, what frees it, and
proofs without a token are for a second request, before T22b.**

- *Observed*, B5.7: "On overflow it demands a fresh nonce." A fresh nonce alone frees nothing, because the entries still
  count (T22, OP-4). Refusing is the safe half: the account waits at most 120 s for the oldest entries to go.
- *Known cost,* for the second request to end: a client that is given a fresh nonce tries again at once and is refused
  again, until the oldest entries go. `CacheFull` stays a reason of its own so that the caller can add a wait.
- *What the second request has to respect.* RFC 9449, 8: "Nonce values MUST be unpredictable." And its 8.1 gives the
  syntax, `nonce = 1*NQCHAR`.
- *Leaning for T22b* (*judgment*, medium confidence, not proposed here): random nonces in memory, made anew at each
  start, one set for each account. When the cache is full, the older nonces of that account end, and the entries made
  with them can go. For that T22b may change the entries of the cache, which would have to hold their nonce, and the
  second request changes the sentence of B5.7 that no entry that still counts is dropped. The proof stays as it is.

| Option | For an engineer | For a later version |
|---|---|---|
| **(a) T22a takes them as input (recommended)** | T22a can be built and tested now | T22b adds the rest without a change of the proof. It may change the entries of the cache |
| (b) Decide all of it here | T22a waits for the design of tokens (O-35) | One request fewer |
| (c) Drop the oldest entry when full | Simple | A proof could pass twice. It is refused by INV-4 and by B5.7 |

*Judgment*, high confidence. What would change it: T22b finds that it needs something in the proof itself.

## The refusals, in order

The check stops at the first line that holds. RFC 9449, 4.3, leaves the order to us: "These checks may be performed in
any order." Two things about it are rules: **no claim is read before the signature holds, and the cache is asked last in
step 1**, so that nobody without the device key can fill it.

There are two steps, because `bh` is known only after the whole body. Step 1 runs before a byte of the body is read.
Step 2 takes the result of step 1, the hash of the body, and the standing of the device, looked up again (ruling 1). The
device must still have the key that the proof was checked with at step 1 (ruling 6). The two keys are compared as 32
bytes; nothing is decoded at step 2. Whether a device may ever change its key under its id is not decided here; line 25
makes the check safe either way.

| # | Step | Reason | Refused when | Protects (B1.2) |
|---|---|---|---|---|
| 1 | 1 | `RevokedDevice` | the caller says that the device is revoked | INV-4: "non-revoked" |
| 2 | 1 | `UnknownDevice` | the caller knows no such device | INV-4: "registered" |
| 3 | 1 | `TooLarge` | the proof is longer than `Budget::bytes`. Also at 5 and 13, when the bytes, items or depth of the budget run out | INV-5 |
| 4 | 1 | `CompactForm` | not exactly two dots; a part that is not base64url by decision 8; a signature that is not 64 bytes. An empty part is the text of no bytes and passes this line | INV-5; INV-4 for one spelling (*judgment*) |
| 5 | 1 | `HeaderJson` | the header is not strict JSON, or gives a key twice | INV-5 |
| 6 | 1 | `HeaderShape` | the header is no object, or a member is missing, unknown or of another type; `jwk` is no object whose values are all strings | INV-4 (*judgment*: nothing is passed over in silence) |
| 7 | 1 | `Type` | `typ` is not `dpop+jwt` | INV-4: no other signed object is taken for a proof |
| 8 | 1 | `Algorithm` | `alg` is not `EdDSA` | INV-4 |
| 9 | 1 | `KeyForm` | the members of `jwk` are not exactly `kty`, `crv` and `x`, or `kty` or `crv` has another value. A private key (`d`) is refused here | INV-4 |
| 10 | 1 | `OtherKey` | `x` is not the text of the registered key | INV-4 |
| 11 | 1 | `TokenKey` | the thumbprint of the registered key is not the token's `jkt` | INV-4 |
| 12 | 1 | `Signature` | the strict check fails | INV-4 |
| 13 | 1 | `ClaimsJson` | the claims are not strict JSON, or give a key twice | INV-5 |
| 14 | 1 | `ClaimsShape` | the claims are no object, or a member other than `nonce` is missing, or one is unknown or of another type | INV-4 (*judgment*, as 6) |
| 15 | 1 | `Method` | `htm` is not the method | INV-4: the proof is for this call |
| 16 | 1 | `Url` | `htu` is not the URL | INV-4, the same |
| 17 | 1 | `TokenHash` | `ath` is not the hash of the token | INV-4, the same |
| 18 | 1 | `TooOld` | decision 6 | INV-4: the device signs now |
| 19 | 1 | `TooFarAhead` | decision 6 | INV-4, the same |
| 20 | 1 | `Jti` | `jti` is empty or longer than the caller's limit | INV-5 |
| 21 | 1 | `FreshNonce` | `nonce` is missing or is not valid now | INV-4: the device signs now |
| 22 | 1 | `Replay` | the `jti` has an entry that still counts | INV-4: one proof, one call |
| 23 | 1 | `CacheFull` | there is no room for an entry | INV-5 and INV-4 |
| 24 | 2 | `RevokedDevice` | the caller says, at step 2, that the device is revoked | INV-4, as 1 |
| 25 | 2 | `UnknownDevice` | the caller, at step 2, knows no such device, or the device's registered key is not the key of step 1 | INV-4, as 2 |
| 26 | 2 | `Body` | `bh` is not the hash of the body | INV-4: the proof is for this call |

- *What the caller must tell apart* is less: `RevokedDevice` (B5.6: `urn:x-inkfoldmail:error:deviceRevoked`), a fresh
  nonce wanted (21 and 23), and refused (all others). The finer names are for tests and counters. This request writes no
  HTTP status and no text for the wire.
- *A spent budget is a refusal here* (3), because the sender chose the length.
- *Two faults in one read:* within one read, the fault is the one that `inkfold_wire::read` reports.
- *A stored key that cannot be used* (decision 5) is found between 2 and 3. It is an error and has no line.
- *INV-7.* No reason carries text of the proof, the URL, a nonce, a `jti` or the token.
- *After 24, 25 and 26 the `jti` stays used.* A device that signed another body makes a new proof.
- *Lines 1 and 2 answer before the proof is read.* So the token is checked before T22a is called, and no sender without
  a valid token is ever answered `RevokedDevice` or `UnknownDevice` ("What the caller must do").
- *Numbers* cannot overflow: a difference that does not fit is a refusal as 18 or 19.

**The checks of RFC 9449, 4.3, against this table.**

| Check of 4.3 | Where |
|---|---|
| 1, one `DPoP` field | the caller. Two values joined by a comma fail as `CompactForm` |
| 2, a well-formed JWT | 4, 5, 6, 13, 14 |
| 3, all claims | 14, 21 |
| 4, `typ` | 7 |
| 5, `alg` | 8 |
| 6, the signature | 12 |
| 7, no private key | 9 |
| 8 and 9, `htm` and `htu` | 15, 16 |
| 10, the nonce | 21 |
| 11, the time | 18, 19 |
| 12, `ath` and the token's key | 17, 11 |

## The budget

**One `Budget` of `inkfold-wire` covers one proof.** T22a takes the length of the whole text out of `bytes` before it
decodes anything. Each of the two calls of `inkfold_wire::read` then takes the length of its decoded JSON, and its
items, as that function does today.

*Worked out:* a proof that is accepted has 3 + 3 items in the header and 7 in the claims, 13 in all, and a depth of 2
(`jwk` inside the header). With exactly 13 items, a claim too many is `TooLarge` before it is `ClaimsShape`, so the
tests of line 14 and of a claim given twice need a larger number.

**Starting values for the caller:** 13 items and a depth of 2 follow from decision 3. For `bytes`, 4,096, and for the
length of a `jti`, 64 bytes (*judgment*: no source gives them). *Worked out:* a proof with a text of *n* characters has
*n* − 88 in its first two parts, which decode to at most ¾ of that. From *n* + ¾(*n* − 88) ≤ 4,096 follows *n* ≤ 2,378.
The example below has 545.

On `jti`, RFC 9449, 11.1: a server "should reject DPoP proof JWTs with unnecessarily large jti values or store only a
hash thereof." Card T22 does both, and this request leaves that as it is.

## Three places where the merged code does not fit

`inkfold-wire` is not changed by this request.

1. **One error for three cases.** *Observed*, `json.rs`: `WrongShape` is "an unknown or missing field, a value of
   another type, or a number out of range." Card T22 wants each of them "refused for its own reason".
   - **T22a gives one reason for the three:** `HeaderShape` in the header and `ClaimsShape` in the claims. The test of
     the card becomes: refused with the reason that the table gives. A client gains nothing from more, and more needs
     reader code by hand (*judgment*, high confidence).
   - *Two cases must be told apart, and the types do it.* `nonce` is an `Option<String>`, so a missing one reaches
     `FreshNonce`. A `nonce` of `null` reads as missing too, and nothing is accepted. `jwk` is read as a
     `BTreeMap<String, String>`, so a key of another type passes line 6 and `alg` is judged first. That is how the
     proofs of RFC 9449, whose keys have a member `y`, come to `Algorithm`.
2. **A struct written as an array is accepted.** *Observed*, `plan/status/T02a.md`: for `["a",1]` "**accepted**", and
   "Not fixed".
   - **T22a refuses it at all three places, without a reader by hand.** For the header and the claims it looks, after
     the read, at the first byte that is not white space. It must be `{`; otherwise `HeaderShape` or `ClaimsShape`.
     `jwk` needs nothing: the reader of a map in `serde` takes only an object (*observed* in the source of `serde_core`
     1.0.230, `src/de/impls.rs`, not run; test 8 shows it).
   - Fixing it in `inkfold-wire` for everyone is better, and belongs to a card for that crate.
3. **`subtle` has no line for this crate.** `CLAUDE.md`: "Compare secrets with `subtle`." Card T22 argues for a plain
   comparison, because the signature has held by then.
   - **T22a compares `nonce` and `ath` with `subtle`.** A nonce must be unpredictable, and `ath` is made from a secret
     token. The nonce is compared with every valid nonce, without stopping at the first that fits. *Observed* in the
     source of `subtle`: its comparison of slices "short-circuits if the lengths of the input slices are different".
     Those lengths are no secret: `ath` always has 43 characters, and the nonces of one server have one form
     (*judgment*).
   - The keys, `jkt`, `htm`, `htu` and `bh` are no secrets and are compared plainly.
   - The rule is followed and not argued with: it costs one line (*judgment*).

## Lines for `xtask/layers.txt`

Accepted with this request (CTO, 2026-12-29). All facts are *observed* in `Cargo.lock`, `supply-chain/config.toml`,
`deny.toml` and the manifests of the crates, at `2f77901`.

```text
# SCR-037, group A: the strict JSON reader.
allow inkfold-authsvc inkfold-wire
# SCR-045: the types of a DPoP proof, its signature, and comparing its nonce.
allow inkfold-authsvc serde ed25519-dalek subtle
# Card T22a, for its tests.
dev-allow inkfold-authsvc proptest
```

| Crate | What the fact sheet verified | Read for this request | Why |
|---|---|---|---|
| `inkfold-wire` | In the lock file. The line is accepted (SCR-037, part 1, group A) and not yet in the file; it comes with this card | The same | B5.6's reader |
| `serde` 1.0.230 | In the lock file. No line for this crate; SCR-037 has it under "Noted while writing, not decided" | MIT or Apache-2.0. Exempted for `cargo vet` as `safe-to-deploy` | `inkfold_wire::read` reads into types, and the derive needs the crate by name |
| `ed25519-dalek` 3.0.0 | In the lock file, through `pgp` and `mail-auth`. No line; SCR-037, group H, leaves it open. `verify_strict` and `VerifyingKey::from_bytes` exist | BSD-3-Clause. `safe-to-deploy`. No feature stands in front of `verify_strict` | B5.7's `EdDSA`. A proof has no label of ours, so B6.2 is not touched: `spec/crypto.md` (draft) exempts "the proofs shaped like DPoP" |
| `subtle` 2.6.1 | Only that it has no line | In the lock file, below `opaque-ke` among others. BSD-3-Clause. `safe-to-deploy` | The rule in `CLAUDE.md` and B10.1 |
| `proptest` 1.12.0 | In the lock file. No line for this crate; seven others have a `dev-allow` | MIT or Apache-2.0. `safe-to-run` | Tests only |

`sha2` is allowed already. All five are in the lock file, so no package should be new. That was read and not resolved.
`ed25519-dalek` and `subtle` are to be used with default features off. The feature `legacy_compatibility` of
`ed25519-dalek` must stay off in the whole workspace: with it the check of `s` is weaker (*observed*,
`src/signature.rs`). Test 6 notices it.

## Proposed text for B5.7

After the list "Devices and tokens", as a block of its own. The list stays as it is.

> **The DPoP proof.** A proof is a JWS in the compact form (RFC 7515, 7.1). Its three parts are base64url without
> padding, and one value has one spelling: a character outside the alphabet, a length that no bytes can have, and last
> bits that are not zero are refused. The header and the claims are JSON objects under the strict rules of B5.6. Each
> has exactly the members named here, each once; a missing `nonce` is the case of the seventh point. Any other member is
> refused.
>
> - Header: `typ` = `dpop+jwt`; `alg` = `EdDSA`; `jwk` with exactly `kty` = `OKP`, `crv` = `Ed25519` and `x`, the 32
>   bytes of the device key in unpadded base64url. No other algorithm is accepted.
> - Claims: `jti`, `htm`, `htu`, `iat`, `ath`, `nonce` and `bh`. `iat` is a whole number of seconds; the others are
>   strings. This is the proof of a request that carries an access token. A proof without one is not defined here.
> - `ath` is the unpadded base64url of the SHA-256 of the access token, as it stands in the `Authorization` field after
>   the scheme, and `bh` that of the request body as sent, before any content coding is undone. Without a body, `bh` is
>   the hash of no bytes.
> - The signature is over the first part, the dot and the second part, as received. It is checked with the registered
>   key of the device, never with the key of the header, and strictly: a scalar that is not reduced, and a public key or
>   an `R` of small order, are refused. The header's `x` must be the registered key. The RFC 7638 thumbprint of that
>   key, with SHA-256, must be the token's `cnf.jkt`.
> - `htm` is the method, compared byte for byte. `htu` and the URL of the request are cut at the first `?` or `#` and
>   compared byte for byte, without normalising.
> - A proof is refused when it is older than a first limit or further ahead than a second. The two add up to at most 120
>   s. The two limits are fixed for the life of a cache. The time used is the later of the server's time and the latest
>   time used before for that account, whatever the outcome of that request, so it never runs back. An entry of the
>   `jti` cache is made with that time and counts for 120 s of it, the last second included.
> - A missing nonce, or one that is not valid now, is answered with a demand for a fresh nonce, and the proof is not
>   accepted. No nonce outlives the `jti` cache it was used with. A full cache is answered the same way, and no entry
>   that still counts is dropped.
> - The device's standing is looked up for every request, and again when the body has been read, when the device must
>   still have the key the proof was checked with. No claim is read before the signature holds. The `jti` is looked up
>   and stored in one step, after every other check except `bh`. `bh` is checked when the body has been read, and before
>   the request has any effect.
> - A proof is read within a `Budget`. A refusal carries no text of the proof.
> - The order of the checks and the name of each refusal are those of SCR-045.

**B6.5 and B5.6 keep their words.** B6.5 says nothing on strictness, and the sentence above is only about this
signature.

## A worked example

**The values are made up, but for the key:** `x` is the published public key of RFC 8037, Appendix A.2, whose private
half is printed in A.1. It must never be used for anything but tests. The hashes and the base64url were computed by a
short script outside the repository and again with OpenSSL. The two agree.

| Input | Value |
|---|---|
| Method and URL | `POST`, `https://vault.example.org/jmap` |
| Body, 29 bytes | `{"using":[],"methodCalls":[]}` |
| SHA-256 of the body | `c7540337b17ab313a0e84179a2355889fb663c7616f4c747e01494af4af881b1` |
| Access token, 22 bytes | `example-access-token-1` |
| SHA-256 of the token | `b537ed2440e2a64a6e0f2259d182954a2ca242afe0cb2e845d3a9dfb360ca27b` |
| Nonce | `example-nonce-1` |
| `jti` | the base64url of the bytes `00` to `0b` |
| `iat` | 1798502400, which is 2026-12-29 00:00:00 UTC |

**The header**, 118 bytes, without a line end:

| Offset | Bytes | Text |
|---|---|---|
| 0 | `7b 22 74 79 70 22 3a 22 64 70 6f 70 2b 6a 77 74` | `{"typ":"dpop+jwt` |
| 16 | `22 2c 22 61 6c 67 22 3a 22 45 64 44 53 41 22 2c` | `","alg":"EdDSA",` |
| 32 | `22 6a 77 6b 22 3a 7b 22 6b 74 79 22 3a 22 4f 4b` | `"jwk":{"kty":"OK` |
| 48 | `50 22 2c 22 63 72 76 22 3a 22 45 64 32 35 35 31` | `P","crv":"Ed2551` |
| 64 | `39 22 2c 22 78 22 3a 22 31 31 71 59 41 59 4b 78` | `9","x":"11qYAYKx` |
| 80 | `43 72 66 56 53 5f 37 54 79 57 51 48 4f 67 37 68` | `CrfVS_7TyWQHOg7h` |
| 96 | `63 76 50 61 70 69 4d 6c 72 77 49 61 61 50 63 48` | `cvPapiMlrwIaaPcH` |
| 112 | `55 52 6f 22 7d 7d` | `URo"}}` |

**The claims**, 224 bytes, without a line end:

| Offset | Bytes | Text |
|---|---|---|
| 0 | `7b 22 6a 74 69 22 3a 22 41 41 45 43 41 77 51 46` | `{"jti":"AAECAwQF` |
| 16 | `42 67 63 49 43 51 6f 4c 22 2c 22 68 74 6d 22 3a` | `BgcICQoL","htm":` |
| 32 | `22 50 4f 53 54 22 2c 22 68 74 75 22 3a 22 68 74` | `"POST","htu":"ht` |
| 48 | `74 70 73 3a 2f 2f 76 61 75 6c 74 2e 65 78 61 6d` | `tps://vault.exam` |
| 64 | `70 6c 65 2e 6f 72 67 2f 6a 6d 61 70 22 2c 22 69` | `ple.org/jmap","i` |
| 80 | `61 74 22 3a 31 37 39 38 35 30 32 34 30 30 2c 22` | `at":1798502400,"` |
| 96 | `61 74 68 22 3a 22 74 54 66 74 4a 45 44 69 70 6b` | `ath":"tTftJEDipk` |
| 112 | `70 75 44 79 4a 5a 30 59 4b 56 53 69 79 69 51 71` | `puDyJZ0YKVSiyiQq` |
| 128 | `5f 67 79 79 36 45 58 54 71 64 2d 7a 59 4d 6f 6e` | `_gyy6EXTqd-zYMon` |
| 144 | `73 22 2c 22 6e 6f 6e 63 65 22 3a 22 65 78 61 6d` | `s","nonce":"exam` |
| 160 | `70 6c 65 2d 6e 6f 6e 63 65 2d 31 22 2c 22 62 68` | `ple-nonce-1","bh` |
| 176 | `22 3a 22 78 31 51 44 4e 37 46 36 73 78 4f 67 36` | `":"x1QDN7F6sxOg6` |
| 192 | `45 46 35 6f 6a 56 59 69 66 74 6d 50 48 59 57 39` | `EF5ojVYiftmPHYW9` |
| 208 | `4d 64 48 34 42 53 55 72 30 72 34 67 62 45 22 7d` | `MdH4BSUr0r4gbE"}` |

**The signing input** is these two texts with one dot (`2e`) between them, and no line break:

```text
eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVkRFNBIiwiandrIjp7Imt0eSI6Ik9LUCIsImNydiI6IkVkMjU1MTkiLCJ4IjoiMTFxWUFZS3hDcmZWU183VHlXUUhPZzdoY3ZQYXBpTWxyd0lhYVBjSFVSbyJ9fQ
```

```text
eyJqdGkiOiJBQUVDQXdRRkJnY0lDUW9MIiwiaHRtIjoiUE9TVCIsImh0dSI6Imh0dHBzOi8vdmF1bHQuZXhhbXBsZS5vcmcvam1hcCIsImlhdCI6MTc5ODUwMjQwMCwiYXRoIjoidFRmdEpFRGlwa3B1RHlKWjBZS1ZTaXlpUXFfZ3l5NkVYVHFkLXpZTW9ucyIsIm5vbmNlIjoiZXhhbXBsZS1ub25jZS0xIiwiYmgiOiJ4MVFETjdGNnN4T2c2RUY1b2pWWWlmdG1QSFlXOU1kSDRCU1VyMHI0Z2JFIn0
```

*Worked out:*

| What | Sum |
|---|---|
| Header text | 118 bytes = 39 × 3 + 1, so 39 × 4 + 2 = 158 characters |
| Claims text | 224 bytes = 74 × 3 + 2, so 74 × 4 + 3 = 299 characters |
| Signing input | 158 + 1 + 299 = 458 bytes. Its SHA-256, to compare with, is `459bbd691dbb66e926c22433576e97588f516a6398129e22928b7daa421067d2` |
| The whole proof | 458 + 1 + 86 = 545 characters. The 86 are the signature: 64 = 21 × 3 + 1, so 21 × 4 + 2 |
| Bytes taken from the budget | 545 + 118 + 224 = 887 |

**The thumbprint** is taken over the members in another order than the header has them:
`{"crv":"Ed25519","kty":"OKP","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`. For this key RFC 8037, A.3, prints
it: `kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k`. The two tools above give the same.

**The signature is not given here, because none was made.** The engineer of T22a computes it with a disposable key: the
one of RFC 8037, A.1, for this example. For any other test key the thumbprint is computed too. The finished values are
added as vectors; ruling 4 says where.

## The tests that card T22a must carry

Each limit is tested on both sides. Names carry the ids of the invariants. *Signed again* means with the test key, so
that only the named fault is left.

1. RFC 8037, Appendix A.4: the strict check accepts the published signature, and refuses it with one bit changed. A.3:
   our thumbprint is the published one.
2. RFC 9449: each of the four proofs is refused as `Algorithm`. The token of figure 13 gives the `ath` of figure 14. Its
   `htm` and `htu` match the request of figure 13.
3. The worked example: the bytes above, the signing input, and with a signature it is accepted. Then with an empty body
   and the `bh` of decision 1.
4. Each of the 26 lines of the table by itself, from one good proof, signed again where needed, with its reason. For the
   header and the claims: each member left out, given twice, of another type, and one unknown member. A missing `nonce`
   and a `nonce` of `null` give `FreshNonce`. Fields for `crit`, `kid` and `d` are among them.
5. The order: a proof with two faults gives the reason of the earlier line, for each neighbouring pair that can occur
   together. Two faults inside one JSON read are left out. An `ES256` header with a P-256 key gives `Algorithm`.
6. The signature: one bit changed in each of the three parts; `s` with the group order added; a weak registered key, and
   one that is no point, give the error of the store and no refusal.
7. `alg` as `none`, `eddsa`, `Ed25519`, `ES256` and `HS256`; `typ` as `JWT`, `DPOP+JWT` and `application/dpop+jwt`: all
   refused, each with a signature of 64 bytes. A proof with `none` and an empty signature is refused earlier, as
   `CompactForm`. `alg` written with a JSON escape is accepted.
8. The header, `jwk` and the claims, each written as an array with the right values in the right order: refused.
9. Base64url: padding, `+`, `/`, a space, a line end, a length of 1 more than a multiple of 4, and last bits that are
   not zero, in each part. One dot, three dots, an empty text.
10. `iat`: `1.0`, `1e9`, `-1` and a text give `ClaimsShape`; the largest `u64` gives `TooFarAhead`; 0 gives `TooOld`. No
    panic and no wrap.
11. Time: exactly the age limit and one second more; exactly the limit ahead and one second more. The limits are made
    with the cache: a cache with limits that add up to 120 can be made; with 121 it cannot, nor with two numbers whose
    sum overflows.
12. Replay with a sum of 120: a proof with `iat` as far ahead as allowed, accepted at *t*; again at *t* + 1, *t* + 120
    (`Replay`) and *t* + 121 (`TooOld`).
13. Replay: the same `jti` in a new proof; the same `jti` spelled with a JSON escape; two accounts with the same `jti`
    both pass; the clock set back after an entry has gone; the clock set back after an entry has gone, where the call
    that dropped the entry was itself refused: with the limits 60 and 60, proof a with `iat` 60 is accepted at 0 and
    proof b at 100; b again at 121 gives `Replay`; then the clock gives 100, and a again gives `TooOld`, because `now`
    is still 121. And an entry made while the clock was set back, which counts for 120 s of `now` (test 24).
14. A full cache: `CacheFull`, no entry dropped, and room again when the oldest entry has gone. A replay on a full cache
    gives `Replay`.
15. Every refusal of lines 1 to 21 leaves the entries of the cache as they were. The latest time is kept by every call,
    refused or not. A refusal as `Body` leaves the `jti` used.
16. Nonces: none valid, one, several, the last of several, one that is a prefix of a valid one.
17. `htu`: with a query, with a fragment, another case of the host, a missing last `/`, a port written out, `%2F`
    against `/`. Only the first two pass.
18. INV-4: a revoked and an unknown device with a perfect proof; another device's key with its own correct header; the
    right key with another device's token.
19. Step 2: another body; no body; a request that never reaches step 2 is never accepted (by the types: neither result
    has a public constructor, and step 2 takes the result of step 1 by value, so it cannot finish two bodies). A device
    revoked between the two steps is refused as `RevokedDevice`, and its `jti` stays used. The same for a device that is
    unknown at step 2, as `UnknownDevice`, and for one that is registered at step 2 with another key than that of step
    1, also as `UnknownDevice`.
20. The budget: one byte, one item and one level too little are `TooLarge`; exactly enough passes (887, 13 and 2 for the
    worked example).
21. INV-7: a marker planted in `jti`, `htu`, `nonce`, the token and an unknown member is in no text of a refusal, in
    `Debug` or `Display`.
22. proptest: any bytes never panic and are never accepted; in any order of proofs and times no `jti` of one account is
    accepted twice while its proof is young enough.
23. The fuzz target `dpop_proof` (B10.2), with raw bytes and with signed raw claims, as card T22 describes it.
24. The clock set back from 1000 to 900, with the limits 60 and 60. The cache has seen 1000 through a call that was
    refused (a revoked device), so that it holds no other entry. The next call gives 900, so `now` is 1000. A proof with
    `iat` 1060 is accepted, and its entry is made at 1000 and not at 900. The same proof again gives `Replay` while the
    time given is below 1000, at 1021 and at 1120, and `TooOld` at 1121.
25. One pair of limits for a cache. A cache made with the limits 0 (age) and 120 (ahead) accepts a proof with `iat`
    *t* + 120 at *t* and answers `TooOld` to it at *t* + 121. A cache made with 120 and 0 answers `TooFarAhead` to that
    proof at *t*. No call takes limits, so the sequence of ruling 7 cannot be written.

*Test keys.* The key of RFC 8037, A.1, and keys derived from it by SHA-256 in the test. `spec/crypto.md` (draft) wants
every fixture key "derived from a public seed listed in `vectors/`"; the placed RFC is taken as that seed (*judgment*).

## What the caller must do

For T18b, T20 and T22b. T22a cannot see these.

- Refuse a request with more than one `DPoP` field, and one whose token comes with another scheme. RFC 9449, 7.2: such a
  resource "MUST reject a DPoP-bound access token received as a bearer token".
- Check the token itself before T22a is called, and call T22a only when it holds. The device whose standing is looked
  up, for every request, is the one that the checked token names. So lines 1 and 2 tell nothing to a sender without a
  valid token: such a sender is never answered `RevokedDevice` or `UnknownDevice`.
- Look up the standing again for step 2, with the key that is registered then, and not the key kept from step 1. Check
  at step 2 that the token has not expired, or end a request whose body is not read within the life of its token.
- Never give as valid a nonce that was made before this account's cache was made. A cache that is lost or dropped, by a
  restart or to save memory, ends every nonce of its account. The latest time of the cache is lost with it, so this rule
  is all that stops a replay then.
- Refuse a request with a query, except at endpoints on a written list (ruling 2).
- Hold one cache for each account and lock it over the one call.
- Give the URL from the configured address of the listener and the path as received, never from `Host` (ruling 5). The
  configured address is written in the form that RFC 3986, 6.2.2 and 6.2.3 lead to: lower-case scheme and host, no
  default port, a path that is not empty. The server gives clients exactly this text.
- Keep the result of step 1 with the request it was made for, and give it to step 2 of that request only. Of the request
  it holds only the `bh` of its proof.
- Hash the body while reading it, and let nothing take effect before step 2.

## Effects elsewhere

- **Card T22.** OP-1 is answered but for its row on how nonces are made. OP-2 is answered in decision 3, and its four
  texts are placed, with RFC 4648 and RFC 8032 beside them. OP-3 has its lines above. Two of its sentences change:
  "refused for its own reason" (the first contradiction) and "Plain comparison is enough here" (the third). Its
  deliverable 5 gets the order of the table.
- **B11.6, T22.** "RFC 9449 examples" is read as decision 3 has it. The words stay.
- **`spec/crypto.md`** (draft), 4.17 says "**Exact: no.** O-35." The proof is exact with this text. The tokens are not.
  Its section 6 says "RFC 9449 examples: not pinned", which ends with the placed texts.
- **ADR-009** (proposed) has enrolment calls signed "in the same shape as a DPoP proof". They have no token, so they
  need a text of their own.
- **`contracts.lock`** gains seven lines, for the six RFC texts and their README. No line changes.

## What this does not decide

- The tokens: format, signature or MAC, key (O-35; T22, OP-7).
- How nonces are made, how long they live and whose they are; the size of the cache and what frees it (T22, OP-4).
- Proofs of calls without a token or a device (T22, OP-9).
- Which process checks a proof (T22, OP-6), and when a WebSocket closes (T22, OP-15).
- HTTP statuses, header fields and error texts.
- How strict any other Ed25519 check is (T33, OP-6), and which public keys may be registered.
- Any change to `inkfold-wire`.

## Not checked

- Nothing was built or run from this text. No `cargo` command was run: not `contract-hash`, `check-layers`, `cargo deny`
  or `cargo vet`. The seven new hashes were made with `shasum`, which also confirms every older line of
  `contracts.lock`.
- No cryptographer has read any of this.
- `verify_strict` was not run on the published signature of RFC 8037, A.4. Test 1 does it. The Fable 5.2 check verified
  that signature with another library, not with the strict check.
- RFC 3986, 7517, 7519 and 9110 are named here and are not in the repository. Of the first three only the sections named
  were read, and nothing of RFC 9110.
- Whether an RFC later than the six placed ones changes any of them.
- That `ed25519-dalek` signs in tests with default features off, and which odd encodings of a public key it takes
  (decision 5).
- That the client libraries on each platform make signatures that the strict check accepts.
- The terms of the notices in the RFC texts.

## Ruled by the CTO (2026-12-29)

Rulings 1 to 5 answer the five questions of the first draft. Rulings 6 and 7 are the amendment after the Fable review of
pull request 42. The rulings take effect with the rest, when this request is accepted.

1. **Should step 2 ask for the device's standing again?** Yes. An upload may have 72 MiB (B5.6), and a device can be
   revoked while its body arrives. INV-4 wants a "non-revoked device key" for every call that changes state. It costs
   one lookup, and it is lines 24 and 25 of the table.
2. **What about the query of a URL?** It is not signed (decision 7). The rule for T18b: a query is refused except at
   listed endpoints. A proof that was used once cannot be sent again with another query, because its `jti` is used.
3. **Should more texts be placed?** Yes, RFC 4648 and RFC 8032. The first gives the hand-written decoder its alphabet
   and the rule on the last bits, the second the check that decision 5 is compared with.
4. **Where do the finished vectors go?** The engineer keeps them in the tests of the crate, and the CTO copies them to
   `vectors/`. `spec/crypto.md` (draft) says "No engineer writes in `vectors/`". The copy gets its own line in
   `contracts.lock`. Once the file exists, a test reads it, so that the two cannot drift apart.
5. **Where does the caller take its own address from?** From the configuration, one address for each listener, and never
   from the `Host` field, which the sender writes. B5.11 has two modes, the private network and `mail-api.<domain>`, so
   an install may have two addresses. An address in a form that clients do not keep refuses every request, loudly.
6. **What if the device has another key at step 2?** It is refused as `UnknownDevice`, line 25: the store no longer
   knows the device that signed. Otherwise a request signed with a replaced key, whose body is still arriving, would be
   accepted after the replacement. It is not `RevokedDevice`, which has its own error on the wire (B5.6): a device that
   only has a new key must not be told that it is revoked.
7. **Whose are the two time limits?** The cache's. They are fixed when it is made and hold for its life, and no call
   gives them. With limits for each call, a proof accepted at *t* with the limits 0 (age) and 120 (ahead) and `iat`
   *t* + 120 passes again at *t* + 121 with the limits 120 and 0: its entry has gone, and the proof is young under the
   other limits (test 25).
