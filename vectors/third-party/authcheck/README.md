# Pinned sender-authentication texts and test suites (spec B5.1, card T10)

Copied from public sources on 2026-12-28 for the CTO. `contracts.lock` holds the hash of each file, so
a change to any of them fails the `contract-hash` gate. The library check that fetched, converted and
ran them is `spec/review/checks/mail-auth/report.md`.

| File | Bytes | SHA-256 | Source | Licence |
|---|---|---|---|---|
| `rfc9989.txt` | 186641 | `cdd78e2918a210ca0f1bcd167dfd9e5555a9331506bcea988432793b71fd0c1e` | https://www.rfc-editor.org/rfc/rfc9989.txt | IETF Trust Legal Provisions, as the notice in the file says; the terms were not checked in detail |
| `rfc8463.txt` | 14152 | `0075de8a5f839be6df2db4588922ca3781ad2c43b1d5a9d9eca2f0443981c36b` | https://www.rfc-editor.org/rfc/rfc8463.txt | The same |
| `rfc7208.txt` | 144189 | `3cca3f2551f50d24a7b6423a7451d285df077863dab4bb261080ee87844f2d5b` | https://www.rfc-editor.org/rfc/rfc7208.txt | The same |
| `rfc6376.txt` | 176999 | `00ae1e26aa19e0b8a6087435a524d23e824e2c31ebd62544dd714923bf8553f0` | https://www.rfc-editor.org/rfc/rfc6376.txt | The same |
| `rfc8301.txt` | 10075 | `49bb1d62ad5f51ff444bc93e33dd58a9a64834c3a1bdf378d5e8733319c211f8` | https://www.rfc-editor.org/rfc/rfc8301.txt | The same |
| `rfc8601.txt` | 122384 | `5b4508b7c948c1a296ef2e010a2d65f55635adb8a667f70420c4f479265586fb` | https://www.rfc-editor.org/rfc/rfc8601.txt | The same |
| `rfc8617.txt` | 70573 | `8eca988e695d12350ce1f5bf79c6ebf62037a26832a9c95c39d89b8779e43304` | https://www.rfc-editor.org/rfc/rfc8617.txt | The same |
| `rfc7208-tests.json` | 51534 | `185221568b78e9f9772013fac57feb749ba004e9cd09f4cd38eef3496047c3de` | Converted from `rfc7208-tests.yml` (below) | BSD 3-clause style, in `rfc7208-tests.LICENSE` |
| `rfc7208-tests.LICENSE` | 1559 | `5f0966386999bf30ee03e02ee9caab8752ae1aefad317bd6e0646ba636f3e111` | `rfc7208-tests.LICENSE`, beside the suite's original (below) | Must stay beside the suite |
| `arc-validation-tests.json` | 323921 | `aa616b2f4dce12a2298f9bb3755e5067a0e988ac99e6e37da1badcc4dff54ccd` | Converted from `arc-draft-validation-tests.yml` (below) | MIT, in `arc-validation-tests.LICENSE` |
| `arc-validation-tests.LICENSE` | 1055 | `67342cd6f00816a82da19bd0cf97eab8783b6accd6130ed7448fb9f8fa68ca80` | `LICENSE.txt` of the repository that holds the suite (below) | Must stay beside the suite |

The texts of RFC 7208, 6376, 8301, 8601 and 8617 were fetched on 2026-12-28 with the other files and
placed later that day, after the review of card T10. Their hashes were computed when they were placed:
the report holds none for them, and it does not state their source address either, which is given here
by the pattern of the other two.

The two suites are published as YAML, which no crate here may read, so the check converted them. The
originals are not kept here:

| Original | Bytes | SHA-256 | Source |
|---|---|---|---|
| `rfc7208-tests.yml` | 78946 | `901f561a6e2b1c1590a40a61b1ac7601226fd7045a7aae591a4d25421358d6f9` | https://raw.githubusercontent.com/sdgathman/pyspf/master/test/rfc7208-tests.yml (release 2014.04 with later additions; the suite's own site refused the connection) |
| `arc-draft-validation-tests.yml` | 378340 | `629d8a36f685602d2cee08126fae9f00d357141f79c95ecb9d1a61bc5b0c40e4` | https://raw.githubusercontent.com/ValiMail/arc_test_suite/master/tests/arc-draft-validation-tests.yml |

## Reading the two suites

Each JSON file is a list of groups: `description`, `zone`, `tests`. `zone` maps a lower-case name to a
list of `[type, value]` pairs.

**Values in the SPF suite's zones**

- `TXT`: a string, or a list of strings that are the pieces of one record: join them with nothing
  between. A character below U+0100 stands for one byte, not for its UTF-8 form.
- `A`, `AAAA`, `PTR`, `CNAME`: a string. `MX`: `[preference, host]`.
- `["TIMEOUT", null]`: a query for any type at this name that no other pair answers gets no answer.
- The suite's old `SPF` record type is already turned into `TXT`, by the suite's own rule.

**Answering a query from a zone**, as the check did: compare names without case and without a final
dot; follow a `CNAME` when the name has no record of the type asked. A name that is there but lacks the
type is "no data". A name that is not there is "no data" when a longer name ends in it, and "no such
name" otherwise.

**SPF tests** (203): `host` is the client address, `helo`, and `mailfrom`, which may be empty. `result`
is a list, and any one of its entries is right (six cases have two). `explanation` is the `exp=` text,
which this project does not use. The check gave `receiver.example` as the name of the receiving host.

**ARC tests** (171): turn each `\n` of `message` into CRLF before use. `cv` is the expected chain result:
`Pass`, `Fail` or `None`. It is empty for three cases, which the suite gives no expected value:
`cv_fail_i1_as_cv_fail`, `cv_fail_i2_as2_fail` and `cv_fail_i2_as1_fail`. The zones hold the public keys.

## The example in RFC 8463

Appendix A.2 has the two key records and A.3 the message, signed with Ed25519 and with RSA. To use the
message, remove the three spaces of page indentation from each line, end each line with CRLF, and end
the message after the line `Joe.`. Continuation lines then start with one space. The result is 1088 bytes,
SHA-256 `f7d06976e3893294c5e08ff2cd627c9a824abeacdc4288cafeea85b8933d1097`. (With LF line ends it is the
1062 bytes whose hash the report gives.) Both signatures verify (*measured* in the check). Appendix A.1 prints both secret keys: they are published test keys and
protect nothing.

The example printed in RFC 6376 is not here: as printed it does not verify (*measured*).
