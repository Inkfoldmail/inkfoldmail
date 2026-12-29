# Pinned OPAQUE test vectors (spec B5.7)

`rfc9807.txt` is the text of RFC 9807 as published, copied by the CTO on 2026-12-28. `contracts.lock`
holds its hash, so a change to it fails the `contract-hash` gate.

The test vectors are in Appendix C: C.1.1 and C.1.2 are real vectors for 3DH on ristretto255, and
C.2.1 and C.2.2 are fake vectors (the answer for an unknown user). Every vector uses the identity
function for key stretching, not Argon2id. Hex values are wrapped over lines in the document; join
them when reading.
