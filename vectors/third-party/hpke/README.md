# Pinned HPKE test vectors (spec B6.6, B6.8)

Published test vectors, copied from public documents by the CTO on 2026-12-28. `contracts.lock`
holds the hash of each file, so a change to any of them fails the `contract-hash` gate.

| File | Source | What it is |
|---|---|---|
| `rfc9180-A2-1.txt` | RFC 9180, Appendix A.2.1 | Suite `0x0001`: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305, base mode |
| `hpke-pq-05-A5.txt` | draft-ietf-hpke-pq-05, Appendix A.5 | Suite `0x0002`: KEM `0x647a` (MLKEM768-X25519, "X-Wing"), HKDF-SHA256, ChaCha20Poly1305, base mode |
| `xwing-11-appendix-C.txt` | draft-connolly-cfrg-xwing-kem-11, Appendix C | Three vectors of the KEM alone. The same text is in drafts 06 to 11 |

Format: one `name: hex` on each line, as the documents name the values. The page furniture of the
text documents was removed and wrapped hex was joined; nothing else was changed.

One trap in `hpke-pq-05-A5.txt`: `info` and `pt` are the ASCII hex digits themselves. Decode each
once, not twice. Decoding `info` twice gives a different key (measured,
`spec/review/checks/hpke-xwing/report.md` on the design branch).
