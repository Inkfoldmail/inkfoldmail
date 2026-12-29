# Pinned OpenPGP samples (spec B5.2)

The sample of RFC 9980, Appendix A.1, copied from the published document by the CTO on 2026-12-28.
`contracts.lock` holds the hash of each file, so a change to any of them fails the `contract-hash`
gate. The key is the document's public test key and protects nothing.

| File | RFC 9980 section | What it is |
|---|---|---|
| `a1-1-secret-key.asc` | A.1.1 | Transferable secret key: v6 Ed25519 with an ML-KEM-768+X25519 subkey |
| `a1-2-public-key.asc` | A.1.2 | The matching certificate |
| `a1-3-message.asc` | A.1.3 | A signed and encrypted message. Its plaintext is `Testing` and a line feed |

The fingerprints are in `spec/review/checks/rpgp/report.md` on the design branch, as measured.
