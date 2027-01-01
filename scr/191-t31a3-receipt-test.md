# SCR-191: T31a3 receipt test edges and CI invocation

- Status: accepted by the CTO under the CEO's delegation on 2027-01-01 after Astra's independent approval.
  Implementation release awaits checks on the exact joined listener head.
- Source: [T31a3 receipt](../plan/tasks/T31.md#t31a3-smtp-receipt-into-a-members-inbox).
- Spec text, wire contracts and protected product behavior: no changes proposed.

## Accepted scope

1. Apply the test-only dependency permission from T31 Stage 3 S-4. Add
   `dev-allow inkfold-testkit inkfold-signed inkfold-keybundle inkfold-pgp inkfold-envelope inkfold-crypto rustls`
   to `xtask/layers.txt` and the corresponding dev manifest edges and lockfile entries. Use the pinned
   `rustls` 0.23.49 already in the workspace. Keep the package dev-only.
2. Add `tests::smtp_mail_reaches_the_recipient_inbox` to the existing T31a1 step on both musl targets.
   Give the new exact ignored invocation the same throwaway guard, real UIDs, locked-memory and
   descriptor limits, binary-marker checks and exact success match. Leave the existing invocations and
   their assertions in place. A private network namespace with loopback up may isolate the added
   invocation's fixed ports if necessary. The root check, fixed paths and absence check stay in effect.
3. Add a new receipt-only ignored inspector. The guarded receipt test launches it by exact name with
   `Install::start` in the `vault-core` slot, under the vault UID and GID. It follows the G-1 account
   read pattern with the real vault stopped. Preserve the existing stand-in dispatch, merged tests
   and assertions. If a merged test needs a change on the final parent, record its exact impact and
   obtain separate approval.
4. Retain the harness's `access = "tailnet"`, existing client-listener settings and generated postmaster
   address. Route that address to A in the signed receipt fixture Directory.

The ordinary receipt result is an inbound server gate under the CTO's approval. The existing Stage 3
requirements for the seal, wrong-recipient body and edge canary evidence remain open alongside
SCR-107. This request adds no instrumentation, fault cases or security test.
