# SCR-196: Add a real vault login and Inbox witness to T31

- Status: accepted by the CTO under the CEO's delegation, 2027-01-01, for disposable test installs only.
- Review: approved by independent Astra and read by the CTO.
- Source: [T31a4](../plan/tasks/T31.md#t31a4-a-disposable-member-logs-in-and-reads-its-inbox), including the existing G-1 and G-2 rulings in T31a2.
- Spec sections changed: none.
- Protected parts touched: none.
- Invariants changed: none.

The existing T31 test-install CI step gains one marked `vault-auth` binary and one exact test invocation, `tests::an_enrolled_member_logs_in_and_reads_its_inbox`. Preserve the existing daemon builds, marker checks, named test invocations, thresholds, assertions, and teardown. The new case uses the G-2 fixture to prepare a disposable enrolled member and then follows the ordinary authenticated path through the real private vault listener and auth process. No production access rule or file, supported login path, protocol, cryptographic design, data model, sandbox, or release build changes.

## Test-only dependencies

Only `inkfold-testkit` integration tests may name the edges below. Every listed package and version is already resolved in `Cargo.lock` at `79672e39`. Use the existing feature sets and add only the edges the implementation actually imports.

| Dependency | Existing version and scope |
|---|---|
| `inkfold-wire` | Workspace path. Typed login, Session and JMAP bodies through the existing reader and writer. |
| `rustls` | `0.23.49`, default features off, `std` and `aws_lc_rs` as in `vault-core`. The fixture connects to the real private TLS listener. |
| `opaque-ke` | `=4.0.1`, default features off, `argon2` and `ristretto255` as in `vault-auth` and `inkfold-authsvc`. Use the existing fixture's client operations. |
| `sha2` (an alias for the `0.10` dependency) | Locked `0.10.9`, default features off, as used by the existing auth fixture and `opaque-ke`. Needed only if the fixture's cipher-suite type names it. The testkit's existing `sha2` at `0.11.3` is unchanged. |
| `zeroize` | Locked `1.9.2` as in `inkfold-authsvc` and `vault-core`. Only if the helper directly names its transient buffer types. |

The permitted layer change is `dev-allow inkfold-testkit inkfold-wire rustls opaque-ke zeroize`, omitting any unused entry. The layer check uses the package name, so the existing `sha2` permission also covers the test-only `0.10` alias. The fixture uses `ed25519-dalek`, `inkfold-authsvc`, `inkfold-config`, `inkfold-store` and `inkfold-tenancy` through existing permissions. No ordinary dependency edge, new resolved package, additional enabled feature set, or dependency cycle is authorized. In particular, `inkfold-client` already depends on `inkfold-testkit` in its tests. The fixture's driver stays inside `tests/`, with no reverse dependency on `inkfold-client` and no dependency on either product binary crate. Review the proposed manifest and lock diff against these constraints before implementation is released.
