# SCR-193 accepted — shared disposable bootstrap descriptor fixture

**Status:** Accepted by the CTO under the CEO’s delegation after independent review of `ac32cddf`, 2027-01-01. T44e1a2 is released for the golden-fixture slice. The earlier supervisor/worker proposal is withdrawn. The golden-fixture revision reads local Train 28 at `c239f4eb92692883b192f8a35e46836db2dffa99`. It proposes one shared public fixture for rootless descriptor compatibility tests. The complete same-store start stays held. No operator entry point, runtime feature, production file, real host path, new dependency, signature, schema or wire change is proposed.

## Boundary and findings

Keep first foundation in the private `inkfoldmail` test. Keep its install signer and invitation there. Each suite runs independently. The same checked-in public bytes are their only shared input. Give vault-core no auth directory path, file descriptor, mount or other authority. No privileged supervisor, ownership conversion, substitute database rows or relaxations to the existing start guards.

- [T44e1a](../plan/status/T44e1a.md) and [SCR-184](184-disposable-first-foundation.md) already exercise the actual founder on the T44e3 layout. [Scratch](../crates/inkfoldmail/src/init/vault/tests.rs#L20) chooses a private directory next to the test executable, takes the current test owner's UID/GID for the three fixture owners and removes its tree on drop. [The first-owner test](../crates/inkfoldmail/src/init/vault/tests/first_owner.rs#L293) requires a nonroot scratch owner, draws an ID internally on a fresh run, takes a synthetic host/port and SPKI, verifies the existing release conditions and calls the invitation consumer under both locks. The private inputs have no supplied ID. Its scratch tree and auth sibling are tightly coupled to the lock and metadata checks.
- [The rootless HTTP fixture](../crates/vault-core/src/http/joining/tests.rs#L1239) can adopt descriptor bytes before starting. Its [constructor](../crates/vault-core/src/http/joining/tests.rs#L515) creates its own system fixture and local fake-auth database. Passing the founder's data directory to that constructor would collide with `system.db` and changes the fixture's auth assumptions.
- [The rootless process witness](../crates/vault-core/src/start/tests.rs#L414) exercises `start::run` with test-supplied paths and setup. [Home](../crates/vault-core/src/start/tests.rs#L466) creates its own system database and account files. [The client witness](../crates/vault-core/src/start/tests/with_keys/clients.rs#L34) replaces that system database with its enrolled-member fixture. This child runs from the vault-core test executable, and bypasses the installed-config read in binary `main`. Copying a descriptor to it would also leave signed config and same-store coverage unverified.
- [The binary's real startup](../crates/vault-core/src/main.rs#L143) reads installed config, uses its fixed daemon paths and enforces the existing feature and confinement. [The T31 runner](../crates/inkfold-testkit/src/install.rs#L271) requires a throwaway privileged fixture, creates those directories itself and owns config, ID and launch. There is no rootless constructor for the real binary that accepts the private T44e1a layout. The founder is also unavailable from any existing operator binary. No existing safe route covers the same founded store, installed signed config and actual binary confinement with the stated boundary.

## One existing signed example, shared at compile time

Extract the exact public 249-byte signed descriptor currently embedded in the
[HTTP helper](../crates/vault-core/src/http/joining/tests.rs#L1219) to
`crates/inkfold-testkit/tests/fixtures/scr-070-install-descriptor.bin`. Decode the existing literal
during preparation of the patch. Do not regenerate or re-sign the fixture. Its byte count is 249 and
its SHA-256, including the signature, is
`8b400639c2d7121c6210059d6f1f333116b4fb6d49094b93414bbb2bcfb965d6`.
The [SCR-070 example](070-invites-and-enrolment.md#example-run-test-values) separately records the
hash of the unsigned portion. This is a test fixture outside the contract vectors and requires no
crate dependency. There is no fixture runner, dynamic file handoff, secret input or output channel.

- **T37e2 / vault-core.** Change only the existing `descriptor() -> Vec<u8>` helper to read the shared
  bytes with `include_bytes!("../../../../inkfold-testkit/tests/fixtures/scr-070-install-descriptor.bin")`.
  Preserve its return type and the entire `the_two_files` test, including its checks that the route
  reads once, returns octet-stream and serves exactly those bytes.
- **T44e1a / inkfoldmail.** Add one case in
  [first_owner.rs](../crates/inkfoldmail/src/init/vault/tests/first_owner.rs) and read the same public bytes with
  `include_bytes!("../../../../../inkfold-testkit/tests/fixtures/scr-070-install-descriptor.bin")`.
  Use the existing nonroot `fixture()` to make the real T44e3 layout. In a short scope, acquire both
  locks through `lock_layout`, open the existing `system.db` with `Founding::open`, and seed only an
  existing typed `Install` through `write_install`. Use the published SCR-070 example ID (bytes
  10 through 1f in hex), name `Example home`, Tailnet, its public identity, and creation timestamp
  1,798,502,400. Assert the foundation can still proceed and the descriptor file is absent. Drop
  the database and both locks before calling the ordinary `first_owner` retry. Use the SCR-070
  public example's test signing input, host `vault.example.org`, port 443 and roster fingerprint,
  and an existing synthetic owner login in `example.org`. Use the existing fixture's later clock
  for the retry. Use a synthetic invite SPKI as the existing tests do. The example link's placeholder
  identity and SPKI are not inputs to the descriptor comparison.
- **Witnesses.** Inside the ordinary one-shot consumer, decode the invite with the existing budget
  and zeroizing buffer, and verify the descriptor with the invite's identity. Check agreement of
  install ID, identity verification, Tailnet mode, canonical base host/port and roster fingerprint.
  After return, compare the published file byte-for-byte with the shared fixture and re-open the
  existing store to verify the original creation time and that founding now refuses. Keep the
  invite's fresh account ID and secret random. No deterministic control of the first-owner path,
  direct SQL, partial insert or production code change. Retain the existing random fresh-install
  and restart tests.

**Ownership.** A released test-only card may touch the shared binary fixture under
`crates/inkfold-testkit/tests/fixtures/` (`@Inkfoldmail/ws11`), the existing HTTP fixture helper under
`crates/vault-core/src/http/joining/tests.rs` (`@Inkfoldmail/owners`), and one additive first-owner case
under `crates/inkfoldmail/src/init/vault/tests/first_owner.rs` (`@Inkfoldmail/owners`), plus its card
and status records. Ask for the T44e1a and T37e2 owners' review. The reviewed tests establish
descriptor compatibility with the existing HTTP reader. They do not prove same-store runtime
startup or TLS pin agreement.

## What would release a same-store follow-up

For guarded runtime evidence, require a reviewed fixture-only way to adopt the actual founded data without opening the auth sibling or recreating its database, make the signed SCR-033 test configuration and confirm that the real start accepts it. The intended order is rootless bootstrap, closure, an isolated runtime consumer, then descriptor verification. SCR-033 decisions 5 and 8 establish the one root-owned runtime file `install-id` and its reserved 12-zero-byte test ID. Within this disposable scope the expected host ID is that same file. Any follow-up must resolve the SCR-070 spelling explicitly, reuse one ID across it, signed TOML, DB, descriptor and invite, and preserve the original timestamp on retry. It must also supply the actual TLS listener pin. The current in-process helper does not take a reserved ID from its caller. A rootless test child using explicit setup can exercise the data-path part if separately reviewed, but does not stand in for the installed-config admission and daemon's actual mount/UID proof. Broader auth or edge seams are outside this card. The current runtime uses `NoEdge` in [clients](../crates/vault-core/src/clients.rs#L186), so activation remains separate.

Evidence here is source inspection only. Do not report a started disposable vault, successful real enrolment or an operator installation from this SCR.
