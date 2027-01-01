# SCR-204 proposed — start the real disposable daemons on the founded store

**Status:** The CTO accepts and releases the rootless T44e1a4 fixture under the CEO’s delegation after independent review of `afbaac9e`, 2027-01-01. Ordinary installed execution remains held. Base T44e1a3 at `4e716aab`. The intended consumer is the existing T31 throwaway runner and marked daemons, including the startup and TLS fixture under SCR-196 (reviewed source `f79180f2`). Its privileged Linux witness remains separate from this design. Align the implementation base with the reviewed T31 source before coding. No production actions, accounts or credentials, operator command, feature expansion, sandbox change, auth protocol, edge authority or recovery decision.

## T44e1a4 — rootless paired-directory adoption

Release this preparatory step separately. It is an additive `inkfoldmail` test on T44e1a3.
It never invokes an external program, uses the installed paths, changes owners or launches a daemon.

1. Run ordinary first foundation on one existing nonroot `Scratch` and let it close both handles.
   Keep the `Scratch` in the same test process. Create one fresh, exclusive `adopted` sibling of
   `vault` below that same scratch container. The helper's only argument identifying storage is
   the live `Scratch` owner. Paths are the fixed `vault/data`, `vault/auth`, `adopted/data` and
   `adopted/auth`. The caller cannot supply paths or hand ownership to another process.
   Save the two parent and two store device/inode pairs with non-following metadata. Record the
   inode of each original DB and the published public descriptor. Reuse the existing layout,
   rootless UID/mode and plain-file checks, and acquire S1 data then auth through `lock_layout`
   before moving. Hold both original handles until success or rollback, then drop them in the same
   process. The adopter opens no database and reads no auth content.
2. Adopt data then auth. Use the safe `rustix::fs::renameat_with(..., RenameFlags::NOREPLACE)`
   already used for descriptor publication by this fixture, with already-open parent directories
   and fixed relative child names. Check that both parent names still resolve to the saved
   inodes and that their open descriptions agree before each move and inverse. Check each
   source inode, and allow an absent destination only. After the first move and before the
   second, verify the moved data inode, source absence and untouched auth inode again.
   Fail rather than copy, replace, change owner or fall back to a different move. Verify both
   final paths and original file identities before declaring success.
3. Keep a record of the moved names inside this helper only. If auth cannot be moved, restore only
   the original data inode to its original now-empty name. If both moved and final verification
   fails, restore only verified moved names, auth then data. Each inverse also uses no-replace
   and checks both parent inodes, the moved directory and the vacant original name. Verify
   the restored device/inode and absence of the adopted name after each inverse. If those
   facts are unprovable, report unresolved rollback and leave that entry untouched. A fault in
   one inverse does not skip a separately safe inverse. No removal, recursion, chmod or chown
   on behalf of the adoption helper. A refusal never reports success based on a path alone.
4. Run the ordinary fixture cleanup for its own single scratch tree. The helper never hands an
   arbitrary directory to `Scratch::drop` or recursively cleans individual adopted paths.
   Use a test step to inject an existing destination between moves and a failure after both
   moves, and assert rollback leaves collision entries untouched and restores the original
   inodes. Separately cover inverse refusal on an occupied original name or substituted inode:
   leave both affected names alone and assert that outcome before the test removes only its own
   canaries. The success test checks both directory inodes and both DB inodes, the public
   descriptor inode and bytes, and that the original names are absent. Check both locks contend
   during the move and are available after the adopter returns. No daemon or account read is needed.

**Card ownership.** `crates/inkfoldmail/src/init/vault/tests/first_owner.rs`, the small rootless
helper/cases it owns, and the card, status, SCR and index. Keep other source, guards, CLI and
existing tests unchanged. No new manifest entry. This stage proves identity-preserving move and
fail-closed recovery inside a private scratch tree. It does not prove real UID separation,
cleanup on a destroyed runner, installed-config admission, TLS or live daemon startup.

## Held follow-up — ordinary disposable daemon startup

The remainder is the held design. Before any release it must resolve the exact trusted producer,
retention, staging adoption and cleanup. Reuse the T44e1a4 no-replace primitive and policy, not its
same-owner assumptions.

## One adoption test and one transfer of ownership

Run the existing nonroot T44e1a3 producer to completion, adopting only its two actual store directories after the test process exits. Then run the existing T31 vault/auth launcher. Keep the former supervisor/worker design withdrawn. There is no privileged founding worker, no overlap between the founder and daemon lifetimes, and no inherited directory or database handles.

1. **Admission and fixture inputs.** Reuse T31's Linux throwaway opt-in and root check, its strict no-existing-path check, its one reserved SCR-033 ID and its known public Tailnet configuration. Make one unique root-owned staging parent on the device that would contain both `/data` and `/auth`. Give the existing nonroot fixture UID/GID its own child directory, and reject an identity equal to root, CORE, or AUTH. This is the existing ordinary CI fixture identity, not a new account. Stop if a safe same-device staging location is unavailable. The launch driver selects the ID once. Use the same ID in the T44e1a3 input, signed TOML, the root-owned 16-byte `/etc/inkfoldmail/install-id`, the database, descriptor and invite. In this fixture that existing host file is the realization of the SCR-070 decision 3 install ID. No dotted or secondary ID file.
2. **Unprivileged producer.** The driver invokes one exact test case in the existing locally built `inkfoldmail` test executable under that unprivileged identity. Require the locally built exact test artifact found in Cargo's structured test-build result, an exact fully qualified case name, no library-test filter fallback, exit status success and exactly one passing and zero ignored tests. A zero-test success fails admission. Do not trust a user path or a filename search. The named case uses the private `Scratch` and existing fixture maker, the offline parser and the T44e1a3 reserved-ID handoff. Only the managed staging path and public inputs cross the boundary. The producer has no root authority, performs the one-shot invite decode inside both S1 lock lifetimes, and checks that the public invite fields agree with its descriptor and the public fixture inputs. The install signer and invitation remain in the producer and are dropped there. It returns only success or failure and safe diagnostics. For this case only, retain the stage with a distinct ownership token issued at exclusive creation and tied to the original driver-owned parent inode. Do not expose an arbitrary-path constructor, change general `Scratch::drop`, or recursively delete any user-supplied path. Unexpected termination or failure prevents adoption and startup.
3. **Adoption after complete closure.** After reaping the child, the root test driver validates only filesystem metadata and the public descriptor. Require the completed plain marker and the known T44e3 paths. Check the directory and file types, owner and devices and refuse links, extra entries, SQLite sidecars or any replacement. The founding fixture should close its DB and leave no sidecar. Do not remove or retag an unexpected one. Use a root-owned staging parent searchable by the worker while it runs. After reaping that sole worker, remove worker search permission on the parent and validate under the exclusive throwaway run before adoption. The worker cannot start descendants or retain store descriptors. Record and recheck device/inode pairs of both directories, each original DB and the public descriptor. Assign only the fixed T31 identities and T44e3 modes in the table below. Use checked no-replace renames on the same device to adopt `<stage>/vault/data` as `/data` and `<stage>/vault/auth` as `/auth`, retaining the original directory and file inodes. No database reads by the adopter, copy, SQL, migration, recreate, symlink or bind-mount fallback. Track each completed move separately, including the data-only state between the two moves. Recheck both original parent inodes, source absence, moved inode, and untouched auth identity at that point. Default T31 `Made` tracks only path names and is insufficient here. If either move or final admission fails, admit no daemon, roll back only tracked moves against their original inode and vacant source with a no-replace inverse, in reverse order, and verify any stage/destination inode against the ownership token immediately before removal. Name or parent substitution leaves the entry untouched and the fixture unresolved, with no recursive deletion of a substitute. The isolated throwaway machine is discarded if the driver dies mid-adoption. Keep existing teardown and timeout on all ordinary exits.
4. **Normal confined start and probe.** The narrowly scoped T31 adoption variant skips creating DATA, LOGINS and their two preexisting child directories. Keep its normal config, ownership, marker and launch routines and prior invocations. Start real marked `vault-auth` and `vault-core` under their own existing UIDs/GIDs, through their normal startup input. The adopted directories contain the old `auth.db` and founded `system.db` by inode. Auth takes its own `/auth` S1 lock, core takes its own `/data` S1 lock, and only the existing `auth-core` IPC directory is shared. Readiness uses the ordinary bounded T31 checks. Fetch the existing install-descriptor endpoint over the real loopback TLS listener and compare exact bytes with the public file in the adopted store. Validate the TLS peer pin. No auth file access by core, login, enrolment, new database write by the driver, or provisioning of a second account.

## Ownership, locks and endpoint details

| Path or item | Existing T44e3 host CLI | T44e1a scratch before adoption | T31 runtime after adoption |
|---|---|---|---|
| Vault parent, `.init-done`, `backup` | Host operator root owns them. The marker is 0600 and backup 0700. | Existing nonroot fixture owner acts as the root stand-in. | Stay in stage, outside daemon paths. |
| `data` | Vault-core 47201:47201, 0755. | Stand-in UID/GID owns directory and original files. | `/data`, 47201:47201, 0755. `system.db` and descriptor 0600. `accounts`, `snapshots`, and T44e3's `tls` 0700. |
| `auth` | Vault-auth 47202:47202, 0700. `auth.db` 0600. | Stand-in UID/GID, same modes. The founder takes the auth directory lock but doesn't open the auth DB. | `/auth`, 47202:47202, 0700. Same `auth.db` inode, 0600. No auth view or handle goes to core. |
| `auth-core` and `vault-health` | Outside the T44e3 layout. | Absent from the producer. | Existing T31 socket-directory rules. `auth-core` AUTH:CORE 0710 and `vault-health` CORE:47205 0710. |

T44e3 serializes layout on the **parent** directory and publishes `.init-done` last. SCR-078 S1 as amended by SCR-104 change 7 S1 requires separate locks on the data and auth directory inodes. The producer takes both in data/auth order and holds them through database work and one-shot invite consume. The driver reaps it and verifies both are released before adopting and starting anything. No lock FD is inherited, forwarded or recreated on a shadow directory. Show identity by `(st_dev, st_ino)` before adoption, at admission and during daemon readiness, and contention at both runtime paths. Keep any auth probe metadata-only and use the named identities.

SCR-033 already defines the signed config's `[client]` endpoint and certificate. Reuse T31's loopback client address, its API hostname and existing P-256 certificate construction. Supply host/port and SHA-256 of the exact configured certificate **SPKI DER** to the producer, and verify the same SPKI on the actual TLS leaf during the existing T31 rustls witness. Retain SCR-196's exact leaf-certificate pin and TLS 1.3 signature verification as independent checks, and use its launcher and TLS witness without invoking its login provisioning. Use approved preexisting fixture values only. The invitation's public SPKI differs in purpose from its identity public key. The SCR-033 configuration signer, the Directory signing key, `found`'s routing key and installation identity retain separate roles. Startup uses only current daemon startup frames. No new handling of real keys, accounts or credentials is authorized.

## Release requirements

Own only a named producer test and fixture retention in the existing `inkfoldmail` test module, the test-only T31 constructor/adoption and one exact test invocation, and card/SCR/status documentation. Preserve default and release guards and all old tests. Review the exact executable discovery and public handoff, safe same-device no-replace move primitive, fixed-name metadata validation/ownership updates, failure cleanup, and test dependency diff before release. The existing daemon launcher does not expose an adoption API, and plain `std::fs::rename` can replace a destination. Reuse an already available no-replace API if permitted. If the testkit needs the workspace's existing Rustix fs edge, ask for a separately reviewed dev-only G3 allowance and existing package and feature evidence. No additional registry crate or product dependency is authorized. Review the testkit lifecycle against SCR-196 A1; all existing throwaway gates and log protections continue to apply.

Acceptance is one real descriptor reply on the same two verified adopted stores with ordinary startup guards, marker, ownership, TLS pin and both lock witnesses. A rootless check can cover input/refusals and metadata validation but cannot stand in for the exact throwaway Linux execution. Add refusal witnesses for an existing destination, wrong owner or link, partial adoption, a substituted inode and a changed config or pin. Keep current enrolment and activation holds. This design has source evidence only.
