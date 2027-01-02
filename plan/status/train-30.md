# Train 30 integration and acceptance

## Merged acceptance

[Train 30 (#477)](https://github.com/Inkfoldmail/inkfoldmail/pull/477) merged
as `f6d48755e6ed7c2ce7e71c72807805dd8355be8d`. The merge includes the
reviewed replay and the actual [Train 28 and 29 merge (#476)](https://github.com/Inkfoldmail/inkfoldmail/pull/476)
at `2abfdb15`. All seven applicable hosted PR jobs passed at
`6810fdde6834eae434bae4d4f4d3c58c1fc86bf2`, and all 12 main push jobs passed
at `f6d48755`. The #476 and #469 PRs each passed their seven applicable
hosted jobs, and the main pushes at `2abfdb15` and `de27dc9c` each passed
all 12 jobs.

The exact confined installer cases passed again on both Linux musl
architectures, ARM64 and x86-64, at the #477 PR head.

- #449 used `tests::an_enrolled_member_logs_in_and_reads_its_inbox`.
- #457 used `tests::an_invited_owner_enrols_over_a_live_edge_link`.

#473 adds regression fixtures for the targeted `Key/get` cases.
Mutation evidence stays scoped to the cases and source pins exercised.
The installed activation and real-mail gates remain held.

## Historical replay and archived local integration

Local branch `742-train-30` starts at `f6503e97` with the actual Train 27 merge and
the corrected #449 fixture already in its ancestry. The original #474 source and
the reviewed SCR-247 correction were joined separately. The corrected fixture and
repository-check paths are retained. The historical results below apply
to the archived local integration. At that point, the replay's integrated
builds and Linux acceptance were pending.

- Base: reviewed local Train 29 at `e245f29b7acdce48cd638e0438cfd9107aaa0bff`.
- Branch: `657-train-30`. Staged membership includes #463–#468, #470 and #472–#475. The Train 29 documentation refresh and reviewed #449 fixture correction are integrated. Astra confirmed the join at `1af136e2`.
- Integrated checks at that stage covered focused portable tests and static review. The real-daemon #449 and #457 installer cases still awaited both Linux musl architectures. #471 and #423 are outside this train. Live exposure and real-mail release retain their separate gates.

| PR | Exact source tip | Merge | Manual resolution |
|---|---|---|---|
| #463 | `1ea86039a71ad5a67e24028e334653ace373467b` | `ebe97827` | Retain Train 29 plan rows and SCR index. Add T24e4a and SCR-210 |
| #464 | `b652a2136f45eeee1570e1fda5b5f6a1c629dcf6` | `46a915e8` | Add T24d3 and retain SCR-198 §1 and §3 acceptance and the §2 transport hold |
| #465 | `ee717c3e17c274fef4854c3c1a8da9b1ad539b6f` | `ea5b81e8` | Add T24e6d while retaining newer SMTP and report rows |
| #466 | `a04870780045f83c0fe6e5b8a0ae699c69a34573` | `caf7699f` | Keep the #462 test-dispatch note and the corrected wrap contract |
| #467 | `960e712688f7474215f0a7b48b683ec1717583a2` | `3719761b` | Keep both test-only dispatcher builders and branches, and add T47b6 and SCR-206 |
| #468 | `5bb97cd60ecdd8cf257d7dce3c92e1d51708cb66` | `ac0c1a34` | Preserve the test-only revocation and completion opt-ins and add SCR-207 |
| Train 29 docs refresh | `84f1c21b` | `fe2e127e` | Clean machine merge |
| #470 | `9656e170` | `8370482c` | Preserve indexed decisions and add SCR-211 |
| #472 | `7055ba6c` | `5f74b732` | Add T24d4 and SCR-198 §4 while retaining the transport hold |
| #473 | `76658138` | `a93742a5` | Add T47b1b to the technical plan and card while retaining all device cards |
| #474 | `1438dc62` | `8c8fcdca` | Add T24e3a and SCR-215 under disposable fixture scope |
| #475 | `92cf8e8b` | `0fd889d0` | Preserve indexed decisions and add SCR-213 |
| #449 correction | `e033d5c30525bb80859c931a12919f0b39a713c0` | `1af136e2` | Preserve the shared owner helper for #457 and the standalone provisioning helper and account-device witness for #449 |

For each merge, the first parent is the preceding integration tip and the second parent is the exact reviewed source tip. Each resolved tree matches the corresponding `git merge-tree --write-tree` output on every path outside its conflict set. The manual source resolution combines the two independently gated test-only paths in `vault-core/src/methods.rs`. Private listener startup calls none of the test-only key-write, revocation and completion builders. The #468 completion path still borrows the checked caller for API work and transfers that exact caller to its completion ticket.

## Integrated evidence

At `ac0c1a34`, the two focused `vault-core` runs used one job, offline mode, debug symbols disabled and incremental compilation disabled.

- Default: `cargo nextest run --locked --offline -j 1 -p vault-core -E 'test(methods::) | test(completion) | test(publication)'` passed 38 tests, with 658 outside the selection.
- Test-install: the same command with `--features test-install` and `| test(start::tests::with_keys::clients::)` appended to the filter passed 54 tests, with 745 outside the selection. All 16 private TLS startup cases passed.
- `cargo fmt --all -- --check` and `git diff --check` passed. All 88 contract digests match. At `ac0c1a34`, offline `cargo xtask test-install-guard` passed for all four guarded packages. Default checks totaled 1,049 passing tests with 18 configured skips.
- At `0fd889d0`, the focused joining, publication, methods and Key/get selection passed 78 tests (851 outside the selection). The `test-install` run passed 92 (726 outside), including all 16 private TLS startup cases. The scoped report and DeviceList flight selection passed 37 (1,513 outside).
- At `1af136e2`, the portable `inkfold-testkit` install suite passed six tests in each of the default and `inkfold-config/test-install` configurations, with 26 configured skips in each. The device-key fixture passed in both runs. The edge-out unexpected-frame boundary test passed separately (one selected, 274 outside). Full workspace, hosted and Linux musl verification were pending at that archived tip.

T24e4a pair use stays fixture-only. T24d3 report transport, T24e6d live signing and dialogue joining, and live `Key/set` and `Device/revoke` activation remain held.
