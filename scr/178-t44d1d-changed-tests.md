# SCR-178: T44d1d changes the merged vault report expectations

Status: accepted by the CTO under the CEO's delegation, 2027-01-01.

T44d1d adds the `folders above` verdict after `logins in data` and before the two web lines. The merged
tests in `crates/inkfoldmail/src/tests/vault_files.rs` need a per-test parent directory as the highest
ancestor to check. It has mode 0755 by default. This keeps the results independent of the owner and
mode of the build directory. Calls of `inspect` pass that parent as `top`.

| Merged test | Change |
|---|---|
| `a_healthy_vault_passes_what_can_be_checked_and_no_file_changes` | Add the new PASS line to `PASSING`. Keep the complete output, exit code, and unchanged-on-disk assertions. |
| `an_empty_or_missing_directory_fails_every_check_that_is_made` | Give the parent another user's write bit and require 14 FAILs in place of 13 for both the empty and missing vaults. All earlier checks still fail. |
| `the_folder_of_the_vault_is_roots_and_only_root_may_write_in_it` | Give the empty vault's parent another user's write bit so `vault's folder` still passes alone. Keep the original full list assertion and all other cases. |

Keep the complete report assertions and add the new verdict to them. Filtering out the verdict
would lose coverage of the whole report. The rest of the merged tests retain their assertions.
The existing `init vault` tests and the binary integration tests are untouched.

This changes no spec text, invariant, contract file, dependency or exit code. The accepted changes to
merged test expectations are confined to the three named tests and the shared fixture above.
