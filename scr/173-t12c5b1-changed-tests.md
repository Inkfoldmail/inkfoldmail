# SCR-173: The merged tests that card T12c5b1 changes

- Status: accepted by the CTO under the CEO's delegation, 2027-01-01, after independent review of the joined commit.
- Spec text: none.

## Why

The card adds a second check of locked memory: after the configuration is read, a start is refused when the limit is below
the figure for the configured accounts, and a configuration without `accounts` is no start. The merged start tests ran
with a limit of 64 MiB and a configuration without `accounts`, so they would all end at the new line.

## What changes in `crates/edge-smtpd/tests/start.rs`

`config()` gains `accounts = 2` and `[vault] directory_key`, and its four signatures are made again with the disposable
key that the file names. The limit `ENOUGH` is `-l 824682`, the figure for 2 accounts.

| Test | What changes |
|---|---|
| `inv_1_port_25_is_held_without_listening_and_the_capability_is_gone` | the limit |
| `a_high_port_needs_no_capability_and_runs_the_same_code` | the limit |
| `inv_1_a_place_of_the_sandbox_that_is_missing_is_a_refusal` | the limit |
| `inv_1_a_keys_folder_that_is_not_as_it_must_be_is_a_refusal` | the limit |
| `port_25_without_the_capability_is_a_refusal` | the limit |
| `a_certificate_put_in_place_after_a_refused_start_is_taken` | the limit |
| `inv_8_a_bad_certificate_file_is_one_line_and_no_port` | the limit |
| `inv_8_the_certificate_file_is_checked_with_real_uids` | the limit |
| `inv_8_a_configuration_that_is_refused_binds_nothing`, `inv_8_a_refused_configuration_comes_before_the_certificate` | the content of `config()` only |
| `the_files_of_these_tests_are_good_ones` | gains asserts on `accounts` and on the file without it |

`inv_1_a_limit_that_is_too_low_ends_the_start_before_the_configuration` does not change. No test is removed, renamed or
skipped, and each asserts what it asserted.

## Beside them

- `src/sandbox_tests/work.rs`: the helper `daemon` reads one environment variable that gives small limits to two new
  tests. The merged tests do not set it and run as before.
- The passed count of the sandbox step in `ci.yml` rises by the two new tests.

## The earlier checks with stronger assertions

| Test | What changes |
|---|---|
| `deliver::tests::a_check_past_480_seconds_is_451`, `deliver::tests::the_check_ends_480_seconds_after_the_end_of_the_data` | Serialize these two assertions on the shared process log and check only the suffix written during each delivery. This keeps the assertions on the presence and absence of the timeout line. |
| `keys::tests::inv_6_a_full_queue_is_no_key` | Also checks the `QueueFull` series in the existing counter. |
| `keys::tests::inv_6_a_thread_that_has_ended_is_no_key` | Also checks that the worker's exit is signalled to the caller. |
| `routes::tests::watch_takes_a_replaced_file_after_10_seconds_and_not_before` | Unwraps the result of starting the worker before spawning the periodic task. All replacement assertions remain. |

The other callers of `Keyed::new` receive the added worker-exit signal and keep their existing assertions.
