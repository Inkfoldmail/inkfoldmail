# Extended Train 27

Local staging continues the six-member Train 27 review head `6c2455db`, which contains #426 at `19aebea2`, #436
at `6c7ea9d2`, #437 at `3106d194`, #438 at `ef2385b1`, #439 at `fda1881a` and #440
at `76f91cc7`.

| Pull request | Head | Local merge |
|---|---|---|
| #441 | `142c00bd` | `fb913ac4` |
| #442 | `b12a45de` | `b1260282` |
| #443 | `d569031baf9d0c07b36d2397e9eea3c49e204eea` | `4a7bc2cc` joined original `2c32bd25`. `4c55a410` joined the correction. |
| #444 | `13932d9751cda9d4741e231fd37cf9f70685a9e5` | `c239f4eb` |
| #445 | `dbe19289b7e740b592aa28159ea97a3bde1f6c24` | `752b50a1` |

## Hand joins

- #441, the plan: retain the newer SMTP prerequisites and add T24e6a.
- #442, the plan, the T44 card and the SCR index: add T44e1a and SCR-184 and retain the
  existing T44e2a status, the T44d1d card and the existing SCRs.
- #443, the endpoint guide and the SCR index: update the administration status for
  `Invite/set`, keep the remaining administration design references, and add SCR-185.
- #444, private startup and method dispatch: keep both builders and method state.
  Startup calls `with_key_get`, `with_device_get`, then `with_invites`. Device reads
  reuse the Key/get database reference. The invites join adds one reference, for the
  existing assertion of four store references and eight system references. Keep the
  private admin capability and the complete assertions from both TLS test parents.
  The plan and SCR index keep the earlier Key/get evidence and add T47b4a and SCR-187.

## Verification

- The fresh combined default-feature test build failed before #443's correction because the
  administration tests could not find `plain_store`. The clean merge at `4c55a410` makes the
  fixture available within the existing test module in both build modes. The corrected default
  workspace check passed on `75d51935`.

- #445 merged with no conflicts. Its tree matches `git merge-tree --write-tree`. An independent
  SHA-256 check matched all 88 tracked contract files to the lock. Five RFC files were added
  under SCR-197, the DSN provenance README digest was refreshed, and every previous RFC digest
  was preserved. The join touched only references and their records.

- At local integration head `1fc4a0a9`, an offline focused Nextest run passed all 86 selected
  tests, with 1,353 outside the selection. That run used a reserved existing build target.
  ```sh
  cargo nextest run --offline --locked -j 1 --no-fail-fast \
    -p vault-core -p inkfold-jmap -p inkfold-admin-api -p edge-out -p inkfoldmail \
    --features vault-core/test-install \
    -E 'test(start::tests::with_keys::clients::) | test(methods::tests::) | test(devices::tests::) | test(administration::tests::) | test(invites::tests::) | test(clients::tests::one_store_and_one_pool) | test(dkim::) | test(first_owner::)'
  ```

- All 15 private TLS tests passed together. The Session test exercises `Key/get`,
  `Device/get` and `Invite/set` at the same listener. The matrix and revocation
  tests exercise account isolation and refusal. The existing invite assertions
  cover capability and install scope, role, persistence, audit and the browser-only refusal.
- The selection also covered key and device dispatch, administration and invite handlers,
  the shared-pool ownership witness, 21 DKIM tests and ten disposable first-founder tests.
- At corrected integration head `75d51935`, the full workspace passed 5,926 tests with 109
  configured skips. Default all-target checking, all-feature Clippy, formatting and the static
  gates passed.
- All four hosted checks passed for Train 26. Its hosted workspace run passed 6,023 tests with
  120 configured skips. The mutation run had 393 caught, two timeouts and six missed out of 401.
  Follow-up regression coverage is owed for the six missed in `key_get` and `key_bytes_or_null`.
- Train 27 joined the actual Train 26 merge `2ed9d035` at `4fde612b`. That merge matched
  Git's automatic merge tree and kept the previous Train 27 tree byte for byte. The prep
  changes after `75d51935` are documentation only.
- [Train 27 (#469)](https://github.com/Inkfoldmail/inkfoldmail/pull/469) merged into
  `main` at `de27dc9c`. All seven applicable hosted pull-request checks passed,
  and all 12 checks passed on the resulting `main` run.
