# SCR-018: what a push to `main` is compared with

- Status: Draft
- Date: 2026-12-28
- Author: backend engineer of task card T01b (Opus 5.6)
- Spec sections changed: none. This asks for a ruling on task card T01b, deliverable 4
- Protected parts touched: none
- Human review needed: none by B0.9, since it changes no part of the spec. The CTO can rule on it
- Sources: task card T01b, deliverable 4; `.github/workflows/ci.yml`

## Summary

The workflow runs `cargo xtask ci` for a pull request and for a push to `main`. The card says where the base
of a pull request comes from, and that `ci` fails the two diff gates when no base is found. It does not say
what a push to `main` is compared with. T01b builds the card as written, so after it merges **every run on
`main` fails** in `codeowners-paths` and `test-deletion`. Runs on pull requests are not affected.

## Changes

### Change 1: task card T01b, deliverable 4
- **Now**: "In CI that is the pull request's base branch."
- **Proposed**: "In CI that is the pull request's base branch, and for a push to `main` the commit that `main`
  was on before the push."
- **Why**: GitHub records that commit in the event (`github.event.before`), so it is a fact and not a guess.
  It takes one more variable in `ci.yml` and a few lines in `xtask/src/git.rs`. The alternative is to run
  the two gates for pull requests only; then a push that came without one is not checked.
- **Invariants and tests**: a fixture like those of `a_base_is_read_and_never_guessed`.

## What this does not change

The base of a pull request, and the local rule.

## Effects elsewhere

`.github/workflows/ci.yml`, `xtask/src/git.rs`, `xtask/README.md`.

## Open questions

Which of the two. Recommendation: the commit before the push.
