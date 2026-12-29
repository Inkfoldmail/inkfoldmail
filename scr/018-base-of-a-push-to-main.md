# SCR-018: what a push to `main` is compared with

- Status: Working reading of the CTO, 2026-12-28, in the rulings on pull request 12. It is a rule for the gates and changes no text of the spec. Recorded here for the CEO to accept
- Date: 2026-12-28
- Author: backend engineer of task card T01b (Opus 5.6)
- Spec sections changed: none. This is a ruling on task card T01b, deliverable 4
- Protected parts touched: none
- Human review needed: the CEO accepts an SCR (B0.9). This one changes no part of the spec, so the CTO ruled the gate rule and the pull request does not wait
- Sources: task card T01b, deliverable 4; `.github/workflows/ci.yml`

## Summary

The workflow runs `cargo xtask ci` for a pull request and for a push to `main`. The card says where the base
of a pull request comes from, and that `ci` fails the two diff gates when no base is found. It does not say
what a push to `main` is compared with. Built as written, **every run on `main` would fail** in
`codeowners-paths` and `test-deletion`. The rule below gives such a push its base.

## Changes

### Change 1: task card T01b, deliverable 4
- **Now**: "In CI that is the pull request's base branch."
- **Rule**: "In CI that is the pull request's base branch, and for a push to `main` the commit that `main`
  was on before the push."
- **Why**: GitHub records that commit in the event (`github.event.before`), so it is a fact and not a guess.
  The alternative was to run the two gates for pull requests only; then a push that came without one is not
  checked.
- **How**: `ci.yml` passes the value as one variable, `XTASK_PUSH_BASE`, for push events only. `xtask` uses it
  only when all three hold:
  1. it is 40 hex digits and not all zeros. This is checked before any call of `git`, because the value comes
     from outside;
  2. the commit exists in the clone;
  3. it is an ancestor of `HEAD`.

  Otherwise there is no base, and `ci` fails. So a force push to `main` fails, for a human to look at.
- **Invariants and tests**: `a_push_is_compared_with_the_commit_before_it` and
  `the_workflow_names_the_commit_before_a_push`.

## Limit

On `main` the branch is `main`, so the rule for a task card's branch can never fire there. The run on `main`
checks owners and lost tests again, and no more. The files of the human (`spec/`, `vectors/`, `deploy/`,
`CLAUDE.md`, `AGENTS.md`, `CODEOWNERS`) are guarded on the pull request's run alone.

## What this does not change

The base of a pull request, and the local rule.

## Effects elsewhere

`.github/workflows/ci.yml`, and how `xtask` finds a base.

## Open questions

None.
