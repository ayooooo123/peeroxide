## Summary

<!-- 1-3 bullet points: what changed and why -->
-

<!-- Link related issues: Closes #N, Resolves #N, Fixes #N -->

## Model attribution (G12)

<!-- Required: name the lead model that authored this PR (or `human`). Every local commit must also carry a `Model: <name>` trailer. -->
Lead-model: <!-- e.g. gemini-4-neon, gpt-6.2-sol, claude-opus-5-5, human -->

## Cross-maker review (G1)

<!-- Before marking this PR ready for review, a reviewer from a different maker than the author must post a PR review or comment containing:
Reviewed-by-model: <reviewer-model>
Review-verdict: approve
(Optional: Review-head: <short-sha>)
-->

## Motivation

<!-- Why is this change needed? What problem does it solve? Delete for trivial fixes. -->

## Changes

<!-- For small PRs: prose description is fine.
     For larger PRs: use a table like the one below. -->

| Crate | Change |
|-------|--------|
|       |        |

## Public API Changes

<!-- DELETE this section if no public API surface is affected.
     If API IS affected, you MUST fill this out. -->

<!-- All changes below are: [ ] Additive only (semver-compatible) / [ ] Breaking (requires maintainer approval) -->

| Crate | Symbol | Change |
|-------|--------|--------|
|       |        |        |

## Testing

<!-- How was this verified? Which test suites pass? -->

- [ ] `cargo test --workspace`
- [ ] `cargo test -p peeroxide-cli --test live_commands -- --ignored`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`

## Notes

<!-- Anything reviewers should pay attention to. Migration steps, known limitations, follow-up work. Delete if empty. -->
