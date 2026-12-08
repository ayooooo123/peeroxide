## Summary

<!-- 1-3 bullet points: what changed and why -->
-

<!-- Link related issues: Closes #N, Resolves #N, Fixes #N -->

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

## Model attribution (G12)

<!-- Required: name the lead model that authored this PR (or `human`). Every in-scope commit must also carry a `Model: <name>` trailer. -->
Lead-model: <!-- e.g. gemini-4-neon, gpt-6.2-sol, claude-opus-5-5, human -->

## Cross-maker review attribution (G1)

<!-- Audit gates run from the PR's own workflow files; a PR can edit a gate, a script, or a baseline.
Policy integrity lists such edits for the maintainer at merge (and stays out of every ruleset).
G1 checks that a review record names the exact head and a different maker; it cannot prove who wrote the record.
The maintainer's merge is the trust boundary.
Submitting, editing, or dismissing a GitHub PR review refreshes G1 automatically; a review record posted in a plain PR comment needs a maintainer rerun of G1.
Before marking this PR ready for review, record a PR review or comment from a model maker that differs from every declared author maker:
Reviewed-by-model: <reviewer-model>
Review-verdict: approve
Review-head: <exact-40-char-head-sha>
-->

## Testing

<!-- How was this verified? Which test suites pass? -->

- [ ] `cargo test --workspace`
- [ ] `cargo test -p peeroxide-cli --test live_commands -- --ignored`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`

## Notes

<!-- Anything reviewers should pay attention to. Migration steps, known limitations, follow-up work. Delete if empty. -->
