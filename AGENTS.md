# AGENTS.md — peeroxide

Thin router for the `peeroxide` Rust workspace (Hyperswarm P2P stack, wire-compatible with Node.js).

## Workspace

- `peeroxide` — Swarm management and topic-based discovery
- `peeroxide-dht` — HyperDHT (Kademlia, Noise handshakes, hole-punching, relay)
- `libudx` — Pure-Rust UDX reliable UDP transport with BBR (`libudx/PROTOCOL.md`)
- `peeroxide-cli` — CLI binary (`peeroxide-cli/AGENTS.md`)
- `docs/` — mdBook docs (`docs/AGENTS.md`)

## Commands (MSRV Rust 1.85, 2024 edition)

```bash
npm ci --prefix tests/node                                      # once, for local Node.js interop tests
cargo build --workspace
cargo test --workspace                                          # unit + integration + Node.js interop
cargo test -p peeroxide-cli --test live_commands -- --ignored   # live public HyperDHT (needs internet)
cargo clippy --workspace --all-targets -- -D warnings
cargo doc --workspace --no-deps
cargo package --workspace
mdbook build docs/                                              # requires mdbook + mdbook-mermaid
ast-grep test -c sgconfig.audit.yml                             # G2 audit gate rules
```

## Hard Stops & Invariants

- **Public API break — HARD STOP:** `libudx`, `peeroxide-dht`, and `peeroxide` are `>=1.0`. Never modify or remove an existing `pub` signature, field type, or item without explicit human approval. If forced toward a break, stop, explain why, propose 2+ non-breaking alternatives, and ask.
- **CLI boundary:** `peeroxide-cli` adapts to library APIs (or adds new non-breaking APIs); never break a library crate for the CLI.
- **New `pub` surface:** Apply [`VISIBILITY_POLICY.md`](./VISIBILITY_POLICY.md) in the same commit: default `pub(crate)`, put `#[non_exhaustive]` on Config/Options/Event/Result/Error types (with `::new`/builder/`Default` in the same commit), and add `///` docs.
- **Test completeness:** "All tests pass" requires both `cargo test --workspace` (including `hyperswarm_cross_language_connect`) and `live_commands -- --ignored`.
- **No task artifacts:** Scan `git diff --name-only --diff-filter=A main` before committing; never commit `*_PLAN.md`, `*_PROMPT.md`, `*_TODOS.md`, or scratch notes unless directed.
- **Pushes & releases:** Keep commits local until asked. Never run `cargo publish`; `release-plz` publishes crates and `peeroxide-cli-v*` tags trigger `binary-release.yml`.

## Pointers

- [`VISIBILITY_POLICY.md`](./VISIBILITY_POLICY.md) · [`CONTRIBUTING.md`](./CONTRIBUTING.md) · [`peeroxide-cli/AGENTS.md`](./peeroxide-cli/AGENTS.md) · [`docs/AGENTS.md`](./docs/AGENTS.md)
