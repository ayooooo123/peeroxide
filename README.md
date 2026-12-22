# peeroxide

`peeroxide` is a pure-Rust implementation of the Hyperswarm P2P networking stack, wire-compatible with the Node.js reference network. It is built for Rust application developers and CLI users who need topic-based peer discovery, NAT hole-punching, and encrypted streams that interoperate directly with Node.js Hyperswarm peers.

[![CI](https://github.com/Rightbracket/peeroxide/actions/workflows/ci.yml/badge.svg)](https://github.com/Rightbracket/peeroxide/actions/workflows/ci.yml)
[![MSRV](https://img.shields.io/badge/MSRV-1.85-blue)](https://blog.rust-lang.org/2025/02/20/Rust-1.85.0.html)

## Install the CLI

The `peeroxide` CLI bundles nine subcommands (`init`, `node`, `lookup`, `announce`, `relay`, `ping`, `cp`, `dd`, `chat`) for testing connectivity, transferring files, or chatting over Hyperswarm. Prebuilt binaries need no Rust toolchain.

**Homebrew (macOS / Linux):**

```bash
brew install rightbracket/peeroxide/peeroxide
```

Homebrew auto-taps `rightbracket/peeroxide` on first use. Prebuilt binaries ship for macOS (universal Apple Silicon + Intel), Linux `x86_64` (glibc), and Linux `aarch64` (glibc).

**Cargo:**

```bash
cargo install peeroxide-cli
```

**Build from upstream `main`:**

```bash
brew install --HEAD rightbracket/peeroxide/peeroxide
```

Verify the install:

```bash
peeroxide --help
peeroxide chat --help
```

Tap details, upgrades, and uninstall steps live in <https://github.com/Rightbracket/homebrew-peeroxide>.

## Quick Start (Library)

```rust
use peeroxide::{spawn, discovery_key, JoinOpts, SwarmConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = SwarmConfig::with_public_bootstrap();
    let (_task, handle, mut conn_rx) = spawn(config).await?;

    let topic = discovery_key(b"my-application");
    handle.join(topic, JoinOpts::default()).await?;

    while let Some(conn) = conn_rx.recv().await {
        println!("connected to {}", hex::encode(conn.remote_public_key()));
    }
    Ok(())
}
```

## Architecture & Crates

```text
peeroxide-cli          — command-line toolkit (init, node, lookup, announce, relay, ping, cp, dd, chat)
└── peeroxide          — topic-based peer discovery + connection management (Hyperswarm)
    └── peeroxide-dht  — Kademlia DHT, Noise handshakes, hole-punching, relay (HyperDHT)
        └── libudx     — reliable UDP transport with BBR congestion control (libudx)
```

- **peeroxide** [![Crates.io](https://img.shields.io/crates/v/peeroxide.svg)](https://crates.io/crates/peeroxide) — High-level swarm management and topic-based discovery.
- **peeroxide-dht** [![Crates.io](https://img.shields.io/crates/v/peeroxide-dht.svg)](https://crates.io/crates/peeroxide-dht) — HyperDHT implementation including Kademlia routing, hole-punching, and Noise handshakes.
- **libudx** [![Crates.io](https://img.shields.io/crates/v/libudx.svg)](https://crates.io/crates/libudx) — Pure-Rust UDX protocol with BBR congestion control.
- **peeroxide-cli** [![Crates.io](https://img.shields.io/crates/v/peeroxide-cli.svg)](https://crates.io/crates/peeroxide-cli) — Terminal toolkit (`peeroxide` binary).

## Interoperability

All layers are validated with golden byte fixtures and live cross-language interop tests against the Node.js reference implementations. The stack uses pure-Rust cryptography (RustCrypto), has no C dependencies, targets Rust 2024 edition (MSRV 1.85), and runs on Tokio.

This fork reuses the received packet allocation for its payload and sends ready ACKs without spawning a task per datagram. ACK contents, congestion control, pacing, retransmission, and the wire format are unchanged.

Reference implementations:
- [hyperswarm](https://github.com/holepunchto/hyperswarm)
- [hyperdht](https://github.com/holepunchto/hyperdht)
- [dht-rpc](https://github.com/holepunchto/dht-rpc)
- [hyperswarm-secret-stream](https://github.com/holepunchto/hyperswarm-secret-stream)
- [libudx](https://github.com/holepunchto/libudx)

## Documentation & Contributing

- Full CLI and protocol guides live in [`docs/`](docs/src/SUMMARY.md) (build locally with `mdbook build docs/`).
- UDX wire details live in [`libudx/PROTOCOL.md`](libudx/PROTOCOL.md).
- See [`CONTRIBUTING.md`](CONTRIBUTING.md) for test suites, clippy checks, and the PR checklist, and [`VISIBILITY_POLICY.md`](VISIBILITY_POLICY.md) for public API rules.

## License

Dual-licensed under MIT OR Apache-2.0. See [`THIRD_PARTY_NOTICES`](THIRD_PARTY_NOTICES) for upstream license details.
