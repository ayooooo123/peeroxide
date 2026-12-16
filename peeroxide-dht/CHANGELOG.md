# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `DhtHandle::fully_bootstrapped()` waits for initial bootstrap completion.
- HyperDHT server handles, shared-server routing, and raw-stream allocation and connection.
- `HyperDhtHandle::mutable_put_signed`: store a mutable record with a caller-supplied signature (Node `mutablePut` with a precomputed `opts.signMutable`), so a guard can forward an endpoint-signed record. `mutable_put` now queries with `seq = 0` like Node; the stored seq is unchanged.
- `SecretStream::remote_handle` exposes libudx's `UdxStreamRemote` for the connection's UDX stream.
- `ConnectOpts::relay_through` and `ServerConfig::relay_through` race blind relay pairing with a direct path and migrate the same encrypted stream when the punch lands.
- `HyperDhtServer::take_connections` lets an actor own server controls and connection publication; `ServerConfig::for_swarm` applies hyperswarm's randomized-NAT relay policy.
- `AnnounceMessage::lookup` (flag bit 16). `announce` sets it when the node's lookup reply had no peers, as hyperdht does. **Breaking** for struct literals: the struct is not `#[non_exhaustive]`, so they must set the new field.
- `DhtHandle::reachable()` and `DhtHandle::randomized()`: dht-rpc's `!firewalled` and `randomized`.
- `HyperDhtError::TooFewNodesResponded` and `HyperDhtError::RemoteNotHolepunchable`.
- `HyperDhtServer::listen_in_background` and `HyperDhtServer::resume_in_background`: like `listen` and `resume`, but the first announce runs in the server's announce task, so the call returns without a DHT round trip.
- `HyperDhtError::HolepunchProbeTimeout` and `HyperDhtError::HolepunchDoubleRandomizedNats` (hyperdht `HOLEPUNCH_PROBE_TIMEOUT`, `HOLEPUNCH_DOUBLE_RANDOMIZED_NATS`).
- `HyperDhtError::RemoteAborted` and `HyperDhtError::RemoteNotHolepunching` (hyperdht `REMOTE_ABORTED`, `REMOTE_NOT_HOLEPUNCHING`).
- `HyperDhtHandle::validate_local_addresses` (hyperdht `validateLocalAddresses`).
- Secret-stream keep-alive (Node `setKeepAlive` / `sendKeepAlive`): `SecretStream::keep_alive_handle` and `SecretStreamWriteHalf::keep_alive_handle` return a cloneable `SecretStreamKeepAlive` whose `send_keep_alive()` writes one empty encrypted message through the stream's encryptor and write side, serialized with normal writes; a handle taken before `into_split` keeps working on the write half, and it holds the stream only weakly. `SecretStream::set_keep_alive(interval)` sends one whenever `interval` passes without a write. `SecretStreamError::Closed` reports a dropped or failed stream.
- `HyperDhtConfig::connection_keep_alive` (default `DEFAULT_CONNECTION_KEEP_ALIVE`, 5000 ms; `None` = Node `connectionKeepAlive: false`).
- `ServerConfig::peer_firewall` (`PeerFirewall`) refuses a peer by public key before the server replies, as Node `createServer({ firewall })` does. It runs after the client's Noise message is verified and before any reply, puncher, relay token or stream exists; `true` refuses, and a panicking hook refuses too. `HyperDhtServer` (from `create_server` or `create_shared_server`) and `run_server` both honor it.
- `NoiseWrap::remote_public_key` returns the remote static key once message 1 is received.
- `DhtConfig::nodes` seeds the routing table with saved nodes at startup (dht-rpc `nodes`); `DhtHandle::to_array` and `HyperDhtHandle::to_array` export known nodes, freshest first (dht-rpc `toArray`), and keep working after the node is destroyed.
- `DhtConfig::defer_random_punch` delays random punching after startup and after resume (hyperdht `deferRandomPunch`).
- `ServerConfig::relay_through_list` and `select_relay_key`: each server handshake picks a random blind relay from the list (hyperdht `relayThrough` as an array). `ServerConfig`'s relay address hints apply only to `relay_through`.

### Changed

- **Breaking:** `HyperDhtHandle::register_server` takes the server's public key instead of its target and also serves the server's own record to `FIND_PEER`/`LOOKUP` (Node `server.listen()` → `dht._router.set(target, { record })`). Previously a node that was itself the closest to its server — or the only DHT node, as a relay in a local testnet is — answered `PEER_NOT_FOUND` for its own key.
- Secretstream encrypts directly into its final wire buffer instead of allocating and copying an intermediate ciphertext.
- Secretstream's Poly1305 MAC hashes the message in place with the multi-block (AVX2) path instead of copying it into a padded buffer and hashing one block at a time.
- A reachable client whose address the DHT knows says `FIREWALL_OPEN` in its handshake (hyperdht `connect.js:441`) and, when a relayed server can punch, waits up to 10 s for the server to dial it instead of punching (`connect.js:243-245`); no dial fails with `HolepunchAborted`.
- Every connection made by `connect` (and `establish_stream`) or accepted by a server now sends an empty keep-alive message after 5000 ms without a write, as hyperdht does (`keepAlive: dht.connectionKeepAlive`), so a dead peer is found by the UDX retransmit timeout. `HyperDhtConfig` implements `Default` by hand to set it.
- `SecretStream::read` is cancel-safe: a partly read frame survives a dropped `read` future (Protomux drops it whenever it writes). A pending `read` also writes requested keep-alives.

### Deprecated

- `run_server` and `ServerSession`: use `HyperDhtServer` (`HyperDhtHandle::create_server`). `run_server` now only answers handshakes with a Noise reply; it advertises no addresses, answers no holepunch round and keeps no per-peer state. The legacy holepunch path behind it is gone.

### Fixed

- `relay_service` could not pair two firewalled Node.js peers: the relay node did not resolve its own key (above), and the responder-side secret-stream header of a control connection was lost when it was queued before the peer's first packet arrived (libudx fix). The relay interop test now forces the relay path like hyperdht's own `test/relaying.js` and asserts the echo arrived from the relay's socket.
- Open servers accept relayed handshakes, handshake staging runs independently per client, and client holepunch errors stop staged punches.
- Suspend closes outgoing connection streams and bootstrap waiters; resume retries bootstrap and falls back to an ephemeral client port when needed.
- Raw stream firewalls use Node's `true`-means-reject convention; random stream IDs replace counters and dead abort handles are pruned.
- Direct hooks are armed before relay pairing starts. Delayed relay data and ACKs remain accepted during migration without confirming the direct path.
- Raw-stream allocation reserves IDs atomically, closed handles are pruned on close, and relayed application closure also releases its control mux.
- Keep the remote-client interop fixture firewalled throughout NAT sampling so loopback reachability cannot silently disable its holepunch addresses.
- Randomized NAT punches share hyperdht's per-DHT limit of one active attempt and a 20-second cooldown after completion; busy passive punches reply `TRY_LATER` instead of opening another birthday-socket batch. Relayed clients back off 10–20 seconds on busy budgets or `TRY_LATER`; clients without a relay abort.
- Dropping a holepuncher now aborts its receive adapters and releases every unclaimed birthday socket, including on a successful connection's early return; a connected stream retains only its chosen socket.
- Connected punch events carry the winning socket, so a probe on a non-primary birthday socket keeps and uses that exact UDP port.
- Socket holders abort their datagram routers on drop. Busy passive punches without a relay immediately close their socket; rejected legacy punches cannot restart after the budget becomes available.
- Replies that arrive on a puncher socket no longer feed the main node's NAT sampler, and the puncher samples `reply.to` (our own mapping) instead of the server's address. Both made consistent NATs report `firewall = 3`.
- Handshake payloads say only `FIREWALL_OPEN` or `FIREWALL_UNKNOWN`; punch replies report the puncher's own NAT class; a reachable node's puncher starts `OPEN`.
- A LOOKUP reply, peer array or relay array whose count the remaining bytes cannot hold is a decode error before any allocation. Payload varints are sized correctly, so an abort with `round >= 253` no longer panics the server loop.
- A low-TTL holepunch probe restores the socket TTL, so a stream that lands on that socket keeps the normal TTL.
- `Router` forwards are capped at 65536 entries and expired entries are collected every 800 s.
- A non-relayed handshake dials the exact address it was sent to; public picks use `isBogon`.
- Behind the same public host the client pings the server's LAN address (non-reserved, best subnet match) while it punches, and takes whichever path answers first (hyperdht 6.36 `connect.js:248-276`). Before, the LAN address replaced the punch, so a silent LAN address failed the connect.
- A punch with no strategy fails at once with `RemoteNotHolepunchable` instead of waiting 30 s. Probe rounds carry `remote_address`; the punch round does not. Payloads advertise `reusable_socket: false`.
- `announce`, `immutable_put` and `mutable_put` do not re-send the LOOKUP/GET as a commit; they send the writes concurrently, fail with `TooFewNodesResponded` when none succeeds, and announce relays only nodes whose ANNOUNCE succeeded.
- Requests parked behind the congestion window have no timer and are sent once. A query request timeout removes the node from the routing table; liveness pings walk the whole table; DOWN_HINT checks are capped at 10.
- Secret-stream session setup after a handshake is bounded at 15 s.
- `connect` sends one Noise handshake to its candidate nodes concurrently (3 at once for relay hints, 2 afterwards), keeps the first valid reply and punches once, instead of a full handshake and punch per candidate in series.
- Holepunch rounds leave the puncher socket, and a low-TTL packet opens our NAT toward the server before the first probe. The puncher binds to the DHT host, and a loopback-bound puncher advertises only loopback.
- NAT auto-sampling makes one more pass over unvisited nodes when fewer than four samples land, pings with a 2 s budget, and settles `analyze` when it ends; `analyze(true)` rerolls the puncher socket up to three times as hyperdht `_reopen` does.
- A request sent from a puncher socket keeps dht-rpc's normal retries and resends from that same socket; it carries no node `id` (dht-rpc sends `id` only from the server socket). NAT sample pings still send once.
- A firewalled client no longer advertises its reflexive address in the handshake, and advertises local interfaces only with `local_connection`, as hyperdht `connectThroughNode` does. The reflexive 127.0.0.1 address made a hyperdht server take its LAN shortcut, which stages no puncher and answers no holepunch round.
- `connect` checks Noise inside each candidate attempt; a reply that fails Noise no longer wins the race.
- The client's punch follows hyperdht `probeRound`/`roundPunch`: one probe through the server's relay pair, a second only when the server's NAT is still unknown or it sent no token, and the whole probe again after a socket reroll. Probes no longer carry a random token; the punch round carries `token(serverAddress)` and the server's token. A class that stays unknown fails with `HolepunchProbeTimeout`, two random NATs with `HolepunchDoubleRandomizedNats`; only these two exits send the server an ABORTED payload, as in npm.
- An error in any round's reply fails with `RemoteAborted` (TRY_LATER retries only during a punch round with a relay); a punch reply that does not say `punching` fails with `RemoteNotHolepunching`. Neither sends ABORTED.
- Holepunch rounds name the server address (`peerAddress`) for the relay, and probe through the server's announce relay we came through, else its first one (hyperdht `pickServerRelay`), so a server that sends its token only through its own relays still gets its token echoed.
- Puncher sockets hand DHT requests to the node, as hyperdht's socket pool does, so a round forwarded to a server's puncher socket is answered.
- Local addresses in handshakes and holepunch payloads are advertised only after a socket bound to that host hears its own packet within 500 ms; the verdict per host is cached.
- A DHT request that reaches a puncher socket is answered from that socket, as dht-rpc answers on `req.socket`, and a server's holepunch answer to a round that came in there leaves it too.
- A server that accepts a direct (non-relayed) handshake waits for the client's dial on both of its DHT sockets instead of dialling from one of them; the client dials the exact socket its handshake went to, as in npm, so the two sides no longer disagree on the server's port.
- A client punch that fails at the probe (`HolepunchProbeTimeout`, `HolepunchDoubleRandomizedNats`) sends the server an ABORTED holepunch payload first (hyperdht `connect.js` `abort`), so the server drops its staged puncher at once.

## [1.7.4](https://github.com/Rightbracket/peeroxide/compare/peeroxide-dht-v1.7.3...peeroxide-dht-v1.7.4) - 2026-11-02

### Fixed

- *(swarm)* let Node.js clients connect to a firewalled peeroxide server ([#31](https://github.com/Rightbracket/peeroxide/pull/31))

### Added

- `HyperDhtHandle::current_relays()`: the relays of the last self-announce, each paired with our own address as that relay saw it (`RelayInfo { relay_address, peer_address }`), mirroring Node hyperdht's `Announcer.relays`. A server advertises these in the `holepunch.relays` of its handshake reply; the relay forwards a client's PEER_HOLEPUNCH to `peer_address`. `current_relay_addresses()` is unchanged.
- `QueryReply::to`: our own address as the responding node saw it (the `to` field of its reply).

## [1.7.3](https://github.com/Rightbracket/peeroxide/compare/peeroxide-dht-v1.7.2...peeroxide-dht-v1.7.3) - 2026-07-12

### Other

- full documentation audit (rustdoc + mdBook) ([#28](https://github.com/Rightbracket/peeroxide/pull/28))

## [1.7.2](https://github.com/Rightbracket/peeroxide/compare/peeroxide-dht-v1.3.1...peeroxide-dht-v1.7.2) - 2026-07-12

### Added

- *(secret-stream)* add SecretStream::into_split() for owned read/write halves ([#26](https://github.com/Rightbracket/peeroxide/pull/26))

### Other

- NAT holepunch hardening + blind-relay server implementation ([#27](https://github.com/Rightbracket/peeroxide/pull/27))

### Added

- `BlindRelayServer`/`BlindRelaySession` (`blind_relay` module): a real blind-relay server implementation. Previously peeroxide only implemented the blind-relay *client* side; this adds the pairing-table/session-limit/stats engine mirroring Node's `blind-relay` `Server`/`BlindRelaySession`/`BlindRelayPair`.
- `BlindRelayServerConfig`: configurable `max_sessions`, `max_pairings_per_session`, `pairing_timeout`, `idle_session_timeout`. Node's reference `blind-relay` has none of these; defaults are generous so a default relay behaves like the unthrottled Node reference in practice.
- `relay_service::run_relay_server`: standalone accept-and-bridge entry point wiring `BlindRelayServer` to real UDX transport (`UdxStream::relay_to` for blind, packet-level forwarding). Deliberately independent of `peeroxide::Swarm`.
- Idle-session-timeout enforcement and stream teardown on unpair/session-close for active pairings (peeroxide-specific hardening; the latter has 1:1 precedent in Node's `blind-relay` `_onclose`/`_onunpair`).
- `hyperdht::alloc_stream_id()`: exposes the same stream-id counter used internally by `connect_to`, for callers (e.g. `peeroxide::swarm`) that need to allocate a stream id on the same counter as an existing control connection.

### Fixed

- The relay service now self-announces its own identity (`hash(public_key)`) to the DHT at startup and on a periodic refresh, mirroring Node's `Server.listen()` (which internally starts an `Announcer` for the server's own target). Without this, `register_server` alone only made the relay answer inbound `PEER_HANDSHAKE` requests locally — nothing told the rest of the network the relay existed, so a Node.js `hyperdht` client's `dht.connect(pubkey)` (which resolves candidates via a LOOKUP-style `findPeer` query for an announced record, not a raw `FIND_NODE` walk) could never discover it and failed with `PEER_NOT_FOUND`.
- `RelayStats` is now `#[non_exhaustive]`, matching its `RelayStatsSnapshot` counterpart and the crate's Event/Result visibility policy (`VISIBILITY_POLICY.md`), so future counter fields can be added without a breaking change.

## [1.4.0](https://github.com/Rightbracket/peeroxide/compare/peeroxide-dht-v1.3.1...peeroxide-dht-v1.4.0) - 2026-05-18

### Added

- `peeroxide_dht::State` re-export at the crate root (alongside the existing `EncodingError` re-export). The compact-encoding `State` type was used in many public encode/decode function signatures; the re-export makes it nameable from out-of-crate consumers without depending on the `compact_encoding` module path.
- `peeroxide_dht::QueryReply` and `peeroxide_dht::QueryResult` re-exports at the crate root. These types are returned by `DhtHandle::find_node` / `DhtHandle::query`; the re-exports preserve external reachability after the `query` module was demoted to `pub(crate)`.
- `peeroxide_dht::{Router, HandshakeAction, HolepunchAction, ForwardEntry, HandshakeResult, HolepunchResult, RouterError}` re-exports at the crate root. These types are returned by `HyperDhtHandle::router()` and related public methods; the re-exports preserve external reachability after the `router` module was demoted to `pub(crate)`.
- `WireCounters::from_counters(bytes_sent, bytes_received)` constructor. Allows building a `WireCounters` snapshot from externally-owned `Arc<AtomicU64>` counters (e.g. a CLI progress reporter that already holds atomic byte counters wants a `WireCounters` view sharing those atomics).
- Module-level documentation for `holepuncher`, `io`, `peer`, `persistent`, `secretstream`, `secure_payload`, `socket_pool`, which are now documented public API rather than `#[doc(hidden)]`.

### Changed

- `holepuncher`, `io`, `peer`, `persistent`, `secretstream`, `secure_payload`, `socket_pool` are now documented public modules. They were previously `#[doc(hidden)] pub mod` (publicly reachable but absent from rustdoc); the new state is fully public and intended as the advanced-use surface for consumers building custom DHT clients, server nodes, or hole-punch orchestration.
- `compact_encoding`, `nat`, `query`, `router`, `routing_table` are now `pub(crate)`. They were previously `pub` (some `#[doc(hidden)]`); none had cross-crate usage beyond the types now re-exported at the crate root (`EncodingError`, `State`, `QueryReply`, `QueryResult`, `Router` family) or the `peeroxide` integration test surface. Their items are accessible via the re-exports listed above where needed; direct `peeroxide_dht::<module>::*` paths are no longer reachable.
- `Holepuncher.nat: Nat` field demoted from `pub` to `pub(crate)`. The `nat` module is now `pub(crate)`; the field continues to be read by internal callers but is no longer reachable from outside the crate.
- `blind_relay::encode_pair`, `encode_unpair`, `decode_pair`, `decode_unpair`, `preencode_pair`, `preencode_unpair`, `encode_pair_to_vec`, `encode_unpair_to_vec`, `decode_pair_from_slice`, `decode_unpair_from_slice` demoted from `pub` to `pub(crate)`. These helpers are used internally by `BlindRelayClient` and have no documented external consumers.
- Applied `#[non_exhaustive]` to additional Config / Result / Event types whose role in the public API admits forward-compatible field/variant additions: `io::WireCounters`, `io::IoConfig`, `io::IoStats`, `io::IoEvent`, `io::TimeoutEvent`, `protomux::Channel`, `protomux::Mux`, `blind_relay::PairResponse`, `noise::HandshakeResult`, `socket_pool::HolepunchEvent`. Out-of-crate consumers can no longer use struct-literal construction or exhaustive enum matches on these types; readers and pattern-matching with a wildcard arm continue to work.

## [1.3.0](https://github.com/Rightbracket/peeroxide/compare/peeroxide-dht-v1.2.0...peeroxide-dht-v1.3.0) - 2026-05-13

### Added

- `WireCounters` struct — provides atomic, shareable counters for tracking total bytes sent and received. Includes `new()` for initialization and `snapshot()` for retrieving current totals.
- `Io::wire` field — public access to the IO layer's `WireCounters`.
- `Io::wire_counters()` — returns a handle to the IO layer's wire byte counters.
- `DhtHandle::wire_stats()` — returns a snapshot of cumulative wire bytes `(sent, received)` for the DHT node.
- `DhtHandle::wire_counters()` — returns a handle to the node-wide `WireCounters`.
- `HyperDhtHandle::wire_stats()` — returns a snapshot of total wire bytes processed by the DHT.
- `HyperDhtHandle::wire_counters()` — returns a handle to the shared wire byte counters for the running instance.

## [1.2.0](https://github.com/Rightbracket/peeroxide/compare/peeroxide-dht-v1.1.0...peeroxide-dht-v1.2.0) - 2026-04-30

### Added

- `DhtHandle::table_id()` — returns the node's current routing table ID; useful for server nodes that need to derive their own `NodeId` after bootstrapping.
- `DhtHandle::server_socket()` — returns a shared `Arc<UdxSocket>` for the primary socket, enabling UDX stream multiplexing by callers.
- `DhtHandle::listen_socket()` — returns a shared `Arc<UdxSocket>` for the socket bound to the advertised port, used for inbound UDX stream connections.
- `PersistentStats` struct with `records`, `record_topics`, `mutables`, `immutables`, and `router_entries` fields; returned by the new `stats()` method on node server handles.
- `RoutingTable::rebuild_with_id()` — rebuilds the routing table under a new node ID, mirroring the Node.js `_updateNetworkState` rebuild in `dht-rpc`.
- `SecretStream::shutdown()` — gracefully closes the write half of a secret stream, sending a FIN to the remote peer.
- `PingResponse` now includes `to` (reflexive address as seen by the remote) and `closer_nodes` (closer nodes returned by the remote's routing table).

### Changed

- Router forward-entry TTL corrected from 30 seconds to 20 minutes, matching the Node.js HyperDHT reference implementation. Entries for running servers (`has_server = true`) no longer expire via TTL or GC — they persist until the server is explicitly unregistered.
- Bootstrap ping now uses `CMD_FIND_NODE` with the local node's table ID as the target, instead of `CMD_PING` with no target. This causes bootstrap nodes to return closer nodes, accelerating routing table population.
- Non-ephemeral nodes with a known public address now derive a deterministic node ID from `hash(host, port)` at spawn time, matching Node.js DHT identity behaviour. Nodes bound to a wildcard address instead collect reflexive address samples during bootstrapping and update their ID once consensus is reached.
- Announce handler now populates a `ForwardEntry` in the router for newly-seen peers (when no server entry already exists), so inbound `PEER_HANDSHAKE` requests can be relayed to recently-announced peers even before they connect.

## [1.1.0](https://github.com/Rightbracket/peeroxide/compare/peeroxide-dht-v1.0.1...peeroxide-dht-v1.1.0) - 2026-04-28

### Other

- Add #[non_exhaustive] to public structs and enums ([#10](https://github.com/Rightbracket/peeroxide/pull/10))

## [1.0.1](https://github.com/Rightbracket/peeroxide/compare/peeroxide-dht-v1.0.0...peeroxide-dht-v1.0.1) - 2026-04-26

### Other

- Add doc comments to all public API items and enforce deny(missing_docs) ([#2](https://github.com/Rightbracket/peeroxide/pull/2))

## [1.0.0] - 2025-04-25

Initial release. Pure Rust implementation of HyperDHT, wire-compatible with
the existing Node.js network.

### Added

- Full HyperDHT implementation (Kademlia DHT, hole-punching, blind relay)
- Noise XX and Noise IK handshake patterns (Ed25519 DH, ChaChaPoly)
- SecretStream transport (pure-Rust libsodium `crypto_secretstream_xchacha20poly1305`)
- Protomux channel multiplexer (actor model, ~1460 lines)
- Blind relay client for NAT traversal
- Compact encoding (all types from the Node.js `compact-encoding` package)
- Server-side record storage with LRU+TTL eviction
- `HyperDhtHandle` client API: `lookup`, `announce`, `find_peer`, `unannounce`, `immutable_put/get`, `mutable_put/get`, `connect`, `register_server`
- NAT classification (OPEN/CONSISTENT/RANDOM/UNKNOWN)
- Socket pool with multi-socket management
- Holepunch strategy selection (direct, birthday paradox)
- Async DNS resolution for bootstrap nodes
- `HyperDhtConfig::with_public_bootstrap()` for live network use

### Tested

- 314 unit tests passing
- 66 integration tests passing (protocol handshakes, DHT queries, relay, holepunch)
- 6 live network tests (ignored by default — require public HyperDHT bootstrap connectivity)
- Golden byte fixtures verified against Node.js HyperDHT, dht-rpc, and hyperswarm-secret-stream reference implementations
- Live cross-language interop tests (Rust ↔ Node.js) at every protocol layer

### Dependencies

- `libudx` — reliable UDP transport
- `tokio` — async runtime
- `tracing`, `thiserror` — logging and error handling
- Pure Rust crypto stack (RustCrypto): `blake2`, `ed25519-dalek`, `curve25519-dalek`, `sha2`, `chacha20poly1305`, `chacha20`, `poly1305`, `xsalsa20poly1305`
- `rand` — key generation

### Compatibility

- Wire-compatible with Node.js HyperDHT and dht-rpc
- Rust edition 2024, MSRV 1.85
- Dual-licensed: MIT OR Apache-2.0

[1.0.0]: https://github.com/Rightbracket/peeroxide/releases/tag/v1.0.0
