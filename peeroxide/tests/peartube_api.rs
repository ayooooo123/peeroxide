//! Public swarm API used by PearTube: `listen`, `join_peer`, `leave_peer`,
//! `suspend`, `resume` and `destroy_with_force`, checked against the installed
//! `hyperswarm` JS semantics.
//!
//! - `listen_registers_and_announces_without_a_topic`: Node `listen()` starts
//!   the DHT server for `hash(public_key)` and announces that key, so a peer
//!   that knows only the key can find it. Calling it twice is a no-op.
//! - `join_peer_connects_and_moves_data_without_a_topic`: Node `joinPeer()`
//!   dials a peer without any topic join.
//! - `peer_firewall_admits_only_allowed_keys`: Node hyperswarm `firewall`
//!   refuses an inbound peer by key, and the allowed key still connects.
//! - `leave_peer_keeps_an_established_connection`: Node `leavePeer()` only
//!   clears the explicit flag; unknown peers are ignored and the stream stays
//!   open.
//! - `suspend_queues_explicit_peers_until_resume`: Node `suspend()` stops the
//!   dials but keeps the queue; `resume()` drains it.
//! - `suspend_defers_topic_discovery_until_resume`: a topic joined while
//!   suspended is announced only after `resume()`.
//! - `destroy_with_force_stops_the_swarm`: both destroy variants unregister
//!   the server and leave the handle reporting `Destroyed`.
//! - `health_reports_announces_and_connections`: `health()` has no Node
//!   counterpart. It reports when a server topic last announced and counts
//!   dials and inbound connections, so a host can see a swarm nobody reaches.

use std::time::Duration;

use libudx::UdxRuntime;
use peeroxide::{JoinOpts, SwarmConfig, SwarmConnection, SwarmError, spawn as spawn_swarm};
use peeroxide_dht::crypto::hash;
use peeroxide_dht::hyperdht::{HyperDhtConfig, spawn};
use peeroxide_dht::rpc::DhtConfig;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

fn local_dht(bootstrap: Vec<String>, firewalled: bool) -> HyperDhtConfig {
    let mut dht = DhtConfig::default();
    dht.bootstrap = bootstrap;
    dht.port = 0;
    dht.host = "127.0.0.1".to_string();
    dht.firewalled = firewalled;
    // On loopback every socket is reachable; a "firewalled" test node must
    // not discover that at bootstrap and switch to the direct path.
    dht.quick_firewall = false;
    if !firewalled {
        dht.ephemeral = Some(false);
    }
    let mut config = HyperDhtConfig::default();
    config.dht = dht;
    config
}

fn join_opts(server: bool, client: bool) -> JoinOpts {
    let mut opts = JoinOpts::default();
    opts.server = server;
    opts.client = client;
    opts
}

type SwarmParts = (
    JoinHandle<()>,
    peeroxide::SwarmHandle,
    mpsc::Receiver<SwarmConnection>,
);

/// A local testnet: one bootstrap node plus three reachable nodes that store
/// announce records, so topic lookups and `hash(pk)` lookups both resolve.
struct Testnet {
    _rt: UdxRuntime,
    _bootstrap: peeroxide_dht::hyperdht::HyperDhtHandle,
    _nodes: Vec<peeroxide_dht::hyperdht::HyperDhtHandle>,
    _joins: Vec<JoinHandle<Result<(), peeroxide_dht::hyperdht::HyperDhtError>>>,
    addrs: Vec<String>,
}

impl Testnet {
    async fn start() -> Result<Self, Box<dyn std::error::Error>> {
        let rt = UdxRuntime::new()?;
        let (bs_join, bootstrap, _bs_rx) = spawn(&rt, local_dht(vec![], false)).await?;
        let addrs = vec![format!("127.0.0.1:{}", bootstrap.local_port().await?)];

        let mut nodes = Vec::new();
        let mut joins = vec![bs_join];
        for _ in 0..3 {
            let (join, node, _rx) = spawn(&rt, local_dht(addrs.clone(), false)).await?;
            node.bootstrapped().await?;
            nodes.push(node);
            joins.push(join);
        }

        Ok(Self {
            _rt: rt,
            _bootstrap: bootstrap,
            _nodes: nodes,
            _joins: joins,
            addrs,
        })
    }

    async fn swarm(&self) -> Result<SwarmParts, Box<dyn std::error::Error>> {
        // Reachable nodes: this testnet exercises the swarm handle API, not
        // NAT traversal. A reachable server answers a forwarded handshake
        // with the direct (Listen) path, so the dialling peer connects without
        // a holepunch; the firewalled/holepunch paths have their own tests.
        let mut config = SwarmConfig::default();
        config.dht = local_dht(self.addrs.clone(), false);
        Ok(spawn_swarm(config).await?)
    }
}

async fn with_timeout<F>(what: &str, fut: F)
where
    F: Future<Output = Result<(), Box<dyn std::error::Error>>>,
{
    match tokio::time::timeout(Duration::from_secs(60), fut).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => panic!("{what} failed: {e}"),
        Err(_) => panic!("{what} timed out after 60s"),
    }
}

async fn next_conn(rx: &mut mpsc::Receiver<SwarmConnection>, what: &str) -> SwarmConnection {
    tokio::time::timeout(Duration::from_secs(30), rx.recv())
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
        .unwrap_or_else(|| panic!("{what}: connection channel closed"))
}

/// The connection each side keeps once the duplicate tie-break has settled.
///
/// Two peers that dial each other at once may each open their own dial before the other's
/// arrives; hyperswarm then replaces one of them, so a side can deliver a connection that
/// it drops again. The pair is settled when both sides are quiet and both streams are alive.
async fn settled_pair(
    left: &mut mpsc::Receiver<SwarmConnection>,
    right: &mut mpsc::Receiver<SwarmConnection>,
    what: &str,
) -> (SwarmConnection, SwarmConnection) {
    let mut kept_left = next_conn(left, what).await;
    let mut kept_right = next_conn(right, what).await;
    loop {
        tokio::select! {
            Some(conn) = left.recv() => kept_left = conn,
            Some(conn) = right.recv() => kept_right = conn,
            () = tokio::time::sleep(Duration::from_millis(500)) => {
                if kept_left.peer.stream.abort_handle().is_alive()
                    && kept_right.peer.stream.abort_handle().is_alive()
                {
                    return (kept_left, kept_right);
                }
            }
        }
    }
}

async fn no_conn_within(rx: &mut mpsc::Receiver<SwarmConnection>, what: &str, wait: Duration) {
    if tokio::time::timeout(wait, rx.recv()).await.is_ok() {
        panic!("{what}: an unexpected connection was delivered");
    }
}

async fn wait_for<T>(
    what: &str,
    mut probe: impl AsyncFnMut() -> Option<T>,
) -> Result<T, Box<dyn std::error::Error>> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(v) = probe().await {
            return Ok(v);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("timed out waiting for {what}").into());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// `true` when some lookup reply for `target` advertises `pk`.
async fn lookup_contains(
    dht: &peeroxide_dht::hyperdht::HyperDhtHandle,
    target: [u8; 32],
    pk: [u8; 32],
) -> bool {
    match dht.lookup(target).await {
        Ok(results) => results
            .iter()
            .flat_map(|r| r.peers.iter())
            .any(|p| p.public_key == pk),
        Err(_) => false,
    }
}

#[tokio::test]
async fn eager_spawn_queues_topics_until_bootstrap_completes() {
    with_timeout("eager spawn", async {
        let net = Testnet::start().await?;
        let proxy = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let mut config = SwarmConfig::default();
        config.eager = true;
        config.dht = local_dht(vec![proxy.local_addr()?.to_string()], false);
        let (_task, swarm, _rx) =
            tokio::time::timeout(Duration::from_secs(1), spawn_swarm(config)).await??;
        let mut packet = [0; 2048];
        let (size, client) = proxy.recv_from(&mut packet).await?;
        assert!(
            tokio::time::timeout(Duration::from_millis(50), swarm.dht().bootstrapped())
                .await
                .is_err(),
            "spawn must return while the bootstrap response is still withheld",
        );
        let topic = [71; 32];
        let mut opts = JoinOpts::default();
        opts.client = false;
        swarm.join(topic, opts).await?;
        let target: std::net::SocketAddr = net.addrs[0].parse()?;
        proxy.send_to(&packet[..size], target).await?;
        let forwarder = tokio::spawn(async move {
            loop {
                let (size, from) = proxy.recv_from(&mut packet).await?;
                let to = if from == target { client } else { target };
                proxy.send_to(&packet[..size], to).await?;
            }
            #[allow(unreachable_code)]
            Ok::<(), std::io::Error>(())
        });
        swarm.dht().bootstrapped().await?;
        swarm.flush().await?;
        let (_looker_task, looker, _looker_rx) = net.swarm().await?;
        wait_for("the topic queued before bootstrap", || async {
            lookup_contains(looker.dht(), topic, swarm.key_pair().public_key)
                .await
                .then_some(())
        })
        .await?;
        swarm.destroy().await?;
        looker.destroy().await?;
        forwarder.abort();
        Ok(())
    })
    .await;
}

#[tokio::test]
async fn server_join_returns_before_unreachable_bootstrap_announce() {
    let bootstrap = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bootstrap socket");
    let mut config = SwarmConfig::default();
    config.eager = true;
    config.dht = local_dht(
        vec![
            bootstrap
                .local_addr()
                .expect("bootstrap address")
                .to_string(),
        ],
        false,
    );
    let (_task, swarm, _rx) = spawn_swarm(config).await.expect("eager swarm");
    tokio::time::timeout(
        Duration::from_millis(500),
        swarm.join([0x72; 32], join_opts(true, false)),
    )
    .await
    .expect("server join waited for an announce")
    .expect("server join failed");
    swarm.destroy().await.expect("destroy");
}

#[tokio::test]
async fn listen_registers_and_announces_without_a_topic() {
    with_timeout("listen", async {
        let net = Testnet::start().await?;
        let (_task, swarm, _rx) = net.swarm().await?;
        let pk = swarm.key_pair().public_key;

        swarm.listen().await?;
        // Idempotent, as Node's `listen()` is once `this.listening` is set.
        swarm.listen().await?;

        let target = hash(&pk);
        {
            let router = swarm.dht().router().lock().unwrap();
            assert!(
                router.get(&target).is_some(),
                "listen() must register the DHT server for hash(public_key)"
            );
        }

        let (_looker_task, looker, _looker_rx) = net.swarm().await?;
        wait_for("the listening swarm's announce", || async {
            lookup_contains(looker.dht(), target, pk)
                .await
                .then_some(())
        })
        .await?;

        swarm.destroy().await?;
        looker.destroy().await?;
        Ok(())
    })
    .await;
}

#[tokio::test]
async fn join_peer_connects_and_moves_data_without_a_topic() {
    with_timeout("join_peer", async {
        let net = Testnet::start().await?;
        let (_server_task, server, mut server_conns) = net.swarm().await?;
        server.listen().await?;
        let server_pk = server.key_pair().public_key;

        let (_client_task, client, mut client_conns) = net.swarm().await?;

        // Our own key is not a peer, as Node's `_upsertPeer` skips it.
        client.join_peer(client.key_pair().public_key).await?;

        client.join_peer(server_pk).await?;

        let mut server_conn = next_conn(&mut server_conns, "the server side").await;
        let mut client_conn = next_conn(&mut client_conns, "the client side").await;

        assert_eq!(client_conn.remote_public_key(), &server_pk);
        assert_eq!(
            server_conn.remote_public_key(),
            &client.key_pair().public_key
        );
        assert!(client_conn.is_initiator, "the joining peer dials");
        assert!(!server_conn.is_initiator);
        assert!(
            client_conn.topics.is_empty(),
            "joinPeer does not attach a topic"
        );

        server_conn.peer.stream.write(b"ping").await?;
        let got = tokio::time::timeout(Duration::from_secs(10), client_conn.peer.stream.read())
            .await
            .map_err(|_| "timed out reading on the joining peer")??
            .ok_or("client stream closed before data")?;
        assert_eq!(got, b"ping");

        client_conn.peer.stream.write(b"pong").await?;
        let got = tokio::time::timeout(Duration::from_secs(10), server_conn.peer.stream.read())
            .await
            .map_err(|_| "timed out reading on the listening peer")??
            .ok_or("server stream closed before data")?;
        assert_eq!(got, b"pong");

        server.destroy().await?;
        client.destroy().await?;
        Ok(())
    })
    .await;
}

#[tokio::test]
async fn health_reports_announces_and_connections() {
    with_timeout("health", async {
        let net = Testnet::start().await?;
        let topic = [0x48; 32];
        let (_server_task, server, mut server_conns) = net.swarm().await?;
        let (_client_task, client, mut client_conns) = net.swarm().await?;
        assert_eq!(server.health(), peeroxide::SwarmHealth::default());

        let started = std::time::SystemTime::now();
        server.join(topic, join_opts(true, false)).await?;
        server.flush().await?;
        let health = server.health();
        assert_eq!(health.announces.len(), 1, "{health:?}");
        assert_eq!(health.announces[0].topic, topic);
        assert!(
            health.announces[0].last_ok.is_some_and(|at| at >= started),
            "a flushed server topic has announced: {health:?}"
        );
        assert_eq!(health.announces[0].last_failed, None);

        client.join(topic, join_opts(false, true)).await?;
        // Held until the counters are read: a dropped side closes, and the
        // client dials again.
        let _server_conn = next_conn(&mut server_conns, "the server side").await;
        let _client_conn = next_conn(&mut client_conns, "the client side").await;
        let (server_health, client_health) = (server.health(), client.health());
        assert_eq!(server_health.inbound_connections, 1, "{server_health:?}");
        assert_eq!(server_health.dials_attempted, 0, "{server_health:?}");
        assert_eq!(client_health.dials_attempted, 1, "{client_health:?}");
        assert_eq!(client_health.dials_succeeded, 1, "{client_health:?}");
        assert!(
            client_health.announces.is_empty(),
            "a client-only topic announces nothing: {client_health:?}"
        );

        server.leave(topic).await?;
        assert!(
            server.health().announces.is_empty(),
            "a left topic is forgotten"
        );

        server.destroy().await?;
        client.destroy().await?;
        Ok(())
    })
    .await;
}

#[tokio::test]
async fn peer_firewall_admits_only_allowed_keys() {
    with_timeout("peer_firewall", async {
        let net = Testnet::start().await?;
        let (_refused_task, refused, mut refused_conns) = net.swarm().await?;
        let (_allowed_task, allowed, mut allowed_conns) = net.swarm().await?;
        let allowed_pk = allowed.key_pair().public_key;

        let mut config = SwarmConfig::default();
        config.dht = local_dht(net.addrs.clone(), false);
        config.peer_firewall = Some(std::sync::Arc::new(move |remote, _, _| {
            *remote != allowed_pk
        }));
        let (_server_task, server, mut server_conns) = spawn_swarm(config).await?;
        server.listen().await?;
        let server_pk = server.key_pair().public_key;

        refused.join_peer(server_pk).await?;
        no_conn_within(&mut server_conns, "the server", Duration::from_secs(5)).await;
        no_conn_within(
            &mut refused_conns,
            "the refused peer",
            Duration::from_millis(1),
        )
        .await;

        allowed.join_peer(server_pk).await?;
        let server_conn = next_conn(&mut server_conns, "the server side").await;
        let client_conn = next_conn(&mut allowed_conns, "the allowed peer").await;
        assert_eq!(server_conn.remote_public_key(), &allowed_pk);
        assert_eq!(client_conn.remote_public_key(), &server_pk);

        server.destroy().await?;
        refused.destroy().await?;
        allowed.destroy().await?;
        Ok(())
    })
    .await;
}

#[tokio::test]
async fn leave_peer_keeps_an_established_connection() {
    with_timeout("leave_peer", async {
        let net = Testnet::start().await?;
        let (_server_task, server, mut server_conns) = net.swarm().await?;
        server.listen().await?;
        let server_pk = server.key_pair().public_key;

        let (_client_task, client, mut client_conns) = net.swarm().await?;
        client.join_peer(server_pk).await?;

        let mut server_conn = next_conn(&mut server_conns, "the server side").await;
        let mut client_conn = next_conn(&mut client_conns, "the client side").await;

        // An unknown peer is ignored, as in Node.
        client.leave_peer([0xEE; 32]).await?;
        client.leave_peer(server_pk).await?;

        server_conn.peer.stream.write(b"still here").await?;
        let got = tokio::time::timeout(Duration::from_secs(10), client_conn.peer.stream.read())
            .await
            .map_err(|_| "timed out reading after leavePeer")??
            .ok_or("leavePeer closed the established stream")?;
        assert_eq!(got, b"still here");

        server.destroy().await?;
        client.destroy().await?;
        Ok(())
    })
    .await;
}

#[tokio::test]
async fn suspend_queues_explicit_peers_until_resume() {
    with_timeout("suspend/resume explicit peer", async {
        let net = Testnet::start().await?;
        let (_server_task, server, mut server_conns) = net.swarm().await?;
        server.listen().await?;
        let server_pk = server.key_pair().public_key;

        let (_client_task, client, mut client_conns) = net.swarm().await?;
        client.suspend().await?;
        client.suspend().await?; // idempotent, as in Node

        client.join_peer(server_pk).await?;

        no_conn_within(
            &mut client_conns,
            "a suspended swarm",
            Duration::from_secs(2),
        )
        .await;
        no_conn_within(
            &mut server_conns,
            "a peer of a suspended swarm",
            Duration::from_secs(2),
        )
        .await;

        client.resume().await?;
        client.resume().await?; // idempotent, as in Node

        next_conn(&mut client_conns, "the connection queued during suspend").await;

        server.destroy().await?;
        client.destroy().await?;
        Ok(())
    })
    .await;
}

#[tokio::test]
async fn suspend_defers_topic_discovery_until_resume() {
    with_timeout("suspend/resume topic discovery", async {
        let net = Testnet::start().await?;
        let topic = [0x7c; 32];

        let (_server_task, server, _server_rx) = net.swarm().await?;
        let server_pk = server.key_pair().public_key;
        server
            .join(topic, {
                let mut opts = JoinOpts::default();
                opts.client = false;
                opts
            })
            .await?;
        server.flush().await?;

        let (_looker_task, looker, _looker_rx) = net.swarm().await?;
        wait_for("the server's topic announce", || async {
            lookup_contains(looker.dht(), topic, server_pk)
                .await
                .then_some(())
        })
        .await?;

        let (_client_task, client, _client_rx) = net.swarm().await?;
        let client_pk = client.key_pair().public_key;
        client.suspend().await?;
        client.join(topic, JoinOpts::default()).await?;

        // A join while suspended must not announce anything.
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(
            !lookup_contains(looker.dht(), topic, client_pk).await,
            "a topic joined while suspended must not be announced"
        );

        client.resume().await?;
        wait_for("the client's topic announce after resume", || async {
            lookup_contains(looker.dht(), topic, client_pk)
                .await
                .then_some(())
        })
        .await?;
        client.flush().await?;

        server.destroy().await?;
        client.destroy().await?;
        looker.destroy().await?;
        Ok(())
    })
    .await;
}

#[tokio::test]
async fn destroy_with_force_stops_the_swarm() {
    with_timeout("destroy", async {
        let net = Testnet::start().await?;

        let (task, swarm, _rx) = net.swarm().await?;
        let target = hash(&swarm.key_pair().public_key);
        swarm.listen().await?;

        swarm.destroy_with_force(true).await?;
        assert!(
            swarm.dht().router().lock().unwrap().get(&target).is_none(),
            "destroy_with_force must unregister the server"
        );

        // Destroying again, either way, is a no-op as in Node.
        swarm.destroy_with_force(true).await?;
        swarm.destroy_with_force(false).await?;
        swarm.destroy().await?;

        // The actor task is the swarm's lifetime: once it is gone, every
        // command reports `Destroyed`.
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .map_err(|_| "the swarm actor did not exit after destroy")?
            .map_err(|e| format!("the swarm actor panicked: {e}"))?;

        assert!(matches!(swarm.listen().await, Err(SwarmError::Destroyed)));
        assert!(matches!(
            swarm.join_peer([0x11; 32]).await,
            Err(SwarmError::Destroyed)
        ));
        Ok(())
    })
    .await;
}

#[tokio::test]
async fn flush_with_zero_topics_resolves_at_once() {
    with_timeout("empty flush", async {
        let net = Testnet::start().await?;
        let (_task, swarm, _rx) = net.swarm().await?;
        tokio::time::timeout(Duration::from_secs(1), swarm.flush()).await??;
        swarm.destroy().await?;
        Ok(())
    })
    .await;
}

#[tokio::test]
async fn flush_after_leaving_only_topic_resolves() {
    with_timeout("flush after leave", async {
        let net = Testnet::start().await?;
        let (_task, swarm, _rx) = net.swarm().await?;
        let topic = [0xD1; 32];
        swarm.join(topic, join_opts(false, true)).await?;
        swarm.leave(topic).await?;
        tokio::time::timeout(Duration::from_secs(1), swarm.flush()).await??;
        swarm.destroy().await?;
        Ok(())
    })
    .await;
}

#[tokio::test]
async fn rejoin_client_topic_with_server_announces() {
    with_timeout("rejoin server", async {
        let net = Testnet::start().await?;
        let (_task, swarm, _rx) = net.swarm().await?;
        let topic = [0xD2; 32];
        swarm.join(topic, join_opts(false, true)).await?;
        swarm.join(topic, join_opts(true, false)).await?;
        let (_looker_task, looker, _looker_rx) = net.swarm().await?;
        wait_for("rejoined topic announce", || async {
            lookup_contains(looker.dht(), topic, swarm.key_pair().public_key)
                .await
                .then_some(())
        })
        .await?;
        swarm.destroy().await?;
        looker.destroy().await?;
        Ok(())
    })
    .await;
}

#[tokio::test]
async fn simultaneous_join_keeps_one_connection_and_reconnects() {
    with_timeout("simultaneous join", async {
        let net = Testnet::start().await?;
        let (_left_task, left, mut left_connections) = net.swarm().await?;
        let (_right_task, right, mut right_connections) = net.swarm().await?;
        let topic = [0xD3; 32];
        tokio::try_join!(
            left.join(topic, JoinOpts::default()),
            right.join(topic, JoinOpts::default())
        )?;

        let (first_left, first_right) = settled_pair(
            &mut left_connections,
            &mut right_connections,
            "simultaneous connection",
        )
        .await;
        assert_eq!(first_left.remote_public_key(), &right.key_pair().public_key);
        assert_eq!(first_right.remote_public_key(), &left.key_pair().public_key);
        assert_ne!(first_left.is_initiator, first_right.is_initiator);
        first_left.peer.stream.abort_handle().abort();
        drop(first_left);
        drop(first_right);

        let (second_left, second_right) = settled_pair(
            &mut left_connections,
            &mut right_connections,
            "reconnection",
        )
        .await;
        assert_ne!(second_left.is_initiator, second_right.is_initiator);
        left.destroy().await?;
        right.destroy().await?;
        Ok(())
    })
    .await;
}

#[tokio::test]
async fn max_peers_prevents_outgoing_dial() {
    with_timeout("max peers", async {
        let net = Testnet::start().await?;
        let (_server_task, server, _server_connections) = net.swarm().await?;
        let topic = [0xD4; 32];
        server.join(topic, join_opts(true, false)).await?;
        server.flush().await?;

        let mut config = SwarmConfig::default();
        config.dht = local_dht(net.addrs.clone(), false);
        config.max_peers = 0;
        let (_client_task, client, mut client_connections) = spawn_swarm(config).await?;
        client.join(topic, join_opts(false, true)).await?;
        client.flush().await?;
        no_conn_within(
            &mut client_connections,
            "dial at max_peers",
            Duration::from_secs(2),
        )
        .await;
        client.destroy().await?;
        server.destroy().await?;
        Ok(())
    })
    .await;
}

#[tokio::test]
async fn eager_server_topic_announces_with_relays() {
    with_timeout("eager server topic relays", async {
        let net = Testnet::start().await?;

        let mut config = SwarmConfig::default();
        config.eager = true;
        config.dht = local_dht(net.addrs.clone(), true);
        let (_server_task, server, _server_connections) = spawn_swarm(config).await?;
        let topic = [0xD5; 32];
        server.join(topic, join_opts(true, false)).await?;

        let (_probe_task, probe, _probe_connections) = net.swarm().await?;
        let server_pk = server.key_pair().public_key;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut saw_relays = false;
        while tokio::time::Instant::now() < deadline {
            if let Ok(results) = probe.dht().lookup(topic).await {
                if results.iter().flat_map(|r| &r.peers).any(|peer| {
                    peer.public_key == server_pk && !peer.relay_addresses.is_empty()
                }) {
                    saw_relays = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(
            saw_relays,
            "eager server must re-announce topic with non-empty relay_addresses once self-announce finishes"
        );

        probe.destroy().await?;
        server.destroy().await?;
        Ok(())
    })
    .await;
}

#[tokio::test]
async fn refresh_discovers_late_peer_without_waiting_for_interval() {
    with_timeout("topic refresh", async {
        let net = Testnet::start().await?;
        let topic = [0xD6; 32];

        let (_client_task, client, mut client_conns) = net.swarm().await?;
        // Refresh on an unjoined topic is a no-op.
        client.refresh([0xD7; 32]).await?;

        client.join(topic, join_opts(false, true)).await?;
        client.flush().await?;

        // A server joins AFTER the client already completed its initial lookup.
        let (_server_task, server, mut server_conns) = net.swarm().await?;
        let server_pk = server.key_pair().public_key;
        server.join(topic, join_opts(true, false)).await?;
        server.flush().await?;

        // Without refresh, the client would sleep ~10 minutes. Refresh must
        // find and connect to the new server immediately.
        client.refresh(topic).await?;

        let client_conn = next_conn(&mut client_conns, "refreshed client connection").await;
        let server_conn = next_conn(&mut server_conns, "refreshed server connection").await;
        assert_eq!(client_conn.remote_public_key(), &server_pk);
        assert_eq!(
            server_conn.remote_public_key(),
            &client.key_pair().public_key
        );

        client.destroy().await?;
        server.destroy().await?;
        Ok(())
    })
    .await;
}

#[tokio::test]
async fn rejoin_same_flags_refreshes_and_discovers_late_peer() {
    with_timeout("rejoin refresh", async {
        let net = Testnet::start().await?;
        let topic = [0xD8; 32];

        let (_client_task, client, mut client_conns) = net.swarm().await?;
        client.join(topic, join_opts(false, true)).await?;
        client.flush().await?;

        let (_server_task, server, mut server_conns) = net.swarm().await?;
        let server_pk = server.key_pair().public_key;
        server.join(topic, join_opts(true, false)).await?;
        server.flush().await?;

        // Mirrors Node `swarm.join(topic, opts)` -> `discovery.refresh()`.
        client.join(topic, join_opts(false, true)).await?;
        client.flush().await?;

        let client_conn = next_conn(&mut client_conns, "rejoined client connection").await;
        let server_conn = next_conn(&mut server_conns, "rejoined server connection").await;
        assert_eq!(client_conn.remote_public_key(), &server_pk);
        assert_eq!(
            server_conn.remote_public_key(),
            &client.key_pair().public_key
        );

        client.destroy().await?;
        server.destroy().await?;
        Ok(())
    })
    .await;
}
