#![deny(clippy::all)]

//! `HyperDhtServer` announces to the relays Node `Announcer` picks, and
//! `close` unannounces at every node that took the record, as Node
//! `Announcer.stop()` does, without a query.

use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use libudx::UdxRuntime;
use peeroxide_dht::crypto::hash;
use peeroxide_dht::hyperdht::{HyperDhtConfig, HyperDhtHandle, KeyPair, ServerConfig, spawn};
use peeroxide_dht::hyperdht_messages::{ANNOUNCE, FIND_PEER, FIREWALL_UNKNOWN, UNANNOUNCE};
use peeroxide_dht::messages::{
    Ipv4Peer, Message, Response, decode_message, encode_response_to_bytes,
};
use peeroxide_dht::peer::peer_id;
use peeroxide_dht::rpc::UserRequestParams;

const TEST_TIMEOUT: Duration = Duration::from_secs(20);

/// A node on 127.0.0.1: persistent and reachable, or firewalled and
/// ephemeral as a client.
fn config(bootstrap: Vec<String>, firewalled: bool) -> HyperDhtConfig {
    let mut config = HyperDhtConfig::default();
    config.dht.host = "127.0.0.1".to_string();
    config.dht.bootstrap = bootstrap;
    config.dht.firewalled = firewalled;
    config.dht.ephemeral = Some(firewalled);
    config
}

/// How many of the nodes on `ports` hold a record for `target`.
async fn holders(
    client: &HyperDhtHandle,
    ports: &[u16],
    target: [u8; 32],
) -> Result<usize, Box<dyn Error>> {
    let mut held = 0;
    for &port in ports {
        let mut params = UserRequestParams::default();
        params.command = FIND_PEER;
        params.target = Some(target);
        let reply = tokio::time::timeout(
            TEST_TIMEOUT,
            client.dht().request(params, "127.0.0.1", port),
        )
        .await??;
        if reply.value.is_some() {
            held += 1;
        }
    }
    Ok(held)
}

/// What a [`fake_relay`] saw and holds.
#[derive(Default)]
struct FakeRelay {
    /// ANNOUNCE requests received, dropped ones included.
    announces: AtomicUsize,
    /// UNANNOUNCE requests received.
    unannounces: AtomicUsize,
    /// Whether it holds the server's record.
    held: AtomicBool,
}

/// What a [`fake_relay`] does with an ANNOUNCE.
#[derive(Clone, Copy)]
enum Take {
    /// No reply: the request is lost.
    Drop,
    /// An error reply.
    Refuse,
    /// Stores the record and replies.
    Accept,
}

/// How a [`fake_relay`] behaves.
#[derive(Clone, Copy)]
struct Rules {
    /// By the ANNOUNCE's index, counted from 0.
    announce: fn(usize) -> Take,
    /// Whether an UNANNOUNCE, which always removes the record, is answered.
    ack_unannounce: bool,
    /// Whether an internal request, such as the server's relay ping, is
    /// answered while the record is held.
    answer_pings: bool,
}

/// A node that answers every other request without a token, so a query
/// picks it as a relay, and serves the record by FIND_PEER.
async fn fake_relay(
    rules: Rules,
) -> Result<(u16, Arc<FakeRelay>, tokio::task::JoinHandle<()>), Box<dyn Error>> {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let port = socket.local_addr()?.port();
    let id = peer_id("127.0.0.1", port);
    let state = Arc::new(FakeRelay::default());
    let relay = Arc::clone(&state);
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buf).await {
            let Ok(Message::Request(request)) = decode_message(&buf[..len]) else {
                continue;
            };
            let mut value = None;
            let mut error = 0;
            if request.token.is_some() {
                if request.internal {
                    continue;
                }
                match request.command {
                    ANNOUNCE => {
                        let seen = relay.announces.fetch_add(1, Ordering::SeqCst);
                        match (rules.announce)(seen) {
                            Take::Drop => continue,
                            Take::Refuse => error = 1,
                            Take::Accept => relay.held.store(true, Ordering::SeqCst),
                        }
                    }
                    UNANNOUNCE => {
                        relay.held.store(false, Ordering::SeqCst);
                        relay.unannounces.fetch_add(1, Ordering::SeqCst);
                        if !rules.ack_unannounce {
                            continue;
                        }
                    }
                    _ => continue,
                }
            } else if request.internal && !rules.answer_pings && relay.held.load(Ordering::SeqCst) {
                continue;
            } else if !request.internal
                && request.command == FIND_PEER
                && relay.held.load(Ordering::SeqCst)
            {
                value = Some(vec![0; 32]);
            }
            let response = Response {
                tid: request.tid,
                to: Ipv4Peer {
                    host: from.ip().to_string(),
                    port: from.port(),
                },
                id: Some(id),
                token: Some([7; 32]),
                closer_nodes: Vec::new(),
                error,
                value,
            };
            let Ok(bytes) = encode_response_to_bytes(&response) else {
                continue;
            };
            if socket.send_to(&bytes, from).await.is_err() {
                break;
            }
        }
    });
    Ok((port, state, task))
}

/// The relay drops the first ANNOUNCE and takes its retry. A close while
/// the retry is pending waits for that commit, as Node `_stop` awaits it,
/// then unannounces there: no retry publishes the record after close.
#[tokio::test]
async fn close_while_an_announce_retry_is_pending_leaves_no_record() -> Result<(), Box<dyn Error>> {
    let runtime = UdxRuntime::new()?;
    let (relay_port, relay, relay_task) = fake_relay(Rules {
        announce: |index| if index == 0 { Take::Drop } else { Take::Accept },
        ack_unannounce: true,
        answer_pings: true,
    })
    .await?;
    let (_task, dht, events) = spawn(
        &runtime,
        config(vec![format!("127.0.0.1:{relay_port}")], true),
    )
    .await?;
    let keys = KeyPair::generate();
    let mut server = dht.create_server(
        &runtime,
        ServerConfig::new(keys.clone(), FIREWALL_UNKNOWN),
        events,
    );
    server.listen_in_background(&keys).await?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while relay.announces.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < deadline, "the relay got no ANNOUNCE");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    tokio::time::timeout(TEST_TIMEOUT, server.close()).await?;
    // Past the retry (1 s request timeout), were it left in the io queue.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(
        relay.announces.load(Ordering::SeqCst) >= 2,
        "the ANNOUNCE was never retried"
    );
    assert!(
        !relay.held.load(Ordering::SeqCst),
        "a retried ANNOUNCE published the record after close"
    );
    relay_task.abort();
    Ok(())
}

/// The relay refuses the server's second announce, so the server cleans the
/// record off it; the relay removes it, but its ack is lost and the
/// UNANNOUNCE is retried. A suspend and quick resume (the last topic left
/// and joined again) waits out that cleanup first, as Node `_stop` awaits
/// `_unannounceAll(removed)`: no late retry removes the record the resume
/// just published.
#[tokio::test]
async fn a_quick_rejoin_keeps_its_record_when_an_unannounce_ack_was_lost()
-> Result<(), Box<dyn Error>> {
    let runtime = UdxRuntime::new()?;
    let (relay_port, relay, relay_task) = fake_relay(Rules {
        announce: |index| {
            if index == 1 {
                Take::Refuse
            } else {
                Take::Accept
            }
        },
        ack_unannounce: false,
        // A lost ping makes the server announce again.
        answer_pings: false,
    })
    .await?;
    let (_task, dht, events) = spawn(
        &runtime,
        config(vec![format!("127.0.0.1:{relay_port}")], true),
    )
    .await?;
    let keys = KeyPair::generate();
    let mut server = dht.create_server(
        &runtime,
        ServerConfig::new(keys.clone(), FIREWALL_UNKNOWN),
        events,
    );
    tokio::time::timeout(TEST_TIMEOUT, server.listen(&keys)).await??;
    assert!(
        relay.held.load(Ordering::SeqCst),
        "the relay never took the record"
    );
    let deadline = Instant::now() + TEST_TIMEOUT;
    while relay.unannounces.load(Ordering::SeqCst) == 0 {
        assert!(
            Instant::now() < deadline,
            "the server never cleaned the relay"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    tokio::time::timeout(TEST_TIMEOUT, server.suspend()).await??;
    tokio::time::timeout(TEST_TIMEOUT, server.resume()).await??;
    assert!(
        relay.announces.load(Ordering::SeqCst) >= 3,
        "the resume did not announce"
    );
    // Past every retry (1 s request timeout), were they left in the io queue.
    tokio::time::sleep(Duration::from_millis(4500)).await;
    assert!(
        relay.held.load(Ordering::SeqCst),
        "a late UNANNOUNCE retry removed the record the resume published"
    );
    relay_task.abort();
    Ok(())
}

/// With more than 3 nodes that accept records, the server announces to 3
/// (Node `pickBest`, `MAX_ANNOUNCE_RELAYS`), and after `close` none of the
/// nodes holds the record.
#[tokio::test]
async fn close_removes_the_record_from_each_node_and_only_three_took_it()
-> Result<(), Box<dyn Error>> {
    let runtime = UdxRuntime::new()?;
    let mut nodes = Vec::new();
    let (task, first, events) = spawn(&runtime, config(vec![], false)).await?;
    let mut ports = vec![first.local_port().await?];
    let bootstrap = vec![format!("127.0.0.1:{}", ports[0])];
    nodes.push((task, first, events));
    for _ in 0..5 {
        let (task, node, events) = spawn(&runtime, config(bootstrap.clone(), false)).await?;
        tokio::time::timeout(TEST_TIMEOUT, node.bootstrapped()).await??;
        ports.push(node.local_port().await?);
        nodes.push((task, node, events));
    }
    let (_task, dht, events) = spawn(&runtime, config(bootstrap.clone(), true)).await?;
    let (_client_task, client, _client_events) = spawn(&runtime, config(bootstrap, true)).await?;
    tokio::time::timeout(TEST_TIMEOUT, dht.bootstrapped()).await??;
    tokio::time::timeout(TEST_TIMEOUT, client.bootstrapped()).await??;

    // Each node accepts a record: a plain announce commits to all of them.
    let other = KeyPair::generate();
    let other_target = hash(&other.public_key);
    tokio::time::timeout(TEST_TIMEOUT, dht.announce(other_target, &other, &[])).await??;
    assert!(holders(&client, &ports, other_target).await? >= 4);

    let keys = KeyPair::generate();
    let target = hash(&keys.public_key);
    let mut server = dht.create_server(
        &runtime,
        ServerConfig::new(keys.clone(), FIREWALL_UNKNOWN),
        events,
    );
    tokio::time::timeout(TEST_TIMEOUT, server.listen(&keys)).await??;
    let held = holders(&client, &ports, target).await?;
    assert!(
        (1..=3).contains(&held),
        "{held} nodes took the server's announce, not 1 to 3"
    );

    tokio::time::timeout(TEST_TIMEOUT, server.close()).await?;
    assert_eq!(
        holders(&client, &ports, target).await?,
        0,
        "a node still holds the record after close"
    );
    Ok(())
}

/// One relay takes the record while another never answers the commit. A
/// close during that commit still unannounces at the relay that took it.
#[tokio::test]
async fn close_during_a_stalled_commit_unannounces_at_the_relay_that_took_it()
-> Result<(), Box<dyn Error>> {
    let runtime = UdxRuntime::new()?;
    let (_relay_task, relay, _relay_events) = spawn(&runtime, config(vec![], false)).await?;
    let relay_port = relay.local_port().await?;
    let (stalling_port, _stalling, stalling_task) = fake_relay(Rules {
        announce: |_| Take::Drop,
        ack_unannounce: true,
        answer_pings: true,
    })
    .await?;
    let (_task, dht, events) = spawn(
        &runtime,
        config(
            vec![
                format!("127.0.0.1:{relay_port}"),
                format!("127.0.0.1:{stalling_port}"),
            ],
            true,
        ),
    )
    .await?;
    let (_client_task, client, _client_events) = spawn(
        &runtime,
        config(vec![format!("127.0.0.1:{relay_port}")], true),
    )
    .await?;
    tokio::time::timeout(TEST_TIMEOUT, client.bootstrapped()).await??;

    let keys = KeyPair::generate();
    let target = hash(&keys.public_key);
    let mut server = dht.create_server(
        &runtime,
        ServerConfig::new(keys.clone(), FIREWALL_UNKNOWN),
        events,
    );
    server.listen_in_background(&keys).await?;
    let deadline = Instant::now() + Duration::from_secs(2);
    while holders(&client, &[relay_port], target).await? == 0 {
        assert!(Instant::now() < deadline, "the relay never took the record");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Let the relay's reply reach the server; the stalled commit retries for
    // seconds longer.
    tokio::time::sleep(Duration::from_millis(100)).await;

    tokio::time::timeout(TEST_TIMEOUT, server.close()).await?;
    assert_eq!(
        holders(&client, &[relay_port], target).await?,
        0,
        "the relay that took the record still holds it after close"
    );
    stalling_task.abort();
    Ok(())
}

/// A server whose announce no node took closes at once. Its routing table is
/// empty and its bootstrap node never answers, so a query in `close` would
/// ask that node and wait out every try of its request.
#[tokio::test]
async fn close_waits_on_no_node_when_no_node_took_the_announce() -> Result<(), Box<dyn Error>> {
    let silent = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let runtime = UdxRuntime::new()?;
    let (_task, dht, events) = spawn(
        &runtime,
        config(vec![silent.local_addr()?.to_string()], true),
    )
    .await?;
    let keys = KeyPair::generate();
    let mut server = dht.create_server(
        &runtime,
        ServerConfig::new(keys.clone(), FIREWALL_UNKNOWN),
        events,
    );
    server.listen_in_background(&keys).await?;

    let started = Instant::now();
    tokio::time::timeout(TEST_TIMEOUT, server.close()).await?;
    let took = started.elapsed();
    assert!(
        took < Duration::from_secs(1),
        "close waited on a bootstrap node that never answers: {took:?}"
    );
    Ok(())
}

/// The node that took the announce no longer holds the record after `close`.
#[tokio::test]
async fn close_takes_the_record_off_the_node_that_took_the_announce() -> Result<(), Box<dyn Error>>
{
    let runtime = UdxRuntime::new()?;
    let (_bs_task, bootstrap, _bs_events) = spawn(&runtime, config(vec![], false)).await?;
    let bootstrap = vec![format!("127.0.0.1:{}", bootstrap.local_port().await?)];
    let (_task, dht, events) = spawn(&runtime, config(bootstrap.clone(), true)).await?;
    let (_client_task, client, _client_events) = spawn(&runtime, config(bootstrap, true)).await?;
    tokio::time::timeout(TEST_TIMEOUT, dht.bootstrapped()).await??;
    tokio::time::timeout(TEST_TIMEOUT, client.bootstrapped()).await??;

    let keys = KeyPair::generate();
    let target = hash(&keys.public_key);
    let mut server = dht.create_server(
        &runtime,
        ServerConfig::new(keys.clone(), FIREWALL_UNKNOWN),
        events,
    );
    tokio::time::timeout(TEST_TIMEOUT, server.listen(&keys)).await??;
    assert!(
        tokio::time::timeout(TEST_TIMEOUT, client.find_peer(target))
            .await??
            .is_some(),
        "the bootstrap node holds no record after the announce"
    );

    tokio::time::timeout(TEST_TIMEOUT, server.close()).await?;
    assert!(
        tokio::time::timeout(TEST_TIMEOUT, client.find_peer(target))
            .await??
            .is_none(),
        "the record outlived close"
    );
    Ok(())
}
