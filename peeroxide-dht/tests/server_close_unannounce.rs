#![deny(clippy::all)]

//! `HyperDhtServer::close` unannounces at the nodes that took the server's
//! last announce, as Node `Announcer.stop()` does, and starts no query.

use std::error::Error;
use std::time::{Duration, Instant};

use libudx::UdxRuntime;
use peeroxide_dht::crypto::hash;
use peeroxide_dht::hyperdht::{HyperDhtConfig, KeyPair, ServerConfig, spawn};
use peeroxide_dht::hyperdht_messages::FIREWALL_UNKNOWN;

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
