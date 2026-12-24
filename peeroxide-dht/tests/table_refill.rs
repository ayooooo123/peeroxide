//! A node that loses every node it knew while it runs, as in a short network
//! outage, reaches the DHT again once the network is back.
//!
//! `upstream_security.rs` covers a node whose table was empty from the start.

use std::time::Duration;

use libudx::UdxRuntime;
use peeroxide_dht::hyperdht::{HyperDhtConfig, HyperDhtError, HyperDhtHandle, KeyPair, spawn};
use tokio::time::timeout;

async fn node(
    rt: &UdxRuntime,
    bootstrap: Vec<String>,
    port: u16,
) -> Result<HyperDhtHandle, HyperDhtError> {
    let mut config = HyperDhtConfig::default();
    config.dht.bootstrap = bootstrap;
    config.dht.port = port;
    config.dht.host = "127.0.0.1".to_string();
    config.dht.firewalled = false;
    config.dht.ephemeral = Some(false);
    let (_, handle, _events) = spawn(rt, config).await?;
    handle.bootstrapped().await?;
    Ok(handle)
}

#[tokio::test]
async fn a_node_whose_table_emptied_in_an_outage_announces_again() {
    timeout(Duration::from_secs(120), outage())
        .await
        .expect("timed out")
        .expect("failed");
}

async fn outage() -> Result<(), Box<dyn std::error::Error>> {
    let rt = UdxRuntime::new()?;
    let bs = node(&rt, vec![], 0).await?;
    let port = bs.local_port().await?;
    let relay = node(&rt, vec![format!("127.0.0.1:{port}")], 0).await?;

    // Healthy first: the relay knows a node and its announce lands.
    let keys = KeyPair::generate();
    let topic = [0x56; 32];
    assert!(relay.table_size().await? > 0, "the relay never joined");
    relay.announce(topic, &keys, &[]).await?;

    // The outage: a query request that times out drops its node.
    bs.destroy().await?;
    while relay.table_size().await? > 0 {
        assert!(
            relay.announce(topic, &keys, &[]).await.is_err(),
            "an announce reached a node during the outage"
        );
    }

    // The network is back, and the relay announces again as its topic does.
    let bs = node(&rt, vec![], port).await?;
    assert_eq!(bs.local_port().await?, port);
    let reached = relay
        .announce(topic, &keys, &[])
        .await
        .map(|announced| announced.closest_nodes.len());
    assert!(
        matches!(reached, Ok(n) if n > 0),
        "the announce reached no node after the outage: {reached:?}"
    );
    assert!(
        relay.table_size().await? > 0,
        "the routing table is still empty"
    );

    relay.destroy().await?;
    bs.destroy().await?;
    Ok(())
}
