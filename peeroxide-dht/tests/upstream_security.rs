//! Ports of upstream peeroxide security and correctness fixes.
//!
//! - `an_impostor_announce_does_not_take_a_servers_handshakes`: only the key
//!   whose hash is the target may route its PEER_HANDSHAKEs (upstream #69).
//! - `a_node_started_offline_reaches_bootstrap_once_it_is_up`: a query on a
//!   routing table with fewer than k nodes also asks the bootstrap nodes, as
//!   Node's `Query._open` (upstream #56).
//! - `a_pre_auth_frame_over_4_kib_is_rejected_before_its_body`: frames read
//!   before the peer is authenticated are capped at 4 KiB (upstream #61).

use std::time::Duration;

use libudx::UdxRuntime;
use peeroxide_dht::crypto::hash;
use peeroxide_dht::hyperdht::{
    HyperDhtConfig, HyperDhtError, HyperDhtHandle, KeyPair, ServerConfig, ServerEvent, spawn,
};
use peeroxide_dht::hyperdht_messages::FIREWALL_UNKNOWN;
use peeroxide_dht::noise;
use peeroxide_dht::secret_stream::{SecretStream, SecretStreamError};
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::timeout;

fn local_dht(bootstrap: Vec<String>, port: u16) -> HyperDhtConfig {
    let mut config = HyperDhtConfig::default();
    config.dht.bootstrap = bootstrap;
    config.dht.port = port;
    config.dht.host = "127.0.0.1".to_string();
    config.dht.firewalled = false;
    config.dht.ephemeral = Some(false);
    config
}

async fn node(
    rt: &UdxRuntime,
    bootstrap: &[String],
) -> Result<(HyperDhtHandle, UnboundedReceiver<ServerEvent>), HyperDhtError> {
    let (_, handle, events) = spawn(rt, local_dht(bootstrap.to_vec(), 0)).await?;
    handle.bootstrapped().await?;
    Ok((handle, events))
}

#[tokio::test]
async fn an_impostor_announce_does_not_take_a_servers_handshakes() {
    timeout(Duration::from_secs(90), impostor_announce())
        .await
        .expect("timed out")
        .expect("failed");
}

async fn impostor_announce() -> Result<(), Box<dyn std::error::Error>> {
    let rt = UdxRuntime::new()?;
    let (bs, _) = node(&rt, &[]).await?;
    let bootstrap = vec![format!("127.0.0.1:{}", bs.local_port().await?)];
    let mut nodes = vec![bs];
    for _ in 0..2 {
        nodes.push(node(&rt, &bootstrap).await?.0);
    }

    // An ephemeral server node is in no routing table, so a client reaches
    // the server only through the handshake routing of the nodes it
    // announced to, never by asking the server's own node.
    let server_keys = KeyPair::generate();
    let mut config = local_dht(bootstrap.clone(), 0);
    config.dht.ephemeral = Some(true);
    let (_, server_node, events) = spawn(&rt, config).await?;
    server_node.bootstrapped().await?;
    let mut server = server_node.create_server(
        &rt,
        ServerConfig::new(server_keys.clone(), FIREWALL_UNKNOWN),
        events,
    );
    server.listen(&server_keys).await?;

    // Another key, with a valid signature of its own, announces under the
    // server's target after the server did.
    let (impostor, _) = node(&rt, &bootstrap).await?;
    let announced = impostor
        .announce(hash(&server_keys.public_key), &KeyPair::generate(), &[])
        .await?;
    assert!(
        !announced.closest_nodes.is_empty(),
        "the impostor announced to no node"
    );

    let (client, _) = node(&rt, &bootstrap).await?;
    let conn = timeout(
        Duration::from_secs(20),
        client.connect(&KeyPair::generate(), server_keys.public_key, &rt),
    )
    .await
    .map_err(|_| "the client never connected: its handshake went to the impostor")?
    .map_err(|err| format!("the client could not connect: {err}"))?;
    assert_eq!(conn.remote_public_key, server_keys.public_key);
    timeout(Duration::from_secs(10), server.accept())
        .await
        .map_err(|_| "the server accepted no connection")?
        .ok_or("the server's accept channel closed")?;

    for node in [client, impostor, server_node].iter().chain(&nodes) {
        node.destroy().await?;
    }
    Ok(())
}

#[tokio::test]
async fn a_node_started_offline_reaches_bootstrap_once_it_is_up() {
    timeout(Duration::from_secs(60), offline_start())
        .await
        .expect("timed out")
        .expect("failed");
}

async fn offline_start() -> Result<(), Box<dyn std::error::Error>> {
    // The bootstrap node's port is held by a socket that answers nothing.
    let silent = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let bs_port = silent.local_addr()?.port();
    let bootstrap = vec![format!("127.0.0.1:{bs_port}")];

    let rt = UdxRuntime::new()?;
    let (node, _events) = node(&rt, &bootstrap).await?;
    assert_eq!(
        node.table_size().await?,
        0,
        "no node answered the bootstrap"
    );

    // The bootstrap node comes up.
    drop(silent);
    let (_, bs, _) = spawn(&rt, local_dht(vec![], bs_port)).await?;

    // The next query reaches it, though the routing table was empty.
    let keys = KeyPair::generate();
    let target = [0x56; 32];
    let reached = node
        .announce(target, &keys, &[])
        .await
        .map(|announced| announced.closest_nodes.len());
    assert!(
        matches!(reached, Ok(n) if n > 0),
        "the announce reached no node: {reached:?}"
    );
    assert!(
        node.table_size().await? > 0,
        "the routing table is still empty"
    );
    let found = node.lookup(target).await?;
    assert!(
        found
            .iter()
            .any(|r| r.peers.iter().any(|p| p.public_key == keys.public_key)),
        "the lookup did not find the announce"
    );

    node.destroy().await?;
    bs.destroy().await?;
    Ok(())
}

#[tokio::test]
async fn a_pre_auth_frame_over_4_kib_is_rejected_before_its_body() {
    // The largest length a frame can declare, and one byte over the limit.
    for (header, declared) in [([0xff, 0xff, 0xff], 0xff_ff_ff), ([0x01, 0x10, 0x00], 4097)] {
        let (mut peer, responder) = tokio::io::duplex(8192);
        let handshake = tokio::spawn(SecretStream::new(
            false,
            responder,
            noise::generate_keypair(),
        ));

        // A header and no body: the handshake must not wait for it, holding
        // a buffer of the declared size.
        peer.write_all(&header).await.unwrap();
        let err = timeout(Duration::from_secs(5), handshake)
            .await
            .unwrap_or_else(|_| panic!("the handshake waited for a {declared}-byte body"))
            .unwrap()
            .err()
            .expect("the handshake accepted the frame");
        assert!(
            matches!(err, SecretStreamError::MessageTooLarge { len, max: 4096 } if len == declared),
            "{err:?}"
        );
        drop(peer);
    }
}
