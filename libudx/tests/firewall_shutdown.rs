#![deny(clippy::all)]

//! Shutdown and writes on a stream still waiting on its firewall hook
//! (upstream fba2f97, #41): the END goes out after the writes once the hook
//! commits a peer. Shutdown is Ok only once the END is ACKed, never a silent
//! Ok with no END.

mod common;

use common::{create_bound_socket, create_runtime, with_timeout};
use libudx::{UdxRuntime, UdxSocket, UdxStream};
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

const LISTENER: u32 = 51;
const DIALER: u32 = 52;

/// Connects a dialer to `addr`, knocks so the listener's hook fires, and
/// reads to the end of the stream.
async fn dial_and_read_to_end(
    rt: &UdxRuntime,
    addr: SocketAddr,
) -> (UdxSocket, tokio::task::JoinHandle<Vec<u8>>) {
    let (socket, _) = create_bound_socket(rt).await;
    let mut dialer = rt.create_stream(DIALER).await.expect("create the dialer");
    dialer
        .connect(&socket, LISTENER, addr)
        .await
        .expect("connect the dialer");
    let reader = tokio::spawn(async move {
        dialer.write(b"knock").await.expect("knock");
        let mut received = Vec::new();
        while let Some(chunk) = dialer.read().await.expect("read") {
            received.extend(chunk);
        }
        received
    });
    (socket, reader)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_before_the_hook_fires_sends_end_after_it() {
    with_timeout(Duration::from_secs(10), async {
        let rt = create_runtime();
        let (socket, addr) = create_bound_socket(&rt).await;
        let stream: UdxStream = rt.create_stream(LISTENER).await.expect("listener");
        stream
            .set_firewall_hook(&socket, DIALER, |_, _, _| true)
            .expect("set_firewall_hook");
        let mut listener = stream.into_async_stream();
        listener
            .write_all(b"hello")
            .await
            .expect("write before the hook fires");

        let shutdown = tokio::spawn(async move {
            let result = listener.shutdown().await;
            (result, listener)
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !shutdown.is_finished(),
            "shutdown returned {:?} before any peer was committed, with no END sent",
            shutdown.await.map(|(result, _)| result)
        );

        let (_dialer_socket, reader) = dial_and_read_to_end(&rt, addr).await;
        let received = tokio::time::timeout(Duration::from_secs(5), reader)
            .await
            .expect("the END arrives")
            .expect("reader task");
        assert_eq!(received, b"hello");
        let (result, _listener) = shutdown.await.expect("shutdown task");
        result.expect("shutdown, once the END is ACKed");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn write_and_shutdown_while_the_hook_runs_are_delivered() {
    with_timeout(Duration::from_secs(10), async {
        let rt = create_runtime();
        let (socket, addr) = create_bound_socket(&rt).await;
        let stream = rt.create_stream(LISTENER).await.expect("listener");
        let (called_tx, called) = tokio::sync::oneshot::channel();
        let mut called_tx = Some(called_tx);
        let (answer, answer_rx) = std::sync::mpsc::channel::<()>();
        stream
            .set_firewall_hook(&socket, DIALER, move |_, _, _| {
                if let Some(tx) = called_tx.take() {
                    tx.send(()).expect("the test waits for the hook call");
                }
                // The test is gone without answering: turn the packet away.
                answer_rx.recv().is_ok()
            })
            .expect("set_firewall_hook");
        let mut listener = stream.into_async_stream();

        let (_dialer_socket, reader) = dial_and_read_to_end(&rt, addr).await;
        called.await.expect("the hook is called");

        // The hook is taken out of the stream while it runs.
        listener
            .write_all(b"hello")
            .await
            .expect("a write while the hook runs");
        answer.send(()).expect("answer the hook");
        listener.shutdown().await.expect("shutdown");

        let received = tokio::time::timeout(Duration::from_secs(5), reader)
            .await
            .expect("the END arrives")
            .expect("reader task");
        assert_eq!(received, b"hello");
    })
    .await;
}

#[tokio::test]
async fn shutdown_of_a_stream_never_connected_fails() {
    with_timeout(Duration::from_secs(10), async {
        let rt = create_runtime();
        let stream = rt.create_stream(LISTENER).await.expect("stream");
        let mut stream = stream.into_async_stream();
        let result = stream.shutdown().await;
        assert_eq!(
            result.as_ref().map_err(std::io::Error::kind),
            Err(ErrorKind::NotConnected),
            "shutdown of a stream with no peer and no hook returned {result:?}"
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn abort_while_waiting_for_the_hook_fails_shutdown() {
    with_timeout(Duration::from_secs(10), async {
        let rt = create_runtime();
        let (socket, _addr) = create_bound_socket(&rt).await;
        let stream = rt.create_stream(LISTENER).await.expect("listener");
        stream
            .set_firewall_hook(&socket, DIALER, |_, _, _| true)
            .expect("set_firewall_hook");
        let mut listener = stream.into_async_stream();
        let abort = listener.abort_handle();
        listener
            .write_all(b"hello")
            .await
            .expect("write before the hook fires");

        let shutdown = tokio::spawn(async move { listener.shutdown().await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        abort.abort();
        let result = shutdown.await.expect("shutdown task");
        assert_eq!(
            result.as_ref().map_err(std::io::Error::kind),
            Err(ErrorKind::ConnectionAborted),
            "shutdown after an abort dropped the END returned {result:?}"
        );
    })
    .await;
}
