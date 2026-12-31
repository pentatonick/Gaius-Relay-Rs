//! SRV and address lookups end to end: the real binary with the `GAIUS_DNS_TEST_*` fixtures.
#![cfg(feature = "test-hooks")]

mod support;

use std::time::Duration;

use futures_util::SinkExt;
use support::*;
use tokio_tungstenite::tungstenite::Message;

const HOST: &str = "mc.example.test";

/// The relay binary with the DNS fixtures switched on.
fn process(env: &[(&str, &str)]) -> Process {
    let mut all = vec![("NODE_ENV", "test"), ("GAIUS_DNS_RETRY_DELAY_MS", "1")];
    all.extend_from_slice(env);
    relay_process(&all)
}

/// Connects a tunnel to `HOST:25565`, the only port that queries SRV.
async fn dial(relay: &Process) -> Client {
    dial_port(relay, 25565).await
}

async fn dial_port(relay: &Process, port: u16) -> Client {
    let mut ws = try_connect(relay.address).await.expect("websocket");
    ws.send(Message::text(format!(
        r#"{{"type":"connect","host":"{HOST}","port":{port},"token":"secret"}}"#
    )))
    .await
    .unwrap();
    ws
}

async fn connected(ws: &mut Client) -> serde_json::Value {
    loop {
        if let Message::Text(text) = next(ws).await
            && text.contains("\"connected\"")
        {
            return serde_json::from_str(&text).unwrap();
        }
    }
}

#[tokio::test]
async fn srv_target_is_dialed_after_a_transient_failure() {
    let (listener, port) = tcp_fixture().await;
    let relay = process(&[
        ("GAIUS_DNS_TEST_SRV_HOST", HOST),
        ("GAIUS_DNS_TEST_SRV_PORT", &port.to_string()),
        ("GAIUS_DNS_TEST_SRV_FAILURES", "1"),
    ]);
    let mut ws = dial(&relay).await;
    let message = connected(&mut ws).await;
    let _server = listener.accept().await.unwrap();
    assert_eq!(message["host"], HOST);
    assert_eq!(message["port"], 25565);
    assert_eq!(message["candidateHost"], "127.0.0.1");
    assert_eq!(message["candidatePort"], port);
}

/// More transient failures than retries: the lookup gives up and the requested host is dialed directly.
#[tokio::test]
async fn exhausted_srv_retries_fall_back_to_the_host() {
    let relay = process(&[
        ("GAIUS_DNS_RETRY_ATTEMPTS", "1"),
        ("GAIUS_ALLOW_PRIVATE_TARGETS", "0"),
        ("GAIUS_DNS_TEST_SRV_HOST", HOST),
        ("GAIUS_DNS_TEST_SRV_FAILURES", "9"),
        ("GAIUS_DNS_TEST_LOOKUP_PERMANENT_HOST", HOST),
    ]);
    let mut ws = dial(&relay).await;
    assert_eq!(
        close_of(&mut ws).await,
        (1011, "TCP tunnel setup failed".to_string())
    );
}

#[tokio::test]
async fn a_refused_srv_target_closes_with_the_policy_reason() {
    let relay = process(&[
        ("GAIUS_ALLOWED_HOSTS", HOST),
        ("GAIUS_DNS_TEST_SRV_HOST", HOST),
        (
            "GAIUS_DNS_TEST_SRV_RECORDS",
            r#"[{"name":"elsewhere.example","port":25565}]"#,
        ),
    ]);
    let mut ws = dial(&relay).await;
    assert_eq!(
        close_of(&mut ws).await,
        (1008, "Destination is not allowed".to_string())
    );
}

/// With private targets off, a name that resolves to loopback (after a transient failure) or to nothing usable is
/// not connected to, although a server listens on that port.
#[tokio::test]
async fn private_and_invalid_lookups_never_connect() {
    let (listener, port) = tcp_fixture().await;
    for address in ["127.0.0.1", "not-an-address"] {
        let relay = process(&[
            ("GAIUS_ALLOW_PRIVATE_TARGETS", "0"),
            ("GAIUS_DNS_TEST_LOOKUP_HOST", HOST),
            ("GAIUS_DNS_TEST_LOOKUP_ADDRESS", address),
            ("GAIUS_DNS_TEST_LOOKUP_FAILURES", "1"),
        ]);
        let mut ws = dial_port(&relay, port).await;
        assert_eq!(
            close_of(&mut ws).await,
            (1011, "TCP tunnel setup failed".to_string()),
            "{address}"
        );
    }
    let accepted = tokio::time::timeout(Duration::from_millis(100), listener.accept()).await;
    assert!(accepted.is_err(), "the guard let a connection through");
}

/// A host without SRV records is dialed itself.
#[tokio::test]
async fn a_missing_srv_record_falls_back_to_the_host() {
    let relay = process(&[
        ("GAIUS_ALLOW_PRIVATE_TARGETS", "0"),
        ("GAIUS_DNS_TEST_SRV_PERMANENT_HOST", HOST),
        ("GAIUS_DNS_TEST_LOOKUP_HOST", HOST),
    ]);
    let mut ws = dial(&relay).await;
    assert_eq!(
        close_of(&mut ws).await,
        (1011, "TCP tunnel setup failed".to_string())
    );
}
