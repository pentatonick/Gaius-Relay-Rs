//! Tunnels over real sockets: close causes, backpressure, teardown, keepalive
//! telemetry and LAN pairing.

mod support;

use std::time::Duration;

use futures_util::SinkExt;
use relay_node_rs::minecraft::{Profile, versions};
use relay_node_rs::tunnel::STATS;
use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;

fn connect_text(port: u16, token: &str) -> Message {
    Message::text(format!(
        r#"{{"type":"connect","host":"127.0.0.1","port":{port},"token":"{token}"}}"#
    ))
}

#[tokio::test]
async fn first_message_close_causes() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[
        ("GAIUS_ALLOWED_HOSTS", "127.0.0.1"),
        ("GAIUS_ALLOWED_PORTS", "1-60000,60002-65535"),
    ])
    .await;
    let (_listener, port) = tcp_fixture().await;
    let cases: Vec<(Message, u16, &str)> = vec![
        (
            Message::Binary(vec![1].into()),
            1003,
            "Expected connect control message",
        ),
        (Message::text("{"), 1007, "Invalid connect control message"),
        (
            Message::text(r#"{"type":"flow"}"#),
            1007,
            "Invalid connect control message",
        ),
        (connect_text(port, "wrong"), 1008, "Invalid bridge token"),
        (
            Message::text(
                r#"{"type":"connect","host":"example.com","port":25565,"token":"secret"}"#,
            ),
            1008,
            "Destination is not allowed",
        ),
        (
            connect_text(60001, "secret"),
            1008,
            "Destination port is not allowed",
        ),
    ];
    for (message, code, reason) in cases {
        let mut ws = connect_ws(&relay).await;
        ws.send(message).await.unwrap();
        assert_eq!(close_of(&mut ws).await, (code, reason.to_string()));
    }
    // A refused TCP connect fails the setup.
    let closed = {
        let (listener, port) = tcp_fixture().await;
        drop(listener);
        port
    };
    let mut ws = connect_ws(&relay).await;
    ws.send(connect_text(closed, "secret")).await.unwrap();
    assert_eq!(
        close_of(&mut ws).await,
        (1011, "TCP tunnel setup failed".to_string())
    );
    wait_for("leases released", || STATS.active_leases.get() == 0).await;
}

#[tokio::test]
async fn tcp_close_idle_timeout_and_messages_before_connected() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[("GAIUS_IDLE_TIMEOUT_MS", "1000")]).await;
    let (listener, port) = tcp_fixture().await;
    let mut ws = tunnel(&relay, port).await;
    let (mut server, _) = listener.accept().await.unwrap();
    ws.send(Message::Binary(b"ping".to_vec().into()))
        .await
        .unwrap();
    let mut buffer = [0u8; 4];
    server.read_exact(&mut buffer).await.unwrap();
    assert_eq!(&buffer, b"ping");
    server.write_all(b"pong").await.unwrap();
    assert_eq!(
        next(&mut ws).await,
        Message::Binary(b"pong".to_vec().into())
    );
    drop(server);
    assert_eq!(
        close_of(&mut ws).await,
        (1000, "TCP connection closed".to_string())
    );

    let mut ws = tunnel(&relay, port).await;
    let _server = listener.accept().await.unwrap();
    assert_eq!(close_of(&mut ws).await, (1001, "Idle timeout".to_string()));

    // Unknown text after `connected` is an invalid control message.
    let mut ws = tunnel(&relay, port).await;
    let _server = listener.accept().await.unwrap();
    ws.send(Message::text(r#"{"type":"other"}"#)).await.unwrap();
    assert_eq!(close_of(&mut ws).await.0, 1003);
    wait_for("leases released", || STATS.active_leases.get() == 0).await;
}

/// A slow WebSocket reader stops TCP reads; nothing is lost or reordered.
#[tokio::test]
async fn slow_browser_pauses_tcp_reads() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[]).await;
    let (listener, port) = tcp_fixture().await;
    let mut ws = tunnel(&relay, port).await;
    let (mut server, _) = listener.accept().await.unwrap();
    let pauses = STATS.server_pauses.get();
    let payload: Vec<u8> = (0..24 * 1024 * 1024u32)
        .map(|i| (i * 7 % 251) as u8)
        .collect();
    let writer = {
        let payload = payload.clone();
        tokio::spawn(async move {
            server.write_all(&payload).await.unwrap();
            server
        })
    };
    // Not reading the WebSocket: the relay must stop reading TCP.
    wait_for("relay pause", || STATS.server_pauses.get() > pauses).await;
    // The backlog (256 KiB) plus one TCP read (64 KiB) is the most the browser queue may hold.
    for _ in 0..20 {
        let buffered = STATS.server_buffered_bytes.get();
        assert!(
            buffered <= 256 * 1024 + 64 * 1024,
            "the down queue stays bounded: {buffered}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut received = Vec::with_capacity(payload.len());
    while received.len() < payload.len() {
        if let Message::Binary(bytes) = next(&mut ws).await {
            received.extend_from_slice(&bytes);
        }
    }
    assert!(received == payload, "bytes arrive once and in order");
    let _server = writer.await.unwrap();
    wait_for("drained", || STATS.server_buffered_bytes.get() == 0).await;
}

/// A slow TCP reader stops WebSocket reads.
#[tokio::test]
async fn slow_server_pauses_browser_reads() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[]).await;
    let (listener, port) = tcp_fixture().await;
    let ws = tunnel(&relay, port).await;
    let (mut server, _) = listener.accept().await.unwrap();
    let (mut sink, _stream) = futures_util::StreamExt::split(ws);
    let chunk = vec![0x42u8; 1024 * 1024];
    let sent = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = std::sync::Arc::clone(&sent);
    let sender = tokio::spawn(async move {
        for _ in 0..64 {
            if sink
                .send(Message::Binary(chunk.clone().into()))
                .await
                .is_err()
            {
                return;
            }
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    let stalled = sent.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        stalled < 64,
        "the browser's sends must back up while TCP is not read"
    );
    let mut total = 0usize;
    let mut buffer = vec![0u8; 256 * 1024];
    while total < 64 * 1024 * 1024 {
        let read = server.read(&mut buffer).await.unwrap();
        assert!(read > 0);
        assert!(buffer[..read].iter().all(|&b| b == 0x42));
        total += read;
    }
    sender.await.unwrap();
}

/// Teardown returns every gauge to its prior value.
#[tokio::test]
async fn teardown_restores_every_gauge() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[("GAIUS_RELAY_SKIN_SHARING", "1")]).await;
    let before = runtime(&relay).await;
    let (listener, port) = tcp_fixture().await;
    let profile = &versions::ALL[1];
    let mut clients = Vec::new();
    for _ in 0..8 {
        let mut ws = tunnel(&relay, port).await;
        let (mut server, _) = listener.accept().await.unwrap();
        let mut prefix = handshake(profile.protocol_version, port);
        prefix.extend(compressed(
            profile.login.serverbound_login_acknowledged,
            &[],
        ));
        ws.send(Message::Binary(prefix.into())).await.unwrap();
        let mut buffer = [0u8; 16];
        let _ = server.read(&mut buffer).await.unwrap();
        clients.push((ws, server));
    }
    assert_eq!(
        STATS.active_leases.get(),
        before["activeTunnelLeases"].as_u64().unwrap() + 8
    );
    for (index, (mut ws, server)) in clients.into_iter().enumerate() {
        if index % 2 == 0 {
            ws.close(None).await.unwrap();
        } else {
            drop(server);
            let _ = close_of(&mut ws).await;
        }
    }
    wait_for("gauges restored", || {
        STATS.active_leases.get() == 0 && STATS.transports.get() == 0
    })
    .await;
    let after = runtime(&relay).await;
    for key in [
        "activeTunnelLeases",
        "activeTransportWebSockets",
        "activeClientStallTimers",
        "pendingSyntheticPlayTicks",
        "serverFrameBufferedBytes",
        "clientFrameBufferedBytes",
        "activeLocalTunnelSessions",
    ] {
        assert_eq!(after[key], before[key], "{key}");
    }
    let target = relay.context.tunnels.routes.snapshot("127.0.0.1", port);
    assert_eq!(target.active_connections, 0);
}

fn configuration_prefix(profile: &relay_node_rs::minecraft::Profile, port: u16) -> Vec<u8> {
    let mut prefix = handshake(profile.protocol_version, port);
    prefix.extend(compressed(
        profile.login.serverbound_login_acknowledged,
        &[],
    ));
    prefix
}

/// A queued keepalive reply behind unwritten browser bytes counts as write
/// backpressure; a failed TCP write counts it as a write error (the
/// Rust counterpart of profile-protocol-smoke's Node socket preload).
#[tokio::test]
async fn keepalive_write_backpressure() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[]).await;
    let (listener, port) = tcp_fixture().await;
    let profile = &versions::ALL[1];
    let mut ws = tunnel(&relay, port).await;
    let (mut server, _) = listener.accept().await.unwrap();
    let prefix = configuration_prefix(profile, port);
    ws.send(Message::Binary(prefix.clone().into()))
        .await
        .unwrap();
    let mut buffer = vec![0u8; prefix.len()];
    server.read_exact(&mut buffer).await.unwrap();
    let before = STATS.keepalive_write_backpressure.get();
    let proxied = STATS.proxied_keepalives.get();
    // Fill the relay's TCP write path: the server does not read.
    let (sink, _stream) = futures_util::StreamExt::split(ws);
    let _sender = send_in_background(sink, 16, 1024 * 1024);
    tokio::time::sleep(Duration::from_millis(300)).await;
    server
        .write_all(&compressed(
            profile.configuration.clientbound_keep_alive,
            &[0, 0, 0, 0, 0, 0, 0, 3],
        ))
        .await
        .unwrap();
    wait_for("keepalive proxied", || {
        STATS.proxied_keepalives.get() > proxied
    })
    .await;
    assert_eq!(STATS.keepalive_write_backpressure.get(), before + 1);
    drop(_stream);
    _sender.abort();
    drop(server);
    wait_for("leases released", || STATS.active_leases.get() == 0).await;
}

#[tokio::test]
async fn keepalive_write_error() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[]).await;
    let (listener, port) = tcp_fixture().await;
    let profile = &versions::ALL[1];
    let mut ws = tunnel(&relay, port).await;
    let (mut server, _) = listener.accept().await.unwrap();
    let prefix = configuration_prefix(profile, port);
    ws.send(Message::Binary(prefix.clone().into()))
        .await
        .unwrap();
    let mut buffer = vec![0u8; prefix.len()];
    server.read_exact(&mut buffer).await.unwrap();
    let errors = STATS.keepalive_write_errors.get();
    let proxied = STATS.proxied_keepalives.get();
    let (sink, mut stream) = futures_util::StreamExt::split(ws);
    let _sender = send_in_background(sink, 16, 1024 * 1024);
    tokio::time::sleep(Duration::from_millis(300)).await;
    server
        .write_all(&compressed(
            profile.configuration.clientbound_keep_alive,
            &[0, 0, 0, 0, 0, 0, 0, 3],
        ))
        .await
        .unwrap();
    wait_for("keepalive proxied", || {
        STATS.proxied_keepalives.get() > proxied
    })
    .await;
    // Reset the connection while the reply is still queued.
    socket2::SockRef::from(&server)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(server);
    assert_eq!(
        close_of(&mut stream).await,
        (1011, "TCP client frame write failed".to_string())
    );
    assert_eq!(STATS.keepalive_write_errors.get(), errors + 1);
}

/// At the socket level, the browser's bytes reach TCP unchanged and only
/// answered keepalives are removed from the server's stream.
#[tokio::test]
async fn keepalives_are_answered_and_excised() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[]).await;
    let (listener, port) = tcp_fixture().await;
    for profile in versions::ALL {
        let mut ws = tunnel(&relay, port).await;
        let (mut server, _) = listener.accept().await.unwrap();
        let prefix = configuration_prefix(profile, port);
        ws.send(Message::Binary(prefix.clone().into()))
            .await
            .unwrap();
        let mut buffer = vec![0u8; prefix.len()];
        server.read_exact(&mut buffer).await.unwrap();
        assert_eq!(buffer, prefix);
        let other = compressed(0x7e, b"payload");
        let keepalive = compressed(
            profile.configuration.clientbound_keep_alive,
            &[1, 2, 3, 4, 5, 6, 7, 8],
        );
        let mut stream = other.clone();
        stream.extend(&keepalive);
        stream.extend(&other);
        // Split the keepalive across writes.
        server.write_all(&stream[..other.len() + 4]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        server.write_all(&stream[other.len() + 4..]).await.unwrap();
        let mut reply = vec![0u8; 11];
        server.read_exact(&mut reply).await.unwrap();
        assert_eq!(
            reply,
            compressed(
                profile.configuration.serverbound_keep_alive,
                &[1, 2, 3, 4, 5, 6, 7, 8]
            )
        );
        let mut received = Vec::new();
        while received.len() < other.len() * 2 {
            if let Message::Binary(bytes) = next(&mut ws).await {
                received.extend_from_slice(&bytes);
            }
        }
        let mut wanted = other.clone();
        wanted.extend(&other);
        assert_eq!(received, wanted, "{}", profile.name);
    }
}

/// While the browser has paused the flow, the relay keeps reading the server: keepalives are answered at once, and
/// the other bytes are held back from the browser and released, in order, on resume (Create_26.x RJ23).
#[tokio::test]
async fn paused_browser_keepalives_are_answered() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[]).await;
    let (listener, port) = tcp_fixture().await;
    let profile = versions::ALL[0];
    let mut ws = tunnel(&relay, port).await;
    let (mut server, _) = listener.accept().await.unwrap();
    let prefix = configuration_prefix(profile, port);
    ws.send(Message::Binary(prefix.clone().into()))
        .await
        .unwrap();
    let mut buffer = vec![0u8; prefix.len()];
    server.read_exact(&mut buffer).await.unwrap();
    ws.send(Message::text(r#"{"type":"flow","paused":true}"#))
        .await
        .unwrap();
    assert_eq!(
        next(&mut ws).await,
        Message::text(r#"{"type":"flow","paused":true}"#)
    );
    let first = compressed(0x7e, b"first");
    let second = compressed(0x7e, b"second");
    let keepalive = compressed(
        profile.configuration.clientbound_keep_alive,
        &[8, 7, 6, 5, 4, 3, 2, 1],
    );
    let mut stream = first.clone();
    stream.extend(&keepalive);
    stream.extend(&second);
    server.write_all(&stream).await.unwrap();
    let mut reply = vec![0u8; 11];
    tokio::time::timeout(Duration::from_secs(5), server.read_exact(&mut reply))
        .await
        .expect("keepalive answered while the browser is paused")
        .unwrap();
    assert_eq!(
        reply,
        compressed(
            profile.configuration.serverbound_keep_alive,
            &[8, 7, 6, 5, 4, 3, 2, 1]
        )
    );
    assert!(
        tokio::time::timeout(
            Duration::from_millis(200),
            futures_util::StreamExt::next(&mut ws)
        )
        .await
        .is_err(),
        "nothing reaches a paused browser"
    );
    ws.send(Message::text(r#"{"type":"flow","paused":false}"#))
        .await
        .unwrap();
    assert_eq!(
        next(&mut ws).await,
        Message::text(r#"{"type":"flow","paused":false}"#)
    );
    let mut received = Vec::new();
    while received.len() < first.len() + second.len() {
        if let Message::Binary(bytes) = next(&mut ws).await {
            received.extend_from_slice(&bytes);
        }
    }
    let mut wanted = first.clone();
    wanted.extend(&second);
    assert_eq!(received, wanted, "held bytes arrive once and in order");
}

/// During the join (here: configuration) a paused browser gets the join bound: a keepalive behind 1 MiB of
/// registry-sized traffic, four times the in-game bound, is still read and answered.
#[tokio::test]
async fn paused_browser_join_holds_more_than_the_game_bound() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[]).await;
    let (listener, port) = tcp_fixture().await;
    let profile = versions::ALL[0];
    let mut ws = tunnel(&relay, port).await;
    let (mut server, _) = listener.accept().await.unwrap();
    let prefix = configuration_prefix(profile, port);
    ws.send(Message::Binary(prefix.clone().into()))
        .await
        .unwrap();
    let mut buffer = vec![0u8; prefix.len()];
    server.read_exact(&mut buffer).await.unwrap();
    ws.send(Message::text(r#"{"type":"flow","paused":true}"#))
        .await
        .unwrap();
    assert_eq!(
        next(&mut ws).await,
        Message::text(r#"{"type":"flow","paused":true}"#)
    );
    let body: Vec<u8> = (0..8 * 1024u32).map(|i| (i % 251) as u8).collect();
    let mut stream = Vec::new();
    for _ in 0..128 {
        stream.extend(compressed(0x7e, &body));
    }
    let payload = stream.clone();
    stream.extend(compressed(
        profile.configuration.clientbound_keep_alive,
        &[1, 3, 5, 7, 9, 11, 13, 15],
    ));
    let writer = tokio::spawn(async move {
        server.write_all(&stream).await.unwrap();
        let mut reply = vec![0u8; 11];
        tokio::time::timeout(Duration::from_secs(5), server.read_exact(&mut reply))
            .await
            .expect("keepalive behind 1 MiB answered while the browser is paused")
            .unwrap();
        reply
    });
    let reply = writer.await.unwrap();
    assert_eq!(
        reply,
        compressed(
            profile.configuration.serverbound_keep_alive,
            &[1, 3, 5, 7, 9, 11, 13, 15]
        )
    );
    ws.send(Message::text(r#"{"type":"flow","paused":false}"#))
        .await
        .unwrap();
    let mut received = Vec::new();
    while received.len() < payload.len() {
        if let Message::Binary(bytes) = next(&mut ws).await {
            received.extend_from_slice(&bytes);
        }
    }
    assert!(received == payload, "held bytes arrive once and in order");
}

/// A server close while the browser is paused still delivers the held bytes (a disconnect reason) before the
/// Close frame.
#[tokio::test]
async fn paused_browser_gets_held_bytes_before_close() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[]).await;
    let (listener, port) = tcp_fixture().await;
    let profile = versions::ALL[0];
    let mut ws = tunnel(&relay, port).await;
    let (mut server, _) = listener.accept().await.unwrap();
    let prefix = configuration_prefix(profile, port);
    ws.send(Message::Binary(prefix.clone().into()))
        .await
        .unwrap();
    let mut buffer = vec![0u8; prefix.len()];
    server.read_exact(&mut buffer).await.unwrap();
    ws.send(Message::text(r#"{"type":"flow","paused":true}"#))
        .await
        .unwrap();
    assert_eq!(
        next(&mut ws).await,
        Message::text(r#"{"type":"flow","paused":true}"#)
    );
    let last = compressed(0x02, b"kicked: reason");
    server.write_all(&last).await.unwrap();
    drop(server);
    let mut received = Vec::new();
    while received.len() < last.len() {
        if let Message::Binary(bytes) = next(&mut ws).await {
            received.extend_from_slice(&bytes);
        }
    }
    assert_eq!(received, last);
    assert_eq!(
        close_of(&mut ws).await,
        (1000, "TCP connection closed".to_string())
    );
}

async fn lan(relay: &Relay, role: &str, session: &str) -> Client {
    let mut ws = connect_ws(relay).await;
    ws.send(Message::text(format!(
        r#"{{"type":"connect","host":"{role}-{session}.gaius-local","port":25565,"token":"secret"}}"#
    )))
    .await
    .unwrap();
    ws
}

async fn connected_text(ws: &mut Client) -> String {
    loop {
        if let Message::Text(text) = next(ws).await
            && text.contains("\"connected\"")
        {
            return text.to_string();
        }
    }
}

#[tokio::test]
async fn lan_pairing_forwarding_and_reconnect() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[]).await;
    let session = "0123456789abcdef0123456789abcdef";
    // Each endpoint is told the logical target it represents (main.js:3506-3515).
    for round in 0..2 {
        let mut server = lan(&relay, "server", session).await;
        // Pre-pair frames are buffered and delivered after pairing.
        server
            .send(Message::Binary(b"early".to_vec().into()))
            .await
            .unwrap();
        let mut client = lan(&relay, "client", session).await;
        assert!(
            connected_text(&mut client)
                .await
                .contains(&format!("client-{session}.gaius-local"))
        );
        assert!(
            connected_text(&mut server)
                .await
                .contains(&format!("server-{session}.gaius-local"))
        );
        assert_eq!(
            next(&mut client).await,
            Message::Binary(b"early".to_vec().into())
        );
        client
            .send(Message::Binary(b"up".to_vec().into()))
            .await
            .unwrap();
        assert_eq!(
            next(&mut server).await,
            Message::Binary(b"up".to_vec().into())
        );
        let duplicate = &mut lan(&relay, "client", session).await;
        assert_eq!(
            close_of(duplicate).await,
            (1008, "Duplicate local client tunnel".to_string())
        );
        assert_eq!(relay.context.tunnels.lan.len(), 1);
        client.close(None).await.unwrap();
        assert_eq!(
            close_of(&mut server).await,
            (1000, "Local tunnel peer closed".to_string()),
            "round {round}"
        );
        wait_for("session removed", || relay.context.tunnels.lan.is_empty()).await;
    }
    // Text before pairing is refused.
    let mut lone = lan(&relay, "client", session).await;
    lone.send(Message::text(r#"{"type":"flow","paused":true}"#))
        .await
        .unwrap();
    assert_eq!(
        close_of(&mut lone).await,
        (1003, "Local tunnel is not connected".to_string())
    );
}

#[tokio::test]
async fn messages_before_connected_and_invalid_control_reasons() {
    let _serial = SERIAL.lock().await;
    // A target that accepts nothing in time keeps the tunnel dialing.
    let relay = relay(&[("GAIUS_CONNECT_TIMEOUT_MS", "5000")]).await;
    let mut ws = connect_ws(&relay).await;
    ws.send(Message::text(
        r#"{"type":"connect","host":"10.255.255.1","port":25565,"token":"secret"}"#,
    ))
    .await
    .unwrap();
    match next(&mut ws).await {
        Message::Text(text) => assert!(text.contains("\"connecting\"")),
        other => panic!("expected connecting, got {other:?}"),
    }
    ws.send(Message::Binary(vec![1].into())).await.unwrap();
    assert_eq!(
        close_of(&mut ws).await,
        (1003, "Tunnel is not connected".to_string())
    );

    let (listener, port) = tcp_fixture().await;
    let mut ws = tunnel(&relay, port).await;
    let _server = listener.accept().await.unwrap();
    ws.send(Message::text(r#"{"type":"flow","paused":"yes"}"#))
        .await
        .unwrap();
    assert_eq!(
        close_of(&mut ws).await,
        (1003, "Invalid tunnel control message".to_string())
    );
    wait_for("leases released", || STATS.active_leases.get() == 0).await;
}

#[tokio::test]
async fn lan_pre_pair_limit_and_flow() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[]).await;
    let session = "fedcba9876543210fedcba9876543210";
    let mut server = lan(&relay, "server", session).await;
    for _ in 0..256 {
        server
            .send(Message::Binary(b"x".to_vec().into()))
            .await
            .unwrap();
    }
    server
        .send(Message::Binary(b"x".to_vec().into()))
        .await
        .unwrap();
    assert_eq!(
        close_of(&mut server).await,
        (1009, "Local tunnel pre-pair buffer exceeded".to_string())
    );
    wait_for("session removed", || relay.context.tunnels.lan.is_empty()).await;

    // Flow from the client pauses reads of the server's socket and is echoed.
    let mut server = lan(&relay, "server", session).await;
    let mut client = lan(&relay, "client", session).await;
    connected_text(&mut client).await;
    connected_text(&mut server).await;
    client
        .send(Message::text(r#"{"type":"flow","paused":true}"#))
        .await
        .unwrap();
    assert_eq!(
        next(&mut client).await,
        Message::text(r#"{"type":"flow","paused":true}"#)
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    server
        .send(Message::Binary(b"held".to_vec().into()))
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(
            Duration::from_millis(300),
            futures_util::StreamExt::next(&mut client)
        )
        .await
        .is_err(),
        "a paused peer is not read"
    );
    client
        .send(Message::text(r#"{"type":"flow","paused":false}"#))
        .await
        .unwrap();
    assert_eq!(
        next(&mut client).await,
        Message::text(r#"{"type":"flow","paused":false}"#)
    );
    assert_eq!(
        next(&mut client).await,
        Message::Binary(b"held".to_vec().into())
    );
}

/// Brings a tunnel into PLAY; the server has read everything sent so far.
async fn play(relay: &Relay, listener: &TcpListener, profile: &Profile) -> (Client, TcpStream) {
    let port = listener.local_addr().unwrap().port();
    let mut ws = tunnel(relay, port).await;
    let (mut server, _) = listener.accept().await.unwrap();
    let mut prefix = configuration_prefix(profile, port);
    prefix.extend(compressed(profile.configuration.serverbound_finish, &[]));
    ws.send(Message::Binary(prefix.clone().into()))
        .await
        .unwrap();
    let mut buffer = vec![0u8; prefix.len()];
    server.read_exact(&mut buffer).await.unwrap();
    assert_eq!(buffer, prefix);
    (ws, server)
}

/// Ends a PLAY tunnel: a runtime dropped under it would leave the process-wide stall gauge raised.
async fn end_play(ws: Client) {
    drop(ws);
    wait_for("tunnel ended", || STATS.stall_timers.get() == 0).await;
}

/// Closes a socket with a reset instead of an orderly shutdown.
fn reset(stream: TcpStream) {
    socket2::SockRef::from(&stream)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
}

/// A browser that stops sending in PLAY is covered by client ticks; one without a tick packet is not.
#[tokio::test]
async fn a_stalled_browser_gets_synthetic_ticks() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[]).await;
    let (listener, _) = tcp_fixture().await;
    let profile = versions::ALL[1];
    let (ws, mut server) = play(&relay, &listener, profile).await;
    assert_eq!(STATS.stall_timers.get(), 1);
    let tick = compressed(profile.play.serverbound_client_tick_end.unwrap(), &[]);
    let mut received = vec![0u8; tick.len() * 3];
    server.read_exact(&mut received).await.unwrap();
    assert_eq!(received, tick.repeat(3));
    end_play(ws).await;

    let (_silent, mut server) = play(&relay, &listener, versions::ALL[0]).await;
    let quiet = tokio::time::timeout(Duration::from_millis(400), server.read_u8()).await;
    assert!(quiet.is_err(), "1.21.1 has no client tick");
}

/// A tick that is due while the server does not read waits for the queue to drain.
#[tokio::test]
async fn a_tick_waits_for_a_blocked_server() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[]).await;
    let (listener, _) = tcp_fixture().await;
    let (mut ws, mut server) = play(&relay, &listener, versions::ALL[1]).await;
    let blocked = STATS.synthetic_tick_backpressure_events.get();
    let big = compressed(0x7e, &vec![0x55; 15 * 1024 * 1024]);
    let size = big.len();
    let sender = tokio::spawn(async move {
        ws.send(Message::Binary(big.into())).await.unwrap();
        ws
    });
    wait_for("tick blocked", || {
        STATS.synthetic_tick_backpressure_events.get() > blocked
    })
    .await;
    assert_eq!(STATS.pending_synthetic_ticks.get(), 1);
    let writes = STATS.synthetic_tick_writes.get();
    // Ticks written before the frame may still be unread, so read past its size.
    let mut buffer = vec![0u8; size];
    server.read_exact(&mut buffer).await.unwrap();
    let ws = sender.await.unwrap();
    wait_for("tick written", || {
        STATS.synthetic_tick_writes.get() > writes
    })
    .await;
    wait_for("no tick pending", || {
        STATS.pending_synthetic_ticks.get() == 0
    })
    .await;
    end_play(ws).await;
}

/// Teardown with a tick pending returns its gauge.
#[tokio::test]
async fn a_pending_tick_is_released_at_teardown() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[]).await;
    let (listener, _) = tcp_fixture().await;
    let (mut ws, server) = play(&relay, &listener, versions::ALL[1]).await;
    let big = compressed(0x7e, &vec![0x55; 15 * 1024 * 1024]);
    let _sender = tokio::spawn(async move {
        let _ = ws.send(Message::Binary(big.into())).await;
        ws
    });
    wait_for("tick blocked", || STATS.pending_synthetic_ticks.get() == 1).await;
    reset(server);
    wait_for("gauges restored", || {
        STATS.pending_synthetic_ticks.get() == 0
            && STATS.stall_timers.get() == 0
            && STATS.active_leases.get() == 0
    })
    .await;
}

/// Bytes held as a possible keepalive are delivered when encryption makes the stream opaque, also to a paused
/// browser once it resumes.
#[tokio::test]
async fn encryption_releases_a_held_keepalive_candidate() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[]).await;
    let (listener, port) = tcp_fixture().await;
    let profile = versions::ALL[0];
    for paused in [false, true] {
        let transitions = STATS.encryption_opaque_transitions.get();
        let mut ws = tunnel(&relay, port).await;
        let (mut server, _) = listener.accept().await.unwrap();
        let hello = handshake(profile.protocol_version, port);
        ws.send(Message::Binary(hello.clone().into()))
            .await
            .unwrap();
        let mut buffer = vec![0u8; hello.len()];
        server.read_exact(&mut buffer).await.unwrap();
        let request = frame(profile.login.clientbound_encryption_request, &[0, 0]);
        let candidate = [0x0a, 0x00, profile.configuration.clientbound_keep_alive, 9];
        server.write_all(&request).await.unwrap();
        assert_eq!(next(&mut ws).await, Message::Binary(request.into()));
        if paused {
            ws.send(Message::text(r#"{"type":"flow","paused":true}"#))
                .await
                .unwrap();
            next(&mut ws).await;
        }
        let reads = STATS.server_data_callbacks.get();
        server.write_all(&candidate).await.unwrap();
        wait_for("candidate read", || {
            STATS.server_data_callbacks.get() > reads
        })
        .await;
        ws.send(Message::Binary(frame(1, &[1, 2, 3]).into()))
            .await
            .unwrap();
        if paused {
            wait_for("opaque", || {
                STATS.encryption_opaque_transitions.get() > transitions
            })
            .await;
            ws.send(Message::text(r#"{"type":"flow","paused":false}"#))
                .await
                .unwrap();
            next(&mut ws).await;
        }
        assert_eq!(
            next(&mut ws).await,
            Message::Binary(candidate.to_vec().into())
        );
        assert_eq!(STATS.encryption_opaque_transitions.get(), transitions + 1);
    }
}

/// The browser resets its connection while server bytes wait for it.
#[tokio::test]
async fn a_failed_browser_write_ends_the_tunnel() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[]).await;
    let (listener, port) = tcp_fixture().await;
    let ws = tunnel(&relay, port).await;
    let (mut server, _) = listener.accept().await.unwrap();
    let pauses = STATS.server_pauses.get();
    let errors = STATS.server_send_errors.get();
    let writer = tokio::spawn(async move {
        let _ = server.write_all(&vec![1u8; 24 * 1024 * 1024]).await;
    });
    wait_for("relay pause", || STATS.server_pauses.get() > pauses).await;
    reset(ws.into_inner());
    wait_for("tunnel ended", || STATS.active_leases.get() == 0).await;
    assert_eq!(STATS.server_send_errors.get(), errors + 1);
    writer.await.unwrap();
    wait_for("queue discarded", || STATS.server_buffered_bytes.get() == 0).await;
}

/// Starts a dial that neither succeeds nor fails while the test runs, and returns after `connecting`.
async fn dialing(relay: &Relay) -> Client {
    let mut ws = connect_ws(relay).await;
    ws.send(Message::text(
        r#"{"type":"connect","host":"10.255.255.1","port":25565,"token":"secret"}"#,
    ))
    .await
    .unwrap();
    match next(&mut ws).await {
        Message::Text(text) => assert!(text.contains("\"connecting\""), "{text}"),
        other => panic!("expected connecting, got {other:?}"),
    }
    ws
}

#[tokio::test]
async fn a_dial_ends_with_its_browser() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[
        ("GAIUS_CONNECT_TIMEOUT_MS", "20000"),
        ("GAIUS_IDLE_TIMEOUT_MS", "1000"),
        ("GAIUS_MAXIMUM_FRAME_BYTES", "1024"),
    ])
    .await;
    // A ping is answered and does not end the dial; the idle timeout does.
    let mut ws = dialing(&relay).await;
    ws.send(Message::Ping(b"p".to_vec().into())).await.unwrap();
    assert_eq!(next(&mut ws).await, Message::Pong(b"p".to_vec().into()));
    assert_eq!(close_of(&mut ws).await, (1001, "Idle timeout".to_string()));

    let mut ws = dialing(&relay).await;
    ws.send(Message::Binary(vec![0; 2048].into()))
        .await
        .unwrap();
    assert_eq!(close_of(&mut ws).await.0, 1009);

    let mut ws = dialing(&relay).await;
    ws.close(None).await.unwrap();
    wait_for("dial cancelled", || STATS.active_leases.get() == 0).await;
}

/// A WebSocket that never sends `connect` is closed by the idle timeout.
#[tokio::test]
async fn an_idle_websocket_without_a_connect_is_closed() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[("GAIUS_IDLE_TIMEOUT_MS", "1000")]).await;
    let mut ws = connect_ws(&relay).await;
    assert_eq!(close_of(&mut ws).await, (1001, "Idle timeout".to_string()));
}

#[tokio::test]
async fn private_targets_are_refused_when_disabled() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[("GAIUS_ALLOW_PRIVATE_TARGETS", "0")]).await;
    let (listener, port) = tcp_fixture().await;
    let mut ws = connect_ws(&relay).await;
    ws.send(connect_text(port, "secret")).await.unwrap();
    assert_eq!(
        close_of(&mut ws).await,
        (1011, "TCP tunnel setup failed".to_string())
    );
    let accepted = tokio::time::timeout(Duration::from_millis(100), listener.accept()).await;
    assert!(accepted.is_err());
}

/// With private targets on, a hostname goes to the system resolver unfiltered.
#[tokio::test]
async fn a_hostname_is_resolved_and_dialed() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[]).await;
    let (listener, port) = tcp_fixture().await;
    let mut ws = connect_ws(&relay).await;
    ws.send(Message::text(format!(
        r#"{{"type":"connect","host":"localhost","port":{port},"token":"secret"}}"#
    )))
    .await
    .unwrap();
    let message = connected_text(&mut ws).await;
    assert!(message.contains(r#""host":"localhost""#), "{message}");
    assert!(
        message.contains(r#""remoteAddress":"127.0.0.1""#),
        "{message}"
    );
    listener.accept().await.unwrap();
}

/// Shutdown ends tunnels in every state at once, without a Close frame.
#[tokio::test]
async fn shutdown_terminates_every_websocket() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[]).await;
    let (listener, port) = tcp_fixture().await;
    let session = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
    let clients = [
        connect_ws(&relay).await,
        dialing(&relay).await,
        tunnel(&relay, port).await,
        lan(&relay, "server", session).await,
    ];
    let _server = listener.accept().await.unwrap();
    wait_for("LAN session", || relay.context.tunnels.lan.len() == 1).await;
    relay.terminate.send(true).unwrap();
    for mut ws in clients {
        loop {
            let message = tokio::time::timeout(
                Duration::from_secs(5),
                futures_util::StreamExt::next(&mut ws),
            )
            .await
            .expect("terminated promptly");
            match message {
                Some(Ok(Message::Close(frame))) => panic!("unexpected close {frame:?}"),
                Some(Ok(_)) => {}
                Some(Err(_)) | None => break,
            }
        }
    }
    wait_for("everything released", || {
        STATS.active_leases.get() == 0
            && STATS.transports.get() == 0
            && relay.context.tunnels.lan.is_empty()
    })
    .await;
}

const PEER_CLOSED: (u16, &str) = (1000, "Local tunnel peer closed");

#[tokio::test]
async fn a_broken_lan_endpoint_closes_its_peer() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[("GAIUS_MAXIMUM_FRAME_BYTES", "1024")]).await;
    let session = "11111111111111112222222222222222";
    let cases = [
        (
            Message::text(r#"{"type":"other"}"#),
            (1003, "Invalid local tunnel control message"),
        ),
        (Message::Binary(vec![0; 2048].into()), (1009, "")),
    ];
    for (message, (code, reason)) in cases {
        let mut server = lan(&relay, "server", session).await;
        let mut client = lan(&relay, "client", session).await;
        connected_text(&mut client).await;
        connected_text(&mut server).await;
        // A ping is answered by the relay and is not forwarded.
        client
            .send(Message::Ping(b"p".to_vec().into()))
            .await
            .unwrap();
        assert_eq!(next(&mut client).await, Message::Pong(b"p".to_vec().into()));
        client.send(message).await.unwrap();
        assert_eq!(close_of(&mut client).await, (code, reason.to_string()));
        let (code, reason) = close_of(&mut server).await;
        assert_eq!((code, reason.as_str()), PEER_CLOSED);
    }
    let _server = lan(&relay, "server", session).await;
    wait_for("LAN session", || relay.context.tunnels.lan.len() == 1).await;
    let mut second = lan(&relay, "server", session).await;
    assert_eq!(
        close_of(&mut second).await,
        (1008, "Duplicate local server tunnel".to_string())
    );
}

/// One LAN endpoint resets its connection while a frame for it is being written.
#[tokio::test]
async fn a_failed_lan_write_closes_the_session() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[]).await;
    let session = "33333333333333334444444444444444";
    let mut server = lan(&relay, "server", session).await;
    let mut client = lan(&relay, "client", session).await;
    connected_text(&mut client).await;
    connected_text(&mut server).await;
    let buffered = STATS.server_buffered_bytes.get();
    server
        .send(Message::Binary(vec![7; 15 * 1024 * 1024].into()))
        .await
        .unwrap();
    wait_for("frame queued", || {
        STATS.server_buffered_bytes.get() > buffered
    })
    .await;
    reset(client.into_inner());
    assert_eq!(
        close_of(&mut server).await,
        (1011, "Local tunnel send failed".to_string())
    );
    wait_for("session removed", || relay.context.tunnels.lan.is_empty()).await;
}

/// A LAN endpoint whose peer never arrives is closed after ten minutes (on a paused clock).
#[tokio::test]
async fn an_unpaired_lan_endpoint_times_out() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[]).await;
    let mut server = lan(&relay, "server", "55555555555555556666666666666666").await;
    wait_for("LAN session", || relay.context.tunnels.lan.len() == 1).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(10 * 60 - 5)).await;
    assert_eq!(
        relay.context.tunnels.lan.len(),
        1,
        "not before the deadline"
    );
    tokio::time::advance(Duration::from_secs(10)).await;
    tokio::time::resume();
    assert_eq!(
        close_of(&mut server).await,
        (1013, "Local server tunnel timed out".to_string())
    );
    assert!(relay.context.tunnels.lan.is_empty());
}
