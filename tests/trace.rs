//! `GAIUS_TRACE_TUNNEL=1` and `GAIUS_RELAY_FRAME_TIMELINE=1`: what one tunnel and one proxied download log and
//! record, read from the real binary's stdout.

mod support;

use std::time::Duration;

use futures_util::SinkExt;
use relay_node_rs::minecraft::{Profile, versions};
use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;

/// The profile with a client tick, so stalls are visible.
const PROFILE: &Profile = versions::ALL[1];

async fn open(relay: &Process, listener: &TcpListener) -> (Client, TcpStream) {
    let port = listener.local_addr().unwrap().port();
    let ws = tunnel_at(relay.address, port).await;
    (ws, listener.accept().await.unwrap().0)
}

async fn send(ws: &mut Client, bytes: Vec<u8>) {
    ws.send(Message::Binary(bytes.into())).await.unwrap();
}

fn custom_payload(id: u8, channel: &str, data: &[u8]) -> Vec<u8> {
    let mut body = vec![channel.len() as u8];
    body.extend_from_slice(channel.as_bytes());
    body.extend_from_slice(data);
    compressed(id, &body)
}

#[tokio::test]
async fn a_tunnel_logs_its_protocol_transitions() {
    let relay = relay_process(&[("GAIUS_TRACE_TUNNEL", "1")]);
    let (listener, port) = tcp_fixture().await;
    let (mut ws, mut server) = open(&relay, &listener).await;
    let (play, configuration) = (PROFILE.play, PROFILE.configuration);

    send(&mut ws, handshake(PROFILE.protocol_version, port)).await;
    relay
        .logged(&format!(
            "enabled framed keepalive proxy for Minecraft {}",
            PROFILE.name
        ))
        .await;
    relay
        .logged(&format!("client data 127.0.0.1:{port} bytes="))
        .await;
    send(
        &mut ws,
        compressed(PROFILE.login.serverbound_login_acknowledged, &[]),
    )
    .await;
    relay
        .logged("login acknowledged; entered CONFIGURATION")
        .await;
    server
        .write_all(&compressed(configuration.clientbound_keep_alive, &[0; 8]))
        .await
        .unwrap();
    relay
        .logged(&format!(
            "proxied configuration keepalive profile={}",
            PROFILE.protocol_version
        ))
        .await;
    relay
        .logged(&format!("server data 127.0.0.1:{port} bytes=11 head=0a00"))
        .await;

    send(&mut ws, compressed(configuration.serverbound_finish, &[])).await;
    relay
        .logged("armed synthetic play tick for initial spawn")
        .await;
    let tick = play.serverbound_client_tick_end.unwrap();
    send(&mut ws, compressed(tick, &[])).await;
    relay.logged("observed play tick for stall proxy").await;
    relay
        .logged("proxied observed play tick while browser was stalled")
        .await;

    server
        .write_all(&custom_payload(
            play.clientbound_custom_payload,
            "mod:down",
            b"hello\x00",
        ))
        .await
        .unwrap();
    relay
        .logged("PLAY custom payload server channel=mod:down preview=hello?")
        .await;
    send(
        &mut ws,
        custom_payload(play.serverbound_custom_payload, "mod:up", b"hi"),
    )
    .await;
    relay
        .logged("PLAY custom payload client channel=mod:up preview=hi")
        .await;
    ws.send(Message::text(r#"{"type":"flow","paused":false}"#))
        .await
        .unwrap();
    relay.logged("browser flow paused=false").await;

    server
        .write_all(&compressed(play.clientbound_start_configuration, &[]))
        .await
        .unwrap();
    relay
        .logged("server started PLAY to CONFIGURATION transition")
        .await;
    send(
        &mut ws,
        compressed(play.serverbound_configuration_acknowledged, &[]),
    )
    .await;
    relay
        .logged("client acknowledged PLAY to CONFIGURATION transition")
        .await;
    send(&mut ws, compressed(configuration.serverbound_finish, &[])).await;
    relay
        .logged("re-entered PLAY after configuration cycle 2")
        .await;

    server
        .write_all(&[0xff, 0xff, 0xff, 0xff, 0x7f])
        .await
        .unwrap();
    relay
        .logged("disabled keepalive proxy for opaque server traffic")
        .await;
    // A clean close: dropping the socket with unread bytes would reset it.
    server.shutdown().await.unwrap();
    relay
        .logged(&format!("TCP closed 127.0.0.1:{port} hadError=false"))
        .await;
    relay.logged("phase=play configurationCycles=2").await;
    relay
        .logged("closing tunnel code=1000 reason=TCP connection closed")
        .await;
    assert_eq!(close_of(&mut ws).await.0, 1000);
}

#[tokio::test]
async fn a_tunnel_logs_why_it_is_opaque() {
    let relay = relay_process(&[("GAIUS_TRACE_TUNNEL", "1")]);
    let (listener, port) = tcp_fixture().await;

    let (mut ws, _server) = open(&relay, &listener).await;
    send(&mut ws, handshake(1, port)).await;
    relay
        .logged("disabled profile-aware rewrites for unsupported Minecraft protocol 1")
        .await;
    ws.close(Some(CloseFrame {
        code: 1000.into(),
        reason: "bye".into(),
    }))
    .await
    .unwrap();
    relay
        .logged("WebSocket closed code=1000 reason=bye connected=true")
        .await;

    // A handshake whose next state is neither status nor login.
    let (mut ws, _server) = open(&relay, &listener).await;
    let mut malformed = handshake(PROFILE.protocol_version, port);
    *malformed.last_mut().unwrap() = 9;
    send(&mut ws, malformed).await;
    relay
        .logged("disabled profile-aware rewrites for opaque or malformed Minecraft traffic")
        .await;

    let (mut ws, _server) = open(&relay, &listener).await;
    send(&mut ws, handshake(PROFILE.protocol_version, port)).await;
    send(&mut ws, vec![0x80; 5]).await;
    relay
        .logged("disabled keepalive proxy for opaque client traffic")
        .await;

    let (mut ws, mut server) = open(&relay, &listener).await;
    send(&mut ws, handshake(PROFILE.protocol_version, port)).await;
    let mut seen = vec![0u8; handshake(PROFILE.protocol_version, port).len()];
    server.read_exact(&mut seen).await.unwrap();
    let request = frame(PROFILE.login.clientbound_encryption_request, &[0, 0]);
    server.write_all(&request).await.unwrap();
    assert_eq!(next(&mut ws).await, Message::Binary(request.into()));
    send(&mut ws, frame(1, &[1, 2, 3])).await;
    relay
        .logged("disabled keepalive proxy after login encryption response")
        .await;
}

#[tokio::test]
async fn a_failed_server_write_is_logged() {
    let relay = relay_process(&[("GAIUS_TRACE_TUNNEL", "1")]);
    let (listener, _) = tcp_fixture().await;
    let (ws, server) = open(&relay, &listener).await;
    let (sink, mut stream) = futures_util::StreamExt::split(ws);
    let _sender = send_in_background(sink, 16, 1024 * 1024);
    tokio::time::sleep(Duration::from_millis(300)).await;
    socket2::SockRef::from(&server)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(server);
    relay.logged("client TCP write failed: write E").await;
    assert_eq!(close_of(&mut stream).await.0, 1011);
}

#[tokio::test]
async fn a_download_logs_its_attempts_and_cache_use() {
    let relay = relay_process(&[("GAIUS_TRACE_TUNNEL", "1")]);
    let fake = upstream(vec![
        reply("503 Service Unavailable\r\ncontent-length: 0", b""),
        reply("200 OK\r\ncontent-length: 10", b"cut"),
        ok(b"whole"),
    ])
    .await;
    let port = fake.port;
    let request = format!(
        "GET /proxy/resource-pack?token=secret&url=http%3A%2F%2F127.0.0.1%3A{port}%2Fp.zip HTTP/1.1\r\n\
         host: x\r\nconnection: close\r\norigin: {ORIGIN}\r\n\r\n"
    );
    let (first, second) = tokio::join!(
        http_at(relay.address, &request),
        http_at(relay.address, &request)
    );
    assert_eq!((first.0, first.2.as_str()), (200, "whole"));
    assert_eq!((second.0, second.2.as_str()), (200, "whole"));
    for line in [
        &format!("proxy resource-pack request target=http://127.0.0.1:{port}/p.zip"),
        "retrying resource-pack status=503 attempt=1",
        "retrying interrupted resource-pack body attempt=1 error=terminated",
        "resource-pack body ready bytes=5 attempt=2",
        "resource-pack cache store bytes=5 entries=1",
        "resource-pack cache wait for in-flight spool",
        "resource-pack cache hit bytes=5",
        "proxy resource-pack response status=200 length=5",
    ] {
        relay.logged(line).await;
    }
}

/// The timeline is metadata about each server frame, in the manifest only while enabled.
#[tokio::test]
async fn the_frame_timeline_records_server_frames() {
    let relay = relay_process(&[("GAIUS_RELAY_FRAME_TIMELINE", "1")]);
    let (listener, port) = tcp_fixture().await;
    let (mut ws, mut server) = open(&relay, &listener).await;
    server.write_all(b"opaque").await.unwrap();
    assert_eq!(
        next(&mut ws).await,
        Message::Binary(b"opaque".to_vec().into())
    );
    let hello = handshake(PROFILE.protocol_version, port);
    send(&mut ws, hello.clone()).await;
    let mut seen = vec![0u8; hello.len()];
    server.read_exact(&mut seen).await.unwrap();
    let mut pair = compressed(0x7e, b"a");
    pair.extend(compressed(0x7e, b"b"));
    server.write_all(&pair).await.unwrap();
    assert_eq!(next(&mut ws).await, Message::Binary(pair.clone().into()));

    let (status, _, body) = http_at(
        relay.address,
        "GET /relay-node/v1 HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200);
    let manifest: serde_json::Value = serde_json::from_str(&body).unwrap();
    let timeline = &manifest["runtime"]["serverFrameTimeline"];
    assert_eq!(timeline["enabled"], true);
    let kinds: Vec<_> = timeline["samples"]
        .as_array()
        .unwrap()
        .iter()
        .map(|sample| {
            (
                sample["sourceKind"].as_str().unwrap().to_string(),
                sample["bytes"].as_u64().unwrap(),
                sample["phase"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(
        kinds,
        [
            ("opaque-direct".to_string(), 6, "login".to_string()),
            (
                "parsed-batch".to_string(),
                pair.len() as u64,
                "login".to_string()
            ),
        ]
    );
}
