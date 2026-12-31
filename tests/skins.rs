//! Skin sharing between tunnels: route rosters on remote tunnels, and the peer's skin on LAN tunnels.

mod support;

use base64::Engine;
use futures_util::SinkExt;
use relay_node_rs::minecraft::versions;
use relay_node_rs::skins::offline_player_uuid;
use serde_json::{Value, json};
use support::*;
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;

fn base64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// An uploaded-skin descriptor the relay accepts: a 64x64 PNG header inside a textures property.
fn descriptor(username: &str, slim: bool) -> Value {
    let mut png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    png.extend_from_slice(&13u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&64u32.to_be_bytes());
    png.extend_from_slice(&64u32.to_be_bytes());
    let mut skin = json!({"url": format!("data:image/png;base64,{}", base64(&png))});
    if slim {
        skin["metadata"] = json!({"model": "slim"});
    }
    let textures = json!({"textures": {"SKIN": skin}}).to_string();
    json!({
        "uuid": offline_player_uuid(username),
        "username": username,
        "value": base64(textures.as_bytes()),
    })
}

/// A login hello for `username` with its offline UUID, after the handshake.
fn login(username: &str, port: u16) -> Vec<u8> {
    let profile = versions::ALL[0];
    let uuid = offline_player_uuid(username);
    let mut body = vec![username.len() as u8];
    body.extend_from_slice(username.as_bytes());
    body.extend((0..16).map(|i| u8::from_str_radix(&uuid[2 * i..2 * i + 2], 16).unwrap()));
    let mut bytes = handshake(profile.protocol_version, port);
    bytes.extend(frame(profile.skin_login_hello.unwrap(), &body));
    bytes
}

async fn texts_until(ws: &mut Client, kind: &str) -> Value {
    loop {
        if let Message::Text(text) = next(ws).await {
            let value: Value = serde_json::from_str(&text).unwrap();
            if value["type"] == kind {
                return value;
            }
        }
    }
}

/// Opens a tunnel that offers `skin` and sends `first` as its first bytes.
async fn join(
    relay: &Relay,
    listener: &TcpListener,
    skin: Option<Value>,
    first: Vec<u8>,
) -> (Client, TcpStream) {
    let mut ws = connect_ws(relay).await;
    let mut connect = json!({
        "type": "connect",
        "host": "127.0.0.1",
        "port": listener.local_addr().unwrap().port(),
        "token": "secret",
    });
    if let Some(skin) = skin {
        connect["relaySkinDescriptor"] = skin;
    }
    ws.send(Message::text(connect.to_string())).await.unwrap();
    texts_until(&mut ws, "connected").await;
    let (server, _) = listener.accept().await.unwrap();
    ws.send(Message::Binary(first.into())).await.unwrap();
    (ws, server)
}

#[tokio::test]
async fn players_on_a_route_see_each_others_skins() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[("GAIUS_RELAY_SKIN_SHARING", "1")]).await;
    let (listener, port) = tcp_fixture().await;
    let (alex, steve) = (descriptor("Alex", true), descriptor("Steve", false));

    let (mut first, _a) = join(&relay, &listener, Some(alex.clone()), login("Alex", port)).await;
    let roster = texts_until(&mut first, "skin-roster").await;
    assert_eq!(roster["skinDescriptors"], json!([]));

    let (mut second, _b) = join(&relay, &listener, Some(steve.clone()), login("Steve", port)).await;
    let roster = texts_until(&mut second, "skin-roster").await;
    assert_eq!(roster["skinDescriptors"][0]["username"], "Alex");
    assert_eq!(roster["skinDescriptors"][0]["value"], alex["value"]);
    let announced = texts_until(&mut first, "skin").await;
    assert_eq!(announced["skinDescriptor"]["username"], "Steve");

    // An offer that is not the player who logs in is withheld: the others are told to clear that player's skin.
    let (_third, _c) = join(&relay, &listener, Some(steve), login("Mallory", port)).await;
    let cleared = texts_until(&mut first, "skin-clear").await;
    assert_eq!(cleared["username"], "Mallory");
    assert_eq!(cleared["uuid"], offline_player_uuid("Mallory"));

    let sharing = runtime(&relay).await["relaySkinSharing"].clone();
    assert_eq!(sharing["loginIdentities"], 3);
    assert_eq!(sharing["published"], 2);
    assert_eq!(sharing["cleared"], 1);
    assert_eq!(sharing["rejected"], json!({"identity-mismatch": 1}));
    assert_eq!(
        (&sharing["rosterRoutes"], &sharing["rosterMembers"]),
        (&json!(1), &json!(3))
    );

    drop((first, second, _third));
    wait_for("roster emptied", || {
        relay.context.tunnels.rosters.sizes() == (0, 0)
    })
    .await;
}

#[tokio::test]
async fn tunnels_without_a_usable_login_join_no_roster() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[("GAIUS_RELAY_SKIN_SHARING", "1")]).await;
    let (listener, port) = tcp_fixture().await;
    let mut status = handshake(versions::ALL[0].protocol_version, port);
    *status.last_mut().unwrap() = 1;
    // A hello whose declared length is longer than the bytes the relay is willing to keep.
    let mut endless = handshake(versions::ALL[0].protocol_version, port);
    endless.extend([0xff, 0x7f]);
    endless.extend(vec![0u8; 4096]);
    let mut open = Vec::new();
    for (skin, first) in [
        (None, status),
        (Some(json!({"uuid": 1})), vec![0x80; 5]),
        (None, handshake(versions::ALL[1].protocol_version, port)),
        (None, endless),
    ] {
        let mut tunnel = join(&relay, &listener, skin, first).await;
        // The 774 login needs its hello before it can be judged.
        let _ = tunnel.0.send(Message::Binary(vec![1, 0].into())).await;
        open.push(tunnel);
    }
    let telemetry = &relay.context.tunnels.rosters.telemetry;
    wait_for("every login judged", || {
        let rejected: u64 = telemetry
            .rejected()
            .values()
            .map(|count| count.as_u64().unwrap())
            .sum();
        telemetry.status_tunnels.get() == 1 && rejected == 4
    })
    .await;
    assert_eq!(
        Value::Object(telemetry.rejected()),
        json!({
            "invalid-descriptor": 1,
            "opaque-login": 1,
            "unsupported-protocol": 1,
            "oversized-login": 1,
        })
    );
    assert_eq!(relay.context.tunnels.rosters.sizes(), (0, 0));
}

#[tokio::test]
async fn lan_peers_exchange_their_skins() {
    let _serial = SERIAL.lock().await;
    let relay = relay(&[]).await;
    let session = "00112233445566778899aabbccddeeff";
    // Either endpoint may arrive first.
    for order in [["server", "client"], ["client", "server"]] {
        let mut sockets = Vec::new();
        for role in order {
            let mut ws = connect_ws(&relay).await;
            ws.send(Message::text(
                json!({
                    "type": "connect",
                    "host": format!("{role}-{session}.gaius-local"),
                    "port": 25565,
                    "token": "secret",
                    "skinDescriptor": descriptor(role, false),
                })
                .to_string(),
            ))
            .await
            .unwrap();
            wait_for("endpoint registered", || {
                relay.context.tunnels.lan.len() == 1
            })
            .await;
            sockets.push(ws);
        }
        for (index, ws) in sockets.iter_mut().enumerate() {
            let skin = texts_until(ws, "skin").await;
            assert_eq!(skin["skinDescriptor"]["username"], order[1 - index]);
        }
        drop(sockets);
        wait_for("session removed", || relay.context.tunnels.lan.is_empty()).await;
    }
}
