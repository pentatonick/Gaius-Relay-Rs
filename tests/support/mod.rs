//! Shared helpers for the integration tests: an in-process relay, a WebSocket
//! client and Minecraft frame builders.
#![allow(dead_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use relay_node_rs::node::{self, Context};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

pub const ORIGIN: &str = "http://127.0.0.1:8780";

/// Tests share the process-wide relay statistics, so they run one at a time.
pub static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub struct Relay {
    pub address: SocketAddr,
    pub context: Arc<Context>,
    pub terminate: watch::Sender<bool>,
    server: JoinHandle<()>,
}

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.terminate.send(true);
        self.server.abort();
    }
}

/// Starts a relay on an ephemeral port with `GAIUS_*` overrides.
pub async fn relay(vars: &[(&str, &str)]) -> Relay {
    let mut env: HashMap<String, String> = HashMap::from([
        ("GAIUS_ALLOWED_ORIGINS".into(), ORIGIN.into()),
        ("GAIUS_BRIDGE_TOKEN".into(), "secret".into()),
    ]);
    for (name, value) in vars {
        env.insert((*name).into(), (*value).into());
    }
    let mut config = node::config::load(&|name| env.get(name).cloned()).expect("config");
    config.listener.port = 0;
    let bound = node::bind(config).await.expect("bind");
    let server = tokio::spawn(node::serve(bound.listener, Arc::clone(&bound.context)));
    Relay {
        address: bound.local,
        context: bound.context,
        terminate: bound.terminate,
        server,
    }
}

pub type Client = WebSocketStream<TcpStream>;

/// A WebSocket client with the allowed Origin, or `None` if the upgrade fails.
pub async fn try_connect(address: SocketAddr) -> Option<Client> {
    let mut request = format!("ws://{address}/tunnel")
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("origin", ORIGIN.parse().unwrap());
    let stream = TcpStream::connect(address).await.ok()?;
    tokio_tungstenite::client_async(request, stream)
        .await
        .ok()
        .map(|(ws, _)| ws)
}

pub async fn connect_ws(relay: &Relay) -> Client {
    try_connect(relay.address).await.expect("websocket")
}

/// Opens a tunnel to `port` on 127.0.0.1 and waits for `connected`.
pub async fn tunnel(relay: &Relay, port: u16) -> Client {
    tunnel_at(relay.address, port).await
}

pub async fn tunnel_at(address: SocketAddr, port: u16) -> Client {
    let mut ws = try_connect(address).await.expect("websocket");
    ws.send(Message::text(format!(
        r#"{{"type":"connect","host":"127.0.0.1","port":{port},"token":"secret"}}"#
    )))
    .await
    .unwrap();
    loop {
        match next(&mut ws).await {
            Message::Text(text) if text.contains("\"connected\"") => return ws,
            Message::Text(_) => {}
            other => panic!("unexpected {other:?}"),
        }
    }
}

pub async fn next(ws: &mut Client) -> Message {
    tokio::time::timeout(Duration::from_secs(10), ws.next())
        .await
        .expect("message in time")
        .expect("open")
        .expect("ok")
}

/// Waits for the close frame and returns `(code, reason)`.
pub async fn close_of<S>(ws: &mut S) -> (u16, String)
where
    S: futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    loop {
        match tokio::time::timeout(Duration::from_secs(15), ws.next())
            .await
            .expect("close in time")
        {
            Some(Ok(Message::Close(Some(frame)))) => {
                return (frame.code.into(), frame.reason.to_string());
            }
            Some(Ok(Message::Close(None))) | None => return (1005, String::new()),
            Some(Ok(_)) => {}
            Some(Err(error)) => panic!("websocket error {error}"),
        }
    }
}

/// Sends `count` binary messages of `size` bytes from a background task, so a
/// relay that stops reading the WebSocket (backpressure) cannot block the test.
pub fn send_in_background(
    mut sink: futures_util::stream::SplitSink<Client, Message>,
    count: usize,
    size: usize,
) -> JoinHandle<futures_util::stream::SplitSink<Client, Message>> {
    tokio::spawn(async move {
        for _ in 0..count {
            if sink
                .send(Message::Binary(vec![0u8; size].into()))
                .await
                .is_err()
            {
                break;
            }
        }
        sink
    })
}

pub async fn tcp_fixture() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

pub fn varint(mut value: u32, out: &mut Vec<u8>) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// An uncompressed frame `[len][id][body]`.
pub fn frame(id: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    varint(body.len() as u32 + 1, &mut out);
    out.push(id);
    out.extend_from_slice(body);
    out
}

/// A compressed-format frame below the threshold `[len][0][id][body]`.
pub fn compressed(id: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    varint(body.len() as u32 + 2, &mut out);
    out.push(0);
    out.push(id);
    out.extend_from_slice(body);
    out
}

/// A handshake frame for `protocol`, next state 2 (login).
pub fn handshake(protocol: u32, port: u16) -> Vec<u8> {
    let mut body = Vec::new();
    varint(protocol, &mut body);
    body.push(9);
    body.extend_from_slice(b"127.0.0.1");
    body.extend_from_slice(&port.to_be_bytes());
    body.push(2);
    frame(0, &body)
}

/// Polls `condition` every 10 ms for up to 10 s.
pub async fn wait_for(label: &str, mut condition: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{label} timed out");
}

/// One HTTP/1.1 request over a raw socket; returns the status line, headers and body.
pub async fn http(relay: &Relay, request: &str) -> (u16, String, String) {
    http_at(relay.address, request).await
}

pub async fn http_at(address: SocketAddr, request: &str) -> (u16, String, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut response)).await;
    let text = String::from_utf8_lossy(&response).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    (status, head.to_lowercase(), body.to_string())
}

/// `GET /relay-node/v1` as JSON.
pub async fn manifest(relay: &Relay) -> serde_json::Value {
    let (status, _, body) = http(
        relay,
        "GET /relay-node/v1 HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200);
    serde_json::from_str(&body).expect("manifest json")
}

/// The `runtime` object of the manifest.
pub async fn runtime(relay: &Relay) -> serde_json::Value {
    manifest(relay).await["runtime"].clone()
}

/// The relay binary as a child process; dropped through its graceful shutdown.
pub struct Process {
    child: Child,
    pub address: SocketAddr,
    stdout: Arc<Mutex<Vec<String>>>,
}

impl Drop for Process {
    fn drop(&mut self) {
        use std::io::Write;
        let _ = writeln!(self.child.stdin.as_mut().unwrap(), "graceful-shutdown");
        let _ = self.child.wait();
    }
}

impl Process {
    /// Waits for a stdout line that contains `needle`.
    pub async fn logged(&self, needle: &str) {
        wait_for(needle, || {
            let lines = self.stdout.lock().unwrap();
            lines.iter().any(|line| line.contains(needle))
        })
        .await;
    }
}

/// Starts the binary with only `env`, the token `secret` and a free port. Coverage builds write their profile where
/// `LLVM_PROFILE_FILE` says, so that variable is passed on.
pub fn relay_process(env: &[(&str, &str)]) -> Process {
    use std::io::BufRead;
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut command = Command::new(env!("CARGO_BIN_EXE_relay-node-rs"));
    command.arg("node").env_clear();
    if let Some(path) = std::env::var_os("LLVM_PROFILE_FILE") {
        command.env("LLVM_PROFILE_FILE", path);
    }
    let mut child = command
        .env("GAIUS_BRIDGE_PORT", port.to_string())
        .env("GAIUS_BRIDGE_TOKEN", "secret")
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
    // The first line is written once the listener is bound.
    let first = lines.next().unwrap().unwrap();
    assert!(first.contains("listening on"), "{first}");
    let stdout = Arc::new(Mutex::new(vec![first]));
    let log = Arc::clone(&stdout);
    std::thread::spawn(move || {
        for line in lines.map_while(Result::ok) {
            log.lock().unwrap().push(line);
        }
    });
    Process {
        child,
        address: SocketAddr::from(([127, 0, 0, 1], port)),
        stdout,
    }
}

/// One upstream answer: wait, write `bytes`, keep the connection open for `hold`, close.
#[derive(Clone, Default)]
pub struct Reply {
    pub delay: Duration,
    pub bytes: Vec<u8>,
    pub hold: Duration,
}

pub fn reply(head: &str, body: &[u8]) -> Reply {
    let mut bytes = format!("HTTP/1.1 {head}\r\nconnection: close\r\n\r\n").into_bytes();
    bytes.extend_from_slice(body);
    Reply {
        bytes,
        ..Reply::default()
    }
}

pub fn ok(body: &[u8]) -> Reply {
    reply(&format!("200 OK\r\ncontent-length: {}", body.len()), body)
}

pub struct Upstream {
    pub port: u16,
    hits: Arc<AtomicUsize>,
    pub requests: Arc<Mutex<Vec<String>>>,
}

impl Upstream {
    pub fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

/// Answers the nth connection with the nth reply; the last one repeats.
pub async fn upstream(replies: Vec<Reply>) -> Upstream {
    let (listener, port) = tcp_fixture().await;
    let hits = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let (counter, log) = (Arc::clone(&hits), Arc::clone(&requests));
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let index = counter.fetch_add(1, Ordering::SeqCst);
            let reply = replies[index.min(replies.len() - 1)].clone();
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let mut request = vec![0u8; 8192];
                let read = socket.read(&mut request).await.unwrap_or(0);
                log.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&request[..read]).to_lowercase());
                tokio::time::sleep(reply.delay).await;
                let _ = socket.write_all(&reply.bytes).await;
                tokio::time::sleep(reply.hold).await;
            });
        }
    });
    Upstream {
        port,
        hits,
        requests,
    }
}
