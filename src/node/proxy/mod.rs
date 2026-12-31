//! The four HTTP proxies (`main.js:3589-3794`).

mod body;
pub mod resource_pack;
pub mod upstream;

use bytes::{Bytes, BytesMut};
use futures_util::StreamExt;
use http_body_util::BodyExt;
use hyper::Request;
use hyper::body::Incoming;
use url::Url;

pub use resource_pack::ResourcePacks;
pub use upstream::{Kind, Outgoing, ProxyError, Upstream};

use super::Context;
use super::http::{self, Body, cors, header, query_param, text, text_owned};
use crate::policy::{is_origin_allowed, token_matches};
use crate::trace_event;

/// Proxy state shared by every request.
#[derive(Debug, Clone)]
pub struct Proxy {
    pub upstream: Upstream,
    pub resource_packs: ResourcePacks,
}

async fn read_body(request: Request<Incoming>, maximum: u64) -> Result<Bytes, ProxyError> {
    let mut body = request.into_body();
    let mut out = BytesMut::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| ProxyError::ClientDisconnected)?;
        if let Ok(data) = frame.into_data() {
            if (out.len() + data.len()) as u64 > maximum {
                return Err(ProxyError::RequestTooLarge);
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out.freeze())
}

/// Handles a proxy path; `Err` becomes a 502 at the router.
pub async fn handle(
    request: Request<Incoming>,
    context: &Context,
) -> Result<hyper::Response<Body>, String> {
    let Some(kind) = Kind::from_path(request.uri().path()) else {
        return Ok(text(404, &[], "Not found"));
    };
    let policy = &context.config.policy;
    let origin = header(request.headers(), "origin");
    if !is_origin_allowed(origin.as_deref(), &policy.allowed_origins) {
        return Ok(text(403, &[], "Origin is not allowed"));
    }
    let cors_headers = cors(origin.as_deref());
    let method = request.method().as_str().to_string();
    if method == "OPTIONS" {
        return Ok(http::response(204, &cors_headers, http::empty()));
    }
    let query = request.uri().query().map(str::to_string);
    if !token_matches(
        query_param(query.as_deref(), "token").as_deref(),
        policy.access_token.as_deref(),
    ) {
        return Ok(text(403, &cors_headers, "Invalid bridge token"));
    }
    let Some(target_text) = query_param(query.as_deref(), "url") else {
        return Ok(text(400, &cors_headers, "Missing target URL"));
    };
    let target = match Url::parse(&target_text) {
        Err(_) => return Ok(text(400, &cors_headers, "Invalid URL")),
        Ok(target) => target,
    };
    if let Err(error) = upstream::validate_target(&target, kind, policy) {
        return Ok(text_owned(400, &cors_headers, error.to_string()));
    }
    trace_event!(
        "proxy {} request target={}{}",
        kind.name(),
        target.origin().ascii_serialization(),
        target.path()
    );
    if let Some(allow) = kind.disallowed(&method) {
        let mut headers = cors_headers.clone();
        headers.push(("allow", allow.into()));
        return Ok(http::response(405, &headers, http::empty()));
    }
    let headers = upstream::upstream_headers(request.headers(), kind);
    let mut body = None;
    if method == "POST" || method == "PUT" {
        let maximum = kind.maximum_request_bytes();
        let declared =
            header(request.headers(), "content-length").map(|value| super::js_number(&value));
        if declared.is_some_and(|length| length.is_finite() && length > maximum as f64) {
            return Ok(text(
                413,
                &cors_headers,
                "Proxy request exceeded size limit",
            ));
        }
        match read_body(request, maximum).await {
            Ok(bytes) => body = Some(bytes),
            Err(ProxyError::RequestTooLarge) => {
                return Ok(text(
                    413,
                    &cors_headers,
                    "Proxy request exceeded size limit",
                ));
            }
            Err(error) => return Err(error.to_string()),
        }
    }
    let outgoing = Outgoing {
        method: method.parse().map_err(|_| "Invalid method".to_string())?,
        headers,
        body,
    };
    let maximum = kind.maximum_response_bytes();
    let failure = |error: ProxyError| match error {
        ProxyError::ResponseTooLarge => Ok(text_owned(413, &cors_headers, error.to_string())),
        ProxyError::Timeout(_) if kind == Kind::ResourcePack => {
            Ok(text(504, &cors_headers, "Resource-pack upstream timed out"))
        }
        ProxyError::PrivateTarget => Ok(text_owned(403, &cors_headers, error.to_string())),
        ProxyError::InvalidTarget(message) => Ok(text(400, &cors_headers, message)),
        other => Err(other.to_string()),
    };

    let mut response_headers = cors_headers.clone();
    response_headers.push(("cache-control", "no-store".into()));
    if kind == Kind::ResourcePack {
        let stream = query_param(query.as_deref(), "stream").as_deref() == Some("1");
        let download = match context
            .proxy
            .resource_packs
            .acquire(&context.proxy.upstream, target, outgoing, stream)
            .await
        {
            Ok(download) => download,
            Err(error) => return failure(error),
        };
        let meta = &download.meta;
        trace_event!(
            "proxy resource-pack response status={} length={}",
            meta.status,
            download
                .content_length
                .map_or("unknown".to_string(), |length| length.to_string())
        );
        response_headers.push((
            "content-type",
            meta.content_type
                .clone()
                .unwrap_or_else(|| "application/octet-stream".into()),
        ));
        if let Some(length) = download.content_length {
            response_headers.push(("content-length", length.to_string()));
        }
        if let Some(value) = &meta.content_disposition {
            response_headers.push(("content-disposition", value.clone()));
        }
        if let Some(value) = &meta.retry_after {
            response_headers.push(("retry-after", value.clone()));
        }
        if let Some(value) = &meta.content_encoding {
            response_headers.push(("content-encoding", value.clone()));
        }
        return Ok(http::response(
            meta.status,
            &response_headers,
            download.body,
        ));
    }

    let answer = match context.proxy.upstream.fetch(target, outgoing, kind).await {
        Ok(answer) => answer,
        Err(error) => return failure(error),
    };
    let declared = answer
        .headers()
        .get("content-length")
        .and_then(|value| value.to_str().ok())
        .map(super::js_number);
    let declared = declared.filter(|length| length.is_finite());
    trace_event!(
        "proxy {} response status={} length={}",
        kind.name(),
        answer.status().as_u16(),
        declared.map_or("unknown".to_string(), |length| length.to_string())
    );
    if declared.is_some_and(|length| length > maximum as f64) {
        return Ok(text(
            413,
            &cors_headers,
            "Upstream response exceeded size limit",
        ));
    }
    let header_value = |name: &str| {
        answer
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
    };
    response_headers.push((
        "content-type",
        header_value("content-type").unwrap_or_else(|| "application/octet-stream".into()),
    ));
    if let Some(value) = header_value("content-disposition") {
        response_headers.push(("content-disposition", value));
    }
    if let Some(value) = header_value("retry-after") {
        response_headers.push(("retry-after", value));
    }
    // Upstream is asked for identity and is not decoded.
    if let Some(value) = header_value("content-encoding") {
        response_headers.push(("content-encoding", value));
    }
    let status = answer.status().as_u16();
    let (sender, response_body) = body::channel();
    let name = kind.name();
    tokio::spawn(async move {
        let mut stream = answer.bytes_stream();
        let mut received = 0u64;
        while let Some(chunk) = stream.next().await {
            let Ok(chunk) = chunk else {
                return sender.fail(resource_pack::body_error("terminated")).await;
            };
            received += chunk.len() as u64;
            if received > maximum {
                return sender
                    .fail(resource_pack::body_error(
                        "Proxy response exceeded size limit",
                    ))
                    .await;
            }
            if sender.send(chunk).await.is_err() {
                return;
            }
        }
        sender.finish().await;
        trace_event!("proxy {name} complete bytes={received}");
    });
    Ok(http::response(status, &response_headers, response_body))
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Instant;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;
    use crate::target::Resolver;
    use crate::tunnel;

    /// A relay whose upstream `host` is a local server that answers each connection with the next of `answers`.
    /// Returns the relay's address, the upstream's port and the requests the upstream saw.
    async fn relay(
        host: &str,
        answers: Vec<Vec<u8>>,
    ) -> (
        SocketAddr,
        u16,
        tokio::sync::mpsc::UnboundedReceiver<String>,
    ) {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let (seen, requests) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            for answer in answers {
                let (mut socket, _) = upstream.accept().await.unwrap();
                let mut request = vec![0u8; 8192];
                let mut length = 0;
                // Every request body in these tests ends with `}`.
                loop {
                    length += socket.read(&mut request[length..]).await.unwrap();
                    let text = String::from_utf8_lossy(&request[..length]).into_owned();
                    let bodyless = text.starts_with("GET") || text.starts_with("DELETE");
                    if text.ends_with('}') || (bodyless && text.ends_with("\r\n\r\n")) {
                        let _ = seen.send(text);
                        break;
                    }
                }
                // The relay may hang up on an answer it refuses.
                let _ = socket.write_all(&answer).await;
            }
        });

        let config = crate::node::config::load(&|name| {
            (name == "GAIUS_BRIDGE_TOKEN").then(|| "secret".to_string())
        })
        .unwrap();
        let policy = Arc::new(config.policy.clone());
        let (_terminate, shutdown) = tokio::sync::watch::channel(false);
        let context = Arc::new(Context {
            tunnels: Arc::new(tunnel::Shared::new(
                config.tunnel.clone(),
                Arc::clone(&policy),
                config.target.clone(),
                Resolver::new(0, 0),
                shutdown,
            )),
            proxy: Proxy {
                upstream: upstream::tests::resolving(policy, host, upstream_address),
                resource_packs: ResourcePacks::new(config.resource_pack.clone()),
            },
            config,
            started: Instant::now(),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(crate::node::serve(listener, context));
        (address, upstream_address.port(), requests)
    }

    fn answer(head: &str, body: &[u8]) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 {head}\r\nconnection: close\r\n\r\n").into_bytes();
        out.extend_from_slice(body);
        out
    }

    /// Sends `method /proxy/<kind>` for `url`; returns the status, the lower-case head and the body.
    async fn ask(
        relay: SocketAddr,
        method: &str,
        kind: &str,
        url: &str,
        extra: &str,
    ) -> (u16, String, Vec<u8>) {
        let url = url.replace(':', "%3A").replace('/', "%2F");
        let mut stream = TcpStream::connect(relay).await.unwrap();
        stream
            .write_all(
                format!(
                    "{method} /proxy/{kind}?token=secret&url={url} HTTP/1.1\r\nhost: x\r\n\
                     connection: close\r\norigin: http://127.0.0.1:8780\r\n{extra}"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        let _ = stream.read_to_end(&mut response).await;
        let split = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("a response head");
        let head = String::from_utf8_lossy(&response[..split]).to_lowercase();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        (status, head, response[split + 4..].to_vec())
    }

    #[tokio::test]
    async fn a_texture_is_streamed_with_its_headers() {
        let image = vec![7u8; 100_000];
        let (relay, port, mut requests) = relay(
            "textures.minecraft.net",
            vec![
                answer(
                    "200 OK\r\ncontent-type: image/png\r\ncontent-disposition: inline\r\n\
                     content-encoding: gzip\r\nretry-after: 3\r\ncontent-length: 100000",
                    &image,
                ),
                answer("404 Not Found", b"no length"),
            ],
        )
        .await;
        let url = format!("http://textures.minecraft.net:{port}/texture/ab");
        let extra = "authorization: Bearer private\r\n\r\n";
        let (status, head, body) = ask(relay, "GET", "texture", &url, extra).await;
        assert_eq!(status, 200);
        assert!(body.windows(1000).any(|window| window == &image[..1000]));
        for header in [
            "content-type: image/png",
            "content-disposition: inline",
            "content-encoding: gzip",
            "retry-after: 3",
            "cache-control: no-store",
        ] {
            assert!(head.contains(header), "{header} missing in {head}");
        }
        let sent = requests.recv().await.unwrap();
        assert!(sent.starts_with("GET /texture/ab "), "{sent}");
        assert!(!sent.contains("private"), "credentials are not forwarded");

        let (status, head, body) = ask(relay, "GET", "texture", &url, "\r\n").await;
        assert_eq!(status, 404);
        assert!(head.contains("content-type: application/octet-stream"));
        assert!(String::from_utf8_lossy(&body).contains("no length"));
    }

    #[tokio::test]
    async fn an_auth_body_is_forwarded_and_dropped_by_a_redirect() {
        let (relay, port, mut requests) = relay(
            "api.minecraftservices.com",
            vec![
                answer("302 Found\r\nlocation: /next\r\ncontent-length: 0", b""),
                answer("200 OK\r\ncontent-length: 2", b"{}"),
            ],
        )
        .await;
        let (status, _, body) = ask(
            relay,
            "POST",
            "auth",
            &format!("http://api.minecraftservices.com:{port}/login"),
            "authorization: Bearer t\r\ncontent-type: application/json\r\ncontent-length: 7\r\n\r\n{\"a\":1}",
        )
        .await;
        assert_eq!(status, 200);
        assert!(String::from_utf8_lossy(&body).contains("{}"));
        let first = requests.recv().await.unwrap();
        assert!(first.starts_with("POST /login "), "{first}");
        assert!(first.ends_with("{\"a\":1}"), "{first}");
        assert!(first.contains("authorization: Bearer t"), "{first}");
        let second = requests.recv().await.unwrap();
        assert!(second.starts_with("GET /next "), "{second}");
        assert!(!second.contains("content-type"), "{second}");
    }

    /// A realms `DELETE` is allowed, and a method that is not idempotent is not retried on a busy answer.
    #[tokio::test]
    async fn realms_methods_reach_the_upstream_once() {
        let (relay, port, mut requests) = relay(
            "pc.realms.minecraft.net",
            vec![
                answer("204 No Content", b""),
                answer("503 Service Unavailable\r\ncontent-length: 4", b"busy"),
            ],
        )
        .await;
        let url = format!("http://pc.realms.minecraft.net:{port}/worlds");
        let extra = "x-gaius-realms-cookie: sid=1\r\n\r\n";
        assert_eq!(ask(relay, "DELETE", "realms", &url, extra).await.0, 204);
        let sent = requests.recv().await.unwrap();
        assert!(sent.contains("cookie: sid=1"), "{sent}");
        let extra = "content-length: 2\r\n\r\n{}";
        assert_eq!(ask(relay, "PUT", "realms", &url, extra).await.0, 503);
        assert!(requests.recv().await.unwrap().starts_with("PUT /worlds "));
        assert!(requests.try_recv().is_err());
    }

    /// Bodies over the limit are refused when declared, and cut off when the size only shows on the way.
    #[tokio::test]
    async fn auth_size_limits_hold_without_declared_lengths() {
        let limit = Kind::Auth.maximum_response_bytes() as usize;
        let (relay, port, _requests) = relay(
            "api.mojang.com",
            vec![
                answer(&format!("200 OK\r\ncontent-length: {}", limit + 1), b""),
                answer("200 OK", &vec![b'x'; limit + 1]),
                answer("200 OK\r\ncontent-length: 10", b"cut"),
            ],
        )
        .await;
        let url = format!("http://api.mojang.com:{port}/");
        let (status, _, body) = ask(relay, "GET", "auth", &url, "\r\n").await;
        assert_eq!(
            (status, &body[..]),
            (413, &b"Upstream response exceeded size limit"[..])
        );
        // A chunked response is complete only with its terminating chunk.
        for _ in 0..2 {
            let (status, _, body) = ask(relay, "GET", "auth", &url, "\r\n").await;
            assert_eq!(status, 200);
            assert!(!body.ends_with(b"0\r\n\r\n"), "the response is cut short");
        }

        let limit = Kind::Auth.maximum_request_bytes() as usize;
        let chunk = format!(
            "transfer-encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            limit + 1,
            "x".repeat(limit + 1)
        );
        let (status, _, body) = ask(relay, "POST", "auth", &url, &chunk).await;
        assert_eq!(
            (status, &body[..]),
            (413, &b"Proxy request exceeded size limit"[..])
        );
    }
}
