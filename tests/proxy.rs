//! The resource-pack proxy against a scripted upstream: buffered downloads with retries, the cache and its in-flight
//! dedupe, redirects, timeouts, size limits and streaming.

mod support;

use std::time::{Duration, Instant};

use relay_node_rs::node::proxy::resource_pack;
use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Runs one test at a time and tears its runtime down before the next starts, so no test sees another's temp files.
fn serial(test: impl Future<Output = ()>) {
    let _serial = SERIAL.blocking_lock();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(test);
    drop(runtime);
    resource_pack::cleanup_temporary_files();
}

fn request(port: u16, path: &str, stream: bool) -> String {
    let stream = if stream { "&stream=1" } else { "" };
    format!(
        "GET /proxy/resource-pack?token=secret{stream}&url=http%3A%2F%2F127.0.0.1%3A{port}%2F{path} HTTP/1.1\r\n\
         host: x\r\nconnection: close\r\norigin: {ORIGIN}\r\nx-minecraft-version: 1.21.1\r\n\r\n"
    )
}

/// Timeouts at their configured minimums.
const FAST: &[(&str, &str)] = &[
    ("GAIUS_RESOURCE_PACK_HEADERS_TIMEOUT_MS", "1000"),
    ("GAIUS_RESOURCE_PACK_BODY_IDLE_TIMEOUT_MS", "1000"),
];

const FAILED: (u16, &str) = (502, "Upstream request failed");
const TIMED_OUT: (u16, &str) = (504, "Resource-pack upstream timed out");

#[test]
fn a_buffered_pack_is_cached_with_its_headers() {
    serial(async {
        let relay = relay(&[]).await;
        let body: Vec<u8> = (0..200_000u32).map(|i| b'a' + (i % 26) as u8).collect();
        let fake = upstream(vec![reply(
            &format!(
                "200 OK\r\ncontent-type: application/zip\r\ncontent-disposition: attachment\r\n\
             content-encoding: br\r\nretry-after: 7\r\ncontent-length: {}",
                body.len()
            ),
            &body,
        )])
        .await;
        for _ in 0..2 {
            let (status, head, received) = http(&relay, &request(fake.port, "p.zip", false)).await;
            assert_eq!(status, 200);
            assert!(received.as_bytes() == body, "body arrives unchanged");
            for header in [
                "content-type: application/zip",
                "content-disposition: attachment",
                "content-encoding: br",
                "retry-after: 7",
                "content-length: 200000",
                "cache-control: no-store",
            ] {
                assert!(head.contains(header), "{header} missing in {head}");
            }
        }
        assert_eq!(fake.hits(), 1, "the second answer comes from the cache");
        assert_eq!(relay.context.proxy.resource_packs.sizes(), (1, 200_000));
        let sent = fake.requests.lock().unwrap()[0].clone();
        assert!(sent.contains("x-minecraft-version: 1.21.1"), "{sent}");
        assert!(
            !sent.contains("origin:"),
            "only allowlisted headers go upstream"
        );
    });
}

#[test]
fn concurrent_requests_share_one_download() {
    serial(async {
        let relay = relay(&[]).await;
        let fake = upstream(vec![Reply {
            delay: Duration::from_millis(300),
            ..ok(b"shared")
        }])
        .await;
        let ask = request(fake.port, "p.zip", false);
        let answers = tokio::join!(http(&relay, &ask), http(&relay, &ask), http(&relay, &ask));
        for (status, _, body) in [answers.0, answers.1, answers.2] {
            assert_eq!((status, body.as_str()), (200, "shared"));
        }
        assert_eq!(fake.hits(), 1);
    });
}

#[test]
fn with_the_cache_off_every_request_downloads_and_no_file_remains() {
    serial(async {
        let relay = relay(&[("GAIUS_RESOURCE_PACK_CACHE_MS", "0")]).await;
        let fake = upstream(vec![ok(b"pack")]).await;
        for stream in [false, false, true] {
            let (status, _, body) = http(&relay, &request(fake.port, "p.zip", stream)).await;
            assert_eq!((status, body.as_str()), (200, "pack"));
        }
        assert_eq!(fake.hits(), 3);
        wait_for("temp files deleted", || resource_pack::tracked() == 0).await;
    });
}

#[test]
fn an_empty_or_failed_answer_is_passed_on_but_not_cached() {
    serial(async {
        let relay = relay(&[]).await;
        let fake = upstream(vec![
            ok(b""),
            reply("404 Not Found\r\ncontent-length: 4", b"gone"),
        ])
        .await;
        let (status, head, body) = http(&relay, &request(fake.port, "p.zip", false)).await;
        assert_eq!((status, body.as_str()), (200, ""));
        assert!(head.contains("content-type: application/octet-stream"));
        let (status, _, body) = http(&relay, &request(fake.port, "p.zip", false)).await;
        assert_eq!((status, body.as_str()), (404, "gone"));
        assert_eq!(fake.hits(), 2);
        assert_eq!(relay.context.proxy.resource_packs.sizes(), (0, 0));
    });
}

#[test]
fn busy_answers_and_interrupted_bodies_are_retried() {
    serial(async {
        let relay = relay(&[]).await;
        let busy = reply("503 Service Unavailable\r\ncontent-length: 0", b"");
        let cut = reply("200 OK\r\ncontent-length: 10", b"cut");
        let fake = upstream(vec![busy.clone(), cut.clone(), ok(b"whole")]).await;
        let (status, _, body) = http(&relay, &request(fake.port, "p.zip", false)).await;
        assert_eq!((status, body.as_str()), (200, "whole"));
        assert_eq!(fake.hits(), 3);

        // Attempts are bounded: a status that stays busy is passed on, a body that stays cut fails.
        let fake = upstream(vec![busy]).await;
        assert_eq!(
            http(&relay, &request(fake.port, "p.zip", false)).await.0,
            503
        );
        assert_eq!(fake.hits(), 3);
        let fake = upstream(vec![cut]).await;
        let (status, _, body) = http(&relay, &request(fake.port, "p.zip", false)).await;
        assert_eq!((status, body.as_str()), FAILED);
        assert_eq!(fake.hits(), 3);
    });
}

#[test]
fn redirects_are_followed_up_to_the_limit() {
    serial(async {
        let relay = relay(&[]).await;
        let hop = |status: &str, location: &str| {
            reply(&format!("{status}\r\n{location}content-length: 0"), b"")
        };
        let fake = upstream(vec![
            hop("302 Found", "location: /second.zip\r\n"),
            hop("303 See Other", "location: third.zip\r\n"),
            ok(b"moved"),
        ])
        .await;
        let (status, _, body) = http(&relay, &request(fake.port, "first.zip", false)).await;
        assert_eq!((status, body.as_str()), (200, "moved"));
        let paths: Vec<String> = fake
            .requests
            .lock()
            .unwrap()
            .iter()
            .map(|sent| sent.split(' ').nth(1).unwrap().to_string())
            .collect();
        assert_eq!(paths, ["/first.zip", "/second.zip", "/third.zip"]);

        // Without a location the redirect itself is the answer.
        let fake = upstream(vec![hop("302 Found", "")]).await;
        assert_eq!(
            http(&relay, &request(fake.port, "p.zip", false)).await.0,
            302
        );

        // The initial request plus five hops, for each of the three download attempts.
        let fake = upstream(vec![hop("302 Found", "location: /again\r\n")]).await;
        let (status, _, body) = http(&relay, &request(fake.port, "p.zip", false)).await;
        assert_eq!((status, body.as_str()), FAILED);
        assert_eq!(fake.hits(), 18);
    });
}

/// A declared size over the limit is refused before any of the body is read.
#[test]
fn an_oversize_pack_is_a_413() {
    serial(async {
        let relay = relay(&[]).await;
        let head = format!(
            "200 OK\r\ncontent-length: {}",
            resource_pack::MAXIMUM_BYTES + 1
        );
        let fake = upstream(vec![reply(&head, b"")]).await;
        for stream in [false, true] {
            let (status, _, body) = http(&relay, &request(fake.port, "p.zip", stream)).await;
            assert_eq!(
                (status, body.as_str()),
                (413, "Proxy response exceeded size limit")
            );
        }
        assert_eq!(fake.hits(), 2, "not retried");
    });
}

#[test]
fn slow_headers_and_idle_bodies_time_out() {
    serial(async {
        let relay = relay(FAST).await;
        let silent = Reply {
            delay: Duration::from_secs(20),
            ..ok(b"late")
        };
        let stuck = Reply {
            hold: Duration::from_secs(20),
            ..reply("200 OK\r\ncontent-length: 10", b"half")
        };
        let fake = upstream(vec![silent]).await;
        for stream in [false, true] {
            let (status, _, body) = http(&relay, &request(fake.port, "p.zip", stream)).await;
            assert_eq!((status, body.as_str()), TIMED_OUT, "stream={stream}");
        }
        assert_eq!(fake.hits(), 2, "not retried");
        let fake = upstream(vec![stuck]).await;
        let (status, _, body) = http(&relay, &request(fake.port, "p.zip", false)).await;
        assert_eq!((status, body.as_str()), TIMED_OUT);
        // Streaming has already sent its headers, so the response is cut short instead.
        let (status, head, body) = http(&relay, &request(fake.port, "p.zip", true)).await;
        assert_eq!((status, body.as_str()), (200, "half"));
        assert!(head.contains("content-length: 10"));
        assert_eq!(relay.context.proxy.resource_packs.sizes(), (0, 0));
    });
}

/// The overall deadline holds although each single step stays within its own timeout.
#[test]
fn the_overall_deadline_bounds_buffered_and_streamed_downloads() {
    serial(async {
        let relay = relay(&[
            ("GAIUS_RESOURCE_PACK_OVERALL_TIMEOUT_MS", "5000"),
            ("GAIUS_RESOURCE_PACK_STREAM_OVERALL_TIMEOUT_MS", "5000"),
        ])
        .await;
        let fake = upstream(vec![Reply {
            hold: Duration::from_secs(20),
            ..reply("200 OK\r\ncontent-length: 10", b"half")
        }])
        .await;
        let silent = upstream(vec![Reply {
            delay: Duration::from_secs(20),
            ..ok(b"late")
        }])
        .await;
        let started = Instant::now();
        let (buffered, streamed, headers) = (
            request(fake.port, "a.zip", false),
            request(fake.port, "b.zip", true),
            request(silent.port, "c.zip", true),
        );
        let (buffered, streamed, headers) = tokio::join!(
            http(&relay, &buffered),
            http(&relay, &streamed),
            http(&relay, &headers)
        );
        let elapsed = started.elapsed();
        assert!(
            (Duration::from_secs(5)..Duration::from_secs(9)).contains(&elapsed),
            "{elapsed:?}"
        );
        assert_eq!((buffered.0, buffered.2.as_str()), TIMED_OUT);
        assert_eq!((streamed.0, streamed.2.as_str()), (200, "half"));
        assert_eq!((headers.0, headers.2.as_str()), TIMED_OUT);
    });
}

#[test]
fn a_streamed_pack_fills_the_cache() {
    serial(async {
        let relay = relay(&[]).await;
        let body = vec![b'z'; 3 * resource_pack::STREAM_WINDOW + 17];
        let fake = upstream(vec![ok(&body)]).await;
        for _ in 0..2 {
            let (status, _, received) = http(&relay, &request(fake.port, "p.zip", true)).await;
            assert_eq!(status, 200);
            assert!(received.as_bytes() == body);
        }
        assert_eq!(fake.hits(), 1);
        assert_eq!(
            relay.context.proxy.resource_packs.sizes(),
            (1, body.len() as u64)
        );
    });
}

#[test]
fn a_stream_cut_upstream_is_cut_downstream_and_not_cached() {
    serial(async {
        let relay = relay(&[]).await;
        let fake = upstream(vec![reply("200 OK\r\ncontent-length: 10", b"cut")]).await;
        let (status, head, body) = http(&relay, &request(fake.port, "p.zip", true)).await;
        assert_eq!(status, 200);
        assert!(head.contains("content-length: 10"));
        assert!(body.len() < 10, "a truncated body is not completed");
        assert_eq!(relay.context.proxy.resource_packs.sizes(), (0, 0));
        wait_for("temp file deleted", || resource_pack::tracked() == 0).await;
    });
}

/// Opens a streaming download and reads only its response head.
async fn open_stream(relay: &Relay, port: u16) -> TcpStream {
    let mut client = TcpStream::connect(relay.address).await.unwrap();
    client
        .write_all(request(port, "p.zip", true).as_bytes())
        .await
        .unwrap();
    let mut head = [0u8; 12];
    client.read_exact(&mut head).await.unwrap();
    assert_eq!(&head, b"HTTP/1.1 200");
    client
}

/// A client that leaves cancels the download, whether the relay is waiting for upstream or for the client.
#[test]
fn a_departed_client_cancels_the_stream() {
    serial(async {
        let relay = relay(&[]).await;
        let waiting = Reply {
            hold: Duration::from_secs(20),
            ..reply("200 OK\r\ncontent-length: 10", b"half")
        };
        let large = Reply {
            hold: Duration::from_secs(20),
            ..reply("200 OK\r\ncontent-length: 40000000", &vec![b'x'; 32 << 20])
        };
        for answer in [waiting, large] {
            let fake = upstream(vec![answer]).await;
            let client = open_stream(&relay, fake.port).await;
            assert_eq!(resource_pack::tracked(), 1);
            drop(client);
            wait_for("spool deleted", || resource_pack::tracked() == 0).await;
        }
    });
}

/// A client that stops reading is cut off after the body-idle timeout.
#[test]
fn a_stalled_client_is_cut_off() {
    serial(async {
        let relay = relay(FAST).await;
        let size = 32usize << 20;
        let fake = upstream(vec![ok(&vec![b'x'; size])]).await;
        let mut client = open_stream(&relay, fake.port).await;
        tokio::time::sleep(Duration::from_millis(2500)).await;
        let mut rest = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut rest))
            .await
            .expect("the relay closed the connection");
        assert!(rest.len() < size, "the body was cut short");
    });
}

#[test]
fn an_unreachable_upstream_is_a_502() {
    serial(async {
        let relay = relay(&[]).await;
        let (listener, port) = tcp_fixture().await;
        drop(listener);
        let (status, _, body) = http(&relay, &request(port, "p.zip", false)).await;
        assert_eq!((status, body.as_str()), FAILED);
    });
}

#[test]
fn preflight_needs_no_token() {
    serial(async {
        let relay = relay(&[]).await;
        let (status, head, _) = http(
        &relay,
        &format!(
            "OPTIONS /proxy/resource-pack HTTP/1.1\r\nhost: x\r\nconnection: close\r\norigin: {ORIGIN}\r\n\r\n"
        ),
    )
    .await;
        assert_eq!(status, 204);
        assert!(head.contains(&format!("access-control-allow-origin: {ORIGIN}")));
    });
}
