//! Public-only DNS with a short cache, lookup coalescing and retries
//! (`main.js:3220-3359`).

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::{ProtoError, ProtoErrorKind};
use tokio::sync::{OnceCell, watch};

use super::srv::SrvRecord;
use crate::metrics::Counter;
use crate::policy::{is_private_ip, js_trim};

const CACHE_TTL: Duration = Duration::from_secs(5);
const MAXIMUM_CACHE_ENTRIES: usize = 1024;

/// A DNS failure with the Node error `code` and message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct DnsError {
    pub code: &'static str,
    pub message: String,
}

impl DnsError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// `main.js:isTransientDnsError`.
    pub fn is_transient(&self) -> bool {
        matches!(
            self.code,
            "EAI_AGAIN" | "ETIMEOUT" | "ESERVFAIL" | "EAI_FAIL" | "EAI_SYSTEM"
        )
    }

    /// The private-address guard refusal (`EACCES`).
    pub fn is_private_target(&self) -> bool {
        self.code == "EACCES"
    }
}

type Addresses = Arc<[IpAddr]>;
type Shared = watch::Receiver<Option<Result<Addresses, DnsError>>>;

#[derive(Debug)]
enum Slot {
    Ready {
        addresses: Addresses,
        expires: Instant,
    },
    Inflight {
        generation: u64,
        result: Shared,
    },
}

#[derive(Debug, Default)]
struct Cache {
    /// Insertion-ordered, like the reference's `Map`.
    entries: Vec<(String, Slot)>,
    generation: u64,
}

impl Cache {
    fn position(&self, key: &str) -> Option<usize> {
        self.entries.iter().position(|(entry, _)| entry == key)
    }

    fn prune(&mut self, now: Instant) {
        self.entries
            .retain(|(_, slot)| !matches!(slot, Slot::Ready { expires, .. } if *expires <= now));
        while self.entries.len() > MAXIMUM_CACHE_ENTRIES {
            if matches!(self.entries[0].1, Slot::Inflight { .. }) {
                break;
            }
            self.entries.remove(0);
        }
    }
}

#[derive(Debug)]
struct Inner {
    retry_attempts: u32,
    retry_delay: Duration,
    cache: Mutex<Cache>,
    srv: OnceCell<Option<hickory_resolver::TokioResolver>>,
    hits: Counter,
    misses: Counter,
    joins: Counter,
    #[cfg(feature = "test-hooks")]
    hooks: Option<Arc<super::test_hooks::TestHooks>>,
}

/// The process-wide resolver shared by tunnels and the proxy guard.
#[derive(Debug, Clone)]
pub struct Resolver {
    inner: Arc<Inner>,
}

impl Resolver {
    pub fn new(retry_attempts: u32, retry_delay_ms: u64) -> Self {
        Self {
            inner: Arc::new(Inner {
                retry_attempts,
                retry_delay: Duration::from_millis(retry_delay_ms),
                cache: Mutex::new(Cache::default()),
                srv: OnceCell::new(),
                hits: Counter::new(),
                misses: Counter::new(),
                joins: Counter::new(),
                #[cfg(feature = "test-hooks")]
                hooks: super::test_hooks::TestHooks::from_env().map(Arc::new),
            }),
        }
    }

    /// `(entries, hits, misses, inflightJoins)` for the manifest.
    pub fn stats(&self) -> (usize, u64, u64, u64) {
        let entries = self
            .inner
            .cache
            .lock()
            .expect("dns cache lock")
            .entries
            .len();
        (
            entries,
            self.inner.hits.get(),
            self.inner.misses.get(),
            self.inner.joins.get(),
        )
    }

    /// The OS resolver with no filter, cache or retry (private targets allowed).
    pub async fn lookup_any(&self, host: &str) -> Result<Vec<IpAddr>, DnsError> {
        getaddrinfo(host).await
    }

    /// Public addresses of `host`, cached for 5 s.
    pub async fn lookup_public(&self, host: &str) -> Result<Addresses, DnsError> {
        let key = format!("{}|0", js_trim(host).to_lowercase());
        let now = Instant::now();
        let mut receiver = {
            let mut cache = self.inner.cache.lock().expect("dns cache lock");
            let position = cache.position(&key);
            match position.map(|index| &cache.entries[index].1) {
                Some(Slot::Ready { addresses, expires }) if *expires > now => {
                    self.inner.hits.inc();
                    return Ok(Arc::clone(addresses));
                }
                Some(Slot::Inflight { result, .. }) => {
                    self.inner.joins.inc();
                    result.clone()
                }
                _ => {
                    self.inner.misses.inc();
                    cache.generation += 1;
                    let generation = cache.generation;
                    let (sender, receiver) = watch::channel(None);
                    let slot = Slot::Inflight {
                        generation,
                        result: receiver.clone(),
                    };
                    match position {
                        Some(index) => cache.entries[index].1 = slot,
                        None => cache.entries.push((key.clone(), slot)),
                    }
                    cache.prune(now);
                    let this = self.clone();
                    let host = host.to_string();
                    tokio::spawn(async move {
                        let result = this.resolve_public(&host).await;
                        {
                            let mut cache = this.inner.cache.lock().expect("dns cache lock");
                            if let Some(index) = cache.position(&key)
                                && matches!(cache.entries[index].1, Slot::Inflight { generation: current, .. } if current == generation)
                            {
                                match &result {
                                    Ok(addresses) => {
                                        cache.entries[index].1 = Slot::Ready {
                                            addresses: Arc::clone(addresses),
                                            expires: Instant::now() + CACHE_TTL,
                                        };
                                    }
                                    Err(_) => {
                                        cache.entries.remove(index);
                                    }
                                }
                            }
                            cache.prune(Instant::now());
                        }
                        let _ = sender.send(Some(result));
                    });
                    receiver
                }
            }
        };
        let result = receiver.wait_for(Option::is_some).await;
        match result {
            Ok(value) => value.clone().expect("checked by wait_for"),
            Err(_) => Err(DnsError::new("ECANCELED", "DNS lookup was cancelled")),
        }
    }

    async fn resolve_public(&self, host: &str) -> Result<Addresses, DnsError> {
        let addresses = self
            .with_retries(&format!("lookup {host}"), || self.lookup_dns(host))
            .await?;
        let public: Vec<IpAddr> = addresses
            .into_iter()
            .filter(|address| !is_private_ip(*address))
            .collect();
        if public.is_empty() {
            return Err(DnsError::new(
                "EACCES",
                "Target hostname resolves only to private addresses",
            ));
        }
        Ok(public.into())
    }

    async fn lookup_dns(&self, host: &str) -> Result<Vec<IpAddr>, DnsError> {
        #[cfg(feature = "test-hooks")]
        if let Some(hooks) = &self.inner.hooks
            && let Some(result) = hooks.lookup(host)
        {
            return result;
        }
        getaddrinfo(host).await
    }

    /// `_minecraft._tcp` SRV records with retries.
    pub async fn srv(&self, name: &str) -> Result<Vec<SrvRecord>, DnsError> {
        self.with_retries(&format!("SRV {name}"), || self.query_srv(name))
            .await
    }

    async fn query_srv(&self, name: &str) -> Result<Vec<SrvRecord>, DnsError> {
        #[cfg(feature = "test-hooks")]
        if let Some(hooks) = &self.inner.hooks
            && let Some(result) = hooks.srv(name)
        {
            return result;
        }
        let resolver = self
            .inner
            .srv
            .get_or_init(|| async {
                hickory_resolver::TokioResolver::builder_tokio()
                    .ok()
                    .map(|builder| builder.build())
            })
            .await;
        let Some(resolver) = resolver else {
            return Err(DnsError::new(
                "ECONNREFUSED",
                format!("querySrv ECONNREFUSED {name}"),
            ));
        };
        match resolver.srv_lookup(name).await {
            Ok(lookup) => Ok(lookup
                .iter()
                .map(|record| {
                    let target = record.target().to_utf8();
                    let target = match target.strip_suffix('.') {
                        Some(stripped) if !stripped.is_empty() => stripped.to_string(),
                        _ => target,
                    };
                    SrvRecord {
                        name: target,
                        port: record.port(),
                        priority: record.priority(),
                        weight: record.weight(),
                    }
                })
                .collect()),
            Err(error) => {
                // hickory reports every failure response as "no records found" and keeps its response code.
                let server_failed = matches!(
                    error.proto().map(ProtoError::kind),
                    Some(ProtoErrorKind::NoRecordsFound {
                        response_code: ResponseCode::ServFail,
                        ..
                    })
                );
                let code = if error.is_nx_domain() {
                    "ENOTFOUND"
                } else if server_failed {
                    "ESERVFAIL"
                } else if error.is_no_records_found() {
                    "ENODATA"
                } else if error.to_string().to_lowercase().contains("timed out") {
                    "ETIMEOUT"
                } else {
                    "ESERVFAIL"
                };
                Err(DnsError::new(code, format!("querySrv {code} {name}")))
            }
        }
    }

    /// `main.js:withDnsRetries`.
    async fn with_retries<T, F, Fut>(&self, label: &str, mut operation: F) -> Result<T, DnsError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T, DnsError>>,
    {
        let mut attempt = 0;
        loop {
            match operation().await {
                Ok(value) => return Ok(value),
                Err(error) => {
                    if !error.is_transient() || attempt >= self.inner.retry_attempts {
                        return Err(error);
                    }
                    let retry = attempt + 1;
                    crate::logging::warn(format_args!(
                        "DNS {label} transient error {}; retry {retry}/{}",
                        error.code, self.inner.retry_attempts
                    ));
                    let delay = self.inner.retry_delay * retry;
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    attempt += 1;
                }
            }
        }
    }
}

/// `dns.lookup(host, {all: true})` through the OS resolver.
async fn getaddrinfo(host: &str) -> Result<Vec<IpAddr>, DnsError> {
    match tokio::net::lookup_host((host, 0)).await {
        Ok(addresses) => {
            let mut unique: Vec<IpAddr> = Vec::new();
            for address in addresses {
                if !unique.contains(&address.ip()) {
                    unique.push(address.ip());
                }
            }
            if unique.is_empty() {
                return Err(DnsError::new(
                    "ENOTFOUND",
                    format!("getaddrinfo ENOTFOUND {host}"),
                ));
            }
            Ok(unique)
        }
        Err(error) => {
            let text = error.to_string().to_lowercase();
            let code = if text.contains("temporary failure") || text.contains("try again") {
                "EAI_AGAIN"
            } else {
                "ENOTFOUND"
            };
            Err(DnsError::new(code, format!("getaddrinfo {code} {host}")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_codes() {
        assert!(DnsError::new("EAI_AGAIN", "x").is_transient());
        assert!(DnsError::new("ESERVFAIL", "x").is_transient());
        assert!(!DnsError::new("ENOTFOUND", "x").is_transient());
    }

    #[tokio::test]
    async fn caches_hits_and_joins_in_flight() {
        let resolver = Resolver::new(0, 0);
        // 127.0.0.1 is private: the lookup fails and is not cached.
        let error = resolver.lookup_public("localhost").await.unwrap_err();
        assert_eq!(
            error.message,
            "Target hostname resolves only to private addresses"
        );
        assert_eq!(resolver.stats().0, 0);
        let (first, second) = tokio::join!(
            resolver.lookup_public("localhost"),
            resolver.lookup_public("LOCALHOST")
        );
        assert!(first.is_err() && second.is_err());
        let (_, _, misses, joins) = resolver.stats();
        assert_eq!((misses, joins), (2, 1));
    }

    #[test]
    fn cache_expiry_and_eviction_order() {
        let mut cache = Cache::default();
        let now = Instant::now();
        let ready = |expires| Slot::Ready {
            addresses: Arc::from(vec![]),
            expires,
        };
        cache.entries.push(("old|0".into(), ready(now)));
        cache
            .entries
            .push(("live|0".into(), ready(now + CACHE_TTL)));
        cache.prune(now);
        assert_eq!(cache.position("old|0"), None);
        for index in 0..MAXIMUM_CACHE_ENTRIES {
            cache
                .entries
                .push((format!("{index}|0"), ready(now + CACHE_TTL)));
        }
        cache.prune(now);
        assert_eq!(cache.entries.len(), MAXIMUM_CACHE_ENTRIES);
        assert_eq!(cache.position("live|0"), None, "oldest entry evicted first");
    }

    #[tokio::test]
    async fn a_public_address_is_cached() {
        let resolver = Resolver::new(0, 0);
        let expected: Vec<IpAddr> = vec!["8.8.8.8".parse().unwrap()];
        for host in ["8.8.8.8", " 8.8.8.8 "] {
            assert_eq!(resolver.lookup_public(host).await.unwrap()[..], expected);
        }
        assert_eq!(resolver.stats(), (1, 1, 1, 0));
    }

    #[tokio::test]
    async fn an_unresolvable_name_is_not_found_and_not_cached() {
        let resolver = Resolver::new(0, 0);
        // A NUL byte fails in the standard library, before any DNS traffic.
        for error in [
            resolver.lookup_any("a\0b").await.unwrap_err(),
            resolver.lookup_public("a\0b").await.unwrap_err(),
        ] {
            assert_eq!(error.code, "ENOTFOUND");
        }
        assert_eq!(resolver.stats().0, 0);
    }

    #[tokio::test]
    async fn only_transient_errors_are_retried_up_to_the_limit() {
        let resolver = Resolver::new(2, 1);
        for (code, succeed_at, calls, ok) in [
            ("EAI_AGAIN", 2, 2, true),
            ("EAI_AGAIN", 9, 3, false),
            ("ENOTFOUND", 2, 1, false),
        ] {
            let count = Counter::new();
            let result = resolver
                .with_retries("test", || {
                    count.inc();
                    std::future::ready(if count.get() >= succeed_at {
                        Ok(())
                    } else {
                        Err(DnsError::new(code, "failed"))
                    })
                })
                .await;
            assert_eq!((result.is_ok(), count.get()), (ok, calls), "{code}");
        }
    }

    /// A resolver that asks a local DNS server. The server answers every query with the response code `rcode` and
    /// the SRV `records` `(priority, weight, port, target)`, or not at all when `rcode` is `None`.
    async fn srv_resolver(
        rcode: Option<u8>,
        records: &'static [(u16, u16, u16, &'static str)],
    ) -> Resolver {
        use hickory_resolver::config::{NameServerConfig, ResolverConfig};
        use hickory_resolver::name_server::TokioConnectionProvider;
        use hickory_resolver::proto::xfer::Protocol;

        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut query = [0u8; 512];
            loop {
                let (read, from) = socket.recv_from(&mut query).await.unwrap();
                let Some(rcode) = rcode else { continue };
                // The question: a name ending in a zero label, then type and class.
                let name_len = query[12..read].iter().position(|&b| b == 0).unwrap() + 1;
                let mut answer = query[..2].to_vec();
                answer.extend([0x81, 0x80 | rcode, 0, 1, 0, records.len() as u8, 0, 0, 0, 0]);
                answer.extend_from_slice(&query[12..12 + name_len + 4]);
                for (priority, weight, port, target) in records {
                    let mut data = Vec::new();
                    for field in [priority, weight, port] {
                        data.extend(field.to_be_bytes());
                    }
                    for label in target.split('.').filter(|label| !label.is_empty()) {
                        data.push(label.len() as u8);
                        data.extend_from_slice(label.as_bytes());
                    }
                    data.push(0);
                    // The question's name, type SRV, class IN, a 60 s TTL and the length.
                    answer.extend([0xc0, 12, 0, 33, 0, 1, 0, 0, 0, 60, 0, data.len() as u8]);
                    answer.extend(data);
                }
                socket.send_to(&answer, from).await.unwrap();
            }
        });
        let mut config = ResolverConfig::new();
        config.add_name_server(NameServerConfig::new(address, Protocol::Udp));
        let mut builder = hickory_resolver::TokioResolver::builder_with_config(
            config,
            TokioConnectionProvider::default(),
        );
        builder.options_mut().timeout = Duration::from_millis(200);
        builder.options_mut().attempts = 0;
        let resolver = Resolver::new(0, 0);
        resolver.inner.srv.set(Some(builder.build())).unwrap();
        resolver
    }

    const SRV_NAME: &str = "_minecraft._tcp.mc.example.";

    #[tokio::test]
    async fn srv_records_are_read_from_the_dns_answer() {
        let resolver = srv_resolver(
            Some(0),
            &[(5, 10, 25566, "play.mc.example"), (6, 0, 1, ".")],
        )
        .await;
        let mut records = resolver.srv(SRV_NAME).await.unwrap();
        records.sort_by_key(|record| record.priority);
        let record = |name: &str, port, priority, weight| SrvRecord {
            name: name.into(),
            port,
            priority,
            weight,
        };
        assert_eq!(
            records,
            [
                record("play.mc.example", 25566, 5, 10),
                record(".", 1, 6, 0)
            ]
        );
    }

    #[tokio::test]
    async fn srv_failures_use_node_codes() {
        for (rcode, code) in [
            (Some(3), "ENOTFOUND"),
            (Some(0), "ENODATA"),
            (Some(2), "ESERVFAIL"),
            (None, "ETIMEOUT"),
        ] {
            let resolver = srv_resolver(rcode, &[]).await;
            let error = resolver.srv(SRV_NAME).await.unwrap_err();
            assert_eq!(
                (error.code, error.message),
                (code, format!("querySrv {code} {SRV_NAME}"))
            );
        }
        let resolver = Resolver::new(0, 0);
        resolver.inner.srv.set(None).unwrap();
        assert_eq!(
            resolver.srv(SRV_NAME).await.unwrap_err().code,
            "ECONNREFUSED",
            "no system resolver configuration"
        );
    }
}
