//! Loopback HTTP front end. Yamabiko 310.34 accepts CONNECT but returns
//! 501 for absolute-form HTTP. Both go through the same core, never a
//! direct fallback. No TLS termination, URL history or request-body logging.
use crate::Result;
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Empty};
use hyper::{
    body::{Bytes, Incoming},
    client::conn::http1 as client,
    header::{HeaderMap, CONNECTION, HOST},
    server::conn::http1 as server,
    service::service_fn,
    Method, Request, Response, StatusCode, Uri,
};
use hyper_util::rt::TokioIo;
use std::{
    collections::HashMap,
    convert::Infallible,
    io,
    net::{Ipv4Addr, TcpListener},
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
    thread,
    time::Duration,
};
use tokio::{
    net::TcpStream,
    sync::{oneshot, Semaphore},
    time::timeout,
};
type Body = UnsyncBoxBody<Bytes, hyper::Error>;
fn empty(status: StatusCode) -> Response<Body> {
    let mut r = Response::new(Empty::<Bytes>::new().map_err(|x| match x {}).boxed_unsync());
    *r.status_mut() = status;
    r
}
fn strip(h: &mut HeaderMap) {
    let extra = h
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|s| s.trim().to_string())
        .collect::<Vec<_>>();
    for key in extra {
        h.remove(key);
    }
    for key in [
        "proxy-authorization",
        "proxy-authenticate",
        "proxy-connection",
        "connection",
        "keep-alive",
        "upgrade",
        "te",
        "trailer",
        "transfer-encoding",
    ] {
        h.remove(key);
    }
}
async fn through_core(port: u16, dest: &str) -> Option<hyper::upgrade::Upgraded> {
    let conn = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.ok()?;
    let (mut tx, driver) = client::handshake::<_, Empty<Bytes>>(TokioIo::new(conn))
        .await
        .ok()?;
    tokio::spawn(driver.with_upgrades());
    let request = Request::connect(dest)
        .header(HOST, dest)
        .body(Empty::new())
        .ok()?;
    let response = tx.send_request(request).await.ok()?;
    if !response.status().is_success() {
        return None;
    }
    hyper::upgrade::on(response).await.ok()
}
#[derive(Default)]
struct BytesCount {
    up: AtomicU64,
    down: AtomicU64,
}
#[derive(Default)]
struct Observed {
    hosts: HashMap<String, Arc<BytesCount>>,
    events: Vec<String>,
}
#[derive(Default)]
pub struct ProxyStats {
    total: BytesCount,
    observed: Mutex<Observed>,
    details: bool,
    live: bool,
}
impl ProxyStats {
    pub fn new(details: bool, live: bool) -> Self {
        Self {
            details,
            live,
            ..Self::default()
        }
    }
    fn open(&self, host: &str, dest: &str) -> Option<Arc<BytesCount>> {
        if !self.live && !self.details {
            return None;
        }
        let mut data = self.observed.lock().ok()?;
        if self.live && data.events.len() < 48 {
            data.events.push(dest.chars().take(270).collect())
        }
        if !self.details {
            return None;
        }
        let name =
            if host.len() > 253 || (data.hosts.len() >= 240 && !data.hosts.contains_key(host)) {
                "其他（已合并）"
            } else {
                host
            };
        Some(data.hosts.entry(name.to_owned()).or_default().clone())
    }
    pub fn sample(&self, v: &mut serde_json::Value) {
        use serde_json::json;
        v["up"] = json!(self.total.up.load(Ordering::Relaxed));
        v["down"] = json!(self.total.down.load(Ordering::Relaxed));
        if let Ok(mut data) = self.observed.lock() {
            if self.live {
                let events = data
                    .events
                    .drain(..)
                    .map(|d| {
                        json!([
                            "proxy",
                            "",
                            "TCP",
                            d,
                            "系统代理入口 · sing-box 默认出口",
                            ""
                        ])
                    })
                    .collect::<Vec<_>>();
                v["routes"] = json!({"events":events});
            }
            if self.details {
                let rows = data
                    .hosts
                    .iter()
                    .map(|(h, c)| {
                        json!([
                            format!("s:{h}"),
                            h,
                            "系统代理",
                            true,
                            c.up.load(Ordering::Relaxed),
                            c.down.load(Ordering::Relaxed),
                            false
                        ])
                    })
                    .collect::<Vec<_>>();
                v["traffic"] = json!({"rows":rows});
            }
        }
    }
}
struct ObservedIo {
    inner: TokioIo<hyper::upgrade::Upgraded>,
    stats: Option<Arc<ProxyStats>>,
    host: Option<Arc<BytesCount>>,
}
impl tokio::io::AsyncRead for ObservedIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        let n = buf.filled().len() - before;
        if let Some(stats) = &self.stats {
            stats.total.down.fetch_add(n as u64, Ordering::Relaxed);
        }
        if let Some(host) = &self.host {
            host.down.fetch_add(n as u64, Ordering::Relaxed);
        }
        result
    }
}
impl tokio::io::AsyncWrite for ObservedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = result {
            if let Some(stats) = &self.stats {
                stats.total.up.fetch_add(n as u64, Ordering::Relaxed);
            }
            if let Some(host) = &self.host {
                host.up.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
async fn forward(
    mut req: Request<Incoming>,
    port: u16,
    slot: Arc<tokio::sync::OwnedSemaphorePermit>,
    stats: Option<Arc<ProxyStats>>,
) -> Option<Response<Body>> {
    let connect = req.method() == Method::CONNECT;
    let uri = req.uri();
    let authority = uri.authority()?.clone();
    let host = authority.host();
    if host.is_empty()
        || authority.as_str().contains('@')
        || (!connect && uri.scheme_str() != Some("http"))
        || (connect && authority.port_u16().is_none())
    {
        return Some(empty(StatusCode::BAD_REQUEST));
    }
    let dest = format!("{}:{}", host, authority.port_u16().unwrap_or(80));
    let inner = through_core(port, &dest).await?;
    let host = stats.as_ref().and_then(|s| s.open(host, &dest));
    let mut tunnel = ObservedIo {
        inner: TokioIo::new(inner),
        stats,
        host,
    };
    if connect {
        tokio::spawn(async move {
            let _slot = slot;
            if let Ok(up) = hyper::upgrade::on(req).await {
                let _ = tokio::io::copy_bidirectional(&mut TokioIo::new(up), &mut tunnel).await;
            }
        });
        return Some(empty(StatusCode::OK));
    }
    let path = uri
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .parse::<Uri>()
        .ok()?;
    *req.uri_mut() = path;
    strip(req.headers_mut());
    req.headers_mut()
        .insert(HOST, authority.as_str().parse().ok()?);
    let (mut tx, driver) = client::handshake(TokioIo::new(tunnel)).await.ok()?;
    tokio::spawn(driver);
    let mut res = tx.send_request(req).await.ok()?;
    strip(res.headers_mut());
    Some(res.map(|b| b.boxed_unsync()))
}
pub struct Bridge {
    pub port: u16,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}
impl Bridge {
    pub fn start(core: u16, stats: Option<Arc<ProxyStats>>) -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|e| e.to_string())?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let listener = {
            let _guard = rt.enter();
            tokio::net::TcpListener::from_std(listener).map_err(|e| e.to_string())?
        };
        let (stop, done) = oneshot::channel();
        let thread = thread::Builder::new()
            .spawn(move || {
                rt.block_on(async move {
                    let slots = Arc::new(Semaphore::new(512));
                    tokio::spawn(async move {
                        loop {
                            let Ok((stream, _)) = listener.accept().await else {
                                tokio::time::sleep(Duration::from_millis(50)).await;
                                continue;
                            };
                            let Ok(slot) = slots.clone().try_acquire_owned() else {
                                continue;
                            };
                            let stats = stats.clone();
                            tokio::spawn(async move {
                                let slot = Arc::new(slot);
                                let svc = service_fn(move |req| {
                                    let task = forward(req, core, slot.clone(), stats.clone());
                                    async move {
                                        let result =
                                            match timeout(Duration::from_secs(60), task).await {
                                                Ok(Some(res)) => res,
                                                Ok(None) => empty(StatusCode::BAD_GATEWAY),
                                                Err(_) => empty(StatusCode::GATEWAY_TIMEOUT),
                                            };
                                        Ok::<_, Infallible>(result)
                                    }
                                });
                                let _ = server::Builder::new()
                                    .timer(hyper_util::rt::TokioTimer::new())
                                    .header_read_timeout(Duration::from_secs(20))
                                    .serve_connection(TokioIo::new(stream), svc)
                                    .with_upgrades()
                                    .await;
                            });
                        }
                    });
                    let _ = done.await;
                })
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            port,
            stop: Some(stop),
            thread: Some(thread),
        })
    }
}
impl Drop for Bridge {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[test]
fn http_and_connect_use_only_local_core() {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpStream;
    fn read_head(r: &mut BufReader<TcpStream>) -> String {
        let mut s = String::new();
        while !s.ends_with("\r\n\r\n") {
            assert!(r.read_line(&mut s).unwrap() > 0)
        }
        s
    }
    let core = TcpListener::bind("127.0.0.1:0").unwrap();
    let stats = Arc::new(ProxyStats::new(true, true));
    let bridge = Bridge::start(core.local_addr().unwrap().port(), Some(stats.clone())).unwrap();
    let peer = thread::spawn(move || {
        for p in [80, 443] {
            let mut s = BufReader::new(core.accept().unwrap().0);
            s.get_ref()
                .set_read_timeout(Some(Duration::from_secs(4)))
                .unwrap();
            assert!(read_head(&mut s).starts_with(&format!("CONNECT sample.invalid:{p} HTTP/1.1")));
            s.get_mut().write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
            if p == 80 {
                let h = read_head(&mut s);
                assert!(h.starts_with("GET /test HTTP/1.1") && !h.contains("hidden"));
                s.get_mut()
                    .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                    .unwrap();
            } else {
                let mut text = String::new();
                s.read_line(&mut text).unwrap();
                assert_eq!(text, "ping\n");
                s.get_mut().write_all(b"pong\n").unwrap();
            }
        }
    });
    for (line, status) in [
        ("GET http://sample.invalid/test", "204"),
        ("CONNECT sample.invalid:443", "200"),
    ] {
        let mut c = BufReader::new(TcpStream::connect((Ipv4Addr::LOCALHOST, bridge.port)).unwrap());
        c.get_ref()
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(
            c.get_mut(),
            "{line} HTTP/1.1\r\nHost: sample.invalid\r\nProxy-Authorization: hidden\r\n\r\n"
        )
        .unwrap();
        assert!(read_head(&mut c).contains(status));
        if status == "200" {
            c.get_mut().write_all(b"ping\n").unwrap();
            let mut t = String::new();
            c.read_line(&mut t).unwrap();
            assert_eq!(t, "pong\n");
        }
    }
    peer.join().unwrap();
    let mut v = serde_json::json!({});
    stats.sample(&mut v);
    assert!(v["up"].as_u64().unwrap() > 5 && v["down"].as_u64().unwrap() > 5);
    assert_eq!(v["routes"]["events"].as_array().unwrap().len(), 2);
    assert_eq!(v["traffic"]["rows"][0][1], "sample.invalid");
}
