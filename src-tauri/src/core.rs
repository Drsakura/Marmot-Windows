use crate::{
    diagnostic, profile,
    routes::Routes,
    system_proxy::{self, Proxy},
    windows, Result,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs::{self, File},
    io::{Read, Write},
    net::TcpStream,
    os::windows::{io::FromRawSocket, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{mpsc::Receiver, OnceLock},
    thread::sleep,
    time::{Duration, Instant},
};
use windows_sys::Win32::Networking::WinSock::*;

#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum StopCause {
    #[default]
    Manual,
    Failure,
    Switch,
    Exit,
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
pub enum Request {
    Start {
        link: String,
        mode: String,
        direct: Vec<String>,
        #[serde(default)]
        lan: bool,
        #[serde(default)]
        details: bool,
        #[serde(default)]
        proxy: bool,
        #[serde(default)]
        live: bool,
        #[serde(default)]
        ai: bool,
        #[serde(default)]
        rules: Vec<crate::policy::Rule>,
        #[serde(default)]
        preset: bool,
    },
    Stop {
        #[serde(default)]
        cause: StopCause,
    },
    Restore,
    Status,
    Ready,
}
const EXE: &[u8] = include_bytes!("../../engine/yamabiko.exe");
const DLL: &[u8] = include_bytes!("../../engine/wintun.dll");

// HTTP/1.0 avoids chunked responses. The socket is only accessible inside
// the ACL-protected working directory, never exposed on a localhost TCP port.
fn fetch(dir: &Path, line: &str) -> Result<Value> {
    fetch_http(dir, line).map_err(|e| format!("{line} · {e}"))
}
fn fetch_http(dir: &Path, line: &str) -> Result<Value> {
    static WSA: OnceLock<bool> = OnceLock::new();
    if !*WSA.get_or_init(|| unsafe { WSAStartup(0x202, &mut std::mem::zeroed()) == 0 }) {
        return Err("Winsock 初始化失败".into());
    }
    let path = dir.join("core.sock");
    let bytes = path.to_str().ok_or("控制路径无效")?.as_bytes();
    let mut addr = SOCKADDR_UN::default();
    addr.sun_family = AF_UNIX;
    if bytes.len() >= addr.sun_path.len() {
        return Err("控制路径过长".into());
    }
    for (a, b) in addr.sun_path.iter_mut().zip(bytes) {
        *a = *b as i8
    }
    let mut stream = unsafe {
        let fd = socket(AF_UNIX as i32, SOCK_STREAM, 0);
        if fd == INVALID_SOCKET {
            return Err("无法打开控制通道".into());
        }
        let s = TcpStream::from_raw_socket(fd as _);
        if connect(
            fd,
            (&addr as *const SOCKADDR_UN).cast(),
            std::mem::size_of_val(&addr) as i32,
        ) != 0
        {
            return Err(format!("连接本地控制接口失败 ({})", WSAGetLastError()));
        }
        s
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| e.to_string())?;
    let quit = line == "POST /quit";
    write!(
        stream,
        "{line} HTTP/1.0\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .map_err(|e| e.to_string())?;
    let response = read_response(stream)?;
    let (h, b) = response.split_once("\r\n\r\n").ok_or("控制接口无响应")?;
    if !h.starts_with("HTTP/1.0 200") && !h.starts_with("HTTP/1.1 200") {
        return Err(format!(
            "HTTP {}",
            h.split_ascii_whitespace()
                .nth(1)
                .and_then(|x| x.parse::<u16>().ok())
                .unwrap_or(0)
        ));
    }
    if quit {
        return Ok(Value::Null);
    }
    let obj: Value = serde_json::from_str(b).map_err(|_| "无法解析核心状态")?;
    Ok(obj)
}
pub(crate) fn read_response(mut stream: impl Read) -> Result<String> {
    let mut data = Vec::new();
    let mut buf = [0; 16384];
    let mut end = None;
    let mut headers = false;
    loop {
        let n = stream
            .read(&mut buf)
            .map_err(|e| format!("读取响应失败 (os error {})", e.raw_os_error().unwrap_or(0)))?;
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);
        if data.len() > 2_000_000 {
            return Err("控制响应超出 2 MB".into());
        }
        if !headers {
            if let Some(i) = data.windows(4).position(|x| x == b"\r\n\r\n") {
                headers = true;
                end = String::from_utf8_lossy(&data[..i])
                    .lines()
                    .filter_map(|h| h.split_once(':'))
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                    .and_then(|n| n.checked_add(i + 4));
            } else if data.len() > 32768 {
                return Err("无效控制响应头".into());
            }
        }
        if let Some(size) = end {
            if data.len() >= size {
                data.truncate(size);
                break;
            }
        }
    }
    if end.is_some_and(|n| data.len() < n) {
        return Err("控制响应不完整".into());
    }
    String::from_utf8(data).map_err(|_| "控制响应编码错误".into())
}
fn query(dir: &Path, quit: bool) -> Result<Value> {
    if quit {
        return fetch(dir, "POST /quit");
    }
    let obj = fetch(dir, "GET /status")?;
    let s = &obj["stats"];
    let mut v = json!({"running":true,"secure":s["secured"]==true && obj["waiting"].is_null(),
        "up":s["bytes_up"],"down":s["bytes_down"],"rtt":s["rtt_ms"],"minRtt":s["min_rtt_ms"],"loss":s["loss_pct"],"paths":obj["paths"],"delivered":s["delivered"],"recovered":s["recovered"]});
    if let Some(problem) = obj["waiting"]["problem"].as_str().filter(|s| !s.is_empty()) {
        v["waiting"] = json!(diagnostic::summary(problem));
    }
    Ok(v)
}

#[derive(Default)]
struct Monitor {
    failures: u32,
    tun_seen: bool,
    live: bool,
    routes: Routes,
    logs: Option<Receiver<String>>,
    last: Option<Instant>,
}
impl Monitor {
    fn attach(&mut self, v: &mut Value) {
        if let Some(rx) = &self.logs {
            let items = rx.try_iter().take(48).collect::<Vec<_>>();
            if !items.is_empty() {
                v["coreEvents"] = json!(items);
            }
        }
    }
    fn observe(&mut self, result: Result<Value>) -> Value {
        match result {
            Ok(mut v) => {
                self.failures = 0;
                self.attach(&mut v);
                v
            }
            Err(e) => {
                self.failures = self.failures.saturating_add(1);
                let mut v = json!({"running":true,"warning":e,"failures":self.failures});
                self.attach(&mut v);
                v
            }
        }
    }
}

struct Engine {
    dir: PathBuf,
    job: File,
    process: Option<Child>,
    started: Instant,
    discover: bool,
    details: bool,
    lan: crate::lan::Discovery,
    meter: crate::traffic::Meter,
    monitor: Monitor,
    proxy_helper: bool,
    proxy: Option<Proxy>,
    tun: Option<crate::tun::Session>,
}
impl Engine {
    fn new(proxy_helper: bool) -> Result<Self> {
        let job = windows::job()?;
        let dir = if proxy_helper {
            let d = system_proxy::root()?.join(format!("proxy-{}", std::process::id()));
            fs::create_dir(&d).map_err(|e| format!("无法创建代理会话目录：{e}"))?;
            d
        } else {
            windows::private_dir()?
        };
        let s = Self {
            dir,
            job,
            process: None,
            started: Instant::now(),
            discover: false,
            details: false,
            lan: Default::default(),
            meter: Default::default(),
            proxy_helper,
            monitor: Default::default(),
            proxy: None,
            tun: None,
        };
        fs::write(s.dir.join("yamabiko.exe"), EXE)
            .and_then(|_| {
                if proxy_helper {
                    Ok(())
                } else {
                    fs::write(s.dir.join("wintun.dll"), DLL)
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(s)
    }
    fn clean(&self) {
        for name in [
            "session.toml",
            "session.json",
            "sing-box.exe",
            "libcronet.dll",
            "core.sock",
            "names.cache",
            "names.key",
        ] {
            let _ = fs::remove_file(self.dir.join(name));
        }
    }
    fn stop(&mut self) -> Result<Value> {
        let mut tun = self.tun.take();
        let mut forced = false;
        let sing = self.proxy.as_ref().is_some_and(|p| p.stats.is_some());
        let restored = self.proxy.take().map(|mut p| p.close()).transpose();
        self.lan.clear();
        self.meter.reset();
        if let Some(child) = self.process.as_mut() {
            let start = Instant::now();
            if sing && child.try_wait().map_err(|e| e.to_string())?.is_none() {
                child.kill().map_err(|e| e.to_string())?;
                child.wait().map_err(|e| e.to_string())?;
            }
            if tun.is_some() && child.try_wait().map_err(|e| e.to_string())?.is_none() {
                if crate::tun::interrupt(child.id()) {
                    while start.elapsed() < Duration::from_secs(5)
                        && child.try_wait().map_err(|e| e.to_string())?.is_none()
                    {
                        sleep(Duration::from_millis(60))
                    }
                }
                if child.try_wait().map_err(|e| e.to_string())?.is_none() {
                    forced = true;
                    child.kill().map_err(|e| e.to_string())?;
                    child.wait().map_err(|e| e.to_string())?;
                }
            }
            let mut sent = false;
            while child.try_wait().map_err(|e| e.to_string())?.is_none() {
                if !sent {
                    sent = query(&self.dir, true).is_ok()
                }
                if start.elapsed() > Duration::from_secs(12) {
                    child.kill().map_err(|e| e.to_string())?;
                    child.wait().map_err(|e| e.to_string())?;
                    self.process = None;
                    self.clean();
                    return Err("核心未正常退出，已强制停止。请检查网络路由。".into());
                }
                sleep(Duration::from_millis(100));
            }
        }
        self.process = None;
        if let Some(relay) = tun.as_mut().and_then(|s| s.relay.as_mut()) {
            if query(&self.dir, true).is_ok() {
                let until = Instant::now() + Duration::from_secs(2);
                while Instant::now() < until && matches!(relay.try_wait(), Ok(None)) {
                    sleep(Duration::from_millis(60))
                }
            }
        }
        drop(tun);
        self.clean();
        restored?;
        if forced {
            return Err(
                "sing-box 未正常退出，已强制停止。请检查网卡、路由和 DNS 恢复情况。".into(),
            );
        }
        let mut v = json!({"running":false});
        self.monitor.attach(&mut v);
        Ok(v)
    }
    fn run(&mut self, request: Request) -> Result<Value> {
        match request {
            Request::Restore => {
                if !self.proxy_helper || self.process.is_some() {
                    return Err("请先停止代理".into());
                }
                Ok(json!({"restored":system_proxy::recover()?}))
            }
            Request::Stop { .. } => self.stop(),
            Request::Start {
                link,
                mode,
                direct,
                lan,
                details,
                proxy,
                live,
                ai,
                rules,
                preset,
            } => {
                if proxy != self.proxy_helper {
                    return Err("核心助手模式不匹配".into());
                }
                let sing = crate::singbox::supports(&link);
                let custom = mode == "strict" && (preset || rules.iter().any(|r| r.enabled));
                let mut tun = if ai || sing && !proxy || custom {
                    crate::tun::validate(&link, &mode, &direct, ai, proxy)?;
                    Some(crate::tun::Session::new(!sing)?)
                } else {
                    None
                };
                let port = if proxy {
                    Some(
                        std::net::TcpListener::bind("127.0.0.1:0")
                            .and_then(|s| s.local_addr())
                            .map_err(|e| e.to_string())?
                            .port(),
                    )
                } else {
                    None
                };
                let (config, filename, program, args, exe) = if let Some(s) = &mut tun {
                    s.set_policy(&rules, port)?;
                    s.preset = preset && custom && !ai;
                    (
                        s.config(&link, &mode, &direct, ai, live || details)?
                            .to_string(),
                        "session.json",
                        "sing-box.exe",
                        vec!["run", "-c", "session.json"],
                        Some(crate::singbox::binary()?),
                    )
                } else if sing {
                    let port = port.ok_or("sing-box 节点仅支持系统代理")?;
                    (
                        crate::singbox::config(&link, &mode, &direct, port)?,
                        "session.json",
                        "sing-box.exe",
                        vec!["run", "-c", "session.json"],
                        Some(crate::singbox::binary()?),
                    )
                } else {
                    (
                        profile::build_config(&link, &mode, &direct, port)?,
                        "session.toml",
                        "yamabiko.exe",
                        vec!["-config", "session.toml"],
                        None,
                    )
                };
                self.stop()?;
                if let Some(port) = port {
                    system_proxy::recover()?;
                    self.proxy = Some(Proxy::new(
                        port,
                        if mode == "strict" && !custom {
                            direct.clone()
                        } else {
                            vec![]
                        },
                    )?);
                }
                if let Some(exe) = exe {
                    if link.starts_with("naive+") || link.starts_with("naive://") {
                        fs::write(self.dir.join("libcronet.dll"), crate::protocol::cronet()?)
                            .map_err(|_| "写入 Naive 组件失败")?;
                    }
                    fs::write(self.dir.join(program), exe).map_err(|_| "写入 sing-box 失败")?;
                    if let Some(proxy) = self.proxy.as_mut().filter(|_| !custom) {
                        proxy.stats = Some(std::sync::Arc::new(crate::bridge::ProxyStats::new(
                            details, live,
                        )));
                    }
                }
                fs::write(self.dir.join(filename), config).map_err(|e| e.to_string())?;
                if let Some(session) = tun.as_mut() {
                    // Check the exact configuration before starting any network adapter.
                    let check = Command::new(self.dir.join(program))
                        .current_dir(&self.dir)
                        .args(["check", "-c", filename])
                        .creation_flags(0x08000000)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .map_err(|_| "无法运行 sing-box 配置检查")?;
                    if !check.success() {
                        return Err("sing-box 配置检查失败，未启动 TUN".into());
                    }
                    if let Some(port) = session.relay_port {
                        let relay = profile::build_config(&link, "global", &[], Some(port))?;
                        fs::write(self.dir.join("session.toml"), relay)
                            .map_err(|_| "无法写入中转配置")?;
                        let mut relay = Command::new(self.dir.join("yamabiko.exe"))
                            .current_dir(&self.dir)
                            .args(["-config", "session.toml"])
                            .creation_flags(0x08000000)
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .env_remove("TSUBASA_PASSWORD")
                            .spawn()
                            .map_err(|_| "启动 Yamabiko 中转失败")?;
                        if let Err(err) = windows::track(&self.job, &relay) {
                            let _ = relay.kill();
                            let _ = relay.wait();
                            return Err(err);
                        }
                        session.relay = Some(relay);
                    }
                }
                let mut p = Command::new(self.dir.join(program))
                    .current_dir(&self.dir)
                    .args(args)
                    .creation_flags(if tun.is_some() {
                        0x08000000 | windows_sys::Win32::System::Threading::CREATE_NEW_PROCESS_GROUP
                    } else {
                        0x08000000
                    })
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .env_remove("TSUBASA_PASSWORD")
                    .spawn()
                    .map_err(|e| format!("核心启动失败：{e}"))?;
                if let Err(e) = windows::track(&self.job, &p) {
                    let _ = p.kill();
                    let _ = p.wait();
                    return Err(e);
                }
                self.started = Instant::now();
                self.discover = lan && !proxy;
                self.details = details;
                self.monitor = Monitor {
                    live,
                    logs: p.stderr.take().map(diagnostic::drain),
                    routes: Routes::new(mode, direct, proxy),
                    ..Default::default()
                };
                self.tun = tun;
                self.process = Some(p);
                Ok(json!({"running":true,"secure":false,"helperElevated":windows::elevated()}))
            }
            Request::Ready => {
                if self.process.is_none() {
                    return Ok(json!({"running":false}));
                }
                let mut v = if let Some(tun) = &self.tun {
                    let mut ready = tun.ready(self.process.as_ref().unwrap().id());
                    if let (Some(child), Some(port)) = (&tun.relay, tun.relay_port) {
                        ready = ready
                            && crate::traffic::listener_owned(port, child.id())
                            && query(&self.dir, false)?["secure"] == true;
                    }
                    json!({"secure":ready})
                } else if let Some(proxy) = self.proxy.as_ref().filter(|p| p.stats.is_some()) {
                    let pid = self.process.as_ref().unwrap().id();
                    json!({"secure":crate::traffic::listener_owned(proxy.port,pid)})
                } else {
                    query(&self.dir, false)?
                };
                if let Some(p) = &self.proxy {
                    v["proxyAddress"] = json!(p.address().ok_or("系统代理尚未接管")?);
                }
                Ok(v)
            }
            Request::Status => {
                let Some(p) = self.process.as_mut() else {
                    return Ok(json!({"running":false}));
                };
                if let Some(exit) = p.try_wait().map_err(|e| e.to_string())? {
                    self.process = None;
                    let mut v = self.stop()?;
                    v["exitCode"] = json!(exit.code().unwrap_or(-1));
                    v["stopReason"] = json!("核心进程退出");
                    return Ok(v);
                }
                let pid = p.id();
                let t = Instant::now();
                let sing = self.proxy.as_ref().is_some_and(|p| p.stats.is_some());
                let proxy_mode = self.proxy_helper;
                let result = if let Some(tun) = &mut self.tun {
                    if !tun.ready(pid) {
                        if self.monitor.tun_seen {
                            Err("TUN 网卡或控制接口状态未知，暂时无法确认分流".into())
                        } else if self.started.elapsed() > Duration::from_secs(20) {
                            return Err("TUN 网卡或本地控制接口未就绪，请检查驱动和权限".into());
                        } else {
                            Ok(json!({"running":true,"secure":false,"waiting":"等待 TUN 网卡"}))
                        }
                    } else {
                        self.monitor.tun_seen = true;
                        let state =
                            if let (Some(child), Some(port)) = (&mut tun.relay, tun.relay_port) {
                                if child.try_wait().map_err(|e| e.to_string())?.is_some() {
                                    return Err("Yamabiko 中转已退出".into());
                                }
                                query(&self.dir, false).map(|mut v| {
                                    if !crate::traffic::listener_owned(port, child.id()) {
                                        v["secure"] = json!(false)
                                    }
                                    v
                                })
                            } else {
                                Ok(json!({"running":true,"secure":true}))
                            };
                        state.map(|mut v| {
                            if !proxy_mode {
                                v["tunAddress"] = json!("172.30.255.1/30");
                            }
                            if v["secure"] == true {
                                match tun.connections(pid) {
                                    Ok(doc) => {
                                        tun.sample(doc, &mut v, self.details, self.monitor.live)
                                    }
                                    Err(e) => {
                                        // Never mix relay counters and sing-box counters.
                                        v["up"] = Value::Null;
                                        v["down"] = Value::Null;
                                        v["flowWarning"] = json!(e)
                                    }
                                }
                            }
                            v
                        })
                    }
                } else if sing {
                    let proxy = self.proxy.as_ref().unwrap();
                    let ready = crate::traffic::listener_owned(proxy.port, pid);
                    if !ready
                        && (proxy.address().is_some()
                            || self.started.elapsed() > Duration::from_secs(15))
                    {
                        return Err("sing-box 未能保持本机监听，请检查节点配置".into());
                    }
                    Ok(json!({"running":true,"secure":ready}))
                } else {
                    query(&self.dir, false)
                };
                let mut v = self.monitor.observe(result);
                v["statusMs"] = json!(t.elapsed().as_millis());
                v["elapsed"] = json!(self.started.elapsed().as_secs());
                if let Some(prev) = self.monitor.last.replace(t) {
                    v["gapMs"] = json!(t.duration_since(prev).as_millis());
                }
                if v["secure"] == true {
                    if let Some(proxy) = self.proxy.as_mut() {
                        if proxy.address().is_none()
                            && !proxy.detached
                            && !crate::traffic::listener_owned(proxy.port, pid)
                        {
                            v["secure"] = json!(false);
                            v["waiting"] = json!("等待核心代理端口");
                            return Ok(v);
                        }
                        proxy.activate()?;
                        if let Some(stats) = &proxy.stats {
                            stats.sample(&mut v)
                        }
                        v["proxyAddress"] = json!(proxy.address());
                        v["detached"] = json!(proxy.detached);
                    }
                    if self.discover {
                        self.lan.refresh();
                        v["lan"] = json!(self.lan.note);
                    }
                    if self.tun.is_none() && !sing && (self.details || self.monitor.live) {
                        let t = Instant::now();
                        let doc = fetch(&self.dir, "GET /flows");
                        v["flowMs"] = json!(t.elapsed().as_millis());
                        match doc {
                            Ok(doc) => {
                                if self.details {
                                    v["traffic"] = self.meter.collect(&doc);
                                }
                                if self.monitor.live {
                                    let mut dns = Value::Null;
                                    if self.proxy.is_none() && self.monitor.routes.mode != "global"
                                    {
                                        let t = Instant::now();
                                        match fetch(&self.dir, "GET /names") {
                                            Ok(d) => dns = d,
                                            Err(e) => v["dnsWarning"] = json!(e),
                                        }
                                        v["namesMs"] = json!(t.elapsed().as_millis());
                                    }
                                    v["routes"] = self.monitor.routes.collect(&doc, &dns);
                                }
                            }
                            Err(e) => v["flowWarning"] = json!(e),
                        }
                    }
                }
                // A very large optional snapshot must never break the IPC channel.
                if v.to_string().len() > 510000 {
                    v["traffic"] = Value::Null;
                    v["flowWarning"] = json!("用量快照超限")
                }
                if v.to_string().len() > 510000 {
                    v["paths"] = Value::Null;
                    v["routes"] = Value::Null;
                }
                Ok(v)
            }
        }
    }
}
impl Drop for Engine {
    fn drop(&mut self) {
        let _ = self.stop();
        let _ = fs::remove_dir_all(&self.dir);
    }
}
pub fn helper(pid: u32, proxy: bool) -> Result<()> {
    let mut pipe = windows::client(pid, proxy)?;
    let mut engine = Engine::new(proxy);
    while let Ok(cmd) = windows::recv::<Request>(&mut pipe) {
        let res = match &mut engine {
            Ok(e) => e.run(cmd),
            Err(e) => Err(e.clone()),
        };
        windows::send(&mut pipe, &res)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn timeout_does_not_stop() {
        let mut m = Monitor::default();
        struct Stalled;
        impl Read for Stalled {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from_raw_os_error(10060))
            }
        }
        for n in 1..=10 {
            let failure = read_response(Stalled).unwrap_err();
            let v = m.observe(Err(format!("GET /status · {failure}")));
            assert!(v["warning"].as_str().unwrap().contains("10060"));
            assert_eq!(v["running"], true);
            assert_eq!(v["failures"], n);
            assert!(v["secure"].is_null());
        }
        assert_eq!(m.observe(Ok(json!({"secure":true})))["secure"], true);
        assert_eq!(m.failures, 0);
        let s =
            read_response(&b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n{}trailer"[..]).unwrap();
        assert!(s.ends_with("{}"));
        assert!(read_response(&b"HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\n{}"[..]).is_err());
    }
    // Exercise the actual engine and the Windows local socket without a TUN,
    // system routing changes, remote hosts or real credentials.
    #[test]
    fn local_engine() {
        let dir = std::env::current_dir()
            .unwrap()
            .join("target")
            .join(format!("test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let mut e = Engine {
            dir,
            job: windows::job().unwrap(),
            process: None,
            started: Instant::now(),
            discover: false,
            details: false,
            lan: Default::default(),
            meter: Default::default(),
            proxy_helper: true,
            monitor: Default::default(),
            proxy: None,
            tun: None,
        };
        fs::write(e.dir.join("yamabiko.exe"), EXE).unwrap();
        let bind = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let cfg = profile::build_config(
            "tsubasa://testkey@127.0.0.1:15300?ip=10.9.0.2/24&paths=4&obfs=tls",
            "strict",
            &["example.com".into(), "=exact.example.org".into()],
            Some(bind.port()),
        )
        .unwrap();
        assert!(cfg.contains("socks-listen") && !cfg.contains("nodes ="));
        fs::write(e.dir.join("session.toml"), cfg).unwrap();
        let child = Command::new(e.dir.join("yamabiko.exe"))
            .current_dir(&e.dir)
            .args(["-config", "session.toml"])
            .env_remove("TSUBASA_PASSWORD")
            .spawn()
            .unwrap();
        windows::track(&e.job, &child).unwrap();
        e.process = Some(child);
        for _ in 0..60 {
            if let Ok(v) = query(&e.dir, false) {
                assert_eq!(v["secure"], false);
                assert!(v["up"].is_u64());
                // No traffic query failures may invalidate a healthy /status.
                let flows = fetch(&e.dir, "GET /flows").unwrap();
                assert!(flows["flows"].is_array());
                let status = e.run(Request::Status).unwrap();
                assert_eq!(status["running"], true);
                assert!(status["statusMs"].is_number());
                e.stop().unwrap();
                return;
            }
            sleep(Duration::from_millis(100))
        }
        panic!("no local control socket")
    }
}
