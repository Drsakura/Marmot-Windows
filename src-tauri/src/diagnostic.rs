//! Only allowlisted measurements and classifications reach disk. Never
//! serialize Request, raw stderr, /flows, paths, node names or exception text.
use crate::{core::Request, system_proxy, Result, Runtime};
use serde_json::{json, Value};
use std::{
    fs::{self, File},
    io::{BufRead, BufReader, Write},
    path::PathBuf,
    sync::mpsc::{sync_channel, Receiver},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tauri::Manager;

pub fn classify(line: &str) -> Option<&'static str> {
    let s = line.to_ascii_lowercase();
    for (hint, label) in [
        ("10060", "超时 10060"),
        ("10061", "拒绝连接 10061"),
        ("10054", "连接重置 10054"),
        ("10048", "端口占用 10048"),
        ("10051", "网络不可达 10051"),
        ("10065", "主机不可达 10065"),
        ("10013", "系统拒绝访问 10013"),
        ("handshake", "握手"),
        ("i/o timeout", "读写超时"),
        ("timeout", "超时"),
        ("timed out", "超时"),
        ("no answer", "未收到响应"),
        ("retrying", "重试中"),
        ("reconnect", "重连"),
        ("closed", "连接关闭"),
        ("refused", "拒绝连接"),
        ("reset by peer", "对端重置"),
        ("unreachable", "不可达"),
        ("permission denied", "权限不足"),
        ("access is denied", "权限不足"),
        ("address already in use", "端口占用"),
        ("no such host", "域名解析失败"),
        ("control plane at", "控制接口就绪"),
        ("socks5/http inbound", "代理监听就绪"),
        ("streams:", "流传输"),
        ("wintun", "Wintun"),
        ("names desk", "DNS 分流"),
        ("stopping", "正在退出"),
        ("failed", "执行失败"),
        ("error", "错误"),
        ("fatal", "致命错误"),
    ] {
        if s.contains(hint) {
            return Some(label);
        }
    }
    None
}
pub fn summary(line: &str) -> String {
    let s = line.to_ascii_lowercase();
    let mut parts = Vec::new();
    for (keyword, word) in [
        ("handshake", "握手"),
        ("udp", "UDP"),
        ("timeout", "超时"),
        ("retrying", "重试中"),
        ("failed", "失败"),
    ] {
        if s.contains(keyword) {
            parts.push(word)
        }
    }
    if let Some(kind) = classify(line) {
        if !parts.contains(&kind) {
            parts.push(kind)
        }
    }
    parts.join(" ")
}
pub fn drain(stderr: std::process::ChildStderr) -> Receiver<String> {
    let (tx, rx) = sync_channel(48);
    std::thread::spawn(move || {
        for line in BufReader::new(stderr)
            .split(b'\n')
            .map_while(std::result::Result::ok)
        {
            let safe = summary(&String::from_utf8_lossy(&line));
            if !safe.is_empty() {
                let _ = tx.try_send(safe);
            }
        }
    });
    rx
}
fn stamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
fn file() -> Result<PathBuf> {
    Ok(system_proxy::root()?.join("diagnostics.jsonl"))
}
#[derive(Default)]
pub struct Trace {
    last: Option<Instant>,
    state: String,
    session: u64,
    nodes: Vec<u64>,
    salt: std::collections::hash_map::RandomState,
    node: usize,
    net: Option<Option<(u32, u32)>>,
    last_net: Option<Instant>,
}
fn number(v: &Value) -> Value {
    if v.is_number() {
        v.clone()
    } else {
        Value::Null
    }
}
fn event(r: &Request, result: &Result<Value>, t: Duration) -> Value {
    let op = match r {
        Request::Start { .. } => "start",
        Request::Stop { .. } => "stop",
        Request::Ready => "speed-check",
        Request::Status => "status",
        Request::Restore => "restore",
    };
    let mut row = json!({"utc_ms":stamp(),"version":env!("CARGO_PKG_VERSION"),"op":op,"elapsed_ms":t.as_millis()});
    if let Request::Stop { cause } = r {
        row["cause"] = json!(cause)
    }
    if let Request::Start {
        mode,
        ai,
        proxy,
        details,
        lan,
        link,
        preset,
        rules,
        ..
    } = r
    {
        row["mode"] = json!(match mode.as_str() {
            "strict" => "strict",
            "smart" => "smart",
            "global" => "global",
            _ => "invalid",
        });
        row["inbound"] = json!(if *proxy { "system" } else { "tun" });
        row["ai"] = json!(ai);
        row["preset"] = json!(preset);
        row["engine"] = json!(if crate::singbox::supports(link) {
            "sing-box"
        } else if *ai || (mode == "strict" && (*preset || rules.iter().any(|r| r.enabled))) {
            "sing-box+yamabiko"
        } else {
            "yamabiko"
        });
        row["details"] = json!(details);
        row["lan"] = json!(lan);
        if let Ok(n) = crate::profile::parse(link) {
            row["paths"] = json!(n.paths);
            row["fec"] = json!(n.fec);
        }
    }
    match result {
        Err(e) => {
            let category = if e.contains("助手") {
                "helper"
            } else if e.contains("代理") {
                "system-proxy"
            } else {
                "command"
            };
            row["failure"] = json!(category);
            row["error"] = json!(classify(e).unwrap_or("请求失败"));
        }
        Ok(v) => {
            for k in ["running", "secure", "detached"] {
                if let Some(b) = v[k].as_bool() {
                    row[k] = json!(b)
                }
            }
            for k in [
                "up",
                "down",
                "rtt",
                "loss",
                "elapsed",
                "statusMs",
                "failures",
                "exitCode",
                "flowMs",
                "namesMs",
                "gapMs",
                "delivered",
                "recovered",
            ] {
                if v[k].is_number() {
                    row[k] = number(&v[k]);
                }
            }
            for k in [
                "warning",
                "flowWarning",
                "dnsWarning",
                "waiting",
                "coreEvents",
                "stopReason",
            ] {
                // These fields are constructed by the helper from fixed labels, never raw core text.
                if !v[k].is_null() {
                    row[k] = v[k].clone()
                }
            }
            if let Some(p) = v["paths"].as_array() {
                row["paths"]=Value::Array(p.iter().take(16).map(|x|json!({"id":number(&x["id"]),"rtt":number(&x["rtt_ms"]),"active":x["active"]==true,"dead":x["dead"]==true,"sent":number(&x["sent"]),"received":number(&x["received"]),"loss":number(&x["loss"]),"loss_in":number(&x["loss_in"]),"active_in":x["active_in"]==true})).collect());
            }
            if v["routes"]["count"].is_number() {
                row["flows"] = number(&v["routes"]["count"])
            }
            if let Some(events) = v["routes"]["events"].as_array() {
                let via = events.iter().filter(|x| x[0] == "proxy").count();
                row["newProxy"] = json!(via);
                row["newDirect"] = json!(events.len() - via);
                row["skipped"] = number(&v["routes"]["skipped"]);
            }
        }
    }
    row
}
impl Trace {
    pub fn record(&mut self, r: &Request, result: &Result<Value>, t: Duration) {
        let mut row = event(r, result, t);
        if let Request::Start { link, .. } = r {
            use std::hash::BuildHasher;
            self.session = stamp().saturating_sub(t.as_millis() as u64);
            let token = self.salt.hash_one(link);
            self.node = if let Some(n) = self.nodes.iter().position(|v| *v == token) {
                n + 1
            } else {
                self.nodes.push(token);
                self.nodes.len()
            };
        }
        row["nodeSlot"] = json!(self.node);
        row["sessionStartMs"] = json!(self.session);
        if matches!(r, Request::Start { .. })
            || self
                .last_net
                .is_none_or(|i| i.elapsed() >= Duration::from_secs(10))
        {
            let now = crate::lan::physical_route();
            if self.net.is_some_and(|old| old != now) {
                row["networkChanged"] = json!(true)
            }
            self.net = Some(now);
            self.last_net = Some(Instant::now());
        }
        let mut dead = 0u64;
        if let Some(paths) = row["paths"].as_array() {
            for (i, p) in paths.iter().enumerate() {
                if p["dead"] == true {
                    dead |= 1 << i;
                }
            }
        }
        let state = format!("{}:{}:{dead}", row["running"], row["secure"]);
        if matches!(r, Request::Status)
            && state == self.state
            && t.as_millis() < 1000
            && row["gapMs"].as_u64().unwrap_or(0) < 5000
            && [
                "networkChanged",
                "failure",
                "warning",
                "dnsWarning",
                "flowWarning",
                "coreEvents",
                "waiting",
            ]
            .iter()
            .all(|k| row[*k].is_null())
            && self
                .last
                .is_some_and(|last| last.elapsed() < Duration::from_secs(10))
        {
            return;
        }
        self.last = Some(Instant::now());
        self.state = state;
        let Ok(path) = file() else { return };
        if fs::metadata(&path).is_ok_and(|m| m.len() >= 1_048_576) {
            if fs::rename(&path, path.with_extension("previous")).is_err() {
                return;
            }
        }
        if let Ok(mut f) = File::options().create(true).append(true).open(path) {
            let _ = writeln!(f, "{row}");
        }
    }
}
#[tauri::command]
pub fn export_diagnostics(app: tauri::AppHandle, state: tauri::State<Runtime>) -> Result<String> {
    let _guard = state.trace.lock().map_err(|_| "日志忙")?;
    let path = file()?;
    let dest = app
        .path()
        .download_dir()
        .map_err(|e| e.to_string())?
        .join(format!("Tuboshu-diagnostics-{}.txt", stamp()));
    let mut output = File::create_new(&dest).map_err(|e| e.to_string())?;
    writeln!(
        output,
        "Tuboshu {} | Yamabiko 310.34 | Windows x64 | UTC milliseconds",
        env!("CARGO_PKG_VERSION")
    )
    .map_err(|e| e.to_string())?;
    for p in [path.with_extension("previous"), path] {
        match File::open(p) {
            Ok(mut f) => {
                std::io::copy(&mut f, &mut output).map_err(|e| e.to_string())?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(dest.to_string_lossy().into_owned())
}
#[test]
fn no_identifiers() {
    let v = json!({"secure":true,"routes":{"events":[["proxy","secret.exe"]]},"delivered":250,"recovered":15,"paths":[{"address":"secret.example","rtt_ms":8,"loss_in":0.052,"loss":0.1}],"waiting":summary("handshake: read udp secret.example i/o timeout (retrying)")});
    let line = event(&Request::Status, &Ok(v), Duration::from_secs(2)).to_string();
    let sample: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(sample["recovered"], 15);
    assert_eq!(sample["delivered"], 250);
    assert_eq!(sample["paths"][0]["loss_in"], 0.052);
    assert!(!line.contains("secret") && line.contains("超时") && line.contains("2000"));
}
