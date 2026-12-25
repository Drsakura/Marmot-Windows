use crate::{profile, windows, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs::{self, File},
    io::{Read, Write},
    net::TcpStream,
    os::windows::{io::FromRawSocket, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::OnceLock,
    thread::sleep,
    time::{Duration, Instant},
};
use windows_sys::Win32::Networking::WinSock::*;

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
    },
    Stop,
    Status,
}
const EXE: &[u8] = include_bytes!("../../engine/yamabiko.exe");
const DLL: &[u8] = include_bytes!("../../engine/wintun.dll");

// HTTP/1.0 avoids chunked responses. The socket is only accessible inside
// the ACL-protected working directory, never exposed on a localhost TCP port.
fn fetch(dir: &Path, line: &str) -> Result<Value> {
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
            return Err("等待核心控制接口".into());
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
    let mut response = String::new();
    stream
        .take(2_000_000)
        .read_to_string(&mut response)
        .map_err(|e| e.to_string())?;
    let (h, b) = response.split_once("\r\n\r\n").ok_or("控制接口无响应")?;
    if !h.starts_with("HTTP/1.0 200") && !h.starts_with("HTTP/1.1 200") {
        return Err("控制请求失败".into());
    }
    if quit {
        return Ok(Value::Null);
    }
    let obj: Value = serde_json::from_str(b).map_err(|_| "无法解析核心状态")?;
    Ok(obj)
}
fn query(dir: &Path, quit: bool) -> Result<Value> {
    if quit {
        return fetch(dir, "POST /quit");
    }
    let obj = fetch(dir, "GET /status")?;
    let s = &obj["stats"];
    Ok(
        json!({"running":true,"secure":s["secured"]==true && obj["waiting"].is_null(),
        "up":s["bytes_up"],"down":s["bytes_down"],"rtt":s["rtt_ms"],"loss":s["loss_pct"],"paths":obj["paths"]}),
    )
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
}
impl Engine {
    fn new() -> Result<Self> {
        let job = windows::job()?;
        let dir = windows::private_dir()?;
        let s = Self {
            dir,
            job,
            process: None,
            started: Instant::now(),
            discover: false,
            details: false,
            lan: Default::default(),
            meter: Default::default(),
        };
        fs::write(s.dir.join("yamabiko.exe"), EXE)
            .and_then(|_| fs::write(s.dir.join("wintun.dll"), DLL))
            .map_err(|e| e.to_string())?;
        Ok(s)
    }
    fn clean(&self) {
        for name in ["session.toml", "core.sock", "names.cache", "names.key"] {
            let _ = fs::remove_file(self.dir.join(name));
        }
    }
    fn stop(&mut self) -> Result<Value> {
        self.lan.clear();
        self.meter.reset();
        if let Some(child) = self.process.as_mut() {
            let start = Instant::now();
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
        self.clean();
        Ok(json!({"running":false}))
    }
    fn run(&mut self, request: Request) -> Result<Value> {
        match request {
            Request::Stop => self.stop(),
            Request::Start {
                link,
                mode,
                direct,
                lan,
                details,
            } => {
                let config = profile::config(&link, &mode, &direct)?;
                self.stop()?;
                fs::write(self.dir.join("session.toml"), config).map_err(|e| e.to_string())?;
                let mut p = Command::new(self.dir.join("yamabiko.exe"))
                    .current_dir(&self.dir)
                    .args(["-config", "session.toml"])
                    .creation_flags(0x08000000)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .env_remove("TSUBASA_PASSWORD")
                    .spawn()
                    .map_err(|e| format!("核心启动失败：{e}"))?;
                if let Err(e) = windows::track(&self.job, &p) {
                    let _ = p.kill();
                    let _ = p.wait();
                    return Err(e);
                }
                self.started = Instant::now();
                self.discover = lan;
                self.details = details;
                self.process = Some(p);
                Ok(json!({"running":true,"secure":false}))
            }
            Request::Status => {
                let Some(p) = self.process.as_mut() else {
                    return Ok(json!({"running":false}));
                };
                if let Some(exit) = p.try_wait().map_err(|e| e.to_string())? {
                    self.process = None;
                    self.lan.clear();
                    self.meter.reset();
                    self.clean();
                    return Err(format!(
                        "核心已退出（{exit}），请检查 TUN 权限、网卡占用和节点参数"
                    ));
                }
                match query(&self.dir, false) {
                    Ok(mut v) => {
                        if v["secure"] == true {
                            if self.discover {
                                self.lan.refresh();
                                v["lan"] = json!(self.lan.note);
                            }
                            // Flow collection is optional. Failure here must never tear down a tunnel.
                            if self.details {
                                if let Ok(doc) = fetch(&self.dir, "GET /flows") {
                                    v["traffic"] = self.meter.collect(&doc);
                                }
                            }
                        }
                        Ok(v)
                    }
                    Err(_) if self.started.elapsed() < Duration::from_secs(12) => {
                        Ok(json!({"running":true,"secure":false}))
                    }
                    Err(e) => Err(e),
                }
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
pub fn helper(pid: u32) -> Result<()> {
    let mut pipe = windows::client(pid)?;
    let mut engine = Engine::new();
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
        };
        fs::write(e.dir.join("yamabiko.exe"), EXE).unwrap();
        let cfg = profile::config(
            "tsubasa://testkey@127.0.0.1:15300?ip=10.9.0.2/24&paths=4&obfs=tls",
            "strict",
            &["example.com".into(), "=exact.example.org".into()],
        )
        .unwrap();
        let bind = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        // Only adapter mode supports nodes. Exercise the same HTTP socket
        // and routing options via the core's legacy single-server SOCKS form.
        let cfg=format!("password = \"testkey\"\nexits = [\"current=127.0.0.1:15300\"]\nsocks-listen = \"{bind}\"\n{}",cfg.lines().skip(3).collect::<Vec<_>>().join("\n"));
        fs::write(e.dir.join("session.toml"), cfg).unwrap();
        let child = Command::new(e.dir.join("yamabiko.exe"))
            .current_dir(&e.dir)
            .args(["-config", "session.toml"])
            .spawn()
            .unwrap();
        windows::track(&e.job, &child).unwrap();
        e.process = Some(child);
        for _ in 0..60 {
            if let Ok(v) = query(&e.dir, false) {
                assert_eq!(v["secure"], false);
                assert!(v["up"].is_u64());
                // No traffic query failures may invalidate a healthy /status.
                let _ = fetch(&e.dir, "GET /flows");
                e.stop().unwrap();
                return;
            }
            sleep(Duration::from_millis(100))
        }
        panic!("no local control socket")
    }
}
