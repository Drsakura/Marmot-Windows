//! Build only known outbound fields. Subscription content is never a core config.
use crate::{
    profile::{self, Node},
    Result,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use percent_encoding::percent_decode_str;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    net::{TcpStream, ToSocketAddrs},
    path::PathBuf,
    time::{Duration, Instant},
};
use url::Url;

pub fn supports(link: &str) -> bool {
    link.starts_with("vless://") || link.starts_with("trojan://") || crate::protocol::supports(link)
}
pub fn node(link: &str) -> Result<Node> {
    if supports(link) {
        Ok(parse(link)?.0)
    } else {
        profile::parse(link)
    }
}
fn decoded(s: &str) -> Result<String> {
    let value = percent_decode_str(s)
        .decode_utf8()
        .map_err(|_| "链接编码无效")?;
    if value.chars().any(char::is_control) {
        return Err("链接含控制字符".into());
    }
    Ok(value.into_owned())
}
pub(crate) fn parse(link: &str) -> Result<(Node, Value)> {
    if !supports(link)
        || link.len() > 4096
        || link.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("需要完整的节点链接".into());
    }
    if crate::protocol::supports(link) {
        return crate::protocol::parse(link);
    }
    let url = Url::parse(link).map_err(|_| "链接格式无效")?;
    let vless = url.scheme() == "vless";
    let host = url
        .host_str()
        .ok_or("缺少服务器地址")?
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    if host.parse::<std::net::IpAddr>().is_err()
        && (host.len() > 253
            || host.split('.').any(|p| {
                p.is_empty()
                    || p.len() > 63
                    || !p.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            }))
    {
        return Err("服务器地址无效".into());
    }
    let port = url.port().filter(|n| *n > 0).ok_or("缺少有效端口")?;
    let credential = decoded(url.username())?;
    if credential.is_empty() || url.password().is_some() || !matches!(url.path(), "" | "/") {
        return Err("请检查凭据及链接路径".into());
    }
    let mut params = HashMap::new();
    for (k, v) in url.query_pairs() {
        if !matches!(
            k.as_ref(),
            "security"
                | "sni"
                | "fp"
                | "pbk"
                | "sid"
                | "spx"
                | "type"
                | "flow"
                | "encryption"
                | "host"
                | "path"
                | "serviceName"
                | "alpn"
                | "headerType"
                | "allowInsecure"
                | "insecure"
                | "mode"
        ) || v.chars().any(char::is_control)
            || params.insert(k.into_owned(), v.into_owned()).is_some()
        {
            return Err("含不支持或重复的参数".into());
        }
    }
    let get = |k: &str| params.get(k).map(String::as_str).unwrap_or("");
    for key in ["allowInsecure", "insecure"] {
        if !matches!(get(key), "" | "0" | "false") {
            return Err("不支持跳过证书验证".into());
        }
    }
    let mut out = json!({"type":url.scheme(),"tag":"proxy","server":host,"server_port":port});
    let transport = match get("type") {
        "" | "tcp" | "raw" if matches!(get("headerType"), "" | "none") => "TCP",
        "ws" => {
            let mut ws = json!({"type":"ws","path":get("path")});
            if !get("host").is_empty() {
                ws["headers"] = json!({"Host":get("host")})
            }
            out["transport"] = ws;
            "WS"
        }
        "grpc" if matches!(get("mode"), "" | "gun") => {
            out["transport"] = json!({"type":"grpc","service_name":get("serviceName")});
            "gRPC"
        }
        _ => return Err("仅支持 TCP、WS 和 gRPC 传输".into()),
    };
    let security = match get("security") {
        "reality" if vless => "Reality",
        "tls" => "TLS",
        "" if !vless => "TLS",
        "" | "none" if vless => "无",
        _ => return Err("不支持此安全配置".into()),
    };
    if security != "无" {
        let mut tls = json!({"enabled":true});
        if !get("sni").is_empty() {
            tls["server_name"] = json!(get("sni"))
        }
        if !get("alpn").is_empty() {
            tls["alpn"] = json!(get("alpn").split(',').collect::<Vec<_>>())
        }
        let fp = get("fp");
        if !fp.is_empty() || security == "Reality" {
            if !matches!(
                fp,
                "" | "chrome"
                    | "firefox"
                    | "edge"
                    | "safari"
                    | "ios"
                    | "android"
                    | "random"
                    | "randomized"
            ) {
                return Err("不支持此 TLS 指纹".into());
            }
            tls["utls"] = json!({"enabled":true,"fingerprint":if fp.is_empty(){"chrome"}else{fp}});
        }
        if security == "Reality" {
            let sid = get("sid");
            if get("sni").is_empty()
                || URL_SAFE_NO_PAD
                    .decode(get("pbk"))
                    .map_or(true, |b| b.len() != 32)
                || sid.len() > 16
                || sid.len() % 2 != 0
                || !sid.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err("请检查 Reality 的 SNI、公钥和短 ID".into());
            }
            tls["reality"] = json!({"enabled":true,"public_key":get("pbk"),"short_id":sid});
        }
        out["tls"] = tls;
    }
    if security != "Reality" && (!get("pbk").is_empty() || !get("sid").is_empty()) {
        return Err("Reality 参数与安全类型不符".into());
    }
    if vless {
        if credential.len() != 36
            || !credential.bytes().enumerate().all(|(i, c)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    c == b'-'
                } else {
                    c.is_ascii_hexdigit()
                }
            })
        {
            return Err("VLESS UUID 无效".into());
        }
        if !matches!(get("encryption"), "" | "none") {
            return Err("不支持该 VLESS 加密选项".into());
        }
        out["uuid"] = json!(credential);
        if !get("flow").is_empty() {
            if get("flow") != "xtls-rprx-vision" || transport != "TCP" || security == "无" {
                return Err("不支持此 flow 或传输组合".into());
            }
            out["flow"] = json!(get("flow"));
        }
    } else {
        out["password"] = json!(credential)
    }
    let name = decoded(url.fragment().unwrap_or(""))?;
    Ok((
        Node {
            link: link.into(),
            name: if name.trim().is_empty() {
                host.clone()
            } else {
                name.trim().into()
            },
            host,
            port,
            protocol: if vless { "VLESS" } else { "Trojan" }.into(),
            transport: transport.into(),
            tls: security.into(),
            group: String::new(),
            ip: String::new(),
            paths: 0,
            fec: false,
            obfs: String::new(),
        },
        out,
    ))
}

pub fn config(link: &str, mode: &str, direct: &[String], port: u16) -> Result<String> {
    if !matches!(mode, "strict" | "global") {
        return Err("系统代理不支持智能分流".into());
    }
    profile::direct_rules(mode, direct)?;
    let (_, out) = parse(link)?;
    Ok(
        crate::protocol::finish(json!({"log":{"level":"warn","timestamp":false},
        "inbounds":[{"type":"http","listen":"127.0.0.1","listen_port":port}],
        "outbounds":[out],"route":{"final":"proxy"}}))
        .to_string(),
    )
}

pub fn binary() -> Result<Vec<u8>> {
    let path = std::env::current_exe()
        .map_err(|_| "无法确定程序目录")?
        .with_file_name("sing-box.exe");
    verified(path)
}
pub(crate) fn verified(path: PathBuf) -> Result<Vec<u8>> {
    let error = "请将官方 sing-box 1.14.11 Windows amd64 的 sing-box.exe 放在 Tuboshu.exe 旁";
    let bytes = fs::read(path).map_err(|_| error)?;
    if format!("{:x}", Sha256::digest(&bytes))
        != "221a7ecb4e3caa723f77976ed4e085d625f54d776d1425492aeef4a90cb814d6"
    {
        return Err("sing-box 文件校验失败，请使用官方 1.14.11 Windows amd64".into());
    }
    Ok(bytes)
}
#[tauri::command]
pub async fn check_core() -> Result<()> {
    tauri::async_runtime::spawn_blocking(|| binary().map(drop))
        .await
        .map_err(|_| "无法检查核心")?
}
#[tauri::command]
pub async fn tcp_delay(link: String) -> Result<u128> {
    tauri::async_runtime::spawn_blocking(move || {
        let n = parse(&link)?.0;
        if matches!(n.transport.as_str(), "UDP" | "QUIC") {
            return Err("此协议不支持 TCP 建连测试".into());
        }
        let addrs = (n.host.as_str(), n.port)
            .to_socket_addrs()
            .map_err(|_| "无法解析服务器地址")?;
        for addr in addrs.take(3) {
            let t = Instant::now();
            if TcpStream::connect_timeout(&addr, Duration::from_secs(3)).is_ok() {
                return Ok(t.elapsed().as_millis().max(1));
            }
        }
        Err("TCP 连接失败".into())
    })
    .await
    .map_err(|_| "延迟测试失败")?
}
#[cfg(test)]
mod tests {
    use super::*;
    const V:&str="vless://00000000-1111-2222-3333-444444444444@example.org:443?encryption=none&security=tls&type=ws&host=web.example&path=%2Fdemo#HK";
    #[test]
    fn local_singbox() {
        use std::{
            io::{BufRead, BufReader, Read, Write},
            net::TcpListener,
            process::{Child, Command, Stdio},
        };
        let src = PathBuf::from("../.tools/sing-box-1.14.11-windows-amd64/sing-box.exe");
        if !src.exists() {
            eprintln!("optional sing-box binary absent");
            return;
        }
        let exe = src.canonicalize().unwrap();
        verified(exe.clone()).unwrap();
        let dir = std::env::current_dir()
            .unwrap()
            .join("target")
            .join(format!("test-sing-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        struct Running(Child);
        impl Drop for Running {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let start = |name: &str, cfg: String, port: u16| {
            fs::write(dir.join(name), cfg).unwrap();
            let p = Running(
                Command::new(&exe)
                    .current_dir(&dir)
                    .args(["run", "-c", name])
                    .stdout(Stdio::null())
                    .spawn()
                    .unwrap(),
            );
            for _ in 0..100 {
                if crate::traffic::listener_owned(port, p.0.id()) {
                    return p;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            panic!("missing loopback listener");
        };
        let real = format!(
            "{}?security=reality&sni=test.example&pbk={}&sid=abcd&flow=xtls-rprx-vision",
            V.split('?').next().unwrap(),
            URL_SAFE_NO_PAD.encode([1; 32])
        );
        for link in [
            V,
            &real,
            "trojan://test@127.0.0.1:443?type=grpc&serviceName=demo",
        ] {
            fs::write(
                dir.join("check.json"),
                config(link, "global", &[], 19000).unwrap(),
            )
            .unwrap();
            assert!(Command::new(&exe)
                .current_dir(&dir)
                .args(["check", "-c", "check.json"])
                .status()
                .unwrap()
                .success());
        }
        for (url, ai) in [
            (V, false),
            (&real, true),
            (
                "trojan://test@127.0.0.1:443?type=grpc&serviceName=demo",
                true,
            ),
            ("tsubasa://test@192.0.2.1:443?ip=10.9.0.2/24", true),
        ] {
            let tun = crate::tun::Session::new(!supports(url)).unwrap();
            let cfg = tun
                .config(
                    url,
                    if ai { "global" } else { "strict" },
                    &["example.com".into(), "=demo.test".into()],
                    ai,
                    true,
                )
                .unwrap();
            fs::write(dir.join("check.json"), cfg.to_string()).unwrap();
            assert!(Command::new(&exe)
                .current_dir(&dir)
                .args(["check", "-c", "check.json"])
                .status()
                .unwrap()
                .success());
        }
        let bind = || TcpListener::bind("127.0.0.1:0").unwrap();
        // Validate the bundled profile with a real HTTP listener and a local
        // destination. The proxy endpoint is deliberately unreachable.
        {
            let local = bind();
            let port = local.local_addr().unwrap().port();
            let mut session = crate::tun::Session::new(false).unwrap();
            session.set_policy(&[], Some(port)).unwrap();
            session.preset = true;
            let config = session
                .config("socks5://127.0.0.1:1", "strict", &[], false, true)
                .unwrap();
            drop(local);
            let _child = start("client.json", config.to_string(), port);
            let origin = bind();
            let addr = origin.local_addr().unwrap();
            let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(4)))
                .unwrap();
            write!(
                client,
                "GET http://{addr}/local HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            origin.set_nonblocking(true).unwrap();
            let until = Instant::now() + Duration::from_secs(4);
            let mut peer = loop {
                if let Ok((s, _)) = origin.accept() {
                    break s;
                }
                assert!(Instant::now() < until, "local route failed");
                std::thread::sleep(Duration::from_millis(10));
            };
            peer.set_nonblocking(false).unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
            let mut line = String::new();
            BufReader::new(&peer).read_line(&mut line).unwrap();
            assert!(line.starts_with("GET /local "));
            peer.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .unwrap();
            let mut result = String::new();
            BufReader::new(client).read_line(&mut result).unwrap();
            assert!(result.contains("204"));
        }
        let origin = bind();
        let listen = bind();
        let local = bind();
        let remote = listen.local_addr().unwrap().port();
        let port = local.local_addr().unwrap().port();
        drop(listen);
        let server=start("server.json",json!({"log":{"level":"warn"},"inbounds":[{"type":"vless","listen":"127.0.0.1","listen_port":remote,"users":[{"uuid":"00000000-1111-2222-3333-444444444444"}]}],"outbounds":[{"type":"direct"}]}).to_string(),remote);
        drop(local);
        let link = format!(
            "vless://00000000-1111-2222-3333-444444444444@127.0.0.1:{remote}?security=none"
        );
        // Test the real TUN policy and controller with an HTTP loopback
        // inbound instead of creating a network adapter or changing routes.
        let mut tun = crate::tun::Session::new(false).unwrap();
        let mut cfg = tun.config(&link, "global", &[], false, true).unwrap();
        cfg["inbounds"] = json!([{"type":"http","listen":"127.0.0.1","listen_port":port}]);
        cfg["route"]["auto_detect_interface"] = json!(false);
        let client = start("client.json", cfg.to_string(), port);
        let bridge = crate::bridge::Bridge::start(port, None).unwrap();
        let mut c = BufReader::new(TcpStream::connect(("127.0.0.1", bridge.port)).unwrap());
        c.get_ref()
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let addr = origin.local_addr().unwrap();
        write!(
            c.get_mut(),
            "CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n"
        )
        .unwrap();
        let mut header = String::new();
        while !header.ends_with("\r\n\r\n") {
            assert!(c.read_line(&mut header).unwrap() > 0)
        }
        assert!(header.starts_with("HTTP/1.1 200"));
        c.get_mut().write_all(b"hello").unwrap();
        origin.set_nonblocking(true).unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        let mut peer = loop {
            if let Ok((s, _)) = origin.accept() {
                break s;
            }
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(10))
        };
        peer.set_nonblocking(false).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut bytes = [0; 5];
        peer.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"hello");
        peer.write_all(b"world").unwrap();
        c.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"world");
        let doc = tun.connections(client.0.id()).unwrap();
        let mut response = json!({});
        tun.sample(doc, &mut response, true, true);
        assert_eq!(response["routes"]["events"][0][0], "proxy");
        assert!(response["up"].as_u64().unwrap() >= 5);
        assert!(response["down"].as_u64().unwrap() >= 5);
        drop((bridge, client, server));
        // Exercise the actual AI sniff/reject rules on an ephemeral port.
        // An ordinary datagram is the positive control on the same route.
        use std::net::UdpSocket;
        let udp = || UdpSocket::bind("127.0.0.1:0").unwrap();
        let sink = udp();
        let target = sink.local_addr().unwrap().port();
        let guard = udp();
        let ingress = guard.local_addr().unwrap();
        let dns_port = udp().local_addr().unwrap();
        drop(guard);
        let api = bind().local_addr().unwrap().port();
        let policy = tun.config(V, "global", &[], true, false).unwrap();
        let cfg = json!({
            "log":{"level":"warn"},
            "inbounds":[
                {"type":"http","listen":"127.0.0.1","listen_port":api},
                {"type":"direct","listen":"127.0.0.1","listen_port":ingress.port(),"network":"udp","override_address":"127.0.0.1","override_port":target},
                {"type":"direct","listen":"127.0.0.1","listen_port":dns_port.port(),"network":"udp","override_address":"127.0.0.1","override_port":53}
            ],
            "dns":{"servers":[{"type":"hosts","tag":"remote","predefined":{"test.invalid":["192.0.2.7"]}}],"final":"remote"},
            "outbounds":[{"type":"direct","tag":"proxy"}],
            "route":{"rules":policy["route"]["rules"],"final":"proxy"}
        });
        let udp_core = start("client.json", cfg.to_string(), api);
        let stun = udp();
        let normal = udp();
        let binding_request = [
            0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
        ];
        stun.send_to(&binding_request, ingress).unwrap();
        normal.send_to(b"ordinary datagram", ingress).unwrap();
        sink.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut bytes = [0u8; 100];
        let len = sink.recv(&mut bytes).unwrap();
        assert_eq!(&bytes[..len], b"ordinary datagram");
        sink.set_read_timeout(Some(Duration::from_millis(650)))
            .unwrap();
        assert!(
            matches!(sink.recv(&mut bytes),Err(e) if matches!(e.kind(),std::io::ErrorKind::TimedOut|std::io::ErrorKind::WouldBlock))
        );
        // A synthetic query to port 53 must reach sing-box DNS. The hosts
        // backend guarantees the answer is local and doesn't query public DNS.
        let dns = udp();
        dns.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        dns.send_to(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04test\x07invalid\x00\x00\x01\x00\x01",dns_port).unwrap();
        let n = dns.recv(&mut bytes).unwrap();
        assert_eq!(&bytes[0..2], &[0x12, 0x34]);
        assert!(bytes[..n].windows(4).any(|s| s == [192, 0, 2, 7]));
        drop(udp_core);
        // Real HY2 handshake with an ephemeral loopback certificate. Only
        // this test client trusts it. No OS certificate store or routes change.
        let pair = Command::new(&exe)
            .args(["generate", "tls-keypair", "localhost"])
            .output()
            .unwrap();
        assert!(pair.status.success());
        let pem = String::from_utf8(pair.stdout).unwrap();
        let split = pem.find("-----BEGIN CERTIFICATE-----").unwrap();
        let (key, cert) = pem.split_at(split);
        let quic = udp().local_addr().unwrap().port();
        let health = bind().local_addr().unwrap().port();
        let service = start(
            "server.json",
            json!({
                "log":{"level":"error"},
                "inbounds":[
                    {"type":"hysteria2","listen":"127.0.0.1","listen_port":quic,
                     "users":[{"password":"example@pass"}],
                     "obfs":{"type":"salamander","password":"demo"},
                     "tls":{"enabled":true,"certificate":cert,"key":key}},
                    {"type":"http","listen":"127.0.0.1","listen_port":health}
                ],
                "outbounds":[{"type":"direct"}]
            })
            .to_string(),
            health,
        );
        let hy2=format!("hy2://example%40pass@127.0.0.1:{quic}?sni=localhost&obfs=salamander&obfs-password=demo");
        let local = bind().local_addr().unwrap().port();
        let mut session = crate::tun::Session::new(false).unwrap();
        let rule = |action: &str, value: &str| crate::policy::Rule {
            action: action.into(),
            kind: "cidr".into(),
            enabled: true,
            value: value.into(),
        };
        session
            .set_policy(
                &[
                    crate::policy::Rule {
                        kind: "domain".into(),
                        ..rule("reject", "deny.example.test")
                    },
                    crate::policy::Rule {
                        kind: "suffix".into(),
                        ..rule("direct", "example.test")
                    },
                    rule("proxy", "127.0.0.1"),
                    rule("reject", "127.0.0.0/8"),
                ],
                Some(local),
            )
            .unwrap();
        let mut cfg = session.config(&hy2, "strict", &[], false, true).unwrap();
        cfg["outbounds"][0]["tls"]["certificate"] = json!(cert);
        cfg["dns"] = json!({"servers":[{"type":"hosts","tag":"remote","predefined":{
            "allow.example.test":["127.0.0.1"],"deny.example.test":["127.0.0.1"]
        }}],"final":"remote"});
        let hy_client = start("client.json", cfg.to_string(), local);
        let mut stream = BufReader::new(TcpStream::connect(("127.0.0.1", local)).unwrap());
        stream
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(
            stream.get_mut(),
            "CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n"
        )
        .unwrap();
        let mut header = String::new();
        while !header.ends_with("\r\n\r\n") {
            assert!(stream.read_line(&mut header).unwrap() > 0)
        }
        assert!(header.starts_with("HTTP/1.1 200"));
        stream.get_mut().write_all(b"hello").unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        let mut target = loop {
            if let Ok((socket, _)) = origin.accept() {
                break socket;
            }
            assert!(Instant::now() < until, "HY2 loopback timeout");
            std::thread::sleep(Duration::from_millis(10));
        };
        target.set_nonblocking(false).unwrap();
        target
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut payload = [0; 5];
        target.read_exact(&mut payload).unwrap();
        assert_eq!(&payload, b"hello");
        target.write_all(b"world").unwrap();
        stream.read_exact(&mut payload).unwrap();
        assert_eq!(&payload, b"world");
        let mut snapshot = json!({});
        session.sample(
            session.connections(hy_client.0.id()).unwrap(),
            &mut snapshot,
            true,
            true,
        );
        assert_eq!(snapshot["routes"]["events"][0][0], "proxy");
        // With the HY2 server shut down, only the direct suffix can reach
        // this local origin. The higher priority exact rejection still wins.
        drop((target, stream, service));
        let connect = |domain: &str| {
            let mut stream = TcpStream::connect(("127.0.0.1", local)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let dest = format!("{domain}:{}", addr.port());
            write!(
                stream,
                "CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n\r\ntest"
            )
            .unwrap();
            stream
        };
        let mut allow = connect("allow.example.test");
        let until = Instant::now() + Duration::from_secs(3);
        let mut socket = loop {
            if let Ok((socket, _)) = origin.accept() {
                break socket;
            }
            assert!(Instant::now() < until, "direct suffix timeout");
            std::thread::sleep(Duration::from_millis(10));
        };
        socket.set_nonblocking(false).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0u8; 4];
        socket.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"test");
        assert!(allow.read(&mut buf).unwrap() > 0);
        session.sample(
            session.connections(hy_client.0.id()).unwrap(),
            &mut snapshot,
            true,
            true,
        );
        assert!(snapshot["routes"]["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r[0] == "direct"));
        let mut deny = connect("deny.example.test");
        let mut data = vec![];
        if let Err(e) = deny.read_to_end(&mut data) {
            assert!(matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
            ));
        }
        assert!(origin.accept().is_err());
        drop(hy_client);
        for name in ["check.json", "client.json", "server.json"] {
            fs::remove_file(dir.join(name)).unwrap()
        }
        fs::remove_dir(dir).unwrap();
    }
    #[test]
    fn outbound() {
        let (n, o) = parse(V).unwrap();
        assert_eq!(
            (&n.name, &n.transport, &n.tls),
            (&"HK".into(), &"WS".into(), &"TLS".into())
        );
        assert_eq!(o["transport"]["path"], "/demo");
        let (_, t) = parse("trojan://a%40b@127.0.0.1:443?type=grpc&serviceName=abc").unwrap();
        assert_eq!(t["password"], "a@b");
        assert_eq!(t["tls"]["enabled"], true);
        for arg in [
            "insecure=1",
            "type=ws",
            "foo=bar",
            "flow=xtls-rprx-vision",
            "sni=a%0Ab",
        ] {
            assert!(parse(&V.replace("#HK", &format!("&{arg}"))).is_err())
        }
        let r = format!(
            "{}?security=reality&sni=test.example&pbk={}&sid=abcdef&flow=xtls-rprx-vision",
            V.split('?').next().unwrap(),
            URL_SAFE_NO_PAD.encode([1; 32])
        );
        assert_eq!(parse(&r).unwrap().1["tls"]["reality"]["enabled"], true);
        assert!(config(V, "smart", &[], 1234).is_err());
        assert!(config(V, "strict", &["*".into()], 1234).is_err());
        assert!(!config(V, "strict", &[], 1234).unwrap().contains("HK"));
    }
}
