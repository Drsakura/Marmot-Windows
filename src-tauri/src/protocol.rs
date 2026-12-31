//! Additional client protocols. Only typed, allowlisted outbound values cross
//! into a session. Never accept arbitrary JSON configs or file paths.
use crate::{profile::Node, Result};
use base64::{engine::general_purpose as b64, Engine};
use percent_encoding::percent_decode_str;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, net::IpAddr};
use url::Url;

pub fn supports(link: &str) -> bool {
    matches!(
        link.split_once("://").map(|p| p.0),
        Some(
            "hy2"
                | "hysteria2"
                | "tuic"
                | "anytls"
                | "hysteria"
                | "ss"
                | "vmess"
                | "snell"
                | "socks"
                | "socks4"
                | "socks4a"
                | "socks5"
                | "http"
                | "https"
                | "naive"
                | "naive+https"
                | "naive+quic"
                | "ssh"
                | "wg"
                | "wireguard"
                | "shadowtls"
        )
    )
}
pub fn cronet() -> Result<Vec<u8>> {
    let message = "请使用配套的 sing-box 1.14.11 官方 libcronet.dll";
    let path = std::env::current_exe()
        .map_err(|_| message)?
        .with_file_name("libcronet.dll");
    let data = std::fs::read(path).map_err(|_| message)?;
    if format!("{:x}", Sha256::digest(&data))
        != "605af9efeb8daeab3926f6c3f34e0f075edf31645e2952be2e2a5dca13a97fc2"
    {
        return Err(message.into());
    }
    Ok(data)
}
fn decode(s: &str) -> Result<String> {
    let raw = percent_decode_str(s)
        .decode_utf8()
        .map_err(|_| "链接编码无效")?;
    if raw.chars().any(char::is_control) {
        return Err("链接含控制字符".into());
    }
    Ok(raw.into_owned())
}
fn bytes(s: &str) -> Result<Vec<u8>> {
    [
        b64::STANDARD,
        b64::STANDARD_NO_PAD,
        b64::URL_SAFE,
        b64::URL_SAFE_NO_PAD,
    ]
    .iter()
    .find_map(|e| e.decode(s).ok())
    .ok_or("Base64 格式错误".into())
}
fn b64text(s: &str) -> Result<String> {
    String::from_utf8(bytes(s)?).map_err(|_| "Base64 内容无效".into())
}
fn required(s: &str) -> Result<&str> {
    if s.is_empty() || s.chars().any(char::is_control) {
        Err("缺少协议参数或凭据".into())
    } else {
        Ok(s)
    }
}
fn uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}
fn vmess(link: &str) -> Result<(Node, Value)> {
    let (data, fragment) = link[8..].split_once('#').unwrap_or((&link[8..], ""));
    let v: Value =
        serde_json::from_str(&b64text(data)?).map_err(|_| "请使用 Base64 JSON 的 VMess 链接")?;
    let get = |k: &str| v[k].as_str().unwrap_or("");
    let num = |k: &str| v[k].as_u64().or_else(|| get(k).parse::<u64>().ok());
    let host = required(get("add"))?;
    if host.contains(['@', '/', '?', '#', '\\']) || host.chars().any(char::is_whitespace) {
        return Err("VMess 地址无效".into());
    }
    let host = if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let id = get("id");
    if !uuid(id) {
        return Err("VMess UUID 无效".into());
    }
    let port = num("port").ok_or("VMess 端口无效")?;
    let mut u = Url::parse(&format!("vless://{id}@{host}:{port}")).map_err(|_| "VMess 地址无效")?;
    if !matches!(get("tls"), "tls" | "" | "none")
        || !matches!(get("allowInsecure"), "" | "false" | "0")
        || v["allowInsecure"] == true
        || v["allowInsecure"] == 1
    {
        return Err("不支持此 VMess TLS 配置".into());
    }
    let net = get("net");
    u.query_pairs_mut()
        .append_pair("type", net)
        .append_pair("security", get("tls"))
        .append_pair("sni", get("sni"))
        .append_pair("host", get("host"))
        .append_pair("path", get("path"))
        .append_pair("serviceName", get("path"))
        .append_pair("fp", get("fp"))
        .append_pair("alpn", get("alpn"))
        .append_pair("headerType", get("type"));
    let (mut n, mut out) = crate::singbox::parse(u.as_str())?;
    let cipher = match get("scy") {
        "" => "auto",
        s @ ("auto" | "aes-128-gcm" | "chacha20-poly1305" | "none" | "zero") => s,
        _ => return Err("不支持的 VMess 加密方式".into()),
    };
    let aid = num("aid").unwrap_or(0);
    if aid > 65535 {
        return Err("VMess alterId 无效".into());
    }
    out["type"] = json!("vmess");
    out["security"] = json!(cipher);
    out["alter_id"] = json!(aid);
    n.protocol = "VMess".into();
    n.link = link.into();
    if !get("ps").is_empty() {
        n.name = required(get("ps"))?.into()
    } else if !fragment.is_empty() {
        n.name = decode(fragment)?
    }
    Ok((n, out))
}
fn port_ranges(raw: &str) -> Result<(u16, Vec<String>)> {
    let mut ranges = vec![];
    let mut first = 0;
    for part in raw.split(',') {
        let (a, b) = part.split_once(['-', ':']).unwrap_or((part, part));
        let a = a.parse::<u16>().map_err(|_| "起始端口无效")?;
        let b = b.parse::<u16>().map_err(|_| "结束端口无效")?;
        if a == 0 || a > b || ranges.len() >= 32 {
            return Err("端口范围无效或超过 32 段".into());
        }
        if first == 0 {
            first = a
        }
        ranges.push(format!("{a}:{b}"))
    }
    Ok((first, ranges))
}
fn ss_method(m: &str, password: &str) -> Result<()> {
    match m {
        "aes-128-gcm"
        | "aes-192-gcm"
        | "aes-256-gcm"
        | "chacha20-ietf-poly1305"
        | "xchacha20-ietf-poly1305" => (),
        "2022-blake3-aes-128-gcm" | "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => {
            let len = if m.contains("128") { 16 } else { 32 };
            if password
                .split(':')
                .any(|s| b64::STANDARD.decode(s).map_or(true, |key| key.len() != len))
            {
                return Err("SS 2022 密钥格式错误".into());
            }
        }
        _ => return Err("仅支持 Shadowsocks AEAD 和 2022 方法".into()),
    }
    required(password)?;
    Ok(())
}
pub fn parse(link: &str) -> Result<(Node, Value)> {
    if link.starts_with("vmess://") {
        return vmess(link);
    }
    let (scheme, body) = link.split_once("://").ok_or("链接格式错误")?;
    let (body, frag) = body.split_once('#').unwrap_or((body, ""));
    let (addr, query) = body.split_once('?').unwrap_or((body, ""));
    let addr = addr.strip_suffix('/').unwrap_or(addr);
    let mut raw = addr.to_owned();
    if scheme == "ss" && !addr.contains('@') {
        raw = b64text(&decode(addr)?)?
    }
    let (userinfo, server) = raw.rsplit_once('@').unwrap_or(("", &raw));
    let (mut user, mut pass) = if let Some((name, pwd)) = userinfo.split_once(':') {
        (decode(name)?, decode(pwd)?)
    } else {
        (decode(userinfo)?, String::new())
    };
    if scheme == "ss" && pass.is_empty() {
        let auth = b64text(&user).unwrap_or_else(|_| user.clone());
        let (m, p) = auth.split_once(':').ok_or("SS 凭据格式错误")?;
        user = m.into();
        pass = p.into();
    }
    let mut params = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        if v.chars().any(char::is_control)
            || params.insert(k.into_owned(), v.into_owned()).is_some()
        {
            return Err("参数无效或重复".into());
        }
    }
    let fields: &[&str] = match scheme {
        "hy2" | "hysteria2" => &[
            "obfs",
            "obfs-password",
            "mport",
            "upmbps",
            "downmbps",
            "hop-interval",
        ],
        "hysteria" => &["auth", "upmbps", "downmbps", "obfs", "protocol"],
        "anytls" => &["security", "fp"],
        "tuic" => &["congestion_control", "udp_relay_mode"],
        "snell" => &["version", "obfs", "obfs-host"],
        "ssh" => &["host_key"],
        "wireguard" | "wg" => &["publickey", "address", "presharedkey", "mtu", "reserved"],
        "shadowtls" => &["method", "ss-password", "version"],
        _ => &[],
    };
    if params.keys().any(|key| {
        !fields.contains(&key.as_str())
            && !matches!(
                key.as_str(),
                "sni" | "peer" | "alpn" | "insecure" | "allowInsecure"
            )
    }) {
        return Err("包含未支持的参数，请检查分享链接".into());
    }
    let get = |key: &str| params.get(key).map(String::as_str).unwrap_or("");
    for k in ["insecure", "allowInsecure"] {
        if !matches!(get(k), "" | "false" | "0") {
            return Err("不支持跳过证书验证".into());
        }
    }
    let hy2 = matches!(scheme, "hy2" | "hysteria2");
    let mut endpoint = server.to_owned();
    let mut ranges = None;
    if hy2 {
        if let Some((host, p)) = server
            .rsplit_once(':')
            .filter(|(_, p)| p.contains(['-', ',']) && !p.contains(']'))
        {
            let (first, r) = port_ranges(p)?;
            endpoint = format!("{host}:{first}");
            ranges = Some(r);
        }
        if !get("mport").is_empty() {
            ranges = Some(port_ranges(get("mport"))?.1)
        }
    }
    if endpoint.contains(['@', '/', '\\']) {
        return Err("服务器地址不可含路径".into());
    }
    let url = Url::parse(&format!("node://{endpoint}")).map_err(|_| "服务器地址或端口错误")?;
    let host = url
        .host_str()
        .ok_or("请填写服务器地址")?
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    if host.parse::<IpAddr>().is_err()
        && (host.len() > 253
            || host.split('.').any(|p| {
                p.is_empty()
                    || p.len() > 63
                    || !p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }))
    {
        return Err("请检查服务器地址".into());
    }
    if matches!(scheme, "http" | "https") && url.port().is_none() && userinfo.is_empty() {
        return Err("HTTP(S) 代理请提供端口或凭据".into());
    }
    let port = url.port().unwrap_or(match scheme {
        "ssh" => 22,
        "http" => 80,
        "socks" | "socks4" | "socks4a" | "socks5" => 1080,
        _ => 443,
    });
    if port == 0 {
        return Err("端口无效".into());
    }
    let sni = if get("sni").is_empty() {
        get("peer")
    } else {
        get("sni")
    };
    let mut tls = json!({"enabled":true});
    if !sni.is_empty() {
        tls["server_name"] = json!(sni)
    }
    if !get("alpn").is_empty() {
        tls["alpn"] = json!(get("alpn").split(',').collect::<Vec<_>>())
    }
    let mut out = json!({"tag":"proxy","server":host,"server_port":port});
    let (protocol, transport, kind, secure) = match scheme {
        "hy2" | "hysteria2" | "hysteria" => {
            let password = if !pass.is_empty() {
                format!("{user}:{pass}")
            } else if !hy2 && !get("auth").is_empty() {
                get("auth").to_owned()
            } else {
                user
            };
            required(&password)?;
            if hy2 {
                out["password"] = json!(password);
                if let Some(r) = ranges {
                    out["server_ports"] = json!(r)
                }
                if !get("hop-interval").is_empty() {
                    let seconds = get("hop-interval")
                        .trim_end_matches('s')
                        .parse::<u32>()
                        .map_err(|_| "跳跃间隔应为秒数")?;
                    if seconds < 5 {
                        return Err("跳跃间隔至少 5 秒".into());
                    }
                    out["hop_interval"] = json!(format!("{seconds}s"))
                }
                if !get("obfs").is_empty() || !get("obfs-password").is_empty() {
                    if !matches!(get("obfs"), "salamander" | "gecko") {
                        return Err("不支持的 HY2 混淆方式".into());
                    }
                    out["obfs"] =
                        json!({"type":get("obfs"),"password":required(get("obfs-password"))?});
                }
            } else {
                if !matches!(get("protocol"), "" | "udp") {
                    return Err("Hy1 仅支持 UDP".into());
                }
                out["auth_str"] = json!(password);
                if !get("obfs").is_empty() {
                    out["obfs"] = json!(get("obfs"))
                }
            }
            for (k, field) in [("upmbps", "up_mbps"), ("downmbps", "down_mbps")] {
                if !get(k).is_empty() || !hy2 {
                    out[field] = json!(get(k)
                        .parse::<u32>()
                        .ok()
                        .filter(|n| *n > 0)
                        .ok_or("请填写有效的上下行带宽 Mbps")?);
                }
            }
            if hy2 {
                ("HY2", "QUIC", "hysteria2", true)
            } else {
                ("Hy1", "QUIC", "hysteria", true)
            }
        }
        "tuic" => {
            if !uuid(&user) {
                return Err("TUIC UUID 无效".into());
            }
            out["uuid"] = json!(user);
            out["password"] = json!(required(&pass)?);
            if !matches!(get("congestion_control"), "" | "bbr" | "cubic" | "new_reno")
                || !matches!(get("udp_relay_mode"), "" | "native" | "quic")
            {
                return Err("TUIC 参数无效".into());
            }
            for key in ["congestion_control", "udp_relay_mode"] {
                if !get(key).is_empty() {
                    out[key] = json!(get(key))
                }
            }
            ("TUIC", "QUIC", "tuic", true)
        }
        "anytls" => {
            if !pass.is_empty() || !matches!(get("security"), "" | "tls") {
                return Err("请检查 AnyTLS 凭据与 TLS".into());
            }
            out["password"] = json!(required(&user)?);
            if !get("fp").is_empty() {
                if !matches!(
                    get("fp"),
                    "chrome"
                        | "firefox"
                        | "safari"
                        | "edge"
                        | "ios"
                        | "android"
                        | "random"
                        | "randomized"
                ) {
                    return Err("TLS 指纹不支持".into());
                }
                tls["utls"] = json!({"enabled":true,"fingerprint":get("fp")});
            }
            ("AnyTLS", "TCP", "anytls", true)
        }
        "ss" => {
            ss_method(&user, &pass)?;
            out["method"] = json!(user);
            out["password"] = json!(pass);
            ("SS", "TCP", "shadowsocks", false)
        }
        "snell" => {
            let version = match get("version") {
                "4" | "" => 4,
                "6" if (12..=255).contains(&user.len()) => 6,
                _ => return Err("Snell 只支持 4 和 6，v6 需要 12–255 字节 PSK".into()),
            };
            if !pass.is_empty() {
                return Err("请对 PSK 中的冒号做 URL 编码".into());
            }
            out["version"] = json!(version);
            out["psk"] = json!(required(&user)?);
            if !get("obfs").is_empty() {
                if version != 4 || get("obfs") != "http" {
                    return Err("仅支持 Snell 4 的 HTTP 混淆".into());
                }
                out["obfs_mode"] = json!("http");
                out["obfs_host"] = json!(get("obfs-host"));
            }
            ("Snell", "TCP", "snell", false)
        }
        "socks" | "socks4" | "socks4a" | "socks5" => {
            let (ver, label) = match scheme {
                "socks4" => ("4", "SOCKS4"),
                "socks4a" => ("4a", "SOCKS4a"),
                _ => ("5", "SOCKS5"),
            };
            if ver != "5" && !pass.is_empty() {
                return Err("SOCKS4 不使用密码".into());
            }
            out["version"] = json!(ver);
            out["username"] = json!(user);
            out["password"] = json!(pass);
            (label, "TCP", "socks", false)
        }
        "http" | "https" | "naive+https" | "naive+quic" | "naive" => {
            out["username"] = json!(user);
            out["password"] = json!(pass);
            if scheme.starts_with("naive") {
                let quic = scheme == "naive+quic";
                out["quic"] = json!(quic);
                ("Naive", if quic { "QUIC" } else { "TCP" }, "naive", true)
            } else if scheme == "https" {
                ("HTTPS", "TCP", "http", true)
            } else {
                ("HTTP", "TCP", "http", false)
            }
        }
        "ssh" => {
            out["user"] = json!(required(&user)?);
            out["password"] = json!(required(&pass)?);
            let hostkey = required(get("host_key"))?;
            if !hostkey.starts_with("ssh-") && !hostkey.starts_with("ecdsa-") {
                return Err("请填写服务器 SSH 公钥".into());
            }
            out["host_key"] = json!([hostkey]);
            ("SSH", "TCP", "ssh", false)
        }
        "shadowtls" => {
            let v = match get("version") {
                "" | "3" => 3,
                "2" => 2,
                _ => return Err("仅支持 ShadowTLS 2 或 3".into()),
            };
            ss_method(get("method"), get("ss-password"))?;
            out["version"] = json!(v);
            out["password"] = json!(required(&user)?);
            out["_ss"] = json!({"type":"shadowsocks","tag":"proxy","server":host,"server_port":port,"method":get("method"),"password":get("ss-password"),"detour":"st","network":"tcp"});
            ("SS+STLS", "TCP", "shadowtls", true)
        }
        "wireguard" | "wg" => {
            if host.parse::<IpAddr>().is_err() {
                return Err("WireGuard 节点请使用 IP 地址".into());
            }
            let key = |s: &str| -> Result<String> {
                let key = bytes(s)?;
                if key.len() != 32 {
                    return Err("WireGuard 密钥长度不正确".into());
                }
                Ok(b64::STANDARD.encode(key))
            };
            let addrs = required(get("address"))?
                .split(',')
                .map(|s| {
                    s.parse::<ipnet::IpNet>()
                        .map(|net| net.to_string())
                        .map_err(|_| "WireGuard 本机地址需要 CIDR")
                })
                .collect::<std::result::Result<Vec<_>, _>>()?;
            let mut peer = json!({"address":host,"port":port,"public_key":key(get("publickey"))?,"allowed_ips":["0.0.0.0/0","::/0"]});
            if !get("presharedkey").is_empty() {
                peer["pre_shared_key"] = json!(key(get("presharedkey"))?)
            }
            if !get("reserved").is_empty() {
                let v = get("reserved")
                    .split(',')
                    .map(|s| s.parse::<u8>())
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(|_| "reserved 应为三个字节")?;
                if v.len() != 3 {
                    return Err("reserved 应为三个字节".into());
                }
                peer["reserved"] = json!(v);
            }
            let mtu = if get("mtu").is_empty() {
                1408
            } else {
                get("mtu")
                    .parse::<u16>()
                    .ok()
                    .filter(|v| (576..=9000).contains(v))
                    .ok_or("MTU 无效")?
            };
            out = json!({"tag":"proxy","system":false,"address":addrs,"mtu":mtu,"private_key":key(&user)?,"peers":[peer]});
            ("WG", "UDP", "wireguard", false)
        }
        _ => return Err("不支持该协议".into()),
    };
    out["type"] = json!(kind);
    if secure {
        out["tls"] = tls
    } else if !sni.is_empty() || !get("alpn").is_empty() {
        return Err("此协议不支持 TLS 参数".into());
    }
    let name = decode(frag)?;
    Ok((
        Node {
            link: link.into(),
            protocol: protocol.into(),
            name: if name.trim().is_empty() {
                host.clone()
            } else {
                name.trim().into()
            },
            host,
            port,
            transport: transport.into(),
            tls: if secure {
                "TLS"
            } else if matches!(kind, "shadowsocks" | "wireguard" | "snell" | "ssh") {
                "—"
            } else {
                "无"
            }
            .into(),
            ip: String::new(),
            paths: 0,
            fec: false,
            obfs: String::new(),
            group: String::new(),
        },
        out,
    ))
}

pub fn finish(mut cfg: Value) -> Value {
    if cfg["outbounds"][0]["type"] == "wireguard" {
        let endpoint = cfg["outbounds"].as_array_mut().unwrap().remove(0);
        cfg["endpoints"] = json!([endpoint]);
    } else if cfg["outbounds"][0]["type"] == "shadowtls" {
        let out = &mut cfg["outbounds"][0];
        let ss = out.as_object_mut().unwrap().remove("_ss").unwrap();
        out["tag"] = json!("st");
        cfg["outbounds"].as_array_mut().unwrap().insert(0, ss);
    }
    cfg
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{policy::Rule, singbox, tun};
    #[test]
    fn hysteria_links() {
        let (n,o)=singbox::parse("hy2://alpha:p%40ss@demo.example:443,8000-8100/?sni=edge.example&obfs=salamander&obfs-password=secret&hop-interval=10#Demo").unwrap();
        assert_eq!(n.protocol, "HY2");
        assert_eq!(n.port, 443);
        assert_eq!(o["password"], "alpha:p@ss");
        assert_eq!(o["server_ports"], json!(["443:443", "8000:8100"]));
        assert_eq!(o["tls"]["server_name"], "edge.example");
        assert_eq!(o["obfs"]["password"], "secret");
        for bad in [
            "hy2://a@b?insecure=1",
            "hy2://a@b:0",
            "hy2://a@b?obfs=salamander",
            "hy2://a@b?sni=a&sni=b",
            "hy2://a@b:90-80",
            "hy2://a@b?detour=direct",
            "ss://wrong@demo.example",
            "wg://foo@demo.example",
            "https://example.org/",
        ] {
            assert!(singbox::parse(bad).is_err())
        }
        let ss = format!(
            "ss://{}@test.example:2222",
            b64::URL_SAFE_NO_PAD.encode("aes-128-gcm:test")
        );
        assert_eq!(singbox::parse(&ss).unwrap().1["password"], "test");
    }
    #[test]
    fn all_outbound_configs() {
        let exe = std::path::Path::new("../.tools/sing-box-1.14.11-windows-amd64/sing-box.exe");
        if !exe.exists() {
            return;
        }
        let exe = exe.canonicalize().unwrap();
        crate::singbox::verified(exe.clone()).unwrap();
        let dir = std::env::current_dir()
            .unwrap()
            .join("target")
            .join(format!("check-nodes-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let vmess=format!("vmess://{}",b64::STANDARD.encode(r#"{"add":"demo.example","id":"00000000-1111-2222-3333-444444444444","port":"443","net":"ws","path":"/test","tls":"tls"}"#));
        let wg = format!(
            "wg://{}@192.0.2.5:51820?publickey={}&address=10.20.0.3%2F32",
            b64::URL_SAFE_NO_PAD.encode([2; 32]),
            b64::URL_SAFE_NO_PAD.encode([3; 32])
        );
        let ssh = format!(
            "ssh://user:pass@demo.example:22?host_key=ssh-ed25519%20{}",
            b64::STANDARD
                .encode([b"\0\0\0\x0bssh-ed25519\0\0\0\x20".as_slice(), &[1u8; 32]].concat())
        );
        let rules = vec![
            Rule {
                kind: "cidr".into(),
                value: "192.0.2.1".into(),
                action: "reject".into(),
                enabled: true,
            },
            Rule {
                kind: "suffix".into(),
                value: "direct.example".into(),
                action: "direct".into(),
                enabled: true,
            },
        ];
        let mut failed = vec![];
        let links: &[&str] = &[
            "hy2://test@demo.example:443-445/?sni=demo.example&obfs=salamander&obfs-password=demo",
            "hysteria2://test@127.0.0.1:443",
            "hysteria://demo.example:443?auth=test&upmbps=10&downmbps=50",
            "tuic://00000000-1111-2222-3333-444444444444:pass@demo.example:443",
            "anytls://pass@demo.example:443",
            "ss://aes-256-gcm:pass@demo.example:443",
            "snell://test@demo.example:443?version=4",
            "snell://testpassword123@demo.example:443?version=6",
            "http://user:pass@demo.example:80",
            "https://user:pass@demo.example:443",
            "socks4://demo.example:1080",
            "socks4a://demo.example:1080",
            "socks5://demo.example:1080",
            "naive+https://user:pass@demo.example:443",
            "naive+quic://user:pass@demo.example:443",
            "shadowtls://test@demo.example:443?sni=test.example&method=aes-128-gcm&ss-password=test",
            &vmess,
            &wg,
            &ssh,
            "tsubasa://sample@192.0.2.2:445?ip=10.1.0.2/24",
        ];
        for &link in links {
            let n = singbox::node(link).unwrap();
            let mut session = tun::Session::new(!singbox::supports(link)).unwrap();
            session.set_policy(&rules, None).unwrap();
            let cfg = session.config(link, "strict", &[], false, true).unwrap();
            session.set_policy(&rules, Some(19000)).unwrap();
            let http = session.config(link, "strict", &[], false, true).unwrap();
            let mut configs = vec![cfg.to_string(), http.to_string()];
            if !singbox::supports(link) {
                session.preset = true;
                for port in [None, Some(19000)] {
                    session.set_policy(&rules, port).unwrap();
                    let p = session
                        .config(link, "strict", &["company.example".into()], false, true)
                        .unwrap();
                    assert_eq!(p["route"]["final"], "proxy");
                    assert_eq!(p["dns"]["strategy"], "ipv4_only");
                    configs.push(p.to_string());
                }
            }
            if singbox::supports(link) {
                configs.push(singbox::config(link, "global", &[], 19000).unwrap())
            }
            for (idx, body) in configs.iter().enumerate() {
                let path = dir.join("test.json");
                std::fs::write(&path, body).unwrap();
                let output = std::process::Command::new(&exe)
                    .current_dir(&dir)
                    .args(["check", "-c", "test.json"])
                    .output()
                    .unwrap();
                if !output.status.success() {
                    failed.push(format!(
                        "{} {} {}",
                        n.protocol,
                        idx,
                        String::from_utf8_lossy(&output.stderr)
                    ))
                }
                std::fs::remove_file(path).unwrap();
            }
        }
        std::fs::remove_dir(dir).unwrap();
        assert!(failed.is_empty(), "{failed:?}");
    }
}
