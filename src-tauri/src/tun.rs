//! sing-box TUN frontend. All routing policy is generated locally, never from a feed.
use crate::{profile, singbox, traffic, Result};
use serde_json::{json, Value};
use std::{
    collections::HashSet,
    io::Write,
    net::{IpAddr, Ipv4Addr, TcpListener, TcpStream},
    process::Child,
    time::Duration,
};
use windows_sys::Win32::{
    NetworkManagement::{IpHelper::*, Ndis::IfOperStatusUp},
    Security::Cryptography::*,
    System::Console::*,
};

pub fn validate(link: &str, mode: &str, direct: &[String], ai: bool, proxy: bool) -> Result<()> {
    if proxy && ai {
        return Err("AI 模式必须使用 TUN".into());
    }
    if !matches!(mode, "strict" | "global") || ai && mode != "global" {
        return Err("请使用全局模式或自定义分流，AI 模式要求全局".into());
    }
    profile::direct_rules(mode, direct)?;
    if singbox::supports(link) {
        let (n, _) = singbox::parse(link)?;
        if ai && n.tls == "无" {
            return Err("AI 模式需要使用 TLS 或 Reality 的节点".into());
        }
    } else {
        let n = profile::parse(link)?;
        if !proxy && n.host.parse::<Ipv4Addr>().is_err() {
            return Err("使用 AI 或自定义 TUN 分流时，Tsubasa 需要 IPv4 节点地址".into());
        }
    }
    Ok(())
}
pub fn port() -> Result<u16> {
    TcpListener::bind("127.0.0.1:0")
        .and_then(|s| s.local_addr())
        .map(|s| s.port())
        .map_err(|_| "本机端口不可用".into())
}
pub struct Session {
    pub relay: Option<Child>,
    pub relay_port: Option<u16>,
    pub alias: String,
    api: u16,
    key: String,
    seen: HashSet<String>,
    policy: Vec<Value>,
    pub preset: bool,
    http: Option<u16>,
}
impl Session {
    pub fn new(relay: bool) -> Result<Self> {
        let mut random = [0u8; 32];
        if unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                random.as_mut_ptr(),
                32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        } != 0
        {
            return Err("无法初始化本地控制凭据".into());
        }
        let api = port()?;
        let relay_port = if relay {
            let mut p = port()?;
            while p == api {
                p = port()?
            }
            Some(p)
        } else {
            None
        };
        Ok(Self {
            relay: None,
            relay_port,
            api,
            key: random.iter().map(|b| format!("{b:02x}")).collect(),
            alias: format!("Tuboshu-{}", std::process::id()),
            seen: HashSet::new(),
            policy: vec![],
            preset: false,
            http: None,
        })
    }
    pub fn set_policy(&mut self, rules: &[crate::policy::Rule], http: Option<u16>) -> Result<()> {
        self.policy = crate::policy::compile(rules)?;
        self.http = http;
        Ok(())
    }
    pub fn config(
        &self,
        link: &str,
        mode: &str,
        direct: &[String],
        ai: bool,
        inspect: bool,
    ) -> Result<Value> {
        validate(link, mode, direct, ai, self.http.is_some())?;
        let mut inbound = json!({"type":"tun","tag":"tun-in","interface_name":self.alias,
            "address":["172.30.255.1/30","fdfe:7475:6273::1/126"],"mtu":1400,
            "auto_route":true,"strict_route":true,"dns_mode":"hijack","stack":"mixed"});
        let mut resolvers = vec![
            json!({"type":"https","tag":"remote","server":"1.1.1.1","path":"/dns-query","detour":"proxy"}),
        ];
        let out = if let Some(p) = self.relay_port {
            let n = profile::parse(link)?;
            inbound["route_exclude_address"] = json!([format!("{}/32", n.host)]);
            json!({"type":"socks","tag":"proxy","server":"127.0.0.1","server_port":p,"version":"5"})
        } else {
            let (n, mut out) = singbox::parse(link)?;
            if n.host.parse::<IpAddr>().is_err() {
                // The tunnel cannot resolve its own endpoint via itself.
                resolvers.push(
                    json!({"type":"https","tag":"endpoint","server":"1.0.0.1","path":"/dns-query"}),
                );
                out["domain_resolver"] = json!({"server":"endpoint","strategy":"prefer_ipv4"});
            }
            out
        };
        let mut rules = if let Some(port) = self.http {
            inbound =
                json!({"type":"http","tag":"local-http","listen":"127.0.0.1","listen_port":port});
            vec![]
        } else {
            vec![json!({"port":53,"action":"hijack-dns"})]
        };
        let preset = self.preset && mode == "strict" && !ai;
        let mut dns_rules = vec![];
        let mut outbounds = vec![out];
        if ai {
            rules.push(json!({"ip_version":6,"action":"reject"}));
            rules.push(json!({"network":"udp","port":[3478,5349,19302,19303,19304,19305,19306,19307,19308,19309],"action":"reject"}));
            rules.push(
                json!({"network":"udp","action":"sniff","sniffer":["stun"],"timeout":"300ms"}),
            );
            rules.push(json!({"protocol":"stun","action":"reject"}));
        } else {
            if preset && self.http.is_none() {
                rules.extend(
                    crate::preset::groups()
                        .iter()
                        .take(2)
                        .map(|(_, r)| r.clone()),
                );
            } else if self.http.is_none() {
                rules.push(
                    json!({"action":"sniff","sniffer":["tls","http","quic"],"timeout":"300ms"}),
                );
            }
            if mode == "strict" {
                rules.extend(self.policy.iter().cloned());
            }
            if mode == "strict"
                && (preset
                    || !direct.is_empty()
                    || self.policy.iter().any(|r| r["outbound"] == "direct"))
            {
                let mut exact = vec![];
                let mut suffix = vec![];
                for item in direct {
                    if let Some(d) = item.strip_prefix('=') {
                        exact.push(d)
                    } else {
                        suffix.push(item)
                    }
                }
                outbounds.push(json!({"type":"direct","tag":"direct"}));
                if !exact.is_empty() {
                    rules.push(json!({"domain":exact,"action":"route","outbound":"direct"}))
                }
                if !suffix.is_empty() {
                    rules.push(json!({"domain_suffix":suffix,"action":"route","outbound":"direct"}))
                }
            }
        }
        if preset {
            rules.extend(
                crate::preset::groups()
                    .iter()
                    .skip(2)
                    .map(|(_, r)| r.clone()),
            );
            // DNS mirrors ordered domain rules. Never resolve unknown names via the direct resolver.
            resolvers.push(json!({"type":"https","tag":"domestic","server":"223.5.5.5","tls":{"server_name":"dns.alidns.com"},"path":"/dns-query"}));
            for rule in &rules {
                let mut dns = json!({"action":"route","server":if rule["outbound"]=="direct"{"domestic"}else{"remote"}});
                let mut matched = false;
                for field in ["domain", "domain_suffix", "domain_keyword", "domain_regex"] {
                    if !rule[field].is_null() {
                        dns[field] = rule[field].clone();
                        matched = true;
                    }
                }
                if matched {
                    dns_rules.push(dns)
                }
            }
        }
        Ok(crate::protocol::finish(json!({
            "log":{"level":"warn","timestamp":false},
            "dns":{"servers":resolvers,"rules":dns_rules,"final":"remote","strategy":if ai||preset{"ipv4_only"}else{"prefer_ipv4"},"reverse_mapping":!ai||inspect},
            "inbounds":[inbound],"outbounds":outbounds,
            "route":{"auto_detect_interface":self.http.is_none(),"find_process":inspect,"default_domain_resolver":"remote","rules":rules,"final":"proxy"},
            "experimental":{"clash_api":{"external_controller":format!("127.0.0.1:{}",self.api),"secret":self.key}}
        })))
    }
    pub fn ready(&self, pid: u32) -> bool {
        if let Some(port) = self.http {
            return traffic::listener_owned(port, pid) && traffic::listener_owned(self.api, pid);
        }
        let name = self.alias.encode_utf16().chain([0]).collect::<Vec<_>>();
        let mut row = MIB_IF_ROW2::default();
        unsafe {
            ConvertInterfaceAliasToLuid(name.as_ptr(), &mut row.InterfaceLuid) == 0
                && GetIfEntry2(&mut row) == 0
                && row.OperStatus == IfOperStatusUp
                && traffic::listener_owned(self.api, pid)
        }
    }
    pub fn connections(&self, pid: u32) -> Result<Value> {
        if !traffic::listener_owned(self.api, pid) {
            return Err("本地控制端口归属异常".into());
        }
        let timeout = Duration::from_millis(1200);
        let mut stream = TcpStream::connect_timeout(&([127, 0, 0, 1], self.api).into(), timeout)
            .map_err(|_| "本地控制端口未就绪")?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|_| "控制端口初始化失败")?;
        write!(stream,"GET /connections HTTP/1.0\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",self.api,self.key).map_err(|_|"控制请求失败")?;
        let response = crate::core::read_response(stream)?;
        if response.split_ascii_whitespace().nth(1) != Some("200") {
            return Err("本地控制接口拒绝请求".into());
        }
        serde_json::from_str(response.split_once("\r\n\r\n").ok_or("无效响应")?.1)
            .map_err(|_| "无法解析连接明细".into())
    }
    pub fn sample(&mut self, doc: Value, v: &mut Value, details: bool, live: bool) {
        v["up"] = doc["uploadTotal"].clone();
        v["down"] = doc["downloadTotal"].clone();
        if !details && !live {
            return;
        }
        let mut rows = vec![];
        let mut events = vec![];
        let mut next = HashSet::new();
        let items = doc["connections"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        let mut skipped = 0;
        let mut budget = 300000usize;
        for c in items {
            let Some(id) = c["id"].as_str() else { continue };
            let m = &c["metadata"];
            let host = m["host"]
                .as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| m["destinationIP"].as_str())
                .unwrap_or("");
            let app = m["process"]
                .as_str()
                .unwrap_or("")
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or("");
            let proxy = match c["chains"]
                .as_array()
                .and_then(|a| a.first())
                .and_then(Value::as_str)
            {
                Some("direct") => false,
                Some("proxy") => true,
                _ => continue,
            };
            let clean = |s: &str, n| {
                s.chars()
                    .filter(|c| {
                        !c.is_control()
                            && !matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
                    })
                    .take(n)
                    .collect::<String>()
            };
            let host = clean(host, 253);
            let app = clean(app, 95);
            if details {
                let row = json!([
                    format!("s:{id}"),
                    host,
                    app,
                    proxy,
                    c["upload"],
                    c["download"],
                    false
                ]);
                budget = budget.saturating_sub(row.to_string().len());
                if budget > 0 {
                    rows.push(row)
                }
            }
            if live && next.insert(id.to_owned()) && !self.seen.contains(id) {
                if events.len() >= 48 {
                    skipped += 1;
                    continue;
                }
                let port = m["destinationPort"]
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| m["destinationPort"].to_string());
                let proto = m["network"].as_str().unwrap_or("").to_ascii_uppercase();
                let rule = c["rule"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(|s| clean(s, 128));
                events.push(json!([
                    if proxy { "proxy" } else { "direct" },
                    app,
                    proto,
                    format!("{host}:{port}"),
                    if let Some(rule) = rule {
                        format!("sing-box · {rule}")
                    } else if self.preset || !self.policy.is_empty() {
                        "sing-box · 实际出口".to_string()
                    } else if proxy {
                        "sing-box · 默认出口".to_string()
                    } else {
                        "sing-box · 直连白名单".to_string()
                    },
                    ""
                ]));
            }
        }
        self.seen = next;
        if details {
            v["traffic"] = json!({"rows":rows,"partial":budget==0})
        }
        if live {
            v["routes"] = json!({"events":events,"skipped":skipped})
        }
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        if let Some(child) = self.relay.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

// Only target the console group of the child that we created. sing-box
// handles SIGINT and closes its TUN device before leaving the process.
pub fn interrupt(pid: u32) -> bool {
    unsafe {
        if AttachConsole(pid) == 0 {
            return false;
        }
        let sent = GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid) != 0;
        FreeConsole();
        sent
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    const LINK: &str =
        "vless://00000000-1111-2222-3333-444444444444@node.example:443?security=tls&type=tcp";
    #[test]
    fn ai_never_falls_back_to_system_or_allowlist() {
        let tun = Session::new(false).unwrap();
        let cfg = tun
            .config(LINK, "global", &["example.org".into()], true, false)
            .unwrap();
        let inbound = &cfg["inbounds"][0];
        assert_eq!(inbound["strict_route"], true);
        assert_eq!(inbound["dns_mode"], "hijack");
        assert_eq!(inbound["address"].as_array().unwrap().len(), 2);
        assert_eq!(cfg["route"]["final"], "proxy");
        assert_eq!(cfg["outbounds"].as_array().unwrap().len(), 1);
        assert_eq!(cfg["dns"]["final"], "remote");
        assert_eq!(cfg["dns"]["servers"][0]["detour"], "proxy");
        assert_eq!(cfg["dns"]["servers"][0]["type"], "https");
        assert_eq!(cfg["outbounds"][0]["domain_resolver"]["server"], "endpoint");
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["action"], "hijack-dns");
        assert_eq!(rules[0]["port"], 53);
        assert!(rules
            .iter()
            .any(|r| r["ip_version"] == 6 && r["action"] == "reject"));
        assert!(rules
            .iter()
            .any(|r| r["protocol"] == "stun" && r["action"] == "reject"));
        assert!(!cfg.to_string().contains("example.org"));
        assert!(validate(LINK, "global", &[], true, true).is_err());
        assert!(validate(LINK, "strict", &[], true, false).is_err());
        assert!(validate(&LINK.replace("tls", "none"), "global", &[], true, false).is_err());
        let cfg = tun
            .config(
                &LINK.replace("node.example", "192.0.2.3"),
                "strict",
                &["=a.example".into(), "b.example".into()],
                false,
                false,
            )
            .unwrap();
        assert_eq!(cfg["dns"]["servers"].as_array().unwrap().len(), 1);
        assert_eq!(cfg["route"]["rules"][2]["domain"][0], "a.example");
        assert_eq!(cfg["route"]["rules"][3]["domain_suffix"][0], "b.example");
    }
    #[test]
    fn ai_tsubasa_has_only_one_server_exception() {
        let tun = Session::new(true).unwrap();
        let link = "tsubasa://test@192.0.2.1:443?ip=10.9.0.2/24";
        let cfg = tun.config(link, "global", &[], true, true).unwrap();
        assert_eq!(
            cfg["inbounds"][0]["route_exclude_address"],
            json!(["192.0.2.1/32"])
        );
        assert_eq!(cfg["outbounds"][0]["server"], "127.0.0.1");
        assert_eq!(cfg["outbounds"][0]["server_port"], tun.relay_port.unwrap());
        assert!(tun
            .config(
                &link.replace("192.0.2.1", "test.example"),
                "global",
                &[],
                true,
                false
            )
            .is_err());
        assert!(!cfg.to_string().contains("tsubasa://"));
    }
}
