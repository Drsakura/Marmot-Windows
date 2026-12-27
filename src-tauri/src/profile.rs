use crate::Result;
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, net::Ipv4Addr};
use url::Url;

#[derive(Serialize, Deserialize, Clone)]
pub struct Node {
    pub link: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub ip: String,
    pub paths: u8,
    pub fec: bool,
    pub obfs: String,
    #[serde(default)]
    pub group: String,
    pub protocol: String,
    pub transport: String,
    pub tls: String,
}

/// Parse again at the privileged boundary. Never splice external names, filenames
/// or arbitrary TOML into the configuration supplied to the elevated engine.
pub fn parse(link: &str) -> Result<Node> {
    if link.len() > 4096 || link.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("链接过长或含空白字符".into());
    }
    let u = Url::parse(link).map_err(|_| "无效的分享链接")?;
    if u.scheme() != "tsubasa" || !matches!(u.path(), "" | "/") || u.password().is_some() {
        return Err("需要 tsubasa://密钥@主机:端口 格式的设备链接".into());
    }
    if u.username().is_empty()
        || u.username().len() > 256
        || !u
            .username()
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
    {
        return Err("密钥缺失或格式不支持".into());
    }
    let host = u.host_str().ok_or("缺少服务器地址")?.to_ascii_lowercase();
    if host.len() > 253
        || host.split('.').any(|s| {
            s.is_empty()
                || s.len() > 63
                || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err("请使用 IPv4 或域名".into());
    }
    let port = u.port().filter(|v| *v > 0).ok_or("缺少有效端口")?;
    let mut q = HashMap::new();
    for (k, v) in u.query_pairs() {
        if !matches!(
            k.as_ref(),
            "transport" | "obfs" | "ip" | "tun" | "paths" | "fec"
        ) {
            return Err("含当前版本不支持的参数，请检查设备链接".into());
        }
        if q.insert(k.into_owned(), v.into_owned()).is_some() {
            return Err("存在重复参数".into());
        }
    }
    let get = |k: &str| q.get(k).map(String::as_str);
    if get("transport").unwrap_or("udp") != "udp" {
        return Err("首版仅支持 UDP 节点".into());
    }
    let obfs = get("obfs").unwrap_or("none");
    if !matches!(obfs, "tls" | "none") {
        return Err("不支持的混淆前缀".into());
    }
    if get("ip").is_some() && get("tun").is_some() && get("ip") != get("tun") {
        return Err("ip 与 tun 不一致".into());
    }
    let ip = get("ip")
        .or(get("tun"))
        .ok_or("缺少设备地址，请重新导出设备专属链接")?;
    let (addr, mask) = ip.split_once('/').ok_or("设备地址缺少子网前缀")?;
    let addr = addr.parse::<Ipv4Addr>().map_err(|_| "无效的设备地址")?;
    if !addr.is_private() || mask != "24" || matches!(addr.octets()[3], 0 | 255) {
        return Err("需要有效的私网设备地址，例如 10.9.0.2/24".into());
    }
    let paths = get("paths")
        .unwrap_or("1")
        .parse::<u8>()
        .ok()
        .filter(|v| (1..=16).contains(v))
        .ok_or("并发路数应为 1–16")?;
    let fec = get("fec")
        .unwrap_or("true")
        .parse::<bool>()
        .map_err(|_| "fec 应为 true 或 false")?;
    let raw = u.fragment().unwrap_or("");
    let name = url::form_urlencoded::parse(
        format!("n={}", raw.replace('&', "%26").replace('+', "%2B")).as_bytes(),
    )
    .next()
    .unwrap()
    .1
    .trim()
    .to_string();
    let name = name
        .strip_suffix(&format!(" ({host}:{port})"))
        .unwrap_or(&name);
    let name = if name.is_empty() {
        host.clone()
    } else {
        name.to_owned()
    };
    Ok(Node {
        link: link.into(),
        name,
        host,
        port,
        ip: ip.into(),
        paths,
        fec,
        obfs: obfs.into(),
        group: String::new(),
        protocol: "Tsubasa".into(),
        transport: "UDP".into(),
        tls: "—".into(),
    })
}

pub fn config(link: &str, mode: &str, direct: &[String]) -> Result<String> {
    build_config(link, mode, direct, None)
}
pub fn build_config(
    link: &str,
    mode: &str,
    direct: &[String],
    proxy: Option<u16>,
) -> Result<String> {
    let n = parse(link)?;
    let url = Url::parse(link).map_err(|_| "无效地址")?;
    let key = url.username();
    let (domestic, auto) = match mode {
        "global" | "strict" => ("none", false),
        "smart" => ("cn", true),
        _ => return Err("未知分流模式".into()),
    };
    let rules = direct_rules(mode, direct)?;
    build_endpoint(n, key, mode, proxy, domestic, auto, rules)
}

pub fn direct_rules(mode: &str, direct: &[String]) -> Result<String> {
    let mut rules = vec![];
    if direct.len() > 500 {
        return Err("直连规则最多 500 条".into());
    }
    for rule in direct {
        let (kind, domain) = match rule.strip_prefix('=') {
            Some(d) => ("domain", d),
            None => ("suffix", rule.as_str()),
        };
        if !domain.contains('.')
            || domain.len() > 253
            || domain.split('.').any(|p| {
                p.is_empty()
                    || p.len() > 63
                    || !p.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            })
        {
            return Err("直连规则应为域名，每行一个".into());
        }
        if mode == "strict" {
            rules.push(format!(r#""{kind},{domain},direct""#))
        }
    }
    Ok(rules.join(","))
}
fn build_endpoint(
    n: Node,
    key: &str,
    mode: &str,
    proxy: Option<u16>,
    domestic: &str,
    auto: bool,
    rules: String,
) -> Result<String> {
    let Node {
        host,
        port,
        ip,
        paths,
        fec,
        obfs,
        ..
    } = n;
    let endpoint = if let Some(listen) = proxy {
        if mode == "smart" {
            return Err("系统代理请使用自定义分流或全局模式".into());
        }
        format!(
            r#"mode = "proxy"
password = "{key}"
exits = ["current={host}:{port}"]
socks-listen = "127.0.0.1:{listen}""#
        )
    } else {
        format!(
            r#"nodes = ["tsubasa://{key}@{host}:{port}?transport=udp&obfs={obfs}#current"]
active = "current""#
        )
    };
    let prefix = if proxy.is_some() && obfs == "tls" {
        "prefix = \"tls\""
    } else {
        ""
    };
    Ok(format!(
        r#"{endpoint}
tun-addr = "{ip}"
paths = {paths}
control = "unix:core.sock"
transport = "udp"
[fec]
enabled = {fec}
[obfs]
enabled = {}
{prefix}
[streams]
tcp = true
udp = false
[route]
domestic = "{domestic}"
rules = [{rules}]
[names]
auto = {auto}
"#,
        obfs == "tls"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    const LINK:&str="tsubasa://abc123@a.example:15300?transport=udp&obfs=tls&ip=10.9.0.2%2F24&tun=10.9.0.2%2F24&paths=8&fec=false#%E9%A6%99%E6%B8%AF%20%28a.example%3A15300%29";
    #[test]
    fn device() {
        let n = parse(LINK).unwrap();
        assert_eq!(n.name, "香港");
        assert_eq!(n.paths, 8);
        assert_eq!(n.port, 15300);
        assert!(!n.fec)
    }
    #[test]
    fn conflict() {
        for edit in ["paths=0", "paths=17", "ip=1", "via=foo", "paths=4&paths=8"] {
            assert!(parse(&LINK.replace("paths=8", edit)).is_err())
        }
        assert!(parse(&LINK.replace("tun=10", "tun=11")).is_err())
    }
    #[test]
    fn injection() {
        assert!(config(LINK, "strict", &["a.b\"\nactive=".into()]).is_err());
        assert!(!config(&LINK.replace("#", "#%22%0A"), "global", &[])
            .unwrap()
            .contains("%22"))
    }
    #[test]
    fn precise() {
        let c = config(LINK, "strict", &["=a.example.cn".into()]).unwrap();
        assert!(c.contains("domain,a.example.cn,direct"));
        assert!(!c.contains("suffix,"));
        assert!(config(LINK, "strict", &["==a.example".into()]).is_err());
    }
    #[test]
    fn modes() {
        for mode in ["global", "smart", "strict"] {
            let s = config(LINK, mode, &["example.cn".into()]).unwrap();
            assert_eq!(s.contains("suffix,example.cn"), mode == "strict");
            assert_eq!(s.contains("auto = true"), mode == "smart");
            assert!(s.contains("paths = 8"));
        }
    }
}
