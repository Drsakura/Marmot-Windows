//! The editor, dry-run and runtime consume the same ordered rules.
use crate::Result;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::IpAddr;
use url::Url;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub kind: String,
    pub value: String,
    pub action: String,
    pub enabled: bool,
}
fn domain(raw: &str) -> Result<String> {
    let name = raw.trim_end_matches('.').to_ascii_lowercase();
    if name.len() > 253
        || !name.contains('.')
        || name.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || name.split('.').any(|p| {
            p.is_empty()
                || p.len() > 63
                || p.starts_with('-')
                || p.ends_with('-')
                || !p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err("请填写完整域名，不含路径、通配符或端口".into());
    }
    Ok(name)
}
fn target(raw: &str) -> Result<String> {
    let raw = raw.trim();
    if raw.len() > 4096 || raw.is_empty() || raw.chars().any(char::is_control) {
        return Err("请输入域名、网址或 IP".into());
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    let url = if raw.contains("://") {
        raw.to_owned()
    } else {
        format!("https://{raw}")
    };
    let url = Url::parse(&url).map_err(|_| "无法解析地址")?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err("请使用域名、IP 或不含登录信息的 HTTP(S) 网址".into());
    }
    match url.host().ok_or("缺少地址")? {
        url::Host::Domain(d) => domain(d),
        url::Host::Ipv4(ip) => Ok(ip.to_string()),
        url::Host::Ipv6(ip) => Ok(ip.to_string()),
    }
}
#[tauri::command]
pub fn normalize_rule(mut rule: Rule) -> Result<Rule> {
    if !matches!(rule.action.as_str(), "proxy" | "direct" | "reject") {
        return Err("规则动作无效".into());
    }
    let raw = rule.value.trim();
    rule.value = match rule.kind.as_str() {
        "domain" | "suffix" => domain(if rule.kind == "suffix" {
            raw.trim_start_matches("*.")
        } else {
            raw
        })?,
        "keyword"
            if !raw.is_empty()
                && raw.len() <= 100
                && raw
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b)) =>
        {
            raw.to_ascii_lowercase()
        }
        "cidr" => if let Ok(addr) = raw.parse::<IpAddr>() {
            IpNet::from(addr)
        } else {
            raw.parse::<IpNet>()
                .map_err(|_| "请填写有效的 IPv4、IPv6 或 CIDR 网段")?
                .trunc()
        }
        .to_string(),
        _ => return Err("请检查匹配类型和内容".into()),
    };
    Ok(rule)
}
fn normalized(rules: &[Rule]) -> Result<Vec<Rule>> {
    if rules.len() > 500 {
        return Err("自定义规则最多 500 条".into());
    }
    rules.iter().cloned().map(normalize_rule).collect()
}
pub fn compile(rules: &[Rule]) -> Result<Vec<Value>> {
    let mut result = vec![];
    for r in normalized(rules)?.into_iter().filter(|r| r.enabled) {
        let field = match r.kind.as_str() {
            "domain" => "domain",
            "suffix" => "domain_suffix",
            "keyword" => "domain_keyword",
            _ => "ip_cidr",
        };
        let mut v = if r.action == "reject" {
            json!({"action":"reject"})
        } else {
            json!({"action":"route","outbound":r.action})
        };
        v[field] = json!([r.value]);
        result.push(v);
    }
    Ok(result)
}
fn matches(r: &Rule, name: &str, ip: Option<IpAddr>) -> bool {
    match r.kind.as_str() {
        "cidr" => ip.is_some_and(|i| r.value.parse::<IpNet>().is_ok_and(|net| net.contains(&i))),
        _ if ip.is_some() => false,
        "domain" => name == r.value,
        "suffix" => name == r.value || name.ends_with(&format!(".{}", r.value)),
        "keyword" => name.contains(&r.value),
        _ => false,
    }
}
#[tauri::command]
pub fn test_rule(
    input: String,
    rules: Vec<Rule>,
    direct: Vec<String>,
    mode: String,
    ai: bool,
    preset: Option<bool>,
    protocol: Option<String>,
    port: Option<u16>,
) -> Result<Value> {
    let name = target(&input)?;
    let ip = name.parse::<IpAddr>().ok();
    let rules = normalized(&rules)?;
    let mut value = json!({"target":name,"kind":if ip.is_some(){"cidr"}else{"domain"},"action":"proxy","reason":"默认出口"});
    if let Some((idx, r)) = rules
        .iter()
        .enumerate()
        .find(|(_, r)| r.enabled && matches(r, &name, ip))
    {
        value["index"] = json!(idx);
        value["reason"] = json!(format!("第 {} 条 · {}", idx + 1, r.value));
        value["action"] = json!(r.action);
    } else if ip.is_none() {
        if let Some(d) = direct
            .iter()
            .find(|d| **d == format!("={name}") || **d == name || name.ends_with(&format!(".{d}")))
        {
            value["action"] = json!("direct");
            value["reason"] = json!(format!("直连白名单 · {d}"));
            value["legacy"] = json!(d)
        }
    }
    if preset == Some(true) && value["index"].is_null() && value["legacy"].is_null() {
        if let Some(hit) = crate::preset::lookup(&name, ip, protocol.as_deref().unwrap_or(""), port)
        {
            value["action"] = hit["action"].clone();
            value["reason"] = hit["reason"].clone();
            value["builtin"] = hit;
        }
    }
    if ai || mode != "strict" {
        value["preview"] = json!({"action":value["action"],"reason":value["reason"]});
        let (action, why) = if ai
            && (protocol.as_deref() == Some("stun")
                || protocol.as_deref() == Some("udp")
                    && matches!(port, Some(3478 | 5349 | 19302..=19309)))
        {
            ("reject", "AI 模式 · STUN 防护")
        } else if ai && ip.is_some_and(|addr| addr.is_ipv6()) {
            ("reject", "AI 模式 · IPv6")
        } else if ai {
            ("proxy", "AI 模式 · 暂停自定义分流")
        } else if mode == "global" {
            ("proxy", "全局模式 · 暂停自定义分流")
        } else {
            ("auto", "智能分流 · 由 Yamabiko 实时判断")
        };
        value["action"] = json!(action);
        value["reason"] = json!(why);
    }
    Ok(value)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn rule(k: &str, v: &str, a: &str) -> Rule {
        Rule {
            kind: k.into(),
            value: v.into(),
            action: a.into(),
            enabled: true,
        }
    }
    fn test(name: &str, rs: &[Rule]) -> Value {
        test_rule(
            name.into(),
            rs.to_vec(),
            vec!["my.example".into()],
            "strict".into(),
            false,
            None,
            None,
            None,
        )
        .unwrap()
    }
    #[test]
    fn rule_order_and_limits() {
        let mut rs = vec![
            rule("domain", "APP.Example.org", "proxy"),
            rule("suffix", "example.org", "direct"),
            rule("keyword", "test", "reject"),
        ];
        assert_eq!(
            test("https://app.example.org:443/path?a=b", &rs)["index"],
            0
        );
        rs[0].enabled = false;
        assert_eq!(test("app.example.org.", &rs)["action"], "direct");
        assert_eq!(test("otherexample.org", &rs)["action"], "proxy");
        assert_eq!(test("test.invalid", &rs)["action"], "reject");
        assert_eq!(test("a.my.example", &rs)["action"], "direct");
        let out = compile(&rs).unwrap();
        assert_eq!(out[0]["domain_suffix"][0], "example.org");
        assert_eq!(out[1]["action"], "reject");
        assert!(compile(&vec![rs[0].clone(); 501]).is_err());
        assert!(normalize_rule(rule("suffix", "bad\".com", "proxy")).is_err());
        assert!(target("https://token@example.org").is_err());
    }
    #[test]
    fn built_in_order() {
        let run = |rules: Vec<Rule>, direct: Vec<String>, mode: &str| {
            test_rule(
                "https://wx.qq.com/".into(),
                rules,
                direct,
                mode.into(),
                false,
                Some(true),
                None,
                None,
            )
            .unwrap()
        };
        assert_eq!(run(vec![], vec![], "strict")["builtin"]["value"], "qq.com");
        assert_eq!(
            run(
                vec![rule("domain", "wx.qq.com", "reject")],
                vec![],
                "strict"
            )["action"],
            "reject"
        );
        assert_eq!(
            run(vec![], vec!["qq.com".into()], "strict")["legacy"],
            "qq.com"
        );
        let g = run(vec![], vec![], "global");
        assert_eq!(g["action"], "proxy");
        assert_eq!(g["preview"]["action"], "direct");
    }
    #[test]
    fn ip_matching_and_overrides() {
        let rs = [
            rule("cidr", "192.0.2.100/24", "reject"),
            rule("cidr", "2001:db8::1", "direct"),
        ];
        assert_eq!(test("192.0.2.8:80", &rs)["index"], 0);
        assert_eq!(test("192.0.3.1", &rs)["action"], "proxy");
        assert_eq!(test("[2001:db8::1]:443", &rs)["index"], 1);
        assert_eq!(compile(&rs).unwrap()[0]["ip_cidr"][0], "192.0.2.0/24");
        assert!(normalize_rule(rule("cidr", "10.0.0.0/64", "direct")).is_err());
        let v = test_rule(
            "2001:db8::1".into(),
            rs.to_vec(),
            vec![],
            "global".into(),
            true,
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(v["action"], "reject");
        assert_eq!(v["preview"]["action"], "direct");
    }
}
