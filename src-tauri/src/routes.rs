//! Live metadata only. Exit is observed; a DNS decision is correlated
//! only when name, address and direction agree. No URL, executable path or PID.
use serde_json::{json, Value};
use std::collections::HashMap;
#[derive(Default)]
pub struct Routes {
    seen: HashMap<String, (bool, String)>,
    pub mode: String,
    pub direct: Vec<String>,
    pub proxy: bool,
}
fn text<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}
fn clean(s: &str, n: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() && !matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
        .take(n)
        .collect()
}
impl Routes {
    pub fn new(mode: String, direct: Vec<String>, proxy: bool) -> Self {
        Self {
            mode,
            direct,
            proxy,
            ..Self::default()
        }
    }
    pub fn collect(&mut self, doc: &Value, dns: &Value) -> Value {
        let mut recent = HashMap::new();
        for d in dns["recent"].as_array().into_iter().flatten() {
            for ip in d["addrs"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                recent
                    .entry((
                        text(d, "name").trim_end_matches('.').to_ascii_lowercase(),
                        ip,
                    ))
                    .or_insert(d);
            }
        }
        let mut next = HashMap::new();
        let mut out = vec![];
        let mut omitted = 0;
        let mut budget = 46000usize;
        for f in doc["flows"].as_array().into_iter().flatten() {
            let id = text(f, "id");
            if id.is_empty() || id.len() > 24 || !id.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let addr = text(f, "addr");
            let Some((host, port)) = addr.rsplit_once(':') else {
                continue;
            };
            if port.parse::<u16>().is_err()
                || host.len() > 253
                || host.is_empty()
                || !host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".:-_[]".contains(&b))
            {
                continue;
            }
            let ip = host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .ok();
            if ip.is_some_and(|v| v.is_loopback() || v.is_multicast() || v.is_unspecified()) {
                continue;
            }
            let mut name = text(f, "name").trim_end_matches('.').to_ascii_lowercase();
            if name.is_empty() && ip.is_none() {
                name = host.to_ascii_lowercase()
            }
            if name.len() > 253
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
            {
                name.clear()
            }
            let exit = !text(f, "exit").is_empty();
            let issue = crate::diagnostic::classify(text(f, "problem")).unwrap_or(
                if text(f, "problem").is_empty() {
                    ""
                } else {
                    "连接异常"
                },
            );
            let sign = (exit, issue.to_string());
            if next.insert(id.to_string(), sign.clone()).is_some()
                || self.seen.get(id) == Some(&sign)
            {
                continue;
            }
            if out.len() >= 120 || budget < 100 {
                omitted += 1;
                continue;
            }
            let route = if exit { "proxy" } else { "direct" };
            let mut by = String::new();
            if let Some(d) = recent.get(&(name.clone(), host)) {
                let verdict = match text(d, "verdict") {
                    "domestic" => "direct",
                    "foreign" => "proxy",
                    v => v,
                };
                let rule = text(d, "by");
                if verdict == route
                    && !rule.is_empty()
                    && !rule.contains("://")
                    && !rule.contains('@')
                {
                    by = format!("DNS · {}", clean(rule, 160))
                }
            }
            if by.is_empty() && !exit && !name.is_empty() && self.mode == "strict" {
                for r in &self.direct {
                    let matched = if let Some(exact) = r.strip_prefix('=') {
                        name == exact
                    } else {
                        name == *r || name.ends_with(&format!(".{r}"))
                    };
                    if matched {
                        by = format!("白名单匹配 {r}");
                        break;
                    }
                }
            }
            if by.is_empty() {
                by = match (exit, self.proxy, self.mode.as_str()) {
                    (false, _, _) if f["counted"] != true => "系统连接 · 规则未知",
                    (false, _, _) => "直连 · 规则未知",
                    (true, true, _) => "本机代理入口",
                    (true, _, "global") => "全局",
                    (true, _, "strict") => "默认代理 · 未返回规则",
                    _ => "智能分流 · 规则未知",
                }
                .to_string()
            }
            let app = clean(text(f, "app").rsplit(['/', '\\']).next().unwrap_or(""), 64);
            let target = if name.is_empty() || name == host {
                addr.to_string()
            } else {
                format!("{name}:{port} ({host})")
            };
            let proto = if text(f, "proto").eq_ignore_ascii_case("udp") {
                "UDP"
            } else {
                "TCP"
            };
            let row = json!([route, app, proto, target, by, issue]);
            let n = row.to_string().len() + 1;
            if n > budget {
                omitted += 1;
                continue;
            }
            budget -= n;
            out.push(row);
        }
        let count = next.len();
        self.seen = next;
        json!({"events":out,"skipped":omitted,"count":count})
    }
}
#[test]
fn rule_attribution() {
    let mut watch = Routes::default();
    let mut doc = json!({"flows":[{"id":"1","addr":"192.0.2.2:443","name":"demo.example","app":"C:\\Users\\secret\\browser.exe","proto":"tcp"},{"id":"2","addr":"cdn.example:443","exit":"current","proto":"TCP"}]});
    let dns = json!({"recent":[{"name":"demo.example","addrs":["192.0.2.2"],"verdict":"direct","by":"suffix,demo.example,direct"}]});
    let r = watch.collect(&doc, &dns);
    assert_eq!(r["events"][0][0], "direct");
    assert_eq!(r["events"][1][0], "proxy");
    assert!(r.to_string().contains("suffix,demo") && !r.to_string().contains("secret"));
    assert_eq!(watch.collect(&doc, &dns)["events"], json!([]));
    doc["flows"][0]["exit"] = json!("current");
    let changed = watch.collect(&doc, &dns);
    assert_eq!(changed["events"][0][0], "proxy");
    assert!(!changed.to_string().contains("suffix,demo"));
}
