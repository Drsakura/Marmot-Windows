//! One local snapshot for the rule browser, dry runs and sing-box. No downloaded code.
use ipnet::IpNet;
use serde_json::{json, Value};
use std::{net::IpAddr, sync::OnceLock};

pub fn groups() -> &'static [(String, Value)] {
    static GROUPS: OnceLock<Vec<(String, Value)>> = OnceLock::new();
    GROUPS.get_or_init(|| {
        serde_json::from_str(include_str!("../../engine/default-policy.json"))
            .expect("bundled routing snapshot")
    })
}
#[tauri::command]
pub fn default_rules() -> Value {
    json!(groups())
}

fn domain_match(rule: &Value, name: &str) -> Option<(&'static str, String)> {
    for key in ["domain", "domain_suffix", "domain_keyword", "domain_regex"] {
        if let Some(list) = rule[key].as_array() {
            for v in list {
                let value = v.as_str()?;
                if match key {
                    "domain" => value == name,
                    "domain_suffix" => {
                        if value.starts_with('.') {
                            name.ends_with(value)
                        } else {
                            name == value
                                || name.strip_suffix(value).is_some_and(|s| s.ends_with('.'))
                        }
                    }
                    "domain_keyword" => name.contains(value),
                    _ => regex::Regex::new(value).is_ok_and(|re| re.is_match(name)),
                } {
                    return Some((key, value.into()));
                }
            }
        }
    }
    None
}

pub fn lookup(name: &str, ip: Option<IpAddr>, protocol: &str, port: Option<u16>) -> Option<Value> {
    for (index, (label, rule)) in groups().iter().enumerate().skip(2) {
        let hit = if rule["protocol"] == "stun" {
            (protocol == "stun").then(|| ("protocol", "stun".to_string()))
        } else if rule["network"] == "udp" {
            port.filter(|p| {
                protocol == "udp"
                    && rule["port"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|x| x == p))
            })
            .map(|p| ("port", p.to_string()))
        } else if let Some(addr) = ip {
            // The bundled LAN prefixes also describe the private-IP rule.
            rule["ip_cidr"].as_array().and_then(|nets| {
                nets.iter().find_map(|n| {
                    let text = n.as_str()?;
                    text.parse::<IpNet>()
                        .ok()?
                        .contains(&addr)
                        .then(|| ("ip_cidr", text.to_owned()))
                })
            })
        } else {
            domain_match(rule, name)
        };
        if let Some((field, value)) = hit {
            return Some(json!({"group":index,"field":field,"value":value,
                "action":rule["outbound"].as_str().unwrap_or("reject"),
                "reason":format!("默认配置 · {label} · {value}")}));
        }
    }
    None
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn default_profile() {
        for (name, want) in [
            ("api.anthropic.com", "proxy"),
            ("api.withpersona.com", "proxy"),
            ("www.qq.com", "direct"),
            ("www.bilibili.com", "direct"),
            ("1rx.io", "reject"),
            ("192.168.4.1", "direct"),
            ("160.79.104.1", "proxy"),
            ("223.5.5.5", "direct"),
            ("2607:6bc0::1", "proxy"),
        ] {
            assert_eq!(
                lookup(name, name.parse().ok(), "", None).unwrap()["action"],
                want,
                "{name}"
            );
        }
        assert!(lookup("unknown.example", None, "", None).is_none());
        assert_eq!(
            lookup("unknown.example", None, "udp", Some(3478)).unwrap()["action"],
            "reject"
        );
        assert!(lookup("unknown.example", None, "tcp", Some(3478)).is_none());
        for (_, r) in groups() {
            for pat in r["domain_regex"].as_array().into_iter().flatten() {
                regex::Regex::new(pat.as_str().unwrap()).unwrap();
            }
        }
    }
}
