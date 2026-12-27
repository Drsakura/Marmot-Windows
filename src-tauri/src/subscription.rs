//! User-initiated HTTPS subscriptions. Never put URL tokens in argv or errors.
use crate::{profile::Node, singbox, Result};
use base64::{engine::general_purpose as b64, Engine};
use serde::Serialize;
use std::{
    collections::HashSet,
    io::{Read, Write},
    os::windows::process::CommandExt,
    path::PathBuf,
    process::{Command, Stdio},
};
use url::Url;
const MAX: usize = 2 * 1024 * 1024;
#[derive(Serialize)]
pub struct Feed {
    nodes: Vec<Node>,
    skipped: usize,
}

fn source(text: &str) -> Result<String> {
    let error = "请填写完整的 HTTPS 订阅地址，不支持内嵌用户名或密码";
    let u = Url::parse(text).map_err(|_| error)?;
    if text.len() > 4096
        || text.contains(['"', '\\'])
        || text.chars().any(|c| c.is_control() || c.is_whitespace())
        || u.scheme() != "https"
        || u.host().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.fragment().is_some()
    {
        return Err(error.into());
    }
    Ok(u.to_string())
}
fn decode(text: &str) -> Result<Feed> {
    let text = text.trim_start_matches('\u{feff}').trim();
    let plain = if text.contains("://") {
        text.to_owned()
    } else {
        let compact: String = text.split_ascii_whitespace().collect();
        [
            b64::STANDARD,
            b64::STANDARD_NO_PAD,
            b64::URL_SAFE,
            b64::URL_SAFE_NO_PAD,
        ]
        .iter()
        .find_map(|engine| engine.decode(&compact).ok())
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or("请使用逐行链接或 Base64 订阅")?
    };
    let mut feed = Feed {
        nodes: vec![],
        skipped: 0,
    };
    let mut seen = HashSet::new();
    for line in plain
        .trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        if !seen.insert(line) {
            continue;
        }
        if seen.len() > 500 {
            return Err("订阅超过 500 条，请缩小范围".into());
        }
        match singbox::node(line) {
            Ok(n) => feed.nodes.push(n),
            Err(_) => feed.skipped += 1,
        }
    }
    if feed.nodes.is_empty() {
        return Err("没有可用节点，请检查订阅格式、协议或有效期".into());
    }
    Ok(feed)
}
fn fetch(url: &str) -> Result<Feed> {
    let url = source(url)?;
    let error = "订阅下载失败，请检查网络、证书及地址是否有效";
    let curl =
        PathBuf::from(std::env::var_os("SystemRoot").ok_or(error)?).join("System32/curl.exe");
    let mut child = Command::new(curl)
        .creation_flags(0x08000000)
        .args([
            "-q",
            "--globoff",
            "--proto",
            "=https",
            "--max-time",
            "20",
            "--connect-timeout",
            "8",
            "--max-filesize",
            "2097152",
            "--silent",
            "--fail",
            "--write-out",
            "\n%{http_code}",
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| error)?;
    let mut buf = Vec::new();
    let result = (|| {
        writeln!(child.stdin.take().ok_or(error)?, "url = \"{url}\"").map_err(|_| error)?;
        child
            .stdout
            .take()
            .ok_or(error)?
            .take((MAX + 5) as u64)
            .read_to_end(&mut buf)
            .map_err(|_| error)?;
        if buf.len() > MAX + 4 {
            return Err("订阅超过 2 MiB");
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|_| error)?;
    result?;
    if !status.success() {
        return Err(error.into());
    }
    let data = std::str::from_utf8(&buf).map_err(|_| "订阅内容编码错误")?;
    decode(
        data.strip_suffix("\n200")
            .ok_or("订阅未返回 HTTP 200，请直接使用最终地址")?,
    )
}
#[tauri::command]
pub async fn fetch_subscription(url: String) -> Result<Feed> {
    tauri::async_runtime::spawn_blocking(move || fetch(&url))
        .await
        .map_err(|_| "订阅任务失败")?
}
#[test]
fn subscription_formats() {
    let link = "tsubasa://key@example.org:443?ip=10.1.2.3/24";
    let plain = format!("{link}\r\n{link}\nunknown://bogus\n");
    for input in [
        plain.clone(),
        b64::STANDARD.encode(&plain),
        b64::URL_SAFE_NO_PAD.encode(&plain),
    ] {
        let feed = decode(&input).unwrap();
        assert_eq!((feed.nodes.len(), feed.skipped), (1, 1));
    }
    let mixed=b64::STANDARD.encode("hy2://test@example.org:443?sni=example.org\nhttps://example.org/\nss://aes-128-gcm:demo@example.org:443");
    let feed = decode(&mixed).unwrap();
    assert_eq!((feed.nodes.len(), feed.skipped), (2, 1));
    assert_eq!(feed.nodes[0].protocol, "HY2");
    assert_eq!(feed.nodes[1].protocol, "SS");
    assert!(decode("proxies:\n- name: example").is_err());
    assert!(decode("").is_err());
    assert!(source("https://example.org/sub?secret=a+b&x=1").is_ok());
    for bad in [
        "http://example.org",
        "file:///c:/",
        "https://x:y@example.org",
        "https://example.org/\noutput=x",
        "https://example.org/\"",
    ] {
        assert!(source(bad).is_err());
    }
}
