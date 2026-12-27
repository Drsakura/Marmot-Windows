//! Per-user WinINet settings only. Never touch WinHTTP, machine policy, or
//! another program's replacement proxy. Snapshot before taking ownership.
use crate::{bridge::Bridge, windows, Result};
use serde::{Deserialize, Serialize};
use std::{fs, mem::size_of, path::PathBuf, ptr::null};
use windows_sys::Win32::{Foundation::GlobalFree, Networking::WinInet::*};

#[derive(Serialize, Deserialize, PartialEq, Clone, Debug)]
struct Options {
    flags: u32,
    server: String,
    bypass: String,
}
#[derive(Serialize, Deserialize)]
struct Backup {
    before: Options,
    owned: Options,
}
fn opts(flag: u32) -> [INTERNET_PER_CONN_OPTIONW; 3] {
    [
        flag,
        INTERNET_PER_CONN_PROXY_SERVER,
        INTERNET_PER_CONN_PROXY_BYPASS,
    ]
    .map(|key| INTERNET_PER_CONN_OPTIONW {
        dwOption: key,
        ..Default::default()
    })
}
fn list(o: &mut [INTERNET_PER_CONN_OPTIONW]) -> INTERNET_PER_CONN_OPTION_LISTW {
    INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        dwOptionCount: o.len() as u32,
        pOptions: o.as_mut_ptr(),
        ..Default::default()
    }
}
fn current() -> Result<Options> {
    let mut o = opts(INTERNET_PER_CONN_FLAGS_UI);
    let mut buf = list(&mut o);
    let mut size = buf.dwSize;
    unsafe {
        if InternetQueryOptionW(
            null(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            (&mut buf as *mut INTERNET_PER_CONN_OPTION_LISTW).cast(),
            &mut size,
        ) == 0
        {
            return Err(format!(
                "读取 Windows 系统代理失败：{}",
                std::io::Error::last_os_error()
            ));
        }
        let take = |s: *mut u16| {
            if s.is_null() {
                return String::new();
            }
            let mut len = 0;
            while *s.add(len) != 0 {
                len += 1
            }
            let out = String::from_utf16_lossy(std::slice::from_raw_parts(s, len));
            GlobalFree(s.cast());
            out
        };
        Ok(Options {
            flags: o[0].Value.dwValue,
            server: take(o[1].Value.pszValue),
            bypass: take(o[2].Value.pszValue),
        })
    }
}
fn apply(s: &Options) -> Result<()> {
    let mut server: Vec<_> = s.server.encode_utf16().chain([0]).collect();
    let mut bypass: Vec<_> = s.bypass.encode_utf16().chain([0]).collect();
    let mut o = opts(INTERNET_PER_CONN_FLAGS);
    o[0].Value.dwValue = s.flags;
    o[1].Value.pszValue = server.as_mut_ptr();
    o[2].Value.pszValue = bypass.as_mut_ptr();
    let buf = list(&mut o);
    unsafe {
        if InternetSetOptionW(
            null(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            (&buf as *const INTERNET_PER_CONN_OPTION_LISTW).cast(),
            buf.dwSize,
        ) == 0
        {
            return Err(format!(
                "设置系统代理失败：{}",
                std::io::Error::last_os_error()
            ));
        }
        InternetSetOptionW(null(), INTERNET_OPTION_SETTINGS_CHANGED, null(), 0);
        InternetSetOptionW(null(), INTERNET_OPTION_REFRESH, null(), 0);
    }
    Ok(())
}
pub fn root() -> Result<PathBuf> {
    Ok(
        PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or("找不到本机应用目录")?)
            .join("com.iswayne.tuboshu"),
    )
}
fn marker() -> Result<PathBuf> {
    Ok(root()?.join("system-proxy.dpapi"))
}
fn restore_if_owned(
    backup: &Backup,
    actual: &Options,
    write: impl FnOnce(&Options) -> Result<()>,
) -> Result<bool> {
    if actual != &backup.owned {
        return Ok(false);
    }
    write(&backup.before)?;
    Ok(true)
}
pub fn recover() -> Result<bool> {
    let file = marker()?;
    let data = match fs::read(&file) {
        Ok(v) => v,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.to_string()),
    };
    let backup: Backup = serde_json::from_slice(&windows::crypt(&data, false)?)
        .map_err(|_| "代理备份无效，请手动检查 Windows 代理")?;
    let restored = restore_if_owned(&backup, &current()?, apply)?;
    fs::remove_file(file).map_err(|e| e.to_string())?;
    Ok(restored)
}
fn bypass(rules: &[String]) -> Result<String> {
    let mut values = vec!["localhost".to_string(), "127.0.0.1".into(), "[::1]".into()];
    for rule in rules {
        if let Some(exact) = rule.strip_prefix('=') {
            values.push(exact.into())
        } else {
            values.push(rule.clone());
            values.push(format!("*.{rule}"));
        }
    }
    let value = values.join(";");
    if value.len() > 16000 {
        return Err("系统代理白名单过长，请缩短或改用 TUN".into());
    }
    Ok(value)
}
pub struct Proxy {
    pub port: u16,
    pub rules: Vec<String>,
    original: Options,
    active: Option<(Bridge, Options)>,
    pub detached: bool,
    pub stats: Option<std::sync::Arc<crate::bridge::ProxyStats>>,
}
impl Proxy {
    pub fn new(port: u16, rules: Vec<String>) -> Result<Self> {
        let original = current()?;
        if original.flags & PROXY_TYPE_AUTO_PROXY_URL != 0 {
            return Err("检测到 PAC 自动配置脚本，已保留原设置，未接管系统代理".into());
        }
        bypass(&rules)?;
        Ok(Self {
            port,
            rules,
            original,
            active: None,
            detached: false,
            stats: None,
        })
    }
    pub fn activate(&mut self) -> Result<()> {
        if self.detached {
            return Ok(());
        }
        if let Some((_, ours)) = &self.active {
            if &current()? != ours {
                self.detached = true;
                self.active.take();
            }
            return Ok(());
        }
        let before = current()?;
        if before != self.original {
            return Err("握手期间系统代理已变更，未接管".into());
        }
        let bridge = Bridge::start(self.port, self.stats.clone())?;
        let owned = Options {
            flags: PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY,
            server: format!("127.0.0.1:{}", bridge.port),
            bypass: bypass(&self.rules)?,
        };
        let backup = Backup {
            before,
            owned: owned.clone(),
        };
        let file = marker()?;
        if file.exists() {
            return Err("仍有未恢复的系统代理备份，请先重启客户端".into());
        }
        windows::save(
            &file,
            &serde_json::to_vec(&backup).map_err(|e| e.to_string())?,
        )?;
        if current()? != backup.before {
            return Err("Windows 代理配置刚刚变更，未接管".into());
        }
        self.active = Some((bridge, owned.clone()));
        apply(&owned)?;
        if current()? != owned {
            return Err("Windows 未采用指定的代理配置，请检查系统策略".into());
        }
        Ok(())
    }
    pub fn address(&self) -> Option<&str> {
        self.active.as_ref().map(|(_, s)| s.server.as_str())
    }
    pub fn close(&mut self) -> Result<()> {
        if self.active.is_some() || self.detached {
            recover().map_err(|e| format!("恢复系统代理失败，请检查 Windows 代理设置：{e}"))?;
            self.active.take();
            self.detached = false;
        }
        Ok(())
    }
}
impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.close();
    }
}
#[test]
fn restore_only_owned_proxy() {
    let before = Options {
        flags: 11,
        server: "localhost:8181".into(),
        bypass: "localhost".into(),
    };
    let owned = Options {
        flags: 3,
        server: "127.0.0.1:12345".into(),
        bypass: bypass(&["=exact.example".into(), "other.example".into()]).unwrap(),
    };
    assert!(owned
        .bypass
        .ends_with(";exact.example;other.example;*.other.example"));
    let b = Backup {
        before: before.clone(),
        owned: owned.clone(),
    };
    assert!(restore_if_owned(&b, &owned, |s| {
        assert_eq!(s, &before);
        Ok(())
    })
    .unwrap());
    assert!(!restore_if_owned(&b, &before, |_| panic!("must not write")).unwrap());
}
#[test]
fn query_only() {
    assert!(current().is_ok())
}
