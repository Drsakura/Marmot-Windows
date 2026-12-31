//! Self-update the x64 desktop executable. Network input never selects a URL,
//! command line or destination. Both the UI process and the elevated writer
//! authenticate the exact bytes in memory before replacing anything.
use crate::Result;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::windows::{
        io::{AsRawHandle, FromRawHandle},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    ptr::{null, null_mut},
    sync::Mutex,
};
use windows_sys::Win32::{
    Foundation::WAIT_OBJECT_0, Security::Cryptography::*, System::Threading::*, UI::Shell::*,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const PUBLIC: &[u8] = include_bytes!("../update-public.bin");
const MAX: usize = 96 * 1024 * 1024;
const INVALID: &str = "更新签名或内容校验失败，已保留当前版本";
const NETWORK: &str = "无法从 GitHub 获取更新，请检查网络后重试";
const RELEASE: &str = "https://api.github.com/repos/Drsakura/Marmot-Windows/releases/latest";
const DOWNLOAD: &str = "https://github.com/Drsakura/Marmot-Windows/releases/download";
const MANIFEST: &str = "Tuboshu-update-x64.json";
const BACKUP: &str = "Tuboshu.previous";
static LOCK: Mutex<()> = Mutex::new(());

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: String,
    size: usize,
    sha256: String,
    signature: String,
}

fn version(v: &str) -> Result<[u32; 3]> {
    let mut parts = v.split('.');
    let mut fields = [0; 3];
    for field in &mut fields {
        let part = parts.next().ok_or(INVALID)?;
        *field = part.parse().map_err(|_| INVALID)?;
        if part != field.to_string() {
            return Err(INVALID.into());
        }
    }
    if parts.next().is_some() {
        return Err(INVALID.into());
    }
    Ok(fields)
}

fn verify(msg: &[u8], sig: &[u8]) -> bool {
    let digest = Sha256::digest(msg);
    let pad = BCRYPT_PKCS1_PADDING_INFO {
        pszAlgId: BCRYPT_SHA256_ALGORITHM,
    };
    unsafe {
        let (mut alg, mut key) = (null_mut(), null_mut());
        if BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_RSA_ALGORITHM, null(), 0) < 0 {
            return false;
        }
        let mut valid = false;
        if BCryptImportKeyPair(
            alg,
            null_mut(),
            BCRYPT_RSAPUBLIC_BLOB,
            &mut key,
            PUBLIC.as_ptr(),
            PUBLIC.len() as u32,
            0,
        ) >= 0
        {
            valid = BCryptVerifySignature(
                key,
                (&pad as *const BCRYPT_PKCS1_PADDING_INFO).cast(),
                digest.as_ptr(),
                32,
                sig.as_ptr(),
                sig.len() as u32,
                BCRYPT_PAD_PKCS1,
            ) >= 0;
            BCryptDestroyKey(key);
        }
        BCryptCloseAlgorithmProvider(alg, 0);
        valid
    }
}

impl Manifest {
    fn parse(data: &[u8], current: &str) -> Result<Self> {
        let m: Self = serde_json::from_slice(data).map_err(|_| INVALID)?;
        if version(&m.version)? <= version(current)?
            || !(1024..=MAX).contains(&m.size)
            || m.sha256.len() != 64
            || !m.sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(INVALID.into());
        }
        let message = format!(
            "Tuboshu/Windows/x64/1|{}|{}|{}",
            m.version, m.size, m.sha256
        );
        let sig = STANDARD.decode(&m.signature).map_err(|_| INVALID)?;
        if sig.len() != 384 || !verify(message.as_bytes(), &sig) {
            return Err(INVALID.into());
        }
        Ok(m)
    }
    fn check(&self, data: &[u8]) -> Result<()> {
        if data.len() != self.size
            || !data.starts_with(b"MZ")
            || format!("{:x}", Sha256::digest(data)) != self.sha256
        {
            return Err(INVALID.into());
        }
        Ok(())
    }
}

fn fetch(url: &str, limit: usize) -> Result<Vec<u8>> {
    let curl =
        PathBuf::from(std::env::var_os("SystemRoot").ok_or(NETWORK)?).join("System32/curl.exe");
    let mut child = Command::new(curl)
        .creation_flags(0x08000000)
        .args([
            "-q",
            "--silent",
            "--fail",
            "--globoff",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--location",
            "--max-redirs",
            "4",
            "--connect-timeout",
            "10",
            "--max-time",
            if limit > 1024 * 1024 { "300" } else { "30" },
            "--user-agent",
            "Tuboshu-Windows-updater",
            "--max-filesize",
            &limit.to_string(),
            url,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| NETWORK)?;
    let mut data = Vec::new();
    let read = child
        .stdout
        .take()
        .unwrap()
        .take(limit as u64 + 1)
        .read_to_end(&mut data);
    if read.is_err() || data.len() > limit {
        let _ = child.kill();
    }
    if !child.wait().map_err(|_| NETWORK)?.success() || read.is_err() || data.len() > limit {
        return Err(NETWORK.into());
    }
    Ok(data)
}

fn cache_dir() -> Result<PathBuf> {
    Ok(
        PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or("找不到本地数据目录")?)
            .join("com.iswayne.tuboshu")
            .join("updates"),
    )
}

fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path)
        .map_err(|_| INVALID)?
        .take(max as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| INVALID)?;
    if data.len() > max {
        return Err(INVALID.into());
    }
    Ok(data)
}

fn cached(dir: &Path, current: &str) -> Result<(Manifest, Vec<u8>)> {
    let m = Manifest::parse(&read_bounded(&dir.join(MANIFEST), 4096)?, current)?;
    let bytes = read_bounded(&dir.join("payload.bin"), m.size)?;
    m.check(&bytes)?;
    Ok((m, bytes))
}

fn stage(dir: &Path, name: &str, data: &[u8]) -> Result<()> {
    let tmp = dir.join(format!("{}.{}.tmp", name, std::process::id()));
    write_new(&tmp, data).map_err(|_| "保存更新失败，请检查磁盘空间和权限")?;
    fs::rename(tmp, dir.join(name)).map_err(|_| "更新缓存被占用")?;
    Ok(())
}

fn write_new(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut f = OpenOptions::new().write(true).create_new(true).open(path)?;
    let result = f.write_all(data).and_then(|_| f.sync_all());
    drop(f);
    if result.is_err() {
        let _ = fs::remove_file(path);
    }
    result
}

fn check(
    dir: &Path,
    current: &str,
    get: impl Fn(&str, usize) -> Result<Vec<u8>>,
) -> Result<Option<String>> {
    #[derive(Deserialize)]
    struct Release {
        tag_name: String,
        draft: bool,
        prerelease: bool,
    }
    let r: Release = serde_json::from_slice(&get(RELEASE, 1024 * 1024)?).map_err(|_| NETWORK)?;
    if r.draft || r.prerelease {
        return Ok(None);
    }
    let latest = r.tag_name.strip_prefix('v').ok_or(INVALID)?;
    if version(latest)? <= version(current)? {
        return Ok(None);
    }
    let base = format!("{DOWNLOAD}/v{latest}");
    let doc = get(&format!("{base}/{MANIFEST}"), 4096)?;
    let m = Manifest::parse(&doc, current)?;
    if latest != m.version {
        return Err(INVALID.into());
    }
    let bytes = get(&format!("{base}/Tuboshu-{latest}-update-x64.bin"), m.size)?;
    m.check(&bytes)?;
    fs::create_dir_all(dir).map_err(|_| "无法创建更新缓存")?;
    stage(dir, "payload.bin", &bytes)?;
    stage(dir, MANIFEST, &doc)?;
    Ok(Some(m.version))
}

#[tauri::command]
pub async fn update_info(online: bool) -> Result<serde_json::Value> {
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = LOCK.try_lock().map_err(|_| "更新操作进行中")?;
        let dir = cache_dir()?;
        let pending = if let Ok((m, _)) = cached(&dir, VERSION) {
            Some(m.version)
        } else if online {
            check(&dir, VERSION, fetch)?
        } else {
            None
        };
        Ok(serde_json::json!({"current":VERSION,"pending":pending}))
    })
    .await
    .map_err(|e| e.to_string())?
}

fn target() -> Result<PathBuf> {
    let path = std::env::current_exe().map_err(|e| e.to_string())?;
    if !path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("Tuboshu.exe"))
    {
        return Err("请使用原文件名 Tuboshu.exe 启动后再更新".into());
    }
    Ok(path)
}

// Windows allows a running executable to be renamed but not overwritten.
// Write and flush first, then keep the old image as a local rollback copy.
fn replace(exe: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let next = exe.with_file_name(format!("Tuboshu.{}.new", std::process::id()));
    let backup = exe.with_file_name(BACKUP);
    write_new(&next, bytes)?;
    if let Err(e) = fs::rename(exe, &backup) {
        let _ = fs::remove_file(next);
        return Err(e);
    }
    if let Err(e) = fs::rename(&next, exe) {
        fs::rename(backup, exe)?;
        let _ = fs::remove_file(next);
        return Err(e);
    }
    Ok(())
}

fn elevate(exe: &Path, requested: &str) -> Result<()> {
    let path = crate::windows::wide(exe);
    let params = crate::windows::wide(format!("--apply-update {requested}"));
    let verb = crate::windows::wide("runas");
    unsafe {
        let mut info = SHELLEXECUTEINFOW::default();
        info.cbSize = std::mem::size_of_val(&info) as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        info.lpVerb = verb.as_ptr();
        info.lpFile = path.as_ptr();
        info.lpParameters = params.as_ptr();
        if ShellExecuteExW(&mut info) == 0 || info.hProcess.is_null() {
            return Err("未取得更新权限，已保留当前连接，可稍后重试".into());
        }
        let handle = File::from_raw_handle(info.hProcess);
        let mut code = 1;
        if WaitForSingleObject(handle.as_raw_handle(), INFINITE) != WAIT_OBJECT_0
            || GetExitCodeProcess(handle.as_raw_handle(), &mut code) == 0
            || code != 0
        {
            return Err(
                "更新写入失败，请检查程序目录权限和文件占用，并使用同一 Windows 账户授权".into(),
            );
        }
    }
    Ok(())
}

// Never accept paths or commands from the webview or elevation arguments.
pub fn install(requested: &str, may_elevate: bool) -> Result<PathBuf> {
    let exe = target()?;
    let (manifest, bytes) = cached(&cache_dir()?, VERSION)?;
    if requested != manifest.version {
        return Err(INVALID.into());
    }
    match replace(&exe, &bytes) {
        Ok(()) => {}
        Err(e)
            if may_elevate
                && e.kind() == std::io::ErrorKind::PermissionDenied
                && crate::windows::elevated() == Some(false) =>
        {
            elevate(&exe, requested)?;
        }
        Err(e) => return Err(format!("无法替换客户端，请检查文件占用和写入权限：{e}")),
    }
    Ok(exe)
}

#[tauri::command]
pub async fn restart_update(app: tauri::AppHandle, version: String) -> Result<()> {
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = LOCK.try_lock().map_err(|_| "更新操作进行中")?;
        let exe = install(&version, true)?;
        // The original GUI starts the new one with its own token. Only the
        // write operation may be elevated. Exit releases TUN, proxy and vault.
        if let Err(e) = Command::new(&exe)
            .arg("--after-update")
            .arg(std::process::id().to_string())
            .spawn()
        {
            let _ = fs::rename(exe.with_file_name(BACKUP), &exe);
            return Err(format!(
                "新版未能启动，请检查程序目录中的 Tuboshu.exe 和 Tuboshu.previous：{e}"
            ));
        }
        app.exit(0);
        Ok(())
    })
    .await
    .map_err(|e| e.to_string())?
}

pub fn wait_previous(pid: u32) -> bool {
    if pid == std::process::id() || pid == 0 {
        return false;
    }
    unsafe {
        let h = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if h.is_null() {
            return true;
        }
        let h = File::from_raw_handle(h);
        WaitForSingleObject(h.as_raw_handle(), 60000) == WAIT_OBJECT_0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "tuboshu-{name}-{}-{}",
            std::process::id(),
            std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        dir
    }
    #[test]
    fn release_policy() {
        assert!(version("0.10.1").unwrap() > version("0.9.99").unwrap());
        for v in [
            "0.6.3/../",
            "0.6.3-beta",
            "0.6",
            "0.06.5",
            "0.+6.5",
            "0.6.3.1",
        ] {
            assert!(version(v).is_err())
        }
        for (tag, draft, pre) in [
            ("v0.6.2", false, false),
            ("v0.6.3", false, false),
            ("v9.0.0", true, false),
            ("v9.0.0", false, true),
        ] {
            let result = check(Path::new("."), "0.6.3", |url, _| {
                assert_eq!(url, RELEASE);
                Ok(serde_json::to_vec(
                    &serde_json::json!({"tag_name":tag,"draft":draft,"prerelease":pre}),
                )
                .unwrap())
            })
            .unwrap();
            assert!(result.is_none())
        }
        assert!(!verify(b"invalid", &[0u8; 384]));
    }
    #[test]
    fn swap_running_copy() {
        // The test harness runs a second copy with no GUI, helpers or vault.
        if std::env::var_os("TUBOSHU_SWAP_TEST_CHILD").is_some() {
            let exe = target().unwrap();
            let original = fs::read(&exe).unwrap();
            replace(&exe, &original).unwrap();
            assert_eq!(
                fs::metadata(exe.with_file_name(BACKUP)).unwrap().len(),
                original.len() as u64
            );
            assert!(Command::new(exe)
                .args(["--exact", "update::tests::release_policy"])
                .status()
                .unwrap()
                .success());
            return;
        }
        let dir = temp("running");
        let exe = dir.join("Tuboshu.exe");
        fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
        assert!(Command::new(&exe)
            .args(["--exact", "update::tests::swap_running_copy"])
            .env("TUBOSHU_SWAP_TEST_CHILD", "1")
            .status()
            .unwrap()
            .success());
        fs::remove_file(exe).unwrap();
        fs::remove_file(dir.join(BACKUP)).unwrap();
        fs::remove_dir(dir).unwrap();
    }
    #[test]
    #[ignore = "run by build.ps1 -SignUpdate after signing"]
    fn signed_artifacts() {
        let dist = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../dist")
            .join(format!("v{VERSION}"));
        let manifest = fs::read(dist.join(MANIFEST)).unwrap();
        let payload = fs::read(dist.join(format!("Tuboshu-{VERSION}-update-x64.bin"))).unwrap();
        let dir = temp("verified");
        let version = check(&dir, "0.0.0", |url, _| {
            if url == RELEASE {
                return Ok(format!(
                    r#"{{"tag_name":"v{VERSION}","draft":false,"prerelease":false}}"#
                )
                .into_bytes());
            }
            if url == format!("{DOWNLOAD}/v{VERSION}/{MANIFEST}") {
                return Ok(manifest.clone());
            }
            assert_eq!(
                url,
                format!("{DOWNLOAD}/v{VERSION}/Tuboshu-{VERSION}-update-x64.bin")
            );
            Ok(payload.clone())
        })
        .unwrap();
        assert_eq!(version.as_deref(), Some(VERSION));
        assert!(cached(&dir, "0.0.0").is_ok());
        assert!(cached(&dir, VERSION).is_err());
        let mut tampered: serde_json::Value = serde_json::from_slice(&manifest).unwrap();
        tampered["version"] = serde_json::json!("99.99.99");
        assert!(Manifest::parse(&serde_json::to_vec(&tampered).unwrap(), "0.0.0").is_err());
        let mut bad = payload;
        bad[1023] ^= 1;
        stage(&dir, "payload.bin", &bad).unwrap();
        assert!(cached(&dir, "0.0.0").is_err());
        fs::remove_file(dir.join("payload.bin")).unwrap();
        fs::remove_file(dir.join(MANIFEST)).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
