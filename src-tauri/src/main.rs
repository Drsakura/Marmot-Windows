#![windows_subsystem = "windows"]
mod bridge;
mod core;
mod diagnostic;
mod lan;
mod policy;
mod preset;
mod profile;
mod protocol;
mod routes;
mod singbox;
mod subscription;
mod system_proxy;
mod traffic;
mod tray;
mod tun;
mod update;
mod windows;
use serde_json::{json, Value};
use std::{
    fs::{self, File},
    os::windows::{fs::OpenOptionsExt, process::CommandExt},
    path::{Path, PathBuf},
    sync::Mutex,
};
use tauri::{Manager, State};
type Result<T> = std::result::Result<T, String>;
#[derive(Default)]
struct Runtime {
    pipe: Mutex<Option<(File, bool)>>,
    trace: Mutex<diagnostic::Trace>,
    vault: Mutex<()>,
}

fn window_title(admin: Option<bool>, helper: Option<bool>, proxy: bool, status: &str) -> String {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "X64",
        "x86" => "X86",
        "aarch64" => "ARM64",
        other => other,
    };
    let privilege = match (admin, helper) {
        (Some(true), _) => "以管理员身份运行",
        (Some(false), Some(true)) => "普通权限（助手已提权）",
        (Some(false), _) => "普通权限",
        (None, _) => "权限未知",
    };
    let mode = if proxy { "系统代理" } else { "TUN" };
    format!(
        "Tuboshu - V{} - {arch} - {privilege} - {mode} {status}",
        env!("CARGO_PKG_VERSION")
    )
}

#[tauri::command]
fn sync_title(
    window: tauri::WebviewWindow,
    proxy: bool,
    status: &str,
    helper_elevated: Option<bool>,
) -> Result<()> {
    if !matches!(
        status,
        "未连接"
            | "代理就绪"
            | "TUN 就绪"
            | "启动中"
            | "处理中"
            | "握手中"
            | "已连接"
            | "重连中"
            | "链路中断"
            | "状态未知"
            | "代理已变更"
    ) {
        return Err("未知连接状态".into());
    }
    window
        .set_title(&window_title(
            windows::elevated(),
            helper_elevated,
            proxy,
            status,
        ))
        .map_err(|e| e.to_string())
}

#[test]
fn title_separates_gui_and_helper_privileges() {
    assert!(windows::elevated().is_some());
    let idle = window_title(Some(false), None, false, "未连接");
    assert!(idle.contains(env!("CARGO_PKG_VERSION")) && idle.ends_with("普通权限 - TUN 未连接"));
    let active = window_title(Some(false), Some(true), false, "已连接");
    assert!(active.contains("助手已提权") && !active.contains("以管理员身份运行"));
    assert!(window_title(Some(true), Some(true), true, "状态未知")
        .ends_with("以管理员身份运行 - 系统代理 状态未知"));
    assert!(window_title(None, None, false, "握手中").contains("权限未知"));
}

fn vault(app: &tauri::AppHandle) -> Result<PathBuf> {
    let dir = app.path().app_local_data_dir().map_err(|e| e.to_string())?;
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir.join("profiles.dpapi"))
}
#[tauri::command]
fn load_profiles(app: tauri::AppHandle, state: State<Runtime>) -> Result<Value> {
    let _guard = state.vault.lock().map_err(|_| "节点库锁定")?;
    let bytes = match fs::read(vault(&app)?) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Value::Null),
        Err(e) => return Err(e.to_string()),
    };
    let decoded = windows::crypt(&bytes, false)?;
    serde_json::from_slice(&decoded).map_err(|_| "节点库损坏，已停止写入".into())
}
#[tauri::command]
fn save_profiles(app: tauri::AppHandle, state: State<Runtime>, profiles: Value) -> Result<()> {
    let _guard = state.vault.lock().map_err(|_| "节点库锁定")?;
    let data = serde_json::to_vec(&profiles).map_err(|e| e.to_string())?;
    if data.len() > 8_000_000 {
        return Err("节点库过大".into());
    }
    windows::save(&vault(&app)?, &data)
}
#[tauri::command]
fn parse_links(text: String) -> Result<Vec<profile::Node>> {
    let links: Vec<_> = text
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if links.is_empty() || links.len() > 500 {
        return Err("一次可导入 1–500 条设备链接".into());
    }
    links
        .iter()
        .enumerate()
        .map(|(i, s)| singbox::node(s).map_err(|e| format!("第 {} 行：{e}", i + 1)))
        .collect()
}

fn call(state: &Runtime, r: core::Request) -> Result<Value> {
    let mut pipe = state.pipe.lock().map_err(|_| "控制通道已锁定")?;
    let start = std::time::Instant::now();
    let result = exchange(&mut pipe, &r);
    if let Ok(mut t) = state.trace.lock() {
        t.record(&r, &result, start.elapsed());
    }
    result
}
fn exchange(pipe: &mut Option<(File, bool)>, r: &core::Request) -> Result<Value> {
    if matches!(r, core::Request::Restore) && !pipe.as_ref().is_some_and(|(_, p)| *p) {
        return Ok(json!({"restored":system_proxy::recover()?}));
    }
    if let core::Request::Start { proxy, .. } = r {
        if pipe.as_ref().is_some_and(|(_, p)| p != proxy) {
            exchange(
                pipe,
                &core::Request::Stop {
                    cause: core::StopCause::Switch,
                },
            )?;
            pipe.take();
        }
    }
    if pipe.is_none() {
        if let core::Request::Start {
            ref link,
            ref mode,
            ref direct,
            proxy,
            ai,
            rules,
            preset,
            ..
        } = r
        {
            policy::compile(rules)?;
            if *ai
                || singbox::supports(link) && !proxy
                || mode == "strict" && (*preset || rules.iter().any(|r| r.enabled))
            {
                tun::validate(link, mode, direct, *ai, *proxy)?;
            } else if singbox::supports(link) {
                singbox::config(link, mode, direct, 1080)?;
            } else {
                profile::config(link, mode, direct)?;
            }
            *pipe = Some((windows::launch(*proxy)?, *proxy));
        } else {
            return Ok(json!({"running":false}));
        }
    }
    let f = &mut pipe.as_mut().unwrap().0;
    let result: Result<Result<Value>> = windows::send(f, r).and_then(|_| windows::recv(f));
    if result.is_err() {
        *pipe = None
    }
    result?
}
#[tauri::command]
async fn engine(app: tauri::AppHandle, request: core::Request) -> Result<Value> {
    tauri::async_runtime::spawn_blocking(move || call(&app.state::<Runtime>(), request))
        .await
        .map_err(|e| e.to_string())?
}
#[tauri::command]
async fn speed_test(app: tauri::AppHandle, probe: Option<bool>) -> Result<f64> {
    tauri::async_runtime::spawn_blocking(move || {
        let s = call(&app.state::<Runtime>(), core::Request::Ready)?;
        if s["secure"] != true {
            return Err("请先连接节点".into());
        }
        let path = PathBuf::from(std::env::var_os("SystemRoot").ok_or("未找到系统目录")?)
            .join("System32/curl.exe");
        let mut cmd = std::process::Command::new(path);
        cmd.creation_flags(0x08000000).arg("-q");
        if let Some(addr) = s["proxyAddress"].as_str() {
            cmd.args(["--noproxy", "", "--proxy", addr]);
        } else {
            cmd.args(["--noproxy", "*"]);
        }
        if probe == Some(true) {
            let out = cmd
                .args([
                    "-4",
                    "--max-time",
                    "6",
                    "--fail",
                    "-s",
                    "-o",
                    "NUL",
                    "-w",
                    "%{size_download}",
                    "https://speed.cloudflare.com/__down?bytes=1",
                ])
                .output()
                .map_err(|e| e.to_string())?;
            return Ok(if out.status.success() && out.stdout == b"1" {
                1.0
            } else {
                0.0
            });
        }
        let output = cmd
            .creation_flags(0x08000000)
            .args([
                "-4",
                "--max-time",
                "30",
                "--fail",
                "-s",
                "-o",
                "NUL",
                "-w",
                "%{size_download} %{speed_download}",
                "https://speed.cloudflare.com/__down?bytes=10000000",
            ])
            .output()
            .map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&output.stdout);
        let mut fields = text.split_whitespace();
        if !output.status.success() || fields.next() != Some("10000000") {
            return Err("测速未完成，请检查网络或稍后重试".into());
        }
        fields
            .next()
            .and_then(|x| x.parse::<f64>().ok())
            .ok_or_else(|| "测速结果无效".to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}
fn startup_error(message: &str) -> ! {
    eprintln!("{message}");
    let text: Vec<u16> = message.encode_utf16().chain([0]).collect();
    unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            windows_sys::w!("Tuboshu"),
            0x10,
        );
    }
    std::process::exit(1)
}

// Checking ACLs or directory existence alone cannot tell us whether the
// current process can create the files that WebView2 needs.
fn probe_dir(dir: &Path) -> std::io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_DELETE_ON_CLOSE;
    fs::create_dir_all(dir)?;
    File::options()
        .write(true)
        .create_new(true)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .open(dir.join(format!(".tuboshu-check-{}", std::process::id())))?
        .sync_all()
}

fn try_caches(
    dirs: impl IntoIterator<Item = PathBuf>,
    mut create: impl FnMut(&Path) -> Result<()>,
) -> Result<()> {
    let mut errors = Vec::new();
    for dir in dirs {
        let result = probe_dir(&dir)
            .map_err(|e| format!("缓存不可写：{e}"))
            .and_then(|_| create(&dir));
        match result {
            Ok(()) => return Ok(()),
            Err(e) => {
                let error = format!("{}\n{e}", dir.display());
                eprintln!("{error}");
                errors.push(error);
            }
        }
    }
    Err(format!(
        "无法初始化 WebView2。节点库未改动。\n\n{}",
        errors.join("\n\n")
    ))
}

fn open_window(app: &tauri::App) -> Result<()> {
    // Lock the existing vault before creating any windows. Older versions use
    // the root of app_local_data_dir as WebView2 user data. Keep the vault at
    // that path, but isolate the browser cache so an old EBWebView cannot
    // block startup after an upgrade.
    let data = app.path().app_local_data_dir().map_err(|e| e.to_string())?;
    probe_dir(&data).map_err(|e| {
        format!(
            "无法写入本机应用数据目录，节点库未改动。\n\n请将便携版 ZIP 完整解压到个人应用目录，再运行其中的 Tuboshu.exe。请勿直接运行受限构建目录里的 EXE。\n\n{}\n{e}",
            data.display()
        )
    })?;
    let path = data.join("profiles.dpapi");
    let lock = path.with_extension("lock");
    // LockFileEx accepts a read handle. Never request creation or write
    // access for an existing lock, including one left by a previous version.
    let file = match File::open(&lock) {
        Ok(file) => Ok(file),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock),
        Err(e) => Err(e),
    }
    .map_err(|e| format!("无法打开节点库锁文件：{e}"))?;
    if let Err(e) = file.try_lock() {
        return Err(match e {
            std::fs::TryLockError::WouldBlock => "Tuboshu 已在运行，请先退出旧窗口。".into(),
            _ => format!("无法锁定节点库：{e}"),
        });
    }
    app.manage(file);
    let mut dirs = vec![path.with_file_name("WebView2")];
    if let Ok(local) = app.path().local_data_dir() {
        dirs.push(local.join("Tuboshu").join("WebView2"));
    }
    try_caches(dirs, |dir| {
        tauri::WebviewWindowBuilder::from_config(app, &app.config().app.windows[0])
            .and_then(|b| {
                b.title(window_title(windows::elevated(), None, false, "未连接"))
                    .additional_browser_args("--disable-background-timer-throttling --disable-renderer-backgrounding --disable-backgrounding-occluded-windows")
                    .data_directory(dir.to_path_buf())
                    .build()
            })
            .map(|_| ())
            .map_err(|e| e.to_string())
    })
}

#[test]
fn cache_recovery_does_not_overwrite_data() {
    let base = std::env::temp_dir().join(format!("tuboshu-check-{}", std::process::id()));
    fs::create_dir(&base).unwrap();
    let existing = base.join("existing");
    File::create_new(&existing).unwrap();
    fs::write(&existing, b"keep").unwrap();
    let broken = base.join("broken");
    let good = base.join("good");
    let mut tried = Vec::new();
    try_caches([existing.clone(), broken.clone(), good.clone()], |dir| {
        tried.push(dir.to_path_buf());
        if dir == broken {
            Err("WebView2 error".into())
        } else {
            Ok(())
        }
    })
    .unwrap();
    assert_eq!(tried, [broken.clone(), good.clone()]);
    assert_eq!(fs::read(&existing).unwrap(), b"keep");
    fs::remove_file(existing).unwrap();
    for dir in [broken, good, base] {
        fs::remove_dir(dir).unwrap()
    }
}
fn main() {
    let args: Vec<_> = std::env::args().collect();
    if args.get(1).is_some_and(|v| v == "--apply-update") {
        let ok = args
            .get(2)
            .is_some_and(|v| update::install(v, false).is_ok());
        std::process::exit(if ok { 0 } else { 1 });
    }
    if args.get(1).is_some_and(|v| v == "--after-update")
        && !args
            .get(2)
            .and_then(|p| p.parse().ok())
            .is_some_and(update::wait_previous)
    {
        startup_error("旧版仍在退出。请稍后从原位置打开 Tuboshu。")
    }
    if matches!(
        args.get(1).map(String::as_str),
        Some("--helper" | "--proxy-helper")
    ) {
        if let Some(pid) = args.get(2).and_then(|s| s.parse().ok()) {
            let _ = core::helper(pid, args[1] == "--proxy-helper");
        }
        return;
    }
    let app = tauri::Builder::default()
        .manage(Runtime::default())
        .on_window_event(tray::window_event)
        .setup(|app| {
            if let Err(e) = open_window(app) {
                startup_error(&e)
            }
            if let Err(e) = tray::install(app.handle()) {
                eprintln!("托盘初始化失败: {e}");
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            sync_title,
            update::update_info,
            update::restart_update,
            tray::register_tray,
            tray::sync_tray,
            tray::show_main,
            tray::request_exit,
            tray::finish_exit,
            load_profiles,
            save_profiles,
            diagnostic::export_diagnostics,
            parse_links,
            policy::test_rule,
            preset::default_rules,
            policy::normalize_rule,
            subscription::fetch_subscription,
            singbox::check_core,
            singbox::tcp_delay,
            engine,
            speed_test
        ])
        .build(tauri::generate_context!())
        .unwrap_or_else(|e| startup_error(&format!("Tuboshu 初始化失败：{e}")));
    app.run(|app, event| {
        if matches!(event, tauri::RunEvent::Exit) {
            let state = app.state::<Runtime>();
            let _ = call(
                &state,
                core::Request::Stop {
                    cause: core::StopCause::Exit,
                },
            );
            if let Ok(mut pipe) = state.pipe.lock() {
                pipe.take();
            };
        }
    })
}
