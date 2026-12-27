//! Native Windows tray. Only the main webview owns the selected node and
//! connection policy. Tray commands go through the same UI actions.
use serde::Deserialize;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex,
};
use tauri::{
    ipc::Channel,
    menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent},
    AppHandle, Manager, State, Window, WindowEvent, Wry,
};

pub struct Tray {
    icon: TrayIcon,
    status: MenuItem<Wry>,
    start: MenuItem<Wry>,
    stop: MenuItem<Wry>,
    modes: [CheckMenuItem<Wry>; 4],
    channel: Mutex<Option<Channel<String>>>,
    hide_on_close: AtomicBool,
    exiting: AtomicBool,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct View {
    status: String,
    proxy: bool,
    global: bool,
    ai: bool,
    ready: bool,
    running: bool,
    busy: bool,
    selected: bool,
    hide_on_close: bool,
}

impl View {
    fn can_start(&self) -> bool {
        self.ready && self.selected && !self.busy && !self.running
    }
    fn can_stop(&self) -> bool {
        self.running && !self.busy
    }
    fn can_switch(&self) -> bool {
        self.ready && !self.running && !self.busy && !self.ai
    }
    fn choices(&self) -> [bool; 4] {
        [!self.proxy, self.proxy, !self.global, self.global]
    }
}

impl Tray {
    // A successful build alone does not guarantee that Explorer accepted
    // the icon. Never hide the only accessible window without checking it.
    fn refresh_tip(&self) -> bool {
        let label = self.status.text().unwrap_or_default();
        self.icon
            .set_tooltip(Some(format!("Tuboshu · {label}")))
            .is_ok()
    }
    fn sync(&self, v: View) -> tauri::Result<bool> {
        self.hide_on_close.store(v.hide_on_close, Ordering::Release);
        let label = format!(
            "{} · {}{}",
            if v.proxy { "系统代理" } else { "TUN" },
            v.status,
            if v.ai { " · AI 模式" } else { "" }
        );
        self.status.set_text(&label)?;
        self.start.set_enabled(v.can_start())?;
        self.stop.set_enabled(v.can_stop())?;
        for (item, on) in self.modes.iter().zip(v.choices()) {
            item.set_checked(on)?;
            item.set_enabled(v.can_switch() && !on)?;
        }
        Ok(self.refresh_tip())
    }
    fn send(&self, id: &str) -> bool {
        let channel = self.channel.lock().ok().and_then(|c| c.clone());
        channel.is_some_and(|c| c.send(id.to_string()).is_ok())
    }
}

fn show(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

fn quit(app: &AppHandle, state: &Tray) {
    if state.exiting.swap(true, Ordering::AcqRel) {
        return;
    }
    // Wait for pending vault writes. If WebView2 is unavailable, the native
    // Exit handler still stops the helper and restores our system proxy.
    if !state.send("quit") {
        app.exit(0);
        return;
    }
    let app = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(6));
        app.exit(0);
    });
}

fn action(app: &AppHandle, id: &str) {
    let Some(tray) = app.try_state::<Tray>() else {
        return;
    };
    match id {
        "show" => show(app),
        "quit" => quit(app, &tray),
        "start" | "stop" | "tun" | "proxy" | "rules" | "global"
            if !tray.exiting.load(Ordering::Acquire) =>
        {
            if !tray.send(id) {
                show(app)
            }
        }
        _ => {}
    }
}

pub fn window_event(window: &Window, event: &WindowEvent) {
    if window.label() != "main" {
        return;
    }
    if let WindowEvent::CloseRequested { api, .. } = event {
        let Some(tray) = window.try_state::<Tray>() else {
            return;
        };
        api.prevent_close();
        if tray.exiting.load(Ordering::Acquire) {
            return;
        }
        if tray.hide_on_close.load(Ordering::Acquire) {
            if !tray.refresh_tip() || window.hide().is_err() {
                let _ = window.minimize();
            }
        } else {
            quit(window.app_handle(), &tray)
        }
    }
}

pub fn install(app: &AppHandle) -> tauri::Result<()> {
    let item =
        |id: &str, label: &str, enabled| MenuItem::with_id(app, id, label, enabled, None::<&str>);
    let check = |id: &str, label: &str, checked| {
        CheckMenuItem::with_id(app, id, label, false, checked, None::<&str>)
    };
    let status = item("status", "Tuboshu · 启动中", false)?;
    let display = item("show", "显示主界面", true)?;
    let start = item("start", "启动", false)?;
    let stop = item("stop", "断开", false)?;
    let modes = [
        check("tun", "TUN 模式", true)?,
        check("proxy", "系统代理", false)?,
        check("rules", "规则模式", true)?,
        check("global", "全局模式", false)?,
    ];
    let exit = item("quit", "关闭并退出", true)?;
    let line = || PredefinedMenuItem::separator(app);
    let menu = Menu::with_items(
        app,
        &[
            &status,
            &display,
            &line()?,
            &start,
            &stop,
            &line()?,
            &modes[0],
            &modes[1],
            &line()?,
            &modes[2],
            &modes[3],
            &line()?,
            &exit,
        ],
    )?;
    let mut builder = TrayIconBuilder::with_id("tuboshu")
        .tooltip("Tuboshu")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, e| action(app, e.id().as_ref()))
        .on_tray_icon_event(|icon, e| {
            if matches!(
                e,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                }
            ) {
                show(icon.app_handle())
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone())
    }
    let icon = builder.build(app)?;
    app.manage(Tray {
        icon,
        status,
        start,
        stop,
        modes,
        channel: Mutex::new(None),
        hide_on_close: AtomicBool::new(true),
        exiting: AtomicBool::new(false),
    });
    Ok(())
}

#[tauri::command]
pub fn register_tray(app: AppHandle, channel: Channel<String>) -> crate::Result<()> {
    let tray = app
        .try_state::<Tray>()
        .ok_or("托盘不可用，关闭窗口将退出")?;
    *tray.channel.lock().map_err(|_| "托盘通道异常")? = Some(channel);
    Ok(())
}
#[tauri::command]
pub fn sync_tray(tray: State<Tray>, view: View) -> crate::Result<bool> {
    tray.sync(view).map_err(|e| {
        eprintln!("sync tray {e:?}");
        e.to_string()
    })
}
#[tauri::command]
pub fn show_main(app: AppHandle) {
    show(&app)
}
#[tauri::command]
pub fn request_exit(app: AppHandle) {
    if let Some(tray) = app.try_state::<Tray>() {
        quit(&app, &tray)
    } else {
        app.exit(0)
    }
}
#[tauri::command]
pub fn finish_exit(app: AppHandle, tray: State<Tray>) {
    if tray.exiting.load(Ordering::Acquire) {
        app.exit(0)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    // Isolated WebView: neither the production vault nor the engine command
    // is registered. Exercise the real native event loop and tray IPC.
    #[tauri::command]
    fn load_profiles() -> serde_json::Value {
        serde_json::json!({})
    }
    #[tauri::command]
    fn save_profiles() {}
    #[test]
    #[ignore = "requires a Windows desktop and WebView2"]
    fn tray_window_smoke() {
        use std::time::{Duration, Instant};
        let dir = std::env::current_dir()
            .unwrap()
            .join("target")
            .join(format!("tray-test-{}", std::process::id()));
        let result = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let flag = result.clone();
        let app = tauri::Builder::default()
            .any_thread()
            .on_window_event(window_event)
            .invoke_handler(tauri::generate_handler![
                register_tray,
                sync_tray,
                show_main,
                finish_exit,
                load_profiles,
                save_profiles
            ])
            .setup(move |app| {
                assert!(app.default_window_icon().is_some());
                let window =
                    tauri::WebviewWindowBuilder::from_config(app, &app.config().app.windows[0])?
                        .title("Tuboshu · 托盘自检")
                        .data_directory(dir)
                        .build()?;
                install(app.handle())?;
                let a = app.handle().clone();
                std::thread::spawn(move || {
                    let wait = |test: &dyn Fn() -> bool, stage: usize| {
                        let until = Instant::now() + Duration::from_secs(12);
                        while !test() {
                            if Instant::now() >= until {
                                eprintln!(
                                    "channel={} status={:?}",
                                    a.state::<Tray>().channel.lock().unwrap().is_some(),
                                    a.state::<Tray>().status.text()
                                );
                                a.exit(1);
                                return false;
                            }
                            std::thread::sleep(Duration::from_millis(60));
                        }
                        flag.store(stage, Ordering::Release);
                        true
                    };
                    let t = a.state::<Tray>();
                    if !wait(&|| t.modes[1].is_enabled().unwrap_or(false), 1) {
                        return;
                    }
                    eprintln!("tray rect {:?} status {:?}", t.icon.rect(), t.status.text());
                    let available = t.refresh_tip();
                    eprintln!("notification area available: {available}");
                    window.close().unwrap();
                    if !wait(
                        &|| {
                            if available {
                                matches!(window.is_visible(), Ok(false))
                            } else {
                                matches!(window.is_minimized(), Ok(true))
                            }
                        },
                        2,
                    ) {
                        return;
                    }
                    action(&a, "global");
                    if !wait(&|| t.modes[3].is_checked().unwrap_or(false), 3) {
                        return;
                    }
                    action(&a, "show");
                    if !wait(
                        &|| {
                            matches!(window.is_visible(), Ok(true))
                                && matches!(window.is_minimized(), Ok(false))
                        },
                        4,
                    ) {
                        return;
                    }
                    action(&a, "quit");
                });
                Ok(())
            })
            .build(tauri::generate_context!())
            .unwrap();
        let code = app.run_return(|_, _| {});
        assert_eq!(
            result.load(Ordering::Acquire),
            4,
            "failed to complete registration / hide / switch / show"
        );
        assert_eq!(code, 0);
    }
    #[test]
    fn menu_follows_connection() {
        let mut v = View {
            status: "未连接".into(),
            selected: false,
            ready: true,
            running: false,
            busy: false,
            ai: false,
            proxy: false,
            global: false,
            hide_on_close: true,
        };
        assert!(!v.can_start() && !v.can_stop() && v.can_switch());
        v.selected = true;
        assert!(v.can_start());
        assert_eq!(v.choices(), [true, false, true, false]);
        v.running = true;
        assert!(!v.can_start() && v.can_stop() && !v.can_switch());
        v.busy = true;
        assert!(!v.can_stop());
        v.busy = false;
        v.running = false;
        v.ai = true;
        v.global = true;
        assert!(v.can_start() && !v.can_switch());
        assert_eq!(v.choices(), [true, false, false, true]);
    }
}
