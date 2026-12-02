//! rdesk 桌面 App（Tauri）：
//! - 启动随包安装的 rdesk-agent（`desktop --no-open`，后台运行，本机可被远程），主窗口显示本机页面
//!   http://127.0.0.1:47800/（设备 ID、服务器设置、谁在控制本机、断开、开机自启）；
//! - “远程管理”窗口打开服务器的管理后台：设备列表、远程桌面、远程终端、文件传输（作为管理端控制其它终端）；
//! - 关闭主窗口只是隐藏，托盘/菜单栏图标可再次打开；“退出 rdesk”同时结束后台 rdesk-agent。
//! 窗口里加载的都是网页（本机 Agent 或服务器），不开放任何 Tauri 接口给网页。
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tauri::menu::{MenuBuilder, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::webview::{DownloadEvent, NewWindowResponse};
use tauri::{AppHandle, Manager, RunEvent, Url, WebviewUrl, WebviewWindowBuilder, WindowEvent};

const PORT: u16 = 47800;
const LOCAL: &str = "http://127.0.0.1:47800/";
/// 本机页面据此识别自己运行在 App 里（隐藏网页里的“退出”，管理后台改为在 App 窗口打开）
const UA_MARK: &str = "rdesk-app";

fn agent_path() -> std::path::PathBuf {
    let exe = std::env::current_exe().unwrap_or_default();
    exe.with_file_name(if cfg!(windows) { "rdesk-agent.exe" } else { "rdesk-agent" })
}

/// 启动后台 rdesk-agent（已在运行时它自己会直接退出）
fn start_agent() {
    let mut cmd = Command::new(agent_path());
    cmd.args(["desktop", "--no-open"]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    match cmd.spawn() {
        Ok(mut c) => {
            // 前台进程把自己放到后台后很快退出，回收它
            std::thread::spawn(move || {
                let _ = c.wait();
            });
        }
        Err(e) => eprintln!("启动 rdesk-agent 失败：{e}"),
    }
}

/// 向本机 rdesk-agent 发一个 HTTP 请求，返回响应体
fn local_http(method: &str, path: &str) -> Option<String> {
    let mut s = TcpStream::connect_timeout(&([127, 0, 0, 1], PORT).into(), Duration::from_secs(1)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nX-Rdesk: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).ok()?;
    let mut out = String::new();
    s.read_to_string(&mut out).ok()?;
    out.split_once("\r\n\r\n").map(|(_, b)| b.to_string())
}

/// 服务器管理后台地址（由本机设置里的 ws(s):// 服务器地址换成 http(s)://）
fn console_url() -> Option<Url> {
    let body = local_http("GET", "/config.json")?;
    let server = body.split("\"server\":\"").nth(1)?.split('"').next()?.to_string();
    if server.is_empty() {
        return None;
    }
    let http = server.replacen("wss://", "https://", 1).replacen("ws://", "http://", 1);
    Url::parse(&format!("{}/", http.trim_end_matches('/'))).ok()
}

fn is_local(url: &Url) -> bool {
    url.scheme() == "tauri"
        || url.host_str() == Some("tauri.localhost")
        || (url.host_str() == Some("127.0.0.1") && url.port() == Some(PORT))
}

fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

/// 打开（或切到）远程管理窗口
fn open_console(app: &AppHandle, url: Option<Url>) {
    let app = app.clone();
    // 在独立线程里创建窗口：可能从导航回调里调用，不能阻塞事件循环
    std::thread::spawn(move || {
        let url = match url.or_else(console_url) {
            Some(u) => u,
            None => {
                show_main(&app);
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.eval("alert('请先在“服务器设置”里填写服务器地址')");
                }
                return;
            }
        };
        if let Some(w) = app.get_webview_window("console") {
            if w.url().map(|u| u.origin() != url.origin()).unwrap_or(true) {
                let _ = w.navigate(url);
            }
            let _ = w.show();
            let _ = w.unminimize();
            let _ = w.set_focus();
            return;
        }
        let built = WebviewWindowBuilder::new(&app, "console", WebviewUrl::External(url))
            .title("rdesk 远程管理")
            .inner_size(1280.0, 820.0)
            .min_inner_size(720.0, 480.0)
            .user_agent(&user_agent())
            .on_download(|_, ev| {
                if let DownloadEvent::Requested { destination, .. } = ev {
                    if let Some(dir) = downloads_dir() {
                        if let Some(name) = destination.file_name().map(|n| n.to_owned()) {
                            *destination = dir.join(name);
                        }
                    }
                }
                true
            })
            .build();
        if let Err(e) = built {
            eprintln!("打开远程管理窗口失败：{e}");
        }
    });
}

fn downloads_dir() -> Option<std::path::PathBuf> {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    let d = std::path::PathBuf::from(home).join("Downloads");
    d.is_dir().then_some(d)
}

fn user_agent() -> String {
    // 保留系统 WebView 的默认 UA 特征，只追加标记
    #[cfg(target_os = "macos")]
    let base = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15";
    #[cfg(windows)]
    let base = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0";
    #[cfg(not(any(target_os = "macos", windows)))]
    let base = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15";
    format!("{base} {UA_MARK}")
}

fn quit_all(app: &AppHandle) {
    let _ = local_http("POST", "/quit");
    app.exit(0);
}

fn main() {
    tauri::Builder::default()
        // 再次打开 App（双击图标、开始菜单）：只把已有窗口调到前面
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| show_main(app)))
        .setup(|app| {
            // 开机自启时带 --hidden：只在托盘 / 菜单栏运行，不弹窗口
            let hidden = std::env::args().any(|a| a == "--hidden");
            let handle = app.handle().clone();
            let nav_handle = handle.clone();
            let new_handle = handle.clone();
            WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                .title("rdesk")
                .inner_size(880.0, 760.0)
                .min_inner_size(420.0, 480.0)
                .user_agent(&user_agent())
                .visible(!hidden)
                // 主窗口只显示本机页面；点到服务器管理后台的链接 → 在“远程管理”窗口打开
                .on_navigation(move |url| {
                    if is_local(url) {
                        return true;
                    }
                    if url.scheme() == "http" || url.scheme() == "https" {
                        open_console(&nav_handle, Some(url.clone()));
                    }
                    false
                })
                .on_new_window(move |url, _| {
                    if url.scheme() == "http" || url.scheme() == "https" {
                        open_console(&new_handle, Some(url));
                    }
                    NewWindowResponse::Deny
                })
                .build()?;

            // 托盘 / 菜单栏图标
            let menu = MenuBuilder::new(app)
                .item(&MenuItemBuilder::with_id("show", "打开 rdesk").build(app)?)
                .item(&MenuItemBuilder::with_id("console", "远程管理").build(app)?)
                .separator()
                .item(&MenuItemBuilder::with_id("quit", "退出 rdesk").build(app)?)
                .build()?;
            let mut tray = TrayIconBuilder::with_id("rdesk")
                .tooltip("rdesk")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, ev| match ev.id().as_ref() {
                    "show" => show_main(app),
                    "console" => open_console(app, None),
                    "quit" => quit_all(app),
                    _ => {}
                })
                .on_tray_icon_event(|tray, ev| {
                    if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = ev {
                        show_main(tray.app_handle());
                    }
                });
            if let Some(icon) = app.default_window_icon() {
                tray = tray.icon(icon.clone());
            }
            tray.build(app)?;

            // 启动后台服务，就绪后主窗口切到本机页面
            std::thread::spawn(move || {
                start_agent();
                let deadline = Instant::now() + Duration::from_secs(20);
                while Instant::now() < deadline {
                    if local_http("GET", "/status.json").is_some() {
                        if let Some(w) = handle.get_webview_window("main") {
                            let _ = w.navigate(Url::parse(LOCAL).unwrap());
                        }
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(300));
                }
                if let Some(w) = handle.get_webview_window("main") {
                    let _ = w.eval(&format!(
                        "document.getElementById('t').textContent = '无法启动后台服务 rdesk-agent（{}），请重新安装 rdesk'",
                        agent_path().display().to_string().replace('\\', "\\\\").replace('\'', "\\'")
                    ));
                }
            });
            Ok(())
        })
        .on_window_event(|w, ev| {
            // 关闭主窗口只是隐藏：后台继续运行，本机仍可被远程
            if let WindowEvent::CloseRequested { api, .. } = ev {
                if w.label() == "main" {
                    api.prevent_close();
                    let _ = w.hide();
                }
            }
        })
        .build(tauri::generate_context!())
        .expect("启动 rdesk 失败")
        .run(|_app, ev| match ev {
            // macOS：点程序坞图标
            #[cfg(target_os = "macos")]
            RunEvent::Reopen { .. } => show_main(_app),
            // 关掉远程管理窗口等情况不退出 App（只有“退出 rdesk”才退出）
            RunEvent::ExitRequested { api, code, .. } if code.is_none() => api.prevent_exit(),
            _ => {}
        });
}
