//! rdesk-agent：单文件客户端（被控端 Agent + 打开管理控制台）。
//!   rdesk-agent [run] --server ws://host:8080 --token xxx [--id ID] [--name 名称] [--fps 15] [--bitrate 2500]
//!   rdesk-agent install --server ... --token ...   安装为开机自启服务
//!   rdesk-agent uninstall                          卸载服务
//!   rdesk-agent console [--server ...]             打开管理控制台（远程管理其它设备）
//!
//! 能力：远程桌面（有桌面时，WebRTC/H.264，JPEG 兜底）、远程 Shell（所有平台，含无桌面服务器）。

mod capture;
mod input;
#[cfg(feature = "server")]
mod server;
mod service;
mod shell;
mod webrtc;

use futures_util::{SinkExt, StreamExt};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

struct Config {
    server: String,
    token: String,
    id: String,
    name: String,
    fps: u32,
    quality: u8,
    bitrate_kbps: u32,
    background: bool,
    desktop: bool,
}

fn parse_args(raw: &[String]) -> Config {
    let mut args = raw.iter().cloned();
    let host = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .or_else(|| {
            std::process::Command::new("hostname")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "agent".into());
    let mut c = Config {
        server: std::env::var("RDESK_SERVER").unwrap_or_else(|_| "ws://127.0.0.1:8080".into()),
        token: std::env::var("RDESK_AGENT_TOKEN").unwrap_or_default(),
        id: host.clone(),
        name: host,
        fps: 15,
        quality: 60,
        bitrate_kbps: 2500,
        background: false,
        desktop: false,
    };
    while let Some(a) = args.next() {
        if a == "--background" {
            c.background = true;
            continue;
        }
        let v = args.next().unwrap_or_default();
        match a.as_str() {
            "--server" => c.server = v,
            "--token" => c.token = v,
            "--id" => c.id = v,
            "--name" => c.name = v,
            "--fps" => c.fps = v.parse().unwrap_or(15).clamp(1, 60),
            "--bitrate" => c.bitrate_kbps = v.parse().unwrap_or(2500).clamp(200, 20000),
            "--quality" => c.quality = v.parse().unwrap_or(60).clamp(10, 95),
            _ => eprintln!("未知参数 {a}"),
        }
    }
    c
}

/// 从 ws(s)://host:port 中取主机名，解析出 STUN 地址（优先 IPv4）。
fn resolve_stun(server: &str, port: u16) -> Option<std::net::SocketAddr> {
    use std::net::ToSocketAddrs;
    let rest = server.split("://").nth(1).unwrap_or(server);
    let authority = rest.split('/').next()?;
    let host = if authority.starts_with('[') {
        authority.split(']').next()?.trim_start_matches('[')
    } else {
        authority.split(':').next()?
    };
    let addrs: Vec<_> = (host, port).to_socket_addrs().ok()?.collect();
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or(addrs.first())
        .copied()
}

fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// 采集线程：running 为真时按 fps 采集并编码 JPEG，满了就丢帧（保证低延迟）。
fn spawn_capture(running: Arc<AtomicBool>, tx: mpsc::Sender<Vec<u8>>, fps: u32, quality: u8) {
    std::thread::spawn(move || {
        let mut cap = match capture::open() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("无法采集屏幕：{e:#}");
                return;
            }
        };
        let interval = Duration::from_millis(1000 / fps as u64);
        while running.load(Ordering::Relaxed) {
            let t0 = Instant::now();
            match cap.capture() {
                Ok(img) => {
                    let rgb = image::DynamicImage::ImageRgba8(img).to_rgb8();
                    let mut buf = Vec::with_capacity(256 * 1024);
                    let mut e =
                        image::codecs::jpeg::JpegEncoder::new_with_quality(&mut buf, quality);
                    if e.encode_image(&rgb).is_ok() {
                        if let Err(mpsc::error::TrySendError::Closed(_)) = tx.try_send(buf) {
                            break;
                        }
                    }
                }
                Err(e) => {
                    eprintln!("采集失败：{e:#}");
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
            if let Some(rest) = interval.checked_sub(t0.elapsed()) {
                std::thread::sleep(rest);
            }
        }
    });
}

/// 输入线程：enigo 不是 async 的，放独立线程。
fn spawn_input() -> std::sync::mpsc::Sender<input::InputEvent> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut sink = input::open();
        for ev in rx {
            sink.handle(ev);
        }
    });
    tx
}

async fn session(
    cfg: &Config,
    input_tx: &std::sync::mpsc::Sender<input::InputEvent>,
) -> anyhow::Result<()> {
    let url = format!(
        "{}/ws/agent?token={}&id={}&name={}&os={}&arch={}&desktop={}&shell=1&ver={}",
        cfg.server.trim_end_matches('/'),
        enc(&cfg.token),
        enc(&cfg.id),
        enc(&cfg.name),
        std::env::consts::OS,
        std::env::consts::ARCH,
        cfg.desktop as u8,
        env!("CARGO_PKG_VERSION")
    );
    let (ws, _) = tokio_tungstenite::connect_async(url).await?;
    println!("已连接服务器 {}，设备 ID：{}", cfg.server, cfg.id);
    let (mut sink, mut stream) = ws.split();

    let (frame_tx, mut frame_rx) = mpsc::channel::<Vec<u8>>(2);
    let mut running: Option<Arc<AtomicBool>> = None;
    let mut rtc_sessions: Vec<Arc<AtomicBool>> = Vec::new();
    let mut stun: Option<std::net::SocketAddr> = None;
    let mut shells = shell::Shells::default();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<String>();
    let mut ping = tokio::time::interval(Duration::from_secs(20));

    let result = loop {
        tokio::select! {
            msg = stream.next() => {
                let msg = match msg {
                    Some(Ok(m)) => m,
                    Some(Err(e)) => break Err(e.into()),
                    None => break Ok(()),
                };
                let Message::Text(txt) = msg else { continue };
                let v: serde_json::Value = match serde_json::from_str(&txt) { Ok(v) => v, Err(_) => continue };
                match v["type"].as_str() {
                    Some("start") if running.is_none() => {
                        println!("开始推送画面");
                        let flag = Arc::new(AtomicBool::new(true));
                        spawn_capture(flag.clone(), frame_tx.clone(), cfg.fps, cfg.quality);
                        running = Some(flag);
                    }
                    Some("stop") => {
                        println!("停止推送画面");
                        if let Some(f) = running.take() { f.store(false, Ordering::Relaxed); }
                        for s in rtc_sessions.drain(..) { s.store(true, Ordering::Relaxed); }
                        shells.close_all();
                    }
                    Some(t) if t.starts_with("shell_") => { shells.handle(&v, &out_tx); }
                    Some("start" | "webrtc_offer") if !cfg.desktop => {
                        let msg = serde_json::json!({"type": "webrtc_error", "sid": v["sid"], "msg": "该设备没有可用桌面（仅支持远程 Shell）"});
                        if let Err(e) = sink.send(Message::Text(msg.to_string())).await { break Err(e.into()); }
                    }
                    Some("hello") => {
                        // 服务端告知 STUN 端口；主机名取自 --server
                        let port = v["stun_port"].as_u64().unwrap_or(0) as u16;
                        stun = if port == 0 { None } else { resolve_stun(&cfg.server, port) };
                        if let Some(s) = stun { println!("STUN 服务器 {s}"); }
                    }
                    Some("webrtc_offer") => {
                        rtc_sessions.retain(|s| !s.load(Ordering::Relaxed));
                        let stop = Arc::new(AtomicBool::new(false));
                        let params = webrtc::Params { fps: cfg.fps, bitrate_kbps: cfg.bitrate_kbps, stun };
                        let reply = match webrtc::start(&v["offer"], params, stop.clone()) {
                            Ok(answer) => {
                                rtc_sessions.push(stop);
                                serde_json::json!({"type": "webrtc_answer", "sid": v["sid"], "answer": answer})
                            }
                            Err(e) => {
                                eprintln!("WebRTC 启动失败：{e:#}");
                                serde_json::json!({"type": "webrtc_error", "sid": v["sid"], "msg": format!("{e:#}")})
                            }
                        };
                        if let Err(e) = sink.send(Message::Text(reply.to_string())).await { break Err(e.into()); }
                    }
                    Some(_) => {
                        if let Ok(ev) = serde_json::from_value::<input::InputEvent>(v) {
                            let _ = input_tx.send(ev);
                        }
                    }
                    None => {}
                }
            }
            Some(text) = out_rx.recv() => {
                if let Err(e) = sink.send(Message::Text(text)).await { break Err(e.into()); }
            }
            Some(frame) = frame_rx.recv() => {
                if let Err(e) = sink.send(Message::Binary(frame)).await { break Err(e.into()); }
            }
            _ = ping.tick() => {
                if let Err(e) = sink.send(Message::Ping(Vec::new())).await { break Err(e.into()); }
            }
        }
    };
    if let Some(f) = running.take() {
        f.store(false, Ordering::Relaxed);
    }
    for s in rtc_sessions.drain(..) {
        s.store(true, Ordering::Relaxed);
    }
    shells.close_all();
    result
}

fn usage() -> ! {
    eprintln!(
        "用法：\n  rdesk-agent [run] --server ws://host:8080 --token 令牌 [--name 名称] [--fps 15] [--bitrate 2500]\n  \
         rdesk-agent install --server ... --token ... [--name 名称]   安装为开机自启服务\n  \
         rdesk-agent uninstall                                     卸载服务\n  \
         rdesk-agent console [--server ...]                        打开管理控制台\n  \
         rdesk-agent server -agent-token 令牌 -admin-pass 密码 ...  运行服务端（-h 查看参数）\n  \
         rdesk-agent version"
    );
    std::process::exit(2);
}

#[tokio::main]
async fn main() {
    let all: Vec<String> = std::env::args().skip(1).collect();
    let (cmd, rest) = match all.first().map(String::as_str) {
        Some(c) if !c.starts_with("--") => (c.to_string(), all[1..].to_vec()),
        _ => ("run".to_string(), all.clone()),
    };
    // 内置服务端：rdesk-agent server ...，或把二进制命名为 rdesk-server 直接运行（兼容原 Go 版参数）
    #[cfg(feature = "server")]
    {
        let exe = std::env::args().next().unwrap_or_default();
        let stem = std::path::Path::new(&exe)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        if stem == "rdesk-server" {
            std::process::exit(server::run(&all).await);
        }
        if cmd == "server" {
            std::process::exit(server::run(&rest).await);
        }
    }
    let mut cfg = parse_args(&rest);

    match cmd.as_str() {
        "run" => {}
        "install" => {
            if cfg.token.is_empty() {
                eprintln!("安装需要 --server 和 --token");
                std::process::exit(2);
            }
            if let Err(e) = service::install(&rest) {
                eprintln!("安装失败：{e:#}");
                std::process::exit(1);
            }
            return;
        }
        "uninstall" => {
            if let Err(e) = service::uninstall() {
                eprintln!("卸载失败：{e:#}");
                std::process::exit(1);
            }
            return;
        }
        "console" => {
            if let Err(e) = service::open_console(&cfg.server) {
                eprintln!("{e:#}");
                std::process::exit(1);
            }
            return;
        }
        "version" | "-V" | "--version" => {
            println!(
                "rdesk-agent {} ({}/{})",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH
            );
            return;
        }
        _ => usage(),
    }

    if cfg.token.is_empty() {
        eprintln!("缺少 --token（或环境变量 RDESK_AGENT_TOKEN）");
        usage();
    }
    #[cfg(windows)]
    if cfg.background {
        service::detach_console();
    }

    // 探测桌面：有桌面才提供远程桌面，否则只提供远程 Shell
    match capture::probe() {
        Ok(()) => {
            cfg.desktop = true;
            println!("能力：远程桌面 + 远程 Shell");
        }
        Err(e) => println!("能力：仅远程 Shell（无可用桌面：{e}）"),
    }

    let input_tx = spawn_input();
    let mut backoff = 1u64;
    loop {
        match session(&cfg, &input_tx).await {
            Ok(()) => {
                eprintln!("连接关闭");
                backoff = 1;
            }
            Err(e) => eprintln!("连接错误：{e:#}"),
        }
        eprintln!("{backoff}s 后重连…");
        tokio::time::sleep(Duration::from_secs(backoff)).await;
        backoff = (backoff * 2).min(60);
    }
}
