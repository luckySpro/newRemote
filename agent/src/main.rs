//! rdesk-agent：单文件客户端（被控端 Agent + 打开管理控制台）。
//!   rdesk-agent [run] --server ws://host:8080 --token xxx [--id ID] [--name 名称] [--fps 15] [--bitrate 2500]
//!   rdesk-agent install --server ... --token ...   安装为开机自启服务
//!   rdesk-agent uninstall                          卸载服务
//!   rdesk-agent console [--server ...]             打开管理控制台（远程管理其它设备）
//!   rdesk-agent status                             查看本机实时远程状态
//!
//! 能力：远程桌面（有桌面时，WebRTC/H.264，JPEG 兜底）、远程 Shell（所有平台，含无桌面服务器）。

#[cfg(feature = "agent")]
mod agent;
#[cfg(feature = "agent")]
mod capture;
#[cfg(feature = "agent")]
mod clipboard;
#[cfg(feature = "agent")]
mod files;
#[cfg(feature = "agent")]
mod input;
#[cfg(feature = "agent")]
mod notify;
#[cfg(feature = "server")]
mod server;
#[cfg(feature = "agent")]
mod service;
#[cfg(feature = "agent")]
mod shell;
#[cfg(feature = "agent")]
mod stats;
#[cfg(feature = "agent")]
mod status;
#[cfg(feature = "agent")]
mod webrtc;

#[tokio::main]
async fn main() {
    let all: Vec<String> = std::env::args().skip(1).collect();
    let (cmd, rest) = match all.first().map(String::as_str) {
        Some(c) if !c.starts_with("--") => (c.to_string(), all[1..].to_vec()),
        _ => ("run".to_string(), all.clone()),
    };
    if matches!(cmd.as_str(), "version" | "-V" | "--version") {
        let roles = [cfg!(feature = "agent").then_some("agent"), cfg!(feature = "server").then_some("server")];
        let roles: Vec<&str> = roles.into_iter().flatten().collect();
        println!("rdesk {} ({}/{}，{})", env!("CARGO_PKG_VERSION"), std::env::consts::OS, std::env::consts::ARCH, roles.join("+"));
        return;
    }
    // 内置服务端：rdesk-agent server ...，或把二进制命名为 rdesk-server 直接运行（兼容原 Go 版参数）
    #[cfg(feature = "server")]
    {
        let exe = std::env::args().next().unwrap_or_default();
        let stem = std::path::Path::new(&exe).file_stem().and_then(|s| s.to_str()).unwrap_or("").to_string();
        // 仅服务端的瘦构建：任何名字都直接进入服务端
        if stem == "rdesk-server" || !cfg!(feature = "agent") {
            let args = if cmd == "server" { &rest } else { &all };
            std::process::exit(server::run(args).await);
        }
        if cmd == "server" {
            std::process::exit(server::run(&rest).await);
        }
    }
    #[cfg(feature = "agent")]
    agent::run(&cmd, rest).await;
}
