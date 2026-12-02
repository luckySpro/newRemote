//! rdesk-desktop：桌面版启动器（主要给 Windows 用）。
//! Windows 上 rdesk-agent.exe 是控制台程序，双击会闪出黑色命令行窗口；
//! 本程序是无控制台窗口的图形子系统程序，只负责以不弹窗口的方式启动同目录的 `rdesk-agent desktop`。
//! 安装包的开始菜单/桌面快捷方式与开机启动项都指向它。其它系统上同样可用，行为等同 `rdesk-agent desktop`。
#![cfg_attr(windows, windows_subsystem = "windows")]

use std::process::{Command, Stdio};

fn main() {
    let exe = std::env::current_exe().expect("无法确定程序位置");
    let agent = exe.with_file_name(if cfg!(windows) {
        "rdesk-agent.exe"
    } else {
        "rdesk-agent"
    });
    let mut cmd = Command::new(agent);
    cmd.arg("desktop")
        .args(std::env::args().skip(1))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let code = cmd.status().ok().and_then(|s| s.code()).unwrap_or(1);
    std::process::exit(code);
}
