//! 被控端本机提示：系统通知、确认弹窗。只用系统自带的工具，不引入 GUI 依赖：
//! - macOS：osascript（display notification / display dialog）
//! - Windows：PowerShell（托盘气泡提示 / WScript.Shell.Popup 带超时的确认框）
//! - Linux：notify-send / zenity / kdialog（有哪个用哪个；没有图形会话时静默跳过）
//!
//! 被控策略（--access）：auto 自动允许（默认，仅提示）、ask 每次需本机确认、deny 禁止远程。

use std::process::{Command, Stdio};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Auto,
    Ask,
    Deny,
}

impl Access {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "auto" | "allow" => Some(Self::Auto),
            "ask" | "confirm" => Some(Self::Ask),
            "deny" | "off" => Some(Self::Deny),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Ask => "ask",
            Self::Deny => "deny",
        }
    }
}

/// 确认弹窗等待时间，超时按拒绝处理
pub const ASK_TIMEOUT: Duration = Duration::from_secs(30);

/// AppleScript / PowerShell 字符串转义（只用于我们自己拼的提示文字，用户名与 IP 已做过长度限制）
fn quote_as(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}
fn quote_ps(s: &str) -> String {
    s.replace('\'', "''")
}
/// 去掉控制字符，限制长度（用户名来自服务端，不可信）
pub fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

fn has(cmd: &str) -> bool {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join(cmd).is_file()))
        .unwrap_or(false)
}

fn quiet(cmd: &mut Command) -> &mut Command {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd
}

/// 发一条系统通知（不阻塞，失败忽略）。
pub fn notify(title: &str, body: &str) {
    let (title, body) = (clean(title, 80), clean(body, 200));
    if cfg!(test) || std::env::var_os("RDESK_NO_NOTIFY").is_some() {
        return;
    }
    let mut cmd = if cfg!(target_os = "macos") {
        let mut c = Command::new("osascript");
        c.arg("-e").arg(format!(
            "display notification \"{}\" with title \"{}\"",
            quote_as(&body),
            quote_as(&title)
        ));
        c
    } else if cfg!(windows) {
        let mut c = Command::new("powershell");
        c.args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command"]).arg(format!(
            "Add-Type -AssemblyName System.Windows.Forms; $n = New-Object System.Windows.Forms.NotifyIcon; \
             $n.Icon = [System.Drawing.SystemIcons]::Information; $n.Visible = $true; \
             $n.ShowBalloonTip(6000, '{}', '{}', 'Info'); Start-Sleep -Seconds 7; $n.Dispose()",
            quote_ps(&title),
            quote_ps(&body)
        ));
        c
    } else if has("notify-send") {
        let mut c = Command::new("notify-send");
        c.args(["-a", "rdesk", &title, &body]);
        c
    } else {
        return;
    };
    if let Ok(mut child) = quiet(&mut cmd).spawn() {
        // 回收子进程，避免僵尸进程
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
}

/// 弹窗询问是否允许（阻塞，最长 ASK_TIMEOUT）。返回 None 表示本机无法弹窗（没有图形会话或工具）。
pub fn ask(title: &str, body: &str) -> Option<bool> {
    let (title, body) = (clean(title, 80), clean(body, 300));
    if let Ok(v) = std::env::var("RDESK_ASK_ANSWER") {
        // 测试用：不弹窗，直接给出答案
        return Some(v == "yes");
    }
    let secs = ASK_TIMEOUT.as_secs();
    let out = if cfg!(target_os = "macos") {
        Command::new("osascript")
            .arg("-e")
            .arg(format!(
                "button returned of (display dialog \"{}\" with title \"{}\" buttons {{\"拒绝\", \"允许\"}} default button \"拒绝\" with icon caution giving up after {secs})",
                quote_as(&body),
                quote_as(&title)
            ))
            .output()
            .ok()?
    } else if cfg!(windows) {
        let mut c = Command::new("powershell");
        c.args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
        ])
        .arg(format!(
            "(New-Object -ComObject WScript.Shell).Popup('{}', {secs}, '{}', 4 + 48 + 256 + 4096)",
            quote_ps(&body),
            quote_ps(&title)
        ));
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            c.creation_flags(0x0800_0000);
        }
        c.output().ok()?
    } else if has("zenity") && std::env::var_os("DISPLAY").is_some() {
        let o = Command::new("zenity")
            .args([
                "--question",
                "--title",
                &title,
                "--text",
                &body,
                "--ok-label=允许",
                "--cancel-label=拒绝",
                &format!("--timeout={secs}"),
            ])
            .output()
            .ok()?;
        return Some(o.status.success());
    } else if has("kdialog") && std::env::var_os("DISPLAY").is_some() {
        let o = Command::new("kdialog")
            .args(["--title", &title, "--yesno", &body])
            .output()
            .ok()?;
        return Some(o.status.success());
    } else {
        return None;
    };
    let s = String::from_utf8_lossy(&out.stdout);
    let s = s.trim();
    Some(if cfg!(target_os = "macos") {
        s == "允许"
    } else {
        s == "6"
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_parse() {
        assert_eq!(Access::parse("auto"), Some(Access::Auto));
        assert_eq!(Access::parse("ask"), Some(Access::Ask));
        assert_eq!(Access::parse("deny"), Some(Access::Deny));
        assert_eq!(Access::parse("x"), None);
    }

    #[test]
    fn escaping() {
        assert_eq!(quote_as(r#"a"b\c"#), r#"a\"b\\c"#);
        assert_eq!(quote_ps("it's"), "it''s");
        assert_eq!(clean("a\nb\u{7}c", 10), "abc");
        assert_eq!(clean("长长长长", 2), "长长");
    }
}
