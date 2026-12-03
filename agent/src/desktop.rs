//! 桌面版：双击程序（或从安装包的开始菜单/启动台/应用菜单打开）即进入桌面模式。
//!   rdesk-agent desktop [--background] [--open]
//!
//! - 不带参数直接运行 rdesk-agent（且没有设置 RDESK_AGENT_TOKEN）时等同于 `desktop`。
//! - 已有实例在运行：只用浏览器打开本机页面 http://127.0.0.1:47800/ 然后退出（再次点图标 = 打开界面）。
//! - 否则把自己以 `desktop --background --open` 放到后台运行，前台进程立即退出；
//!   后台进程启动本机页面后打开浏览器。
//! - 服务器地址、设备注册令牌、设备名、被控策略、开机自启在本机页面里设置，
//!   保存到系统配置目录的 desktop.json（与设备身份 device.json 同目录），改完立即重连。
//!
//! 开机自启（只在用户登录后运行，才能截屏和注入键鼠）：
//! - Linux：~/.config/autostart/rdesk.desktop（XDG 自启动）
//! - macOS：~/Library/LaunchAgents/com.rdesk.desktop.plist
//! - Windows：HKCU\Software\Microsoft\Windows\CurrentVersion\Run 的 rdesk 值

use anyhow::{bail, Context, Result};
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// 桌面版设置（desktop.json）
#[derive(serde::Serialize, serde::Deserialize, Default, Clone, Debug, PartialEq)]
pub struct Settings {
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub access: String,
    #[serde(default)]
    pub autostart: bool,
    /// 界面色境（八套配色）：固定一套，或跟随系统浅色、深色各选一套。本机页、App 侧边栏、管理后台共用
    #[serde(default)]
    pub theme: Theme,
}

/// 浅色色境（与 server/web/theme/realm.js 一致）
pub const REALMS_LIGHT: [&str; 5] = ["xuanzhi", "tianqing", "qiuxiang", "zhuyue", "ouhe"];
/// 深色色境
pub const REALMS_DARK: [&str; 3] = ["daiye", "mozhu", "jiangye"];

/// 色境设置；空值表示默认（跟随系统，浅色天青、深色黛夜）
#[derive(serde::Serialize, serde::Deserialize, Default, Clone, Debug, PartialEq)]
pub struct Theme {
    /// follow（跟随系统）或 fixed（固定一套）
    #[serde(default)]
    pub mode: String,
    /// 固定时用哪一套
    #[serde(default)]
    pub fixed: String,
    /// 跟随系统时浅色用哪一套
    #[serde(default)]
    pub light: String,
    /// 跟随系统时深色用哪一套
    #[serde(default)]
    pub dark: String,
}

impl Theme {
    /// 补全默认值、丢掉不认识的取值
    pub fn normalized(&self) -> Theme {
        let known = |k: &str| REALMS_LIGHT.contains(&k) || REALMS_DARK.contains(&k);
        Theme {
            mode: if self.mode == "fixed" { "fixed" } else { "follow" }.into(),
            fixed: if known(&self.fixed) { self.fixed.clone() } else { "tianqing".into() },
            light: if REALMS_LIGHT.contains(&self.light.as_str()) { self.light.clone() } else { "tianqing".into() },
            dark: if REALMS_DARK.contains(&self.dark.as_str()) { self.dark.clone() } else { "daiye".into() },
        }
    }

    /// 从页面提交的 JSON 解析；取值不认识时报错
    pub fn parse(v: &serde_json::Value) -> Result<Theme, String> {
        let get = |k: &str| v[k].as_str().unwrap_or("").to_string();
        let t = Theme { mode: get("mode"), fixed: get("fixed"), light: get("light"), dark: get("dark") };
        if t.normalized() != t {
            return Err("色境设置不正确".into());
        }
        Ok(t)
    }
}

impl Settings {
    pub fn configured(&self) -> bool {
        !self.server.is_empty() && !self.token.is_empty()
    }
}

pub fn settings_path() -> PathBuf {
    if let Some(p) = std::env::var_os("RDESK_DESKTOP_CONFIG").filter(|p| !p.is_empty()) {
        return PathBuf::from(p);
    }
    crate::service::state_path(None).with_file_name("desktop.json")
}

pub fn load() -> Settings {
    std::fs::read(settings_path())
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// 原子写入（同目录临时文件 + 改名），仅本用户可读（含令牌）
pub fn save(s: &Settings) -> Result<()> {
    let path = settings_path();
    let dir = path.parent().context("配置路径无效")?;
    std::fs::create_dir_all(dir)?;
    let tmp = path.with_extension("json.tmp");
    {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        use std::io::Write;
        let mut f = o
            .open(&tmp)
            .with_context(|| format!("写入 {} 失败", tmp.display()))?;
        f.write_all(&serde_json::to_vec_pretty(s)?)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, &path).with_context(|| format!("保存 {} 失败", path.display()))?;
    Ok(())
}

/// 规范化服务器地址：接受 ws(s)://、http(s)://（换成对应的 ws）或只写主机:端口（按 ws:// 处理）。
/// 多台服务器（多服务器节点）用逗号分隔，逐个规范化。
pub fn normalize_server(s: &str) -> Result<String> {
    if s.contains(',') {
        let list: Vec<String> = s.split(',').filter(|x| !x.trim().is_empty()).map(normalize_one).collect::<Result<_>>()?;
        if list.is_empty() {
            bail!("请填写服务器地址");
        }
        if list.len() > 16 {
            bail!("服务器地址最多 16 个");
        }
        return Ok(list.join(","));
    }
    normalize_one(s)
}

fn normalize_one(s: &str) -> Result<String> {
    let s = s.trim();
    if s.is_empty() {
        bail!("请填写服务器地址");
    }
    if s.len() > 256 || s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        bail!("服务器地址格式不正确");
    }
    let url = if let Some(r) = s.strip_prefix("https://") {
        format!("wss://{r}")
    } else if let Some(r) = s.strip_prefix("http://") {
        format!("ws://{r}")
    } else if s.starts_with("ws://") || s.starts_with("wss://") {
        s.to_string()
    } else if s.contains("://") {
        bail!("服务器地址只支持 ws://、wss://、http://、https://");
    } else {
        format!("ws://{s}")
    };
    let url = url.trim_end_matches('/').to_string();
    let host = url.split("://").nth(1).unwrap_or("");
    if host.is_empty() || host.starts_with('/') {
        bail!("服务器地址缺少主机名");
    }
    Ok(url)
}

/// 用默认浏览器打开网址
pub fn open_url(url: &str) {
    let mut cmd;
    #[cfg(target_os = "macos")]
    {
        cmd = Command::new("open");
        cmd.arg(url);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd = Command::new("cmd");
        cmd.args(["/C", "start", "", url])
            .creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        cmd = Command::new("xdg-open");
        cmd.arg(url);
    }
    match cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(_) => println!("已在浏览器打开 {url}"),
        Err(e) => eprintln!("无法打开浏览器（{e}），请手动访问 {url}"),
    }
}

/// 本机是否已有 rdesk 在该端口提供本机页面
pub async fn already_running(port: u16) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let fut = async {
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .ok()?;
        s.write_all(
            format!(
                "GET /status.json HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .ok()?;
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.ok()?;
        let text = String::from_utf8_lossy(&out);
        Some(text.starts_with("HTTP/1.1 200") && text.contains("\"server\""))
    };
    matches!(
        tokio::time::timeout(std::time::Duration::from_secs(2), fut).await,
        Ok(Some(true))
    )
}

/// 把自己放到后台运行（desktop --background [--open]），前台进程随后退出
pub fn spawn_background(extra: &[String], open: bool) -> Result<()> {
    let exe = std::env::current_exe()?;
    let mut cmd = Command::new(exe);
    cmd.args(["desktop", "--background"])
        .args(open.then_some("--open"))
        .args(extra)
        .stdin(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // 独立进程组：关掉启动它的终端也不会被一起结束
        cmd.process_group(0);
        let log = crate::service::log_file();
        let open = || {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log)
        };
        match (open(), open()) {
            (Ok(o), Ok(e)) => {
                cmd.stdout(o).stderr(e);
            }
            _ => {
                cmd.stdout(Stdio::null()).stderr(Stdio::null());
            }
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP；输出由后台进程自己写入日志文件
        cmd.creation_flags(0x0800_0000 | 0x0000_0200)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
    }
    cmd.spawn().context("启动后台进程失败")?;
    Ok(())
}

/// 开机自启所用的启动程序：
/// - 作为桌面 App 的随包程序时（同目录有 App 主程序 rdesk），启动 App 本身（--hidden：只在托盘运行），AppImage 用 AppImage 文件；
/// - 单文件运行时启动自己（desktop --background），Windows 优先用无控制台窗口的 rdesk-desktop.exe。
fn launcher() -> Result<(PathBuf, Vec<&'static str>)> {
    let exe = std::env::current_exe()?;
    let app = exe.with_file_name(if cfg!(windows) { "rdesk.exe" } else { "rdesk" });
    if app.is_file() && app != exe {
        if let Some(p) = std::env::var_os("APPIMAGE").filter(|p| !p.is_empty()) {
            return Ok((PathBuf::from(p), vec!["--hidden"]));
        }
        return Ok((app, vec!["--hidden"]));
    }
    if let Some(p) = std::env::var_os("APPIMAGE").filter(|p| !p.is_empty()) {
        return Ok((PathBuf::from(p), vec!["desktop", "--background"]));
    }
    #[cfg(windows)]
    {
        let l = exe.with_file_name("rdesk-desktop.exe");
        if l.is_file() {
            return Ok((l, vec!["--background"]));
        }
    }
    Ok((exe, vec!["desktop", "--background"]))
}

#[cfg(target_os = "macos")]
fn plist_path() -> PathBuf {
    home().join("Library/LaunchAgents/com.rdesk.desktop.plist")
}

#[cfg(all(unix, not(target_os = "macos")))]
fn xdg_autostart_path() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home().join(".config"));
    base.join("autostart").join("rdesk.desktop")
}

#[allow(dead_code)]
fn home() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// 打开/关闭登录后自动启动
pub fn set_autostart(on: bool) -> Result<()> {
    let (exe, args) = launcher()?;
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let path = xdg_autostart_path();
        if on {
            std::fs::create_dir_all(path.parent().unwrap())?;
            // Exec 字段里的引号与反斜杠按 Desktop Entry 规范转义
            let q = exe
                .to_string_lossy()
                .replace('\\', "\\\\\\\\")
                .replace('"', "\\\"")
                .replace('`', "\\`")
                .replace('$', "\\$");
            let body = format!(
                "[Desktop Entry]\nType=Application\nName=rdesk\nComment=rdesk 远程管理客户端\nExec=\"{q}\" {}\nIcon=rdesk\nTerminal=false\nNoDisplay=true\nX-GNOME-Autostart-enabled=true\n",
                args.join(" ")
            );
            std::fs::write(&path, body)?;
        } else {
            let _ = std::fs::remove_file(&path);
        }
    }
    #[cfg(target_os = "macos")]
    {
        let path = plist_path();
        if on {
            let esc = |s: &str| {
                s.replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;")
            };
            let mut prog = format!("<string>{}</string>", esc(&exe.to_string_lossy()));
            for a in &args {
                prog.push_str(&format!("<string>{a}</string>"));
            }
            let log = esc(&crate::service::log_file().to_string_lossy());
            let plist = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.rdesk.desktop</string>
<key>ProgramArguments</key><array>{prog}</array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
<key>ProcessType</key><string>Interactive</string>
<key>StandardOutPath</key><string>{log}</string>
<key>StandardErrorPath</key><string>{log}</string>
</dict></plist>
"#
            );
            std::fs::create_dir_all(path.parent().unwrap())?;
            // 只写文件，下次登录生效；当前已在运行，不在这里 launchctl load 以免启动第二个实例
            std::fs::write(&path, plist)?;
        } else {
            let _ = std::fs::remove_file(&path);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
        let mut cmd = Command::new("reg");
        if on {
            let value = format!("\"{}\" {}", exe.display(), args.join(" "));
            cmd.args(["add", KEY, "/v", "rdesk", "/t", "REG_SZ", "/d"])
                .arg(value)
                .arg("/f");
        } else {
            cmd.args(["delete", KEY, "/v", "rdesk", "/f"]);
        }
        let out = cmd
            .creation_flags(0x0800_0000)
            .output()
            .context("执行 reg 失败")?;
        if on && !out.status.success() {
            bail!(
                "写入开机启动项失败：{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
    let _ = (exe, args);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_address_is_normalized() {
        assert_eq!(
            normalize_server("https://r.example.com/").unwrap(),
            "wss://r.example.com"
        );
        assert_eq!(
            normalize_server("http://1.2.3.4:8080").unwrap(),
            "ws://1.2.3.4:8080"
        );
        assert_eq!(normalize_server(" wss://a:443 ").unwrap(), "wss://a:443");
        assert_eq!(
            normalize_server("10.0.0.2:8080").unwrap(),
            "ws://10.0.0.2:8080"
        );
        assert!(normalize_server("").is_err());
        assert!(normalize_server("ftp://x").is_err());
        assert!(normalize_server("ws://").is_err());
        assert!(normalize_server("a b").is_err());
        assert_eq!(normalize_server("http://a:8080/, b:8080").unwrap(), "ws://a:8080,ws://b:8080");
        assert!(normalize_server("ws://a:8080,ftp://b").is_err());
    }

    #[test]
    fn settings_round_trip() {
        let dir = std::env::temp_dir().join(format!("rdesk-desktop-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("desktop.json");
        std::env::set_var("RDESK_DESKTOP_CONFIG", &path);
        assert!(!load().configured());
        let s = Settings {
            server: "ws://h:8080".into(),
            token: "t".into(),
            name: "n".into(),
            access: "ask".into(),
            autostart: true,
            theme: Theme::default(),
        };
        save(&s).unwrap();
        assert_eq!(load(), s);
        assert!(load().configured());
        std::env::remove_var("RDESK_DESKTOP_CONFIG");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn theme_defaults_and_validation() {
        let d = Theme::default().normalized();
        assert_eq!((d.mode.as_str(), d.fixed.as_str(), d.light.as_str(), d.dark.as_str()), ("follow", "tianqing", "tianqing", "daiye"));
        let ok = serde_json::json!({"mode": "fixed", "fixed": "jiangye", "light": "qiuxiang", "dark": "mozhu"});
        assert_eq!(Theme::parse(&ok).unwrap().fixed, "jiangye");
        // 浅色位置填深色色境、未知名字都拒绝
        assert!(Theme::parse(&serde_json::json!({"mode": "follow", "fixed": "tianqing", "light": "daiye", "dark": "daiye"})).is_err());
        assert!(Theme::parse(&serde_json::json!({"mode": "fixed", "fixed": "x", "light": "tianqing", "dark": "daiye"})).is_err());
        // 旧版 desktop.json 没有 theme 字段也能读
        let s: Settings = serde_json::from_str(r#"{"server":"ws://h","token":"t"}"#).unwrap();
        assert_eq!(s.theme.normalized(), d);
    }
}
