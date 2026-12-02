//! 屏幕采集。
//! - Windows / macOS：xcap（下一步换 DXGI / ScreenCaptureKit + 硬件编码）
//! - Linux：x11rb 纯 Rust X11 协议（无系统库依赖）；Wayland 会话需开启 XWayland 或后续接 PipeWire
//! - 无桌面环境（服务器）：返回错误，Agent 进入“仅远程 Shell”模式
//! - 设置环境变量 RDESK_TEST_PATTERN=1 时输出测试图案（CI/联调用）
//!
//! 多显示器：displays() 列出显示器（坐标与键鼠注入使用同一坐标空间：macOS 为逻辑点，
//! Windows 为物理像素（进程已设为 DPI 感知），X11 为根窗口像素）；select() 切换当前显示器，
//! 采集循环发现选择变化后自动重新打开采集器。

use image::RgbaImage;
use serde::Serialize;
use std::sync::atomic::{AtomicUsize, Ordering};

pub trait Capturer: Send {
    fn capture(&mut self) -> anyhow::Result<RgbaImage>;
}

/// 一块显示器（x/y/w/h 在键鼠注入的坐标空间里）。
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Display {
    pub name: String,
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
    pub primary: bool,
}

/// 当前选择的显示器序号（displays() 里的下标）
static SELECTED: AtomicUsize = AtomicUsize::new(0);

pub fn selected() -> usize {
    SELECTED.load(Ordering::Relaxed)
}

/// 切换显示器；序号无效时返回 None。
pub fn select(i: usize) -> Option<Display> {
    let d = displays().into_iter().nth(i)?;
    SELECTED.store(i, Ordering::Relaxed);
    Some(d)
}

/// 测试用：RDESK_TEST_DISPLAYS="1280x720+0+0,1280x720+1280+0" 把屏幕划分成多块“显示器”
/// （Xvfb 没有 xrandr 工具时用来测试多显示器切换）
fn test_displays() -> Option<Vec<Display>> {
    let v = std::env::var("RDESK_TEST_DISPLAYS").ok()?;
    let list: Vec<Display> = v
        .split(',')
        .enumerate()
        .filter_map(|(i, s)| {
            let (size, pos) = s.trim().split_once('+')?;
            let (w, h) = size.split_once('x')?;
            let (x, y) = pos.split_once('+')?;
            Some(Display {
                name: format!("测试显示器 {}", i + 1),
                x: x.parse().ok()?,
                y: y.parse().ok()?,
                w: w.parse().ok()?,
                h: h.parse().ok()?,
                primary: i == 0,
            })
        })
        .filter(|d| d.w > 0 && d.h > 0)
        .collect();
    (!list.is_empty()).then_some(list)
}

#[cfg(any(windows, target_os = "macos"))]
mod native {
    use super::*;
    use anyhow::Context;

    pub struct XcapCapturer {
        monitor: xcap::Monitor,
    }

    // SAFETY: Windows 上 xcap::Monitor 内含 HMONITOR（裸指针），编译器因此认为它不可 Send。
    // HMONITOR 只是进程内全局有效的显示器句柄，不绑定创建它的线程；采集器在任一时刻只被
    // 一个线程独占使用（Box<dyn Capturer> 移交给编码线程后不再共享），所以跨线程移动是安全的。
    // macOS 上 Monitor 只含 CGDirectDisplayID（u32），本身就满足 Send。
    unsafe impl Send for XcapCapturer {}

    /// 主显示器排第一，其余按位置从左到右、从上到下
    fn monitors() -> anyhow::Result<Vec<xcap::Monitor>> {
        let mut ms = xcap::Monitor::all().context("列出显示器失败")?;
        ms.sort_by_key(|m| {
            (
                !m.is_primary().unwrap_or(false),
                m.x().unwrap_or(0),
                m.y().unwrap_or(0),
            )
        });
        anyhow::ensure!(!ms.is_empty(), "没有可用显示器");
        Ok(ms)
    }

    pub fn displays() -> Vec<Display> {
        monitors()
            .unwrap_or_default()
            .iter()
            .enumerate()
            .map(|(i, m)| Display {
                name: m
                    .name()
                    .ok()
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| format!("显示器 {}", i + 1)),
                x: m.x().unwrap_or(0),
                y: m.y().unwrap_or(0),
                w: m.width().unwrap_or(0),
                h: m.height().unwrap_or(0),
                primary: m.is_primary().unwrap_or(false),
            })
            .collect()
    }

    impl Capturer for XcapCapturer {
        fn capture(&mut self) -> anyhow::Result<RgbaImage> {
            // macOS 未授予“屏幕录制”权限时，这里会失败或只拿到桌面背景
            self.monitor.capture_image().context("截屏失败")
        }
    }

    pub fn open(i: usize) -> anyhow::Result<Box<dyn Capturer>> {
        let ms = monitors()?;
        let monitor = ms
            .get(i)
            .or_else(|| ms.first())
            .cloned()
            .context("没有可用显示器")?;
        Ok(Box::new(XcapCapturer { monitor }))
    }
}

#[cfg(target_os = "linux")]
mod native {
    use super::*;
    use anyhow::Context;
    use x11rb::connection::Connection;
    use x11rb::protocol::randr::ConnectionExt as _;
    use x11rb::protocol::xproto::{ConnectionExt, ImageFormat, Window};
    use x11rb::rust_connection::RustConnection;

    pub struct X11Capturer {
        conn: RustConnection,
        root: Window,
        area: (i16, i16, u16, u16),
    }

    fn connect() -> anyhow::Result<(RustConnection, usize)> {
        if std::env::var_os("DISPLAY").is_none() {
            anyhow::bail!("没有 DISPLAY 环境变量（无桌面或 Wayland 会话未开启 XWayland）");
        }
        RustConnection::connect(None).context("连接 X11 显示服务失败")
    }

    /// RandR 1.5 的“显示器”列表；没有 RandR 或只有一块时返回整个根窗口
    fn list(conn: &RustConnection, screen: usize) -> Vec<Display> {
        let s = &conn.setup().roots[screen];
        let whole = vec![Display {
            name: "屏幕".into(),
            x: 0,
            y: 0,
            w: s.width_in_pixels as u32,
            h: s.height_in_pixels as u32,
            primary: true,
        }];
        let Ok(Ok(reply)) = conn.randr_get_monitors(s.root, true).map(|c| c.reply()) else {
            return whole;
        };
        let mut v: Vec<Display> = reply
            .monitors
            .iter()
            .filter(|m| m.width > 0 && m.height > 0)
            .map(|m| Display {
                name: conn
                    .get_atom_name(m.name)
                    .ok()
                    .and_then(|c| c.reply().ok())
                    .map(|r| String::from_utf8_lossy(&r.name).into_owned())
                    .unwrap_or_default(),
                x: m.x as i32,
                y: m.y as i32,
                w: m.width as u32,
                h: m.height as u32,
                primary: m.primary,
            })
            .collect();
        if v.is_empty() {
            return whole;
        }
        v.sort_by_key(|d| (!d.primary, d.x, d.y));
        for (i, d) in v.iter_mut().enumerate() {
            if d.name.is_empty() {
                d.name = format!("显示器 {}", i + 1);
            }
        }
        v
    }

    pub fn displays() -> Vec<Display> {
        connect().map(|(c, s)| list(&c, s)).unwrap_or_default()
    }

    pub fn open(i: usize) -> anyhow::Result<Box<dyn Capturer>> {
        let (conn, screen) = connect()?;
        let s = &conn.setup().roots[screen];
        let (root, depth) = (s.root, s.root_depth);
        anyhow::ensure!(depth == 24 || depth == 32, "不支持的颜色深度 {depth}");
        let ds = test_displays().unwrap_or_else(|| list(&conn, screen));
        let d = ds.get(i).or_else(|| ds.first()).context("没有可用显示器")?;
        let area = (d.x as i16, d.y as i16, d.w as u16, d.h as u16);
        Ok(Box::new(X11Capturer { conn, root, area }))
    }

    impl Capturer for X11Capturer {
        fn capture(&mut self) -> anyhow::Result<RgbaImage> {
            let (x, y, w, h) = self.area;
            let reply = self
                .conn
                .get_image(ImageFormat::Z_PIXMAP, self.root, x, y, w, h, !0)?
                .reply()
                .context("X11 GetImage 失败")?;
            let (w, h) = (w as u32, h as u32);
            let data = reply.data;
            anyhow::ensure!(data.len() >= (w * h * 4) as usize, "X11 图像数据长度异常");
            // ZPixmap 24/32 位：每像素 4 字节，小端 BGRX
            let mut rgba = Vec::with_capacity((w * h * 4) as usize);
            for px in data.chunks_exact(4).take((w * h) as usize) {
                rgba.extend_from_slice(&[px[2], px[1], px[0], 255]);
            }
            RgbaImage::from_raw(w, h, rgba).context("构造图像失败")
        }
    }
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
mod native {
    use super::*;
    pub fn displays() -> Vec<Display> {
        Vec::new()
    }
    pub fn open(_i: usize) -> anyhow::Result<Box<dyn Capturer>> {
        anyhow::bail!("当前平台不支持屏幕采集")
    }
}

/// 测试图案（无显示器环境联调用）。
pub struct TestPattern {
    t: u32,
}

impl Capturer for TestPattern {
    fn capture(&mut self) -> anyhow::Result<RgbaImage> {
        self.t = self.t.wrapping_add(4);
        let (w, h) = (1280u32, 720u32);
        let t = self.t;
        Ok(RgbaImage::from_fn(w, h, |x, y| {
            let bar = (x + t) / 80 % 2 == 0;
            let v = if bar { 200 } else { 60 };
            image::Rgba([v, ((y * 255) / h) as u8, ((x * 255) / w) as u8, 255])
        }))
    }
}

fn test_pattern_enabled() -> bool {
    std::env::var("RDESK_TEST_PATTERN")
        .map(|v| v == "1")
        .unwrap_or(false)
}

/// 列出显示器（主显示器在前）。
pub fn displays() -> Vec<Display> {
    if test_pattern_enabled() {
        return vec![Display {
            name: "测试图案".into(),
            x: 0,
            y: 0,
            w: 1280,
            h: 720,
            primary: true,
        }];
    }
    if let Some(t) = test_displays() {
        return t;
    }
    native::displays()
}

/// 打开当前选择的显示器的采集器；无桌面时返回错误。
pub fn open() -> anyhow::Result<Box<dyn Capturer>> {
    if test_pattern_enabled() {
        return Ok(Box::new(TestPattern { t: 0 }));
    }
    native::open(selected())
}

/// 当前采集方式（展示在远程状态面板的“采集方式”）。
pub fn method() -> &'static str {
    if test_pattern_enabled() {
        return "测试图案";
    }
    if cfg!(target_os = "linux") {
        "X11 GetImage（x11rb）"
    } else if cfg!(target_os = "macos") {
        "CoreGraphics（xcap）"
    } else if cfg!(windows) {
        "GDI（xcap）"
    } else {
        "不支持"
    }
}

/// 启动时探测是否有可用桌面（决定是否提供远程桌面能力）。
pub fn probe() -> Result<(), String> {
    open()
        .and_then(|mut c| c.capture().map(|_| ()))
        .map_err(|e| format!("{e:#}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_test_displays() {
        std::env::set_var("RDESK_TEST_DISPLAYS", "1280x720+0+0, 800x600+1280+60,bad");
        let d = test_displays().unwrap();
        std::env::remove_var("RDESK_TEST_DISPLAYS");
        assert_eq!(d.len(), 2);
        assert_eq!((d[1].x, d[1].y, d[1].w, d[1].h), (1280, 60, 800, 600));
        assert!(d[0].primary && !d[1].primary);
    }
}
