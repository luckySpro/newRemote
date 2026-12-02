//! 屏幕采集。
//! - Windows / macOS：xcap（下一步换 DXGI / ScreenCaptureKit + 硬件编码）
//! - Linux：x11rb 纯 Rust X11 协议（无系统库依赖）；Wayland 会话需开启 XWayland 或后续接 PipeWire
//! - 无桌面环境（服务器）：返回错误，Agent 进入“仅远程 Shell”模式
//! - 设置环境变量 RDESK_TEST_PATTERN=1 时输出测试图案（CI/联调用）

use image::RgbaImage;

pub trait Capturer: Send {
    fn capture(&mut self) -> anyhow::Result<RgbaImage>;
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

    impl XcapCapturer {
        pub fn new() -> anyhow::Result<Self> {
            let monitors = xcap::Monitor::all().context("列出显示器失败")?;
            let monitor = monitors
                .iter()
                .find(|m| m.is_primary().unwrap_or(false))
                .or_else(|| monitors.first())
                .cloned()
                .context("没有可用显示器")?;
            Ok(Self { monitor })
        }
    }

    impl Capturer for XcapCapturer {
        fn capture(&mut self) -> anyhow::Result<RgbaImage> {
            // macOS 未授予“屏幕录制”权限时，这里会失败或只拿到桌面背景
            self.monitor.capture_image().context("截屏失败")
        }
    }

    pub fn open() -> anyhow::Result<Box<dyn Capturer>> {
        Ok(Box::new(XcapCapturer::new()?))
    }
}

#[cfg(target_os = "linux")]
mod native {
    use super::*;
    use anyhow::Context;
    use x11rb::connection::Connection;
    use x11rb::protocol::xproto::{ConnectionExt, ImageFormat, Window};
    use x11rb::rust_connection::RustConnection;

    pub struct X11Capturer {
        conn: RustConnection,
        root: Window,
        width: u16,
        height: u16,
        depth: u8,
    }

    impl X11Capturer {
        pub fn new() -> anyhow::Result<Self> {
            if std::env::var_os("DISPLAY").is_none() {
                anyhow::bail!("没有 DISPLAY 环境变量（无桌面或 Wayland 会话未开启 XWayland）");
            }
            let (conn, screen_num) = RustConnection::connect(None).context("连接 X11 显示服务失败")?;
            let s = &conn.setup().roots[screen_num];
            let (root, width, height, depth) = (s.root, s.width_in_pixels, s.height_in_pixels, s.root_depth);
            anyhow::ensure!(depth == 24 || depth == 32, "不支持的颜色深度 {depth}");
            Ok(Self { conn, root, width, height, depth })
        }
    }

    impl Capturer for X11Capturer {
        fn capture(&mut self) -> anyhow::Result<RgbaImage> {
            let reply = self
                .conn
                .get_image(ImageFormat::Z_PIXMAP, self.root, 0, 0, self.width, self.height, !0)?
                .reply()
                .context("X11 GetImage 失败")?;
            let _ = self.depth;
            let (w, h) = (self.width as u32, self.height as u32);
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

    pub fn open() -> anyhow::Result<Box<dyn Capturer>> {
        Ok(Box::new(X11Capturer::new()?))
    }
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
mod native {
    use super::*;
    pub fn open() -> anyhow::Result<Box<dyn Capturer>> {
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
    std::env::var("RDESK_TEST_PATTERN").map(|v| v == "1").unwrap_or(false)
}

/// 打开采集器；无桌面时返回错误。
pub fn open() -> anyhow::Result<Box<dyn Capturer>> {
    if test_pattern_enabled() {
        return Ok(Box::new(TestPattern { t: 0 }));
    }
    native::open()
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
    open().and_then(|mut c| c.capture().map(|_| ())).map_err(|e| format!("{e:#}"))
}
