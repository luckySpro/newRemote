//! 远端鼠标指针：有控制端在看画面时，每秒约 30 次读取本机指针位置，变化时发
//! `cursor{x,y,v}`（x/y 为当前显示器内的归一化坐标，v=false 表示指针不在当前显示器或已隐藏）。
//!
//! 各平台的截屏（xcap/CoreGraphics、GDI、X11 GetImage）都不含指针，所以位置单独下发，
//! 由网页叠加绘制：不进视频编码，不增加带宽；旧网页忽略这条消息。
//! 坐标与 capture::displays() 同一空间：macOS 逻辑点、Windows 物理像素、X11 根窗口像素。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::capture::{self, Display};

type Out = Arc<Mutex<Option<tokio::sync::mpsc::UnboundedSender<String>>>>;

/// 轮询间隔（约 30 次/秒）
const POLL: Duration = Duration::from_millis(33);
/// 指针不动时也每隔这么久重发一次，后加入的控制端很快能看到指针
const KEEPALIVE: Duration = Duration::from_secs(1);
/// 显示器布局的刷新间隔（列显示器较慢，不每次轮询都做）
const LAYOUT: Duration = Duration::from_secs(2);

/// 启动指针线程；watch 为 true（有画面会话）时才轮询。
pub fn spawn(out: Out) -> Arc<AtomicBool> {
    let watch = Arc::new(AtomicBool::new(false));
    let w = watch.clone();
    std::thread::spawn(move || {
        let mut src: Option<native::Source> = None;
        let mut layout: Option<(usize, Display, Instant)> = None;
        let mut last: Option<(String, Instant)> = None;
        loop {
            if !w.load(Ordering::Relaxed) {
                // 无人查看：释放资源（Linux 上关闭 X 连接），下次有人看时立即发一次
                src = None;
                layout = None;
                last = None;
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }
            std::thread::sleep(POLL);
            if src.is_none() {
                src = native::Source::open();
                if src.is_none() {
                    std::thread::sleep(Duration::from_secs(2));
                    continue;
                }
            }
            let sel = capture::selected();
            if !matches!(&layout, Some((i, _, t)) if *i == sel && t.elapsed() < LAYOUT) {
                let ds = capture::displays();
                let d = ds.get(sel).or_else(|| ds.first()).cloned();
                layout = d.map(|d| (sel, d, Instant::now()));
            }
            let Some((_, d, _)) = &layout else { continue };
            let pos = src.as_mut().and_then(|s| s.position());
            let msg = message(pos, d);
            let fresh = match &last {
                Some((m, t)) => *m != msg || t.elapsed() >= KEEPALIVE,
                None => true,
            };
            if !fresh {
                continue;
            }
            if let Some(o) = out.lock().unwrap().as_ref() {
                let _ = o.send(msg.clone());
            }
            last = Some((msg, Instant::now()));
        }
    });
    watch
}

/// 把全局坐标换算成当前显示器内的归一化坐标（保留 4 位小数，减少无意义的抖动消息）
fn message(pos: Option<(i32, i32)>, d: &Display) -> String {
    let inside = pos.filter(|&(x, y)| {
        x >= d.x && y >= d.y && x < d.x + d.w as i32 && y < d.y + d.h as i32 && d.w > 0 && d.h > 0
    });
    let v = match inside {
        Some((x, y)) => {
            let r = |v: f64| (v * 10000.0).round() / 10000.0;
            serde_json::json!({
                "type": "cursor",
                "x": r((x - d.x) as f64 / d.w as f64),
                "y": r((y - d.y) as f64 / d.h as f64),
                "v": true,
            })
        }
        None => serde_json::json!({"type": "cursor", "v": false}),
    };
    v.to_string()
}

#[cfg(target_os = "linux")]
mod native {
    use x11rb::connection::Connection;
    use x11rb::protocol::xproto::{ConnectionExt, Window};
    use x11rb::rust_connection::RustConnection;

    pub struct Source {
        conn: RustConnection,
        root: Window,
    }

    impl Source {
        pub fn open() -> Option<Self> {
            std::env::var_os("DISPLAY")?;
            let (conn, screen) = RustConnection::connect(None).ok()?;
            let root = conn.setup().roots.get(screen)?.root;
            Some(Self { conn, root })
        }

        pub fn position(&mut self) -> Option<(i32, i32)> {
            let r = self.conn.query_pointer(self.root).ok()?.reply().ok()?;
            r.same_screen.then_some((r.root_x as i32, r.root_y as i32))
        }
    }
}

#[cfg(windows)]
mod native {
    use windows::Win32::UI::WindowsAndMessaging::{GetCursorInfo, CURSORINFO, CURSOR_SHOWING};

    pub struct Source;

    impl Source {
        pub fn open() -> Option<Self> {
            Some(Self)
        }

        /// 物理像素（进程已设为 DPI 感知）；指针隐藏（如全屏视频、触屏操作）时返回 None
        pub fn position(&mut self) -> Option<(i32, i32)> {
            let mut ci = CURSORINFO {
                cbSize: std::mem::size_of::<CURSORINFO>() as u32,
                ..Default::default()
            };
            unsafe { GetCursorInfo(&mut ci) }.ok()?;
            (ci.flags.0 & CURSOR_SHOWING.0 != 0).then_some((ci.ptScreenPos.x, ci.ptScreenPos.y))
        }
    }
}

#[cfg(target_os = "macos")]
mod native {
    use std::ffi::c_void;

    #[repr(C)]
    struct CGPoint {
        x: f64,
        y: f64,
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGEventCreate(source: *const c_void) -> *mut c_void;
        fn CGEventGetLocation(event: *const c_void) -> CGPoint;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFRelease(cf: *const c_void);
    }

    pub struct Source;

    impl Source {
        pub fn open() -> Option<Self> {
            Some(Self)
        }

        /// 全局逻辑点（左上角为原点），与 xcap 显示器坐标一致；不需要辅助功能/屏幕录制权限
        pub fn position(&mut self) -> Option<(i32, i32)> {
            unsafe {
                let ev = CGEventCreate(std::ptr::null());
                if ev.is_null() {
                    return None;
                }
                let p = CGEventGetLocation(ev);
                CFRelease(ev);
                Some((p.x.floor() as i32, p.y.floor() as i32))
            }
        }
    }
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
mod native {
    pub struct Source;
    impl Source {
        pub fn open() -> Option<Self> {
            None
        }
        pub fn position(&mut self) -> Option<(i32, i32)> {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_to_display() {
        let d = Display {
            name: "2".into(),
            x: 1280,
            y: 0,
            w: 1280,
            h: 720,
            primary: false,
        };
        let v: serde_json::Value = serde_json::from_str(&message(Some((1920, 360)), &d)).unwrap();
        assert_eq!(
            (v["x"].as_f64(), v["y"].as_f64(), v["v"].as_bool()),
            (Some(0.5), Some(0.5), Some(true))
        );
        // 在别的显示器上或拿不到位置 → 不可见
        for p in [Some((100, 100)), Some((2560, 10)), None] {
            let v: serde_json::Value = serde_json::from_str(&message(p, &d)).unwrap();
            assert_eq!(v["v"].as_bool(), Some(false));
            assert!(v.get("x").is_none());
        }
    }
}
