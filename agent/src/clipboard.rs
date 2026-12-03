//! 剪贴板同步（文本）。
//! - 控制端 → 被控端：`clipboard_set{text, paste}`，写入被控端剪贴板；paste=true 时随后模拟一次粘贴快捷键
//! - 被控端 → 控制端：有人在看时每秒检查一次剪贴板，变化后发 `clipboard{text}`
//!
//! arboard 在 Linux（X11）上由持有 Clipboard 的进程提供剪贴板内容，所以放在一个常驻线程里。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::time::Duration;

use crate::input::{InputEvent, MAX_TEXT};

pub enum Cmd {
    Set { text: String, paste: bool },
}

#[derive(Clone)]
pub struct Handle {
    pub tx: mpsc::Sender<Cmd>,
    /// 有控制端在线时才轮询（无人查看时不读剪贴板）
    pub watch: Arc<AtomicBool>,
}

/// 粘贴快捷键：macOS 为 ⌘V，其余为 Ctrl+V（按物理键位发送给输入线程）。
fn paste_keys(input: &mpsc::Sender<InputEvent>) {
    let m = if cfg!(target_os = "macos") {
        "MetaLeft"
    } else {
        "ControlLeft"
    };
    let k = |down: bool, key: &str, code: &str| {
        let (key, code) = (key.to_string(), code.to_string());
        if down {
            InputEvent::KeyDown { key, code }
        } else {
            InputEvent::KeyUp { key, code }
        }
    };
    let mk = if cfg!(target_os = "macos") {
        "Meta"
    } else {
        "Control"
    };
    for ev in [
        k(true, mk, m),
        k(true, "v", "KeyV"),
        k(false, "v", "KeyV"),
        k(false, mk, m),
    ] {
        let _ = input.send(ev);
    }
}

/// 启动剪贴板线程。out 用来把 `clipboard` 消息发给会话循环。
pub fn spawn(
    out: Arc<std::sync::Mutex<Option<tokio::sync::mpsc::UnboundedSender<String>>>>,
    input: mpsc::Sender<InputEvent>,
) -> Handle {
    let (tx, rx) = mpsc::channel::<Cmd>();
    let watch = Arc::new(AtomicBool::new(false));
    let w = watch.clone();
    std::thread::spawn(move || {
        let mut cb: Option<arboard::Clipboard> = None;
        let mut last: Option<String> = None;
        let mut warned = false;
        loop {
            let cmd = match rx.recv_timeout(Duration::from_secs(1)) {
                Ok(c) => Some(c),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => return,
            };
            let watching = w.load(Ordering::Relaxed);
            if cmd.is_none() && !watching {
                last = None; // 下次有人查看时不把旧内容当作“变化”推送
                continue;
            }
            if cb.is_none() {
                match arboard::Clipboard::new() {
                    Ok(c) => cb = Some(c),
                    Err(e) => {
                        if !warned {
                            eprintln!("剪贴板不可用：{e}");
                            warned = true;
                        }
                        continue;
                    }
                }
            }
            let c = cb.as_mut().unwrap();
            match cmd {
                Some(Cmd::Set { text, paste }) => {
                    let text: String = text.chars().take(MAX_TEXT * 10).collect();
                    match c.set_text(text.clone()) {
                        Ok(()) => {
                            last = Some(text);
                            if paste {
                                // 给系统一点时间完成剪贴板所有权切换，再按粘贴键
                                std::thread::sleep(Duration::from_millis(60));
                                paste_keys(&input);
                            }
                        }
                        Err(e) => eprintln!("写入剪贴板失败：{e}"),
                    }
                }
                None => {
                    // 剪贴板为空或不是文本时按空串处理，这样第一次轮询也能记下基线
                    let text = c.get_text().unwrap_or_default();
                    if last.as_deref() == Some(text.as_str()) {
                        continue;
                    }
                    let first = last.is_none();
                    last = Some(text.clone());
                    // 刚开始查看时只记下当前内容，不主动推送（避免泄露查看前复制的内容）
                    if first || text.is_empty() || text.len() > 1_000_000 {
                        continue;
                    }
                    let msg = serde_json::json!({"type": "clipboard", "text": text}).to_string();
                    if let Some(o) = out.lock().unwrap().as_ref() {
                        let _ = o.send(msg);
                    }
                }
            }
        }
    });
    Handle { tx, watch }
}
