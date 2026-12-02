//! 键鼠输入注入。PoC 阶段：Win/Mac 用 enigo，其他平台只打印日志。
//! macOS 需要“辅助功能”权限；Windows 要控制 UAC/登录界面需以 SYSTEM 服务 + 会话子进程运行（后续阶段）。

use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum InputEvent {
    MouseMove { x: f64, y: f64 },
    MouseDown { button: String },
    MouseUp { button: String },
    Wheel { dx: i32, dy: i32 },
    KeyDown { key: String },
    KeyUp { key: String },
}

pub trait InputSink: Send {
    fn handle(&mut self, ev: InputEvent);
}

pub struct LogSink;
impl InputSink for LogSink {
    fn handle(&mut self, ev: InputEvent) {
        println!("[input] {ev:?}");
    }
}

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
mod native {
    use super::*;
    use enigo::{Axis, Button, Coordinate, Direction, Enigo, Key, Keyboard, Mouse, Settings};

    pub struct EnigoSink {
        enigo: Enigo,
        w: i32,
        h: i32,
    }

    impl EnigoSink {
        pub fn new() -> anyhow::Result<Self> {
            let enigo = Enigo::new(&Settings::default())
                .map_err(|e| anyhow::anyhow!("初始化输入失败：{e:?}"))?;
            // enigo 坐标空间（macOS 为逻辑点，与 Retina 像素不同，所以用归一化坐标换算）
            let (w, h) = enigo.main_display().map_err(|e| anyhow::anyhow!("{e:?}"))?;
            Ok(Self { enigo, w, h })
        }
    }

    fn button(b: &str) -> Button {
        match b {
            "right" => Button::Right,
            "middle" => Button::Middle,
            _ => Button::Left,
        }
    }

    fn key(k: &str) -> Option<Key> {
        Some(match k {
            "Enter" => Key::Return,
            "Backspace" => Key::Backspace,
            "Tab" => Key::Tab,
            "Escape" => Key::Escape,
            "Delete" => Key::Delete,
            "ArrowUp" => Key::UpArrow,
            "ArrowDown" => Key::DownArrow,
            "ArrowLeft" => Key::LeftArrow,
            "ArrowRight" => Key::RightArrow,
            "Home" => Key::Home,
            "End" => Key::End,
            "PageUp" => Key::PageUp,
            "PageDown" => Key::PageDown,
            "Shift" => Key::Shift,
            "Control" => Key::Control,
            "Alt" => Key::Alt,
            "Meta" => Key::Meta,
            " " => Key::Space,
            s if s.chars().count() == 1 => Key::Unicode(s.chars().next()?),
            _ => return None,
        })
    }

    impl InputSink for EnigoSink {
        fn handle(&mut self, ev: InputEvent) {
            let r = match ev {
                InputEvent::MouseMove { x, y } => self.enigo.move_mouse(
                    (x.clamp(0.0, 1.0) * self.w as f64) as i32,
                    (y.clamp(0.0, 1.0) * self.h as f64) as i32,
                    Coordinate::Abs,
                ),
                InputEvent::MouseDown { button: b } => {
                    self.enigo.button(button(&b), Direction::Press)
                }
                InputEvent::MouseUp { button: b } => {
                    self.enigo.button(button(&b), Direction::Release)
                }
                InputEvent::Wheel { dx, dy } => {
                    let r = if dy != 0 {
                        self.enigo.scroll(dy, Axis::Vertical)
                    } else {
                        Ok(())
                    };
                    r.and_then(|_| {
                        if dx != 0 {
                            self.enigo.scroll(dx, Axis::Horizontal)
                        } else {
                            Ok(())
                        }
                    })
                }
                InputEvent::KeyDown { key: k } => match key(&k) {
                    Some(k) => self.enigo.key(k, Direction::Press),
                    None => Ok(()),
                },
                InputEvent::KeyUp { key: k } => match key(&k) {
                    Some(k) => self.enigo.key(k, Direction::Release),
                    None => Ok(()),
                },
            };
            if let Err(e) = r {
                eprintln!("[input] 注入失败：{e:?}");
            }
        }
    }
}

pub fn open() -> Box<dyn InputSink> {
    #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
    match native::EnigoSink::new() {
        Ok(s) => return Box::new(s),
        Err(e) => eprintln!("原生输入不可用，仅记录日志：{e:#}"),
    }
    Box::new(LogSink)
}
