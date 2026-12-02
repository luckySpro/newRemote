//! 远程 Shell：portable-pty 跨平台伪终端（Linux/macOS 用默认 shell，Windows 用 ConPTY + 默认命令行）。
//! 消息（经服务端 WebSocket 转发，sid 区分会话）：
//!   查看端 → shell_open{sid,cols,rows} / shell_input{sid,data(base64)} / shell_resize{sid,cols,rows} / shell_close{sid}
//!   Agent → shell_data{sid,data(base64)} / shell_exit{sid}

use std::collections::HashMap;
use std::io::{Read, Write};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use portable_pty::{native_pty_system, Child, CommandBuilder, MasterPty, PtySize};
use tokio::sync::mpsc::UnboundedSender;

struct Session {
    master: Box<dyn MasterPty + Send>,
    writer: Box<dyn Write + Send>,
    child: Box<dyn Child + Send + Sync>,
}

#[derive(Default)]
pub struct Shells {
    sessions: HashMap<String, Session>,
}

fn size(v: &serde_json::Value) -> PtySize {
    PtySize {
        cols: v["cols"].as_u64().unwrap_or(100).clamp(20, 500) as u16,
        rows: v["rows"].as_u64().unwrap_or(30).clamp(5, 200) as u16,
        pixel_width: 0,
        pixel_height: 0,
    }
}

impl Shells {
    /// 处理 shell_* 消息；返回 true 表示已处理。
    pub fn handle(&mut self, v: &serde_json::Value, out: &UnboundedSender<String>) -> bool {
        let Some(t) = v["type"].as_str() else {
            return false;
        };
        let sid = v["sid"].as_str().unwrap_or_default().to_string();
        match t {
            "shell_open" => {
                if let Err(e) = self.open(&sid, v, out) {
                    let msg = format!("\r\n[rdesk] 无法启动 Shell：{e:#}\r\n");
                    let _ = out.send(serde_json::json!({"type": "shell_data", "sid": sid, "data": B64.encode(msg)}).to_string());
                    let _ =
                        out.send(serde_json::json!({"type": "shell_exit", "sid": sid}).to_string());
                }
            }
            "shell_input" => {
                if let (Some(s), Some(d)) = (self.sessions.get_mut(&sid), v["data"].as_str()) {
                    if let Ok(bytes) = B64.decode(d) {
                        let _ = s.writer.write_all(&bytes);
                        let _ = s.writer.flush();
                    }
                }
            }
            "shell_resize" => {
                if let Some(s) = self.sessions.get(&sid) {
                    let _ = s.master.resize(size(v));
                }
            }
            "shell_close" => self.close(&sid),
            _ => return false,
        }
        true
    }

    fn open(
        &mut self,
        sid: &str,
        v: &serde_json::Value,
        out: &UnboundedSender<String>,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(!sid.is_empty(), "缺少 sid");
        self.close(sid);
        let pair = native_pty_system().openpty(size(v))?;
        let mut cmd = CommandBuilder::new_default_prog();
        cmd.env("TERM", "xterm-256color");
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            cmd.cwd(home);
        }
        let child = pair.slave.spawn_command(cmd)?;
        drop(pair.slave);
        let mut reader = pair.master.try_clone_reader()?;
        let writer = pair.master.take_writer()?;

        // 读线程：PTY 输出 → base64 → 发给查看端
        let (sid2, out2) = (sid.to_string(), out.clone());
        std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let msg = serde_json::json!({"type": "shell_data", "sid": sid2, "data": B64.encode(&buf[..n])});
                        if out2.send(msg.to_string()).is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = out2.send(serde_json::json!({"type": "shell_exit", "sid": sid2}).to_string());
        });

        println!("Shell 会话开始 {sid}");
        self.sessions.insert(
            sid.to_string(),
            Session {
                master: pair.master,
                writer,
                child,
            },
        );
        Ok(())
    }

    pub fn close(&mut self, sid: &str) {
        if let Some(mut s) = self.sessions.remove(sid) {
            let _ = s.child.kill();
            println!("Shell 会话结束 {sid}");
        }
    }

    pub fn close_all(&mut self) {
        let ids: Vec<_> = self.sessions.keys().cloned().collect();
        for id in ids {
            self.close(&id);
        }
    }
}
