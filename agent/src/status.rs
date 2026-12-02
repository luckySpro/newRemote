//! 本机状态页：Agent 在 127.0.0.1 上提供只读的实时远程状态（被控端自己也能看到谁在连、连接质量如何）。
//!   GET /             状态网页（每秒刷新）
//!   GET /status.json  JSON 数据（`rdesk-agent status` 读取）
//!   POST /disconnect  断开所有远程控制（须带 X-Rdesk: 1 头，防止其它网站跨站提交）
//! 只监听回环地址；除“断开所有控制”外只读；端口被占用时仅提示并跳过。

use crate::stats::Local;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const DEFAULT_PORT: u16 = 47800;

const PAGE: &str = include_str!("status.html");

/// 本机状态页发给会话循环的操作
pub enum Ctl {
    /// 断开所有控制端
    Kick,
}

pub fn spawn(port: u16, local: Arc<Mutex<Local>>, ctl: tokio::sync::mpsc::UnboundedSender<Ctl>) {
    if port == 0 {
        return;
    }
    tokio::spawn(async move {
        let l = match tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("本机状态页未启动（127.0.0.1:{port}：{e}）");
                return;
            }
        };
        println!("本机状态页：http://127.0.0.1:{port}/");
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                continue;
            };
            let local = local.clone();
            let ctl = ctl.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n =
                    match tokio::time::timeout(std::time::Duration::from_secs(5), s.read(&mut buf))
                        .await
                    {
                        Ok(Ok(n)) => n,
                        _ => return,
                    };
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req.split_whitespace().nth(1).unwrap_or("/");
                // 拒绝跨站读取：浏览器里的其它网站不能通过 DNS 重绑定读本机状态
                let host_ok = req
                    .lines()
                    .find_map(|l| {
                        l.strip_prefix("Host: ")
                            .or_else(|| l.strip_prefix("host: "))
                    })
                    .map(|h| h.starts_with("127.0.0.1") || h.starts_with("localhost"))
                    .unwrap_or(true);
                let (status, ctype, body) = if !host_ok {
                    (
                        "403 Forbidden",
                        "text/plain; charset=utf-8",
                        "forbidden".to_string(),
                    )
                } else if req.starts_with("POST /disconnect ") {
                    // 自定义头会触发 CORS 预检，其它网站的页面无法伪造这个请求
                    if req.lines().any(|l| l.eq_ignore_ascii_case("x-rdesk: 1")) {
                        let _ = ctl.send(Ctl::Kick);
                        ("200 OK", "application/json", "{\"ok\":true}".to_string())
                    } else {
                        (
                            "403 Forbidden",
                            "text/plain; charset=utf-8",
                            "forbidden".to_string(),
                        )
                    }
                } else if path.starts_with("/status.json") {
                    let v = local.lock().unwrap().to_json();
                    ("200 OK", "application/json", v.to_string())
                } else if path == "/" || path.starts_with("/?") {
                    ("200 OK", "text/html; charset=utf-8", PAGE.to_string())
                } else {
                    (
                        "404 Not Found",
                        "text/plain; charset=utf-8",
                        "not found".to_string(),
                    )
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(body.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
}

/// `rdesk-agent status`：读本机状态页的 JSON，在终端里打印。
pub async fn print(port: u16) -> Result<(), String> {
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| format!("连不上本机 Agent（127.0.0.1:{port}：{e}）。Agent 是否在运行？"))?;
    s.write_all(
        format!("GET /status.json HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await
    .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out);
    let body = text.split("\r\n\r\n").nth(1).ok_or("响应格式错误")?;
    let v: serde_json::Value = serde_json::from_str(body).map_err(|e| e.to_string())?;
    print!("{}", render_text(&v));
    Ok(())
}

fn dash(v: &serde_json::Value, unit: &str) -> String {
    match v {
        serde_json::Value::Null => "—".into(),
        serde_json::Value::String(s) if s.is_empty() => "—".into(),
        serde_json::Value::String(s) => format!("{s}{unit}"),
        other => format!("{other}{unit}"),
    }
}

fn render_text(v: &serde_json::Value) -> String {
    let i = &v["info"];
    let mut o = String::new();
    let online = v["online"].as_bool().unwrap_or(false);
    let id = v["id"].as_str().unwrap_or("");
    o += &format!(
        "设备 ID：{}\n设备名：{}\n",
        if id.is_empty() {
            "未分配（尚未连上服务器）".to_string()
        } else {
            crate::agent::fmt_id(id)
        },
        v["name"].as_str().unwrap_or("")
    );
    o += &format!(
        "服务器：{} · {}\n",
        v["server"].as_str().unwrap_or(""),
        if online { "已连接" } else { "未连接" }
    );
    o += &format!(
        "客户端：v{} · {} · {}\n",
        i["version"].as_str().unwrap_or(""),
        i["os_version"].as_str().unwrap_or(""),
        i["arch"].as_str().unwrap_or("")
    );
    o += &format!(
        "编码：{} {}（{}）· 采集：{}\n",
        i["encoder"].as_str().unwrap_or(""),
        i["codec"].as_str().unwrap_or(""),
        if i["hw_encode"].as_bool() == Some(true) {
            "硬编"
        } else {
            "软编"
        },
        i["capture"].as_str().unwrap_or("")
    );
    let viewers = v["viewers"].as_array().cloned().unwrap_or_default();
    if viewers.is_empty() {
        o += "当前没有控制端连接\n";
    }
    for w in &viewers {
        o += &format!(
            "控制端：{} · IP {} · 已连接 {} 秒\n",
            w["user"].as_str().unwrap_or(""),
            w["ip"].as_str().unwrap_or(""),
            w["secs"]
        );
    }
    for s in v["streams"].as_array().cloned().unwrap_or_default() {
        let a = &s["agent"];
        let w = &s["view"];
        o += &format!("画面 {}：\n", s["sid"].as_str().unwrap_or(""));
        o += &format!(
            "  网络延时 {} · 帧率 {} · 带宽 {} · 丢包 {}\n",
            dash(
                if w["rtt_ms"].is_null() {
                    &a["rtt_ms"]
                } else {
                    &w["rtt_ms"]
                },
                " ms"
            ),
            dash(&a["fps"], " fps"),
            dash(&a["kbps"], " kbps"),
            dash(
                if w["loss"].is_null() {
                    &a["loss"]
                } else {
                    &w["loss"]
                },
                "%"
            )
        );
        o += &format!(
            "  采集 {} · 编码 {} · 分辨率 {}×{} · 通道 {}\n",
            dash(&a["capture_ms"], " ms"),
            dash(&a["encode_ms"], " ms"),
            dash(&a["width"], ""),
            dash(&a["height"], ""),
            dash(&w["channel"], "")
        );
    }
    o
}
