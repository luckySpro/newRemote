//! 直连控制台：客户端本机页面（127.0.0.1:47800/remote/）充当一个迷你“服务器”，
//! 把管理后台网页里的设备列表换成附近已验证的本域设备，查看会话不经服务器、直接连到对方设备。
//!
//! 浏览器 ⇄ 本机页面 `/ws/view?id=` ⇄（局域网 / Tailscale，设备证书互验后升级的 WebSocket）⇄ 对方客户端。
//! 本机按服务器的规矩转发：先发 `session_info`，告诉对方 `viewer_join`；浏览器离开时发 `viewer_leave` + `stop`；
//! 对方发 `kick_viewers` 时转成 `kicked` 给浏览器。消息内容不解析，与经服务器时完全相同。
//!
//! 设备 ID + 访问密码：本机页面先 POST /pw/ticket 换一张一次性票据，再打开 `/remote/?pid=ID&t=票据`；
//! `/ws/view?id=&t=` 由本机经服务器 /ws/pview 用 SPAKE2 认证（pwauth.rs），通过后原样转发。不需要局域网发现。

use crate::lan::Lan;
use crate::stats::Local;
use futures_util::{SinkExt, StreamExt};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::{protocol::Role, Message};

/// 这些路径由直连控制台处理。
pub fn wants(path: &str) -> bool {
    path == "/remote"
        || path.starts_with("/remote/")
        || path.starts_with("/api/")
        || path.starts_with("/ws/view")
        || path.starts_with("/vendor/")
}

fn header<'a>(req: &'a str, name: &str) -> Option<&'a str> {
    req.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

fn query<'a>(path: &'a str, key: &str) -> &'a str {
    path.split_once('?')
        .map(|(_, q)| q)
        .unwrap_or("")
        .split('&')
        .find_map(|kv| kv.strip_prefix(key)?.strip_prefix('='))
        .unwrap_or("")
}

async fn reply(s: &mut TcpStream, status: &str, ctype: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = s.write_all(head.as_bytes()).await;
    let _ = s.write_all(body).await;
    let _ = s.shutdown().await;
}

async fn json(s: &mut TcpStream, v: serde_json::Value) {
    reply(s, "200 OK", "application/json", v.to_string().as_bytes()).await;
}

/// 访问密码连接的一次性票据：票据 → (设备 ID, 密码, 发放时间)。密码只在本机内存里停留到连接发起。
static TICKETS: Mutex<Option<HashMap<String, (String, String, Instant)>>> = Mutex::new(None);
const TICKET_TTL: Duration = Duration::from_secs(60);

/// 本机页面提交的设备 ID + 密码 → 一次性票据（60 秒内有效，用一次即作废）。
pub fn put_ticket(id: &str, pw: &str) -> String {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).expect("系统随机数不可用");
    let t: String = b.iter().map(|x| format!("{x:02x}")).collect();
    let mut g = TICKETS.lock().unwrap();
    let m = g.get_or_insert_with(HashMap::new);
    m.retain(|_, v| v.2.elapsed() < TICKET_TTL);
    if m.len() < 64 {
        m.insert(t.clone(), (id.to_string(), pw.to_string(), Instant::now()));
    }
    t
}

fn take_ticket(t: &str) -> Option<(String, String)> {
    let mut g = TICKETS.lock().unwrap();
    let (id, pw, at) = g.as_mut()?.remove(t)?;
    (at.elapsed() < TICKET_TTL).then_some((id, pw))
}

/// 处理一个请求（Host 已由调用方检查过）。局域网发现关闭时只能用设备 ID + 密码连接。
pub async fn handle(mut s: TcpStream, req: &str, path: &str, local: Arc<Mutex<Local>>, port: u16) {
    let lan = local.lock().unwrap().lan.clone();
    let p = path.split('?').next().unwrap_or("");
    if p == "/ws/view" && !query(path, "t").is_empty() {
        return pw_view(s, req, path, local, port).await;
    }
    let Some(lan) = lan else {
        return match p {
            "/remote" | "/remote/" | "/api/ice" | "/api/server" | "/api/sessions" | "/api/devices" | "/api/me" => {
                no_lan(s, p, port).await
            }
            _ if p.starts_with("/vendor/") => no_lan(s, p, port).await,
            _ => json_err(&mut s, "404 Not Found", "局域网发现已关闭（--lan off），没有直连控制台").await,
        };
    };
    match p {
        "/remote" => {
            reply(
                &mut s,
                "301 Moved Permanently\r\nLocation: /remote/",
                "text/plain",
                b"",
            )
            .await
        }
        "/remote/" => match web_file("index.html") {
            Some((b, t)) => reply(&mut s, "200 OK", t, b).await,
            None => {
                json_err(
                    &mut s,
                    "404 Not Found",
                    "这个版本的客户端没有内置控制台网页",
                )
                .await
            }
        },
        "/api/me" => {
            let j = lan.to_json();
            json(&mut s, serde_json::json!({"user": lan.my_name(), "role": "member", "domain": "", "domain_name": "附近的设备", "direct": true, "ready": j["ready"]})).await
        }
        "/api/devices" => {
            let now = crate::cert::now() * 1000;
            let list: Vec<serde_json::Value> = lan
                .peers()
                .into_iter()
                .map(|p| {
                    serde_json::json!({
                        "id": p.id, "host": p.name, "name": p.name, "domain": p.domain, "os": p.os, "arch": p.arch,
                        "version": p.version, "online": true, "desktop": p.desktop, "shell": p.shell,
                        "addr": p.addr, "online_since": now, "last_seen": now, "via": p.via,
                    })
                })
                .collect();
            json(&mut s, serde_json::json!(list)).await
        }
        // 局域网里用本机地址候选就能连通，不需要 STUN/TURN
        "/api/ice" => json(&mut s, serde_json::json!({"iceServers": []})).await,
        "/api/server" => {
            json(
                &mut s,
                serde_json::json!({"version": env!("CARGO_PKG_VERSION"), "direct": true}),
            )
            .await
        }
        "/api/sessions" => json(&mut s, serde_json::json!([])).await,
        "/ws/view" => view(s, req, path, lan, port).await,
        _ if p.starts_with("/vendor/") => match web_file(p.trim_start_matches('/')) {
            Some((b, t)) => reply(&mut s, "200 OK", t, b).await,
            None => reply(&mut s, "404 Not Found", "text/plain", b"not found").await,
        },
        _ => json_err(&mut s, "404 Not Found", "直连控制台不支持这个功能").await,
    }
}

/// 局域网发现关闭时：控制台网页照常提供（只能用设备 ID + 密码连接），设备列表为空。
async fn no_lan(mut s: TcpStream, p: &str, _port: u16) {
    match p {
        "/api/me" => json(&mut s, serde_json::json!({"user": "本机", "role": "member", "domain": "", "domain_name": "附近的设备", "direct": true, "ready": false})).await,
        "/api/devices" | "/api/sessions" => json(&mut s, serde_json::json!([])).await,
        "/api/ice" => json(&mut s, serde_json::json!({"iceServers": []})).await,
        "/api/server" => json(&mut s, serde_json::json!({"version": env!("CARGO_PKG_VERSION"), "direct": true})).await,
        "/remote" => reply(&mut s, "301 Moved Permanently\r\nLocation: /remote/", "text/plain", b"").await,
        "/remote/" => match web_file("index.html") {
            Some((b, t)) => reply(&mut s, "200 OK", t, b).await,
            None => json_err(&mut s, "404 Not Found", "这个版本的客户端没有内置控制台网页").await,
        },
        _ => match web_file(p.trim_start_matches('/')) {
            Some((b, t)) => reply(&mut s, "200 OK", t, b).await,
            None => reply(&mut s, "404 Not Found", "text/plain", b"not found").await,
        },
    }
}

/// 升级本机页面的 WebSocket（只接受本机页面自己发起的连接）。
async fn upgrade(mut s: TcpStream, req: &str, port: u16) -> Option<tokio_tungstenite::WebSocketStream<TcpStream>> {
    let origin = header(req, "Origin").unwrap_or("");
    let ok_origin = [format!("http://127.0.0.1:{port}"), format!("http://localhost:{port}")];
    let Some(key) = header(req, "Sec-WebSocket-Key").filter(|_| ok_origin.iter().any(|o| o == origin)) else {
        reply(&mut s, "403 Forbidden", "text/plain", b"forbidden").await;
        return None;
    };
    let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(key.as_bytes());
    let head = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n");
    s.write_all(head.as_bytes()).await.ok()?;
    Some(tokio_tungstenite::WebSocketStream::from_raw_socket(s, Role::Server, None).await)
}

/// 设备 ID + 访问密码：经本机连着的服务器认证并连接对方设备，浏览器 ⇄ 服务器原样转发。
async fn pw_view(s: TcpStream, req: &str, path: &str, local: Arc<Mutex<Local>>, port: u16) {
    let ticket = take_ticket(query(path, "t"));
    let Some(browser) = upgrade(s, req, port).await else { return };
    let (mut bsink, mut bstream) = browser.split();
    let err = |m: String| Message::Text(serde_json::json!({"type": "error", "msg": m}).to_string());
    let Some((id, pw)) = ticket else {
        let _ = bsink.send(err("连接已过期，请重新输入设备 ID 和密码".into())).await;
        let _ = bsink.close().await;
        return;
    };
    let (server, name, online) = {
        let l = local.lock().unwrap();
        (l.server.split(',').next().unwrap_or("").trim().to_string(), l.name.clone(), l.connected_since.is_some())
    };
    if server.is_empty() || !online {
        let _ = bsink.send(err("本机还没有连上服务器，暂时不能用设备 ID 连接".into())).await;
        let _ = bsink.close().await;
        return;
    }
    let crate::pwauth::Dialed { ws, kind, ice } = match crate::pwauth::dial(&server, &id, &pw, &name).await {
        Ok(x) => x,
        Err(e) => {
            let _ = bsink.send(err(e)).await;
            let _ = bsink.close().await;
            return;
        }
    };
    drop(pw);
    println!("用{}连接设备 {}", kind.label(), crate::agent::fmt_id(&id));
    // 告诉网页认证已通过（网页收到后才开始画面/终端），并带上服务器的 STUN/TURN
    let ready = serde_json::json!({"type": "pw_ready", "kind": kind.as_str(), "iceServers": ice});
    if bsink.send(Message::Text(ready.to_string())).await.is_err() {
        return;
    }
    let (mut psink, mut pstream) = ws.split();
    loop {
        tokio::select! {
            m = bstream.next() => match m {
                Some(Ok(m @ (Message::Text(_) | Message::Binary(_)))) => {
                    if psink.send(m).await.is_err() { break; }
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                _ => {}
            },
            m = pstream.next() => match m {
                Some(Ok(m @ (Message::Text(_) | Message::Binary(_)))) => {
                    if bsink.send(m).await.is_err() { break; }
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                _ => {}
            },
        }
    }
    let _ = psink.close().await;
    let _ = bsink.close().await;
    println!("设备 {} 的密码连接已结束", crate::agent::fmt_id(&id));
}

async fn json_err(s: &mut TcpStream, status: &str, msg: &str) {
    reply(
        s,
        status,
        "application/json",
        serde_json::json!({"error": msg}).to_string().as_bytes(),
    )
    .await;
}

#[cfg(feature = "server")]
fn web_file(rel: &str) -> Option<(&'static [u8], &'static str)> {
    crate::server::web::file(rel)
}

#[cfg(not(feature = "server"))]
fn web_file(_rel: &str) -> Option<(&'static [u8], &'static str)> {
    None
}

/// 浏览器的查看会话：升级为 WebSocket，直连对方设备并双向转发。
async fn view(mut s: TcpStream, req: &str, path: &str, lan: Arc<Lan>, port: u16) {
    // WebSocket 不受同源策略限制：只接受本机页面自己发起的连接，防止其它网站借浏览器控制附近设备
    let origin = header(req, "Origin").unwrap_or("");
    let ok_origin = [
        format!("http://127.0.0.1:{port}"),
        format!("http://localhost:{port}"),
    ];
    let Some(key) =
        header(req, "Sec-WebSocket-Key").filter(|_| ok_origin.iter().any(|o| o == origin))
    else {
        return reply(&mut s, "403 Forbidden", "text/plain", b"forbidden").await;
    };
    let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(key.as_bytes());
    let head = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n");
    if s.write_all(head.as_bytes()).await.is_err() {
        return;
    }
    let browser = tokio_tungstenite::WebSocketStream::from_raw_socket(s, Role::Server, None).await;
    let (mut bsink, mut bstream) = browser.split();
    let id: String = query(path, "id")
        .chars()
        .filter(|c| c.is_ascii_digit())
        .collect();
    let (peer, info) = match lan.open_control(&id).await {
        Ok(x) => x,
        Err(e) => {
            let _ = bsink
                .send(Message::Text(
                    serde_json::json!({"type": "error", "msg": format!("直连失败：{e}")})
                        .to_string(),
                ))
                .await;
            let _ = bsink.close().await;
            return;
        }
    };
    println!("直连控制：{}（{}）", info.name, info.addr);
    let (mut psink, mut pstream) = peer.split();
    let info_msg = serde_json::json!({"type": "session_info", "agent_ip": info.addr, "viewer_ip": "本机（直连）"});
    let _ = bsink.send(Message::Text(info_msg.to_string())).await;
    let join =
        serde_json::json!({"type": "viewer_join", "vid": 1, "user": lan.my_name(), "ip": "直连"});
    if psink.send(Message::Text(join.to_string())).await.is_err() {
        return;
    }
    let mut kicked = false;
    loop {
        tokio::select! {
            m = bstream.next() => match m {
                Some(Ok(m @ (Message::Text(_) | Message::Binary(_)))) => {
                    if psink.send(m).await.is_err() { break; }
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                _ => {}
            },
            m = pstream.next() => match m {
                Some(Ok(Message::Text(t))) => {
                    // 对方断开所有控制：与服务器一样转成 kicked，稍后断开
                    if let Some(msg) = kick_msg(&t) {
                        let _ = bsink.send(Message::Text(serde_json::json!({"type": "kicked", "msg": msg}).to_string())).await;
                        kicked = true;
                        break;
                    }
                    if bsink.send(Message::Text(t)).await.is_err() { break; }
                }
                Some(Ok(m @ Message::Binary(_))) => {
                    if bsink.send(m).await.is_err() { break; }
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                _ => {}
            },
        }
    }
    let _ = psink
        .send(Message::Text(r#"{"type":"viewer_leave","vid":1}"#.into()))
        .await;
    let _ = psink.send(Message::Text(r#"{"type":"stop"}"#.into())).await;
    let _ = psink.close().await;
    if kicked {
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    }
    let _ = bsink.close().await;
    println!("直连控制结束：{}", info.name);
}

fn kick_msg(t: &str) -> Option<String> {
    if t.len() > 1024 || !t.contains("kick_viewers") {
        return None;
    }
    let v: serde_json::Value = serde_json::from_str(t).ok()?;
    (v["type"] == "kick_viewers").then(|| {
        v["msg"]
            .as_str()
            .unwrap_or("对方已断开远程控制")
            .to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_helpers() {
        let req = "GET /ws/view?id=123456789&x=1 HTTP/1.1\r\nHost: 127.0.0.1:47800\r\norigin: http://127.0.0.1:47800\r\nSec-WebSocket-Key: abc\r\n";
        assert_eq!(header(req, "Origin"), Some("http://127.0.0.1:47800"));
        assert_eq!(header(req, "sec-websocket-key"), Some("abc"));
        assert_eq!(query("/ws/view?id=123456789&x=1", "id"), "123456789");
        assert_eq!(query("/ws/view", "id"), "");
        let t = put_ticket("123456789", "ABC123");
        assert_eq!(take_ticket(&t), Some(("123456789".into(), "ABC123".into())));
        assert_eq!(take_ticket(&t), None, "票据只能用一次");
        assert!(
            wants("/remote/")
                && wants("/api/devices")
                && wants("/ws/view?id=1")
                && !wants("/status.json")
                && !wants("/")
        );
        assert_eq!(
            kick_msg(r#"{"type":"kick_viewers","msg":"不允许"}"#).as_deref(),
            Some("不允许")
        );
        assert_eq!(
            kick_msg(r#"{"type":"clipboard","text":"kick_viewers"}"#),
            None
        );
    }
}
