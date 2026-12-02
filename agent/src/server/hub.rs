//! 设备中心：Agent 在线表与查看端之间的 WebSocket 转发。
//! 服务端不解析业务内容：Agent 的文本消息广播给查看者，二进制帧（JPEG）只保留最新一帧；
//! 查看者的文本消息原样转给 Agent。最后一个查看者离开时向 Agent 发 `stop`。
//! 例外（只读旁路，不改变转发）：查看端每 2 秒发的 `view_stats` 会顺带记下最新一份，
//! 供 /api/sessions 列出活动会话；查看者进出时通知 Agent（viewer_join/viewer_leave），
//! 并告诉查看端双方的 IP（session_info），用于远程状态面板。

use super::auth::Identity;
use super::util;
use axum::extract::ws::{Message, WebSocket};
use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;
use tokio::sync::{mpsc, watch, Notify};

const CTRL_QUEUE: usize = 32;

pub struct AgentInfo {
    pub id: String,
    pub name: String,
    pub os: String,
    pub arch: String,
    pub version: String,
    pub os_version: String,
    pub desktop: bool,
    pub shell: bool,
    pub addr: String, // 接入时的来源 IP（服务端看到的地址）
}

impl AgentInfo {
    pub fn from_query(q: &HashMap<String, String>) -> Option<Self> {
        let g = |k: &str| q.get(k).cloned().unwrap_or_default();
        let id = g("id");
        if id.is_empty() {
            return None;
        }
        Some(AgentInfo {
            id,
            name: g("name"),
            os: g("os"),
            arch: g("arch"),
            version: g("ver"),
            os_version: g("osver").chars().take(80).collect(),
            // 旧版 Agent 不带能力参数：默认视为有桌面
            desktop: g("desktop") != "0",
            shell: g("shell") == "1",
            addr: String::new(),
        })
    }
}

/// 设备列表接口的 JSON 形状（字段名与 Go 版一致）。
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct DeviceView {
    pub id: String,
    pub domain: String, // 所属域；空表示用全局令牌接入（仅系统管理员可见）
    pub name: String,
    pub os: String,
    pub arch: String,
    pub version: String,
    pub os_version: String,
    pub desktop: bool,
    pub shell: bool,
    pub online: bool,
    pub last_seen: String,
    pub viewers: usize,
    pub addr: String,         // 设备来源 IP
    pub online_since: String, // 本次上线时间；离线时为最近一次上线时间
}

/// 活动会话（/api/sessions）：一个查看者连着一台设备。
#[derive(Serialize, Clone, Debug)]
pub struct SessionView {
    pub device_id: String,
    pub device_name: String,
    pub domain: String,
    pub os: String,
    pub os_version: String,
    pub version: String,
    pub user: String,
    pub viewer_ip: String,
    pub agent_ip: String,
    pub started: String,
    pub secs: u64,
    /// 查看端最近一次回报的 view_stats（通道、延时、帧率、码率、丢包等），可能为空
    pub stats: Option<serde_json::Value>,
}

struct AgentConn {
    gen: u64,
    tx: mpsc::UnboundedSender<Message>,
    kick: Arc<Notify>,
}

struct ViewerHandle {
    kick: Arc<Notify>,
    frames: watch::Sender<Option<axum::body::Bytes>>,
    ctrl: mpsc::Sender<Message>,
    user: String,
    ip: String,
    since: SystemTime,
    stats: Option<(serde_json::Value, SystemTime)>,
}

impl ViewerHandle {
    fn join_msg(&self, vid: u64) -> Message {
        json(serde_json::json!({"type": "viewer_join", "vid": vid, "user": self.user, "ip": self.ip}))
    }
}

/// 只保留 view_stats 中的数字、布尔与短字符串，避免查看端塞入大对象。
fn sanitize_stats(v: &serde_json::Value) -> serde_json::Value {
    let mut out = serde_json::Map::new();
    if let Some(m) = v.as_object() {
        for (k, x) in m.iter().take(32) {
            if k == "type" || k.len() > 32 {
                continue;
            }
            match x {
                serde_json::Value::Number(_) | serde_json::Value::Bool(_) | serde_json::Value::Null => {
                    out.insert(k.clone(), x.clone());
                }
                serde_json::Value::String(s) => {
                    out.insert(k.clone(), serde_json::Value::String(s.chars().take(80).collect()));
                }
                _ => {}
            }
        }
    }
    serde_json::Value::Object(out)
}

struct Device {
    info: AgentInfo,
    domain: String,
    online: bool,
    last_seen: SystemTime,
    online_since: SystemTime,
    conn: Option<AgentConn>,
    viewers: HashMap<u64, ViewerHandle>,
}

pub struct Hub {
    devices: Mutex<HashMap<String, Device>>,
    seq: AtomicU64,
    turn_port: u16,
}

/// 设备在 Hub 中的键：不同域可以有同名设备 ID，互不冲突。
pub fn device_key(domain: &str, id: &str) -> String {
    format!("{domain}/{id}")
}

fn json(v: serde_json::Value) -> Message {
    Message::Text(v.to_string().into())
}

impl Hub {
    pub fn new(turn_port: u16) -> Self {
        Hub {
            devices: Mutex::default(),
            seq: AtomicU64::new(1),
            turn_port,
        }
    }

    fn next_id(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed)
    }

    /// 登录者可见的设备：系统管理员看全部，域成员只看本域。
    pub fn list(&self, who: &Identity) -> Vec<DeviceView> {
        let ds = self.devices.lock().unwrap();
        let mut out: Vec<DeviceView> = ds
            .values()
            .filter(|d| who.can_see(&d.domain))
            .map(|d| DeviceView {
                id: d.info.id.clone(),
                domain: d.domain.clone(),
                name: d.info.name.clone(),
                os: d.info.os.clone(),
                arch: d.info.arch.clone(),
                version: d.info.version.clone(),
                os_version: d.info.os_version.clone(),
                desktop: d.info.desktop,
                shell: d.info.shell,
                online: d.online,
                last_seen: util::rfc3339(d.last_seen),
                viewers: d.viewers.len(),
                addr: d.info.addr.clone(),
                online_since: util::rfc3339(d.online_since),
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// 登录者可见的活动会话：系统管理员看全部，域成员只看本域。
    pub fn sessions(&self, who: &Identity) -> Vec<SessionView> {
        let ds = self.devices.lock().unwrap();
        let now = SystemTime::now();
        let mut out = Vec::new();
        for d in ds.values().filter(|d| who.can_see(&d.domain)) {
            for v in d.viewers.values() {
                // 超过 10 秒没更新的统计视为过期（例如浏览器标签页被挂起）
                let stats = v.stats.as_ref().filter(|(_, t)| now.duration_since(*t).map_or(true, |e| e.as_secs() < 10));
                out.push(SessionView {
                    device_id: d.info.id.clone(),
                    device_name: d.info.name.clone(),
                    domain: d.domain.clone(),
                    os: d.info.os.clone(),
                    os_version: d.info.os_version.clone(),
                    version: d.info.version.clone(),
                    user: v.user.clone(),
                    viewer_ip: v.ip.clone(),
                    agent_ip: d.info.addr.clone(),
                    started: util::rfc3339(v.since),
                    secs: now.duration_since(v.since).map(|e| e.as_secs()).unwrap_or(0),
                    stats: stats.map(|(s, _)| s.clone()),
                });
            }
        }
        out.sort_by(|a, b| a.started.cmp(&b.started));
        out
    }

    /// 每个域的 (设备数, 在线数)。
    pub fn count_by_domain(&self) -> HashMap<String, (usize, usize)> {
        let mut out: HashMap<String, (usize, usize)> = HashMap::new();
        for d in self.devices.lock().unwrap().values() {
            let c = out.entry(d.domain.clone()).or_default();
            c.0 += 1;
            c.1 += d.online as usize;
        }
        out
    }

    /// 从列表中移除一台离线设备（设备再次上线会重新出现）。
    pub fn remove(&self, domain: &str, id: &str) -> Result<(), &'static str> {
        let mut ds = self.devices.lock().unwrap();
        let key = device_key(domain, id);
        match ds.get(&key) {
            None => Err("设备不存在"),
            Some(d) if d.online => Err("设备在线，不能移除；请先在设备上卸载客户端"),
            Some(_) => {
                ds.remove(&key);
                Ok(())
            }
        }
    }

    /// 域被删除：断开该域所有设备与查看者并移出列表。
    pub fn drop_domain(&self, domain: &str) {
        self.devices.lock().unwrap().retain(|_, d| {
            if d.domain != domain {
                return true;
            }
            if let Some(c) = &d.conn {
                c.kick.notify_one();
            }
            for v in d.viewers.values() {
                v.kick.notify_one();
            }
            false
        });
    }

    pub async fn handle_agent(self: &Hub, sock: WebSocket, domain: String, info: AgentInfo) {
        let id = device_key(&domain, &info.id);
        let label = format!("{domain}/{}", info.id);
        let gen = self.next_id();
        let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
        let kick = Arc::new(Notify::new());

        {
            let mut ds = self.devices.lock().unwrap();
            let d = ds.entry(id.clone()).or_insert_with(|| Device {
                domain: domain.clone(),
                info: AgentInfo {
                    id: String::new(),
                    name: String::new(),
                    os: String::new(),
                    arch: String::new(),
                    version: String::new(),
                    os_version: String::new(),
                    desktop: true,
                    shell: false,
                    addr: String::new(),
                },
                online: false,
                last_seen: SystemTime::now(),
                online_since: SystemTime::now(),
                conn: None,
                viewers: HashMap::new(),
            });
            if let Some(old) = d.conn.take() {
                old.kick.notify_one(); // 同 ID 重连，踢掉旧连接
            }
            d.info = info;
            d.online = true;
            d.last_seen = SystemTime::now();
            d.online_since = d.last_seen;
            d.conn = Some(AgentConn {
                gen,
                tx: tx.clone(),
                kick: kick.clone(),
            });
            println!("agent online: {label} ({}, {})", d.info.name, d.info.os);
            // Agent 重连后通知查看者重新协商（WebRTC 或 JPEG）
            for (vid, v) in &d.viewers {
                let _ = v
                    .ctrl
                    .try_send(json(serde_json::json!({"type": "agent_reconnected"})));
                let _ = v.ctrl.try_send(json(serde_json::json!({"type": "session_info", "agent_ip": d.info.addr, "viewer_ip": v.ip})));
                let _ = tx.send(v.join_msg(*vid)); // 新连接上的 Agent 重新登记当前控制端
            }
        }
        // 告诉 Agent 用哪个端口做 STUN（获取自己的公网映射地址）
        let _ = tx.send(json(
            serde_json::json!({"type": "hello", "stun_port": self.turn_port}),
        ));

        let (mut sink, mut stream) = sock.split();
        let writer = tokio::spawn(async move {
            while let Some(m) = rx.recv().await {
                if sink.send(m).await.is_err() {
                    break;
                }
            }
            let _ = sink.close().await;
        });

        loop {
            let msg = tokio::select! {
                m = stream.next() => m,
                _ = kick.notified() => None,
            };
            let msg = match msg {
                Some(Ok(m)) => m,
                _ => break,
            };
            let mut ds = self.devices.lock().unwrap();
            let Some(d) = ds.get_mut(&id) else { break };
            d.last_seen = SystemTime::now();
            match msg {
                Message::Text(t) => {
                    for v in d.viewers.values() {
                        let _ = v.ctrl.try_send(Message::Text(t.clone()));
                    }
                }
                Message::Binary(b) => {
                    for v in d.viewers.values() {
                        v.frames.send_replace(Some(b.clone())); // 慢客户端只保留最新帧
                    }
                }
                Message::Close(_) => break,
                _ => {}
            }
        }

        {
            let mut ds = self.devices.lock().unwrap();
            if let Some(d) = ds.get_mut(&id) {
                if d.conn.as_ref().is_some_and(|c| c.gen == gen) {
                    d.conn = None;
                    d.online = false;
                }
            }
        }
        drop(tx);
        writer.abort();
        println!("agent offline: {label}");
    }

    pub async fn handle_viewer(self: &Hub, sock: WebSocket, domain: String, id: String, user: String, ip: String) {
        let id = device_key(&domain, &id);
        let vid = self.next_id();
        let kick = Arc::new(Notify::new());
        let (frames_tx, mut frames_rx) = watch::channel(None);
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Message>(CTRL_QUEUE);
        let (mut sink, mut stream) = sock.split();

        let registered = {
            let mut ds = self.devices.lock().unwrap();
            match ds.get_mut(&id) {
                Some(d) if d.conn.is_some() => {
                    let h = ViewerHandle {
                        kick: kick.clone(),
                        frames: frames_tx,
                        ctrl: ctrl_tx,
                        user,
                        ip,
                        since: SystemTime::now(),
                        stats: None,
                    };
                    // 告诉查看端双方 IP（服务端看到的地址），告诉 Agent 有控制端接入
                    let _ = h.ctrl.try_send(json(serde_json::json!({"type": "session_info", "agent_ip": d.info.addr, "viewer_ip": h.ip})));
                    if let Some(c) = &d.conn {
                        let _ = c.tx.send(h.join_msg(vid));
                    }
                    d.viewers.insert(vid, h);
                    true
                }
                _ => false,
            }
        };
        if !registered {
            let _ = sink
                .send(json(
                    serde_json::json!({"type": "error", "msg": "device offline"}),
                ))
                .await;
            let _ = sink.close().await;
            return;
        }
        // 由浏览器决定传输方式：先发 webrtc_offer，失败再发 start（JPEG 兜底）

        let writer = tokio::spawn(async move {
            loop {
                let m = tokio::select! {
                    r = frames_rx.changed() => {
                        if r.is_err() { break }
                        match frames_rx.borrow_and_update().clone() { Some(b) => Message::Binary(b), None => continue }
                    }
                    m = ctrl_rx.recv() => match m { Some(m) => m, None => break },
                };
                if sink.send(m).await.is_err() {
                    break;
                }
            }
        });

        loop {
            let msg = tokio::select! {
                m = stream.next() => m,
                _ = kick.notified() => None,
            };
            let Some(Ok(msg)) = msg else { break };
            match msg {
                Message::Text(t) => {
                    let mut ds = self.devices.lock().unwrap();
                    // 只读旁路：记下查看端回报的连接统计（不影响转发）
                    if t.len() < 4096 && t.starts_with("{\"type\":\"view_stats\"") {
                        if let Some(v) = ds.get_mut(&id).and_then(|d| d.viewers.get_mut(&vid)) {
                            if let Ok(j) = serde_json::from_str::<serde_json::Value>(&t) {
                                v.stats = Some((sanitize_stats(&j), SystemTime::now()));
                            }
                        }
                    }
                    if let Some(c) = ds.get(&id).and_then(|d| d.conn.as_ref()) {
                        let _ = c.tx.send(Message::Text(t)); // 键鼠输入，原样转发给 Agent
                    }
                }
                Message::Close(_) => break,
                _ => {}
            }
        }

        writer.abort();
        let mut ds = self.devices.lock().unwrap();
        if let Some(d) = ds.get_mut(&id) {
            d.viewers.remove(&vid);
            if let Some(c) = &d.conn {
                let _ = c.tx.send(json(serde_json::json!({"type": "viewer_leave", "vid": vid})));
            }
            if d.viewers.is_empty() {
                if let Some(c) = &d.conn {
                    let _ = c.tx.send(json(serde_json::json!({"type": "stop"})));
                }
            }
        }
    }
}
