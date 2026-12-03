//! 多服务器（节点互联）：多台 rdesk 服务端组成一个集群，互相同步在线设备表，
//! 查看端连到任一节点都能看到、控制在其他节点上线的设备（信令经节点间连接转发，画面仍走 WebRTC P2P/TURN）。
//!
//! - 只有设置了 `-cluster-key` 才启用；不设置时服务端行为与单机版完全相同（已上线的客户端不受影响）。
//! - 节点间连接：`/ws/node?key=集群密钥`，由 `-peers` 列出的种子节点主动拨出，双向对等；
//!   同一对节点可能有两条连接（互相拨），在线表按连接分别保存，查找时取任一条，不影响正确性。
//! - 持有集群密钥即完全互信（可声明任意设备在线），所以密钥只给自己的节点，跨公网请用 wss://。
//! - 设备的数字 ID 仍由设备首次接入的节点分配；Agent 换节点时带上原 ID（num），新节点沿用，所以跨节点不变号。
//! - 域与账号数据不在节点间复制：在其他节点上线的域设备，其域设备注册令牌向对端节点核验（结果缓存）；
//!   域成员在自己账号所在的节点登录，就能看到并控制所有节点上本域的在线设备。
//!
//! 节点间消息（文本为 JSON，字段 t 区分）：
//! - `hello{node,name,url}`：连接建立后双方各发一次
//! - `presence{devices:[DeviceView]}`：本节点在线设备全量，变化时发送
//! - `open{bid,dev,user,ip}` / `msg{bid,m}` / `close{bid}`：跨节点查看会话（bid 由查看端所在节点分配）
//! - 二进制帧：8 字节大端 bid + JPEG（被控端所在节点 → 查看端所在节点）
//! - `tok{q,token}` → `tokr{q,domain}`：核验 Agent 注册令牌

use super::hub::{DeviceView, ViewerLink};
use super::{util, App};
use futures_util::{SinkExt, StreamExt};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch, Notify};

/// 节点间连接上传递的帧（统一 axum 与 tokio-tungstenite 两种 WebSocket 的消息类型）。
#[derive(Debug)]
pub enum Frame {
    Text(String),
    Bin(Vec<u8>),
}

struct Link {
    node: String, // 对端节点 ID（收到 hello 前为空）
    name: String,
    url: String,
    tx: mpsc::UnboundedSender<Frame>,
    devices: Vec<DeviceView>,
    kick: Arc<Notify>,
}

/// 本节点上的跨节点查看者（浏览器连在本节点，设备在对端节点）。
struct Bridge {
    link: u64,
    ctrl: mpsc::Sender<axum::extract::ws::Message>,
    frames: watch::Sender<Option<axum::body::Bytes>>,
    kick: Arc<Notify>,
}

/// 对端节点转来的查看者（设备在本节点）。
struct Served {
    dev: String,
    vid: u64,
    kick: Arc<Notify>,
}

pub struct Cluster {
    key: String,
    pub node_id: String,
    pub name: String,
    /// 本节点给 Agent 用的地址（-node-url），会随 hello 发给 Agent 和其他节点
    pub url: String,
    peers: Vec<String>,
    seq: AtomicU64,
    links: Mutex<HashMap<u64, Link>>,
    bridges: Mutex<HashMap<u64, Bridge>>,
    served: Mutex<HashMap<(u64, u64), Served>>,
    tokens: Mutex<HashMap<String, String>>,
    pending: Mutex<HashMap<u64, oneshot::Sender<Option<String>>>>,
    /// 正在主动拨的节点地址（种子节点 + 从其他节点得知的节点），避免重复拨
    dialing: Mutex<std::collections::HashSet<String>>,
}

fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// 规范化节点地址：http(s):// 换成 ws(s)://，没写协议按 ws://，去掉结尾斜杠。
pub fn normalize_url(s: &str) -> String {
    let s = s.trim().trim_end_matches('/');
    if let Some(r) = s.strip_prefix("https://") {
        format!("wss://{r}")
    } else if let Some(r) = s.strip_prefix("http://") {
        format!("ws://{r}")
    } else if s.starts_with("ws://") || s.starts_with("wss://") || s.is_empty() {
        s.to_string()
    } else {
        format!("ws://{s}")
    }
}

fn text(v: serde_json::Value) -> Frame {
    Frame::Text(v.to_string())
}

impl Cluster {
    pub fn new(key: &str, name: &str, url: &str, peers: &[String]) -> Self {
        Cluster {
            key: key.to_string(),
            node_id: super::domain::rand_token(8),
            name: name.to_string(),
            url: normalize_url(url),
            peers: peers
                .iter()
                .map(|p| normalize_url(p))
                .filter(|p| !p.is_empty())
                .collect(),
            seq: AtomicU64::new(1),
            links: Mutex::new(HashMap::new()),
            bridges: Mutex::new(HashMap::new()),
            served: Mutex::new(HashMap::new()),
            tokens: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            dialing: Mutex::new(Default::default()),
        }
    }

    pub fn check_key(&self, k: &str) -> bool {
        !self.key.is_empty() && util::ct_eq(k.as_bytes(), self.key.as_bytes())
    }

    fn next(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed)
    }

    fn send(&self, link: u64, f: Frame) {
        if let Some(l) = self.links.lock().unwrap().get(&link) {
            let _ = l.tx.send(f);
        }
    }

    fn hello(&self) -> Frame {
        text(
            serde_json::json!({"t": "hello", "node": self.node_id, "name": self.name, "url": self.url}),
        )
    }

    /// 已连上的节点（管理后台“服务器信息”用）：(名称, 地址, 在线设备数)
    pub fn peer_list(&self) -> Vec<(String, String, usize)> {
        let ls = self.links.lock().unwrap();
        let mut seen = std::collections::HashSet::new();
        let mut out = vec![];
        for l in ls.values().filter(|l| !l.node.is_empty()) {
            if seen.insert(l.node.clone()) {
                out.push((l.name.clone(), l.url.clone(), l.devices.len()));
            }
        }
        out.sort();
        out
    }

    /// 发给 Agent 的服务器节点地址：本节点 + 已连上的节点（各自 -node-url，没设置的不发）。
    fn agent_nodes(&self) -> Vec<String> {
        let mut v = vec![];
        if !self.url.is_empty() {
            v.push(self.url.clone());
        }
        for l in self.links.lock().unwrap().values() {
            if !l.url.is_empty() && !v.contains(&l.url) {
                v.push(l.url.clone());
            }
        }
        v.sort();
        v
    }

    /// 在其他节点在线的设备：返回 (连接, 设备资料)。
    pub fn find(&self, id: &str) -> Option<(u64, DeviceView)> {
        let ls = self.links.lock().unwrap();
        ls.iter().find_map(|(k, l)| {
            l.devices.iter().find(|d| d.id == id).map(|d| {
                let mut d = d.clone();
                d.node = l.name.clone();
                (*k, d)
            })
        })
    }

    /// 所有其他节点上的在线设备（同一设备只出现一次）。
    pub fn remote_devices(&self) -> Vec<DeviceView> {
        let ls = self.links.lock().unwrap();
        let mut out: Vec<DeviceView> = vec![];
        for l in ls.values() {
            for d in &l.devices {
                if !out.iter().any(|o| o.id == d.id) {
                    let mut d = d.clone();
                    d.node = l.name.clone();
                    out.push(d);
                }
            }
        }
        out
    }

    /// 向其他节点核验 Agent 注册令牌（本节点不认识的域设备注册令牌）；通过的结果缓存在内存。
    pub async fn check_token(&self, token: &str) -> Option<String> {
        if token.is_empty() || token.len() > 256 {
            return None;
        }
        if let Some(d) = self.tokens.lock().unwrap().get(token) {
            return Some(d.clone());
        }
        let links: Vec<u64> = self.links.lock().unwrap().keys().copied().collect();
        if links.is_empty() {
            return None;
        }
        let (tx, mut rx) = mpsc::unbounded_channel();
        for link in links {
            let q = self.next();
            let (otx, orx) = oneshot::channel();
            self.pending.lock().unwrap().insert(q, otx);
            self.send(
                link,
                text(serde_json::json!({"t": "tok", "q": q, "token": token})),
            );
            let tx = tx.clone();
            tokio::spawn(async move {
                let r = tokio::time::timeout(Duration::from_secs(3), orx).await;
                let _ = tx.send(r.ok().and_then(|r| r.ok()).flatten());
            });
        }
        drop(tx);
        while let Some(r) = rx.recv().await {
            if let Some(d) = r {
                self.tokens
                    .lock()
                    .unwrap()
                    .insert(token.to_string(), d.clone());
                return Some(d);
            }
        }
        None
    }

    /// 浏览器连在本节点、设备在对端节点：经节点间连接转发信令与 JPEG 帧。
    pub async fn bridge_viewer(
        self: &Arc<Self>,
        sock: axum::extract::ws::WebSocket,
        link: u64,
        dev: String,
        user: String,
        ip: String,
    ) {
        use axum::extract::ws::Message;
        let bid = self.next();
        let kick = Arc::new(Notify::new());
        let (frames_tx, mut frames) = watch::channel(None);
        let (ctrl_tx, mut ctrl) = mpsc::channel::<Message>(32);
        self.bridges.lock().unwrap().insert(
            bid,
            Bridge {
                link,
                ctrl: ctrl_tx,
                frames: frames_tx,
                kick: kick.clone(),
            },
        );
        self.send(
            link,
            text(serde_json::json!({"t": "open", "bid": bid, "dev": dev, "user": user, "ip": ip})),
        );
        let (mut sink, mut stream) = sock.split();
        let writer = tokio::spawn(async move {
            loop {
                let m = tokio::select! {
                    r = frames.changed() => {
                        if r.is_err() { break }
                        match frames.borrow_and_update().clone() { Some(b) => Message::Binary(b), None => continue }
                    }
                    m = ctrl.recv() => match m { Some(m) => m, None => break },
                };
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
            let Some(Ok(msg)) = msg else { break };
            match msg {
                Message::Text(t) => self.send(
                    link,
                    text(serde_json::json!({"t": "msg", "bid": bid, "m": t.as_str()})),
                ),
                Message::Close(_) => break,
                _ => {}
            }
        }
        if self.bridges.lock().unwrap().remove(&bid).is_some() {
            self.send(link, text(serde_json::json!({"t": "close", "bid": bid})));
        }
        // 让已排队的提示（如 kicked、device offline）先送达
        tokio::time::sleep(Duration::from_millis(200)).await;
        writer.abort();
    }

    /// 对端节点转来的查看者：挂到本节点设备上，把 Agent 发给它的消息转回对端节点。
    fn serve(
        self: &Arc<Self>,
        app: &Arc<App>,
        link: u64,
        bid: u64,
        dev: String,
        user: String,
        ip: String,
    ) {
        let Some(ViewerLink {
            vid,
            kick,
            mut frames,
            mut ctrl,
        }) = app.hub.attach_viewer(&dev, user, ip)
        else {
            let m = serde_json::json!({"type": "error", "msg": "device offline"}).to_string();
            self.send(
                link,
                text(serde_json::json!({"t": "msg", "bid": bid, "m": m})),
            );
            self.send(link, text(serde_json::json!({"t": "close", "bid": bid})));
            return;
        };
        self.served.lock().unwrap().insert(
            (link, bid),
            Served {
                dev: dev.clone(),
                vid,
                kick: kick.clone(),
            },
        );
        let c = self.clone();
        let app = app.clone();
        tokio::spawn(async move {
            use axum::extract::ws::Message;
            loop {
                tokio::select! {
                    r = frames.changed() => {
                        if r.is_err() { break }
                        let Some(b) = frames.borrow_and_update().clone() else { continue };
                        let mut buf = Vec::with_capacity(8 + b.len());
                        buf.extend_from_slice(&bid.to_be_bytes());
                        buf.extend_from_slice(&b);
                        c.send(link, Frame::Bin(buf));
                    }
                    m = ctrl.recv() => match m {
                        Some(Message::Text(t)) => c.send(link, text(serde_json::json!({"t": "msg", "bid": bid, "m": t.as_str()}))),
                        Some(_) => {}
                        None => break,
                    },
                    _ = kick.notified() => break,
                }
            }
            app.hub.detach_viewer(&dev, vid);
            if c.served.lock().unwrap().remove(&(link, bid)).is_some() {
                c.send(link, text(serde_json::json!({"t": "close", "bid": bid})));
            }
        });
    }

    fn on_frame(self: &Arc<Self>, app: &Arc<App>, link: u64, f: Frame) {
        let t = match f {
            Frame::Bin(b) if b.len() >= 8 => {
                let bid = u64::from_be_bytes(b[..8].try_into().unwrap());
                if let Some(br) = self
                    .bridges
                    .lock()
                    .unwrap()
                    .get(&bid)
                    .filter(|br| br.link == link)
                {
                    br.frames
                        .send_replace(Some(axum::body::Bytes::copy_from_slice(&b[8..])));
                }
                return;
            }
            Frame::Bin(_) => return,
            Frame::Text(t) => t,
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&t) else {
            return;
        };
        let s = |k: &str| v[k].as_str().unwrap_or("").to_string();
        let bid = v["bid"].as_u64().unwrap_or(0);
        match v["t"].as_str().unwrap_or("") {
            "hello" => {
                let node = s("node");
                if node == self.node_id {
                    // 种子列表里写了自己：断开，不再拨
                    if let Some(l) = self.links.lock().unwrap().get_mut(&link) {
                        l.node = node;
                        l.kick.notify_one();
                    }
                    return;
                }
                if let Some(l) = self.links.lock().unwrap().get_mut(&link) {
                    l.node = node.chars().take(64).collect();
                    l.name = s("name").chars().take(64).collect();
                    l.url = normalize_url(&s("url").chars().take(256).collect::<String>());
                }
                println!("节点已连接：{}（{}）", s("name"), s("url"));
                app.hub.set_nodes(self.agent_nodes());
                // 对端刚连上：发一份本节点在线设备，并告诉它本节点知道的其他节点（对端会去连没连上的）
                self.send(
                    link,
                    text(
                        serde_json::json!({"t": "presence", "devices": app.hub.online_snapshot()}),
                    ),
                );
                self.send(
                    link,
                    text(serde_json::json!({"t": "peers", "urls": self.agent_nodes()})),
                );
            }
            "peers" => {
                let urls: Vec<String> =
                    serde_json::from_value(v["urls"].clone()).unwrap_or_default();
                for u in urls.iter().take(64).map(|u| normalize_url(u)) {
                    if u.is_empty() || u == self.url || u.len() > 256 {
                        continue;
                    }
                    let linked = self.links.lock().unwrap().values().any(|l| l.url == u);
                    if !linked && self.dialing.lock().unwrap().insert(u.clone()) {
                        println!("从其他节点得知节点 {u}，开始连接");
                        tokio::spawn(self.clone().dial(app.clone(), u));
                    }
                }
            }
            "presence" => {
                let devs: Vec<DeviceView> =
                    serde_json::from_value(v["devices"].clone()).unwrap_or_default();
                if let Some(l) = self.links.lock().unwrap().get_mut(&link) {
                    l.devices = devs
                        .into_iter()
                        .filter(|d| super::hub::is_device_id(&d.id))
                        .take(100_000)
                        .collect();
                }
            }
            "open" => self.serve(app, link, bid, s("dev"), s("user"), s("ip")),
            "msg" => {
                let m = s("m");
                if let Some(br) = self
                    .bridges
                    .lock()
                    .unwrap()
                    .get(&bid)
                    .filter(|b| b.link == link)
                {
                    let _ = br.ctrl.try_send(axum::extract::ws::Message::Text(m.into()));
                    return;
                }
                let sv = self
                    .served
                    .lock()
                    .unwrap()
                    .get(&(link, bid))
                    .map(|x| (x.dev.clone(), x.vid));
                if let Some((dev, vid)) = sv {
                    app.hub.viewer_input(&dev, vid, &m);
                }
            }
            "close" => {
                if let Some(br) = self
                    .bridges
                    .lock()
                    .unwrap()
                    .remove(&bid)
                    .filter(|b| b.link == link)
                {
                    br.kick.notify_one();
                }
                if let Some(sv) = self.served.lock().unwrap().remove(&(link, bid)) {
                    sv.kick.notify_one();
                }
            }
            "tok" => {
                let tok = s("token");
                let global = &app.cfg.agent_token;
                let domain = if !global.is_empty() && util::ct_eq(tok.as_bytes(), global.as_bytes())
                {
                    Some(String::new())
                } else {
                    app.auth.domains.domain_for_enroll_token(&tok)
                };
                self.send(
                    link,
                    text(serde_json::json!({"t": "tokr", "q": v["q"], "domain": domain})),
                );
            }
            "tokr" => {
                let q = v["q"].as_u64().unwrap_or(0);
                if let Some(tx) = self.pending.lock().unwrap().remove(&q) {
                    let _ = tx.send(v["domain"].as_str().map(str::to_string));
                }
            }
            _ => {}
        }
    }

    /// 一条节点间连接：登记、收发、断开清理。frames 来自对端，tx 发往对端。
    async fn run_link(
        self: &Arc<Self>,
        app: &Arc<App>,
        mut rx_in: mpsc::UnboundedReceiver<Frame>,
        tx: mpsc::UnboundedSender<Frame>,
        kick: Arc<Notify>,
    ) -> bool {
        let link = self.next();
        let _ = tx.send(self.hello());
        self.links.lock().unwrap().insert(
            link,
            Link {
                node: String::new(),
                name: String::new(),
                url: String::new(),
                tx,
                devices: vec![],
                kick: kick.clone(),
            },
        );
        loop {
            tokio::select! {
                f = rx_in.recv() => match f {
                    Some(f) => self.on_frame(app, link, f),
                    None => break,
                },
                _ = kick.notified() => break,
            }
        }
        let gone = self.links.lock().unwrap().remove(&link);
        let is_self = gone.as_ref().is_some_and(|l| l.node == self.node_id);
        if let Some(l) = gone.filter(|l| !l.name.is_empty()) {
            println!("节点已断开：{}（{}）", l.name, l.url);
        }
        // 断开经这条连接的查看会话
        for (_, b) in self
            .bridges
            .lock()
            .unwrap()
            .extract_if(|_, b| b.link == link)
        {
            let _ = b.ctrl.try_send(axum::extract::ws::Message::Text(
                serde_json::json!({"type": "error", "msg": "device offline"})
                    .to_string()
                    .into(),
            ));
            b.kick.notify_one();
        }
        for (_, s) in self
            .served
            .lock()
            .unwrap()
            .extract_if(|(l, _), _| *l == link)
        {
            s.kick.notify_one();
        }
        app.hub.set_nodes(self.agent_nodes());
        is_self
    }

    /// 对端拨入（/ws/node）。
    pub async fn accept(self: Arc<Self>, app: Arc<App>, sock: axum::extract::ws::WebSocket) {
        use axum::extract::ws::Message;
        let (mut sink, mut stream) = sock.split();
        let (in_tx, in_rx) = mpsc::unbounded_channel();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Frame>();
        let kick = Arc::new(Notify::new());
        let k2 = kick.clone();
        let reader = tokio::spawn(async move {
            while let Some(Ok(m)) = stream.next().await {
                let f = match m {
                    Message::Text(t) => Frame::Text(t.to_string()),
                    Message::Binary(b) => Frame::Bin(b.to_vec()),
                    Message::Close(_) => break,
                    _ => continue,
                };
                if in_tx.send(f).is_err() {
                    break;
                }
            }
            k2.notify_one();
        });
        let writer = tokio::spawn(async move {
            let mut ping = tokio::time::interval(Duration::from_secs(20));
            loop {
                let m = tokio::select! {
                    f = out_rx.recv() => match f {
                        Some(Frame::Text(t)) => Message::Text(t.into()),
                        Some(Frame::Bin(b)) => Message::Binary(b.into()),
                        None => break,
                    },
                    _ = ping.tick() => Message::Ping(Default::default()),
                };
                if sink.send(m).await.is_err() {
                    break;
                }
            }
            let _ = sink.close().await;
        });
        self.run_link(&app, in_rx, out_tx, kick).await;
        reader.abort();
        writer.abort();
    }

    /// 主动拨种子节点，断线后重连（拨到自己则停止）。
    async fn dial(self: Arc<Self>, app: Arc<App>, peer: String) {
        use tokio_tungstenite::tungstenite::Message;
        let mut backoff = 1u64;
        loop {
            let url = format!("{peer}/ws/node?key={}", enc(&self.key));
            match tokio_tungstenite::connect_async(url).await {
                Ok((ws, _)) => {
                    backoff = 1;
                    let (mut sink, mut stream) = ws.split();
                    let (in_tx, in_rx) = mpsc::unbounded_channel();
                    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Frame>();
                    let kick = Arc::new(Notify::new());
                    let k2 = kick.clone();
                    let reader = tokio::spawn(async move {
                        while let Some(Ok(m)) = stream.next().await {
                            let f = match m {
                                Message::Text(t) => Frame::Text(t),
                                Message::Binary(b) => Frame::Bin(b),
                                Message::Close(_) => break,
                                _ => continue,
                            };
                            if in_tx.send(f).is_err() {
                                break;
                            }
                        }
                        k2.notify_one();
                    });
                    let writer = tokio::spawn(async move {
                        let mut ping = tokio::time::interval(Duration::from_secs(20));
                        loop {
                            let m = tokio::select! {
                                f = out_rx.recv() => match f {
                                    Some(Frame::Text(t)) => Message::Text(t),
                                    Some(Frame::Bin(b)) => Message::Binary(b),
                                    None => break,
                                },
                                _ = ping.tick() => Message::Ping(vec![]),
                            };
                            if sink.send(m).await.is_err() {
                                break;
                            }
                        }
                        let _ = sink.close().await;
                    });
                    let is_self = self.run_link(&app, in_rx, out_tx, kick).await;
                    reader.abort();
                    writer.abort();
                    if is_self {
                        println!("种子节点 {peer} 是本节点自己，忽略");
                        return;
                    }
                }
                Err(e) => eprintln!("连接节点 {peer} 失败：{e}"),
            }
            tokio::time::sleep(Duration::from_secs(backoff)).await;
            backoff = (backoff * 2).min(30);
        }
    }

    /// 启动：拨所有种子节点；本节点在线设备变化时（合并 300ms 内的变化）推送给所有节点。
    pub fn start(self: &Arc<Self>, app: &Arc<App>) {
        app.hub.set_nodes(self.agent_nodes());
        for p in &self.peers {
            if self.dialing.lock().unwrap().insert(p.clone()) {
                tokio::spawn(self.clone().dial(app.clone(), p.clone()));
            }
        }
        let c = self.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let mut w = app.hub.watch_presence();
            while w.changed().await.is_ok() {
                tokio::time::sleep(Duration::from_millis(300)).await;
                w.borrow_and_update();
                let f = serde_json::json!({"t": "presence", "devices": app.hub.online_snapshot()})
                    .to_string();
                for l in c.links.lock().unwrap().values() {
                    let _ = l.tx.send(Frame::Text(f.clone()));
                }
            }
        });
    }
}
