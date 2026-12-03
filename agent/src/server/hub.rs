//! 设备中心：Agent 在线表与查看端之间的 WebSocket 转发。
//! 服务端不解析业务内容：Agent 的文本消息广播给查看者，二进制帧（JPEG）只保留最新一帧；
//! 查看者的文本消息原样转给 Agent。最后一个查看者离开时向 Agent 发 `stop`。
//! 例外（只读旁路，不改变转发）：查看端每 2 秒发的 `view_stats` 会顺带记下最新一份，
//! 供 /api/sessions 列出活动会话；查看者进出时通知 Agent（viewer_join/viewer_leave），
//! 并告诉查看端双方的 IP（session_info），用于远程状态面板。
//!
//! 设备 ID：服务端在设备首次接入时分配 9 位数字 ID（全局唯一，跨域不重复），连同设备资料持久化到
//! 与域数据同目录的 devices.json，重启、改主机名都不变。设备靠 Agent 本机生成的随机设备密钥（uid）
//! 认领自己的数字 ID，服务端只存其 SHA-256；旧版 Agent 没有 uid，按 (域, Agent 自报的机器 ID) 认领。
//! 机器名只作显示名。查看端按数字 ID 连接；为兼容旧链接，也接受“域 + 机器 ID”。

use super::auth::Identity;
use super::certs::{Bundle, Certs};
use super::util;
use axum::extract::ws::{Message, WebSocket};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, watch, Notify};

const CTRL_QUEUE: usize = 32;

#[derive(Default)]
pub struct AgentInfo {
    pub id: String,   // 服务端分配的 9 位数字 ID（接入前为空）
    pub host: String, // Agent 自报的机器 ID（旧版协议的 id 参数，默认主机名）
    pub uid: String,  // Agent 本机生成的设备密钥，只用于认领数字 ID，不保存明文、不对外输出
    pub hint: String, // Agent 记住的上次分配的数字 ID：服务端数据丢失时尽量沿用
    pub name: String,
    pub os: String,
    pub arch: String,
    pub version: String,
    pub os_version: String,
    pub desktop: bool,
    pub shell: bool,
    pub addr: String, // 接入时的来源 IP（服务端看到的地址）
    pub pk: String,   // 新版 Agent 的设备公钥（Ed25519，base64url）：带了才签发设备证书；旧版为空
}

impl AgentInfo {
    pub fn from_query(q: &HashMap<String, String>) -> Option<Self> {
        let g = |k: &str| q.get(k).cloned().unwrap_or_default();
        let host = g("id");
        if host.is_empty() {
            return None;
        }
        Some(AgentInfo {
            id: String::new(),
            host: host.chars().take(128).collect(),
            uid: g("uid").chars().take(128).collect(),
            hint: g("num"),
            name: g("name"),
            os: g("os"),
            arch: g("arch"),
            version: g("ver"),
            os_version: g("osver").chars().take(80).collect(),
            // 旧版 Agent 不带能力参数：默认视为有桌面
            desktop: g("desktop") != "0",
            shell: g("shell") == "1",
            addr: String::new(),
            pk: Some(g("pk")).filter(|p| crate::cert::valid_public(p)).unwrap_or_default(),
        })
    }
}

/// 设备列表接口的 JSON 形状（字段名与 Go 版一致）。也是节点之间同步在线表的格式。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(default)]
pub struct DeviceView {
    pub id: String,   // 9 位数字设备 ID
    pub host: String, // Agent 自报的机器 ID（旧版设备 ID，通常为主机名）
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
    /// 设备在线所在的其他服务器节点名（多服务器）；本节点的设备为空，不输出
    #[serde(skip_serializing_if = "String::is_empty")]
    pub node: String,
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
    key: String, // SHA-256(uid) 十六进制；旧版 Agent 为空
    domain: String,
    online: bool,
    last_seen: SystemTime,
    online_since: SystemTime,
    conn: Option<AgentConn>,
    viewers: HashMap<u64, ViewerHandle>,
}

/// devices.json 中的一条设备记录。
#[derive(Serialize, Deserialize, Default)]
struct DeviceRecord {
    id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    key: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    domain: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    os: String,
    #[serde(default)]
    arch: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    os_version: String,
    #[serde(default)]
    desktop: bool,
    #[serde(default)]
    shell: bool,
    #[serde(default)]
    addr: String,
    #[serde(default)]
    last_seen: u64, // Unix 秒
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pk: String, // 设备公钥（新版 Agent）：设备被移除或换了密钥时用来吊销
}

#[derive(Serialize, Deserialize, Default)]
struct DevicesFile {
    version: u32,
    devices: Vec<DeviceRecord>,
}

pub struct Hub {
    /// 数字设备 ID → 设备
    devices: Mutex<HashMap<String, Device>>,
    seq: AtomicU64,
    turn_port: u16,
    path: Option<PathBuf>,
    /// 在线设备集合变化时加一（多服务器：通知节点间同步在线表）
    presence: watch::Sender<u64>,
    /// 下发给 Agent 的服务器节点地址（多服务器；为空则 hello 不带 nodes，与旧版一致）
    nodes: Mutex<Vec<String>>,
    /// 设备证书的签名密钥与吊销列表（keys.json）
    pub certs: Certs,
    /// 签发设备证书的方式（多服务器时域可能在别的节点上）；未设置时用本节点密钥签发
    cert_hook: std::sync::OnceLock<CertHook>,
}

/// 签发设备证书：(域, 数字设备 ID, 设备公钥) → 证书包。
pub type CertHook = Arc<
    dyn Fn(String, String, String) -> futures_util::future::BoxFuture<'static, Option<Bundle>>
        + Send
        + Sync,
>;

/// 在线设备每隔多久换一次新证书（证书有效期 30 天）。
const CERT_RENEW: Duration = Duration::from_secs(86400);

/// 挂到设备上的一个查看者（本机浏览器或经其他节点转来的查看者）。
pub struct ViewerLink {
    pub vid: u64,
    pub kick: Arc<Notify>,
    pub frames: watch::Receiver<Option<axum::body::Bytes>>,
    pub ctrl: mpsc::Receiver<Message>,
}

/// 是否为合法的 9 位数字设备 ID（首位非 0）。
pub fn is_device_id(s: &str) -> bool {
    s.len() == 9 && s.bytes().all(|b| b.is_ascii_digit()) && !s.starts_with('0')
}

/// 用户输入的设备 ID：去掉空格与短横（界面上显示为 123 456 789）。
pub fn normalize_id(s: &str) -> String {
    let t: String = s.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    if t.len() <= 11 && is_device_id(&t) {
        t
    } else {
        s.to_string()
    }
}

fn uid_key(uid: &str) -> String {
    if uid.is_empty() {
        return String::new();
    }
    Sha256::digest(uid.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn unix_secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn json(v: serde_json::Value) -> Message {
    Message::Text(v.to_string().into())
}

impl Hub {
    /// path 为设备登记文件（devices.json）；None 表示只在内存中（测试用）。
    /// 已登记的设备在启动时以离线状态载入，重启后仍出现在列表中、数字 ID 不变。
    pub fn open(turn_port: u16, path: Option<PathBuf>) -> Result<Self, String> {
        let mut devices = HashMap::new();
        if let Some(p) = &path {
            match std::fs::read(p) {
                Ok(b) => {
                    let f: DevicesFile = serde_json::from_slice(&b).map_err(|e| e.to_string())?;
                    for r in f.devices.into_iter().filter(|r| is_device_id(&r.id)) {
                        let seen = UNIX_EPOCH + Duration::from_secs(r.last_seen);
                        devices.insert(
                            r.id.clone(),
                            Device {
                                info: AgentInfo {
                                    id: r.id,
                                    host: r.host,
                                    uid: String::new(),
                                    hint: String::new(),
                                    name: r.name,
                                    os: r.os,
                                    arch: r.arch,
                                    version: r.version,
                                    os_version: r.os_version,
                                    desktop: r.desktop,
                                    shell: r.shell,
                                    addr: r.addr,
                                    pk: r.pk,
                                },
                                key: r.key,
                                domain: r.domain,
                                online: false,
                                last_seen: seen,
                                online_since: seen,
                                conn: None,
                                viewers: HashMap::new(),
                            },
                        );
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        let certs = Certs::open(path.as_ref().map(|p| p.with_file_name("keys.json")))?;
        Ok(Hub {
            certs,
            cert_hook: std::sync::OnceLock::new(),
            devices: Mutex::new(devices),
            seq: AtomicU64::new(1),
            turn_port,
            path,
            presence: watch::channel(0).0,
            nodes: Mutex::new(Vec::new()),
        })
    }

    #[cfg(test)]
    pub fn new(turn_port: u16) -> Self {
        Self::open(turn_port, None).unwrap()
    }

    /// 保存设备登记表（调用方持有 devices 锁；文件很小、只在上下线/移除时写）。
    fn save(&self, ds: &HashMap<String, Device>) {
        let Some(path) = &self.path else { return };
        let mut list: Vec<DeviceRecord> = ds
            .values()
            .map(|d| DeviceRecord {
                id: d.info.id.clone(),
                key: d.key.clone(),
                host: d.info.host.clone(),
                domain: d.domain.clone(),
                name: d.info.name.clone(),
                os: d.info.os.clone(),
                arch: d.info.arch.clone(),
                version: d.info.version.clone(),
                os_version: d.info.os_version.clone(),
                desktop: d.info.desktop,
                shell: d.info.shell,
                addr: d.info.addr.clone(),
                last_seen: unix_secs(d.last_seen),
                pk: d.info.pk.clone(),
            })
            .collect();
        list.sort_by(|a, b| a.id.cmp(&b.id));
        let res = serde_json::to_vec_pretty(&DevicesFile { version: 1, devices: list })
            .map_err(std::io::Error::other)
            .and_then(|b| util::write_private(path, &b));
        if let Err(e) = res {
            eprintln!("保存设备数据 {} 失败：{e}", path.display());
        }
    }

    /// 为接入的 Agent 找到（或分配）数字 ID：
    /// 1. 新版 Agent 按设备密钥认领；
    /// 2. 同域内同机器 ID、尚未绑定密钥的记录（旧版 Agent 或升级前登记的设备）→ 沿用并绑定密钥；
    /// 3. 否则新分配：优先沿用 Agent 记住的 ID（服务端数据丢失时不变号），被占用则随机。
    fn assign(ds: &HashMap<String, Device>, domain: &str, info: &AgentInfo, key: &str) -> String {
        if !key.is_empty() {
            if let Some((id, _)) = ds.iter().find(|(_, d)| d.key == key) {
                return id.clone();
            }
        }
        if let Some((id, _)) = ds
            .iter()
            .find(|(_, d)| d.key.is_empty() && d.domain == domain && d.info.host == info.host)
        {
            return id.clone();
        }
        if is_device_id(&info.hint) && !ds.contains_key(&info.hint) {
            return info.hint.clone();
        }
        loop {
            let mut b = [0u8; 4];
            getrandom::getrandom(&mut b).expect("系统随机数不可用");
            let id = (100_000_000 + u32::from_le_bytes(b) % 900_000_000).to_string();
            if !ds.contains_key(&id) {
                return id;
            }
        }
    }

    /// 查看端/管理操作给出的设备 → 数字 ID：先按数字 ID（须有权限看到该设备所在域），
    /// 再兼容旧写法：在 domain 域内按 Agent 自报的机器 ID 查找。找不到或无权限都返回 None。
    pub fn resolve(&self, who: &Identity, domain: &str, id: &str) -> Option<String> {
        let ds = self.devices.lock().unwrap();
        let n = normalize_id(id);
        if let Some(d) = ds.get(&n) {
            return who.can_see(&d.domain).then_some(n);
        }
        if !who.can_see(domain) {
            return None;
        }
        ds.iter()
            .find(|(_, d)| d.domain == domain && d.info.host == id)
            .map(|(k, _)| k.clone())
    }

    /// 设备所在域（管理接口做权限判断用）。
    pub fn domain_of(&self, id: &str) -> Option<String> {
        self.devices.lock().unwrap().get(id).map(|d| d.domain.clone())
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
                host: d.info.host.clone(),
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
                node: String::new(),
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// 本节点的在线设备（不分域，供节点间同步在线表）。
    pub fn online_snapshot(&self) -> Vec<DeviceView> {
        let all = Identity { domain: String::new(), user: String::new(), role: "system".into() };
        self.list(&all).into_iter().filter(|d| d.online).collect()
    }

    /// 设备是否在本节点在线。
    pub fn is_online(&self, id: &str) -> bool {
        self.devices.lock().unwrap().get(id).is_some_and(|d| d.conn.is_some())
    }

    /// 订阅在线设备集合的变化。
    pub fn watch_presence(&self) -> watch::Receiver<u64> {
        self.presence.subscribe()
    }

    fn bump_presence(&self) {
        self.presence.send_modify(|n| *n += 1);
    }

    /// 设置签发设备证书的方式（只能设置一次）。
    pub fn set_cert_hook(&self, h: CertHook) {
        let _ = self.cert_hook.set(h);
    }

    /// 设置 hello 里下发给 Agent 的服务器节点地址。
    pub fn set_nodes(&self, nodes: Vec<String>) {
        *self.nodes.lock().unwrap() = nodes;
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

    /// 从列表中移除一台离线设备（设备再次上线会重新出现，并尽量沿用原数字 ID）。
    pub fn remove(&self, id: &str) -> Result<(), &'static str> {
        let mut ds = self.devices.lock().unwrap();
        match ds.get(id) {
            None => Err("设备不存在"),
            Some(d) if d.online => Err("设备在线，不能移除；请先在设备上卸载客户端"),
            Some(d) => {
                // 移除的设备吊销其证书：同域其他设备不再认可它（直到它重新接入、拿到新证书）
                self.certs.revoke(&d.domain, &d.info.pk);
                ds.remove(id);
                self.save(&ds);
                Ok(())
            }
        }
    }

    /// 域被删除：断开该域所有设备与查看者并移出列表。
    pub fn drop_domain(&self, domain: &str) {
        let mut ds = self.devices.lock().unwrap();
        ds.retain(|_, d| {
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
        self.save(&ds);
        drop(ds);
        self.certs.drop_domain(domain);
        self.bump_presence();
    }

    pub async fn handle_agent(self: &Hub, sock: WebSocket, domain: String, mut info: AgentInfo) {
        let gen = self.next_id();
        let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
        let kick = Arc::new(Notify::new());
        let key = uid_key(&info.uid);
        info.uid.clear();
        let pk = info.pk.clone();

        let id = {
            let mut ds = self.devices.lock().unwrap();
            let id = Self::assign(&ds, &domain, &info, &key);
            info.id = id.clone();
            let d = ds.entry(id.clone()).or_insert_with(|| Device {
                domain: domain.clone(),
                key: String::new(),
                info: AgentInfo::default(),
                online: false,
                last_seen: SystemTime::now(),
                online_since: SystemTime::now(),
                conn: None,
                viewers: HashMap::new(),
            });
            if let Some(old) = d.conn.take() {
                old.kick.notify_one(); // 同一设备重连，踢掉旧连接
            }
            if d.domain != domain {
                // 设备换了域（用另一个域的注册令牌重新安装）：断开原域的查看者
                for v in d.viewers.values() {
                    v.kick.notify_one();
                }
                d.viewers.clear();
                d.domain = domain.clone();
            }
            if !key.is_empty() {
                d.key = key;
            }
            // 设备换了密钥（重装、身份文件丢失）：吊销旧公钥；旧版 Agent 不带公钥时保留原记录以便日后吊销
            if info.pk.is_empty() {
                info.pk = std::mem::take(&mut d.info.pk);
            } else if !d.info.pk.is_empty() && d.info.pk != info.pk {
                self.certs.revoke(&d.domain, &d.info.pk);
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
            println!("agent online: {domain}/{id} ({}, {}, {})", d.info.name, d.info.host, d.info.os);
            // Agent 重连后通知查看者重新协商（WebRTC 或 JPEG）
            for (vid, v) in &d.viewers {
                let _ = v
                    .ctrl
                    .try_send(json(serde_json::json!({"type": "agent_reconnected"})));
                let _ = v.ctrl.try_send(json(serde_json::json!({"type": "session_info", "agent_ip": d.info.addr, "viewer_ip": v.ip})));
                let _ = tx.send(v.join_msg(*vid)); // 新连接上的 Agent 重新登记当前控制端
            }
            self.save(&ds);
            id
        };
        self.bump_presence();
        let label = format!("{domain}/{id}");
        // 告诉 Agent 用哪个端口做 STUN（获取自己的公网映射地址），以及分配给它的数字设备 ID；
        // 多服务器时再附上可用的服务器节点（旧版 Agent 忽略未知字段）
        let mut hello = serde_json::json!({"type": "hello", "stun_port": self.turn_port, "device_id": id});
        let nodes = self.nodes.lock().unwrap().clone();
        if !nodes.is_empty() {
            hello["nodes"] = serde_json::json!(nodes);
        }
        let _ = tx.send(json(hello));
        // 新版 Agent（带了设备公钥）：签发设备证书，在线期间每天换新；旧版 Agent 收不到这条消息
        if !pk.is_empty() {
            let (hook, certs_tx, domain, id) = (self.cert_hook.get().cloned(), tx.clone(), domain.clone(), id.clone());
            let local = hook.is_none().then(|| self.certs.issue(&domain, &id, &pk, None));
            tokio::spawn(async move {
                let mut local = local;
                loop {
                    let b = match (&hook, local.take()) {
                        (_, Some(b)) => b,
                        (Some(h), None) => h(domain.clone(), id.clone(), pk.clone()).await,
                        (None, None) => break, // 没有签发方式（只在测试里）：只发一次
                    };
                    if let Some(b) = b {
                        if certs_tx.send(json(b.to_msg())).is_err() {
                            break;
                        }
                    }
                    tokio::time::sleep(CERT_RENEW).await;
                    if certs_tx.is_closed() {
                        break;
                    }
                }
            });
        }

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
                // Agent 要求断开所有控制端（被控端本机断开、拒绝确认或禁止远程）：
                // 先通知查看端原因（kicked），稍后再强制断开，保证提示能送达
                Message::Text(t) if t.len() < 1024 && is_kick(&t) => {
                    let msg = serde_json::from_str::<serde_json::Value>(&t)
                        .ok()
                        .and_then(|v| v["msg"].as_str().map(|m| m.chars().take(200).collect::<String>()))
                        .unwrap_or_else(|| "被控端已断开远程控制".into());
                    let kicks: Vec<_> = d.viewers.values().map(|v| {
                        let _ = v.ctrl.try_send(json(serde_json::json!({"type": "kicked", "msg": msg})));
                        v.kick.clone()
                    }).collect();
                    println!("agent {label} kicked {} viewer(s): {msg}", kicks.len());
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(1500)).await;
                        for k in kicks {
                            k.notify_one();
                        }
                    });
                }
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
                    self.save(&ds);
                }
            }
        }
        self.bump_presence();
        drop(tx);
        writer.abort();
        println!("agent offline: {label}");
    }

    /// 把一个查看者挂到在线设备上：告诉查看端双方 IP、告诉 Agent 有控制端接入。设备不在线返回 None。
    pub fn attach_viewer(&self, id: &str, user: String, ip: String) -> Option<ViewerLink> {
        let vid = self.next_id();
        let kick = Arc::new(Notify::new());
        let (frames_tx, frames_rx) = watch::channel(None);
        let (ctrl_tx, ctrl_rx) = mpsc::channel::<Message>(CTRL_QUEUE);
        let mut ds = self.devices.lock().unwrap();
        let d = ds.get_mut(id).filter(|d| d.conn.is_some())?;
        let h = ViewerHandle {
            kick: kick.clone(),
            frames: frames_tx,
            ctrl: ctrl_tx,
            user,
            ip,
            since: SystemTime::now(),
            stats: None,
        };
        let _ = h.ctrl.try_send(json(serde_json::json!({"type": "session_info", "agent_ip": d.info.addr, "viewer_ip": h.ip})));
        if let Some(c) = &d.conn {
            let _ = c.tx.send(h.join_msg(vid));
        }
        d.viewers.insert(vid, h);
        Some(ViewerLink { vid, kick, frames: frames_rx, ctrl: ctrl_rx })
    }

    /// 查看者发来的文本消息：原样转给 Agent（view_stats 顺带记下，供 /api/sessions）。
    pub fn viewer_input(&self, id: &str, vid: u64, t: &str) {
        let mut ds = self.devices.lock().unwrap();
        // 只读旁路：记下查看端回报的连接统计（不影响转发）
        if t.len() < 4096 && t.starts_with("{\"type\":\"view_stats\"") {
            if let Some(v) = ds.get_mut(id).and_then(|d| d.viewers.get_mut(&vid)) {
                if let Ok(j) = serde_json::from_str::<serde_json::Value>(t) {
                    v.stats = Some((sanitize_stats(&j), SystemTime::now()));
                }
            }
        }
        if let Some(c) = ds.get(id).and_then(|d| d.conn.as_ref()) {
            let _ = c.tx.send(Message::Text(t.into())); // 键鼠输入，原样转发给 Agent
        }
    }

    /// 查看者离开：通知 Agent；最后一个查看者离开时让 Agent 停止推流。
    pub fn detach_viewer(&self, id: &str, vid: u64) {
        let mut ds = self.devices.lock().unwrap();
        if let Some(d) = ds.get_mut(id) {
            if d.viewers.remove(&vid).is_none() {
                return;
            }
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

    /// id 为数字设备 ID（已由 resolve 做过权限检查）；空串表示设备不存在或无权限，回 device offline。
    pub async fn handle_viewer(self: &Hub, sock: WebSocket, id: String, user: String, ip: String) {
        let (mut sink, mut stream) = sock.split();
        let Some(link) = self.attach_viewer(&id, user, ip) else {
            let _ = sink
                .send(json(
                    serde_json::json!({"type": "error", "msg": "device offline"}),
                ))
                .await;
            let _ = sink.close().await;
            return;
        };
        let ViewerLink { vid, kick, mut frames, mut ctrl } = link;
        // 由浏览器决定传输方式：先发 webrtc_offer，失败再发 start（JPEG 兜底）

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
        });

        loop {
            let msg = tokio::select! {
                m = stream.next() => m,
                _ = kick.notified() => None,
            };
            let Some(Ok(msg)) = msg else { break };
            match msg {
                Message::Text(t) => self.viewer_input(&id, vid, &t),
                Message::Close(_) => break,
                _ => {}
            }
        }

        writer.abort();
        self.detach_viewer(&id, vid);
    }
}

/// Agent 发来的“断开所有控制端”请求（字段顺序不定，解析后判断 type）
fn is_kick(t: &str) -> bool {
    t.contains("\"kick_viewers\"")
        && serde_json::from_str::<serde_json::Value>(t).is_ok_and(|v| v["type"] == "kick_viewers")
}
