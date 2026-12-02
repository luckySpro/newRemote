//! 内置精简 STUN/TURN 服务（RFC 5389 / RFC 5766），仅 UDP，协议自研。
//! 认证采用 TURN REST API 约定的临时凭证：
//!   username = "<过期unix时间>:<标签>"，password = base64(HMAC-SHA1(secret, username))
//! 支持：Binding、Allocate、Refresh、CreatePermission、ChannelBind、Send/Data、ChannelData。

use super::util;
use base64::{engine::general_purpose::STANDARD, Engine};
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use sha1::Sha1;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

const MAGIC: u32 = 0x2112_A442;

const M_BINDING: u16 = 0x001;
const M_ALLOCATE: u16 = 0x003;
const M_REFRESH: u16 = 0x004;
const M_SEND: u16 = 0x006;
const M_DATA: u16 = 0x007;
const M_CREATE_PERM: u16 = 0x008;
const M_CHAN_BIND: u16 = 0x009;

const CLS_REQUEST: u16 = 0x0000;
const CLS_INDICATION: u16 = 0x0010;
const CLS_SUCCESS: u16 = 0x0100;
const CLS_ERROR: u16 = 0x0110;

const A_USERNAME: u16 = 0x0006;
const A_INTEGRITY: u16 = 0x0008;
const A_ERROR_CODE: u16 = 0x0009;
const A_CHANNEL_NUMBER: u16 = 0x000C;
const A_LIFETIME: u16 = 0x000D;
const A_XOR_PEER_ADDR: u16 = 0x0012;
const A_DATA: u16 = 0x0013;
const A_REALM: u16 = 0x0014;
const A_NONCE: u16 = 0x0015;
const A_XOR_RELAY_ADDR: u16 = 0x0016;
const A_REQ_TRANSPORT: u16 = 0x0019;
const A_XOR_MAPPED_ADDR: u16 = 0x0020;
const A_FINGERPRINT: u16 = 0x8028;

const DEFAULT_LIFETIME: u32 = 600;
const MAX_LIFETIME: u32 = 3600;
const PERM_LIFETIME: Duration = Duration::from_secs(300);
const CHAN_LIFETIME: Duration = Duration::from_secs(600);

// ---------- 报文编解码 ----------

struct Attr<'a> {
    t: u16,
    v: &'a [u8],
    off: usize, // 属性头在原始报文中的偏移
}

struct Msg<'a> {
    typ: u16,
    tid: [u8; 12],
    attrs: Vec<Attr<'a>>,
    raw: &'a [u8],
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}
fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

impl<'a> Msg<'a> {
    fn method(&self) -> u16 {
        self.typ & !0x0110
    }
    fn class(&self) -> u16 {
        self.typ & 0x0110
    }
    fn get(&self, t: u16) -> Option<&Attr<'a>> {
        self.attrs.iter().find(|a| a.t == t)
    }

    fn parse(b: &'a [u8]) -> Option<Msg<'a>> {
        if b.len() < 20 || b[0] & 0xC0 != 0 || be32(&b[4..8]) != MAGIC {
            return None;
        }
        let n = be16(&b[2..4]) as usize;
        if 20 + n > b.len() || n % 4 != 0 {
            return None;
        }
        let mut m = Msg {
            typ: be16(&b[0..2]),
            tid: b[8..20].try_into().ok()?,
            attrs: vec![],
            raw: &b[..20 + n],
        };
        let mut off = 20;
        while off + 4 <= 20 + n {
            let t = be16(&b[off..]);
            let l = be16(&b[off + 2..]) as usize;
            if off + 4 + l > 20 + n {
                return None;
            }
            m.attrs.push(Attr {
                t,
                v: &b[off + 4..off + 4 + l],
                off,
            });
            off += 4 + ((l + 3) & !3);
        }
        Some(m)
    }
}

struct Builder(Vec<u8>);

impl Builder {
    fn new(typ: u16, tid: &[u8; 12]) -> Self {
        let mut b = Vec::with_capacity(256);
        b.extend_from_slice(&typ.to_be_bytes());
        b.extend_from_slice(&[0, 0]);
        b.extend_from_slice(&MAGIC.to_be_bytes());
        b.extend_from_slice(tid);
        Builder(b)
    }
    fn set_len(&mut self, n: usize) {
        self.0[2..4].copy_from_slice(&(n as u16).to_be_bytes());
    }
    fn add(mut self, t: u16, v: &[u8]) -> Self {
        self.0.extend_from_slice(&t.to_be_bytes());
        self.0.extend_from_slice(&(v.len() as u16).to_be_bytes());
        self.0.extend_from_slice(v);
        while self.0.len() % 4 != 0 {
            self.0.push(0);
        }
        let n = self.0.len() - 20;
        self.set_len(n);
        self
    }
    fn integrity(mut self, key: &[u8]) -> Self {
        let n = self.0.len() - 20 + 24;
        self.set_len(n);
        let mut mac = Hmac::<Sha1>::new_from_slice(key).unwrap();
        mac.update(&self.0);
        let sum = mac.finalize().into_bytes();
        self.add(A_INTEGRITY, &sum)
    }
    fn fingerprint(mut self) -> Vec<u8> {
        let n = self.0.len() - 20 + 8;
        self.set_len(n);
        let v = (crc32(&self.0) ^ 0x5354_554e).to_be_bytes();
        self.add(A_FINGERPRINT, &v).0
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
        }
    }
    !c
}

fn xor_addr(addr: SocketAddr, tid: &[u8; 12]) -> Vec<u8> {
    let port = addr.port() ^ (MAGIC >> 16) as u16;
    match addr.ip() {
        IpAddr::V4(ip) => {
            let mut v = vec![0, 0x01];
            v.extend_from_slice(&port.to_be_bytes());
            v.extend_from_slice(&(u32::from(ip) ^ MAGIC).to_be_bytes());
            v
        }
        IpAddr::V6(ip) => {
            let mut v = vec![0, 0x02];
            v.extend_from_slice(&port.to_be_bytes());
            let key = xor_key(tid);
            v.extend(ip.octets().iter().zip(key.iter()).map(|(a, b)| a ^ b));
            v
        }
    }
}

fn xor_key(tid: &[u8; 12]) -> [u8; 16] {
    let mut key = [0u8; 16];
    key[..4].copy_from_slice(&MAGIC.to_be_bytes());
    key[4..].copy_from_slice(tid);
    key
}

fn parse_xor_addr(v: &[u8], tid: &[u8; 12]) -> Option<SocketAddr> {
    if v.len() < 8 {
        return None;
    }
    let port = be16(&v[2..]) ^ (MAGIC >> 16) as u16;
    match v[1] {
        0x01 => Some(SocketAddr::new(
            Ipv4Addr::from(be32(&v[4..8]) ^ MAGIC).into(),
            port,
        )),
        0x02 if v.len() >= 20 => {
            let key = xor_key(tid);
            let mut ip = [0u8; 16];
            for i in 0..16 {
                ip[i] = v[4 + i] ^ key[i];
            }
            Some(SocketAddr::new(IpAddr::from(ip), port))
        }
        _ => None,
    }
}

// ---------- 服务端 ----------

struct Allocation {
    relay: Arc<UdpSocket>,
    expires: Instant,
    perms: HashMap<IpAddr, Instant>,
    chan_by_num: HashMap<u16, SocketAddr>,
    num_by_peer: HashMap<SocketAddr, u16>,
    task: JoinHandle<()>,
}

impl Drop for Allocation {
    fn drop(&mut self) {
        self.task.abort(); // 关闭中继端口
    }
}

impl Allocation {
    fn permitted(&self, ip: &IpAddr) -> bool {
        self.perms.get(ip).is_some_and(|t| *t > Instant::now())
    }
}

pub struct TurnServer {
    sock: Arc<UdpSocket>,
    realm: String,
    secret: Vec<u8>,
    nonce: String,
    pub public_ip: IpAddr,
    port_min: u16, // 中继端口范围（0 表示随机端口）
    port_max: u16,
    allocs: Mutex<HashMap<SocketAddr, Allocation>>,
}

/// 通过路由表找出对外的本机 IP（不真正发包）。
fn outbound_ip() -> IpAddr {
    std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| {
            s.connect("8.8.8.8:80")?;
            s.local_addr()
        })
        .map(|a| a.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    let _ = getrandom::getrandom(&mut b);
    b
}

impl TurnServer {
    pub async fn start(
        port: u16,
        public_ip: Option<IpAddr>,
        secret: Vec<u8>,
        ports: (u16, u16),
    ) -> std::io::Result<Arc<Self>> {
        let sock = Arc::new(UdpSocket::bind(("0.0.0.0", port)).await?);
        let nonce: String = random_bytes::<12>()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let t = Arc::new(TurnServer {
            sock,
            realm: "rdesk".into(),
            secret,
            nonce,
            public_ip: public_ip.unwrap_or_else(outbound_ip),
            port_min: ports.0,
            port_max: ports.1,
            allocs: Mutex::default(),
        });
        tokio::spawn(t.clone().serve());
        tokio::spawn(t.clone().janitor());
        Ok(t)
    }

    /// 生成临时凭证（给浏览器用）。
    pub fn credentials(&self, label: &str, ttl: Duration) -> (String, String) {
        let user = format!("{}:{label}", util::unix_now() + ttl.as_secs() as i64);
        let pass = self.password(&user);
        (user, pass)
    }

    fn password(&self, user: &str) -> String {
        let mut mac = Hmac::<Sha1>::new_from_slice(&self.secret).unwrap();
        mac.update(user.as_bytes());
        STANDARD.encode(mac.finalize().into_bytes())
    }

    fn key_for(&self, user: &str) -> Option<Vec<u8>> {
        let exp: i64 = user.split(':').next()?.parse().ok()?;
        if util::unix_now() > exp {
            return None;
        }
        let pass = self.password(user);
        Some(Md5::digest(format!("{user}:{}:{pass}", self.realm)).to_vec())
    }

    async fn send(&self, b: &[u8], to: SocketAddr) {
        let _ = self.sock.send_to(b, to).await;
    }

    async fn send_err(
        &self,
        m: &Msg<'_>,
        to: SocketAddr,
        code: u16,
        reason: &str,
        key: Option<&[u8]>,
    ) {
        let mut v = vec![0, 0, (code / 100) as u8, (code % 100) as u8];
        v.extend_from_slice(reason.as_bytes());
        let mut b = Builder::new(m.method() | CLS_ERROR, &m.tid).add(A_ERROR_CODE, &v);
        if code == 401 || code == 438 {
            b = b
                .add(A_REALM, self.realm.as_bytes())
                .add(A_NONCE, self.nonce.as_bytes());
        }
        if let Some(k) = key {
            b = b.integrity(k);
        }
        self.send(&b.fingerprint(), to).await;
    }

    /// 校验长期凭证，返回 key；失败时已回错误。
    async fn authenticate(&self, m: &Msg<'_>, from: SocketAddr) -> Option<Vec<u8>> {
        let (Some(mi), Some(un)) = (m.get(A_INTEGRITY), m.get(A_USERNAME)) else {
            self.send_err(m, from, 401, "Unauthorized", None).await;
            return None;
        };
        if m.get(A_NONCE).map(|n| n.v) != Some(self.nonce.as_bytes()) {
            self.send_err(m, from, 438, "Stale Nonce", None).await;
            return None;
        }
        let key = match std::str::from_utf8(un.v).ok().and_then(|u| self.key_for(u)) {
            Some(k) => k,
            None => {
                self.send_err(m, from, 401, "Unauthorized", None).await;
                return None;
            }
        };
        let mut buf = m.raw[..mi.off].to_vec();
        buf[2..4].copy_from_slice(&((mi.off - 20 + 24) as u16).to_be_bytes());
        let mut mac = Hmac::<Sha1>::new_from_slice(&key).unwrap();
        mac.update(&buf);
        if mac.verify_slice(mi.v).is_err() {
            self.send_err(m, from, 401, "Unauthorized", None).await;
            return None;
        }
        Some(key)
    }

    async fn serve(self: Arc<Self>) {
        let mut buf = vec![0u8; 65536];
        loop {
            let (n, from) = match self.sock.recv_from(&mut buf).await {
                Ok(r) => r,
                Err(e) => {
                    // Windows 上对端不可达会让 recv 返回 ConnectionReset，忽略继续
                    if e.kind() == std::io::ErrorKind::ConnectionReset {
                        continue;
                    }
                    eprintln!("turn: {e}");
                    return;
                }
            };
            let pkt = &buf[..n];
            if n >= 4 && (0x40..=0x7F).contains(&pkt[0]) {
                self.on_channel_data(pkt, from).await;
                continue;
            }
            if let Some(m) = Msg::parse(pkt) {
                self.on_stun(&m, from).await;
            }
        }
    }

    async fn on_stun(self: &Arc<Self>, m: &Msg<'_>, from: SocketAddr) {
        if m.typ == M_BINDING | CLS_REQUEST {
            let b = Builder::new(M_BINDING | CLS_SUCCESS, &m.tid)
                .add(A_XOR_MAPPED_ADDR, &xor_addr(from, &m.tid))
                .fingerprint();
            return self.send(&b, from).await;
        }
        if m.typ == M_SEND | CLS_INDICATION {
            let (Some(pa), Some(da)) = (m.get(A_XOR_PEER_ADDR), m.get(A_DATA)) else {
                return;
            };
            let Some(peer) = parse_xor_addr(pa.v, &m.tid) else {
                return;
            };
            let relay = {
                let al = self.allocs.lock().unwrap();
                al.get(&from)
                    .filter(|a| a.permitted(&peer.ip()))
                    .map(|a| a.relay.clone())
            };
            if let Some(r) = relay {
                let _ = r.send_to(da.v, peer).await;
            }
            return;
        }
        if m.class() != CLS_REQUEST {
            return;
        }
        let Some(k) = self.authenticate(m, from).await else {
            return;
        };
        match m.method() {
            M_ALLOCATE => self.on_allocate(m, from, &k).await,
            M_REFRESH => self.on_refresh(m, from, &k).await,
            M_CREATE_PERM => self.on_create_perm(m, from, &k).await,
            M_CHAN_BIND => self.on_chan_bind(m, from, &k).await,
            _ => self.send_err(m, from, 400, "Bad Request", Some(&k)).await,
        }
    }

    async fn on_allocate(self: &Arc<Self>, m: &Msg<'_>, from: SocketAddr, k: &[u8]) {
        if !m
            .get(A_REQ_TRANSPORT)
            .is_some_and(|a| a.v.first() == Some(&17))
        {
            return self
                .send_err(m, from, 442, "Unsupported Transport Protocol", Some(k))
                .await;
        }
        let life = lifetime_of(m);
        let existing = {
            let mut al = self.allocs.lock().unwrap();
            al.get_mut(&from).map(|a| {
                a.expires = Instant::now() + Duration::from_secs(life as u64);
                a.relay.local_addr().map(|x| x.port()).unwrap_or(0)
            })
        };
        let port = match existing {
            Some(p) => p,
            None => {
                let relay = match self.listen_relay().await {
                    Ok(r) => Arc::new(r),
                    Err(_) => {
                        return self
                            .send_err(m, from, 508, "Insufficient Capacity", Some(k))
                            .await
                    }
                };
                let port = relay.local_addr().map(|x| x.port()).unwrap_or(0);
                let task = tokio::spawn(self.clone().relay_loop(relay.clone(), from));
                self.allocs.lock().unwrap().insert(
                    from,
                    Allocation {
                        relay,
                        expires: Instant::now() + Duration::from_secs(life as u64),
                        perms: HashMap::new(),
                        chan_by_num: HashMap::new(),
                        num_by_peer: HashMap::new(),
                        task,
                    },
                );
                port
            }
        };
        let relay_addr = SocketAddr::new(self.public_ip, port);
        let b = Builder::new(M_ALLOCATE | CLS_SUCCESS, &m.tid)
            .add(A_XOR_RELAY_ADDR, &xor_addr(relay_addr, &m.tid))
            .add(A_XOR_MAPPED_ADDR, &xor_addr(from, &m.tid))
            .add(A_LIFETIME, &life.to_be_bytes())
            .integrity(k)
            .fingerprint();
        self.send(&b, from).await;
    }

    async fn on_refresh(&self, m: &Msg<'_>, from: SocketAddr, k: &[u8]) {
        let life = lifetime_of(m);
        let found = {
            let mut al = self.allocs.lock().unwrap();
            if life == 0 {
                al.remove(&from).is_some()
            } else if let Some(a) = al.get_mut(&from) {
                a.expires = Instant::now() + Duration::from_secs(life as u64);
                true
            } else {
                false
            }
        };
        if !found {
            return self
                .send_err(m, from, 437, "Allocation Mismatch", Some(k))
                .await;
        }
        let b = Builder::new(M_REFRESH | CLS_SUCCESS, &m.tid)
            .add(A_LIFETIME, &life.to_be_bytes())
            .integrity(k)
            .fingerprint();
        self.send(&b, from).await;
    }

    async fn on_create_perm(&self, m: &Msg<'_>, from: SocketAddr, k: &[u8]) {
        let n = {
            let mut al = self.allocs.lock().unwrap();
            al.get_mut(&from).map(|a| {
                let mut n = 0;
                for at in m.attrs.iter().filter(|a| a.t == A_XOR_PEER_ADDR) {
                    if let Some(p) = parse_xor_addr(at.v, &m.tid) {
                        a.perms.insert(p.ip(), Instant::now() + PERM_LIFETIME);
                        n += 1;
                    }
                }
                n
            })
        };
        let Some(n) = n else {
            return self
                .send_err(m, from, 437, "Allocation Mismatch", Some(k))
                .await;
        };
        if n == 0 {
            return self.send_err(m, from, 400, "Bad Request", Some(k)).await;
        }
        self.send(
            &Builder::new(M_CREATE_PERM | CLS_SUCCESS, &m.tid)
                .integrity(k)
                .fingerprint(),
            from,
        )
        .await;
    }

    async fn on_chan_bind(&self, m: &Msg<'_>, from: SocketAddr, k: &[u8]) {
        let (Some(cn), Some(pa)) = (m.get(A_CHANNEL_NUMBER), m.get(A_XOR_PEER_ADDR)) else {
            return self.send_err(m, from, 400, "Bad Request", Some(k)).await;
        };
        let peer = parse_xor_addr(pa.v, &m.tid);
        let num = if cn.v.len() >= 2 { be16(cn.v) } else { 0 };
        let Some(peer) = peer.filter(|_| (0x4000..=0x7FFF).contains(&num)) else {
            return self.send_err(m, from, 400, "Bad Request", Some(k)).await;
        };
        let ok = {
            let mut al = self.allocs.lock().unwrap();
            match al.get_mut(&from) {
                Some(a) => {
                    a.chan_by_num.insert(num, peer);
                    a.num_by_peer.insert(peer, num);
                    a.perms.insert(peer.ip(), Instant::now() + CHAN_LIFETIME);
                    true
                }
                None => false,
            }
        };
        if !ok {
            return self
                .send_err(m, from, 437, "Allocation Mismatch", Some(k))
                .await;
        }
        self.send(
            &Builder::new(M_CHAN_BIND | CLS_SUCCESS, &m.tid)
                .integrity(k)
                .fingerprint(),
            from,
        )
        .await;
    }

    async fn on_channel_data(&self, pkt: &[u8], from: SocketAddr) {
        let num = be16(pkt);
        let l = be16(&pkt[2..]) as usize;
        if 4 + l > pkt.len() {
            return;
        }
        let target = {
            let al = self.allocs.lock().unwrap();
            al.get(&from).and_then(|a| {
                let peer = *a.chan_by_num.get(&num)?;
                a.permitted(&peer.ip()).then(|| (a.relay.clone(), peer))
            })
        };
        if let Some((relay, peer)) = target {
            let _ = relay.send_to(&pkt[4..4 + l], peer).await;
        }
    }

    /// 对端 → 中继端口 → 客户端（ChannelData 或 Data 指示）。
    async fn relay_loop(self: Arc<Self>, relay: Arc<UdpSocket>, client: SocketAddr) {
        let mut buf = vec![0u8; 65536];
        loop {
            let (n, peer) = match relay.recv_from(&mut buf).await {
                Ok(r) => r,
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                Err(_) => return,
            };
            let (allowed, chan) = {
                let al = self.allocs.lock().unwrap();
                match al.get(&client) {
                    Some(a) => (a.permitted(&peer.ip()), a.num_by_peer.get(&peer).copied()),
                    None => return,
                }
            };
            if !allowed {
                continue;
            }
            if let Some(num) = chan {
                let mut out = vec![0u8; 4 + ((n + 3) & !3)];
                out[0..2].copy_from_slice(&num.to_be_bytes());
                out[2..4].copy_from_slice(&(n as u16).to_be_bytes());
                out[4..4 + n].copy_from_slice(&buf[..n]);
                self.send(&out, client).await;
                continue;
            }
            let tid = random_bytes::<12>();
            let b = Builder::new(M_DATA | CLS_INDICATION, &tid)
                .add(A_XOR_PEER_ADDR, &xor_addr(peer, &tid))
                .add(A_DATA, &buf[..n]);
            self.send(&b.0, client).await;
        }
    }

    /// 在配置的端口范围内找一个空闲端口（便于云防火墙按范围放行）。
    async fn listen_relay(&self) -> std::io::Result<UdpSocket> {
        if self.port_min == 0 {
            return UdpSocket::bind("0.0.0.0:0").await;
        }
        let n = (self.port_max - self.port_min) as u32 + 1;
        let start = u16::from_be_bytes(random_bytes::<2>()) as u32 % n;
        for i in 0..n {
            let port = self.port_min as u32 + (start + i) % n;
            if let Ok(s) = UdpSocket::bind(("0.0.0.0", port as u16)).await {
                return Ok(s);
            }
        }
        Err(std::io::Error::other("中继端口已用尽"))
    }

    async fn janitor(self: Arc<Self>) {
        let mut tick = tokio::time::interval(Duration::from_secs(30));
        loop {
            tick.tick().await;
            let now = Instant::now();
            let mut al = self.allocs.lock().unwrap();
            al.retain(|_, a| a.expires > now);
            for a in al.values_mut() {
                a.perms.retain(|_, t| *t > now);
            }
        }
    }
}

fn lifetime_of(m: &Msg<'_>) -> u32 {
    match m.get(A_LIFETIME) {
        Some(l) if l.v.len() == 4 => be32(l.v).min(MAX_LIFETIME),
        _ => DEFAULT_LIFETIME,
    }
}

/// 解析 "49160-49200" 形式的端口范围。
pub fn parse_port_range(s: &str) -> Option<(u16, u16)> {
    let (a, b) = s.split_once('-')?;
    let (a, b): (u16, u16) = (a.trim().parse().ok()?, b.trim().parse().ok()?);
    (a > 0 && b >= a).then_some((a, b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_ieee() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn xor_addr_roundtrip() {
        let tid = [9u8; 12];
        for a in ["203.0.113.5:49160", "[2001:db8::1]:3478"] {
            let a: SocketAddr = a.parse().unwrap();
            assert_eq!(parse_xor_addr(&xor_addr(a, &tid), &tid), Some(a));
        }
    }

    #[test]
    fn builder_parses_back_with_integrity() {
        let tid = [1u8; 12];
        let key = b"k";
        let raw = Builder::new(M_ALLOCATE | CLS_SUCCESS, &tid)
            .add(A_LIFETIME, &600u32.to_be_bytes())
            .integrity(key)
            .fingerprint();
        let m = Msg::parse(&raw).unwrap();
        assert_eq!(m.typ, M_ALLOCATE | CLS_SUCCESS);
        assert_eq!(lifetime_of(&m), 600);
        let mi = m.get(A_INTEGRITY).unwrap();
        let mut buf = raw[..mi.off].to_vec();
        buf[2..4].copy_from_slice(&((mi.off - 20 + 24) as u16).to_be_bytes());
        let mut mac = Hmac::<Sha1>::new_from_slice(key).unwrap();
        mac.update(&buf);
        assert!(mac.verify_slice(mi.v).is_ok());
    }

    #[test]
    fn port_range() {
        assert_eq!(parse_port_range("49160-49200"), Some((49160, 49200)));
        assert_eq!(parse_port_range("5-1"), None);
        assert_eq!(parse_port_range("abc"), None);
    }
}
