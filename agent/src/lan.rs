//! 局域网发现：同一局域网里的本域设备互相发现、用设备证书互相确认身份，不经过服务器。
//!
//! - 广播：mDNS 服务 `_rdesk._tcp.local.`（实例名取自设备公钥指纹，TXT 只有 `v=1`，不暴露域名和设备 ID）。
//! - 握手：发现对方后连它的局域网端口（默认 TCP 47801，被占用时用随机端口），一行一条 JSON：
//!   1. A → B `hello{cert, nonce, name}`
//!   2. B 校验 A 的证书（本域签发、未过期、未吊销），不通过回 `err` 并断开（不透露自己的证书）；
//!      通过回 `hello{cert, nonce, name, sig}`，sig 是 B 对“A 的随机数 + A 的公钥”的签名
//!   3. A 校验 B 的证书和签名，回 `ok{sig}`（对 B 的随机数签名）；B 校验后双方都把对方记为“已验证的本域设备”。
//! - 设备还没拿到证书（服务器是旧版）时不广播、不应答。
//!
//! 这一步只做发现与互验，结果显示在本机状态页；直连控制在后续版本。

use crate::cert::{self, Cert};
use ed25519_dalek::SigningKey;
use serde::Serialize;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Notify};

pub const PORT: u16 = 47801;
const SERVICE: &str = "_rdesk._tcp.local.";
const TIMEOUT: Duration = Duration::from_secs(5);
/// 已发现的设备多久重新验证一次（证书可能被吊销、设备可能离开）
const RECHECK: Duration = Duration::from_secs(120);
const MAX_LINE: usize = 8192;

/// 本机在局域网里的身份：设备私钥 + 服务器签发的证书 + 本域信任信息。
#[derive(Clone)]
pub struct Identity {
    pub key: SigningKey,
    pub cert: Cert,
    pub trust: Vec<String>,
    pub revoked: Vec<String>,
    pub name: String,
}

impl Identity {
    fn pk(&self) -> String {
        cert::public_of(&self.key)
    }

    /// 校验对方证书：本域签发、有效期内、没被吊销、不是自己。
    fn check_peer(&self, c: &Cert) -> Result<cert::Claims, String> {
        let cl = cert::verify(c, &self.trust, cert::now()).map_err(str::to_string)?;
        if self.revoked.contains(&cl.pk) {
            return Err("对方设备已被吊销".into());
        }
        if cl.pk == self.pk() {
            return Err("是本机".into());
        }
        Ok(cl)
    }
}

/// 已验证的局域网设备。
#[derive(Clone, Serialize, Debug)]
pub struct Peer {
    pub id: String,
    pub name: String,
    pub domain: String,
    pub fp: String,
    pub addr: String,
    /// 经哪种网络发现：局域网 / Tailscale
    pub via: &'static str,
    #[serde(skip)]
    seen: Option<Instant>,
}

/// 按对方地址判断经哪种网络连上：Tailscale 的地址段 100.64.0.0/10、fd7a:115c:a1e0::/48。
fn via_of(ip: IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(v) if v.octets()[0] == 100 && (v.octets()[1] & 0xc0) == 64 => "Tailscale",
        IpAddr::V6(v) if v.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0] => "Tailscale",
        _ => "局域网",
    }
}

#[derive(Default)]
pub struct Lan {
    ident: Mutex<Option<Identity>>,
    /// 设备公钥 → 已验证的设备
    peers: Mutex<BTreeMap<String, Peer>>,
    /// mDNS 发现的对端地址（fullname → 地址）
    endpoints: Mutex<BTreeMap<String, SocketAddr>>,
    port: Mutex<u16>,
    ready: Notify,
    error: Mutex<String>,
}

impl Lan {
    pub fn new() -> Arc<Self> {
        Arc::new(Lan::default())
    }

    /// 拿到（或更新）设备证书后调用。换了域时清空已发现的设备。
    pub fn set_identity(&self, id: Identity) {
        let mut cur = self.ident.lock().unwrap();
        if cur
            .as_ref()
            .is_some_and(|c| c.trust != id.trust || c.pk() != id.pk())
        {
            self.peers.lock().unwrap().clear();
        }
        let first = cur.is_none();
        *cur = Some(id);
        drop(cur);
        // 吊销列表更新：去掉已吊销的设备
        let revoked = self.identity().map(|i| i.revoked).unwrap_or_default();
        self.peers
            .lock()
            .unwrap()
            .retain(|pk, _| !revoked.contains(pk));
        if first {
            self.ready.notify_one();
        }
    }

    fn identity(&self) -> Option<Identity> {
        self.ident.lock().unwrap().clone()
    }

    pub fn peers(&self) -> Vec<Peer> {
        self.peers.lock().unwrap().values().cloned().collect()
    }

    /// 本机状态页显示的局域网信息。
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "ready": self.ident.lock().unwrap().is_some(),
            "port": *self.port.lock().unwrap(),
            "error": *self.error.lock().unwrap(),
            "peers": self.peers(),
        })
    }

    fn add_peer(&self, cl: cert::Claims, name: &str, addr: IpAddr) {
        let p = Peer {
            id: cl.id,
            name: crate::notify::clean(name, 64),
            domain: cl.dom,
            fp: cert::fingerprint(&cl.pk),
            addr: addr.to_string(),
            via: via_of(addr),
            seen: Some(Instant::now()),
        };
        let mut peers = self.peers.lock().unwrap();
        if !peers.contains_key(&cl.pk) {
            println!("{}发现本域设备：{}（{}，{}）", p.via, p.name, p.id, p.addr);
        }
        peers.insert(cl.pk, p);
    }
}

fn nonce() -> String {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).expect("系统随机数不可用");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// 握手签名的内容：角色 + 对方给的随机数 + 对方公钥（防止把签名转给别人用）。
fn challenge(role: &str, nonce: &str, peer_pk: &str) -> Vec<u8> {
    format!("rdesk-lan-v1|{role}|{nonce}|{peer_pk}").into_bytes()
}

struct Conn {
    r: BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: tokio::net::tcp::OwnedWriteHalf,
}

impl Conn {
    fn new(s: TcpStream) -> Self {
        let (r, w) = s.into_split();
        Conn {
            r: BufReader::new(r),
            w,
        }
    }
    async fn send(&mut self, v: serde_json::Value) -> Result<(), String> {
        let mut s = v.to_string();
        s.push('\n');
        self.w
            .write_all(s.as_bytes())
            .await
            .map_err(|e| e.to_string())
    }
    async fn recv(&mut self) -> Result<serde_json::Value, String> {
        let mut line = String::new();
        let mut lim = (&mut self.r).take(MAX_LINE as u64);
        lim.read_line(&mut line).await.map_err(|e| e.to_string())?;
        if !line.ends_with('\n') {
            return Err("对方断开或消息过长".into());
        }
        let v: serde_json::Value =
            serde_json::from_str(&line).map_err(|_| "消息格式不正确".to_string())?;
        if v["t"] == "err" {
            return Err(format!("对方拒绝：{}", v["msg"].as_str().unwrap_or("")));
        }
        Ok(v)
    }
}

fn cert_of(v: &serde_json::Value) -> Cert {
    serde_json::from_value(v["cert"].clone()).unwrap_or_default()
}

/// 主动方：连上对方并完成互验，返回对方的证书内容和名字。
pub async fn handshake_client(
    addr: SocketAddr,
    me: &Identity,
) -> Result<(cert::Claims, String), String> {
    let s = tokio::time::timeout(TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| "连接超时".to_string())?;
    let mut c = Conn::new(s.map_err(|e| e.to_string())?);
    let run = async {
        let na = nonce();
        c.send(serde_json::json!({"t": "hello", "v": 1, "cert": me.cert, "nonce": na, "name": me.name})).await?;
        let v = c.recv().await?;
        let cl = me.check_peer(&cert_of(&v))?;
        let sig = v["sig"].as_str().unwrap_or("");
        if !cert::verify_challenge(&cl.pk, &challenge("B", &na, &me.pk()), sig) {
            return Err("对方签名不正确".to_string());
        }
        let nb = v["nonce"]
            .as_str()
            .unwrap_or("")
            .chars()
            .take(64)
            .collect::<String>();
        let sig = cert::sign_challenge(&me.key, &challenge("A", &nb, &cl.pk));
        c.send(serde_json::json!({"t": "ok", "sig": sig})).await?;
        Ok((cl, v["name"].as_str().unwrap_or("").to_string()))
    };
    tokio::time::timeout(TIMEOUT, run)
        .await
        .map_err(|_| "握手超时".to_string())?
}

/// 被动方：校验来访者，通过后返回对方的证书内容和名字。
pub async fn handshake_server(
    s: TcpStream,
    me: &Identity,
) -> Result<(cert::Claims, String), String> {
    let mut c = Conn::new(s);
    let run = async {
        let v = c.recv().await?;
        if v["t"] != "hello" {
            return Err("不是握手消息".to_string());
        }
        let cl = match me.check_peer(&cert_of(&v)) {
            Ok(cl) => cl,
            Err(e) => {
                let _ = c
                    .send(serde_json::json!({"t": "err", "msg": "不是本域设备"}))
                    .await;
                return Err(e);
            }
        };
        let na = v["nonce"]
            .as_str()
            .unwrap_or("")
            .chars()
            .take(64)
            .collect::<String>();
        let nb = nonce();
        let sig = cert::sign_challenge(&me.key, &challenge("B", &na, &cl.pk));
        c.send(serde_json::json!({"t": "hello", "v": 1, "cert": me.cert, "nonce": nb, "name": me.name, "sig": sig})).await?;
        let r = c.recv().await?;
        if !cert::verify_challenge(
            &cl.pk,
            &challenge("A", &nb, &me.pk()),
            r["sig"].as_str().unwrap_or(""),
        ) {
            return Err("对方签名不正确".to_string());
        }
        Ok((cl, v["name"].as_str().unwrap_or("").to_string()))
    };
    tokio::time::timeout(TIMEOUT, run)
        .await
        .map_err(|_| "握手超时".to_string())?
}

/// 启动局域网发现：等拿到设备证书后开始监听、广播、浏览。
pub fn spawn(lan: Arc<Lan>) {
    tokio::spawn(async move {
        while lan.identity().is_none() {
            lan.ready.notified().await;
        }
        let l = match TcpListener::bind(("0.0.0.0", PORT)).await {
            Ok(l) => l,
            Err(_) => match TcpListener::bind(("0.0.0.0", 0)).await {
                Ok(l) => l,
                Err(e) => {
                    *lan.error.lock().unwrap() = format!("无法监听局域网端口：{e}");
                    eprintln!("局域网发现未启动：无法监听端口：{e}");
                    return;
                }
            },
        };
        let port = l.local_addr().map(|a| a.port()).unwrap_or(0);
        *lan.port.lock().unwrap() = port;
        println!("局域网发现：监听 TCP {port}");
        // 来访者握手
        let srv = lan.clone();
        tokio::spawn(async move {
            while let Ok((s, from)) = l.accept().await {
                let lan = srv.clone();
                tokio::spawn(async move {
                    let Some(me) = lan.identity() else { return };
                    if let Ok((cl, name)) = handshake_server(s, &me).await {
                        lan.add_peer(cl, &name, from.ip());
                    }
                });
            }
        });
        // mDNS 在独立线程里跑（库自带线程、同步接收），发现的地址送回这里验证
        let (tx, mut rx) = mpsc::unbounded_channel::<Found>();
        let inst = lan
            .identity()
            .map(|i| cert::fingerprint(&i.pk()).replace('-', ""))
            .unwrap_or_default();
        let err = lan.clone();
        std::thread::spawn(move || {
            if let Err(e) = run_mdns(&inst, port, tx) {
                eprintln!("局域网发现（mDNS）未启动：{e}");
                *err.error.lock().unwrap() = format!("mDNS 不可用：{e}");
            }
        });
        let mut recheck = tokio::time::interval(RECHECK);
        let mut ts_tick = tokio::time::interval(TS_POLL);
        loop {
            tokio::select! {
                _ = ts_tick.tick() => {
                    // Tailscale/Headscale 的虚拟内网不传组播（mDNS 收不到）：向本机 tailscale 要在线节点，逐个握手探测
                    let Some(ips) = tailscale_peers().await else { continue };
                    let mut eps = lan.endpoints.lock().unwrap();
                    eps.retain(|k, _| !k.starts_with("ts:"));
                    let mut new = Vec::new();
                    for ip in ips {
                        let a = SocketAddr::new(ip, PORT);
                        eps.insert(format!("ts:{ip}"), a);
                        new.push(a);
                    }
                    drop(eps);
                    for a in new {
                        check(&lan, a);
                    }
                }
                f = rx.recv() => match f {
                    Some(Found::Up(name, addr)) => {
                        lan.endpoints.lock().unwrap().insert(name, addr);
                        check(&lan, addr);
                    }
                    Some(Found::Down(name)) => {
                        if let Some(a) = lan.endpoints.lock().unwrap().remove(&name) {
                            let ip = a.ip().to_string();
                            lan.peers.lock().unwrap().retain(|_, p| p.addr != ip);
                        }
                    }
                    None => break,
                },
                _ = recheck.tick() => {
                    // 定期重验：去掉很久没验证通过的设备
                    let stale = RECHECK * 3;
                    lan.peers.lock().unwrap().retain(|_, p| p.seen.is_some_and(|t| t.elapsed() < stale));
                    let eps: Vec<SocketAddr> = lan.endpoints.lock().unwrap().values().copied().collect();
                    for a in eps {
                        check(&lan, a);
                    }
                }
            }
        }
    });
}

fn check(lan: &Arc<Lan>, addr: SocketAddr) {
    let lan = lan.clone();
    tokio::spawn(async move {
        let Some(me) = lan.identity() else { return };
        match handshake_client(addr, &me).await {
            Ok((cl, name)) => lan.add_peer(cl, &name, addr.ip()),
            Err(e) if e != "是本机" => {
                // 验证不通过（别的域、被吊销、不是 rdesk）：不显示；之前验证过的这次去掉
                let ip = addr.ip().to_string();
                lan.peers.lock().unwrap().retain(|_, p| p.addr != ip);
            }
            Err(_) => {}
        }
    });
}

/// 多久向 tailscale 要一次节点列表
const TS_POLL: Duration = Duration::from_secs(60);

/// 本机 tailscale 客户端看到的在线节点地址（没装 tailscale 或没登录时为 None）。
async fn tailscale_peers() -> Option<Vec<IpAddr>> {
    let run = tokio::task::spawn_blocking(|| {
        for bin in TS_BINS {
            let mut cmd = std::process::Command::new(bin);
            cmd.args(["status", "--json"])
                .stdin(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW：不闪控制台窗口
            }
            if let Ok(o) = cmd.output() {
                if o.status.success() {
                    return Some(o.stdout);
                }
            }
        }
        None
    });
    let out = tokio::time::timeout(Duration::from_secs(10), run)
        .await
        .ok()?
        .ok()??;
    parse_tailscale(&out)
}

#[cfg(target_os = "macos")]
const TS_BINS: &[&str] = &[
    "tailscale",
    "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
    "/usr/local/bin/tailscale",
    "/opt/homebrew/bin/tailscale",
];
#[cfg(windows)]
const TS_BINS: &[&str] = &["tailscale", r"C:\Program Files\Tailscale\tailscale.exe"];
#[cfg(not(any(target_os = "macos", windows)))]
const TS_BINS: &[&str] = &["tailscale", "/usr/bin/tailscale", "/usr/sbin/tailscale"];

/// 解析 `tailscale status --json`：在线节点的 IPv4 地址（优先）或第一个地址。
fn parse_tailscale(b: &[u8]) -> Option<Vec<IpAddr>> {
    let v: serde_json::Value = serde_json::from_slice(b).ok()?;
    if v["BackendState"].as_str().is_some_and(|s| s != "Running") {
        return None;
    }
    let mut out = Vec::new();
    for p in v["Peer"].as_object()?.values().take(1024) {
        if p["Online"] == false {
            continue;
        }
        let ips: Vec<IpAddr> = p["TailscaleIPs"]
            .as_array()
            .map(|a| a.iter().filter_map(|x| x.as_str()?.parse().ok()).collect())
            .unwrap_or_default();
        if let Some(ip) = ips.iter().find(|i| i.is_ipv4()).or(ips.first()) {
            out.push(*ip);
        }
    }
    Some(out)
}

enum Found {
    Up(String, SocketAddr),
    Down(String),
}

fn run_mdns(inst: &str, port: u16, tx: mpsc::UnboundedSender<Found>) -> Result<(), String> {
    use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
    let d = ServiceDaemon::new().map_err(|e| e.to_string())?;
    let me = ServiceInfo::new(
        SERVICE,
        inst,
        &format!("rdesk-{inst}.local."),
        "",
        port,
        &[("v", "1")][..],
    )
    .map_err(|e| e.to_string())?
    .enable_addr_auto();
    let my_name = me.get_fullname().to_string();
    d.register(me).map_err(|e| e.to_string())?;
    let rx = d.browse(SERVICE).map_err(|e| e.to_string())?;
    while let Ok(ev) = rx.recv() {
        match ev {
            ServiceEvent::ServiceResolved(s) if s.fullname != my_name => {
                // 优先 IPv4（IPv6 链路本地地址需要带网卡编号，跨平台不好连）
                let mut ips: Vec<IpAddr> = s.addresses.iter().map(|a| a.to_ip_addr()).collect();
                ips.sort_by_key(|ip| !ip.is_ipv4());
                if let Some(ip) = ips.into_iter().find(|ip| !ip.is_loopback() || cfg!(test)) {
                    if tx
                        .send(Found::Up(s.fullname.clone(), SocketAddr::new(ip, s.port)))
                        .is_err()
                    {
                        break;
                    }
                }
            }
            ServiceEvent::ServiceRemoved(_, name) => {
                if tx.send(Found::Down(name)).is_err() {
                    break;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ident(ca: &SigningKey, id: &str, name: &str) -> Identity {
        let key = cert::signing_key(&cert::new_seed()).unwrap();
        let c = cert::issue(ca, id, "acme", &cert::public_of(&key), cert::now());
        Identity {
            key,
            cert: c,
            trust: vec![cert::public_of(ca)],
            revoked: vec![],
            name: name.into(),
        }
    }

    async fn pair(
        a: &Identity,
        b: &Identity,
    ) -> (
        Result<(cert::Claims, String), String>,
        Result<(cert::Claims, String), String>,
    ) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let b = b.clone();
        let srv = tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            handshake_server(s, &b).await
        });
        let r = handshake_client(addr, a).await;
        (r, srv.await.unwrap())
    }

    #[tokio::test]
    async fn mutual_verify() {
        let ca = cert::signing_key(&cert::new_seed()).unwrap();
        let a = ident(&ca, "111111111", "pc-a");
        let b = ident(&ca, "222222222", "pc-b");
        let (ra, rb) = pair(&a, &b).await;
        let (cb, nb) = ra.unwrap();
        let (ca_, na) = rb.unwrap();
        assert_eq!((cb.id.as_str(), nb.as_str()), ("222222222", "pc-b"));
        assert_eq!((ca_.id.as_str(), na.as_str()), ("111111111", "pc-a"));

        // 别的域的设备：双方都不通过，对方也拿不到本机证书
        let other = cert::signing_key(&cert::new_seed()).unwrap();
        let x = ident(&other, "333333333", "outsider");
        let (ra, rb) = pair(&x, &b).await;
        assert!(ra.unwrap_err().contains("对方拒绝"));
        assert!(rb.is_err());

        // 被吊销的设备
        let mut b2 = b.clone();
        b2.revoked = vec![a.pk()];
        let (ra, rb) = pair(&a, &b2).await;
        assert!(ra.is_err());
        assert_eq!(rb.unwrap_err(), "对方设备已被吊销");

        // 拿别人的证书冒充（没有对应私钥）：签名不通过
        let mut fake = x.clone();
        fake.cert = a.cert.clone();
        fake.trust = a.trust.clone();
        let (ra, rb) = pair(&fake, &b).await;
        assert!(ra.is_err());
        assert!(rb.is_err());
    }

    #[test]
    fn tailscale_status() {
        let j = br#"{"BackendState":"Running","Self":{"TailscaleIPs":["100.64.0.1"]},
          "Peer":{"k1":{"HostName":"mac","Online":true,"TailscaleIPs":["100.101.102.103","fd7a:115c:a1e0::1"]},
                  "k2":{"HostName":"off","Online":false,"TailscaleIPs":["100.64.0.9"]},
                  "k3":{"HostName":"v6","Online":true,"TailscaleIPs":["fd7a:115c:a1e0::5"]}}}"#;
        let mut ips = parse_tailscale(j).unwrap();
        ips.sort();
        assert_eq!(
            ips,
            vec![
                "100.101.102.103".parse::<IpAddr>().unwrap(),
                "fd7a:115c:a1e0::5".parse().unwrap()
            ]
        );
        assert!(parse_tailscale(br#"{"BackendState":"NeedsLogin","Peer":{}}"#).is_none());
        assert!(parse_tailscale(b"not json").is_none());
        assert_eq!(via_of("100.101.102.103".parse().unwrap()), "Tailscale");
        assert_eq!(via_of("fd7a:115c:a1e0::5".parse().unwrap()), "Tailscale");
        assert_eq!(via_of("100.128.0.1".parse().unwrap()), "局域网");
        assert_eq!(via_of("192.168.1.9".parse().unwrap()), "局域网");
    }

    #[test]
    fn lan_state() {
        let ca = cert::signing_key(&cert::new_seed()).unwrap();
        let lan = Lan::new();
        let a = ident(&ca, "111111111", "pc-a");
        let b = ident(&ca, "222222222", "pc-b");
        lan.set_identity(a.clone());
        lan.add_peer(
            cert::claims(&b.cert).unwrap(),
            "pc-b",
            "192.168.1.9".parse().unwrap(),
        );
        assert_eq!(lan.peers().len(), 1);
        assert_eq!(lan.to_json()["peers"][0]["addr"], "192.168.1.9");
        // 吊销列表更新后去掉
        let mut a2 = a.clone();
        a2.revoked = vec![b.pk()];
        lan.set_identity(a2);
        assert!(lan.peers().is_empty());
        // 换域清空
        lan.add_peer(
            cert::claims(&b.cert).unwrap(),
            "pc-b",
            "192.168.1.9".parse().unwrap(),
        );
        let other = cert::signing_key(&cert::new_seed()).unwrap();
        let mut a3 = a.clone();
        a3.trust = vec![cert::public_of(&other)];
        lan.set_identity(a3);
        assert!(lan.peers().is_empty());
    }
}
