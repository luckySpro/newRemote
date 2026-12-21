//! HTTP 端到端测试：移植自 Go 版 domain_test.go（注册 → 接入设备 → 域隔离 → 邀请 → 移除 → 删除域）。
//! 起真实监听端口，用最小 HTTP/1.1 客户端和 tokio-tungstenite 模拟浏览器与 Agent。

use super::*;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Env {
    addr: SocketAddr,
    app: Arc<App>,
}

async fn env(allow_register: bool) -> Env {
    env_with(allow_register, hub::Hub::new(0)).await
}

async fn env_with(allow_register: bool, hub: hub::Hub) -> Env {
    let args: Vec<String> = [
        "-agent-token",
        "global-token",
        "-admin-pass",
        "adminpass",
        "-turn-port",
        "0",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let cfg = parse_args(&args).unwrap();
    let store = Arc::new(domain::DomainStore::open(None).unwrap());
    let app = Arc::new(App {
        auth: auth::Auth::new(
            "admin",
            "adminpass",
            b"0123456789abcdef0123456789abcdef".to_vec(),
            false,
            false,
            store,
            allow_register,
        ),
        hub,
        turn: None,
        cluster: None,
        audit: audit::AuditLog::open(None),
        cfg,
    });
    install_cert_hook(&app);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let svc = router(app.clone()).into_make_service_with_connect_info::<tls::Peer>();
    tokio::spawn(async move { axum::serve(l, svc).await.unwrap() });
    Env { addr, app }
}

/// 带 Cookie 的最小 HTTP 客户端（不跟随重定向）。
#[derive(Default)]
struct Client {
    cookie: Option<String>,
}

impl Client {
    async fn req(
        &mut self,
        addr: SocketAddr,
        method: &str,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> (u16, serde_json::Value) {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let body = body.map(|b| b.to_string()).unwrap_or_default();
        let mut r = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n", body.len());
        if let Some(c) = &self.cookie {
            r += &format!("Cookie: {c}\r\n");
        }
        r += "\r\n";
        r += &body;
        s.write_all(r.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf).to_string();
        let (head, rest) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let code: u16 = head.split(' ').nth(1).unwrap().parse().unwrap();
        for line in head.lines() {
            if let Some(v) = line
                .strip_prefix("set-cookie: ")
                .or_else(|| line.strip_prefix("Set-Cookie: "))
            {
                let kv = v.split(';').next().unwrap().to_string();
                self.cookie = if kv.ends_with('=') { None } else { Some(kv) };
            }
        }
        // 去掉 chunked 编码：取第一个 JSON 起止
        let json = rest.find(['{', '[']).and_then(|i| {
            serde_json::Deserializer::from_str(&rest[i..])
                .into_iter::<serde_json::Value>()
                .next()?
                .ok()
        });
        (code, json.unwrap_or(serde_json::Value::Null))
    }
    async fn get(&mut self, addr: SocketAddr, path: &str) -> (u16, serde_json::Value) {
        self.req(addr, "GET", path, None).await
    }
    async fn post(
        &mut self,
        addr: SocketAddr,
        path: &str,
        body: serde_json::Value,
    ) -> (u16, serde_json::Value) {
        self.req(addr, "POST", path, Some(body)).await
    }
}

type AgentWs =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// 模拟 Agent 上线；返回 HTTP 状态码和连接（保持在线需持有连接）。
async fn dial_agent(addr: SocketAddr, token: &str, id: &str) -> (u16, Option<AgentWs>) {
    let url =
        format!("ws://{addr}/ws/agent?token={token}&id={id}&name={id}&os=linux&desktop=0&shell=1");
    match tokio_tungstenite::connect_async(url).await {
        Ok((ws, r)) => (r.status().as_u16(), Some(ws)),
        Err(tokio_tungstenite::tungstenite::Error::Http(r)) => (r.status().as_u16(), None),
        Err(e) => panic!("{e}"),
    }
}

/// 新版 Agent：带设备密钥 uid（与可选的上次数字 ID），读取 hello 拿到分配的数字 ID。
async fn dial_agent_uid(addr: SocketAddr, token: &str, host: &str, uid: &str, num: &str) -> (String, AgentWs) {
    use futures_util::StreamExt;
    let url = format!("ws://{addr}/ws/agent?token={token}&id={host}&name={host}&os=linux&desktop=0&shell=1&uid={uid}&num={num}");
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    let m = ws.next().await.unwrap().unwrap();
    let v: serde_json::Value = serde_json::from_str(m.to_text().unwrap()).unwrap();
    assert_eq!(v["type"], "hello", "{v}");
    (v["device_id"].as_str().unwrap().to_string(), ws)
}

/// 带设备公钥的新版 Agent：返回数字 ID、证书消息（服务端不发则为 None）与连接。
async fn dial_agent_pk(addr: SocketAddr, token: &str, host: &str, uid: &str, pk: &str) -> (String, Option<serde_json::Value>, AgentWs) {
    use futures_util::StreamExt;
    let url = format!("ws://{addr}/ws/agent?token={token}&id={host}&name={host}&os=linux&desktop=0&shell=1&uid={uid}&pk={pk}");
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    let m = ws.next().await.unwrap().unwrap();
    let v: serde_json::Value = serde_json::from_str(m.to_text().unwrap()).unwrap();
    assert_eq!(v["type"], "hello", "{v}");
    let cert = match tokio::time::timeout(std::time::Duration::from_millis(1500), ws.next()).await {
        Ok(Some(Ok(m))) => Some(serde_json::from_str::<serde_json::Value>(m.to_text().unwrap()).unwrap()),
        _ => None,
    };
    (v["device_id"].as_str().unwrap().to_string(), cert, ws)
}

/// 校验证书消息，返回证书内容与签发者公钥。
fn check_cert(m: &serde_json::Value, pk: &str) -> (crate::cert::Claims, Vec<String>) {
    assert_eq!(m["type"], "cert", "{m}");
    let c: crate::cert::Cert = serde_json::from_value(m["cert"].clone()).unwrap();
    let trust: Vec<String> = serde_json::from_value(m["trust"].clone()).unwrap();
    let cl = crate::cert::verify(&c, &trust, crate::cert::now()).unwrap();
    assert_eq!(cl.pk, pk);
    (cl, trust)
}

fn new_pk() -> String {
    crate::cert::public_of(&crate::cert::signing_key(&crate::cert::new_seed()).unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn device_certs() {
    let e = env(true).await;
    let a = e.addr;
    let mut owner = Client::default();
    owner.post(a, "/api/register", serde_json::json!({"domain": "acme", "username": "boss", "password": "password1"})).await;
    let (_, info) = owner.get(a, "/api/domain").await;
    let tok = info["enroll_token"].as_str().unwrap().to_string();

    // 新版 Agent（带公钥）拿到本域签发的证书
    let pk1 = new_pk();
    let (id, m, ws) = dial_agent_pk(a, &tok, "pc1", "u-aaaaaaaaaaaaaaaa", &pk1).await;
    let (cl, trust) = check_cert(&m.expect("应收到证书"), &pk1);
    assert_eq!((cl.id.as_str(), cl.dom.as_str()), (id.as_str(), "acme"));
    assert_eq!(Some(trust[0].clone()), e.app.hub.certs.public("acme"));

    // 旧版 Agent（不带公钥、或公钥格式不对）收不到任何新消息
    let (_, m, _old) = dial_agent_pk(a, &tok, "old", "u-bbbbbbbbbbbbbbbb", "").await;
    assert!(m.is_none(), "{m:?}");
    let (_, m, _bad) = dial_agent_pk(a, &tok, "bad", "u-cccccccccccccccc", "not-a-key").await;
    assert!(m.is_none(), "{m:?}");

    // 全局令牌接入的设备：另一把密钥签发，本域不认可
    let pkg = new_pk();
    let (_, m, _g) = dial_agent_pk(a, "global-token", "gpc", "u-dddddddddddddddd", &pkg).await;
    let (cl, gtrust) = check_cert(&m.unwrap(), &pkg);
    assert_eq!(cl.dom, "");
    assert_ne!(gtrust, trust);

    // 同一设备换了密钥：旧公钥被吊销，新证书照发
    drop(ws);
    let pk2 = new_pk();
    let (id2, m, ws) = dial_agent_pk(a, &tok, "pc1", "u-aaaaaaaaaaaaaaaa", &pk2).await;
    assert_eq!(id2, id);
    let m = m.unwrap();
    check_cert(&m, &pk2);
    assert_eq!(m["revoked"], serde_json::json!([pk1]));

    // 移除设备：它的公钥也进吊销列表，同域其他设备下次拿证书时看到
    drop(ws);
    for _ in 0..100 {
        let (code, _) = owner.post(a, "/api/devices/remove", serde_json::json!({"id": id})).await;
        if code == 200 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let pk3 = new_pk();
    let (_, m, _ws3) = dial_agent_pk(a, &tok, "pc3", "u-eeeeeeeeeeeeeeee", &pk3).await;
    let m = m.unwrap();
    check_cert(&m, &pk3);
    let mut rv: Vec<String> = serde_json::from_value(m["revoked"].clone()).unwrap();
    rv.sort();
    let mut want = vec![pk1, pk2];
    want.sort();
    assert_eq!(rv, want);
}

/// 带 Cookie 打开查看端 WebSocket，返回第一条消息（session_info 或 error）。
async fn view_first(a: SocketAddr, c: &Client, q: &str) -> String {
    use futures_util::StreamExt;
    let mut req = tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(format!("ws://{a}/ws/view?{q}")).unwrap();
    req.headers_mut().insert("Cookie", c.cookie.clone().unwrap().parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    ws.next().await.unwrap().unwrap().to_text().unwrap().to_string()
}

async fn wait_devices(c: &mut Client, addr: SocketAddr, n: usize) -> Vec<serde_json::Value> {
    let mut devs = vec![];
    for _ in 0..50 {
        if let (200, serde_json::Value::Array(a)) = c.get(addr, "/api/devices").await {
            devs = a;
            if devs.len() == n {
                return devs;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("期望 {n} 台设备，实际 {}：{devs:?}", devs.len());
}

fn j(v: serde_json::Value) -> serde_json::Value {
    v
}

#[tokio::test(flavor = "multi_thread")]
async fn http_domain_flow() {
    let e = env(true).await;
    let a = e.addr;

    // 1. 注册两个域
    let mut owner = Client::default();
    let (code, out) = owner.post(a, "/api/register", j(serde_json::json!({"domain": "acme", "name": "Acme 公司", "username": "boss", "password": "password1"}))).await;
    assert_eq!(code, 200, "{out}");
    let mut other = Client::default();
    assert_eq!(
        other
            .post(
                a,
                "/api/register",
                serde_json::json!({"domain": "beta", "username": "bob", "password": "password1"})
            )
            .await
            .0,
        200
    );
    assert_eq!(
        Client::default()
            .post(
                a,
                "/api/register",
                serde_json::json!({"domain": "acme", "username": "x", "password": "password1"})
            )
            .await
            .0,
        409
    );

    // 2. 取设备注册令牌，Agent 分别接入
    let (_, info) = owner.get(a, "/api/domain").await;
    let acme_tok = info["enroll_token"].as_str().unwrap().to_string();
    assert!(acme_tok.starts_with("d.acme."), "{info}");
    let (_, binfo) = other.get(a, "/api/domain").await;
    let beta_tok = binfo["enroll_token"].as_str().unwrap().to_string();

    assert_eq!(dial_agent(a, "wrong", "pc0").await.0, 401);
    let _c1 = dial_agent(a, &acme_tok, "pc1").await;
    let _c2 = dial_agent(a, &acme_tok, "pc2").await;
    let _c3 = dial_agent(a, &beta_tok, "pc1").await; // 与 acme 同名设备 ID，不冲突
    let _c4 = dial_agent(a, "global-token", "legacy").await;

    // 3. 各域只能看到自己的设备
    for d in wait_devices(&mut owner, a, 2).await {
        assert_eq!(d["domain"], "acme", "acme 看到了外域设备：{d}");
    }
    wait_devices(&mut other, a, 1).await;

    let mut sys = Client::default();
    assert_eq!(
        sys.post(
            a,
            "/api/login",
            serde_json::json!({"username": "admin", "password": "adminpass"})
        )
        .await
        .0,
        200
    );
    wait_devices(&mut sys, a, 4).await;
    let (_, doms) = sys.get(a, "/api/domains").await;
    assert_eq!(doms.as_array().unwrap().len(), 2, "{doms}");
    let acme = doms
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == "acme")
        .unwrap();
    assert_eq!(
        (
            acme["device_count"].as_u64(),
            acme["online_count"].as_u64(),
            acme["member_count"].as_u64()
        ),
        (Some(2), Some(2), Some(1))
    );
    assert_eq!(owner.get(a, "/api/domains").await.0, 403);

    // 4. 邀请成员加入并登录
    let (_, inv) = owner
        .post(
            a,
            "/api/domain/invites",
            serde_json::json!({"role": "member", "hours": 24, "uses": 1}),
        )
        .await;
    let code = inv["code"].as_str().unwrap();
    assert_eq!(Client::default().post(a, "/api/join", serde_json::json!({"domain": "acme", "invite": code, "username": "alice", "password": "password1"})).await.0, 200);
    let mut alice = Client::default();
    let (c, out) = alice
        .post(
            a,
            "/api/login",
            serde_json::json!({"domain": "Acme", "username": "alice", "password": "password1"}),
        )
        .await;
    assert_eq!(c, 200, "{out}");
    wait_devices(&mut alice, a, 2).await;
    let (_, me) = alice.get(a, "/api/me").await;
    assert_eq!(
        (
            me["domain"].as_str(),
            me["role"].as_str(),
            me["domain_name"].as_str()
        ),
        (Some("acme"), Some("member"), Some("Acme 公司"))
    );
    let (_, ainfo) = alice.get(a, "/api/domain").await;
    assert!(
        ainfo.get("enroll_token").is_none(),
        "member 不应看到设备注册令牌"
    );
    assert_eq!(
        alice
            .post(
                a,
                "/api/domain/invites",
                serde_json::json!({"role": "member"})
            )
            .await
            .0,
        403
    );
    assert_eq!(
        Client::default()
            .post(
                a,
                "/api/login",
                serde_json::json!({"domain": "acme", "username": "alice", "password": "nope-nope"})
            )
            .await
            .0,
        401
    );

    // 5. 被移除后会话立即失效
    assert_eq!(
        owner
            .post(
                a,
                "/api/domain/members/remove",
                serde_json::json!({"username": "alice"})
            )
            .await
            .0,
        200
    );
    assert_eq!(alice.get(a, "/api/devices").await.0, 401);

    // 6. 删除域：设备一并下线
    assert_eq!(
        sys.post(a, "/api/domains/delete", serde_json::json!({"id": "beta"}))
            .await
            .0,
        200
    );
    wait_devices(&mut sys, a, 3).await;
    assert_eq!(
        other.get(a, "/api/devices").await.0,
        401,
        "域删除后会话应失效"
    );

    // 7. 其余接口：方法限制、改密码
    assert_eq!(owner.get(a, "/api/domain/invites").await.0, 405);
    assert_eq!(
        owner
            .post(
                a,
                "/api/password",
                serde_json::json!({"old": "bad-password", "new": "newpassword"})
            )
            .await
            .0,
        403
    );
    assert_eq!(
        owner
            .post(
                a,
                "/api/password",
                serde_json::json!({"old": "password1", "new": "newpassword"})
            )
            .await
            .0,
        200
    );
    assert_eq!(
        Client::default()
            .post(
                a,
                "/api/login",
                serde_json::json!({"domain": "acme", "username": "boss", "password": "newpassword"})
            )
            .await
            .0,
        200
    );
    let (c, rot) = owner
        .post(a, "/api/domain/enroll/rotate", serde_json::json!({}))
        .await;
    assert_eq!(c, 200);
    assert_ne!(rot["enroll_token"].as_str().unwrap(), acme_tok);
    assert_eq!(
        dial_agent(a, &acme_tok, "pc9").await.0,
        401,
        "轮换后旧令牌失效"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn http_viewer_isolation() {
    let e = env(true).await;
    let a = e.addr;
    let mut ca = Client::default();
    ca.post(
        a,
        "/api/register",
        serde_json::json!({"domain": "acme", "username": "boss", "password": "password1"}),
    )
    .await;
    let mut cb = Client::default();
    cb.post(
        a,
        "/api/register",
        serde_json::json!({"domain": "beta", "username": "bob", "password": "password1"}),
    )
    .await;
    let tok = e.app.auth.domains.enroll_token("acme", "boss").unwrap();
    let _agent = dial_agent(a, &tok, "pc1").await;
    wait_devices(&mut ca, a, 1).await;

    // 不带 Upgrade 头：授权通过时返回 400，授权失败为 401
    assert_eq!(
        Client::default()
            .get(a, "/ws/view?id=pc1&domain=acme")
            .await
            .0,
        401
    );
    assert_eq!(ca.get(a, "/ws/view?id=pc1").await.0, 400);

    // beta 的用户显式指定 domain=acme 也连不上：服务端改写为本域 → 设备不存在 → device offline
    let cookie = cb.cookie.clone().unwrap();
    let mut req = tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(
        format!("ws://{a}/ws/view?id=pc1&domain=acme"),
    )
    .unwrap();
    req.headers_mut().insert("Cookie", cookie.parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    use futures_util::StreamExt;
    let m = ws.next().await.unwrap().unwrap();
    assert!(m.to_text().unwrap().contains("device offline"), "{m:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn register_disabled() {
    let e = env(false).await;
    let a = e.addr;
    assert_eq!(
        Client::default()
            .post(
                a,
                "/api/register",
                serde_json::json!({"domain": "acme", "username": "boss", "password": "password1"})
            )
            .await
            .0,
        403
    );
    let (_, f) = Client::default().get(a, "/api/features").await;
    assert_eq!(f["register"], false);
    let mut sys = Client::default();
    sys.post(
        a,
        "/api/login",
        serde_json::json!({"username": "admin", "password": "adminpass"}),
    )
    .await;
    let (c, out) = sys
        .post(
            a,
            "/api/register",
            serde_json::json!({"domain": "acme", "username": "boss", "password": "password1"}),
        )
        .await;
    assert_eq!(c, 200, "{out}");
    let (_, me) = sys.get(a, "/api/me").await;
    assert_eq!(me["role"], "system", "创建后系统管理员身份不应被切换：{me}");
    assert!(e.app.auth.domains.exists("acme"));
}

#[tokio::test(flavor = "multi_thread")]
async fn http_device_management() {
    let e = env(true).await;
    let a = e.addr;
    let mut owner = Client::default();
    owner
        .post(
            a,
            "/api/register",
            serde_json::json!({"domain": "acme", "username": "boss", "password": "password1"}),
        )
        .await;
    let (_, info) = owner.get(a, "/api/domain").await;
    let tok = info["enroll_token"].as_str().unwrap().to_string();
    let (_, ws) = dial_agent(a, &tok, "pc1").await;
    let devs = wait_devices(&mut owner, a, 1).await;
    assert_eq!(devs[0]["addr"], "127.0.0.1", "{devs:?}");
    assert!(!devs[0]["online_since"].as_str().unwrap().is_empty());

    // 在线设备不能移除
    let (code, out) = owner
        .post(a, "/api/devices/remove", serde_json::json!({"id": "pc1"}))
        .await;
    assert_eq!(code, 400, "{out}");
    // 断开后等离线，再移除
    drop(ws);
    for _ in 0..100 {
        let (_, d) = owner.get(a, "/api/devices").await;
        if d[0]["online"] == false {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    // 普通成员无权移除
    let (_, inv) = owner
        .post(
            a,
            "/api/domain/invites",
            serde_json::json!({"role": "member", "hours": 1, "uses": 1}),
        )
        .await;
    let mut mem = Client::default();
    mem.post(a, "/api/join", serde_json::json!({"domain": "acme", "invite": inv["code"], "username": "m1", "password": "password1"}))
        .await;
    assert_eq!(
        mem.post(a, "/api/devices/remove", serde_json::json!({"id": "pc1"}))
            .await
            .0,
        403
    );
    assert_eq!(
        owner
            .post(a, "/api/devices/remove", serde_json::json!({"id": "pc1"}))
            .await
            .0,
        200
    );
    wait_devices(&mut owner, a, 0).await;

    // 服务器信息：只有系统管理员拿到全局令牌
    let (code, srv) = owner.get(a, "/api/server").await;
    assert_eq!(code, 200);
    assert_eq!(srv["version"], env!("CARGO_PKG_VERSION"));
    assert!(srv.get("agent_token").is_none(), "{srv}");
    let mut sys = Client::default();
    sys.post(
        a,
        "/api/login",
        serde_json::json!({"username": "admin", "password": "adminpass"}),
    )
    .await;
    assert_eq!(
        sys.get(a, "/api/server").await.1["agent_token"],
        "global-token"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn numeric_device_ids() {
    let dir = std::env::temp_dir().join(format!("rdesk-devtest-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let path = dir.join("devices.json");
    let e = env_with(true, hub::Hub::open(0, Some(path.clone())).unwrap()).await;
    let a = e.addr;
    let mut sys = Client::default();
    sys.post(a, "/api/login", serde_json::json!({"username": "admin", "password": "adminpass"})).await;

    // 旧版 Agent（无 uid）：也分配 9 位数字 ID，机器 ID 保留在 host
    let (_, old) = dial_agent(a, "global-token", "pc1").await;
    let devs = wait_devices(&mut sys, a, 1).await;
    let n1 = devs[0]["id"].as_str().unwrap().to_string();
    assert!(hub::is_device_id(&n1), "{devs:?}");
    assert_eq!(devs[0]["host"], "pc1");
    drop(old);
    // 升级为新版 Agent（带 uid）：认领原记录，ID 不变
    let (n, ws) = dial_agent_uid(a, "global-token", "pc1", "uid-aaaaaaaaaaaaaaaa", "").await;
    assert_eq!(n, n1, "旧设备升级后沿用数字 ID");
    drop(ws);
    // 改主机名：按 uid 认领，ID 不变，显示名更新
    let (n, ws1) = dial_agent_uid(a, "global-token", "pc1-renamed", "uid-aaaaaaaaaaaaaaaa", "").await;
    assert_eq!(n, n1, "改名后 ID 不变");
    // 另一台同名机器（不同 uid）→ 新 ID
    let (n2, _ws2) = dial_agent_uid(a, "global-token", "pc1-renamed", "uid-bbbbbbbbbbbbbbbb", "").await;
    assert_ne!(n2, n1);
    let devs = wait_devices(&mut sys, a, 2).await;
    assert!(devs.iter().any(|d| d["id"] == n1.as_str() && d["name"] == "pc1-renamed"), "{devs:?}");
    assert!(!std::fs::read_to_string(&path).unwrap().contains("uid-aaaa"), "设备密钥不应明文保存");

    // 按数字 ID 连接：系统管理员不必指定域；输入带空格也可以
    let spaced = format!("{} {} {}", &n1[..3], &n1[3..6], &n1[6..]);
    assert!(view_first(a, &sys, &format!("id={}", spaced.replace(' ', "%20"))).await.contains("session_info"));
    // 域隔离：其他域的用户拿到数字 ID 也连不上（与不存在的设备返回相同错误）
    let mut cb = Client::default();
    cb.post(a, "/api/register", serde_json::json!({"domain": "beta", "username": "bob", "password": "password1"})).await;
    assert!(view_first(a, &cb, &format!("id={n1}")).await.contains("device offline"));
    assert_eq!(cb.post(a, "/api/devices/remove", serde_json::json!({"id": n1})).await.0, 400);
    // 域设备按数字 ID 连接
    let tok = e.app.auth.domains.enroll_token("beta", "bob").unwrap();
    let (n3, _ws3) = dial_agent_uid(a, &tok, "beta-pc", "uid-cccccccccccccccc", "").await;
    assert!(view_first(a, &cb, &format!("id={n3}")).await.contains("session_info"));
    drop(ws1);

    // 重启服务端：设备以离线状态保留，ID 不变
    drop(_ws2);
    drop(_ws3);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let e2 = env_with(true, hub::Hub::open(0, Some(path.clone())).unwrap()).await;
    let mut sys2 = Client::default();
    sys2.post(e2.addr, "/api/login", serde_json::json!({"username": "admin", "password": "adminpass"})).await;
    let devs = wait_devices(&mut sys2, e2.addr, 3).await;
    assert!(devs.iter().all(|d| d["online"] == false), "{devs:?}");
    let (n, _w) = dial_agent_uid(e2.addr, "global-token", "pc1-renamed", "uid-aaaaaaaaaaaaaaaa", "").await;
    assert_eq!(n, n1, "重启后 ID 不变");
    // 服务端数据丢失：沿用 Agent 记住的 ID
    let e3 = env(true).await;
    let (n, _w3) = dial_agent_uid(e3.addr, "global-token", "pc1-renamed", "uid-aaaaaaaaaaaaaaaa", &n1).await;
    assert_eq!(n, n1, "服务端数据丢失后沿用 Agent 记住的 ID");
    let (n, _w4) = dial_agent_uid(e3.addr, "global-token", "pc-x", "uid-dddddddddddddddd", &n1).await;
    assert_ne!(n, n1, "已被占用的 ID 不能冒领");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn device_id_format() {
    assert!(hub::is_device_id("123456789"));
    assert!(!hub::is_device_id("012345678"));
    assert!(!hub::is_device_id("12345678"));
    assert_eq!(hub::normalize_id("123 456 789"), "123456789");
    assert_eq!(hub::normalize_id("123-456-789"), "123456789");
    assert_eq!(hub::normalize_id("pc 1"), "pc 1");
}

/// 多服务器节点：先绑定端口（节点地址要写进 -node-url），再起服务并启动节点互联。
async fn env_node(name: &str, peers: &[SocketAddr]) -> Env {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let peers: Vec<String> = peers.iter().map(|p| format!("ws://{p}")).collect();
    let mut args: Vec<String> = ["-agent-token", "global-token", "-admin-pass", "adminpass", "-turn-port", "0", "-cluster-key", "k3y", "-node-name", name]
        .iter()
        .map(|s| s.to_string())
        .collect();
    args.extend(["-node-url".to_string(), format!("ws://{addr}")]);
    if !peers.is_empty() {
        args.extend(["-peers".to_string(), peers.join(",")]);
    }
    let cfg = parse_args(&args).unwrap();
    let cluster = Some(Arc::new(cluster::Cluster::new(&cfg.cluster_key, &cfg.node_name, &cfg.node_url, &cfg.peers)));
    let app = Arc::new(App {
        auth: auth::Auth::new("admin", "adminpass", b"0123456789abcdef0123456789abcdef".to_vec(), false, false, Arc::new(domain::DomainStore::open(None).unwrap()), true),
        hub: hub::Hub::new(0),
        turn: None,
        cluster,
        audit: audit::AuditLog::open(None),
        cfg,
    });
    app.cluster.as_ref().unwrap().start(&app);
    install_cert_hook(&app);
    let svc = router(app.clone()).into_make_service_with_connect_info::<tls::Peer>();
    tokio::spawn(async move { axum::serve(l, svc).await.unwrap() });
    Env { addr, app }
}

async fn wait_for<F: Fn() -> bool>(what: &str, f: F) {
    for _ in 0..250 {
        if f() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("等待超时：{what}");
}

#[tokio::test(flavor = "multi_thread")]
async fn cluster_cross_node_view() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message as M;
    // A ← B ← C：C 只知道 B，经 B 得知 A 后自动连上 A
    let a = env_node("node-a", &[]).await;
    let b = env_node("node-b", &[a.addr]).await;
    let c = env_node("node-c", &[b.addr]).await;
    let ca = a.app.cluster.clone().unwrap();
    wait_for("C 经 B 得知并连上 A", || ca.peer_list().len() == 2).await;

    // 域在 A 上注册；Agent 用该域的设备注册令牌接入 C（C 向其他节点核验令牌）
    let mut owner = Client::default();
    let (code, out) = owner.post(a.addr, "/api/register", serde_json::json!({"domain": "acme", "username": "boss", "password": "password1"})).await;
    assert_eq!(code, 200, "{out}");
    let (_, info) = owner.get(a.addr, "/api/domain").await;
    let tok = info["enroll_token"].as_str().unwrap().to_string();
    assert_eq!(dial_agent(c.addr, "wrong", "x").await.0, 401);
    let pk = new_pk();
    let url = format!("ws://{}/ws/agent?token={tok}&id=pc1&name=pc1&os=linux&desktop=0&shell=1&uid=u-1234567890abcdef&pk={pk}", c.addr);
    let (mut agent, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    let hello: serde_json::Value = serde_json::from_str(agent.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(hello["type"], "hello");
    // 设备证书由域所在节点 A 代签（C 没有该域的密钥）
    let m: serde_json::Value = serde_json::from_str(agent.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    let (cl, trust) = check_cert(&m, &pk);
    assert_eq!(cl.dom, "acme");
    assert_eq!(Some(trust[0].clone()), a.app.hub.certs.public("acme"));
    assert_eq!(c.app.hub.certs.public("acme"), None);
    // 全局设备：各节点用集群密钥派生的同一把密钥签发
    let (pa, pb) = (new_pk(), new_pk());
    let (_, ma, _ga) = dial_agent_pk(a.addr, "global-token", "ga", "u-1111111111111111", &pa).await;
    let (_, mb, _gb) = dial_agent_pk(b.addr, "global-token", "gb", "u-2222222222222222", &pb).await;
    assert_eq!(check_cert(&ma.unwrap(), &pa).1, check_cert(&mb.unwrap(), &pb).1);
    let id = hello["device_id"].as_str().unwrap().to_string();
    let nodes = hello["nodes"].as_array().expect("多服务器时 hello 带上节点地址");
    assert_eq!(nodes.len(), 3, "{hello}");

    // A 上的域所有者能看到 C 上的设备（node 标明所在节点）
    let devs = wait_devices(&mut owner, a.addr, 1).await;
    assert_eq!((devs[0]["id"].as_str(), devs[0]["online"].as_bool(), devs[0]["node"].as_str(), devs[0]["domain"].as_str()), (Some(id.as_str()), Some(true), Some("node-c"), Some("acme")));
    // 别的域看不到
    let mut other = Client::default();
    assert_eq!(other.post(a.addr, "/api/register", serde_json::json!({"domain": "beta", "username": "bob", "password": "password1"})).await.0, 200);
    wait_devices(&mut other, a.addr, 0).await;
    assert!(view_first(a.addr, &other, &format!("id={id}")).await.contains("device offline"));

    // 浏览器连 A，经节点间连接控制 C 上的设备
    let mut req = tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(format!("ws://{}/ws/view?id={id}", a.addr)).unwrap();
    req.headers_mut().insert("Cookie", owner.cookie.clone().unwrap().parse().unwrap());
    let (mut view, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let first = view.next().await.unwrap().unwrap();
    assert!(first.to_text().unwrap().contains("session_info"), "{first}");
    let join = agent.next().await.unwrap().unwrap();
    assert!(join.to_text().unwrap().contains("viewer_join"), "{join}");
    assert!(join.to_text().unwrap().contains("boss"), "{join}");

    view.send(M::Text(r#"{"type":"key_down","key":"a"}"#.into())).await.unwrap();
    let m = agent.next().await.unwrap().unwrap();
    assert_eq!(m.to_text().unwrap(), r#"{"type":"key_down","key":"a"}"#);

    agent.send(M::Text(r#"{"type":"clipboard","text":"你好"}"#.into())).await.unwrap();
    let m = view.next().await.unwrap().unwrap();
    assert_eq!(m.to_text().unwrap(), r#"{"type":"clipboard","text":"你好"}"#);
    agent.send(M::Binary(vec![0xff, 0xd8, 1, 2, 3])).await.unwrap();
    let m = view.next().await.unwrap().unwrap();
    assert_eq!(m.into_data().to_vec(), vec![0xff, 0xd8, 1, 2, 3]);

    // 浏览器离开 → Agent 收到 viewer_leave 和 stop
    view.close(None).await.unwrap();
    let mut got = vec![];
    while got.len() < 2 {
        let m = tokio::time::timeout(std::time::Duration::from_secs(5), agent.next()).await.unwrap().unwrap().unwrap();
        if let Ok(t) = m.to_text() {
            got.push(t.to_string());
        }
    }
    assert!(got[0].contains("viewer_leave") && got[1].contains("\"stop\""), "{got:?}");

    // Agent 换到 A（带上原 ID），数字 ID 不变；C 上的离线记录不影响
    drop(agent);
    let (id2, _agent2) = dial_agent_uid(a.addr, &tok, "pc1", "u-1234567890abcdef", &id).await;
    assert_eq!(id2, id);
    let devs = wait_devices(&mut owner, a.addr, 1).await;
    assert_eq!(devs[0]["online"], true);
    assert!(devs[0].get("node").is_none(), "本节点设备不带 node：{}", devs[0]);
}

#[test]
fn cluster_flags_need_key() {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let c = parse_args(&s(&["-admin-pass", "p", "-cluster-key", "k", "-peers", "ws://a:8080, http://b:8080"])).unwrap();
    assert_eq!(c.peers, vec!["ws://a:8080", "http://b:8080"]);
    assert_eq!(cluster::normalize_url("http://b:8080/"), "ws://b:8080");
    assert_eq!(cluster::normalize_url("b:8080"), "ws://b:8080");
    assert_eq!(cluster::normalize_url("https://r.example.com"), "wss://r.example.com");
    let c = parse_args(&s(&["-admin-pass", "p", "-lan-url", "http://192.168.1.10:8080", "-node-scope", "both"])).unwrap();
    assert_eq!((c.lan_url.as_str(), c.node_scope.as_str()), ("http://192.168.1.10:8080", "both"));
    assert_eq!(cluster::infer_scope("ws://1.2.3.4:8080", "ws://192.168.1.10:8080", ""), "both");
    assert_eq!(cluster::infer_scope("", "ws://192.168.1.10:8080", ""), "lan");
    assert_eq!(cluster::dial_url("ws://1.2.3.4:8080", "ws://192.168.1.10:8080"), "ws://1.2.3.4:8080");
    assert_eq!(cluster::dial_url("", "ws://192.168.1.10:8080"), "ws://192.168.1.10:8080");
}

/// 未启用集群的节点（集群配置存在临时目录的 cluster.json），之后经管理后台接口启用。
async fn env_plain_node(dir: &std::path::Path) -> Env {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let args: Vec<String> = ["-agent-token", "global-token", "-admin-pass", "adminpass", "-turn-port", "0"].iter().map(|s| s.to_string()).collect();
    let cfg = parse_args(&args).unwrap();
    let c = cluster::Cluster::open(dir.join("cluster.json"), cluster::Conf::default()).unwrap();
    let app = Arc::new(App {
        auth: auth::Auth::new("admin", "adminpass", b"0123456789abcdef0123456789abcdef".to_vec(), false, false, Arc::new(domain::DomainStore::open(None).unwrap()), true),
        hub: hub::Hub::new(0),
        turn: None,
        cluster: Some(Arc::new(c)),
        audit: audit::AuditLog::open(None),
        cfg,
    });
    app.cluster.as_ref().unwrap().start(&app);
    install_cert_hook(&app);
    let svc = router(app.clone()).into_make_service_with_connect_info::<tls::Peer>();
    tokio::spawn(async move { axum::serve(l, svc).await.unwrap() });
    Env { addr, app }
}

async fn admin(addr: SocketAddr) -> Client {
    let mut c = Client::default();
    assert_eq!(c.post(addr, "/api/login", serde_json::json!({"username": "admin", "password": "adminpass"})).await.0, 200);
    c
}

async fn wait_cluster(c: &mut Client, addr: SocketAddr, what: &str, f: impl Fn(&serde_json::Value) -> bool) -> serde_json::Value {
    let mut last = serde_json::Value::Null;
    for _ in 0..250 {
        let (code, v) = c.get(addr, "/api/cluster").await;
        assert_eq!(code, 200, "{v}");
        if f(&v) {
            return v;
        }
        last = v;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("等待超时：{what}：{last}");
}

#[tokio::test(flavor = "multi_thread")]
async fn cluster_admin_api() {
    let tmp = std::env::temp_dir().join(format!("rdesk-cl-{}", domain::rand_token(6)));
    let (da, db) = (tmp.join("a"), tmp.join("b"));
    std::fs::create_dir_all(&da).unwrap();
    std::fs::create_dir_all(&db).unwrap();
    let a = env_plain_node(&da).await;
    let b = env_plain_node(&db).await;
    let (mut ca, mut cb) = (admin(a.addr).await, admin(b.addr).await);

    // 默认未启用：/ws/node 拒绝，hello 不带 nodes（旧逻辑不变）
    let (code, v) = ca.get(a.addr, "/api/cluster").await;
    assert_eq!((code, v["enabled"].as_bool()), (200, Some(false)), "{v}");
    assert!(tokio_tungstenite::connect_async(format!("ws://{}/ws/node?key=", a.addr)).await.is_err());
    let (_, mut ag) = dial_agent_uid(b.addr, "global-token", "pc9", "u-abcdefabcdefabcdef", "").await;
    let _ = &mut ag;

    // 域成员不能管理集群
    let mut owner = Client::default();
    assert_eq!(owner.post(a.addr, "/api/register", serde_json::json!({"domain": "acme", "username": "boss", "password": "password1"})).await.0, 200);
    assert_eq!(owner.get(a.addr, "/api/cluster").await.0, 403);
    assert_eq!(owner.post(a.addr, "/api/cluster", serde_json::json!({"enabled": true})).await.0, 403);

    // A 启用（密钥自动生成），B 用同一密钥启用并添加 A 为种子节点
    let (code, v) = ca.post(a.addr, "/api/cluster", serde_json::json!({"enabled": true, "name": "节点A", "url": format!("http://{}", a.addr)})).await;
    assert_eq!(code, 200, "{v}");
    let key = v["key"].as_str().unwrap().to_string();
    assert!(key.len() >= 16 && v["enabled"] == true && v["url"] == format!("ws://{}", a.addr), "{v}");
    let saved: serde_json::Value = serde_json::from_slice(&std::fs::read(da.join("cluster.json")).unwrap()).unwrap();
    assert_eq!(saved["key"], key.as_str(), "配置写入 cluster.json");
    assert_eq!(cb.post(b.addr, "/api/cluster", serde_json::json!({"enabled": true, "key": "short"})).await.0, 400);
    let (code, _) = cb.post(b.addr, "/api/cluster", serde_json::json!({"enabled": true, "key": key, "name": "节点B", "url": format!("ws://{}", b.addr)})).await;
    assert_eq!(code, 200);
    assert_eq!(cb.post(b.addr, "/api/cluster/peers", serde_json::json!({"url": "bad url"})).await.0, 400);
    assert_eq!(cb.post(b.addr, "/api/cluster/peers", serde_json::json!({"url": format!("ws://{}", b.addr)})).await.0, 400, "不能添加自己");
    let (code, _) = cb.post(b.addr, "/api/cluster/peers", serde_json::json!({"url": format!("http://{}/", a.addr)})).await;
    assert_eq!(code, 200);
    let v = wait_cluster(&mut ca, a.addr, "A 看到 B 已连接", |v| v["peers"].as_array().unwrap().iter().any(|p| p["connected"] == true && p["name"] == "节点B" && p["devices"] == 1)).await;
    assert_eq!(v["peers"][0]["configured"], false, "{v}");
    let v = wait_cluster(&mut cb, b.addr, "B 上 A 显示为手动添加且已连接", |v| v["peers"].as_array().unwrap().iter().any(|p| p["connected"] == true && p["configured"] == true && p["name"] == "节点A")).await;
    assert_eq!(v["peers"].as_array().unwrap().len(), 1, "同一节点只显示一行：{v}");
    let devs = wait_devices(&mut ca, a.addr, 1).await;
    assert_eq!(devs[0]["node"], "节点B");

    // 改节点名：立即重连并生效
    assert_eq!(cb.post(b.addr, "/api/cluster", serde_json::json!({"enabled": true, "key": "", "name": "节点B2", "url": format!("ws://{}", b.addr)})).await.0, 200);
    wait_cluster(&mut ca, a.addr, "A 看到新名称", |v| v["peers"].as_array().unwrap().iter().any(|p| p["connected"] == true && p["name"] == "节点B2")).await;

    // 移除种子节点：断开，A 上不再有 B 的设备
    let (code, v) = cb.post(b.addr, "/api/cluster/peers/remove", serde_json::json!({"url": format!("ws://{}", a.addr)})).await;
    assert_eq!(code, 200, "{v}");
    wait_cluster(&mut ca, a.addr, "A 上 B 已断开", |v| v["peers"].as_array().unwrap().is_empty()).await;
    wait_devices(&mut ca, a.addr, 0).await;

    // 密钥不一致：显示原因
    assert_eq!(cb.post(b.addr, "/api/cluster", serde_json::json!({"enabled": true, "key": "another-key-123", "name": "节点B2", "url": format!("ws://{}", b.addr)})).await.0, 200);
    assert_eq!(cb.post(b.addr, "/api/cluster/peers", serde_json::json!({"url": format!("ws://{}", a.addr)})).await.0, 200);
    wait_cluster(&mut cb, b.addr, "显示密钥不一致", |v| v["peers"][0]["error"] == "集群密钥不一致").await;

    // 停用：/ws/node 拒绝，配置里种子节点保留
    let (code, v) = ca.post(a.addr, "/api/cluster", serde_json::json!({"enabled": false, "name": "节点A", "url": format!("ws://{}", a.addr)})).await;
    assert_eq!((code, v["enabled"].as_bool(), v["key"].as_str()), (200, Some(false), Some("")), "{v}");
    assert!(tokio_tungstenite::connect_async(format!("ws://{}/ws/node?key={key}", a.addr)).await.is_err());
    let _ = std::fs::remove_dir_all(&tmp);
}

/// 色境样式与脚本不用登录也能取到（登录页要用），其它网页文件仍需登录
#[tokio::test(flavor = "multi_thread")]
async fn theme_files_public() {
    let e = env(false).await;
    let mut c = Client::default();
    assert_eq!(c.get(e.addr, "/theme/realms.css").await.0, 200);
    assert_eq!(c.get(e.addr, "/theme/realm.js").await.0, 200);
    assert_ne!(c.get(e.addr, "/vendor/xterm.js").await.0, 200);
}

/// 后台修改用户名和密码：系统管理员与域成员；须验证当前密码，旧会话失效，当前会话换新 Cookie。
#[tokio::test]
async fn http_account_update() {
    use serde_json::json;
    let e = env(true).await;
    let a = e.addr;
    let mut sys = Client::default();
    assert_eq!(sys.post(a, "/api/login", json!({"username": "admin", "password": "adminpass"})).await.0, 200);
    let mut sys_other = Client::default();
    sys_other.post(a, "/api/login", json!({"username": "admin", "password": "adminpass"})).await;
    // 当前密码错误 / 无修改内容 / 新密码过短
    assert_eq!(sys.post(a, "/api/account", json!({"old": "nope", "username": "root"})).await.0, 403);
    assert_eq!(sys.post(a, "/api/account", json!({"old": "adminpass", "username": "admin"})).await.0, 400);
    assert_eq!(sys.post(a, "/api/account", json!({"old": "adminpass", "password": "short"})).await.0, 400);
    assert_eq!(sys.get(a, "/api/account").await.0, 405);
    // 同时改用户名和密码
    let (code, out) = sys.post(a, "/api/account", json!({"old": "adminpass", "username": "root", "password": "newadminpass"})).await;
    assert_eq!(code, 200, "{out}");
    assert_eq!(out["user"], "root");
    let (code, me) = sys.get(a, "/api/me").await;
    assert_eq!((code, me["user"].as_str(), me["role"].as_str()), (200, Some("root"), Some("system")));
    assert_eq!(sys_other.get(a, "/api/me").await.0, 401, "其他旧会话应失效");
    assert_eq!(Client::default().post(a, "/api/login", json!({"username": "admin", "password": "adminpass"})).await.0, 401);
    assert_eq!(Client::default().post(a, "/api/login", json!({"username": "root", "password": "newadminpass"})).await.0, 200);
    // 只改密码
    assert_eq!(sys.post(a, "/api/account", json!({"old": "newadminpass", "password": "thirdpass1"})).await.0, 200);
    assert_eq!(sys.get(a, "/api/me").await.0, 200);
    assert_eq!(Client::default().post(a, "/api/login", json!({"username": "root", "password": "thirdpass1"})).await.0, 200);

    // 域成员改名改密码
    let mut owner = Client::default();
    owner.post(a, "/api/register", json!({"domain": "acme", "username": "boss", "password": "password1"})).await;
    let mut owner2 = Client::default();
    owner2.post(a, "/api/login", json!({"domain": "acme", "username": "boss", "password": "password1"})).await;
    let (code, out) = owner.post(a, "/api/account", json!({"old": "password1", "username": "chief", "password": "password2"})).await;
    assert_eq!(code, 200, "{out}");
    let (_, me) = owner.get(a, "/api/me").await;
    assert_eq!((me["user"].as_str(), me["role"].as_str()), (Some("chief"), Some("owner")));
    assert_eq!(owner2.get(a, "/api/me").await.0, 401);
    assert_eq!(owner.get(a, "/api/domain").await.0, 200);
    assert_eq!(Client::default().post(a, "/api/login", json!({"domain": "acme", "username": "chief", "password": "password2"})).await.0, 200);
    // 只改密码，旧会话也失效
    let mut owner3 = Client::default();
    owner3.post(a, "/api/login", json!({"domain": "acme", "username": "chief", "password": "password2"})).await;
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert_eq!(owner.post(a, "/api/account", json!({"old": "password2", "password": "password3"})).await.0, 200);
    assert_eq!(owner.get(a, "/api/me").await.0, 200);
    assert_eq!(owner3.get(a, "/api/me").await.0, 401);
}

/// 兑换加入码（与客户端 desktop::redeem_join 相同的请求；服务端单独构建时没有客户端代码）
async fn redeem(a: SocketAddr, code: &str) -> Result<serde_json::Value, u16> {
    use futures_util::StreamExt;
    match tokio_tungstenite::connect_async(format!("ws://{a}/ws/join?code={code}")).await {
        Ok((mut ws, _)) => match ws.next().await {
            Some(Ok(tokio_tungstenite::tungstenite::Message::Text(t))) => Ok(serde_json::from_str(&t).unwrap()),
            m => panic!("{m:?}"),
        },
        Err(tokio_tungstenite::tungstenite::Error::Http(r)) => Err(r.status().as_u16()),
        Err(e) => panic!("{e}"),
    }
}

#[tokio::test]
async fn device_join_codes() {
    use serde_json::json;
    let e = env(true).await;
    let a = e.addr;
    let mut owner = Client::default();
    owner.post(a, "/api/register", json!({"domain": "acme", "name": "Acme 公司", "username": "boss", "password": "password1"})).await;
    let (code, out) = owner.post(a, "/api/domain/joincodes", json!({"hours": 24, "uses": 1})).await;
    assert_eq!(code, 200, "{out}");
    let jc = out["code"].as_str().unwrap().to_string();
    let (_, info) = owner.get(a, "/api/domain").await;
    assert_eq!(info["join_codes"].as_array().unwrap().len(), 1, "{info}");

    // 加入链接说明页（公开）
    let (code, _) = Client::default().get(a, &format!("/join/{jc}")).await;
    assert_eq!(code, 200);
    // 不是 WebSocket 升级的请求不消耗加入码
    assert_ne!(Client::default().get(a, &format!("/ws/join?code={jc}")).await.0, 101);

    // 客户端兑换：拿到域设备注册令牌，再用它接入
    let j = redeem(a, &jc).await.unwrap();
    assert_eq!(j["type"], "joined");
    assert_eq!((j["domain"].as_str().unwrap(), j["name"].as_str().unwrap()), ("acme", "Acme 公司"));
    assert_eq!(j["token"], info["enroll_token"]);
    let (st, _ws) = dial_agent(a, j["token"].as_str().unwrap(), "pc1").await;
    assert_eq!(st, 101);

    // 用过一次即失效
    assert_eq!(redeem(a, &jc).await.unwrap_err(), 401);
    let (_, info) = owner.get(a, "/api/domain").await;
    assert!(info["join_codes"].as_array().is_none_or(|v| v.is_empty()), "{info}");

    // 作废
    let (_, out) = owner.post(a, "/api/domain/joincodes", json!({"hours": 24, "uses": 5})).await;
    assert_eq!(owner.post(a, "/api/domain/joincodes/revoke", json!({"id": out["id"]})).await.0, 200);
    assert_eq!(redeem(a, out["code"].as_str().unwrap()).await.unwrap_err(), 401);

    // 未登录不能生成
    assert_eq!(Client::default().post(a, "/api/domain/joincodes", json!({})).await.0, 401);
    // 客户端的兑换代码与服务端对得上
    #[cfg(feature = "agent")]
    {
        let (_, out) = owner.post(a, "/api/domain/joincodes", json!({"hours": 24, "uses": 1})).await;
        let link = format!("http://{a}/join/{}", out["code"].as_str().unwrap());
        let (srv, code) = crate::desktop::parse_join(&link).unwrap();
        let j = crate::desktop::redeem_join(&srv.unwrap(), &code).await.unwrap();
        assert_eq!(j.domain, "acme");
        let err = crate::desktop::redeem_join(&format!("ws://{a}"), &code).await.unwrap_err().to_string();
        assert!(err.contains("无效"), "{err}");
    }
}

async fn next_json(ws: &mut AgentWs) -> serde_json::Value {
    use futures_util::StreamExt;
    match tokio::time::timeout(std::time::Duration::from_secs(10), ws.next()).await {
        Ok(Some(Ok(tokio_tungstenite::tungstenite::Message::Text(t)))) => serde_json::from_str(&t).unwrap(),
        m => panic!("{m:?}"),
    }
}

#[tokio::test]
async fn device_join_requests() {
    use serde_json::json;
    use tokio_tungstenite::tungstenite::Error as WsErr;
    let e = env(true).await;
    let a = e.addr;
    let mut owner = Client::default();
    owner.post(a, "/api/register", json!({"domain": "acme", "name": "Acme 公司", "username": "boss", "password": "password1"})).await;
    // 域不存在 → 404
    match tokio_tungstenite::connect_async(format!("ws://{a}/ws/apply?domain=nope&host=pc")).await {
        Err(WsErr::Http(r)) => assert_eq!(r.status().as_u16(), 404),
        r => panic!("{:?}", r.map(|_| ())),
    }
    // 提交申请，拿到 rid/secret 后断开
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{a}/ws/apply?domain=acme&name=%E8%B4%A2%E5%8A%A1&host=pc1&os=windows")).await.unwrap();
    let p = next_json(&mut ws).await;
    assert_eq!(p["type"], "pending", "{p}");
    let (rid, sec) = (p["rid"].as_str().unwrap().to_string(), p["secret"].as_str().unwrap().to_string());
    drop(ws);
    let (_, info) = owner.get(a, "/api/domain").await;
    let reqs = info["join_requests"].as_array().unwrap();
    assert_eq!((reqs.len(), reqs[0]["name"].as_str().unwrap(), reqs[0]["ip"].as_str().unwrap()), (1, "财务", "127.0.0.1"), "{info}");
    // 续等，期间管理员批准 → 收到令牌
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{a}/ws/apply?domain=acme&rid={rid}&secret={sec}")).await.unwrap();
    assert_eq!(owner.post(a, "/api/domain/requests/approve", json!({"id": rid})).await.0, 200);
    let j = next_json(&mut ws).await;
    assert_eq!(j["type"], "joined", "{j}");
    assert_eq!(j["token"], info["enroll_token"]);
    // 结果已取走：再查按拒绝处理
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{a}/ws/apply?domain=acme&rid={rid}&secret={sec}")).await.unwrap();
    assert_eq!(next_json(&mut ws).await["type"], "rejected");
    // 拒绝
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{a}/ws/apply?domain=acme&host=pc2")).await.unwrap();
    let p = next_json(&mut ws).await;
    assert_eq!(owner.post(a, "/api/domain/requests/reject", json!({"id": p["rid"]})).await.0, 200);
    assert_eq!(next_json(&mut ws).await["type"], "rejected");
    assert_eq!(owner.post(a, "/api/domain/requests/approve", json!({"id": p["rid"]})).await.0, 404);
    // 客户端代码：提交申请 → 后台批准 → 拿到令牌
    #[cfg(feature = "agent")]
    {
        let ap = crate::desktop::submit_apply(&format!("ws://{a}"), "acme", "pc3").await.unwrap();
        assert_eq!(owner.post(a, "/api/domain/requests/approve", json!({"id": ap.rid})).await.0, 200);
        let err = crate::desktop::submit_apply(&format!("ws://{a}"), "nope", "pc4").await.unwrap_err().to_string();
        assert!(err.contains("找不到"), "{err}");
    }
}

// ---------- 设备 ID + 访问密码 ----------

/// 模拟支持访问密码的新版 Agent：用 pwauth 应答认证，其余消息交给返回的通道。返回数字 ID、密码设置与收到的消息。
#[cfg(feature = "agent")]
async fn pw_agent(addr: SocketAddr, token: &str, host: &str) -> (String, Arc<crate::pwauth::Pw>, tokio::sync::mpsc::UnboundedReceiver<serde_json::Value>) {
    use futures_util::{SinkExt, StreamExt};
    let url = format!("ws://{addr}/ws/agent?token={token}&id={host}&name={host}&os=linux&desktop=0&shell=1&uid=u-{host}-0000000000&pw=1");
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    let hello: serde_json::Value = serde_json::from_str(ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    let id = hello["device_id"].as_str().unwrap().to_string();
    let pw = Arc::new(crate::pwauth::Pw::load(None));
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let p = pw.clone();
    tokio::spawn(async move {
        let mut r = crate::pwauth::Responder::default();
        while let Some(Ok(m)) = ws.next().await {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(m.to_text().unwrap_or("")) else { continue };
            if v["type"].as_str().unwrap_or("").starts_with("pw_") {
                if let (Some(reply), _) = r.handle(&p, &v) {
                    ws.send(tokio_tungstenite::tungstenite::Message::Text(reply.to_string())).await.unwrap();
                }
                continue;
            }
            if v["type"] == "echo_me" {
                ws.send(tokio_tungstenite::tungstenite::Message::Text(r#"{"type":"echo"}"#.into())).await.unwrap();
            }
            let _ = tx.send(v);
        }
    });
    (id, pw, rx)
}

#[cfg(feature = "agent")]
async fn next_of(rx: &mut tokio::sync::mpsc::UnboundedReceiver<serde_json::Value>, ty: &str) -> serde_json::Value {
    loop {
        let v = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv()).await.expect("等待 Agent 消息超时").unwrap();
        if v["type"] == ty {
            return v;
        }
    }
}

#[cfg(feature = "agent")]
#[tokio::test(flavor = "multi_thread")]
async fn password_view() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message as M;
    let e = env(true).await;
    let a = e.addr;
    let srv = format!("ws://{a}");
    // 两个不同的域：beta 的设备用 acme 设备的 ID + 密码连接（不需要后台账号）
    let mut owner = Client::default();
    assert_eq!(owner.post(a, "/api/register", serde_json::json!({"domain": "acme", "username": "boss", "password": "password1"})).await.0, 200);
    let (_, d) = owner.get(a, "/api/domain").await;
    let tok = d["enroll_token"].as_str().unwrap().to_string();
    let (id, pw, mut rx) = pw_agent(a, &tok, "target").await;

    // 永久密码
    pw.set_perm(Some("long-term-pass")).unwrap();
    let crate::pwauth::Dialed { mut ws, kind, ice } = crate::pwauth::dial(&srv, &id, "long-term-pass", "laptop").await.unwrap();
    assert!(ice.is_array(), "{ice}");
    assert_eq!(kind, crate::pwauth::Kind::Perm);
    let first: serde_json::Value = serde_json::from_str(ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(first["type"], "session_info", "{first}");
    let join = next_of(&mut rx, "viewer_join").await;
    assert_eq!(join["user"], "laptop（访问密码）");
    // 认证后与普通查看会话相同：双向转发
    ws.send(M::Text(r#"{"type":"echo_me"}"#.into())).await.unwrap();
    next_of(&mut rx, "echo_me").await;
    let echo = ws.next().await.unwrap().unwrap();
    assert_eq!(echo.to_text().unwrap(), r#"{"type":"echo"}"#);
    // 后台的活动会话里能看到
    let (_, sess) = owner.get(a, "/api/sessions").await;
    assert_eq!(sess[0]["user"], "laptop（访问密码）", "{sess}");
    drop(ws);
    next_of(&mut rx, "viewer_leave").await;

    // 临时密码（不分大小写）
    let t = pw.temp().to_lowercase();
    let d = crate::pwauth::dial(&srv, &id, &t, "").await.unwrap();
    assert_eq!(d.kind, crate::pwauth::Kind::Temp);
    assert_eq!(next_of(&mut rx, "viewer_join").await["user"], "访客（访问密码）");

    // 错误密码、不存在的 ID
    assert_eq!(crate::pwauth::dial(&srv, &id, "wrong-pass", "x").await.err().unwrap(), "ID 或密码错误");
    assert!(crate::pwauth::dial(&srv, "999999999", "x", "x").await.err().unwrap().contains("不在线"));

    // 旧版 Agent（不带 pw=1）：提示升级，不给它发 pw_* 消息
    let (old_id, mut old) = dial_agent_uid(a, &tok, "old", "u-old-00000000000000", "").await;
    assert!(crate::pwauth::dial(&srv, &old_id, "x", "x").await.err().unwrap().contains("版本较旧"));
    let quiet = tokio::time::timeout(std::time::Duration::from_millis(200), old.next()).await;
    assert!(quiet.is_err(), "旧版 Agent 不应收到消息：{quiet:?}");

    // 服务器按来源 IP 限速：失败过多 → 429
    for _ in 0..12 {
        let _ = crate::pwauth::dial(&srv, "999999999", "x", "x").await;
    }
    assert!(crate::pwauth::dial(&srv, &id, &pw.temp(), "x").await.err().unwrap().contains("次数过多"));
}

#[cfg(feature = "agent")]
#[tokio::test(flavor = "multi_thread")]
async fn password_view_cross_node() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message as M;
    let a = env_node("node-a", &[]).await;
    let b = env_node("node-b", &[a.addr]).await;
    let (id, pw, mut rx) = pw_agent(b.addr, "global-token", "far").await;
    wait_for("A 知道 B 上的设备", || a.app.cluster.as_ref().unwrap().find(&id).is_some_and(|(_, d)| d.pw)).await;
    // 查看端连 A，设备在 B：认证与会话都经节点间连接转发
    let crate::pwauth::Dialed { mut ws, kind, .. } = crate::pwauth::dial(&format!("ws://{}", a.addr), &id, &pw.temp(), "laptop").await.unwrap();
    assert_eq!(kind, crate::pwauth::Kind::Temp);
    let first = ws.next().await.unwrap().unwrap();
    assert!(first.to_text().unwrap().contains("session_info"), "{first}");
    next_of(&mut rx, "viewer_join").await;
    ws.send(M::Text(r#"{"type":"echo_me"}"#.into())).await.unwrap();
    next_of(&mut rx, "echo_me").await;
    assert_eq!(ws.next().await.unwrap().unwrap().to_text().unwrap(), r#"{"type":"echo"}"#);
    assert_eq!(crate::pwauth::dial(&format!("ws://{}", a.addr), &id, "nope-nope", "x").await.err().unwrap(), "ID 或密码错误");
}

/// 设备分组与备注持久化接口 + PWA 静态资源免登录访问
#[tokio::test(flavor = "multi_thread")]
async fn device_meta_and_pwa_routes() {
    use serde_json::json;
    let e = env(true).await;
    let mut anon = Client::default();
    assert_eq!(anon.get(e.addr, "/manifest.json").await.0, 200);
    assert_eq!(anon.get(e.addr, "/icon.svg").await.0, 200);
    assert_eq!(anon.get(e.addr, "/sw.js").await.0, 200);

    let mut sys = admin(e.addr).await;
    let (id, _ag) = dial_agent_uid(e.addr, "global-token", "srv-01", "u-meta-test-1234567890", "").await;
    wait_devices(&mut sys, e.addr, 1).await;
    let (code, v) = sys
        .post(e.addr, "/api/devices/meta", json!({"id": id, "group": "核心机房", "note": "主库节点"}))
        .await;
    assert_eq!(code, 200, "{v}");
    let (_, list) = sys.get(e.addr, "/api/devices").await;
    assert_eq!(list[0]["group"], "核心机房");
    assert_eq!(list[0]["note"], "主库节点");
}

/// 集群域数据跨节点同步：在节点 A 注册的域与账号自动同步到节点 B，域成员可直接登录节点 B
#[tokio::test(flavor = "multi_thread")]
async fn cluster_domain_replication() {
    use serde_json::json;
    let a = env_node("node-a", &[]).await;
    let b = env_node("node-b", &[a.addr]).await;
    let mut owner_a = Client::default();
    let (code, v) = owner_a
        .post(a.addr, "/api/register", json!({"domain": "syncdom", "name": "同步团队", "username": "alice", "password": "password123"}))
        .await;
    assert_eq!(code, 200, "{v}");
    wait_for("节点 B 同步到 syncdom 域", || b.app.auth.domains.exists("syncdom")).await;
    let mut owner_b = Client::default();
    let (code, v) = owner_b
        .post(b.addr, "/api/login", json!({"domain": "syncdom", "username": "alice", "password": "password123"}))
        .await;
    assert_eq!(code, 200, "节点 B 应能独立完成域成员登录：{v}");
    let (code, me) = owner_b.get(b.addr, "/api/me").await;
    assert_eq!((code, me["domain"].as_str(), me["user"].as_str()), (200, Some("syncdom"), Some("alice")));
    // 在节点 A 删除域：通过墓碑同步到节点 B，节点 B 也应删除该域
    let mut sys_a = admin(a.addr).await;
    assert_eq!(sys_a.post(a.addr, "/api/domains/delete", json!({"id": "syncdom"})).await.0, 200);
    wait_for("节点 B 同步删除 syncdom 域", || !b.app.auth.domains.exists("syncdom")).await;
    // 审计日志接口校验
    let (code, logs) = sys_a.get(a.addr, "/api/audit?limit=10").await;
    assert_eq!(code, 200, "{logs}");
}

/// /api/ping 免登录，并带跨域头，供浏览器从公网页探测局域网入口。
#[tokio::test]
async fn ping_is_public_with_cors() {
    let e = env(false).await;
    let mut s = tokio::net::TcpStream::connect(e.addr).await.unwrap();
    let req = format!("GET /api/ping HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", e.addr);
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(text.to_ascii_lowercase().contains("access-control-allow-origin: *"), "{text}");
    assert!(text.contains("\"product\":\"rdesk\"") || text.contains("\"product\": \"rdesk\""), "{text}");
}

/// 集群节点公布局域网地址后，hello.nodes 同时带上公网与局域网入口，并附带 node_paths。
#[tokio::test(flavor = "multi_thread")]
async fn cluster_advertises_lan_and_wan_paths() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let lan = format!("ws://192.168.9.10:{}", addr.port());
    let wan = format!("ws://{addr}");
    let args: Vec<String> = [
        "-agent-token", "global-token", "-admin-pass", "adminpass", "-turn-port", "0",
        "-cluster-key", "k3y", "-node-name", "office", "-node-url", &wan, "-lan-url", &lan, "-node-scope", "both",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let cfg = parse_args(&args).unwrap();
    let path = std::env::temp_dir().join(format!("rdesk-lanwan-{}.json", domain::rand_token(6)));
    let cluster = Some(Arc::new(cluster::Cluster::open(
        path.clone(),
        cluster::Conf {
            key: cfg.cluster_key.clone(),
            name: cfg.node_name.clone(),
            url: cfg.node_url.clone(),
            lan_url: cfg.lan_url.clone(),
            scope: cfg.node_scope.clone(),
            peers: vec![],
        },
    ).unwrap()));
    let app = Arc::new(App {
        auth: auth::Auth::new("admin", "adminpass", b"0123456789abcdef0123456789abcdef".to_vec(), false, false, Arc::new(domain::DomainStore::open(None).unwrap()), true),
        hub: hub::Hub::new(0),
        turn: None,
        cluster,
        audit: audit::AuditLog::open(None),
        cfg,
    });
    app.cluster.as_ref().unwrap().start(&app);
    install_cert_hook(&app);
    let svc = router(app.clone()).into_make_service_with_connect_info::<tls::Peer>();
    tokio::spawn(async move { axum::serve(l, svc).await.unwrap() });

    use futures_util::StreamExt;
    let url = format!("ws://{addr}/ws/agent?token=global-token&id=lanpc2&name=lanpc2&os=linux&desktop=0&shell=1&uid=u-bbbbbbbbbbbbbbbb");
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    let hello: serde_json::Value = serde_json::from_str(ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    let nodes: Vec<&str> = hello["nodes"].as_array().unwrap().iter().filter_map(|x| x.as_str()).collect();
    assert!(nodes.iter().any(|n| *n == wan), "{hello}");
    assert!(nodes.iter().any(|n| *n == lan), "{hello}");
    let paths = hello["node_paths"].as_array().expect("新版 hello 带 node_paths");
    assert_eq!(paths[0]["lan_url"], lan, "{hello}");
    assert_eq!(paths[0]["url"], wan, "{hello}");
    assert_eq!(paths[0]["scope"], "both", "{hello}");

    let mut admin = Client::default();
    assert_eq!(admin.post(addr, "/api/login", serde_json::json!({"username": "admin", "password": "adminpass"})).await.0, 200);
    let (code, p) = admin.get(addr, "/api/paths").await;
    assert_eq!(code, 200, "{p}");
    assert!(p["lan_urls"].as_array().unwrap().iter().any(|x| x.as_str() == Some(lan.as_str())), "{p}");
    let (code, cl) = admin.get(addr, "/api/cluster").await;
    assert_eq!(code, 200, "{cl}");
    assert_eq!(cl["lan_url"], lan);
    assert_eq!(cl["scope"], "both");
    let _ = std::fs::remove_file(path);
}
