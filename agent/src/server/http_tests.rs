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
        hub: hub::Hub::new(0),
        turn: None,
        cfg,
    });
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
