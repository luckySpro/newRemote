//! 内置服务端：`rdesk-agent server ...`
//! 设备中心（Agent 注册与在线表）、管理后台（内嵌网页）、信令转发、STUN/TURN、登录。
//! 命令行参数、环境变量、HTTP/WS 路径与消息协议与原 Go 版 rdesk-server 保持一致。

mod auth;
mod hub;
mod util;
mod web;

use axum::{
    extract::{ConnectInfo, Query, State, WebSocketUpgrade},
    http::{header, HeaderMap, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::{any, get, post},
    Json, Router,
};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

pub struct Config {
    pub addr: String,
    pub agent_token: String,
    pub admin_user: String,
    pub admin_pass: String,
    pub no_auth: bool,
    pub turn_port: u16,
    pub public_ip: String,
    pub relay_ports: String,
    pub public_host: String,
    pub tls_cert: String,
    pub tls_key: String,
}

fn env(k: &str, def: &str) -> String {
    std::env::var(k)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| def.to_string())
}

const USAGE: &str = "用法：rdesk-agent server [参数]
  -addr :8080            HTTP 监听地址（RDESK_ADDR）
  -agent-token 令牌      Agent 注册令牌（RDESK_AGENT_TOKEN，必填）
  -admin-user admin      后台用户名（RDESK_ADMIN_USER）
  -admin-pass 密码       后台密码（RDESK_ADMIN_PASS，必填，除非 -no-auth）
  -no-auth               关闭后台登录（仅限测试！RDESK_NO_AUTH=1）
  -turn-port 3478        内置 STUN/TURN 的 UDP 端口，0 表示关闭（RDESK_TURN_PORT）
  -public-ip IP          TURN 中继对外公网 IP（云主机 NAT 后面时必填，RDESK_PUBLIC_IP）
  -relay-ports 49160-49200  TURN 中继 UDP 端口范围（RDESK_RELAY_PORTS）
  -public-host 主机名    浏览器访问 TURN 用的主机名，默认取请求的 Host（RDESK_PUBLIC_HOST）
  -tls-cert / -tls-key   TLS 证书与私钥（可选，RDESK_TLS_CERT / RDESK_TLS_KEY）";

/// 解析参数：兼容 Go flag 风格（-name value、-name=value、--name value，布尔量可单独出现）。
pub fn parse_args(raw: &[String]) -> Result<Config, String> {
    let mut c = Config {
        addr: env("RDESK_ADDR", ":8080"),
        agent_token: env("RDESK_AGENT_TOKEN", ""),
        admin_user: env("RDESK_ADMIN_USER", "admin"),
        admin_pass: env("RDESK_ADMIN_PASS", ""),
        no_auth: std::env::var("RDESK_NO_AUTH").as_deref() == Ok("1"),
        turn_port: env("RDESK_TURN_PORT", "3478").parse().unwrap_or(3478),
        public_ip: env("RDESK_PUBLIC_IP", ""),
        relay_ports: env("RDESK_RELAY_PORTS", "49160-49200"),
        public_host: env("RDESK_PUBLIC_HOST", ""),
        tls_cert: env("RDESK_TLS_CERT", ""),
        tls_key: env("RDESK_TLS_KEY", ""),
    };
    let mut it = raw.iter();
    while let Some(a) = it.next() {
        let name = a.trim_start_matches('-');
        if name.len() == a.len() {
            return Err(format!("无法识别的参数 {a}"));
        }
        let (name, inline) = match name.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (name, None),
        };
        if name == "h" || name == "help" {
            return Err(String::new());
        }
        if name == "no-auth" {
            c.no_auth = inline.map(|v| v != "false" && v != "0").unwrap_or(true);
            continue;
        }
        let v = match inline {
            Some(v) => v,
            None => it
                .next()
                .cloned()
                .ok_or_else(|| format!("参数 -{name} 缺少取值"))?,
        };
        match name {
            "addr" => c.addr = v,
            "agent-token" => c.agent_token = v,
            "admin-user" => c.admin_user = v,
            "admin-pass" => c.admin_pass = v,
            "turn-port" => {
                c.turn_port = v.parse().map_err(|_| format!("无效的 -turn-port：{v}"))?
            }
            "public-ip" => c.public_ip = v,
            "relay-ports" => c.relay_ports = v,
            "public-host" => c.public_host = v,
            "tls-cert" => c.tls_cert = v,
            "tls-key" => c.tls_key = v,
            _ => return Err(format!("未知参数 -{name}")),
        }
    }
    if c.agent_token.is_empty() || (c.admin_pass.is_empty() && !c.no_auth) {
        return Err("必须设置 -agent-token 和 -admin-pass（或环境变量 RDESK_AGENT_TOKEN / RDESK_ADMIN_PASS）".into());
    }
    Ok(c)
}

/// Go 的 ":8080" 写法表示监听所有地址。
fn listen_addr(addr: &str) -> String {
    if addr.starts_with(':') {
        format!("0.0.0.0{addr}")
    } else {
        addr.to_string()
    }
}

pub struct App {
    pub cfg: Config,
    pub auth: auth::Auth,
    pub hub: hub::Hub,
}

type Shared = State<Arc<App>>;

pub fn router(app: Arc<App>) -> Router {
    // 需要登录的部分：网页、设备列表、ICE、登出、查看端 WebSocket
    let admin = Router::new()
        .route("/api/devices", get(api_devices))
        .route("/api/ice", get(api_ice))
        .route("/api/logout", any(auth::handle_logout))
        .route("/ws/view", get(ws_view))
        .fallback(web::serve)
        .layer(middleware::from_fn_with_state(app.clone(), auth::require));

    Router::new()
        .route("/ws/agent", get(ws_agent))
        .route(
            "/api/login",
            post(auth::handle_login).fallback(method_not_allowed),
        )
        .route("/login.html", get(web::serve))
        .merge(admin)
        .with_state(app)
}

pub async fn run(raw: &[String]) -> i32 {
    let cfg = match parse_args(raw) {
        Ok(c) => c,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("{e}");
            }
            eprintln!("{USAGE}");
            return 2;
        }
    };
    if !cfg.tls_cert.is_empty() {
        eprintln!("TLS 尚未在 Rust 服务端实现（计划阶段 3）；请暂用反向代理");
        return 2;
    }
    let mut secret = [0u8; 32];
    getrandom::getrandom(&mut secret).expect("系统随机数不可用");
    if cfg.no_auth {
        eprintln!(
            "⚠️  已关闭后台登录（-no-auth）：同一网络内任何人都能查看和控制设备，仅限测试使用"
        );
    }
    let addr = listen_addr(&cfg.addr);
    let app = Arc::new(App {
        auth: auth::Auth::new(
            &cfg.admin_user,
            &cfg.admin_pass,
            secret.to_vec(),
            cfg.no_auth,
        ),
        hub: hub::Hub::new(cfg.turn_port),
        cfg,
    });
    let listener = match tokio::net::TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("监听 {addr} 失败：{e}");
            return 1;
        }
    };
    println!("rdesk-server listening on {addr}");
    let svc = router(app).into_make_service_with_connect_info::<SocketAddr>();
    if let Err(e) = axum::serve(listener, svc).await {
        eprintln!("服务退出：{e}");
        return 1;
    }
    0
}

async fn method_not_allowed() -> Response {
    (StatusCode::METHOD_NOT_ALLOWED, "method not allowed").into_response()
}

async fn api_devices(State(app): Shared) -> impl IntoResponse {
    Json(app.hub.list())
}

async fn api_ice(State(_app): Shared, _headers: HeaderMap) -> impl IntoResponse {
    // 阶段 3 接入 TURN 后签发临时凭证；目前只返回空列表，浏览器走 host/srflx 候选
    (
        [(header::CONTENT_TYPE, "application/json")],
        r#"{"iceServers":[]}"#,
    )
}

async fn ws_agent(
    State(app): Shared,
    Query(q): Query<HashMap<String, String>>,
    ws: WebSocketUpgrade,
) -> Response {
    let token = q.get("token").map(String::as_str).unwrap_or("");
    if !util::ct_eq(token.as_bytes(), app.cfg.agent_token.as_bytes()) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let info = match hub::AgentInfo::from_query(&q) {
        Some(i) => i,
        None => return (StatusCode::BAD_REQUEST, "id required").into_response(),
    };
    ws.on_upgrade(move |sock| async move { app.hub.handle_agent(sock, info).await })
}

async fn ws_view(
    State(app): Shared,
    Query(q): Query<HashMap<String, String>>,
    ConnectInfo(_peer): ConnectInfo<SocketAddr>,
    ws: WebSocketUpgrade,
) -> Response {
    let id = q.get("id").cloned().unwrap_or_default();
    ws.on_upgrade(move |sock| async move { app.hub.handle_viewer(sock, id).await })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn parse_go_style_flags() {
        let c = parse_args(&s(&[
            "-agent-token",
            "t",
            "--admin-pass=p",
            "-addr",
            ":9000",
            "-turn-port=0",
        ]))
        .unwrap();
        assert_eq!(
            (
                c.agent_token.as_str(),
                c.admin_pass.as_str(),
                c.addr.as_str(),
                c.turn_port
            ),
            ("t", "p", ":9000", 0)
        );
        assert!(!c.no_auth);
        let c = parse_args(&s(&["-agent-token", "t", "-no-auth"])).unwrap();
        assert!(c.no_auth);
        assert!(
            parse_args(&s(&["-agent-token", "t"])).is_err(),
            "缺少后台密码应报错"
        );
        assert!(parse_args(&s(&[
            "-agent-token",
            "t",
            "-admin-pass",
            "p",
            "-bogus",
            "1"
        ]))
        .is_err());
        assert_eq!(listen_addr(":8080"), "0.0.0.0:8080");
    }
}
