//! 会话认证：登录页 + HMAC 签名的 HttpOnly Cookie，失败按 IP 限速。

use super::{util, App};
use axum::{
    body::Bytes,
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Redirect, Response},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const COOKIE_NAME: &str = "rdesk_session";
pub const SESSION_TTL: i64 = 12 * 3600;
const FAIL_WINDOW: Duration = Duration::from_secs(600);
const FAIL_LIMIT: usize = 10;

pub struct Auth {
    user: String,
    pass: String,
    secret: Vec<u8>,
    disabled: bool,
    secure: bool, // HTTPS 下 Cookie 加 Secure
    failures: Mutex<HashMap<IpAddr, Vec<Instant>>>,
}

impl Auth {
    pub fn new(user: &str, pass: &str, secret: Vec<u8>, disabled: bool, secure: bool) -> Self {
        Auth {
            user: user.into(),
            pass: pass.into(),
            secret,
            disabled,
            secure,
            failures: Mutex::default(),
        }
    }

    fn sign(&self, payload: &str) -> String {
        let mut m = Hmac::<Sha256>::new_from_slice(&self.secret).expect("HMAC 接受任意长度密钥");
        m.update(payload.as_bytes());
        URL_SAFE_NO_PAD.encode(m.finalize().into_bytes())
    }

    pub fn issue(&self, user: &str, now: i64) -> String {
        let p = URL_SAFE_NO_PAD.encode(format!("{user}|{}", now + SESSION_TTL));
        let sig = self.sign(&p);
        format!("{p}.{sig}")
    }

    /// 校验 Cookie 值，返回其中的用户名。
    pub fn verify(&self, value: &str, now: i64) -> Option<String> {
        let (p, sig) = value.split_once('.')?;
        if !util::ct_eq(sig.as_bytes(), self.sign(p).as_bytes()) {
            return None;
        }
        let raw = String::from_utf8(URL_SAFE_NO_PAD.decode(p).ok()?).ok()?;
        let (user, exp) = raw.rsplit_once('|')?;
        (now < exp.parse::<i64>().ok()?).then(|| user.to_string())
    }

    pub fn valid(&self, headers: &HeaderMap) -> bool {
        self.disabled
            || cookie(headers, COOKIE_NAME)
                .is_some_and(|v| self.verify(&v, util::unix_now()).is_some())
    }

    fn too_many(&self, ip: IpAddr) -> bool {
        let mut f = self.failures.lock().unwrap();
        let list = f.entry(ip).or_default();
        list.retain(|t| t.elapsed() < FAIL_WINDOW);
        let n = list.len();
        if n == 0 {
            f.remove(&ip);
        }
        n >= FAIL_LIMIT
    }

    fn fail(&self, ip: IpAddr) {
        self.failures
            .lock()
            .unwrap()
            .entry(ip)
            .or_default()
            .push(Instant::now());
    }
}

pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|kv| {
            let (k, v) = kv.trim().split_once('=')?;
            (k == name).then(|| v.to_string())
        })
}

fn json_err(code: StatusCode, msg: &str) -> Response {
    (
        code,
        [(header::CONTENT_TYPE, "application/json")],
        format!("{{\"error\":{}}}", serde_json::Value::from(msg)),
    )
        .into_response()
}

#[derive(serde::Deserialize)]
struct LoginReq {
    #[serde(default, alias = "Username")]
    username: String,
    #[serde(default, alias = "Password")]
    password: String,
}

pub async fn handle_login(
    State(app): State<Arc<App>>,
    ConnectInfo(super::tls::Peer(peer)): ConnectInfo<super::tls::Peer>,
    body: Bytes,
) -> Response {
    let a = &app.auth;
    let ip = peer.ip();
    if a.too_many(ip) {
        return json_err(
            StatusCode::TOO_MANY_REQUESTS,
            "失败次数过多，请 10 分钟后再试",
        );
    }
    if body.len() > 4096 {
        return json_err(StatusCode::BAD_REQUEST, "请求格式错误");
    }
    let Ok(req) = serde_json::from_slice::<LoginReq>(&body) else {
        return json_err(StatusCode::BAD_REQUEST, "请求格式错误");
    };
    let ok_u = util::ct_eq(req.username.as_bytes(), a.user.as_bytes());
    let ok_p = util::ct_eq(req.password.as_bytes(), a.pass.as_bytes());
    if !(ok_u && ok_p) {
        a.fail(ip);
        tokio::time::sleep(Duration::from_millis(500)).await;
        return json_err(StatusCode::UNAUTHORIZED, "用户名或密码错误");
    }
    let c = format!(
        "{COOKIE_NAME}={}; Path=/; Max-Age={SESSION_TTL}; HttpOnly; SameSite=Strict{}",
        a.issue(&req.username, util::unix_now()),
        if a.secure { "; Secure" } else { "" }
    );
    (
        [
            (header::SET_COOKIE, c),
            (header::CONTENT_TYPE, "application/json".into()),
        ],
        r#"{"ok":true}"#,
    )
        .into_response()
}

pub async fn handle_logout() -> Response {
    let c = format!("{COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly");
    ([(header::SET_COOKIE, c)], r#"{"ok":true}"#).into_response()
}

/// 保护后台：页面未登录跳转登录页，接口与 WebSocket 返回 401。
pub async fn require(State(app): State<Arc<App>>, req: Request, next: Next) -> Response {
    if app.auth.valid(req.headers()) {
        return next.run(req).await;
    }
    let p = req.uri().path();
    if p.starts_with("/api/") || p.starts_with("/ws/") {
        return json_err(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    Redirect::to("/login.html").into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth() -> Auth {
        Auth::new("admin", "pw", vec![7; 32], false, false)
    }

    #[test]
    fn cookie_roundtrip_and_expiry() {
        let a = auth();
        let v = a.issue("admin", 1000);
        assert_eq!(a.verify(&v, 1001).as_deref(), Some("admin"));
        assert_eq!(a.verify(&v, 1000 + SESSION_TTL), None, "过期应失效");
        let (p, _) = v.split_once('.').unwrap();
        assert_eq!(a.verify(&format!("{p}.AAAA"), 1001), None, "签名错误应失效");
        let other = Auth::new("admin", "pw", vec![8; 32], false, false);
        assert_eq!(other.verify(&v, 1001), None, "不同密钥（重启）应失效");
    }

    #[test]
    fn rate_limit() {
        let a = auth();
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        for _ in 0..FAIL_LIMIT {
            assert!(!a.too_many(ip));
            a.fail(ip);
        }
        assert!(a.too_many(ip));
        assert!(!a.too_many("10.0.0.2".parse().unwrap()));
    }

    #[test]
    fn parse_cookie_header() {
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            "a=1; rdesk_session=xyz.sig; b=2".parse().unwrap(),
        );
        assert_eq!(cookie(&h, COOKIE_NAME).as_deref(), Some("xyz.sig"));
    }
}
