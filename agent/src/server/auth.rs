//! 会话认证：登录页 + HMAC 签名的 HttpOnly Cookie（载荷 域|用户|过期），失败按 IP 限速。
//! 域成员每次请求都回查成员表：被移除后会话立即失效，角色变更立即生效。

use super::domain::{normalize_domain_id, DomainStore};
use super::{util, App};
use axum::{
    body::Bytes,
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Redirect, Response},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hmac::{Hmac, Mac};
use serde::Serialize;
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const COOKIE_NAME: &str = "rdesk_session";
pub const SESSION_TTL: i64 = 12 * 3600;
const FAIL_WINDOW: Duration = Duration::from_secs(600);
const FAIL_LIMIT: usize = 10;

/// 当前登录者。domain 为空表示系统管理员（可见全部设备与域）。
#[derive(Clone, Debug, Default, Serialize, PartialEq)]
pub struct Identity {
    pub domain: String,
    pub user: String,
    pub role: String, // 系统管理员为 "system"，域成员为 owner/admin/member
}

impl Identity {
    pub fn is_system(&self) -> bool {
        self.domain.is_empty()
    }
    /// 是否可查看/控制某个域的设备。
    pub fn can_see(&self, domain: &str) -> bool {
        self.is_system() || self.domain == domain
    }
}

pub struct Auth {
    user: String,
    pass: String,
    secret: Vec<u8>,
    disabled: bool,
    secure: bool, // HTTPS 下 Cookie 加 Secure
    pub allow_register: bool,
    pub domains: Arc<DomainStore>,
    failures: Mutex<HashMap<String, Vec<Instant>>>,
}

impl Auth {
    pub fn new(
        user: &str,
        pass: &str,
        secret: Vec<u8>,
        disabled: bool,
        secure: bool,
        domains: Arc<DomainStore>,
        allow_register: bool,
    ) -> Self {
        Auth {
            user: user.into(),
            pass: pass.into(),
            secret,
            disabled,
            secure,
            allow_register,
            domains,
            failures: Mutex::default(),
        }
    }

    fn sign(&self, payload: &str) -> String {
        let mut m = Hmac::<Sha256>::new_from_slice(&self.secret).expect("HMAC 接受任意长度密钥");
        m.update(payload.as_bytes());
        URL_SAFE_NO_PAD.encode(m.finalize().into_bytes())
    }

    /// Cookie 载荷：域|用户名|过期时间（域与用户名都不含 |，注册时已校验）。
    pub fn issue(&self, domain: &str, user: &str, now: i64) -> String {
        let p = URL_SAFE_NO_PAD.encode(format!("{domain}|{user}|{}", now + SESSION_TTL));
        let sig = self.sign(&p);
        format!("{p}.{sig}")
    }

    /// 校验 Cookie 值（签名与过期），返回 (域, 用户)。
    pub fn verify(&self, value: &str, now: i64) -> Option<(String, String)> {
        let (p, sig) = value.split_once('.')?;
        if !util::ct_eq(sig.as_bytes(), self.sign(p).as_bytes()) {
            return None;
        }
        let raw = String::from_utf8(URL_SAFE_NO_PAD.decode(p).ok()?).ok()?;
        let parts: Vec<&str> = raw.split('|').collect();
        let [domain, user, exp] = parts[..] else {
            return None;
        };
        (now < exp.parse::<i64>().ok()?).then(|| (domain.to_string(), user.to_string()))
    }

    /// 解析请求的会话。
    pub fn identity(&self, headers: &HeaderMap) -> Option<Identity> {
        if self.disabled {
            return Some(Identity {
                domain: String::new(),
                user: "anonymous".into(),
                role: "system".into(),
            });
        }
        let (domain, user) = self.verify(&cookie(headers, COOKIE_NAME)?, util::unix_now())?;
        let role = if domain.is_empty() {
            "system".to_string()
        } else {
            self.domains.role(&domain, &user)?
        };
        Some(Identity { domain, user, role })
    }

    pub fn too_many(&self, key: &str) -> bool {
        let mut f = self.failures.lock().unwrap();
        let Some(list) = f.get_mut(key) else {
            return false;
        };
        list.retain(|t| t.elapsed() < FAIL_WINDOW);
        let n = list.len();
        if n == 0 {
            f.remove(key);
        }
        n >= FAIL_LIMIT
    }

    pub fn fail(&self, key: &str) {
        self.failures
            .lock()
            .unwrap()
            .entry(key.to_string())
            .or_default()
            .push(Instant::now());
    }

    /// 生成登录 Cookie。
    pub fn session_cookie(&self, domain: &str, user: &str) -> HeaderValue {
        let c = format!(
            "{COOKIE_NAME}={}; Path=/; Max-Age={SESSION_TTL}; HttpOnly; SameSite=Strict{}",
            self.issue(domain, user, util::unix_now()),
            if self.secure { "; Secure" } else { "" }
        );
        HeaderValue::from_str(&c).expect("Cookie 只含 base64 字符")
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

pub fn json_err(code: StatusCode, msg: &str) -> Response {
    (
        code,
        [(header::CONTENT_TYPE, "application/json")],
        format!("{{\"error\":{}}}", serde_json::Value::from(msg)),
    )
        .into_response()
}

pub fn ok_with_cookie(c: HeaderValue, body: serde_json::Value) -> Response {
    let mut r = axum::Json(body).into_response();
    r.headers_mut().insert(header::SET_COOKIE, c);
    r
}

#[derive(serde::Deserialize)]
struct LoginReq {
    #[serde(default, alias = "Domain")]
    domain: String,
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
    let ip = peer.ip().to_string();
    if a.too_many(&ip) {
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
    let domain = normalize_domain_id(&req.domain);
    if !domain.is_empty() {
        // 域成员登录；PBKDF2 较慢，放到阻塞线程
        let (store, d, u, p) = (
            a.domains.clone(),
            domain.clone(),
            req.username.clone(),
            req.password,
        );
        let ok = tokio::task::spawn_blocking(move || store.authenticate(&d, &u, &p).is_ok())
            .await
            .unwrap_or(false);
        if !ok {
            a.fail(&ip);
            tokio::time::sleep(Duration::from_millis(500)).await;
            return json_err(StatusCode::UNAUTHORIZED, "域、用户名或密码错误");
        }
        return ok_with_cookie(
            a.session_cookie(&domain, &req.username),
            serde_json::json!({"ok": true}),
        );
    }
    let ok_u = util::ct_eq(req.username.as_bytes(), a.user.as_bytes());
    let ok_p = !a.pass.is_empty() && util::ct_eq(req.password.as_bytes(), a.pass.as_bytes());
    if !(ok_u && ok_p) {
        a.fail(&ip);
        tokio::time::sleep(Duration::from_millis(500)).await;
        return json_err(StatusCode::UNAUTHORIZED, "用户名或密码错误");
    }
    ok_with_cookie(
        a.session_cookie("", &req.username),
        serde_json::json!({"ok": true}),
    )
}

pub async fn handle_logout() -> Response {
    let c = format!("{COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly");
    ([(header::SET_COOKIE, c)], r#"{"ok":true}"#).into_response()
}

/// 保护后台：页面未登录跳转登录页，接口与 WebSocket 返回 401；登录者放入请求扩展。
pub async fn require(State(app): State<Arc<App>>, mut req: Request, next: Next) -> Response {
    if let Some(id) = app.auth.identity(req.headers()) {
        req.extensions_mut().insert(id);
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

    fn auth(secret: u8) -> Auth {
        Auth::new(
            "admin",
            "pw",
            vec![secret; 32],
            false,
            false,
            Arc::new(DomainStore::open(None).unwrap()),
            true,
        )
    }

    #[test]
    fn cookie_roundtrip_and_expiry() {
        let a = auth(7);
        let v = a.issue("", "admin", 1000);
        assert_eq!(a.verify(&v, 1001), Some(("".into(), "admin".into())));
        assert_eq!(a.verify(&v, 1000 + SESSION_TTL), None, "过期应失效");
        let (p, _) = v.split_once('.').unwrap();
        assert_eq!(a.verify(&format!("{p}.AAAA"), 1001), None, "签名错误应失效");
        assert_eq!(auth(8).verify(&v, 1001), None, "不同密钥（重启）应失效");
        let v = a.issue("acme", "bob", 1000);
        assert_eq!(a.verify(&v, 1001), Some(("acme".into(), "bob".into())));
    }

    #[test]
    fn domain_session_requires_member() {
        let a = auth(7);
        a.domains.register("acme", "", "boss", "password1").unwrap();
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            format!(
                "{COOKIE_NAME}={}",
                a.issue("acme", "boss", util::unix_now())
            )
            .parse()
            .unwrap(),
        );
        assert_eq!(a.identity(&h).map(|i| i.role), Some("owner".into()));
        h.insert(
            header::COOKIE,
            format!(
                "{COOKIE_NAME}={}",
                a.issue("acme", "ghost", util::unix_now())
            )
            .parse()
            .unwrap(),
        );
        assert_eq!(a.identity(&h), None, "成员表中不存在的用户会话无效");
    }

    #[test]
    fn rate_limit() {
        let a = auth(7);
        for _ in 0..FAIL_LIMIT {
            assert!(!a.too_many("10.0.0.1"));
            a.fail("10.0.0.1");
        }
        assert!(a.too_many("10.0.0.1"));
        assert!(!a.too_many("10.0.0.2"));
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
