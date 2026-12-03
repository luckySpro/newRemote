//! 域相关 HTTP 接口（与 Go 版 domain_api.go 一致）。
//!
//! 公开（无需登录）：
//!   POST /api/register  {domain,name,username,password}      注册新域，成为所有者并直接登录
//!   POST /api/join      {domain,invite,username,password}    凭邀请码加入域并直接登录
//!   GET  /api/features                                       登录页用：是否开放自助注册
//! 需登录：
//!   GET  /api/me                                             当前身份
//!   GET  /api/domain                                         本域信息、成员；管理员另含邀请码列表和设备注册令牌
//!   POST /api/domain/invites         {role,hours,uses}       生成邀请码（明文只返回一次）
//!   POST /api/domain/invites/revoke  {id}                    作废邀请码
//!   POST /api/domain/members/remove  {username}              移除成员
//!   POST /api/domain/members/role    {username,role}         调整角色（仅所有者）
//!   POST /api/domain/enroll/rotate                           轮换设备注册令牌
//!   POST /api/password               {old,new}               域成员修改自己的密码（旧接口，保留兼容）
//!   POST /api/account                {old,username,password} 修改自己的用户名和/或密码（系统管理员与域成员都可用；
//!                                                            空值表示不改，须验证当前密码，成功后重新签发 Cookie）
//!   GET  /api/domains                                        系统管理员：所有域
//!   POST /api/domains/delete         {id}                    系统管理员：删除域

use super::auth::{json_err, ok_with_cookie, Identity};
use super::domain::{normalize_domain_id, role_rank, DomainError, ROLE_ADMIN, ROLE_MEMBER};
use super::tls::Peer;
use super::App;
use axum::{
    body::Bytes,
    extract::{ConnectInfo, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::any,
    Extension, Json, Router,
};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

type Shared = State<Arc<App>>;

/// 把存储层错误映射为 HTTP 状态码。
fn store_err(e: DomainError) -> Response {
    use DomainError::*;
    let code = match e {
        Forbidden | OwnerImmortal => StatusCode::FORBIDDEN,
        NoDomain | NoUser | NoRequest => StatusCode::NOT_FOUND,
        TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
        DomainExists | UserExists => StatusCode::CONFLICT,
        BadDomainId | BadUsername | WeakPassword | BadInvite | BadRole | BadLogin | BadJoinCode
        | TooManyCodes => {
            StatusCode::BAD_REQUEST
        }
        Io => StatusCode::INTERNAL_SERVER_ERROR,
    };
    json_err(code, &e.to_string())
}

fn ok() -> Response {
    Json(json!({"ok": true})).into_response()
}

fn result(r: Result<(), DomainError>) -> Response {
    r.map(|_| ok()).unwrap_or_else(store_err)
}

/// 只接受 POST + JSON（配合 SameSite=Strict Cookie 防 CSRF）。
#[allow(clippy::result_large_err)]
fn decode_post<T: DeserializeOwned>(method: &Method, body: &[u8]) -> Result<T, Response> {
    if method != Method::POST {
        return Err(json_err(
            StatusCode::METHOD_NOT_ALLOWED,
            "method not allowed",
        ));
    }
    if body.len() > 8192 {
        return Err(json_err(StatusCode::BAD_REQUEST, "请求格式错误"));
    }
    serde_json::from_slice(body).map_err(|_| json_err(StatusCode::BAD_REQUEST, "请求格式错误"))
}

/// PBKDF2 计算较慢，放到阻塞线程，避免卡住异步运行时。
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f)
        .await
        .expect("阻塞任务 panic")
}

fn not_system(id: &Identity) -> Option<Response> {
    id.is_system()
        .then(|| json_err(StatusCode::BAD_REQUEST, "系统管理员不属于任何域"))
}

fn system_only(id: &Identity) -> Option<Response> {
    (!id.is_system()).then(|| json_err(StatusCode::FORBIDDEN, "仅系统管理员可用"))
}

pub fn public_routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/features", any(|State(app): Shared| async move { Json(json!({"register": app.auth.allow_register})) }))
        .route("/api/register", any(handle_register))
        .route("/api/join", any(handle_join))
}

pub fn admin_routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/me", any(handle_me))
        .route("/api/domain", any(handle_domain))
        .route("/api/domain/invites", any(handle_create_invite))
        .route("/api/domain/invites/revoke", any(handle_revoke))
        .route("/api/domain/members/remove", any(handle_remove))
        .route("/api/domain/members/role", any(handle_set_role))
        .route("/api/domain/enroll/rotate", any(handle_rotate))
        .route("/api/domain/joincodes", any(handle_create_join_code))
        .route("/api/domain/joincodes/revoke", any(handle_revoke_join_code))
        .route("/api/domain/requests/approve", any(handle_approve_request))
        .route("/api/domain/requests/reject", any(handle_reject_request))
        .route("/api/password", any(handle_password))
        .route("/api/account", any(handle_account))
        .route("/api/domains", any(handle_domains))
        .route("/api/domains/delete", any(handle_delete_domain))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RegisterReq {
    domain: String,
    name: String,
    username: String,
    password: String,
}

async fn handle_register(
    State(app): Shared,
    ConnectInfo(Peer(peer)): ConnectInfo<Peer>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // 关闭自助注册时，只有已登录的系统管理员能创建域（创建后不切换其登录身份）
    let sys = app.auth.identity(&headers).is_some_and(|i| i.is_system());
    if !app.auth.allow_register && !sys {
        return json_err(
            StatusCode::FORBIDDEN,
            "本服务器未开放自助注册，请联系管理员",
        );
    }
    let key = format!("reg:{}", peer.ip());
    if app.auth.too_many(&key) {
        return json_err(StatusCode::TOO_MANY_REQUESTS, "操作过于频繁，请稍后再试");
    }
    let req: RegisterReq = match decode_post(&method, &body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let store = app.auth.domains.clone();
    let (d, n, u, p) = (req.domain, req.name, req.username.clone(), req.password);
    let res = blocking(move || store.register(&d, &n, &u, &p)).await;
    app.auth.fail(&key); // 成功也计数：同一 IP 10 分钟内最多注册 10 个域
    match res {
        Ok(d) if sys => Json(json!({"ok": true, "domain": d.id})).into_response(),
        Ok(d) => ok_with_cookie(
            app.auth.session_cookie(&d.id, &req.username),
            json!({"ok": true, "domain": d.id}),
        ),
        Err(e) => store_err(e),
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct JoinReq {
    domain: String,
    invite: String,
    username: String,
    password: String,
}

async fn handle_join(
    State(app): Shared,
    ConnectInfo(Peer(peer)): ConnectInfo<Peer>,
    method: Method,
    body: Bytes,
) -> Response {
    let ip = peer.ip().to_string();
    if app.auth.too_many(&ip) {
        return json_err(
            StatusCode::TOO_MANY_REQUESTS,
            "失败次数过多，请 10 分钟后再试",
        );
    }
    let req: JoinReq = match decode_post(&method, &body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let domain = normalize_domain_id(&req.domain);
    let store = app.auth.domains.clone();
    let (d, c, u, p) = (
        domain.clone(),
        req.invite,
        req.username.clone(),
        req.password,
    );
    if let Err(e) = blocking(move || store.join(&d, &c, &u, &p)).await {
        if e == DomainError::BadInvite {
            app.auth.fail(&ip);
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        return store_err(e);
    }
    ok_with_cookie(
        app.auth.session_cookie(&domain, &req.username),
        json!({"ok": true, "domain": domain}),
    )
}

async fn handle_me(State(app): Shared, Extension(id): Extension<Identity>) -> Response {
    let mut out = json!({"domain": id.domain, "user": id.user, "role": id.role});
    if let Some(v) = app.auth.domains.view(&id.domain, false) {
        out["domain_name"] = json!(v.name);
    }
    Json(out).into_response()
}

async fn handle_domain(State(app): Shared, Extension(id): Extension<Identity>) -> Response {
    if let Some(r) = not_system(&id) {
        return r;
    }
    let is_admin = role_rank(&id.role) >= role_rank(ROLE_ADMIN);
    let Some(v) = app.auth.domains.view(&id.domain, is_admin) else {
        return json_err(StatusCode::NOT_FOUND, &DomainError::NoDomain.to_string());
    };
    let mut out = json!({"id": v.id, "name": v.name, "created": v.created, "members": v.members, "role": id.role});
    if is_admin {
        out["invites"] = json!(v.invites);
        out["join_codes"] = json!(v.join_codes);
        out["join_requests"] = json!(v.join_requests);
        if let Ok(tok) = app.auth.domains.enroll_token(&id.domain, &id.user) {
            out["enroll_token"] = json!(tok);
        }
    }
    Json(out).into_response()
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct InviteReq {
    role: String,
    hours: i64,
    uses: i64,
}

async fn handle_create_invite(
    State(app): Shared,
    Extension(id): Extension<Identity>,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(r) = not_system(&id) {
        return r;
    }
    let mut req: InviteReq = match decode_post(&method, &body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    if req.role.is_empty() {
        req.role = ROLE_MEMBER.into();
    }
    match app.auth.domains.create_invite(&id.domain, &id.user, &req.role, req.hours, req.uses) {
        Ok((code, inv)) => Json(json!({"code": code, "id": inv.id, "role": inv.role, "expires": inv.expires, "remaining": inv.remaining})).into_response(),
        Err(e) => store_err(e),
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct JoinCodeReq {
    hours: i64,
    uses: i64,
}

/// 生成设备加入码：客户端输入它（或加入链接）即可归入本域
async fn handle_create_join_code(
    State(app): Shared,
    Extension(id): Extension<Identity>,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(r) = not_system(&id) {
        return r;
    }
    let req: JoinCodeReq = match decode_post(&method, &body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    match app.auth.domains.create_join_code(&id.domain, &id.user, req.hours, req.uses) {
        Ok((code, j)) => Json(json!({"code": code, "id": j.id, "expires": j.expires, "remaining": j.remaining})).into_response(),
        Err(e) => store_err(e),
    }
}

async fn handle_revoke_join_code(
    State(app): Shared,
    Extension(id): Extension<Identity>,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(r) = not_system(&id) {
        return r;
    }
    let req: IdReq = match decode_post(&method, &body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    result(app.auth.domains.revoke_join_code(&id.domain, &id.user, &req.id))
}

async fn decide_request(app: Arc<App>, id: Identity, method: Method, body: Bytes, approve: bool) -> Response {
    if let Some(r) = not_system(&id) {
        return r;
    }
    let req: IdReq = match decode_post(&method, &body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    result(app.auth.domains.decide_request(&id.domain, &id.user, &req.id, approve))
}

/// 批准设备加入申请：客户端随即取到设备注册令牌并接入本域
async fn handle_approve_request(State(app): Shared, Extension(id): Extension<Identity>, method: Method, body: Bytes) -> Response {
    decide_request(app, id, method, body, true).await
}

async fn handle_reject_request(State(app): Shared, Extension(id): Extension<Identity>, method: Method, body: Bytes) -> Response {
    decide_request(app, id, method, body, false).await
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct IdReq {
    id: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct UserReq {
    username: String,
    role: String,
}

async fn handle_revoke(
    State(app): Shared,
    Extension(id): Extension<Identity>,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(r) = not_system(&id) {
        return r;
    }
    match decode_post::<IdReq>(&method, &body) {
        Ok(req) => result(
            app.auth
                .domains
                .revoke_invite(&id.domain, &id.user, &req.id),
        ),
        Err(e) => e,
    }
}

async fn handle_remove(
    State(app): Shared,
    Extension(id): Extension<Identity>,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(r) = not_system(&id) {
        return r;
    }
    match decode_post::<UserReq>(&method, &body) {
        Ok(req) => result(
            app.auth
                .domains
                .remove_member(&id.domain, &id.user, &req.username),
        ),
        Err(e) => e,
    }
}

async fn handle_set_role(
    State(app): Shared,
    Extension(id): Extension<Identity>,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(r) = not_system(&id) {
        return r;
    }
    match decode_post::<UserReq>(&method, &body) {
        Ok(req) => result(app.auth.domains.set_role(
            &id.domain,
            &id.user,
            &req.username,
            &req.role,
        )),
        Err(e) => e,
    }
}

async fn handle_rotate(
    State(app): Shared,
    Extension(id): Extension<Identity>,
    method: Method,
) -> Response {
    if let Some(r) = not_system(&id) {
        return r;
    }
    if method != Method::POST {
        return json_err(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    match app.auth.domains.rotate_enroll(&id.domain, &id.user) {
        Ok(tok) => Json(json!({"enroll_token": tok})).into_response(),
        Err(e) => store_err(e),
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct PasswordReq {
    old: String,
    new: String,
}

async fn handle_password(
    State(app): Shared,
    Extension(id): Extension<Identity>,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(r) = not_system(&id) {
        return r;
    }
    let req: PasswordReq = match decode_post(&method, &body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let store = app.auth.domains.clone();
    match blocking(move || store.change_password(&id.domain, &id.user, &req.old, &req.new)).await {
        Ok(()) => ok(),
        Err(DomainError::BadLogin) => json_err(StatusCode::FORBIDDEN, "原密码错误"),
        Err(e) => store_err(e),
    }
}

#[derive(Deserialize)]
struct AccountReq {
    #[serde(default)]
    old: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
}

async fn handle_account(
    State(app): Shared,
    Extension(id): Extension<Identity>,
    ConnectInfo(Peer(peer)): ConnectInfo<Peer>,
    method: Method,
    body: Bytes,
) -> Response {
    let req: AccountReq = match decode_post(&method, &body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    if app.auth.auth_disabled() {
        return json_err(
            StatusCode::BAD_REQUEST,
            "服务端以 -no-auth 运行，无账号可改",
        );
    }
    let new_user = req.username.trim().to_string();
    let new_user = if new_user == id.user {
        String::new()
    } else {
        new_user
    };
    if new_user.is_empty() && req.password.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "没有要修改的内容");
    }
    let ip = peer.ip().to_string();
    if app.auth.too_many(&ip) {
        return json_err(
            StatusCode::TOO_MANY_REQUESTS,
            "失败次数过多，请 10 分钟后再试",
        );
    }
    let (a, who, old, pass) = (app.clone(), id.clone(), req.old, req.password);
    let r = blocking(move || {
        if who.is_system() {
            a.auth.update_admin(&who.user, &old, &new_user, &pass)
        } else {
            let name =
                a.auth
                    .domains
                    .update_account(&who.domain, &who.user, &old, &new_user, &pass)?;
            a.auth.revoke(&who.domain, &who.user);
            Ok(name)
        }
    })
    .await;
    match r {
        Ok(name) => ok_with_cookie(
            app.auth.session_cookie(&id.domain, &name),
            json!({"ok": true, "user": name}),
        ),
        Err(DomainError::BadLogin) => {
            app.auth.fail(&ip);
            tokio::time::sleep(Duration::from_millis(500)).await;
            json_err(StatusCode::FORBIDDEN, "当前密码错误")
        }
        Err(e) => store_err(e),
    }
}

async fn handle_domains(State(app): Shared, Extension(id): Extension<Identity>) -> Response {
    if let Some(r) = system_only(&id) {
        return r;
    }
    let counts = app.hub.count_by_domain();
    let out: Vec<_> = app
        .auth
        .domains
        .list()
        .into_iter()
        .map(|d| {
            let (n, on) = counts.get(&d.id).copied().unwrap_or_default();
            json!({"id": d.id, "name": d.name, "created": d.created, "member_count": d.count, "device_count": n, "online_count": on})
        })
        .collect();
    Json(out).into_response()
}

async fn handle_delete_domain(
    State(app): Shared,
    Extension(id): Extension<Identity>,
    method: Method,
    body: Bytes,
) -> Response {
    if let Some(r) = system_only(&id) {
        return r;
    }
    let req: IdReq = match decode_post(&method, &body) {
        Ok(r) => r,
        Err(e) => return e,
    };
    if let Err(e) = app.auth.domains.delete(&req.id) {
        return store_err(e);
    }
    app.hub.drop_domain(&req.id);
    ok()
}
