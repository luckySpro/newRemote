//! 域（公司/团队）：自助注册、成员认证、设备归属。移植自 Go 版 domain.go，数据文件互通。
//!
//!   - 任何人可注册一个域（-allow-register=false 时仅系统管理员可创建），注册者成为域所有者。
//!   - 新成员凭所有者/管理员生成的邀请码加入；成员登录时填写 域 + 用户名 + 密码。
//!   - 每个域有一个“设备注册令牌”（形如 d.<域>.<随机串>），Agent 用它代替全局 -agent-token
//!     连接即自动归入该域：rdesk-agent --token d.acme.xxxx。
//!   - 域成员只能看到、连接本域设备；系统管理员（-admin-user）可看到全部设备和域。
//!
//! 数据以 JSON 文件持久化（原子写入，权限 0600）。密码用 PBKDF2-SHA256（210000 次）加盐哈希，
//! 邀请码只保存 SHA-256 摘要。

use super::ts::{Ts, HOUR};
use super::util::ct_eq;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Mutex, OnceLock};

pub const ROLE_OWNER: &str = "owner"; // 所有者：唯一，可管理一切（含调整角色）
pub const ROLE_ADMIN: &str = "admin"; // 管理员：邀请/移除成员、查看与轮换设备注册令牌
pub const ROLE_MEMBER: &str = "member"; // 成员：查看并远程使用域内设备

const PBKDF2_ITER: u32 = 210_000;
const MIN_PASS_LEN: usize = 8;
const ENROLL_PREFIX: &str = "d.";
const MAX_INVITE_HOURS: i64 = 24 * 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainError {
    DomainExists,
    NoDomain,
    BadDomainId,
    BadUsername,
    WeakPassword,
    UserExists,
    NoUser,
    BadLogin,
    BadInvite,
    Forbidden,
    BadRole,
    OwnerImmortal,
    BadJoinCode,
    TooManyCodes,
    TooManyRequests,
    NoRequest,
    Io,
}

impl std::fmt::Display for DomainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use DomainError::*;
        f.write_str(match self {
            DomainExists => "该域名已被注册",
            NoDomain => "域不存在",
            BadDomainId => "域标识只能用小写字母、数字和连字符，2-32 位，且以字母或数字开头",
            BadUsername => "用户名只能用字母、数字和 _ . @ -，最长 64 位",
            WeakPassword => "密码至少 8 位",
            UserExists => "用户名已存在",
            NoUser => "用户不存在",
            BadLogin => "域、用户名或密码错误",
            BadInvite => "邀请码无效或已过期",
            Forbidden => "权限不足",
            BadRole => "无效的角色",
            OwnerImmortal => "不能移除域所有者或修改其角色",
            BadJoinCode => "加入码无效或已过期",
            TooManyCodes => "有效的加入码最多 50 个，请先作废不用的",
            TooManyRequests => "这个团队待处理的加入申请太多，请联系管理员",
            NoRequest => "申请不存在或已处理",
            Io => "服务器内部错误",
        })
    }
}

pub type Result<T> = std::result::Result<T, DomainError>;

/// Go 的 nil 切片序列化为 null，读取时当作空。
fn null_as_default<'de, D: Deserializer<'de>, T: Default + Deserialize<'de>>(
    d: D,
) -> std::result::Result<T, D::Error> {
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DomainUser {
    pub username: String,
    pub role: String,
    pub salt: String,
    pub hash: String,
    pub created: Ts,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Invite {
    pub id: String,
    pub code_hash: String,
    pub role: String,
    pub expires: Ts,
    pub remaining: i64, // 剩余可用次数
    pub created_by: String,
    pub created: Ts,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Domain {
    pub id: String,
    pub name: String,
    pub enroll_secret: String,
    pub created: Ts,
    #[serde(default, deserialize_with = "null_as_default")]
    pub users: BTreeMap<String, DomainUser>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub invites: Vec<Invite>,
    /// 设备加入码（客户端输入短码即可归入本域）；没有时不写入文件，与旧版数据文件完全一致
    #[serde(default, deserialize_with = "null_as_default", skip_serializing_if = "Vec::is_empty")]
    pub join_codes: Vec<JoinCode>,
    /// 设备加入申请（客户端没有加入码时提交，管理员在后台批准或拒绝）；没有时不写入文件
    #[serde(default, deserialize_with = "null_as_default", skip_serializing_if = "Vec::is_empty")]
    pub join_requests: Vec<JoinRequest>,
    /// 集群同步版本号（毫秒时间戳单调递增）；为 0 时不写入文件，兼容旧版数据
    #[serde(default, skip_serializing_if = "is_zero")]
    pub rev: u64,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1)
}

impl Domain {
    pub fn touch(&mut self) {
        self.rev = now_ms().max(self.rev.saturating_add(1));
    }
}

pub const REQ_PENDING: &str = "pending";
pub const REQ_APPROVED: &str = "approved";
pub const REQ_REJECTED: &str = "rejected";
/// 申请 7 天内未处理（或批准/拒绝后客户端未来取结果）自动作废
const REQUEST_HOURS: i128 = 7 * 24;
/// 每个域同时待处理的申请上限（防刷）
const MAX_PENDING_REQUESTS: usize = 100;

/// 设备加入申请：客户端凭 id + 密钥（只存 SHA-256）来取结果；批准后取到的是域设备注册令牌
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct JoinRequest {
    pub id: String,
    pub secret_hash: String,
    pub name: String,
    pub host: String,
    pub os: String,
    pub ip: String,
    pub created: Ts,
    pub expires: Ts,
    pub status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub decided_by: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct JoinRequestView {
    pub id: String,
    pub name: String,
    pub host: String,
    pub os: String,
    pub ip: String,
    pub created: Ts,
}

/// 客户端查询申请的结果
#[derive(Debug, Clone, PartialEq)]
pub enum RequestState {
    Pending,
    Approved(Joined),
    Rejected,
}

/// 设备加入码：只保存 SHA-256 摘要；兑换时服务器把它换成本域的设备注册令牌
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct JoinCode {
    pub id: String,
    pub code_hash: String,
    pub expires: Ts,
    pub remaining: i64,
    pub created_by: String,
    pub created: Ts,
}

/// 加入码字母表：去掉容易看错的 0 O 1 I，共 32 个字符
const JOIN_ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
/// 加入码长度（8 位 = 40 比特，配合兑换失败限速）
pub const JOIN_CODE_LEN: usize = 8;

/// 生成加入码，形如 K7QM-48TZ
pub fn new_join_code() -> String {
    let mut b = [0u8; JOIN_CODE_LEN];
    getrandom::getrandom(&mut b).expect("系统随机数不可用");
    let s: String = b.iter().map(|x| JOIN_ALPHABET[(*x & 31) as usize] as char).collect();
    format!("{}-{}", &s[..4], &s[4..])
}

/// 规范化用户输入的加入码：去掉空白和连字符、转大写；不是 8 位合法字符时返回 None
pub fn normalize_join_code(s: &str) -> Option<String> {
    let c: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    (c.len() == JOIN_CODE_LEN && c.bytes().all(|b| JOIN_ALPHABET.contains(&b))).then_some(c)
}

#[derive(Serialize, Clone, Debug)]
pub struct JoinCodeView {
    pub id: String,
    pub expires: Ts,
    pub remaining: i64,
    pub created_by: String,
    pub created: Ts,
}

/// 兑换加入码的结果
#[derive(Debug, Clone, PartialEq)]
pub struct Joined {
    pub domain: String,
    pub name: String,
    pub token: String,
}

#[derive(Serialize, Deserialize, Default)]
struct FileFormat {
    #[serde(default)]
    version: u32,
    #[serde(default, deserialize_with = "null_as_default")]
    domains: BTreeMap<String, Domain>,
}

/// 线程安全；所有修改立即落盘。path 为 None 时仅保存在内存（测试用）。
pub struct DomainStore {
    path: Option<PathBuf>,
    domains: Mutex<BTreeMap<String, Domain>>,
    /// 域删除墓碑（域 ID → 删除毫秒时间戳），随集群同步防“复活”
    deleted: Mutex<BTreeMap<String, u64>>,
    clock_offset: AtomicI64, // 测试用：时钟偏移（秒）
    /// 本地发生域变更时加一（集群跨节点同步域与账号数据）
    changes: tokio::sync::watch::Sender<u64>,
}

pub fn rand_token(n: usize) -> String {
    let mut b = vec![0u8; n];
    getrandom::getrandom(&mut b).expect("系统随机数不可用");
    URL_SAFE_NO_PAD.encode(b)
}

fn sha256_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// 与 Go 一致：salt 字符串按原始字节使用，结果为无填充标准 base64。
pub(super) fn hash_password(pass: &str, salt: &str) -> String {
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(pass.as_bytes(), salt.as_bytes(), PBKDF2_ITER, &mut out);
    STANDARD_NO_PAD.encode(out)
}

fn new_user(name: &str, role: &str, pass: &str, now: Ts) -> DomainUser {
    let salt = rand_token(16);
    DomainUser {
        username: name.into(),
        role: role.into(),
        hash: hash_password(pass, &salt),
        salt,
        created: now,
    }
}

fn valid_role(r: &str) -> bool {
    r == ROLE_ADMIN || r == ROLE_MEMBER
}

/// 角色权重，用于比较“谁能管谁”。
pub fn role_rank(r: &str) -> u8 {
    match r {
        ROLE_OWNER => 3,
        ROLE_ADMIN => 2,
        ROLE_MEMBER => 1,
        _ => 0,
    }
}

/// `^[a-z0-9][a-z0-9-]{1,31}$`
fn valid_domain_id(id: &str) -> bool {
    let b = id.as_bytes();
    (2..=32).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// `^[A-Za-z0-9_.@-]{1,64}$`
fn valid_username(u: &str) -> bool {
    (1..=64).contains(&u.len())
        && u.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.@-".contains(&c))
}

pub(super) fn check_creds(user: &str, pass: &str) -> Result<()> {
    if !valid_username(user) {
        return Err(DomainError::BadUsername);
    }
    if pass.chars().count() < MIN_PASS_LEN {
        return Err(DomainError::WeakPassword);
    }
    Ok(())
}

/// 统一大小写和首尾空白，登录与注册都用它。
pub fn normalize_domain_id(id: &str) -> String {
    id.trim().to_lowercase()
}

fn enroll_token(d: &Domain) -> String {
    format!("{ENROLL_PREFIX}{}.{}", d.id, d.enroll_secret)
}

fn dummy_salt() -> &'static str {
    static S: OnceLock<String> = OnceLock::new();
    S.get_or_init(|| rand_token(16))
}

// ---- 只读视图（不含密码哈希等敏感字段） ----

#[derive(Serialize, Clone, Debug)]
pub struct MemberView {
    pub username: String,
    pub role: String,
    pub created: Ts,
}

#[derive(Serialize, Clone, Debug)]
pub struct InviteView {
    pub id: String,
    pub role: String,
    pub expires: Ts,
    pub remaining: i64,
    pub created_by: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct DomainView {
    pub id: String,
    pub name: String,
    pub created: Ts,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<MemberView>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub invites: Vec<InviteView>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub join_codes: Vec<JoinCodeView>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub join_requests: Vec<JoinRequestView>,
    #[serde(rename = "member_count")]
    pub count: usize,
}

impl DomainStore {
    pub fn open(path: Option<PathBuf>) -> std::result::Result<DomainStore, String> {
        let mut domains = BTreeMap::new();
        if let Some(p) = &path {
            match std::fs::read(p) {
                Ok(b) => {
                    let f: FileFormat = serde_json::from_slice(&b).map_err(|e| e.to_string())?;
                    domains = f.domains;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok(DomainStore {
            path,
            domains: Mutex::new(domains),
            deleted: Mutex::new(BTreeMap::new()),
            clock_offset: AtomicI64::new(0),
            changes: tokio::sync::watch::channel(0).0,
        })
    }

    pub fn watch_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changes.subscribe()
    }

    /// 导出全部域快照及删除墓碑（供集群节点间同步，使任意节点均可独立完成域成员登录与令牌校验）。
    pub fn snapshot(&self) -> (Vec<Domain>, BTreeMap<String, u64>) {
        let doms = self.domains.lock().unwrap().values().cloned().collect();
        let dels = self.deleted.lock().unwrap().clone();
        (doms, dels)
    }

    /// 合并来自其他集群节点的域数据与删除墓碑：按 rev/墓碑时间戳取较新版本，落盘但不再次触发广播（防环路）。
    pub fn merge_remote(&self, incoming: Vec<Domain>, rem_deleted: BTreeMap<String, u64>) -> bool {
        let mut ds = self.domains.lock().unwrap();
        let mut dels = self.deleted.lock().unwrap();
        let mut changed = false;
        // 1. 合并删除墓碑：如果远端删除时间晚于本地域 rev，则同步删除
        for (id, ts) in rem_deleted {
            let cur_del = dels.get(&id).copied().unwrap_or(0);
            if ts > cur_del {
                dels.insert(id.clone(), ts);
            }
            if let Some(cur) = ds.get(&id) {
                if ts >= cur.rev {
                    ds.remove(&id);
                    changed = true;
                }
            }
        }
        // 2. 合并域快照：忽略已被更新墓碑删除的旧版本
        for d in incoming {
            if !valid_domain_id(&d.id) {
                continue;
            }
            if dels.get(&d.id).copied().unwrap_or(0) >= d.rev && d.rev > 0 {
                continue;
            }
            let take = match ds.get(&d.id) {
                None => true,
                Some(cur) => {
                    d.rev > cur.rev
                        || (d.rev == cur.rev && d.users.len() > cur.users.len())
                }
            };
            if take {
                ds.insert(d.id.clone(), d);
                changed = true;
            }
        }
        if changed {
            let _ = self.save_disk(&ds);
        }
        changed
    }

    pub fn now(&self) -> Ts {
        Ts::now().add(self.clock_offset.load(Ordering::Relaxed) as i128 * super::ts::SEC)
    }

    #[cfg(test)]
    pub fn shift_clock(&self, secs: i64) {
        self.clock_offset.store(secs, Ordering::Relaxed);
    }

    fn save_disk(&self, domains: &BTreeMap<String, Domain>) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let write = || -> std::io::Result<()> {
            #[derive(Serialize)]
            struct Out<'a> {
                version: u32,
                domains: &'a BTreeMap<String, Domain>,
            }
            let b = serde_json::to_vec_pretty(&Out {
                version: 1,
                domains,
            })
            .map_err(std::io::Error::other)?;
            super::util::write_private(path, &b)
        };
        write().map_err(|e| {
            eprintln!("保存域数据失败：{e}");
            DomainError::Io
        })
    }

    fn save(&self, domains: &BTreeMap<String, Domain>) -> Result<()> {
        self.save_disk(domains)?;
        let _ = self.changes.send_modify(|n| *n = n.wrapping_add(1));
        Ok(())
    }

    /// 创建新域，注册者成为所有者。
    pub fn register(&self, id: &str, name: &str, owner: &str, pass: &str) -> Result<Domain> {
        let id = normalize_domain_id(id);
        if !valid_domain_id(&id) {
            return Err(DomainError::BadDomainId);
        }
        check_creds(owner, pass)?;
        let mut name: String = name.trim().to_string();
        if name.is_empty() {
            name = id.clone();
        }
        let name: String = name.chars().take(64).collect();
        let now = self.now();
        let user = new_user(owner, ROLE_OWNER, pass, now); // 哈希较慢，放在锁外
        let mut ds = self.domains.lock().unwrap();
        if ds.contains_key(&id) {
            return Err(DomainError::DomainExists);
        }
        let d = Domain {
            id: id.clone(),
            name,
            enroll_secret: rand_token(24),
            created: now,
            users: BTreeMap::from([(owner.to_string(), user)]),
            invites: vec![],
            join_codes: vec![],
            join_requests: vec![],
            rev: now_ms(),
        };
        ds.insert(id.clone(), d.clone());
        if let Err(e) = self.save(&ds) {
            ds.remove(&id);
            return Err(e);
        }
        Ok(d)
    }

    /// 校验域成员密码，返回其角色。用户不存在时也做一次等价计算，避免通过耗时探测用户是否存在。
    pub fn authenticate(&self, domain: &str, user: &str, pass: &str) -> Result<String> {
        let domain = normalize_domain_id(domain);
        let found = {
            let ds = self.domains.lock().unwrap();
            ds.get(&domain)
                .and_then(|d| d.users.get(user))
                .map(|u| (u.salt.clone(), u.hash.clone(), u.role.clone()))
        };
        let salt = found.as_ref().map(|f| f.0.as_str()).unwrap_or(dummy_salt());
        let got = hash_password(pass, salt);
        match found {
            Some((_, want, role)) if ct_eq(got.as_bytes(), want.as_bytes()) => Ok(role),
            _ => Err(DomainError::BadLogin),
        }
    }

    /// 返回成员当前角色；用户被移除后返回 None，已签发的会话随即失效。
    pub fn role(&self, domain: &str, user: &str) -> Option<String> {
        self.domains
            .lock()
            .unwrap()
            .get(domain)?
            .users
            .get(user)
            .map(|u| u.role.clone())
    }

    pub fn exists(&self, domain: &str) -> bool {
        self.domains.lock().unwrap().contains_key(domain)
    }

    /// 在锁内执行：校验操作者存在且角色不低于 min。
    fn with_actor<T>(
        &self,
        domain: &str,
        actor: &str,
        min: &str,
        f: impl FnOnce(&mut Domain, &str) -> Result<T>,
    ) -> Result<(T, std::sync::MutexGuard<'_, BTreeMap<String, Domain>>)> {
        let mut ds = self.domains.lock().unwrap();
        let d = ds.get_mut(domain).ok_or(DomainError::NoDomain)?;
        let role = match d.users.get(actor) {
            Some(u) if role_rank(&u.role) >= role_rank(min) => u.role.clone(),
            _ => return Err(DomainError::Forbidden),
        };
        let v = f(d, &role)?;
        Ok((v, ds))
    }

    fn prune_invites(d: &mut Domain, now: Ts) {
        d.invites.retain(|i| i.remaining > 0 && now < i.expires);
    }

    /// 生成邀请码（明文只返回这一次）。管理员只能邀请成员，所有者可邀请管理员。
    pub fn create_invite(
        &self,
        domain: &str,
        actor: &str,
        role: &str,
        hours: i64,
        uses: i64,
    ) -> Result<(String, Invite)> {
        if !valid_role(role) {
            return Err(DomainError::BadRole);
        }
        let hours = if hours <= 0 || hours > MAX_INVITE_HOURS {
            7 * 24
        } else {
            hours
        };
        let uses = if uses <= 0 || uses > 1000 { 1 } else { uses };
        let now = self.now();
        let code = rand_token(12);
        let (inv, mut ds) = self.with_actor(domain, actor, ROLE_ADMIN, |d, actor_role| {
            if role_rank(role) >= role_rank(actor_role) && actor_role != ROLE_OWNER {
                return Err(DomainError::Forbidden);
            }
            Self::prune_invites(d, now);
            let inv = Invite {
                id: rand_token(6),
                code_hash: sha256_hex(&code),
                role: role.into(),
                expires: now.add(hours as i128 * HOUR),
                remaining: uses,
                created_by: actor.into(),
                created: now,
            };
            d.invites.push(inv.clone());
            Ok(inv)
        })?;
        if let Err(e) = self.save(&ds) {
            if let Some(d) = ds.get_mut(domain) {
                d.invites.pop();
            }
            return Err(e);
        }
        Ok((code, inv))
    }

    pub fn revoke_invite(&self, domain: &str, actor: &str, invite_id: &str) -> Result<()> {
        let ((), ds) = self.with_actor(domain, actor, ROLE_ADMIN, |d, _| {
            let i = d
                .invites
                .iter()
                .position(|i| i.id == invite_id)
                .ok_or(DomainError::BadInvite)?;
            d.invites.remove(i);
            Ok(())
        })?;
        self.save(&ds)
    }

    /// 生成设备加入码（明文只返回这一次），管理员及以上。hours ≤ 30 天，uses ≤ 1000。
    pub fn create_join_code(&self, domain: &str, actor: &str, hours: i64, uses: i64) -> Result<(String, JoinCode)> {
        let hours = if hours <= 0 || hours > MAX_INVITE_HOURS { 7 * 24 } else { hours };
        let uses = if uses <= 0 || uses > 1000 { 1 } else { uses };
        let now = self.now();
        let code = new_join_code();
        let h = sha256_hex(&normalize_join_code(&code).unwrap_or_default());
        let (jc, mut ds) = self.with_actor(domain, actor, ROLE_ADMIN, |d, _| {
            d.join_codes.retain(|j| j.remaining > 0 && now < j.expires);
            if d.join_codes.len() >= 50 {
                return Err(DomainError::TooManyCodes);
            }
            let jc = JoinCode {
                id: rand_token(6),
                code_hash: h,
                expires: now.add(hours as i128 * HOUR),
                remaining: uses,
                created_by: actor.into(),
                created: now,
            };
            d.join_codes.push(jc.clone());
            Ok(jc)
        })?;
        if let Err(e) = self.save(&ds) {
            if let Some(d) = ds.get_mut(domain) {
                d.join_codes.pop();
            }
            return Err(e);
        }
        Ok((code, jc))
    }

    pub fn revoke_join_code(&self, domain: &str, actor: &str, id: &str) -> Result<()> {
        let ((), ds) = self.with_actor(domain, actor, ROLE_ADMIN, |d, _| {
            let i = d.join_codes.iter().position(|j| j.id == id).ok_or(DomainError::BadJoinCode)?;
            d.join_codes.remove(i);
            Ok(())
        })?;
        self.save(&ds)
    }

    /// 兑换设备加入码：命中则次数减一，返回所属域与设备注册令牌。
    pub fn redeem_join_code(&self, code: &str) -> Result<Joined> {
        let code = normalize_join_code(code).ok_or(DomainError::BadJoinCode)?;
        let h = sha256_hex(&code);
        let now = self.now();
        let mut ds = self.domains.lock().unwrap();
        let mut hit = None;
        for (id, d) in ds.iter() {
            for (i, j) in d.join_codes.iter().enumerate() {
                if j.remaining > 0 && now < j.expires && ct_eq(j.code_hash.as_bytes(), h.as_bytes()) {
                    hit = Some((id.clone(), i));
                }
            }
        }
        let (id, i) = hit.ok_or(DomainError::BadJoinCode)?;
        let d = ds.get_mut(&id).ok_or(DomainError::BadJoinCode)?;
        d.join_codes[i].remaining -= 1;
        let out = Joined { domain: d.id.clone(), name: d.name.clone(), token: enroll_token(d) };
        d.join_codes.retain(|j| j.remaining > 0 && now < j.expires);
        self.save(&ds)?;
        Ok(out)
    }

    /// 客户端提交加入申请，返回（申请 ID，密钥）；密钥明文只给客户端这一次。
    pub fn create_request(&self, domain: &str, name: &str, host: &str, os: &str, ip: &str) -> Result<(String, String)> {
        let domain = normalize_domain_id(domain);
        let now = self.now();
        let secret = rand_token(24);
        let clean = |s: &str, n: usize| s.chars().filter(|c| !c.is_control()).take(n).collect::<String>().trim().to_string();
        let r = JoinRequest {
            id: rand_token(9),
            secret_hash: sha256_hex(&secret),
            name: clean(name, 64),
            host: clean(host, 64),
            os: clean(os, 32),
            ip: clean(ip, 64),
            created: now,
            expires: now.add(REQUEST_HOURS * HOUR),
            status: REQ_PENDING.into(),
            decided_by: String::new(),
        };
        let id = r.id.clone();
        let mut ds = self.domains.lock().unwrap();
        let d = ds.get_mut(&domain).ok_or(DomainError::NoDomain)?;
        d.join_requests.retain(|r| now < r.expires);
        if d.join_requests.iter().filter(|r| r.status == REQ_PENDING).count() >= MAX_PENDING_REQUESTS {
            return Err(DomainError::TooManyRequests);
        }
        d.join_requests.push(r);
        if let Err(e) = self.save(&ds) {
            if let Some(d) = ds.get_mut(&domain) {
                d.join_requests.pop();
            }
            return Err(e);
        }
        Ok((id, secret))
    }

    /// 客户端查询申请结果。已批准/已拒绝的结果取走后删除记录；申请不存在（过期、被删）按拒绝处理。
    pub fn request_state(&self, domain: &str, id: &str, secret: &str) -> RequestState {
        let domain = normalize_domain_id(domain);
        let h = sha256_hex(secret);
        let now = self.now();
        let mut ds = self.domains.lock().unwrap();
        let Some(d) = ds.get_mut(&domain) else {
            return RequestState::Rejected;
        };
        let Some(i) = d
            .join_requests
            .iter()
            .position(|r| r.id == id && now < r.expires && ct_eq(r.secret_hash.as_bytes(), h.as_bytes()))
        else {
            return RequestState::Rejected;
        };
        let st = match d.join_requests[i].status.as_str() {
            REQ_PENDING => return RequestState::Pending,
            REQ_APPROVED => RequestState::Approved(Joined { domain: d.id.clone(), name: d.name.clone(), token: enroll_token(d) }),
            _ => RequestState::Rejected,
        };
        d.join_requests.remove(i);
        let _ = self.save(&ds);
        st
    }

    /// 管理员批准或拒绝加入申请。
    pub fn decide_request(&self, domain: &str, actor: &str, id: &str, approve: bool) -> Result<()> {
        let now = self.now();
        let ((), ds) = self.with_actor(domain, actor, ROLE_ADMIN, |d, _| {
            let r = d
                .join_requests
                .iter_mut()
                .find(|r| r.id == id && r.status == REQ_PENDING && now < r.expires)
                .ok_or(DomainError::NoRequest)?;
            r.status = if approve { REQ_APPROVED } else { REQ_REJECTED }.into();
            r.decided_by = actor.into();
            Ok(())
        })?;
        self.save(&ds)
    }

    /// 凭邀请码加入域，返回分配的角色。
    pub fn join(&self, domain: &str, code: &str, user: &str, pass: &str) -> Result<String> {
        let domain = normalize_domain_id(domain);
        check_creds(user, pass)?;
        let h = sha256_hex(code.trim());
        let now = self.now();
        let nu = new_user(user, ROLE_MEMBER, pass, now);
        let mut ds = self.domains.lock().unwrap();
        let d = ds.get_mut(&domain).ok_or(DomainError::BadInvite)?;
        Self::prune_invites(d, now);
        let mut idx = None;
        for (i, inv) in d.invites.iter().enumerate() {
            if ct_eq(inv.code_hash.as_bytes(), h.as_bytes()) {
                idx = Some(i);
            }
        }
        let i = idx.ok_or(DomainError::BadInvite)?;
        if d.users.contains_key(user) {
            return Err(DomainError::UserExists);
        }
        let role = d.invites[i].role.clone();
        d.users.insert(
            user.into(),
            DomainUser {
                role: role.clone(),
                ..nu
            },
        );
        d.invites[i].remaining -= 1;
        Self::prune_invites(d, now);
        d.touch();
        self.save(&ds)?;
        Ok(role)
    }

    /// 移除成员：所有者不可移除；管理员只能移除普通成员。
    pub fn remove_member(&self, domain: &str, actor: &str, user: &str) -> Result<()> {
        let ((), ds) = self.with_actor(domain, actor, ROLE_ADMIN, |d, actor_role| {
            let u = d.users.get(user).ok_or(DomainError::NoUser)?;
            if u.role == ROLE_OWNER {
                return Err(DomainError::OwnerImmortal);
            }
            if role_rank(&u.role) >= role_rank(actor_role) {
                return Err(DomainError::Forbidden);
            }
            d.users.remove(user);
            d.touch();
            Ok(())
        })?;
        self.save(&ds)
    }

    /// 仅所有者可调整成员角色（admin/member）。
    pub fn set_role(&self, domain: &str, actor: &str, user: &str, role: &str) -> Result<()> {
        if !valid_role(role) {
            return Err(DomainError::BadRole);
        }
        let ((), ds) = self.with_actor(domain, actor, ROLE_OWNER, |d, _| {
            let u = d.users.get_mut(user).ok_or(DomainError::NoUser)?;
            if u.role == ROLE_OWNER {
                return Err(DomainError::OwnerImmortal);
            }
            u.role = role.into();
            d.touch();
            Ok(())
        })?;
        self.save(&ds)
    }

    /// 成员修改自己的密码。
    pub fn change_password(&self, domain: &str, user: &str, old: &str, new: &str) -> Result<()> {
        self.authenticate(domain, user, old)?;
        check_creds(user, new)?;
        let salt = rand_token(16);
        let hash = hash_password(new, &salt);
        let mut ds = self.domains.lock().unwrap();
        let d = ds.get_mut(domain).ok_or(DomainError::NoDomain)?;
        let u = d.users.get_mut(user).ok_or(DomainError::NoUser)?;
        u.salt = salt;
        u.hash = hash;
        d.touch();
        self.save(&ds)
    }

    /// 成员修改自己的用户名和/或密码（须验证当前密码），返回修改后的用户名。
    /// new_user / new_pass 为空表示不改；改名不影响角色，邀请记录里的“创建人”保留原名。
    pub fn update_account(
        &self,
        domain: &str,
        user: &str,
        old: &str,
        new_user: &str,
        new_pass: &str,
    ) -> Result<String> {
        self.authenticate(domain, user, old)?;
        let name = if new_user.is_empty() { user } else { new_user };
        if !valid_username(name) {
            return Err(DomainError::BadUsername);
        }
        if !new_pass.is_empty() {
            check_creds(name, new_pass)?;
        }
        let cred = (!new_pass.is_empty()).then(|| {
            let salt = rand_token(16);
            let hash = hash_password(new_pass, &salt); // 哈希较慢，放在锁外
            (salt, hash)
        });
        let mut ds = self.domains.lock().unwrap();
        let d = ds.get_mut(domain).ok_or(DomainError::NoDomain)?;
        if name != user && d.users.contains_key(name) {
            return Err(DomainError::UserExists);
        }
        let mut u = d.users.remove(user).ok_or(DomainError::NoUser)?;
        u.username = name.to_string();
        if let Some((salt, hash)) = cred {
            u.salt = salt;
            u.hash = hash;
        }
        d.users.insert(name.to_string(), u);
        d.touch();
        self.save(&ds)?;
        Ok(name.to_string())
    }

    /// 返回设备注册令牌（管理员及以上可见）。
    pub fn enroll_token(&self, domain: &str, actor: &str) -> Result<String> {
        self.with_actor(domain, actor, ROLE_ADMIN, |d, _| Ok(enroll_token(d)))
            .map(|(t, _)| t)
    }

    /// 轮换设备注册令牌：旧令牌立即失效（已在线设备不受影响，重连时需新令牌）。
    pub fn rotate_enroll(&self, domain: &str, actor: &str) -> Result<String> {
        let new = rand_token(24);
        let ((tok, old), mut ds) = self.with_actor(domain, actor, ROLE_ADMIN, |d, _| {
            let old = std::mem::replace(&mut d.enroll_secret, new);
            d.touch();
            Ok((enroll_token(d), old))
        })?;
        if let Err(e) = self.save(&ds) {
            if let Some(d) = ds.get_mut(domain) {
                d.enroll_secret = old;
            }
            return Err(e);
        }
        Ok(tok)
    }

    /// 解析 Agent 提交的令牌，命中则返回所属域。
    pub fn domain_for_enroll_token(&self, tok: &str) -> Option<String> {
        let rest = tok.strip_prefix(ENROLL_PREFIX)?;
        let (id, secret) = rest.split_once('.')?;
        if secret.is_empty() {
            return None;
        }
        let ds = self.domains.lock().unwrap();
        let d = ds.get(id)?;
        ct_eq(secret.as_bytes(), d.enroll_secret.as_bytes()).then(|| id.to_string())
    }

    fn view_of(&self, d: &Domain, members: bool, invites: bool) -> DomainView {
        let mut v = DomainView {
            id: d.id.clone(),
            name: d.name.clone(),
            created: d.created,
            members: vec![],
            invites: vec![],
            join_codes: vec![],
            join_requests: vec![],
            count: d.users.len(),
        };
        if members {
            v.members = d
                .users
                .values()
                .map(|u| MemberView {
                    username: u.username.clone(),
                    role: u.role.clone(),
                    created: u.created,
                })
                .collect();
            v.members.sort_by(|a, b| {
                role_rank(&b.role)
                    .cmp(&role_rank(&a.role))
                    .then_with(|| a.username.cmp(&b.username))
            });
        }
        if invites {
            let now = self.now();
            v.invites = d
                .invites
                .iter()
                .filter(|i| i.remaining > 0 && now < i.expires)
                .map(|i| InviteView {
                    id: i.id.clone(),
                    role: i.role.clone(),
                    expires: i.expires,
                    remaining: i.remaining,
                    created_by: i.created_by.clone(),
                })
                .collect();
            v.join_codes = d
                .join_codes
                .iter()
                .filter(|j| j.remaining > 0 && now < j.expires)
                .map(|j| JoinCodeView {
                    id: j.id.clone(),
                    expires: j.expires,
                    remaining: j.remaining,
                    created_by: j.created_by.clone(),
                    created: j.created,
                })
                .collect();
            v.join_requests = d
                .join_requests
                .iter()
                .filter(|r| r.status == REQ_PENDING && now < r.expires)
                .map(|r| JoinRequestView {
                    id: r.id.clone(),
                    name: r.name.clone(),
                    host: r.host.clone(),
                    os: r.os.clone(),
                    ip: r.ip.clone(),
                    created: r.created,
                })
                .collect();
        }
        v
    }

    pub fn view(&self, domain: &str, with_invites: bool) -> Option<DomainView> {
        let ds = self.domains.lock().unwrap();
        ds.get(domain).map(|d| self.view_of(d, true, with_invites))
    }

    /// 供系统管理员查看所有域（不含成员明细），按 ID 排序。
    pub fn list(&self) -> Vec<DomainView> {
        let ds = self.domains.lock().unwrap();
        ds.values().map(|d| self.view_of(d, false, false)).collect()
    }

    /// 删除整个域（仅系统管理员）。
    pub fn delete(&self, domain: &str) -> Result<()> {
        let mut ds = self.domains.lock().unwrap();
        let d = ds.remove(domain).ok_or(DomainError::NoDomain)?;
        let ts = now_ms().max(d.rev.saturating_add(1));
        self.deleted.lock().unwrap().insert(domain.into(), ts);
        if let Err(e) = self.save(&ds) {
            ds.insert(domain.into(), d);
            return Err(e);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    //! 移植自 Go 版 domain_test.go 的存储层用例。
    use super::*;
    use DomainError::*;

    fn mem() -> DomainStore {
        DomainStore::open(None).unwrap()
    }

    fn must_register(s: &DomainStore, id: &str, owner: &str) -> Domain {
        s.register(id, &format!("{id} 公司"), owner, "password1")
            .unwrap()
    }

    #[test]
    fn register_validation() {
        let s = mem();
        for (id, user, pass, want) in [
            ("a", "bob", "password1", BadDomainId),
            ("-acme", "bob", "password1", BadDomainId),
            ("acme_co", "bob", "password1", BadDomainId),
            ("acme", "bo|b", "password1", BadUsername),
            ("acme", "bob", "short", WeakPassword),
        ] {
            assert_eq!(
                s.register(id, "", user, pass).err(),
                Some(want),
                "{id} {user}"
            );
        }
        must_register(&s, "Acme", "bob"); // 大写会被规范化
        assert_eq!(
            s.register("acme", "", "eve", "password1").err(),
            Some(DomainExists)
        );
    }

    #[test]
    fn auth_and_invites() {
        let s = mem();
        must_register(&s, "acme", "boss");
        assert_eq!(
            s.authenticate("ACME", "boss", "password1"),
            Ok(ROLE_OWNER.into())
        );
        assert_eq!(s.authenticate("acme", "boss", "wrong-pass"), Err(BadLogin));
        assert_eq!(s.authenticate("acme", "ghost", "password1"), Err(BadLogin));

        let (code, _) = s.create_invite("acme", "boss", ROLE_ADMIN, 1, 1).unwrap();
        assert_eq!(
            s.join("acme", "bad-code", "alice", "password1"),
            Err(BadInvite)
        );
        assert_eq!(
            s.join("acme", &code, "alice", "password1"),
            Ok(ROLE_ADMIN.into())
        );
        assert_eq!(
            s.join("acme", &code, "carol", "password1"),
            Err(BadInvite),
            "一次性邀请码不能重复使用"
        );

        assert_eq!(
            s.create_invite("acme", "alice", ROLE_ADMIN, 1, 1).err(),
            Some(Forbidden)
        );
        let (code2, _) = s.create_invite("acme", "alice", ROLE_MEMBER, 1, 5).unwrap();
        s.join("acme", &code2, "dave", "password1").unwrap();
        assert_eq!(s.join("acme", &code2, "dave", "password1"), Err(UserExists));
        assert_eq!(
            s.create_invite("acme", "dave", ROLE_MEMBER, 1, 1).err(),
            Some(Forbidden)
        );

        // 过期
        let (code3, _) = s.create_invite("acme", "boss", ROLE_MEMBER, 1, 1).unwrap();
        s.shift_clock(2 * 3600);
        assert_eq!(s.join("acme", &code3, "erin", "password1"), Err(BadInvite));
        s.shift_clock(0);

        // 撤销
        let (code4, inv4) = s.create_invite("acme", "boss", ROLE_MEMBER, 1, 1).unwrap();
        s.revoke_invite("acme", "boss", &inv4.id).unwrap();
        assert_eq!(s.join("acme", &code4, "frank", "password1"), Err(BadInvite));
    }

    #[test]
    fn update_account() {
        let s = mem();
        must_register(&s, "acme", "boss");
        let (code, _) = s.create_invite("acme", "boss", ROLE_MEMBER, 1, 1).unwrap();
        s.join("acme", &code, "alice", "password1").unwrap();
        assert_eq!(
            s.update_account("acme", "boss", "wrong", "boss2", ""),
            Err(DomainError::BadLogin)
        );
        assert_eq!(
            s.update_account("acme", "boss", "password1", "alice", ""),
            Err(DomainError::UserExists)
        );
        assert_eq!(
            s.update_account("acme", "boss", "password1", "bo|ss", ""),
            Err(DomainError::BadUsername)
        );
        assert_eq!(
            s.update_account("acme", "boss", "password1", "", "short"),
            Err(DomainError::WeakPassword)
        );
        assert_eq!(
            s.update_account("acme", "boss", "password1", "chief", "password2"),
            Ok("chief".into())
        );
        assert_eq!(s.role("acme", "boss"), None);
        assert_eq!(
            s.authenticate("acme", "chief", "password2"),
            Ok(ROLE_OWNER.into())
        );
        assert_eq!(
            s.update_account("acme", "chief", "password2", "", "password3"),
            Ok("chief".into())
        );
        assert_eq!(
            s.authenticate("acme", "chief", "password3"),
            Ok(ROLE_OWNER.into())
        );
    }

    #[test]
    fn roles() {
        let s = mem();
        must_register(&s, "acme", "boss");
        let (c1, _) = s.create_invite("acme", "boss", ROLE_ADMIN, 1, 2).unwrap();
        s.join("acme", &c1, "admin1", "password1").unwrap();
        s.join("acme", &c1, "admin2", "password1").unwrap();
        let (c2, _) = s.create_invite("acme", "boss", ROLE_MEMBER, 1, 2).unwrap();
        s.join("acme", &c2, "m1", "password1").unwrap();
        s.join("acme", &c2, "m2", "password1").unwrap();

        assert_eq!(
            s.remove_member("acme", "admin1", "boss"),
            Err(OwnerImmortal)
        );
        assert_eq!(s.remove_member("acme", "admin1", "admin2"), Err(Forbidden));
        assert_eq!(s.remove_member("acme", "m1", "m2"), Err(Forbidden));
        s.remove_member("acme", "admin1", "m1").unwrap();
        assert_eq!(s.role("acme", "m1"), None);
        assert_eq!(
            s.set_role("acme", "admin1", "m2", ROLE_ADMIN),
            Err(Forbidden)
        );
        s.set_role("acme", "boss", "m2", ROLE_ADMIN).unwrap();
        assert_eq!(s.role("acme", "m2").as_deref(), Some(ROLE_ADMIN));
        assert_eq!(
            s.set_role("acme", "boss", "boss", ROLE_MEMBER),
            Err(OwnerImmortal)
        );
        assert_eq!(s.set_role("acme", "boss", "m2", ROLE_OWNER), Err(BadRole));
    }

    #[test]
    fn enroll_token_and_persistence() {
        let dir = std::env::temp_dir().join(format!("rdesk-test-{}", rand_token(6)));
        let path = dir.join("sub").join("domains.json");
        let s = DomainStore::open(Some(path.clone())).unwrap();
        must_register(&s, "acme", "boss");
        must_register(&s, "beta", "bob");
        let tok = s.enroll_token("acme", "boss").unwrap();
        assert!(tok.starts_with("d.acme."));
        assert_eq!(s.domain_for_enroll_token(&tok).as_deref(), Some("acme"));
        let forged = format!("d.beta.{}", tok.trim_start_matches("d.acme."));
        assert_eq!(
            s.domain_for_enroll_token(&forged),
            None,
            "跨域伪造令牌应失败"
        );
        for bad in ["", "d.", "d.acme", "d.acme.", "x.acme.abc", "d.nope.abc"] {
            assert_eq!(s.domain_for_enroll_token(bad), None, "{bad}");
        }

        let s2 = DomainStore::open(Some(path.clone())).unwrap();
        s2.authenticate("acme", "boss", "password1").unwrap();
        assert_eq!(s2.domain_for_enroll_token(&tok).as_deref(), Some("acme"));

        let nt = s2.rotate_enroll("acme", "boss").unwrap();
        assert_ne!(nt, tok);
        assert_eq!(s2.domain_for_enroll_token(&tok), None);
        s2.change_password("acme", "boss", "password1", "newpassword")
            .unwrap();
        s2.authenticate("acme", "boss", "newpassword").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Go 版写出的数据文件（含 null 邀请列表、带时区与纳秒的时间）能被读取并登录。
    #[test]
    fn reads_go_data_file() {
        let salt = "c2FsdHNhbHRzYWx0c2FsdA";
        let hash = hash_password("password1", salt);
        let json = format!(
            r#"{{"version":1,"domains":{{"acme":{{"id":"acme","name":"Acme","enroll_secret":"sek","created":"2026-12-02T12:00:00.123456789+08:00",
            "users":{{"boss":{{"username":"boss","role":"owner","salt":"{salt}","hash":"{hash}","created":"2026-12-02T04:00:00Z"}}}},"invites":null}}}}}}"#
        );
        let dir = std::env::temp_dir().join(format!("rdesk-test-{}", rand_token(6)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("domains.json");
        std::fs::write(&path, json).unwrap();
        let s = DomainStore::open(Some(path)).unwrap();
        assert_eq!(
            s.authenticate("acme", "boss", "password1"),
            Ok(ROLE_OWNER.into())
        );
        assert_eq!(
            s.domain_for_enroll_token("d.acme.sek").as_deref(),
            Some("acme")
        );
        assert_eq!(
            s.view("acme", true).unwrap().created.to_rfc3339(),
            "2026-12-02T04:00:00.123456789Z"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// PBKDF2 参数与 Go 版一致（已知向量：RFC 7914 §11 的 PBKDF2-HMAC-SHA256，1 次迭代）。
    #[test]
    fn pbkdf2_vector() {
        let mut out = [0u8; 64];
        pbkdf2::pbkdf2_hmac::<Sha256>(b"passwd", b"salt", 1, &mut out);
        assert_eq!(&out[..4], &[0x55, 0xac, 0x04, 0x6e]);
    }

    #[test]
    fn join_codes() {
        let s = mem();
        must_register(&s, "acme", "boss");
        s.join("acme", &s.create_invite("acme", "boss", ROLE_MEMBER, 1, 1).unwrap().0, "m", "password1")
            .unwrap();
        assert_eq!(s.create_join_code("acme", "m", 24, 2).err(), Some(Forbidden));
        let (code, jc) = s.create_join_code("acme", "boss", 24, 2).unwrap();
        assert_eq!(code.len(), 9, "{code}");
        assert!(normalize_join_code(&code).is_some());
        assert_eq!(s.view("acme", true).unwrap().join_codes.len(), 1);
        let tok = s.enroll_token("acme", "boss").unwrap();
        let j = s.redeem_join_code(&code.to_lowercase().replace('-', " ")).unwrap();
        assert_eq!(j, Joined { domain: "acme".into(), name: "acme 公司".into(), token: tok.clone() });
        assert_eq!(s.domain_for_enroll_token(&j.token).as_deref(), Some("acme"));
        assert!(s.redeem_join_code(&code).is_ok());
        assert_eq!(s.redeem_join_code(&code).err(), Some(BadJoinCode)); // 次数用完
        assert!(s.view("acme", true).unwrap().join_codes.is_empty());
        // 过期
        let (c2, _) = s.create_join_code("acme", "boss", 1, 5).unwrap();
        s.shift_clock(2 * 3600);
        assert_eq!(s.redeem_join_code(&c2).err(), Some(BadJoinCode));
        s.shift_clock(0);
        // 作废
        let (c3, j3) = s.create_join_code("acme", "boss", 24, 5).unwrap();
        assert_eq!(s.revoke_join_code("acme", "boss", &jc.id).err(), Some(BadJoinCode));
        s.revoke_join_code("acme", "boss", &j3.id).unwrap();
        assert_eq!(s.redeem_join_code(&c3).err(), Some(BadJoinCode));
        assert_eq!(s.redeem_join_code("bad").err(), Some(BadJoinCode));
    }

    #[test]
    fn join_codes_not_written_when_unused() {
        let s = mem();
        let d = must_register(&s, "acme", "boss");
        let v = serde_json::to_value(&d).unwrap();
        assert!(v.get("join_codes").is_none(), "{v}");
    }

    #[test]
    fn join_requests() {
        let s = mem();
        must_register(&s, "acme", "boss");
        assert_eq!(s.create_request("nope", "pc", "h", "linux", "1.2.3.4").err(), Some(NoDomain));
        let (id, sec) = s.create_request("ACME", "财务电脑", "pc1", "windows", "1.2.3.4").unwrap();
        assert_eq!(s.request_state("acme", &id, &sec), RequestState::Pending);
        assert_eq!(s.request_state("acme", &id, "wrong"), RequestState::Rejected);
        let v = s.view("acme", true).unwrap();
        assert_eq!(v.join_requests.len(), 1);
        assert_eq!(v.join_requests[0].name, "财务电脑");
        assert_eq!(s.decide_request("acme", "nobody", &id, true).err(), Some(Forbidden));
        s.decide_request("acme", "boss", &id, true).unwrap();
        assert_eq!(s.decide_request("acme", "boss", &id, false).err(), Some(NoRequest));
        assert!(s.view("acme", true).unwrap().join_requests.is_empty());
        let tok = s.enroll_token("acme", "boss").unwrap();
        match s.request_state("acme", &id, &sec) {
            RequestState::Approved(j) => assert_eq!(j.token, tok),
            st => panic!("{st:?}"),
        }
        // 取走后记录删除
        assert_eq!(s.request_state("acme", &id, &sec), RequestState::Rejected);
        // 拒绝
        let (id2, sec2) = s.create_request("acme", "", "pc2", "macos", "").unwrap();
        s.decide_request("acme", "boss", &id2, false).unwrap();
        assert_eq!(s.request_state("acme", &id2, &sec2), RequestState::Rejected);
        // 过期
        let (id3, sec3) = s.create_request("acme", "", "pc3", "linux", "").unwrap();
        s.shift_clock(8 * 24 * 3600);
        assert_eq!(s.request_state("acme", &id3, &sec3), RequestState::Rejected);
    }
}
