//! 操作审计日志：记录登录、远程查看开始/结束、设备管理、电源操作、域变更等事件。
//! 持久化到与 domains.json 同目录的 audit.jsonl（每行一条 JSON，权限 0600，超 2 MB 自动轮转）。

use super::auth::Identity;
use super::util;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::SystemTime;

const MAX_MEM: usize = 1000;
const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AuditEntry {
    pub ts: String,
    pub user: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub domain: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ip: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

pub struct AuditLog {
    path: Option<PathBuf>,
    entries: Mutex<VecDeque<AuditEntry>>,
}

impl AuditLog {
    pub fn open(path: Option<PathBuf>) -> Self {
        let mut entries = VecDeque::with_capacity(256);
        if let Some(p) = &path {
            if let Ok(text) = std::fs::read_to_string(p) {
                for line in text.lines() {
                    if let Ok(e) = serde_json::from_str::<AuditEntry>(line) {
                        if entries.len() >= MAX_MEM {
                            entries.pop_front();
                        }
                        entries.push_back(e);
                    }
                }
            }
        }
        Self {
            path,
            entries: Mutex::new(entries),
        }
    }

    pub fn record(
        &self,
        user: impl Into<String>,
        domain: impl Into<String>,
        ip: impl Into<String>,
        action: impl Into<String>,
        target: impl Into<String>,
        detail: impl Into<String>,
    ) {
        let entry = AuditEntry {
            ts: util::rfc3339(SystemTime::now()),
            user: user.into(),
            domain: domain.into(),
            ip: ip.into(),
            action: action.into(),
            target: target.into(),
            detail: detail.into(),
        };
        let line = serde_json::to_string(&entry).unwrap_or_default();
        {
            let mut g = self.entries.lock().unwrap();
            if g.len() >= MAX_MEM {
                g.pop_front();
            }
            g.push_back(entry);
        }
        let Some(path) = &self.path else { return };
        if line.is_empty() {
            return;
        }
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        // 超过 2 MB 时重写为最近记录，避免磁盘无限增长
        if std::fs::metadata(path).map(|m| m.len() > MAX_FILE_BYTES).unwrap_or(false) {
            let dump: String = {
                let g = self.entries.lock().unwrap();
                g.iter()
                    .filter_map(|e| serde_json::to_string(e).ok())
                    .collect::<Vec<_>>()
                    .join("\n")
                    + "\n"
            };
            let _ = util::write_private(path, dump.as_bytes());
            return;
        }
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{line}");
        }
    }

    /// 返回最新的审计记录（倒序，最新在前）。
    /// 系统管理员看全部；域管理员/所有者看本域；普通成员只看自己的操作。
    pub fn list(&self, who: &Identity, limit: usize) -> Vec<AuditEntry> {
        let g = self.entries.lock().unwrap();
        let is_domain_admin = who.role == "owner" || who.role == "admin";
        g.iter()
            .rev()
            .filter(|e| {
                if who.is_system() {
                    true
                } else if is_domain_admin {
                    e.domain == who.domain
                } else {
                    e.domain == who.domain && e.user == who.user
                }
            })
            .take(limit.clamp(1, 500))
            .cloned()
            .collect()
    }
}

/// 构造并发送 Wake-on-LAN 魔术包（6 字节 0xFF + 16 次 6 字节 MAC）到局域网广播地址。
pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 12 {
        return None;
    }
    let mut out = [0u8; 6];
    for i in 0..6 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    if out == [0; 6] || out == [0xff; 6] {
        return None;
    }
    Some(out)
}

pub fn send_wol(mac_str: &str) -> Result<(), String> {
    let mac = parse_mac(mac_str).ok_or_else(|| "无效的 MAC 地址".to_string())?;
    let mut pkt = [0u8; 102];
    pkt[..6].fill(0xff);
    for i in 0..16 {
        pkt[6 + i * 6..6 + (i + 1) * 6].copy_from_slice(&mac);
    }
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    sock.set_broadcast(true).map_err(|e| e.to_string())?;
    sock.send_to(&pkt, "255.255.255.255:9")
        .map_err(|e| format!("发送唤醒包失败：{e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wol_mac_parsing() {
        assert_eq!(parse_mac("aa:bb:cc:dd:ee:ff"), Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]));
        assert_eq!(parse_mac("AA-BB-CC-11-22-33"), Some([0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33]));
        assert_eq!(parse_mac("00:00:00:00:00:00"), None);
        assert_eq!(parse_mac("ff:ff:ff:ff:ff:ff"), None);
        assert_eq!(parse_mac("bad"), None);
    }

    #[test]
    fn audit_log_filtering() {
        let log = AuditLog::open(None);
        log.record("alice", "acme", "1.2.3.4", "view_start", "123456789", "pc1");
        log.record("bob", "acme", "1.2.3.5", "view_start", "987654321", "pc2");
        log.record("admin", "", "127.0.0.1", "device_remove", "111222333", "");
        let sys = Identity { domain: "".into(), user: "admin".into(), role: "system".into() };
        let adm = Identity { domain: "acme".into(), user: "alice".into(), role: "owner".into() };
        let mem = Identity { domain: "acme".into(), user: "bob".into(), role: "member".into() };
        assert_eq!(log.list(&sys, 50).len(), 3);
        assert_eq!(log.list(&adm, 50).len(), 2);
        assert_eq!(log.list(&mem, 50).len(), 1);
    }
}
