//! 设备证书的签发端：每个域一把 Ed25519 签名密钥（域 = 信任根），设备接入时为它带来的设备公钥签发证书。
//! 密钥与吊销列表存在 `-data` 同目录的 keys.json（权限 0600）；首次为某个域签发时才生成该域的密钥。
//!
//! 只有新版 Agent 会在 /ws/agent 上带 `pk`（设备公钥），服务端才会额外发一条 `cert` 消息；
//! 旧版 Agent 不带 pk，收不到任何新消息，行为与以前完全相同。
//!
//! 全局令牌接入的设备（域为空）：单机时用本节点的密钥；启用集群时由集群密钥派生，各节点相同，
//! 所以连在不同节点上的设备互相认可。域设备的证书由域所在节点签发（见 cluster.rs 的 sign/signr）。

use super::util;
use crate::cert::{self, Cert};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;

#[derive(Serialize, Deserialize, Default)]
struct KeysFile {
    version: u32,
    #[serde(default)]
    domains: BTreeMap<String, DomKeys>,
}

#[derive(Serialize, Deserialize, Default, Clone)]
struct DomKeys {
    /// 签名密钥种子（base64url 32 字节）
    seed: String,
    /// 已吊销的设备公钥；证书到期后不再需要，随之清理
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    revoked: Vec<Revoked>,
}

#[derive(Serialize, Deserialize, Clone)]
struct Revoked {
    pk: String,
    until: u64,
}

/// 下发给设备的证书包：证书本身、本域受信任的签发者公钥、本域吊销列表。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Bundle {
    pub cert: Cert,
    pub trust: Vec<String>,
    #[serde(default)]
    pub revoked: Vec<String>,
}

impl Bundle {
    pub fn to_msg(&self) -> serde_json::Value {
        serde_json::json!({"type": "cert", "cert": self.cert, "trust": self.trust, "revoked": self.revoked})
    }
}

pub struct Certs {
    path: Option<PathBuf>,
    st: Mutex<KeysFile>,
}

/// 集群里全局设备（域为空）的签名密钥：由集群密钥派生，各节点一致。
pub fn cluster_global_key(cluster_key: &str) -> SigningKey {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(format!("rdesk-device-ca|{cluster_key}").as_bytes());
    SigningKey::from_bytes(&h.into())
}

impl Certs {
    pub fn open(path: Option<PathBuf>) -> Result<Self, String> {
        let mut st = KeysFile::default();
        if let Some(p) = &path {
            match std::fs::read(p) {
                Ok(b) => {
                    st = serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", p.display()))?
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("{}: {e}", p.display())),
            }
        }
        Ok(Certs {
            path,
            st: Mutex::new(st),
        })
    }

    fn save(&self, st: &KeysFile) {
        let Some(path) = &self.path else { return };
        let res = serde_json::to_vec_pretty(st)
            .map_err(std::io::Error::other)
            .and_then(|b| util::write_private(path, &b));
        if let Err(e) = res {
            eprintln!("保存设备签名密钥 {} 失败：{e}", path.display());
        }
    }

    /// 域的签名密钥；没有则生成并保存。
    fn key(&self, dom: &str) -> SigningKey {
        let mut st = self.st.lock().unwrap();
        if let Some(k) = st.domains.get(dom).and_then(|d| cert::signing_key(&d.seed)) {
            return k;
        }
        let seed = cert::new_seed();
        st.domains.insert(
            dom.to_string(),
            DomKeys {
                seed: seed.clone(),
                revoked: Vec::new(),
            },
        );
        self.save(&st);
        cert::signing_key(&seed).expect("新生成的密钥")
    }

    /// 本域当前有效的吊销列表（顺带清理已过期的条目）。
    fn revoked(&self, dom: &str, now: u64) -> Vec<String> {
        let mut st = self.st.lock().unwrap();
        let Some(d) = st.domains.get_mut(dom) else {
            return Vec::new();
        };
        let n = d.revoked.len();
        d.revoked.retain(|r| r.until >= now);
        let out = d.revoked.iter().map(|r| r.pk.clone()).collect();
        if d.revoked.len() != n {
            self.save(&st);
        }
        out
    }

    /// 为设备签发证书。global 为集群派生的全局密钥（域为空且启用集群时）。
    pub fn issue(
        &self,
        dom: &str,
        id: &str,
        pk: &str,
        global: Option<&SigningKey>,
    ) -> Option<Bundle> {
        if !cert::valid_public(pk) {
            return None;
        }
        let now = cert::now();
        let key = match global.filter(|_| dom.is_empty()) {
            Some(k) => k.clone(),
            None => self.key(dom),
        };
        Some(Bundle {
            cert: cert::issue(&key, id, dom, pk, now),
            trust: vec![cert::public_of(&key)],
            revoked: self.revoked(dom, now),
        })
    }

    /// 吊销设备公钥（设备被移除、或换了新密钥）。证书有效期过后自动从列表清掉。
    pub fn revoke(&self, dom: &str, pk: &str) {
        if !cert::valid_public(pk) {
            return;
        }
        let mut st = self.st.lock().unwrap();
        let Some(d) = st.domains.get_mut(dom) else {
            return;
        }; // 没签过证书的域无需吊销
        let until = cert::now() + cert::VALID_SECS;
        match d.revoked.iter_mut().find(|r| r.pk == pk) {
            Some(r) => r.until = until,
            None => d.revoked.push(Revoked {
                pk: pk.to_string(),
                until,
            }),
        }
        self.save(&st);
    }

    /// 域被删除：丢掉它的签名密钥，已签发的证书随之失去信任根。
    pub fn drop_domain(&self, dom: &str) {
        let mut st = self.st.lock().unwrap();
        if st.domains.remove(dom).is_some() {
            self.save(&st);
        }
    }

    /// 域的签发者公钥（没有则为空），供管理后台显示指纹。
    #[allow(dead_code)]
    pub fn public(&self, dom: &str) -> Option<String> {
        let st = self.st.lock().unwrap();
        st.domains
            .get(dom)
            .and_then(|d| cert::signing_key(&d.seed))
            .map(|k| cert::public_of(&k))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_revoke_persist() {
        let dir = std::env::temp_dir().join(format!("rdesk-certs-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("keys.json");
        let _ = std::fs::remove_file(&path);
        let dev = cert::signing_key(&cert::new_seed()).unwrap();
        let pk = cert::public_of(&dev);

        let c = Certs::open(Some(path.clone())).unwrap();
        assert!(c.issue("acme", "123456789", "bad", None).is_none());
        let b = c.issue("acme", "123456789", &pk, None).unwrap();
        let cl = cert::verify(&b.cert, &b.trust, cert::now()).unwrap();
        assert_eq!((cl.dom.as_str(), cl.id.as_str()), ("acme", "123456789"));
        assert!(b.revoked.is_empty());

        // 重启后同一把密钥
        let c = Certs::open(Some(path.clone())).unwrap();
        let b2 = c.issue("acme", "123456780", &pk, None).unwrap();
        assert_eq!(b.trust, b2.trust);
        // 不同域不同密钥
        let b3 = c.issue("beta", "123456781", &pk, None).unwrap();
        assert_ne!(b.trust, b3.trust);
        assert!(cert::verify(&b3.cert, &b.trust, cert::now()).is_err());

        c.revoke("acme", &pk);
        assert_eq!(
            c.issue("acme", "123456789", &pk, None).unwrap().revoked,
            vec![pk.clone()]
        );
        c.drop_domain("acme");
        let b4 = c.issue("acme", "123456789", &pk, None).unwrap();
        assert_ne!(b4.trust, b.trust);
        assert!(b4.revoked.is_empty());

        // 集群全局密钥：各节点一致
        let g = cluster_global_key("secret-key-123");
        let x = c.issue("", "123456789", &pk, Some(&g)).unwrap();
        let y = Certs::open(None)
            .unwrap()
            .issue(
                "",
                "123456789",
                &pk,
                Some(&cluster_global_key("secret-key-123")),
            )
            .unwrap();
        assert_eq!(x.trust, y.trust);
        assert_eq!(cert::public_of(&g), x.trust[0]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
