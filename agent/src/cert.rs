//! 设备证书：设备密钥（Ed25519）+ 由域签名密钥签发的证书，用于设备之间直连时互相确认身份
//! （“你是本域的设备，且没被吊销”）。客户端与服务端共用。
//!
//! 证书 = `{"body": "<JSON 文本>", "sig": "<base64url>"}`，签名覆盖 body 的原始字节（不重新序列化）。
//! body 字段：`v`=1、`id` 数字设备 ID、`dom` 域（空 = 全局令牌接入的设备）、`pk` 设备公钥、
//! `iss` 签发者公钥（域签名密钥）、`iat`/`exp` Unix 秒。公钥、签名都用无填充 base64url。
//! 服务端只用签发部分、客户端只用校验部分，单独编译某一端时另一部分没用到。
#![allow(dead_code)]

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

/// 证书有效期：30 天；设备在线时每次连接都会换新证书。
pub const VALID_SECS: u64 = 30 * 86400;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Cert {
    pub body: String,
    pub sig: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Claims {
    pub v: u32,
    pub id: String,
    #[serde(default)]
    pub dom: String,
    pub pk: String,
    pub iss: String,
    pub iat: u64,
    pub exp: u64,
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 随机生成 32 字节私钥种子（base64url）。
pub fn new_seed() -> String {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).expect("系统随机数不可用");
    B64.encode(b)
}

/// 由私钥种子得到签名密钥；格式不对返回 None。
pub fn signing_key(seed: &str) -> Option<SigningKey> {
    let b: [u8; 32] = B64.decode(seed).ok()?.try_into().ok()?;
    Some(SigningKey::from_bytes(&b))
}

pub fn public_of(k: &SigningKey) -> String {
    B64.encode(k.verifying_key().to_bytes())
}

fn verifying_key(pk: &str) -> Option<VerifyingKey> {
    let b: [u8; 32] = B64.decode(pk).ok()?.try_into().ok()?;
    VerifyingKey::from_bytes(&b).ok()
}

/// 公钥是否为合法的 Ed25519 公钥（base64url 32 字节）。
pub fn valid_public(pk: &str) -> bool {
    pk.len() <= 64 && verifying_key(pk).is_some()
}

/// 公钥指纹：SHA-256 前 8 字节的十六进制，按 4 位分组显示（例如 3f2a-9c1e-5b7d-4e8a）。
pub fn fingerprint(pk: &str) -> String {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(pk.as_bytes());
    let hex: String = h[..8].iter().map(|b| format!("{b:02x}")).collect();
    hex.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join("-")
}

/// 用签发者密钥为设备签发证书。
pub fn issue(issuer: &SigningKey, id: &str, dom: &str, pk: &str, iat: u64) -> Cert {
    let c = Claims {
        v: 1,
        id: id.to_string(),
        dom: dom.to_string(),
        pk: pk.to_string(),
        iss: public_of(issuer),
        iat,
        exp: iat + VALID_SECS,
    };
    let body = serde_json::to_string(&c).unwrap_or_default();
    sign_body(issuer, body)
}

/// 签名一段已经序列化好的证书内容（集群里由域所在节点代签时用）。
pub fn sign_body(issuer: &SigningKey, body: String) -> Cert {
    let sig = B64.encode(issuer.sign(body.as_bytes()).to_bytes());
    Cert { body, sig }
}

/// 解析证书内容（不验签）。
pub fn claims(c: &Cert) -> Option<Claims> {
    if c.body.len() > 2048 {
        return None;
    }
    serde_json::from_str(&c.body).ok()
}

/// 验证证书：签名正确、签发者在信任列表里、在有效期内。返回证书内容。
pub fn verify(c: &Cert, trusted: &[String], now: u64) -> Result<Claims, &'static str> {
    let cl = claims(c).ok_or("证书格式不正确")?;
    if cl.v != 1 {
        return Err("不支持的证书版本");
    }
    if !trusted.iter().any(|t| t == &cl.iss) {
        return Err("证书不是受信任的域签发的");
    }
    let key = verifying_key(&cl.iss).ok_or("签发者公钥不正确")?;
    let sig: [u8; 64] = B64
        .decode(&c.sig)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or("签名格式不正确")?;
    key.verify(c.body.as_bytes(), &Signature::from_bytes(&sig))
        .map_err(|_| "签名不正确")?;
    if !valid_public(&cl.pk) {
        return Err("设备公钥不正确");
    }
    if now + 300 < cl.iat {
        return Err("证书签发时间在未来");
    }
    if now > cl.exp {
        return Err("证书已过期");
    }
    Ok(cl)
}

// 设备直连握手（下一步）用
/// 设备用自己的私钥对挑战签名（直连握手时证明持有证书里的公钥）。
pub fn sign_challenge(k: &SigningKey, challenge: &[u8]) -> String {
    B64.encode(k.sign(challenge).to_bytes())
}

pub fn verify_challenge(pk: &str, challenge: &[u8], sig: &str) -> bool {
    let (Some(key), Some(sig)) = (
        verifying_key(pk),
        B64.decode(sig)
            .ok()
            .and_then(|b| <[u8; 64]>::try_from(b).ok()),
    ) else {
        return false;
    };
    key.verify(challenge, &Signature::from_bytes(&sig)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_and_verify() {
        let ca = signing_key(&new_seed()).unwrap();
        let dev = signing_key(&new_seed()).unwrap();
        let pk = public_of(&dev);
        let t = 1_800_000_000;
        let c = issue(&ca, "123456789", "acme", &pk, t);
        let trusted = vec![public_of(&ca)];
        let cl = verify(&c, &trusted, t + 10).unwrap();
        assert_eq!(
            (cl.id.as_str(), cl.dom.as_str(), cl.pk.as_str()),
            ("123456789", "acme", pk.as_str())
        );

        // 不受信任的签发者、过期、篡改、签名错误
        assert!(verify(&c, &[public_of(&dev)], t).is_err());
        assert_eq!(verify(&c, &trusted, t + VALID_SECS + 1), Err("证书已过期"));
        let mut bad = c.clone();
        bad.body = bad.body.replace("acme", "beta");
        assert_eq!(verify(&bad, &trusted, t), Err("签名不正确"));
        let mut bad = c.clone();
        bad.sig = B64.encode([0u8; 64]);
        assert_eq!(verify(&bad, &trusted, t), Err("签名不正确"));

        // 挑战签名
        let ch = b"nonce-123";
        let s = sign_challenge(&dev, ch);
        assert!(verify_challenge(&pk, ch, &s));
        assert!(!verify_challenge(&pk, b"other", &s));
        assert!(!verify_challenge(&public_of(&ca), ch, &s));

        assert!(valid_public(&pk));
        assert!(!valid_public("abc"));
        assert_eq!(fingerprint(&pk).len(), 19);
    }
}
