//! 本地数据目录：$AC_HOME，默认 ~/.agentcrypt
//!   identity.key  加密的身份私钥
//!   trust.json    信任库
use std::path::PathBuf;

pub fn dir() -> PathBuf {
    if let Ok(h) = std::env::var("AC_HOME") {
        return PathBuf::from(h);
    }
    let base = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".into());
    PathBuf::from(base).join(".agentcrypt")
}
pub fn identity_path() -> PathBuf {
    dir().join("identity.key")
}
pub fn trust_path() -> PathBuf {
    dir().join("trust.json")
}

/// 身份口令：环境变量 AC_KEY_PASSPHRASE（agent 场景）
pub fn passphrase_from_env() -> Option<zeroize::Zeroizing<String>> {
    std::env::var("AC_KEY_PASSPHRASE")
        .ok()
        .filter(|s| !s.is_empty())
        .map(zeroize::Zeroizing::new)
}
