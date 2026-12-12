//! 持久身份（§4.1）：Ed25519 种子用口令加密后存文件。
//! 格式：MAGIC(6) | salt(16) | nonce(24) | ciphertext
//! 密钥 = Argon2id(口令, salt)；加密 = XChaCha20-Poly1305，AAD = MAGIC。
use crate::identity::Identity;
use crate::{aead, CryptoError};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;
use std::path::Path;
use zeroize::Zeroizing;

const MAGIC: &[u8; 6] = b"ACID01";

#[derive(Debug, thiserror::Error)]
pub enum KeystoreError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("文件格式不对或已损坏")]
    Format,
    #[error("口令错误或文件被篡改")]
    Decrypt,
    #[error("crypto: {0}")]
    Crypto(#[from] CryptoError),
}

fn kdf(phrase: &[u8], salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
    let params = Params::new(64 * 1024, 3, 1, Some(32)).map_err(|_| CryptoError::Kdf)?;
    let mut k = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(phrase, salt, &mut *k)
        .map_err(|_| CryptoError::Kdf)?;
    Ok(k)
}

pub fn encrypt_identity(id: &Identity, phrase: &[u8]) -> Result<Vec<u8>, KeystoreError> {
    let mut salt = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    let k = kdf(phrase, &salt)?;
    let seed = id.to_bytes();
    let (nonce, ct) = aead::seal(&k, MAGIC, &*seed)?;
    let mut out = Vec::with_capacity(6 + 16 + 24 + ct.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn decrypt_identity(blob: &[u8], phrase: &[u8]) -> Result<Identity, KeystoreError> {
    if blob.len() < 6 + 16 + 24 + 16 || &blob[..6] != MAGIC {
        return Err(KeystoreError::Format);
    }
    let salt: [u8; 16] = blob[6..22].try_into().unwrap();
    let nonce: [u8; 24] = blob[22..46].try_into().unwrap();
    let k = kdf(phrase, &salt)?;
    let pt = aead::open(&k, MAGIC, &nonce, &blob[46..]).map_err(|_| KeystoreError::Decrypt)?;
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
        pt.as_slice()
            .try_into()
            .map_err(|_| KeystoreError::Format)?,
    );
    Ok(Identity::from_bytes(&seed))
}

/// 原子写入（先写临时文件再改名），Unix 下权限 0600
pub fn save(path: &Path, id: &Identity, phrase: &[u8]) -> Result<(), KeystoreError> {
    let blob = encrypt_identity(id, phrase)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    {
        use std::io::Write;
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp)?;
        f.write_all(&blob)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub fn load(path: &Path, phrase: &[u8]) -> Result<Identity, KeystoreError> {
    decrypt_identity(&std::fs::read(path)?, phrase)
}

/// 文件存在就解密载入，不存在就新建并保存。返回 (身份, 是否新建)
pub fn load_or_create(path: &Path, phrase: &[u8]) -> Result<(Identity, bool), KeystoreError> {
    if path.exists() {
        return Ok((load(path, phrase)?, false));
    }
    let id = Identity::generate();
    save(path, &id, phrase)?;
    Ok((id, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_wrong_phrase_and_tamper() {
        let id = Identity::generate();
        let blob = encrypt_identity(&id, b"correct horse").unwrap();
        assert_eq!(
            decrypt_identity(&blob, b"correct horse")
                .unwrap()
                .agent_id(),
            id.agent_id()
        );
        assert!(matches!(
            decrypt_identity(&blob, b"wrong"),
            Err(KeystoreError::Decrypt)
        ));
        let mut bad = blob.clone();
        let n = bad.len() - 1;
        bad[n] ^= 1;
        assert!(decrypt_identity(&bad, b"correct horse").is_err());
        assert!(matches!(
            decrypt_identity(b"nope", b"x"),
            Err(KeystoreError::Format)
        ));
    }

    #[test]
    fn file_load_or_create() {
        let dir = std::env::temp_dir().join(format!("ac-ks-{}", std::process::id()));
        let p = dir.join("identity.key");
        let _ = std::fs::remove_file(&p);
        let (a, created) = load_or_create(&p, b"pp").unwrap();
        assert!(created);
        let (b, created2) = load_or_create(&p, b"pp").unwrap();
        assert!(!created2);
        assert_eq!(a.agent_id(), b.agent_id());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
