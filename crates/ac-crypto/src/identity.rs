//! Ed25519 长期身份（§4.1）
use ac_proto::AgentId;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

pub struct Identity {
    sk: SigningKey,
}

impl Identity {
    pub fn generate() -> Self {
        Self {
            sk: SigningKey::generate(&mut rand::rngs::OsRng),
        }
    }
    pub fn from_bytes(b: &[u8; 32]) -> Self {
        Self {
            sk: SigningKey::from_bytes(b),
        }
    }
    pub fn to_bytes(&self) -> zeroize::Zeroizing<[u8; 32]> {
        zeroize::Zeroizing::new(self.sk.to_bytes())
    }
    pub fn public(&self) -> VerifyingKey {
        self.sk.verifying_key()
    }
    pub fn agent_id(&self) -> AgentId {
        agent_id_of(&self.public())
    }
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.sk.sign(msg).to_bytes()
    }
}

pub fn agent_id_of(pk: &VerifyingKey) -> AgentId {
    let h = Sha256::digest(pk.as_bytes());
    let s = data_encoding::BASE32_NOPAD.encode(&h).to_lowercase();
    AgentId(s[..26].to_string())
}

pub fn verify(pk: &VerifyingKey, msg: &[u8], sig: &[u8; 64]) -> crate::Result<()> {
    pk.verify(msg, &Signature::from_bytes(sig))
        .map_err(|_| crate::CryptoError::Signature)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustLevel {
    Unknown,
    Tofu,
    Verified,
}

/// 人类可读指纹，用于带外核验（§8）：5 组、每组 5 个 base32 字符
pub fn fingerprint(pk: &VerifyingKey) -> String {
    let h = Sha256::digest(pk.as_bytes());
    let s = data_encoding::BASE32_NOPAD.encode(&h).to_lowercase();
    s.as_bytes()
        .chunks(5)
        .take(5)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join("-")
}
