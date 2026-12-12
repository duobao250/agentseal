//! 房间密钥派生（§4.2）
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RoomKeys {
    root: [u8; 32],
    pub psk: [u8; 32],
    #[zeroize(skip)]
    pub room_id: [u8; 16],
}

impl RoomKeys {
    pub fn derive(room_name: &str, password: &str) -> crate::Result<Self> {
        let salt = Sha256::new()
            .chain_update(b"agentcrypt/v1/room")
            .chain_update(room_name.as_bytes())
            .finalize();
        let params = Params::new(64 * 1024, 3, 1, Some(32)).map_err(|_| crate::CryptoError::Kdf)?;
        let mut root = [0u8; 32];
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(password.as_bytes(), &salt, &mut root)
            .map_err(|_| crate::CryptoError::Kdf)?;
        let hk = Hkdf::<Sha256>::from_prk(&root).map_err(|_| crate::CryptoError::Kdf)?;
        let (mut room_id, mut psk) = ([0u8; 16], [0u8; 32]);
        hk.expand(b"room-id", &mut room_id)
            .map_err(|_| crate::CryptoError::Kdf)?;
        hk.expand(b"room-psk", &mut psk)
            .map_err(|_| crate::CryptoError::Kdf)?;
        Ok(Self { root, psk, room_id })
    }

    /// 房间承诺 commit = HMAC(room_root, "relay-commit")。
    /// 与连接级 challenge 无关，使同房间成员提交相同值（中继据此判定同密码）。
    /// 不可逆 + Argon2id 前置，令中继无法离线爆破。
    pub fn join_proof(&self, _challenge: &[u8; 32]) -> [u8; 32] {
        self.commit()
    }

    pub fn commit(&self) -> [u8; 32] {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&self.root).expect("hmac key");
        m.update(b"agentcrypt/v1/relay-commit");
        m.finalize().into_bytes().into()
    }
}
