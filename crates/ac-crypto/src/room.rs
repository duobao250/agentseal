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
        let mut psk = [0u8; 32];
        hk.expand(b"room-psk", &mut psk)
            .map_err(|_| crate::CryptoError::Kdf)?;
        // room_id 由 commit 派生（协议 v2）：中继可直接校验，
        // 不再需要"首个加入者注册 verifier"，杜绝抢先注册错误 commit。
        let mut keys = Self {
            root,
            psk,
            room_id: [0u8; 16],
        };
        keys.room_id = room_id_for_commit(&keys.commit());
        Ok(keys)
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

/// room_id = SHA-256("agentcrypt/v2/room-id" ‖ commit)[..16]
pub fn room_id_for_commit(commit: &[u8; 32]) -> [u8; 16] {
    let h = Sha256::new()
        .chain_update(b"agentcrypt/v2/room-id")
        .chain_update(commit)
        .finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&h[..16]);
    id
}

/// Join 签名输入："agentcrypt/v2/join" ‖ challenge ‖ room_id ‖ commit
pub fn join_signing_input(challenge: &[u8; 32], room_id: &[u8; 16], commit: &[u8; 32]) -> Vec<u8> {
    let mut v = Vec::with_capacity(18 + 32 + 16 + 32);
    v.extend_from_slice(b"agentcrypt/v2/join");
    v.extend_from_slice(challenge);
    v.extend_from_slice(room_id);
    v.extend_from_slice(commit);
    v
}

#[cfg(test)]
mod v2_tests {
    use super::*;
    use crate::identity::{verify, Identity};
    #[test]
    fn room_id_bound_to_commit_and_join_sig() {
        let k = RoomKeys::derive("r", "k").unwrap();
        assert_eq!(k.room_id, room_id_for_commit(&k.commit()));
        let id = Identity::generate();
        let msg = join_signing_input(&[3u8; 32], &k.room_id, &k.commit());
        let sig = id.sign(&msg);
        assert!(verify(&id.public(), &msg, &sig).is_ok());
        assert!(verify(
            &id.public(),
            &join_signing_input(&[4u8; 32], &k.room_id, &k.commit()),
            &sig
        )
        .is_err());
    }
}
