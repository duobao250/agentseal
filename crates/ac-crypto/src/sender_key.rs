//! 群聊 Sender Key 对称棘轮（§4.4）
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Zeroize, ZeroizeOnDrop, Clone)]
pub struct ChainKey {
    key: [u8; 32],
    #[zeroize(skip)]
    pub epoch: u32,
    #[zeroize(skip)]
    pub seq: u64,
}

impl ChainKey {
    pub fn new(epoch: u32) -> Self {
        let mut key = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut key);
        Self { key, epoch, seq: 0 }
    }
    pub fn from_parts(key: [u8; 32], epoch: u32, seq: u64) -> Self {
        Self { key, epoch, seq }
    }
    pub fn export(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.key)
    }

    /// 派生本条消息密钥并推进链（旧链密钥被覆盖，实现前向安全）
    #[allow(clippy::should_implement_trait)] // 推进棘轮，非 Iterator
    pub fn next(&mut self) -> (u64, Zeroizing<[u8; 32]>) {
        let hk = Hkdf::<Sha256>::from_prk(&self.key).expect("prk");
        let mut mk = Zeroizing::new([0u8; 32]);
        let mut ck = [0u8; 32];
        hk.expand(b"msg", &mut *mk).expect("expand");
        hk.expand(b"chain", &mut ck).expect("expand");
        self.key.zeroize();
        self.key = ck;
        let seq = self.seq;
        self.seq += 1;
        (seq, mk)
    }
    // TODO: 乱序消息 skipped-key 缓存（受 TTL 限制）
}

/// 单条链最多跳过的消息数（防 DoS）
pub const MAX_SKIP: u64 = 1000;

/// 接收方持有的对端链：支持乱序（缓存跳过的消息密钥）
pub struct ReceiverChain {
    chain: ChainKey,
    skipped: std::collections::HashMap<u64, Zeroizing<[u8; 32]>>,
}

impl ReceiverChain {
    pub fn new(chain: ChainKey) -> Self {
        Self {
            chain,
            skipped: Default::default(),
        }
    }
    pub fn epoch(&self) -> u32 {
        self.chain.epoch
    }

    /// 取 seq 对应的消息密钥；每个密钥只能取一次
    pub fn key_for(&mut self, seq: u64) -> crate::Result<Zeroizing<[u8; 32]>> {
        if seq < self.chain.seq {
            return self.skipped.remove(&seq).ok_or(crate::CryptoError::Replay);
        }
        if seq - self.chain.seq > MAX_SKIP {
            return Err(crate::CryptoError::Replay);
        }
        while self.chain.seq < seq {
            let (s, k) = self.chain.next();
            self.skipped.insert(s, k);
        }
        while self.skipped.len() > MAX_SKIP as usize {
            let oldest = *self.skipped.keys().min().expect("non-empty");
            self.skipped.remove(&oldest);
        }
        Ok(self.chain.next().1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn out_of_order() {
        let mut tx = ChainKey::new(0);
        let mut rx = ReceiverChain::new(ChainKey::from_parts(*tx.export(), 0, 0));
        let k0 = tx.next().1;
        let k1 = tx.next().1;
        let k2 = tx.next().1;
        assert_eq!(*rx.key_for(2).unwrap(), *k2);
        assert_eq!(*rx.key_for(0).unwrap(), *k0);
        assert_eq!(*rx.key_for(1).unwrap(), *k1);
        assert!(rx.key_for(1).is_err()); // 不能重复取
    }
}
