//! 密码学核心（设计文档 §4）
#![forbid(unsafe_code)]
pub mod aead;
pub mod handshake;
pub mod identity;
pub mod keystore;
pub mod replay;
pub mod room;
pub mod sender_key;
pub mod session;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("kdf failure")]
    Kdf,
    #[error("aead failure")]
    Aead,
    #[error("bad signature")]
    Signature,
    #[error("replay detected")]
    Replay,
    #[error("handshake: {0}")]
    Handshake(String),
    #[error("codec: {0}")]
    Codec(#[from] ac_proto::CodecError),
}
pub type Result<T> = std::result::Result<T, CryptoError>;

#[cfg(test)]
mod handshake_tests {
    use crate::handshake::Handshaker;
    use crate::identity::Identity;
    use std::sync::Arc;

    /// 完整两两握手 + 身份互验 + Sender Key 交换
    #[test]
    fn full_handshake_and_sender_key() {
        let (alice, bob) = (
            Arc::new(Identity::generate()),
            Arc::new(Identity::generate()),
        );
        let psk = [9u8; 32];
        let mut ha = Handshaker::new(alice.clone(), psk, true).unwrap();
        let mut hb = Handshaker::new(bob.clone(), psk, false).unwrap();

        // XX：三条握手消息往返 a->b->a
        let mut msg = ha.step(None).unwrap(); // -> e
        while msg.is_some() {
            let inb = hb.step(msg.as_deref()).unwrap(); // b 处理并回应
            msg = match inb {
                Some(m) => ha.step(Some(&m)).unwrap(),
                None => None,
            };
        }
        assert!(ha.is_finished() && hb.is_finished());

        let mut ca = ha.finish().unwrap();
        let mut cb = hb.finish().unwrap();
        // 双方验证到对方真实身份
        assert_eq!(ca.peer_id, bob.agent_id());
        assert_eq!(cb.peer_id, alice.agent_id());

        // 通过通道交换 Sender Key
        use crate::sender_key::ChainKey;
        let alice_sk = ChainKey::new(0);
        let wire = ca.send_sender_key(&alice_sk).unwrap();
        let got = cb.recv_sender_key(&wire).unwrap();
        assert_eq!(*got.export(), *alice_sk.export());
    }
}
