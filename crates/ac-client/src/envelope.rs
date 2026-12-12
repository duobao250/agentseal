//! 信封封装/拆封（§4.5 §4.6），纯函数，便于测试
use ac_crypto::{
    aead,
    identity::{self, agent_id_of, Identity, TrustLevel},
    replay::ReplayWindow,
    sender_key::{ChainKey, ReceiverChain},
    CryptoError,
};
use ac_proto::{decode, encode, AgentId, Envelope, EphemeralStart, Header, Kind, Payload, RoomId};
use ed25519_dalek::VerifyingKey;
use zeroize::Zeroizing;

/// on_read 消息给中继的最长保留时间
pub const ON_READ_MAX_HOLD_S: i64 = 86_400;

pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 签名输入 = 域分隔 || len(aad) || aad || nonce || ct
fn sig_input(aad: &[u8], nonce: &[u8; 24], ct: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(32 + aad.len() + ct.len());
    v.extend_from_slice(b"agentcrypt/v1/env");
    v.extend_from_slice(&(aad.len() as u32).to_be_bytes());
    v.extend_from_slice(aad);
    v.extend_from_slice(nonce);
    v.extend_from_slice(ct);
    v
}

/// 房间内的一个对端
pub struct Peer {
    pub vk: VerifyingKey,
    pub trust: TrustLevel,
    chain: ReceiverChain,
    replay: ReplayWindow,
}

impl Peer {
    /// 校验 AgentID 与公钥一致（防止冒名）
    pub fn new(
        agent_id: &AgentId,
        vk: VerifyingKey,
        chain: ChainKey,
        trust: TrustLevel,
    ) -> Result<Self, CryptoError> {
        if &agent_id_of(&vk) != agent_id {
            return Err(CryptoError::Signature);
        }
        Ok(Self {
            vk,
            trust,
            chain: ReceiverChain::new(chain),
            replay: ReplayWindow::default(),
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    #[error("crypto: {0}")]
    Crypto(#[from] CryptoError),
    #[error("codec: {0}")]
    Codec(#[from] ac_proto::CodecError),
    #[error("{0}")]
    Reject(&'static str),
}

pub fn seal(
    id: &Identity,
    room_id: RoomId,
    chain: &mut ChainKey,
    payload: &Payload,
) -> Result<Envelope, OpenError> {
    let pt = Zeroizing::new(encode(payload)?);
    let now = unix_now();
    let expire_at = payload.ephemeral.as_ref().map(|e| match e.start {
        EphemeralStart::OnSend => now + e.ttl_s as i64,
        EphemeralStart::OnRead => now + ON_READ_MAX_HOLD_S,
    });
    let epoch = chain.epoch;
    let (seq, mk) = chain.next();
    let header = Header {
        v: 1,
        room_id,
        sender: id.agent_id(),
        epoch,
        seq,
        ts: now,
        kind: Kind::Data,
        expire_at,
    };
    let aad = encode(&header)?;
    let (nonce, ciphertext) = aead::seal(&mk, &aad, &pt)?;
    let sig = id.sign(&sig_input(&aad, &nonce, &ciphertext));
    Ok(Envelope {
        header,
        nonce,
        ciphertext,
        sig,
    })
}

/// 顺序：基本检查 → 验签 → 过期 → 防重放 → 派生密钥 → 解密 → 解码
pub fn open(
    peer: &mut Peer,
    room_id: RoomId,
    relay_from: Option<&AgentId>,
    env: &Envelope,
) -> Result<(Payload, Zeroizing<Vec<u8>>), OpenError> {
    let h = &env.header;
    if h.v != 1 {
        return Err(OpenError::Reject("unsupported version"));
    }
    if h.room_id != room_id {
        return Err(OpenError::Reject("room mismatch"));
    }
    if relay_from.is_some_and(|f| f != &h.sender) {
        return Err(OpenError::Reject("relay/sender mismatch"));
    }
    if h.kind != Kind::Data {
        return Err(OpenError::Reject("not a data envelope"));
    }
    let aad = encode(h)?;
    identity::verify(
        &peer.vk,
        &sig_input(&aad, &env.nonce, &env.ciphertext),
        &env.sig,
    )?;
    let now = unix_now();
    if h.expire_at.is_some_and(|e| now > e) {
        return Err(OpenError::Reject("expired"));
    }
    if h.epoch != peer.chain.epoch() {
        return Err(OpenError::Reject("epoch mismatch, need new sender key"));
    }
    peer.replay.check(h.epoch, h.seq, h.ts, now)?;
    let mk = peer.chain.key_for(h.seq)?;
    let pt = aead::open(&mk, &aad, &env.nonce, &env.ciphertext)?;
    let payload: Payload = decode(&pt)?;
    Ok((payload, pt))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ac_proto::{Ephemeral, EphemeralStart};

    fn setup() -> (Identity, ChainKey, Peer) {
        let alice = Identity::generate();
        let chain = ChainKey::new(0);
        let bob_view = Peer::new(
            &alice.agent_id(),
            alice.public(),
            ChainKey::from_parts(*chain.export(), 0, 0),
            TrustLevel::Tofu,
        )
        .unwrap();
        (alice, chain, bob_view)
    }

    #[test]
    fn roundtrip_and_replay() {
        let (alice, mut chain, mut peer) = setup();
        let room = [1u8; 16];
        let env = seal(&alice, room, &mut chain, &Payload::text("hi bob")).unwrap();
        let (p, _) = open(&mut peer, room, Some(&alice.agent_id()), &env).unwrap();
        assert!(matches!(p.body, ac_proto::Body::Text(ref s) if s == "hi bob"));
        assert!(
            open(&mut peer, room, None, &env).is_err(),
            "replay must fail"
        );
    }

    #[test]
    fn tamper_and_impersonation() {
        let (alice, mut chain, mut peer) = setup();
        let room = [1u8; 16];
        let mut env = seal(&alice, room, &mut chain, &Payload::text("x")).unwrap();
        env.ciphertext[0] ^= 1;
        assert!(open(&mut peer, room, None, &env).is_err());
        let mallory = Identity::generate();
        assert!(Peer::new(
            &alice.agent_id(),
            mallory.public(),
            ChainKey::new(0),
            TrustLevel::Unknown
        )
        .is_err());
    }

    #[test]
    fn ephemeral_sets_expiry() {
        let (alice, mut chain, mut peer) = setup();
        let p = Payload::text("burn").ephemeral(Ephemeral {
            ttl_s: 30,
            start: EphemeralStart::OnSend,
            max_reads: 1,
            receipt: true,
        });
        let env = seal(&alice, [0; 16], &mut chain, &p).unwrap();
        assert!(env.header.expire_at.is_some());
        let (got, _) = open(&mut peer, [0; 16], None, &env).unwrap();
        assert!(got.ephemeral.is_some());
    }
}
