//! 两两握手编排（§4.3 §4.4）
//! Noise_XXpsk3 建立两两加密通道，期间用 Ed25519 签名绑定身份，
//! 通道建立后用它加密交换各自的 Sender Key。
use crate::identity::{agent_id_of, Identity};
use crate::sender_key::ChainKey;
use crate::session::{generate_static_key, Handshake};
use crate::CryptoError;
use ac_proto::{decode, encode, AgentId};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use snow::TransportState;
use std::sync::Arc;
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize)]
struct Bind {
    vk: [u8; 32],
    #[serde(with = "sig_serde")]
    sig: [u8; 64],
}

// serde 未为 [u8; 64] 实现 Serialize/Deserialize（只到 32），与 ac-proto 的 sig_serde 同一写法。
mod sig_serde {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        let v: Vec<u8> = Vec::deserialize(d)?;
        v.try_into()
            .map_err(|_| serde::de::Error::custom("sig must be 64 bytes"))
    }
}

#[derive(Serialize, Deserialize)]
pub struct SenderKeyPkg {
    pub key: [u8; 32],
    pub epoch: u32,
    pub seq: u64,
}

fn bind_msg(hh: &[u8], noise_static_pub: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(48 + hh.len());
    v.extend_from_slice(b"agentcrypt/v1/bind");
    v.extend_from_slice(hh);
    v.extend_from_slice(noise_static_pub);
    v
}

pub struct Channel {
    pub transport: TransportState,
    pub peer_id: AgentId,
    pub peer_vk: VerifyingKey,
}

impl Channel {
    pub fn encrypt(&mut self, pt: &[u8]) -> crate::Result<Vec<u8>> {
        let mut buf = vec![0u8; pt.len() + 1024];
        let n = self
            .transport
            .write_message(pt, &mut buf)
            .map_err(|e| CryptoError::Handshake(e.to_string()))?;
        buf.truncate(n);
        Ok(buf)
    }
    pub fn decrypt(&mut self, ct: &[u8]) -> crate::Result<Zeroizing<Vec<u8>>> {
        let mut buf = vec![0u8; ct.len()];
        let n = self
            .transport
            .read_message(ct, &mut buf)
            .map_err(|e| CryptoError::Handshake(e.to_string()))?;
        buf.truncate(n);
        Ok(Zeroizing::new(buf))
    }
    pub fn send_sender_key(&mut self, ck: &ChainKey) -> crate::Result<Vec<u8>> {
        let pkg = SenderKeyPkg {
            key: *ck.export(),
            epoch: ck.epoch,
            seq: ck.seq,
        };
        self.encrypt(&encode(&pkg)?)
    }
    pub fn recv_sender_key(&mut self, ct: &[u8]) -> crate::Result<ChainKey> {
        let p: SenderKeyPkg = decode(&self.decrypt(ct)?)?;
        Ok(ChainKey::from_parts(p.key, p.epoch, p.seq))
    }
}

/// 握手状态机：step() 驱动往返，直到 is_finished()，再 finish() 取通道。
pub struct Handshaker {
    id: Arc<Identity>,
    noise_static_pub: Vec<u8>,
    hs: Option<Handshake>,
    initiator: bool,
    writes: u8,
    /// 本端第一次 write 之后的握手哈希快照：对端 Bind 签的是同一时点的哈希，用它校验。
    saved_hh: Option<Vec<u8>>,
    peer: Option<(AgentId, VerifyingKey)>,
}

impl Handshaker {
    pub fn new(id: Arc<Identity>, psk: [u8; 32], initiator: bool) -> crate::Result<Self> {
        let noise_static = generate_static_key();
        let noise_static_pub = x25519_pub(&noise_static)?;
        let hs = if initiator {
            Handshake::initiator(&noise_static, &psk)?
        } else {
            Handshake::responder(&noise_static, &psk)?
        };
        Ok(Self {
            id,
            noise_static_pub,
            hs: Some(hs),
            initiator,
            writes: 0,
            saved_hh: None,
            peer: None,
        })
    }

    pub fn step(&mut self, inbound: Option<&[u8]>) -> crate::Result<Option<Vec<u8>>> {
        if let Some(msg) = inbound {
            let payload = self.hs.as_mut().unwrap().read(msg)?;
            if !payload.is_empty() {
                self.verify_bind(&payload)?;
            }
        }
        if self.hs.as_ref().unwrap().is_finished() {
            return Ok(None);
        }
        // §4.3：Bind 随本端静态密钥所在的消息发出——responder 在第 2 条（其第 1 次 write），
        // initiator 在第 3 条（其第 2 次 write）；第 1 条 e 不带 payload。
        self.writes += 1;
        let bind_now = if self.initiator {
            self.writes == 2
        } else {
            self.writes == 1
        };
        let payload = if bind_now {
            let hh = self.hs.as_ref().unwrap().handshake_hash();
            self.make_bind(&hh)?
        } else {
            vec![]
        };
        let out = self.hs.as_mut().unwrap().write(&payload)?;
        if self.writes == 1 {
            self.saved_hh = Some(self.hs.as_ref().unwrap().handshake_hash());
        }
        Ok(Some(out))
    }

    pub fn is_finished(&self) -> bool {
        self.hs.as_ref().map(|h| h.is_finished()).unwrap_or(false)
    }

    pub fn finish(mut self) -> crate::Result<Channel> {
        let hs = self
            .hs
            .take()
            .ok_or_else(|| CryptoError::Handshake("no handshake".into()))?;
        let (peer_id, peer_vk) = self
            .peer
            .take()
            .ok_or_else(|| CryptoError::Handshake("peer identity missing".into()))?;
        Ok(Channel {
            transport: hs.into_transport()?,
            peer_id,
            peer_vk,
        })
    }

    fn make_bind(&self, hh: &[u8]) -> crate::Result<Vec<u8>> {
        let sig = self.id.sign(&bind_msg(hh, &self.noise_static_pub));
        encode(&Bind {
            vk: self.id.public().to_bytes(),
            sig,
        })
        .map_err(Into::into)
    }

    fn verify_bind(&mut self, payload: &[u8]) -> crate::Result<()> {
        let b: Bind = decode(payload)?;
        let vk = VerifyingKey::from_bytes(&b.vk).map_err(|_| CryptoError::Signature)?;
        // 对端签的是它 write Bind 那一刻的握手哈希，等于本端第一次 write 后的快照；
        // 当前哈希已随后续消息推进，不能直接用。
        let hh = self
            .saved_hh
            .clone()
            .ok_or_else(|| CryptoError::Handshake("no handshake hash snapshot".into()))?;
        let rs = self
            .hs
            .as_ref()
            .unwrap()
            .remote_static()
            .ok_or_else(|| CryptoError::Handshake("no remote static".into()))?;
        crate::identity::verify(&vk, &bind_msg(&hh, &rs), &b.sig)?;
        self.peer = Some((agent_id_of(&vk), vk));
        Ok(())
    }
}

/// 由 Noise 静态私钥字节计算 X25519 公钥
fn x25519_pub(raw: &[u8]) -> crate::Result<Vec<u8>> {
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| CryptoError::Handshake("bad static key".into()))?;
    let sk = x25519_dalek::StaticSecret::from(arr);
    Ok(x25519_dalek::PublicKey::from(&sk).as_bytes().to_vec())
}
