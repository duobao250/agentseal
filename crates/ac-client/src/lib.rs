//! Agent SDK（§7.1）
#![forbid(unsafe_code)]
pub mod envelope;
pub mod ephemeral;
pub mod home;
pub mod orchestrate;
pub mod trust;

use ac_crypto::identity::{Identity, TrustLevel};
use ac_crypto::room::RoomKeys;
use ac_crypto::sender_key::ChainKey;
use ac_proto::{
    decode, encode, AgentId, Cap, Envelope, Frame, HsFrame, MemberInfo, Payload, RoomId, Target,
    PROTOCOL_VERSION,
};
use bytes::Bytes;
use ed25519_dalek::VerifyingKey;
use envelope::{OpenError, Peer};
use futures::{SinkExt, StreamExt};
use orchestrate::{Orchestrator, Step};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("ws: {0}")]
    Ws(#[from] tokio_tungstenite::tungstenite::Error),
    #[error("crypto: {0}")]
    Crypto(#[from] ac_crypto::CryptoError),
    #[error("codec: {0}")]
    Codec(#[from] ac_proto::CodecError),
    #[error("open: {0}")]
    Open(#[from] OpenError),
    #[error("protocol: {0}")]
    Protocol(String),
}
pub type Result<T> = std::result::Result<T, ClientError>;

struct RoomSession {
    #[allow(dead_code)] // drop 时清零房间密钥
    keys: RoomKeys,
    my_chain: ChainKey,
    peers: HashMap<AgentId, Peer>,
    orch: Orchestrator,
}

#[derive(Debug)]
pub struct Incoming {
    pub room_id: RoomId,
    pub sender: AgentId,
    pub trust: TrustLevel,
    pub payload: Payload,
}

#[derive(Debug)]
pub enum Event {
    Message(Incoming),
    /// 与某成员完成握手并建立 Sender Key（可用于提示信任等级）
    PeerReady {
        room_id: RoomId,
        peer: AgentId,
        trust: TrustLevel,
    },
    Members {
        room_id: RoomId,
        list: Vec<MemberInfo>,
    },
    Dropped {
        room_id: RoomId,
        from: Option<AgentId>,
        reason: String,
    },
    Error {
        code: u16,
        msg: String,
    },
    Other(Frame),
}

pub struct Client {
    id: Arc<Identity>,
    out: mpsc::Sender<Frame>,
    inbox: mpsc::Receiver<Frame>,
    challenge: [u8; 32],
    rooms: HashMap<RoomId, RoomSession>,
    pub vault: ephemeral::Vault,
    trust: Option<trust::TrustStore>,
}

impl Client {
    #[allow(deprecated)] // ring provider: no post-quantum support, accepted tradeoff
    pub async fn connect(url: &str, id: Identity) -> Result<Self> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (ws, _) = tokio_tungstenite::connect_async(url).await?;
        let (mut sink, mut stream) = ws.split();
        let (out, mut out_rx) = mpsc::channel::<Frame>(256);
        let (in_tx, inbox) = mpsc::channel::<Frame>(256);
        tokio::spawn(async move {
            while let Some(f) = out_rx.recv().await {
                if let Ok(b) = encode(&f) {
                    if sink.send(Message::Binary(b)).await.is_err() {
                        break;
                    }
                }
            }
        });
        tokio::spawn(async move {
            while let Some(Ok(msg)) = stream.next().await {
                if let Message::Binary(b) = msg {
                    if let Ok(f) = decode::<Frame>(&b) {
                        if in_tx.send(f).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let mut c = Self {
            id: Arc::new(id),
            out,
            inbox,
            challenge: [0; 32],
            rooms: HashMap::new(),
            vault: Default::default(),
            trust: None,
        };
        let hello = Frame::Hello {
            version: PROTOCOL_VERSION,
            agent_id: c.id.agent_id(),
            caps: vec![Cap::Ephemeral, Cap::SenderKey],
        };
        c.tx(hello).await?;
        c.challenge = match c.inbox.recv().await {
            Some(Frame::Challenge { nonce }) => nonce,
            other => {
                return Err(ClientError::Protocol(format!(
                    "expected challenge, got {other:?}"
                )))
            }
        };
        Ok(c)
    }

    async fn tx(&self, f: Frame) -> Result<()> {
        self.out
            .send(f)
            .await
            .map_err(|_| ClientError::Protocol("connection closed".into()))
    }

    pub fn agent_id(&self) -> AgentId {
        self.id.agent_id()
    }

    /// 心跳：防止中继（300 秒）或隧道（约 100 秒）因空闲断开
    pub async fn ping(&self) -> Result<()> {
        self.tx(Frame::Ping).await
    }

    /// 已完成握手、可以解密其消息的对端数量
    pub fn peer_count(&self, room_id: &RoomId) -> usize {
        self.rooms.get(room_id).map(|r| r.peers.len()).unwrap_or(0)
    }

    /// 本机身份指纹（给人类带外核验用）
    pub fn my_fingerprint(&self) -> String {
        ac_crypto::identity::fingerprint(&self.id.public())
    }

    /// 挂载信任库：握手建立的对端会被记录，verified 标记重启后保留
    pub fn set_trust_store(&mut self, t: trust::TrustStore) {
        self.trust = Some(t);
    }

    pub async fn join(&mut self, name: &str, room_pass: &str) -> Result<RoomId> {
        let keys = RoomKeys::derive(name, room_pass)?;
        let room_id = keys.room_id;
        let proof = keys.join_proof(&self.challenge);
        let orch = Orchestrator::new(self.id.clone(), keys.psk);
        self.tx(Frame::Join { room_id, proof }).await?;
        self.rooms.insert(
            room_id,
            RoomSession {
                keys,
                my_chain: ChainKey::new(0),
                peers: HashMap::new(),
                orch,
            },
        );
        Ok(room_id)
    }

    pub async fn leave(&mut self, room_id: RoomId) -> Result<()> {
        self.rooms.remove(&room_id);
        self.tx(Frame::Leave { room_id }).await
    }

    /// 群发（Target::All）或私聊（Target::Agent）。需对端已握手完成。
    pub async fn send(
        &mut self,
        room_id: &RoomId,
        payload: Payload,
        to: Target,
    ) -> Result<uuid::Uuid> {
        let s = self
            .rooms
            .get_mut(room_id)
            .ok_or_else(|| ClientError::Protocol("not joined".into()))?;
        let env = envelope::seal(&self.id, *room_id, &mut s.my_chain, &payload)?;
        let bytes = Bytes::from(encode(&env)?);
        self.tx(Frame::Relay {
            room_id: *room_id,
            from: None,
            to,
            envelope: bytes,
        })
        .await?;
        Ok(payload.id)
    }

    /// 接收下一个事件并自动推进握手。连接关闭返回 None。
    pub async fn recv(&mut self) -> Option<Event> {
        loop {
            let f = self.inbox.recv().await?;
            match f {
                Frame::Members { room_id, list } => {
                    if let Err(e) = self.on_members(room_id, &list).await {
                        return Some(Event::Error {
                            code: 500,
                            msg: e.to_string(),
                        });
                    }
                    return Some(Event::Members { room_id, list });
                }
                Frame::Relay {
                    room_id,
                    from,
                    envelope,
                    ..
                } => {
                    // 先尝试当作握手帧（明文 CBOR HsFrame）；失败再当作加密 Envelope
                    if let Ok(hs) = decode::<HsFrame>(&envelope) {
                        match self.on_hsframe(room_id, hs).await {
                            Ok(Some(ev)) => return Some(ev),
                            Ok(None) => continue,
                            Err(e) => {
                                return Some(Event::Dropped {
                                    room_id,
                                    from,
                                    reason: e.to_string(),
                                })
                            }
                        }
                    }
                    match self.open(room_id, from.as_ref(), &envelope) {
                        Ok(inc) => return Some(Event::Message(inc)),
                        Err(e) => {
                            return Some(Event::Dropped {
                                room_id,
                                from,
                                reason: e.to_string(),
                            })
                        }
                    }
                }
                Frame::Error { code, msg } => return Some(Event::Error { code, msg }),
                other => return Some(Event::Other(other)),
            }
        }
    }

    async fn on_members(&mut self, room_id: RoomId, list: &[MemberInfo]) -> Result<()> {
        let me = self.id.agent_id();
        let starts: Vec<Step> = {
            let s = self
                .rooms
                .get_mut(&room_id)
                .ok_or_else(|| ClientError::Protocol("not joined".into()))?;
            let mut starts = Vec::new();
            for m in list {
                if m.agent_id == me || s.peers.contains_key(&m.agent_id) {
                    continue;
                }
                if Orchestrator::should_initiate(&me, &m.agent_id) {
                    if let Some(step) = s.orch.start(m.agent_id.clone())? {
                        starts.push(step);
                    }
                }
            }
            starts
        };
        self.drive(room_id, starts).await
    }

    async fn on_hsframe(&mut self, room_id: RoomId, hs: HsFrame) -> Result<Option<Event>> {
        let steps = {
            let s = self
                .rooms
                .get_mut(&room_id)
                .ok_or_else(|| ClientError::Protocol("not joined".into()))?;
            let my_sk =
                ChainKey::from_parts(*s.my_chain.export(), s.my_chain.epoch, s.my_chain.seq);
            s.orch.handle(hs, &my_sk)?
        };
        let mut ready: Option<Event> = None;
        let mut sends = Vec::new();
        for st in steps {
            match st {
                Step::Send(peer, frame) => sends.push((peer, frame)),
                Step::Established {
                    peer,
                    vk,
                    their_sk,
                    trust,
                } => {
                    self.add_peer(&room_id, peer.clone(), vk, their_sk, trust)?;
                    ready = Some(Event::PeerReady {
                        room_id,
                        peer,
                        trust,
                    });
                }
            }
        }
        self.send_hsframes(room_id, sends).await?;
        Ok(ready)
    }

    async fn drive(&mut self, room_id: RoomId, steps: Vec<Step>) -> Result<()> {
        let mut sends = Vec::new();
        for st in steps {
            match st {
                Step::Send(peer, frame) => sends.push((peer, frame)),
                Step::Established {
                    peer,
                    vk,
                    their_sk,
                    trust,
                } => self.add_peer(&room_id, peer, vk, their_sk, trust)?,
            }
        }
        self.send_hsframes(room_id, sends).await
    }

    async fn send_hsframes(&self, room_id: RoomId, sends: Vec<(AgentId, HsFrame)>) -> Result<()> {
        for (peer, frame) in sends {
            let bytes = Bytes::from(encode(&frame)?);
            self.tx(Frame::Relay {
                room_id,
                from: None,
                to: Target::Agent(peer),
                envelope: bytes,
            })
            .await?;
        }
        Ok(())
    }

    fn add_peer(
        &mut self,
        room_id: &RoomId,
        agent_id: AgentId,
        vk: VerifyingKey,
        sk: ChainKey,
        trust: TrustLevel,
    ) -> Result<()> {
        let fp = ac_crypto::identity::fingerprint(&vk);
        let trust = match self.trust.as_mut() {
            Some(t) => t.observe(&agent_id, &fp),
            None => trust,
        };
        let s = self
            .rooms
            .get_mut(room_id)
            .ok_or_else(|| ClientError::Protocol("not joined".into()))?;
        s.peers
            .insert(agent_id.clone(), Peer::new(&agent_id, vk, sk, trust)?);
        Ok(())
    }

    /// 带外核验后把对端标记为 Verified
    /// 带外核验：只有对方读给你的指纹与本地看到的一致才标记 Verified，并写入信任库
    pub fn mark_verified(
        &mut self,
        room_id: &RoomId,
        peer: &AgentId,
        expected_fp: &str,
    ) -> std::result::Result<(), String> {
        let p = self
            .rooms
            .get_mut(room_id)
            .and_then(|s| s.peers.get_mut(peer))
            .ok_or("对端不存在（握手还没完成？）")?;
        let fp = ac_crypto::identity::fingerprint(&p.vk);
        if fp != expected_fp.trim().to_lowercase() {
            return Err(format!("指纹不一致：本地看到 {fp}"));
        }
        p.trust = TrustLevel::Verified;
        if let Some(t) = self.trust.as_mut() {
            t.set_verified(peer, &fp).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    pub fn fingerprint(&self, room_id: &RoomId, peer: &AgentId) -> Option<String> {
        self.rooms
            .get(room_id)
            .and_then(|s| s.peers.get(peer))
            .map(|p| ac_crypto::identity::fingerprint(&p.vk))
    }

    fn open(&mut self, room_id: RoomId, from: Option<&AgentId>, raw: &[u8]) -> Result<Incoming> {
        let env: Envelope = decode(raw)?;
        let sender = env.header.sender.clone();
        let s = self
            .rooms
            .get_mut(&room_id)
            .ok_or_else(|| ClientError::Protocol("not joined".into()))?;
        let peer = s
            .peers
            .get_mut(&sender)
            .ok_or_else(|| ClientError::Protocol(format!("no sender key for {}", sender.0)))?;
        let trust = peer.trust;
        let (payload, pt) = envelope::open(peer, room_id, from, &env)?;
        if payload.ephemeral.is_some() {
            self.vault.insert(&payload, pt);
        }
        Ok(Incoming {
            room_id,
            sender,
            trust,
            payload,
        })
    }

    /// 暴露房间 PSK 校验信息给上层（CLI 调试用）
    pub fn room_id_of(&self, name: &str, room_pass: &str) -> Option<RoomId> {
        RoomKeys::derive(name, room_pass).ok().map(|k| k.room_id)
    }
}
