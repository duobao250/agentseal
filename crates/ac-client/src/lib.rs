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
    /// 房间名与口令：断线重连时重新 Join 用（口令只存内存）
    room_name: String,
    room_pass: zeroize::Zeroizing<String>,
    /// 本端在该房间的昵称（经加密载荷 meta 传递，中继不可见）
    display_name: Option<String>,
    my_chain: ChainKey,
    peers: HashMap<AgentId, Peer>,
    /// 已知对端昵称（从其加密消息 meta 学到，绑定 AgentID）
    names: HashMap<AgentId, String>,
    /// 中继最近一次广播的成员表
    members: Vec<AgentId>,
    orch: Orchestrator,
}

#[derive(Debug)]
pub struct Incoming {
    pub room_id: RoomId,
    pub sender: AgentId,
    /// 发送者昵称（若已知；仅为显示名，不构成身份证明）
    pub sender_name: Option<String>,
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
        name: Option<String>,
        trust: TrustLevel,
    },
    /// 学到（或更新）某成员的昵称
    Profile {
        room_id: RoomId,
        peer: AgentId,
        name: Option<String>,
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

/// 成员视图（供 UI / ac_list_members 展示）
#[derive(Debug, Clone)]
pub struct MemberView {
    pub agent_id: AgentId,
    pub name: Option<String>,
    pub fingerprint: Option<String>,
    pub trust: Option<TrustLevel>,
    /// 已完成握手、可收发加密消息
    pub ready: bool,
    pub me: bool,
}

/// 昵称清洗：去首尾空白、控制字符换空格、截断 32 字符。空则 None。
/// 昵称会进入日志/JSONL/网页，必须防换行注入。
pub fn sanitize_display_name(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(32)
        .collect();
    let cleaned = cleaned.trim().to_string();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Sender Key epoch 用当前秒：重连后新链与旧链 epoch 不同，
/// 对端靠重新握手换链，不会把新消息当重放误杀。
fn epoch_now() -> u32 {
    envelope::unix_now() as u32
}

pub struct Client {
    id: Arc<Identity>,
    url: String,
    out: mpsc::Sender<Frame>,
    inbox: mpsc::Receiver<Frame>,
    challenge: [u8; 32],
    rooms: HashMap<RoomId, RoomSession>,
    pub vault: ephemeral::Vault,
    trust: Option<trust::TrustStore>,
}

impl Client {
    #[allow(deprecated)] // ring provider: no post-quantum support, accepted tradeoff
    async fn dial(
        url: &str,
        identity: &Identity,
    ) -> Result<(mpsc::Sender<Frame>, mpsc::Receiver<Frame>, [u8; 32])> {
        let agent_id = identity.agent_id();
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (ws, _) = tokio_tungstenite::connect_async(url).await?;
        let (mut sink, mut stream) = ws.split();
        let (out, mut out_rx) = mpsc::channel::<Frame>(256);
        let (in_tx, mut inbox) = mpsc::channel::<Frame>(256);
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
        let hello = Frame::Hello {
            version: PROTOCOL_VERSION,
            agent_id: agent_id.clone(),
            caps: vec![Cap::Ephemeral, Cap::SenderKey],
            pubkey: Some(identity.public().to_bytes()),
        };
        out.send(hello)
            .await
            .map_err(|_| ClientError::Protocol("connection closed".into()))?;
        let challenge =
            match tokio::time::timeout(std::time::Duration::from_secs(15), inbox.recv()).await {
                Ok(Some(Frame::Challenge { nonce })) => nonce,
                other => {
                    return Err(ClientError::Protocol(format!(
                        "expected challenge, got {other:?}"
                    )))
                }
            };
        Ok((out, inbox, challenge))
    }

    pub async fn connect(url: &str, id: Identity) -> Result<Self> {
        let id = Arc::new(id);
        let (out, inbox, challenge) = Self::dial(url, &id).await?;
        Ok(Self {
            id,
            url: url.to_string(),
            out,
            inbox,
            challenge,
            rooms: HashMap::new(),
            vault: Default::default(),
            trust: None,
        })
    }

    /// 断线重连：重新拨号、Hello/Challenge，并以原房间名+口令重新 Join 所有房间。
    /// 对端靠 Members 变化（离开→回来）丢弃旧链并重新握手；本端 Sender Key 换新 epoch。
    /// 调用方负责退避重试（建议 1s 起翻倍、上限 30s）。
    pub async fn reconnect(&mut self) -> Result<()> {
        let (out, inbox, challenge) = Self::dial(&self.url.clone(), &self.id.clone()).await?;
        self.out = out;
        self.inbox = inbox;
        self.challenge = challenge;
        let room_ids: Vec<RoomId> = self.rooms.keys().copied().collect();
        for room_id in room_ids {
            let (keys, proof) = {
                let s = self.rooms.get_mut(&room_id).expect("room exists");
                let keys = RoomKeys::derive(&s.room_name, &s.room_pass)?;
                let proof = keys.join_proof(&self.challenge);
                s.orch = Orchestrator::new(self.id.clone(), keys.psk);
                s.peers.clear();
                s.members.clear();
                s.my_chain = ChainKey::new(epoch_now());
                (keys, proof)
            };
            debug_assert_eq!(keys.room_id, room_id);
            if let Some(s) = self.rooms.get_mut(&room_id) {
                s.keys = keys;
            }
            let sig = self.id.sign(&ac_crypto::room::join_signing_input(
                &self.challenge,
                &room_id,
                &proof,
            ));
            self.tx(Frame::Join {
                room_id,
                proof,
                sig,
            })
            .await?;
        }
        Ok(())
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
        self.join_with_name(name, room_pass, None).await
    }

    /// 带昵称加入。昵称不发给中继：握手完成后经加密载荷 meta 告诉对端，
    /// 且附在之后每条消息上（旧版本客户端忽略未知 meta，完全兼容）。
    pub async fn join_with_name(
        &mut self,
        name: &str,
        room_pass: &str,
        display_name: Option<&str>,
    ) -> Result<RoomId> {
        let keys = RoomKeys::derive(name, room_pass)?;
        let room_id = keys.room_id;
        let proof = keys.join_proof(&self.challenge);
        let orch = Orchestrator::new(self.id.clone(), keys.psk);
        let sig = self.id.sign(&ac_crypto::room::join_signing_input(
            &self.challenge,
            &room_id,
            &proof,
        ));
        self.tx(Frame::Join {
            room_id,
            proof,
            sig,
        })
        .await?;
        self.rooms.insert(
            room_id,
            RoomSession {
                keys,
                room_name: name.to_string(),
                room_pass: zeroize::Zeroizing::new(room_pass.to_string()),
                display_name: display_name.and_then(sanitize_display_name),
                my_chain: ChainKey::new(epoch_now()),
                peers: HashMap::new(),
                names: HashMap::new(),
                members: Vec::new(),
                orch,
            },
        );
        Ok(room_id)
    }

    /// 本端在该房间的昵称
    pub fn display_name(&self, room_id: &RoomId) -> Option<String> {
        self.rooms.get(room_id).and_then(|s| s.display_name.clone())
    }

    /// 已知对端昵称
    pub fn peer_name(&self, room_id: &RoomId, peer: &AgentId) -> Option<String> {
        self.rooms
            .get(room_id)
            .and_then(|s| s.names.get(peer).cloned())
    }

    /// 成员视图：成员表 + 昵称/指纹/trust/握手状态
    pub fn members_view(&self, room_id: &RoomId) -> Vec<MemberView> {
        let me = self.id.agent_id();
        let Some(s) = self.rooms.get(room_id) else {
            return Vec::new();
        };
        s.members
            .iter()
            .map(|id| {
                if *id == me {
                    MemberView {
                        agent_id: id.clone(),
                        name: s.display_name.clone(),
                        fingerprint: Some(self.my_fingerprint()),
                        trust: None,
                        ready: true,
                        me: true,
                    }
                } else {
                    let peer = s.peers.get(id);
                    MemberView {
                        agent_id: id.clone(),
                        name: s.names.get(id).cloned(),
                        fingerprint: peer.map(|p| ac_crypto::identity::fingerprint(&p.vk)),
                        trust: peer.map(|p| p.trust),
                        ready: peer.is_some(),
                        me: false,
                    }
                }
            })
            .collect()
    }

    pub async fn leave(&mut self, room_id: RoomId) -> Result<()> {
        self.rooms.remove(&room_id);
        self.tx(Frame::Leave { room_id }).await
    }

    /// 群发（Target::All）或私聊（Target::Agent）。需对端已握手完成。
    pub async fn send(
        &mut self,
        room_id: &RoomId,
        mut payload: Payload,
        to: Target,
    ) -> Result<uuid::Uuid> {
        let s = self
            .rooms
            .get_mut(room_id)
            .ok_or_else(|| ClientError::Protocol("not joined".into()))?;
        // 昵称附在加密载荷 meta 里（中继不可见；旧端忽略未知 meta）
        if let Some(name) = &s.display_name {
            match &mut payload.meta {
                None => payload.meta = Some(serde_json::json!({"name": name})),
                Some(serde_json::Value::Object(map)) => {
                    map.entry("name".to_string())
                        .or_insert_with(|| serde_json::Value::String(name.clone()));
                }
                Some(_) => {}
            }
        }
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
                        Ok(inc) => {
                            // 昵称宣告（Status 空正文 + meta.profile）不算聊天消息
                            let is_profile = inc
                                .payload
                                .meta
                                .as_ref()
                                .and_then(|m| m.get("profile"))
                                .and_then(|v| v.as_bool())
                                == Some(true)
                                && matches!(inc.payload.body, ac_proto::Body::Status(_));
                            if is_profile {
                                return Some(Event::Profile {
                                    room_id,
                                    peer: inc.sender,
                                    name: inc.sender_name,
                                });
                            }
                            return Some(Event::Message(inc));
                        }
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
            s.members = list.iter().map(|m| m.agent_id.clone()).collect();
            // 已离开的成员丢弃旧 Sender Key 链与未完成握手：
            // 对方重连回来时重新握手换链，避免旧链/防重放误杀新消息
            let present: std::collections::HashSet<&AgentId> =
                list.iter().map(|m| &m.agent_id).collect();
            s.peers.retain(|id, _| present.contains(id));
            s.orch.retain_present(&present);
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
        let mut established = Vec::new();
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
                    established.push(peer.clone());
                    ready = Some(Event::PeerReady {
                        room_id,
                        name: self.peer_name(&room_id, &peer),
                        peer,
                        trust,
                    });
                }
            }
        }
        self.send_hsframes(room_id, sends).await?;
        for peer in established {
            self.announce_profile(room_id, peer).await?;
        }
        Ok(ready)
    }

    async fn drive(&mut self, room_id: RoomId, steps: Vec<Step>) -> Result<()> {
        let mut sends = Vec::new();
        let mut established = Vec::new();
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
                    established.push(peer);
                }
            }
        }
        self.send_hsframes(room_id, sends).await?;
        for peer in established {
            self.announce_profile(room_id, peer).await?;
        }
        Ok(())
    }

    /// 握手完成后把昵称经加密通道告诉对端（无昵称则不发）。
    /// 排在 Sender Key 帧之后发出，对端拿到链后即可解密。
    async fn announce_profile(&mut self, room_id: RoomId, peer: AgentId) -> Result<()> {
        if self.display_name(&room_id).is_none() {
            return Ok(());
        }
        let mut p = Payload::new(ac_proto::Body::Status(String::new()));
        p.meta = Some(serde_json::json!({"profile": true}));
        self.send(&room_id, p, Target::Agent(peer)).await?;
        Ok(())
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
        // 从加密 meta 学昵称（已验签+解密，绑定 sender 身份）
        let sender_name = payload
            .meta
            .as_ref()
            .and_then(|m| m.get("name"))
            .and_then(|v| v.as_str())
            .and_then(sanitize_display_name);
        if let Some(name) = &sender_name {
            if let Some(s) = self.rooms.get_mut(&room_id) {
                s.names.insert(sender.clone(), name.clone());
            }
        }
        Ok(Incoming {
            room_id,
            sender,
            sender_name,
            trust,
            payload,
        })
    }

    /// 暴露房间 PSK 校验信息给上层（CLI 调试用）
    pub fn room_id_of(&self, name: &str, room_pass: &str) -> Option<RoomId> {
        RoomKeys::derive(name, room_pass).ok().map(|k| k.room_id)
    }
}
