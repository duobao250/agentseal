//! 握手编排（§4.3→§4.4）：新成员出现时发起 Noise XX，完成后互换 Sender Key。
//! 通过中继的 Relay(Target::Agent) 定向帧承载 HsFrame。
use ac_crypto::handshake::{Channel, Handshaker};
use ac_crypto::identity::{Identity, TrustLevel};
use ac_crypto::sender_key::ChainKey;
use ac_proto::{AgentId, HsFrame};
use bytes::Bytes;
use std::collections::HashMap;
use std::sync::Arc;

pub struct Pending {
    hs: Handshaker,
    channel: Option<Channel>,
    my_sk_sent: bool,
}

pub struct Orchestrator {
    id: Arc<Identity>,
    psk: [u8; 32],
    pending: HashMap<AgentId, Pending>,
}

pub enum Step {
    Send(AgentId, HsFrame),
    Established {
        peer: AgentId,
        vk: ed25519_dalek::VerifyingKey,
        their_sk: ChainKey,
        trust: TrustLevel,
    },
}

impl Orchestrator {
    pub fn new(id: Arc<Identity>, psk: [u8; 32]) -> Self {
        Self {
            id,
            psk,
            pending: HashMap::new(),
        }
    }

    /// AgentID 较小的一方作为 initiator，避免双向重复发起
    pub fn should_initiate(me: &AgentId, peer: &AgentId) -> bool {
        me.0 < peer.0
    }

    /// 丢弃已离开房间成员的未完成握手（重连回来时重新发起）
    pub fn retain_present(&mut self, present: &std::collections::HashSet<&AgentId>) {
        self.pending.retain(|id, _| present.contains(id));
    }

    pub fn start(&mut self, peer: AgentId) -> crate::Result<Option<Step>> {
        if self.pending.contains_key(&peer) {
            return Ok(None);
        }
        let mut hs = Handshaker::new(self.id.clone(), self.psk, true)?;
        let first = hs.step(None)?.expect("initiator first message");
        self.pending.insert(
            peer.clone(),
            Pending {
                hs,
                channel: None,
                my_sk_sent: false,
            },
        );
        Ok(Some(Step::Send(
            peer,
            HsFrame::Noise {
                from: self.id.agent_id(),
                data: Bytes::from(first),
            },
        )))
    }

    pub fn handle(&mut self, frame: HsFrame, my_sk: &ChainKey) -> crate::Result<Vec<Step>> {
        let me = self.id.agent_id();
        let mut steps = Vec::new();
        match frame {
            HsFrame::Noise { from, data } => {
                if !self.pending.contains_key(&from) {
                    let r = Handshaker::new(self.id.clone(), self.psk, false)?;
                    self.pending.insert(
                        from.clone(),
                        Pending {
                            hs: r,
                            channel: None,
                            my_sk_sent: false,
                        },
                    );
                }
                let entry = self.pending.get_mut(&from).unwrap();
                if let Some(out) = entry.hs.step(Some(&data))? {
                    steps.push(Step::Send(
                        from.clone(),
                        HsFrame::Noise {
                            from: me.clone(),
                            data: Bytes::from(out),
                        },
                    ));
                }
                if entry.hs.is_finished() && entry.channel.is_none() {
                    let hs = std::mem::replace(
                        &mut entry.hs,
                        Handshaker::new(self.id.clone(), self.psk, false)?,
                    );
                    let mut ch = hs.finish()?;
                    let wire = ch.send_sender_key(my_sk)?;
                    entry.channel = Some(ch);
                    entry.my_sk_sent = true;
                    steps.push(Step::Send(
                        from,
                        HsFrame::SenderKey {
                            from: me,
                            data: Bytes::from(wire),
                        },
                    ));
                }
            }
            HsFrame::SenderKey { from, data } => {
                let Some(entry) = self.pending.get_mut(&from) else {
                    return Ok(steps);
                };
                if entry.channel.is_none() && entry.hs.is_finished() {
                    let hs = std::mem::replace(
                        &mut entry.hs,
                        Handshaker::new(self.id.clone(), self.psk, false)?,
                    );
                    let mut ch = hs.finish()?;
                    if !entry.my_sk_sent {
                        let wire = ch.send_sender_key(my_sk)?;
                        steps.push(Step::Send(
                            from.clone(),
                            HsFrame::SenderKey {
                                from: me.clone(),
                                data: Bytes::from(wire),
                            },
                        ));
                        entry.my_sk_sent = true;
                    }
                    entry.channel = Some(ch);
                }
                if let Some(ch) = entry.channel.as_mut() {
                    let their_sk = ch.recv_sender_key(&data)?;
                    let (vk, peer_id) = (ch.peer_vk, ch.peer_id.clone());
                    self.pending.remove(&from);
                    steps.push(Step::Established {
                        peer: peer_id,
                        vk,
                        their_sk,
                        trust: TrustLevel::Tofu,
                    });
                }
            }
        }
        Ok(steps)
    }
}
