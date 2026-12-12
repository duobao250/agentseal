//! 线格式与消息类型（设计文档 §5）
#![forbid(unsafe_code)]
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const PROTOCOL_VERSION: u16 = 2;
pub type RoomId = [u8; 16];

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AgentId(pub String);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Cap {
    Ephemeral,
    SenderKey,
    Files,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Target {
    All,
    Agent(AgentId),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MemberInfo {
    pub agent_id: AgentId,
    pub caps: Vec<Cap>,
}

/// 客户端 ↔ 中继 帧
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Frame {
    Hello {
        version: u16,
        agent_id: AgentId,
        caps: Vec<Cap>,
        /// Ed25519 身份公钥（协议 v2）：中继校验 AgentID == hash(公钥)。
        /// 旧客户端不带此字段（None），中继回 426 提示升级。
        #[serde(default)]
        pubkey: Option<[u8; 32]>,
    },
    Challenge {
        nonce: [u8; 32],
    },
    Join {
        room_id: RoomId,
        proof: [u8; 32],
        /// 对 challenge ‖ room_id ‖ proof(commit) 的 Ed25519 签名（协议 v2）
        #[serde(with = "sig_serde")]
        sig: [u8; 64],
    },
    Leave {
        room_id: RoomId,
    },
    Members {
        room_id: RoomId,
        list: Vec<MemberInfo>,
    },
    Relay {
        room_id: RoomId,
        from: Option<AgentId>,
        to: Target,
        envelope: Bytes,
    },
    Ack {
        msg_id: Uuid,
    },
    Error {
        code: u16,
        msg: String,
    },
    Ping,
    Pong,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Kind {
    Handshake,
    SenderKey,
    Data,
    Receipt,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Header {
    pub v: u8,
    pub room_id: RoomId,
    pub sender: AgentId,
    pub epoch: u32,
    pub seq: u64,
    pub ts: i64,
    pub kind: Kind,
    /// 仅供中继提前清理（§9.2）
    pub expire_at: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Envelope {
    pub header: Header,
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
    #[serde(with = "sig_serde")]
    pub sig: [u8; 64],
}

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

/// 应用层载荷（加密内容）
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", content = "content", rename_all = "snake_case")]
pub enum Body {
    Text(String),
    Task {
        goal: String,
        inputs: serde_json::Value,
        deadline: Option<i64>,
        require_ack: bool,
    },
    TaskResult {
        ok: bool,
        output: serde_json::Value,
    },
    ToolCall {
        name: String,
        arguments: serde_json::Value,
    },
    ToolResult {
        output: serde_json::Value,
    },
    File {
        name: String,
        size: u64,
        sha256: String,
        chunk: u32,
        total: u32,
        data: Bytes,
    },
    Status(String),
    Destroyed {
        msg_id: Uuid,
        destroyed_at: i64,
    },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EphemeralStart {
    OnRead,
    OnSend,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Ephemeral {
    pub ttl_s: u32,
    pub start: EphemeralStart,
    pub max_reads: u32,
    pub receipt: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Payload {
    pub id: Uuid,
    pub reply_to: Option<Uuid>,
    #[serde(flatten)]
    pub body: Body,
    pub ephemeral: Option<Ephemeral>,
    pub meta: Option<serde_json::Value>,
}

impl Payload {
    pub fn new(body: Body) -> Self {
        Self {
            id: Uuid::new_v4(),
            reply_to: None,
            body,
            ephemeral: None,
            meta: None,
        }
    }
    pub fn text(s: impl Into<String>) -> Self {
        Self::new(Body::Text(s.into()))
    }
    pub fn ephemeral(mut self, e: Ephemeral) -> Self {
        self.ephemeral = Some(e);
        self
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CodecError {
    #[error("encode: {0}")]
    Encode(String),
    #[error("decode: {0}")]
    Decode(String),
}

pub fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>, CodecError> {
    let mut out = Vec::new();
    ciborium::into_writer(v, &mut out).map_err(|e| CodecError::Encode(e.to_string()))?;
    Ok(out)
}
pub fn decode<T: for<'de> Deserialize<'de>>(b: &[u8]) -> Result<T, CodecError> {
    ciborium::from_reader(b).map_err(|e| CodecError::Decode(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frame_roundtrip() {
        let f = Frame::Ping;
        let b = encode(&f).unwrap();
        assert!(matches!(decode::<Frame>(&b).unwrap(), Frame::Ping));
    }
}

/// 握手编排帧：在尚无共享密钥时，借 Relay(Target::Agent) 的 envelope 承载。
/// Noise 自身保证机密性与前向安全，这里的外层无需再加密。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum HsFrame {
    /// Noise 握手消息（XX 三条之一）
    Noise { from: AgentId, data: Bytes },
    /// 通道建成后，用该通道加密下发自己的 Sender Key
    SenderKey { from: AgentId, data: Bytes },
}
