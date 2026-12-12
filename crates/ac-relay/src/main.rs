//! 盲转发中继（§6）：只在内存中，不解密、不持久化。
//!
//! JoinProof 模型：客户端对连接级 challenge 计算 HMAC(room_root, challenge)。
//! 同一房间的所有连接 challenge 不同，故 proof 不能在成员间比较。于是：
//!   - Join 时客户端额外带一个与 challenge 无关的房间承诺 commit = HMAC(room_root, "relay-commit")
//!   - 首个成员注册 commit；后续成员必须出示相同 commit（常数时间比较）
//!
//! 中继只看到 commit，无法离线爆破密码（Argon2id + 不可逆 HMAC），
//! 但能确认后来者与首个成员共享同一房间密码。真正的机密性由端到端层保证。
use ac_proto::{decode, encode, AgentId, Cap, Frame, MemberInfo, RoomId, Target};
use axum::{
    extract::ws::{Message, WebSocket, WebSocketUpgrade},
    routing::get,
    Router,
};
use dashmap::DashMap;
use futures::{SinkExt, StreamExt};
use rand::RngCore;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

type Tx = mpsc::Sender<Vec<u8>>;

struct Member {
    tx: Tx,
    caps: Vec<Cap>,
}

struct Room {
    verifier: Mutex<Option<[u8; 32]>>,
    members: DashMap<String, Member>,
}
impl Default for Room {
    fn default() -> Self {
        Self {
            verifier: Mutex::new(None),
            members: DashMap::new(),
        }
    }
}

impl Room {
    /// 首个成员注册 commit，其余成员比对（常数时间）。
    fn register_or_check(&self, commit: [u8; 32]) -> bool {
        let mut v = self.verifier.lock().unwrap();
        match *v {
            None => {
                *v = Some(commit);
                true
            }
            Some(expected) => ct_eq(&expected, &commit),
        }
    }
}

fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut d = 0u8;
    for i in 0..32 {
        d |= a[i] ^ b[i];
    }
    d == 0
}

#[derive(Default)]
struct State {
    rooms: DashMap<RoomId, Arc<Room>>,
}

const MAX_FRAME: usize = 1 << 20;
const IDLE_SECS: u64 = 300;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let st = Arc::new(State::default());
    let app = Router::new().route(
        "/ws",
        get({
            let st = st.clone();
            move |ws: WebSocketUpgrade| async move {
                ws.max_message_size(MAX_FRAME)
                    .on_upgrade(move |s| handle(s, st))
            }
        }),
    );
    let addr = std::env::var("AC_BIND").unwrap_or_else(|_| "0.0.0.0:8787".into());
    tracing::info!(%addr, "relay listening (put a TLS terminator in front)");
    axum::serve(tokio::net::TcpListener::bind(&addr).await?, app).await?;
    Ok(())
}

async fn handle(ws: WebSocket, st: Arc<State>) {
    let (mut sink, mut stream) = ws.split();
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
    let writer = tokio::spawn(async move {
        while let Some(b) = rx.recv().await {
            if sink.send(Message::Binary(b)).await.is_err() {
                break;
            }
        }
    });
    let send = |tx: &Tx, f: &Frame| {
        if let Ok(b) = encode(f) {
            let _ = tx.try_send(b);
        }
    };

    let mut me: Option<AgentId> = None;
    let mut my_caps: Vec<Cap> = vec![];
    let mut challenge = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut challenge);
    let mut joined: Vec<RoomId> = vec![];

    loop {
        let msg = match tokio::time::timeout(Duration::from_secs(IDLE_SECS), stream.next()).await {
            Ok(Some(Ok(m))) => m,
            _ => break,
        };
        let Message::Binary(b) = msg else { continue };
        let Ok(frame) = decode::<Frame>(&b) else {
            send(
                &tx,
                &Frame::Error {
                    code: 400,
                    msg: "bad frame".into(),
                },
            );
            continue;
        };
        match frame {
            Frame::Hello {
                version,
                agent_id,
                caps,
            } => {
                if version != ac_proto::PROTOCOL_VERSION {
                    send(
                        &tx,
                        &Frame::Error {
                            code: 426,
                            msg: "version".into(),
                        },
                    );
                    break;
                }
                me = Some(agent_id);
                my_caps = caps;
                send(&tx, &Frame::Challenge { nonce: challenge });
            }
            Frame::Join { room_id, proof } => {
                let Some(id) = me.clone() else {
                    send(
                        &tx,
                        &Frame::Error {
                            code: 401,
                            msg: "hello first".into(),
                        },
                    );
                    continue;
                };
                let room = st.rooms.entry(room_id).or_default().clone();
                if !room.register_or_check(proof) {
                    send(
                        &tx,
                        &Frame::Error {
                            code: 403,
                            msg: "bad room proof".into(),
                        },
                    );
                    if room.members.is_empty() {
                        st.rooms.remove(&room_id);
                    }
                    continue;
                }
                room.members.insert(
                    id.0.clone(),
                    Member {
                        tx: tx.clone(),
                        caps: my_caps.clone(),
                    },
                );
                joined.push(room_id);
                broadcast_members(&room, room_id);
            }
            Frame::Leave { room_id } => leave(&st, room_id, &me),
            Frame::Relay {
                room_id,
                to,
                envelope,
                ..
            } => {
                let Some(room) = st.rooms.get(&room_id).map(|r| r.clone()) else {
                    continue;
                };
                if me
                    .as_ref()
                    .map(|m| !room.members.contains_key(&m.0))
                    .unwrap_or(true)
                {
                    continue;
                }
                let from = me.clone();
                let out = Frame::Relay {
                    room_id,
                    from: from.clone(),
                    to: to.clone(),
                    envelope,
                };
                let Ok(bytes) = encode(&out) else { continue };
                match to {
                    Target::All => {
                        for m in room.members.iter() {
                            if Some(m.key()) != from.as_ref().map(|f| &f.0) {
                                let _ = m.value().tx.try_send(bytes.clone());
                            }
                        }
                    }
                    Target::Agent(a) => {
                        if let Some(m) = room.members.get(&a.0) {
                            let _ = m.tx.try_send(bytes);
                        }
                    }
                }
            }
            Frame::Ping => send(&tx, &Frame::Pong),
            _ => {}
        }
    }
    for r in joined {
        leave(&st, r, &me);
    }
    writer.abort();
}

fn leave(st: &State, room_id: RoomId, me: &Option<AgentId>) {
    let Some(id) = me else { return };
    if let Some(room) = st.rooms.get(&room_id).map(|r| r.clone()) {
        room.members.remove(&id.0);
        if room.members.is_empty() {
            st.rooms.remove(&room_id);
        } else {
            broadcast_members(&room, room_id);
        }
    }
}

fn broadcast_members(room: &Room, room_id: RoomId) {
    let list: Vec<MemberInfo> = room
        .members
        .iter()
        .map(|m| MemberInfo {
            agent_id: AgentId(m.key().clone()),
            caps: m.value().caps.clone(),
        })
        .collect();
    if let Ok(b) = encode(&Frame::Members { room_id, list }) {
        for m in room.members.iter() {
            let _ = m.value().tx.try_send(b.clone());
        }
    }
}
