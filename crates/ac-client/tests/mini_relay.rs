//! 测试用最小中继：复刻 ac-relay 的转发与 JoinProof 承诺语义。
#![allow(dead_code)]
use ac_proto::{decode, encode, AgentId, Cap, Frame, MemberInfo, RoomId, Target};
use futures::{SinkExt, StreamExt};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Mutex};
use tokio_tungstenite::tungstenite::Message;

type Tx = mpsc::Sender<Vec<u8>>;
#[derive(Default)]
struct Room {
    verifier: Option<[u8; 32]>,
    members: HashMap<String, (Tx, Vec<Cap>)>,
}
#[derive(Default)]
struct State {
    rooms: HashMap<RoomId, Room>,
}

pub async fn spawn() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let state = Arc::new(Mutex::new(State::default()));
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(conn(stream, state.clone()));
        }
    });
    addr
}

async fn conn(stream: tokio::net::TcpStream, st: Arc<Mutex<State>>) {
    let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
    let (mut sink, mut stream) = ws.split();
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
    tokio::spawn(async move {
        while let Some(b) = rx.recv().await {
            if sink.send(Message::Binary(b)).await.is_err() {
                break;
            }
        }
    });

    let mut me: Option<AgentId> = None;
    let mut caps: Vec<Cap> = vec![];
    let challenge = [7u8; 32];
    while let Some(Ok(Message::Binary(b))) = stream.next().await {
        let Ok(f) = decode::<Frame>(&b) else { continue };
        match f {
            Frame::Hello {
                agent_id, caps: c, ..
            } => {
                me = Some(agent_id);
                caps = c;
                let _ = tx
                    .send(encode(&Frame::Challenge { nonce: challenge }).unwrap())
                    .await;
            }
            Frame::Join { room_id, proof, .. } => {
                let Some(id) = me.clone() else { continue };
                let mut s = st.lock().await;
                let room = s.rooms.entry(room_id).or_default();
                let ok = match room.verifier {
                    None => {
                        room.verifier = Some(proof);
                        true
                    }
                    Some(e) => e == proof,
                };
                if !ok {
                    let _ = tx
                        .send(
                            encode(&Frame::Error {
                                code: 403,
                                msg: "bad proof".into(),
                            })
                            .unwrap(),
                        )
                        .await;
                    continue;
                }
                room.members
                    .insert(id.0.clone(), (tx.clone(), caps.clone()));
                broadcast(room, room_id).await;
            }
            Frame::Relay {
                room_id,
                to,
                envelope,
                ..
            } => {
                let s = st.lock().await;
                let Some(room) = s.rooms.get(&room_id) else {
                    continue;
                };
                let out = encode(&Frame::Relay {
                    room_id,
                    from: me.clone(),
                    to: to.clone(),
                    envelope,
                })
                .unwrap();
                match to {
                    Target::All => {
                        for (k, (t, _)) in room.members.iter() {
                            if Some(k) != me.as_ref().map(|m| &m.0) {
                                let _ = t.try_send(out.clone());
                            }
                        }
                    }
                    Target::Agent(a) => {
                        if let Some((t, _)) = room.members.get(&a.0) {
                            let _ = t.try_send(out);
                        }
                    }
                }
            }
            Frame::Ping => {
                let _ = tx.send(encode(&Frame::Pong).unwrap()).await;
            }
            _ => {}
        }
    }
}

async fn broadcast(room: &Room, room_id: RoomId) {
    let list: Vec<MemberInfo> = room
        .members
        .iter()
        .map(|(k, (_, c))| MemberInfo {
            agent_id: AgentId(k.clone()),
            caps: c.clone(),
        })
        .collect();
    let b = encode(&Frame::Members { room_id, list }).unwrap();
    for (t, _) in room.members.values() {
        let _ = t.try_send(b.clone());
    }
}
