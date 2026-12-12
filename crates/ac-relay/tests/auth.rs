//! 中继安全测试：直接对真实中继说原始帧
use ac_crypto::identity::Identity;
use ac_crypto::room::{join_signing_input, RoomKeys};
use ac_proto::{decode, encode, Frame, PROTOCOL_VERSION};
use ac_relay::Limits;
use futures::{SinkExt, StreamExt};
use std::time::Duration;
use tokio_tungstenite::tungstenite::Message;

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn start(limits: Limits) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(ac_relay::serve(l, limits));
    format!("ws://{addr}/ws")
}

async fn send(ws: &mut Ws, f: &Frame) {
    ws.send(Message::Binary(encode(f).unwrap())).await.unwrap();
}

/// 读下一帧；超时或连接关闭返回 None
async fn next(ws: &mut Ws) -> Option<Frame> {
    loop {
        match tokio::time::timeout(Duration::from_secs(3), ws.next()).await {
            Ok(Some(Ok(Message::Binary(b)))) => return Some(decode(&b).unwrap()),
            Ok(Some(Ok(_))) => continue,
            _ => return None,
        }
    }
}

fn code(f: Option<Frame>) -> Option<u16> {
    match f {
        Some(Frame::Error { code, .. }) => Some(code),
        _ => None,
    }
}

async fn hello(url: &str, id: &Identity) -> (Ws, [u8; 32]) {
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    let f = Frame::Hello {
        version: PROTOCOL_VERSION,
        agent_id: id.agent_id(),
        caps: vec![],
        pubkey: Some(id.public().to_bytes()),
    };
    send(&mut ws, &f).await;
    match next(&mut ws).await {
        Some(Frame::Challenge { nonce }) => (ws, nonce),
        other => panic!("expected challenge, got {other:?}"),
    }
}

async fn join(ws: &mut Ws, id: &Identity, ch: &[u8; 32], keys: &RoomKeys) {
    let proof = keys.commit();
    let sig = id.sign(&join_signing_input(ch, &keys.room_id, &proof));
    send(
        ws,
        &Frame::Join {
            room_id: keys.room_id,
            proof,
            sig,
        },
    )
    .await;
}

#[tokio::test]
async fn legit_join_gets_members() {
    let url = start(Limits::default()).await;
    let keys = RoomKeys::derive("r", "k").unwrap();
    let id = Identity::generate();
    let (mut ws, ch) = hello(&url, &id).await;
    join(&mut ws, &id, &ch, &keys).await;
    assert!(matches!(next(&mut ws).await, Some(Frame::Members { .. })));
}

#[tokio::test]
async fn forged_agent_id_rejected() {
    let url = start(Limits::default()).await;
    let (victim, attacker) = (Identity::generate(), Identity::generate());
    let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    let f = Frame::Hello {
        version: PROTOCOL_VERSION,
        agent_id: victim.agent_id(),
        caps: vec![],
        pubkey: Some(attacker.public().to_bytes()),
    };
    send(&mut ws, &f).await;
    assert_eq!(code(next(&mut ws).await), Some(401));
}

#[tokio::test]
async fn old_client_told_to_upgrade() {
    let url = start(Limits::default()).await;
    let id = Identity::generate();
    let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    let f = Frame::Hello {
        version: 1,
        agent_id: id.agent_id(),
        caps: vec![],
        pubkey: None,
    };
    send(&mut ws, &f).await;
    assert_eq!(code(next(&mut ws).await), Some(426));
}

#[tokio::test]
async fn second_hello_rejected() {
    let url = start(Limits::default()).await;
    let id = Identity::generate();
    let (mut ws, _) = hello(&url, &id).await;
    let other = Identity::generate();
    let f = Frame::Hello {
        version: PROTOCOL_VERSION,
        agent_id: other.agent_id(),
        caps: vec![],
        pubkey: Some(other.public().to_bytes()),
    };
    send(&mut ws, &f).await;
    assert_eq!(code(next(&mut ws).await), Some(409));
}

#[tokio::test]
async fn wrong_room_proof_and_bad_signature_rejected() {
    let url = start(Limits::default()).await;
    let keys = RoomKeys::derive("r", "k").unwrap();
    let id = Identity::generate();
    let (mut ws, ch) = hello(&url, &id).await;
    // room_id 与 commit 不匹配
    let proof = keys.commit();
    let fake_room = [9u8; 16];
    let sig = id.sign(&join_signing_input(&ch, &fake_room, &proof));
    send(
        &mut ws,
        &Frame::Join {
            room_id: fake_room,
            proof,
            sig,
        },
    )
    .await;
    assert_eq!(code(next(&mut ws).await), Some(403));
    // 用别的 challenge 签名（重放另一条连接的签名）
    let sig = id.sign(&join_signing_input(&[0u8; 32], &keys.room_id, &proof));
    send(
        &mut ws,
        &Frame::Join {
            room_id: keys.room_id,
            proof,
            sig,
        },
    )
    .await;
    assert_eq!(code(next(&mut ws).await), Some(401));
}

#[tokio::test]
async fn room_full_rejected() {
    let url = start(Limits {
        max_members: 1,
        ..Limits::default()
    })
    .await;
    let keys = RoomKeys::derive("r", "k").unwrap();
    let (a, b) = (Identity::generate(), Identity::generate());
    let (mut wa, ca) = hello(&url, &a).await;
    join(&mut wa, &a, &ca, &keys).await;
    assert!(matches!(next(&mut wa).await, Some(Frame::Members { .. })));
    let (mut wb, cb) = hello(&url, &b).await;
    join(&mut wb, &b, &cb, &keys).await;
    assert_eq!(code(next(&mut wb).await), Some(429));
}

#[tokio::test]
async fn newer_connection_replaces_older() {
    let url = start(Limits::default()).await;
    let keys = RoomKeys::derive("r", "k").unwrap();
    let id = Identity::generate();
    let (mut old, c1) = hello(&url, &id).await;
    join(&mut old, &id, &c1, &keys).await;
    assert!(matches!(next(&mut old).await, Some(Frame::Members { .. })));
    let (mut new, c2) = hello(&url, &id).await;
    join(&mut new, &id, &c2, &keys).await;
    assert!(matches!(next(&mut new).await, Some(Frame::Members { .. })));
    // 旧连接先可能收到一次 Members，随后收到 409 并被断开
    let mut got = None;
    for _ in 0..3 {
        match next(&mut old).await {
            Some(Frame::Error { code, .. }) => {
                got = Some(code);
                break;
            }
            Some(_) => continue,
            None => break,
        }
    }
    assert_eq!(got, Some(409));
}
