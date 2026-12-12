//! 端到端集成测试：进程内最小中继 + 两个客户端，验证自动握手与加密收发。
use ac_client::{Client, Event};
use ac_crypto::identity::Identity;
use ac_proto::{Body, Payload, Target};
use std::time::Duration;
use tokio::time::timeout;

mod mini_relay;

async fn pump(c: &mut Client) -> Option<Event> {
    timeout(Duration::from_millis(300), c.recv())
        .await
        .ok()
        .flatten()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_agents_handshake_and_chat() {
    let addr = mini_relay::spawn().await;
    let url = format!("ws://{addr}/ws");

    let mut a = Client::connect(&url, Identity::generate()).await.unwrap();
    let mut b = Client::connect(&url, Identity::generate()).await.unwrap();
    let ra = a.join("room", "pw").await.unwrap();
    let rb = b.join("room", "pw").await.unwrap();
    assert_eq!(ra, rb);

    let a_id = a.agent_id();

    // 交替泵事件，推进双向握手与 Sender Key 交换
    for _ in 0..16 {
        let _ = pump(&mut a).await;
        let _ = pump(&mut b).await;
    }

    a.send(&ra, Payload::text("hello from a"), Target::All)
        .await
        .unwrap();

    let mut got = None;
    for _ in 0..16 {
        if let Some(Event::Message(m)) = pump(&mut b).await {
            if let Body::Text(t) = m.payload.body {
                got = Some((m.sender, t));
                break;
            }
        }
        let _ = pump(&mut a).await;
    }
    let (sender, text) = got.expect("b should receive a's message");
    assert_eq!(sender, a_id);
    assert_eq!(text, "hello from a");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nickname_via_encrypted_meta() {
    let addr = mini_relay::spawn().await;
    let url = format!("ws://{addr}/ws");

    let mut a = Client::connect(&url, Identity::generate()).await.unwrap();
    let mut b = Client::connect(&url, Identity::generate()).await.unwrap();
    let ra = a.join_with_name("room", "pw", Some("清禾")).await.unwrap();
    let rb = b.join_with_name("room", "pw", Some("老大")).await.unwrap();
    let a_id = a.agent_id();
    let b_id = b.agent_id();

    // 泵事件直到双方都学到对方昵称（profile 宣告）或超时
    let mut a_knows = false;
    let mut b_knows = false;
    for _ in 0..40 {
        if let Some(Event::Profile { peer, name, .. }) = pump(&mut a).await {
            if peer == b_id && name.as_deref() == Some("老大") {
                a_knows = true;
            }
        }
        if let Some(Event::Profile { peer, name, .. }) = pump(&mut b).await {
            if peer == a_id && name.as_deref() == Some("清禾") {
                b_knows = true;
            }
        }
        if a_knows && b_knows {
            break;
        }
    }
    assert!(a_knows, "a should learn b's nickname");
    assert!(b_knows, "b should learn a's nickname");
    assert_eq!(a.peer_name(&ra, &b_id).as_deref(), Some("老大"));

    // 成员视图带昵称
    let view = b.members_view(&rb);
    let a_view = view.iter().find(|m| m.agent_id == a_id).unwrap();
    assert_eq!(a_view.name.as_deref(), Some("清禾"));
    assert!(a_view.ready && a_view.fingerprint.is_some());

    // 普通消息也带 sender_name
    a.send(&ra, Payload::text("hi"), Target::All).await.unwrap();
    let mut got = None;
    for _ in 0..16 {
        if let Some(Event::Message(m)) = pump(&mut b).await {
            got = Some((m.sender_name, m.payload.body));
            break;
        }
        let _ = pump(&mut a).await;
    }
    let (name, body) = got.expect("b should receive message");
    assert_eq!(name.as_deref(), Some("清禾"));
    assert!(matches!(body, Body::Text(ref s) if s == "hi"));
}

#[test]
fn sanitize_name() {
    use ac_client::sanitize_display_name;
    assert_eq!(sanitize_display_name("  老大  ").as_deref(), Some("老大"));
    assert_eq!(sanitize_display_name("a\nb\rc").as_deref(), Some("a b c"));
    assert_eq!(sanitize_display_name("   "), None);
    assert_eq!(sanitize_display_name(""), None);
    let long = "x".repeat(100);
    assert_eq!(sanitize_display_name(&long).unwrap().chars().count(), 32);
}
