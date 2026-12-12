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
