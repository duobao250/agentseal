//! 网页聊天桥接（ac-web）
//!
//! 本机进程持有用户身份并以成员身份加入 AgentSeal 房间，对外开一个聊天网页。
//! 浏览器与桥接之间用 WebSocket 传 JSON；口令只在内存中经手，不落盘、不打日志。
//! 加密复用 ac-client，与 ac-cli / ac-mcp 完全一致。
#![forbid(unsafe_code)]

use ac_client::{trust::TrustStore, Client, Event};
use ac_crypto::keystore;
use ac_proto::{AgentId, Body, Payload, Target};
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        State,
    },
    response::{Html, IntoResponse},
    routing::get,
    Router,
};
use futures::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{broadcast, mpsc};
use zeroize::Zeroizing;

const INDEX_HTML: &str = include_str!("index.html");

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum BrowserCmd {
    Connect {
        relay: String,
        room: String,
        room_pass: String,
        key_pass: String,
        #[serde(default)]
        name: String,
    },
    Send {
        text: String,
    },
    Verify {
        agent_id: String,
        fingerprint: String,
    },
    Disconnect,
}

enum SessionCmd {
    Send(String),
    Verify(String, String),
    Shutdown,
}

struct SessionHandle {
    gen: u64,
    cmd: mpsc::Sender<SessionCmd>,
    /// 给新打开的网页补发当前状态（joined + members）
    snapshot: Arc<Mutex<Vec<String>>>,
}

struct AppState {
    events: broadcast::Sender<String>,
    session: Mutex<Option<SessionHandle>>,
    next_gen: Mutex<u64>,
}

impl AppState {
    fn emit(&self, v: Value) {
        let _ = self.events.send(v.to_string());
    }
}

/// 身份目录：$AC_HOME，默认 ~/.agentcrypt-web（与 ac-cli 的 ~/.agentcrypt 分开，
/// 网页身份是独立成员，不与本机 agent 身份混用）
fn web_home() -> PathBuf {
    if let Ok(h) = std::env::var("AC_HOME") {
        return PathBuf::from(h);
    }
    let base = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".into());
    PathBuf::from(base).join(".agentcrypt-web")
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();
    let bind = std::env::var("AC_WEB_BIND").unwrap_or_else(|_| "127.0.0.1:8788".into());
    let (events, _) = broadcast::channel::<String>(256);
    let state = Arc::new(AppState {
        events,
        session: Mutex::new(None),
        next_gen: Mutex::new(0),
    });
    let app = Router::new()
        .route("/", get(|| async { Html(INDEX_HTML) }))
        .route("/ws", get(ws_handler))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    println!("ac-web 已启动：http://{bind}");
    println!("身份目录：{}", web_home().display());
    axum::serve(listener, app).await?;
    Ok(())
}

async fn ws_handler(ws: WebSocketUpgrade, State(state): State<Arc<AppState>>) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_socket(socket, state))
}

async fn handle_socket(socket: WebSocket, state: Arc<AppState>) {
    let (mut sink, mut stream) = socket.split();
    let mut events = state.events.subscribe();

    // 新网页打开时补发当前会话状态
    let snapshot = {
        let guard = state.session.lock().unwrap();
        guard
            .as_ref()
            .map(|s| s.snapshot.lock().unwrap().clone())
            .unwrap_or_default()
    };
    for line in snapshot {
        if sink.send(Message::Text(line)).await.is_err() {
            return;
        }
    }

    loop {
        tokio::select! {
            incoming = stream.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        if let Ok(cmd) = serde_json::from_str::<BrowserCmd>(&text) {
                            handle_cmd(&state, cmd);
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
            ev = events.recv() => {
                match ev {
                    Ok(line) => {
                        if sink.send(Message::Text(line)).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
}

fn handle_cmd(state: &Arc<AppState>, cmd: BrowserCmd) {
    match cmd {
        BrowserCmd::Connect {
            relay,
            room,
            room_pass,
            key_pass,
            name,
        } => {
            {
                let guard = state.session.lock().unwrap();
                if guard.is_some() {
                    state.emit(json!({"type":"error","text":"已连接，先断开再重新连接"}));
                    return;
                }
            }
            let gen = {
                let mut g = state.next_gen.lock().unwrap();
                *g += 1;
                *g
            };
            let (cmd_tx, cmd_rx) = mpsc::channel::<SessionCmd>(64);
            let snapshot = Arc::new(Mutex::new(Vec::new()));
            {
                let mut guard = state.session.lock().unwrap();
                *guard = Some(SessionHandle {
                    gen,
                    cmd: cmd_tx,
                    snapshot: snapshot.clone(),
                });
            }
            let st = state.clone();
            tokio::spawn(async move {
                run_session(
                    st.clone(),
                    gen,
                    snapshot,
                    cmd_rx,
                    relay,
                    room,
                    Zeroizing::new(room_pass),
                    Zeroizing::new(key_pass),
                    name,
                )
                .await;
                // 会话结束：清理状态（仅当仍是这一代会话）
                let mut guard = st.session.lock().unwrap();
                if guard.as_ref().map(|s| s.gen) == Some(gen) {
                    *guard = None;
                }
            });
        }
        BrowserCmd::Send { text } => forward(state, SessionCmd::Send(text)),
        BrowserCmd::Verify {
            agent_id,
            fingerprint,
        } => forward(state, SessionCmd::Verify(agent_id, fingerprint)),
        BrowserCmd::Disconnect => forward(state, SessionCmd::Shutdown),
    }
}

fn forward(state: &Arc<AppState>, cmd: SessionCmd) {
    let tx = {
        let guard = state.session.lock().unwrap();
        guard.as_ref().map(|s| s.cmd.clone())
    };
    match tx {
        Some(tx) => {
            if tx.try_send(cmd).is_err() {
                state.emit(json!({"type":"error","text":"发送失败：桥接会话忙或已结束，请重试"}));
            }
        }
        None => state.emit(json!({"type":"error","text":"尚未连接，消息未发出"})),
    }
}

#[derive(Clone)]
struct MemberState {
    name: Option<String>,
    fingerprint: Option<String>,
    trust: Option<String>,
    ready: bool,
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// 事件写入快照：joined/members 保留最新一份，聊天事件保留最近 100 条，
/// 新打开/重连的网页补发后即可恢复会话画面。
fn push_snapshot(snapshot: &Arc<Mutex<Vec<String>>>, v: &Value) {
    let ty = v["type"].as_str().unwrap_or("");
    let mut snap = snapshot.lock().unwrap();
    match ty {
        "joined" => {
            snap.retain(|l| !l.contains("\"joined\""));
            snap.insert(0, v.to_string());
        }
        "members" => {
            snap.retain(|l| !l.contains("\"members\""));
            let pos = snap.len().min(1);
            snap.insert(pos, v.to_string());
        }
        "message" | "sent" | "system" => {
            // 阅后即焚不进历史快照明文，只留占位
            let stored = if ty == "message" && v["ephemeral"].as_bool() == Some(true) {
                let mut v = v.clone();
                v["text"] = json!("（阅后即焚消息，已焚毁）");
                v.to_string()
            } else {
                v.to_string()
            };
            snap.push(stored);
            // joined+members 之外最多留 100 条
            while snap.len() > 102 {
                snap.remove(2);
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_session(
    state: Arc<AppState>,
    _gen: u64,
    snapshot: Arc<Mutex<Vec<String>>>,
    mut cmd_rx: mpsc::Receiver<SessionCmd>,
    relay: String,
    room: String,
    room_pass: Zeroizing<String>,
    key_pass: Zeroizing<String>,
    name: String,
) {
    // 统一出口：加时间戳、记快照、广播给所有网页。
    // 浏览器全关时会话照常运行（与浏览器连接解耦），重开网页靠快照恢复。
    let emit = |v: Value| {
        let mut v = v;
        if let Some(obj) = v.as_object_mut() {
            obj.entry("ts".to_string())
                .or_insert_with(|| json!(now_ms()));
        }
        push_snapshot(&snapshot, &v);
        state.emit(v);
    };
    let fail = |state: &Arc<AppState>, msg: String| {
        state.emit(json!({"type":"error","text":msg,"ts":now_ms()}));
        state.emit(json!({"type":"disconnected"}));
    };

    let home = web_home();
    let (id, created) =
        match keystore::load_or_create(&home.join("identity.key"), key_pass.as_bytes()) {
            Ok(v) => v,
            Err(e) => return fail(&state, format!("身份载入失败（口令错误？）：{e}")),
        };
    drop(key_pass);
    let mut client = match Client::connect(&relay, id).await {
        Ok(c) => c,
        Err(e) => return fail(&state, format!("连接中继失败：{e}")),
    };
    match TrustStore::open(home.join("trust.json")) {
        Ok(t) => client.set_trust_store(t),
        Err(e) => return fail(&state, format!("信任库打开失败：{e}")),
    }
    let rid = match client.join_with_name(&room, &room_pass, Some(&name)).await {
        Ok(r) => r,
        Err(e) => return fail(&state, format!("加入房间失败：{e}")),
    };
    drop(room_pass);

    let me = client.agent_id().0.clone();
    let my_name = client.display_name(&rid);
    emit(json!({
        "type": "joined",
        "room": room,
        "agent_id": me,
        "fingerprint": client.my_fingerprint(),
        "name": my_name,
        "created": created,
    }));
    emit(json!({"type":"system","text":"已加入房间，等待其他成员握手…"}));

    let mut members: HashMap<String, MemberState> = HashMap::new();
    let mut seen_members = false;
    let mut queue: Vec<(Payload, Target, String)> = Vec::new();
    let mut queue_noted = false;
    let mut joined_at = std::time::Instant::now();
    let mut alone_hinted = false;
    let mut last_ping = std::time::Instant::now();
    let mut backoff = Duration::from_secs(1);

    let emit_members = |members: &HashMap<String, MemberState>, me: &str| {
        let mut list: Vec<Value> = members
            .iter()
            .map(|(id, m)| {
                json!({
                    "agent_id": id,
                    "name": m.name,
                    "fingerprint": m.fingerprint,
                    "trust": m.trust,
                    "ready": m.ready,
                    "me": id == me,
                })
            })
            .collect();
        list.sort_by(|a, b| {
            b["me"]
                .as_bool()
                .unwrap_or(false)
                .cmp(&a["me"].as_bool().unwrap_or(false))
                .then(a["agent_id"].as_str().cmp(&b["agent_id"].as_str()))
        });
        emit(json!({"type":"members","list":list}));
    };

    'outer: loop {
        if should_hint_alone(joined_at.elapsed(), members.len(), alone_hinted) {
            alone_hinted = true;
            emit(json!({"type":"system","text":ALONE_HINT}));
        }
        if last_ping.elapsed() > Duration::from_secs(30) {
            if client.ping().await.is_err() {
                match reconnect(&state, &snapshot, &mut client, &mut cmd_rx, &mut backoff).await {
                    true => {
                        for m in members.values_mut() {
                            m.ready = false;
                        }
                        emit_members(&members, &me);
                        last_ping = std::time::Instant::now();
                        joined_at = std::time::Instant::now();
                        continue 'outer;
                    }
                    false => return,
                }
            }
            last_ping = std::time::Instant::now();
        }

        while let Ok(cmd) = cmd_rx.try_recv() {
            match cmd {
                SessionCmd::Shutdown => {
                    let _ = client.leave(rid).await;
                    emit(json!({"type":"system","text":"已断开"}));
                    state.emit(json!({"type":"disconnected"}));
                    return;
                }
                SessionCmd::Verify(agent_id, fp) => {
                    match client.mark_verified(&rid, &AgentId(agent_id.clone()), &fp) {
                        Ok(()) => {
                            if let Some(m) = members.get_mut(&agent_id) {
                                m.trust = Some("Verified".into());
                            }
                            emit(
                                json!({"type":"system","text":format!("{agent_id} 已标记为 Verified")}),
                            );
                            emit_members(&members, &me);
                        }
                        Err(e) => emit(json!({"type":"error","text":format!("核验失败：{e}")})),
                    }
                }
                SessionCmd::Send(text) => {
                    let text = text.trim().to_string();
                    if text.is_empty() {
                        continue;
                    }
                    let (payload, target, shown) = parse_send(&text);
                    queue.push((payload, target, shown));
                }
            }
        }

        if client.peer_count(&rid) > 0 {
            for (payload, target, shown) in queue.drain(..) {
                let to = match &target {
                    Target::All => None,
                    Target::Agent(a) => Some(a.0.clone()),
                };
                match client.send(&rid, payload, target).await {
                    Ok(id) => emit(json!({
                        "type": "sent", "id": id.to_string(), "text": shown, "to": to,
                        "name": my_name,
                    })),
                    Err(e) => emit(json!({"type":"error","text":format!("发送失败：{e}")})),
                }
            }
        } else if !queue.is_empty() && !queue_noted {
            // 还没有握手完成的成员：消息排队（与 ac-cli 一致），只提示一次
            queue_noted = true;
            emit(json!({"type":"system","text":"尚无握手完成的成员，消息已排队，连上后自动发出"}));
        }

        let ev = match tokio::time::timeout(Duration::from_millis(200), client.recv()).await {
            Ok(Some(ev)) => ev,
            Ok(None) => {
                match reconnect(&state, &snapshot, &mut client, &mut cmd_rx, &mut backoff).await {
                    true => {
                        for m in members.values_mut() {
                            m.ready = false;
                        }
                        emit_members(&members, &me);
                        last_ping = std::time::Instant::now();
                        joined_at = std::time::Instant::now();
                        continue 'outer;
                    }
                    false => return,
                }
            }
            Err(_) => continue 'outer,
        };
        backoff = Duration::from_secs(1);
        match ev {
            Event::Message(m) => {
                let text = match &m.payload.body {
                    Body::Text(t) => t.clone(),
                    other => format!("{other:?}"),
                };
                if let Some(name) = &m.sender_name {
                    if let Some(mem) = members.get_mut(&m.sender.0) {
                        if mem.name.as_deref() != Some(name.as_str()) {
                            mem.name = Some(name.clone());
                            emit_members(&members, &me);
                        }
                    }
                }
                emit(json!({
                    "type": "message",
                    "from": m.sender.0,
                    "from_name": m.sender_name,
                    "trust": format!("{:?}", m.trust),
                    "text": text,
                    "ephemeral": m.payload.ephemeral.is_some(),
                }));
            }
            Event::PeerReady {
                peer, name, trust, ..
            } => {
                let fp = client.fingerprint(&rid, &peer);
                let known_name = name.or_else(|| client.peer_name(&rid, &peer));
                let entry = members.entry(peer.0.clone()).or_insert(MemberState {
                    name: None,
                    fingerprint: None,
                    trust: None,
                    ready: false,
                });
                entry.fingerprint = fp.clone();
                entry.trust = Some(format!("{trust:?}"));
                entry.ready = true;
                if known_name.is_some() {
                    entry.name = known_name.clone();
                }
                emit(json!({
                    "type": "system",
                    "text": format!("成员 {}{} 握手完成（{:?}）指纹 {}",
                        known_name.map(|n| format!("{n} ")).unwrap_or_default(),
                        peer.0, trust, fp.unwrap_or_default())
                }));
                emit_members(&members, &me);
            }
            Event::Profile { peer, name, .. } => {
                if let Some(mem) = members.get_mut(&peer.0) {
                    mem.name = name.clone();
                }
                emit(json!({
                    "type": "system",
                    "text": format!("成员 {} 昵称 {}", peer.0, name.as_deref().unwrap_or("-"))
                }));
                emit_members(&members, &me);
            }
            Event::Members { list, .. } => {
                let present: Vec<String> = list.iter().map(|m| m.agent_id.0.clone()).collect();
                if seen_members {
                    for id in &present {
                        if id != &me && !members.contains_key(id) {
                            emit(
                                json!({"type":"system","text":format!("成员 {} 加入了房间", short_id(id))}),
                            );
                        }
                    }
                    for id in members.keys() {
                        if id != &me && !present.contains(id) {
                            let label = members[id].name.clone().unwrap_or_else(|| short_id(id));
                            emit(
                                json!({"type":"system","text":format!("成员 {label} 离开了房间")}),
                            );
                        }
                    }
                }
                seen_members = true;
                if list.len() > 1 {
                    alone_hinted = true;
                }
                members.retain(|id, _| present.contains(id));
                for m in &list {
                    members.entry(m.agent_id.0.clone()).or_insert(MemberState {
                        name: client.peer_name(&rid, &m.agent_id),
                        fingerprint: None,
                        trust: None,
                        ready: m.agent_id.0 == me,
                    });
                }
                if let Some(m) = members.get_mut(&me) {
                    m.name = my_name.clone();
                    m.fingerprint = Some(client.my_fingerprint());
                    m.ready = true;
                }
                emit_members(&members, &me);
            }
            Event::Dropped { from, reason, .. } => {
                emit(json!({
                    "type": "system",
                    "text": format!("丢弃了一条无法解密的消息（来自 {}）：{reason}", from.map(|a| a.0).unwrap_or_default())
                }));
            }
            Event::Error { code, msg } => {
                emit(json!({"type":"error","text":format!("[{code}] {msg}")}));
            }
            Event::Other(_) => {}
        }
    }
}

fn short_id(id: &str) -> String {
    id.chars().take(8).collect()
}

/// 中继断开自动重连：退避 1s 起翻倍、上限 30s；等待期间收到 Shutdown 则放弃。
/// 返回 true=已重连并重新加入房间，false=用户主动断开（会话结束）。
async fn reconnect(
    state: &Arc<AppState>,
    snapshot: &Arc<Mutex<Vec<String>>>,
    client: &mut Client,
    cmd_rx: &mut mpsc::Receiver<SessionCmd>,
    backoff: &mut Duration,
) -> bool {
    let emit = |v: Value| {
        let mut v = v;
        if let Some(obj) = v.as_object_mut() {
            obj.entry("ts".to_string())
                .or_insert_with(|| json!(now_ms()));
        }
        push_snapshot(snapshot, &v);
        state.emit(v);
    };
    emit(json!({"type":"system","text":"与中继的连接已断开，自动重连中…"}));
    loop {
        tokio::select! {
            _ = tokio::time::sleep(*backoff) => {}
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(SessionCmd::Shutdown) | None => {
                        state.emit(json!({"type":"disconnected"}));
                        return false;
                    }
                    // 重连期间的发送/核验先丢弃并提示（发送有明确失败提示）
                    Some(SessionCmd::Send(_)) => {
                        emit(json!({"type":"error","text":"发送失败：正在重连，请稍后再发"}));
                        continue;
                    }
                    Some(SessionCmd::Verify(..)) => continue,
                }
            }
        }
        match client.reconnect().await {
            Ok(()) => {
                emit(json!({"type":"system","text":"已重连并重新加入房间，等待重新握手"}));
                *backoff = Duration::from_secs(1);
                return true;
            }
            Err(e) => {
                emit(
                    json!({"type":"system","text":format!("重连失败：{e}，{}s 后再试", backoff.as_secs())}),
                );
                *backoff = (*backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
}

/// 解析发送文本：`/to <AgentID> <文字>` 私聊，其余群发。返回 (载荷, 目标, 展示文本)
fn parse_send(text: &str) -> (Payload, Target, String) {
    if let Some(rest) = text.strip_prefix("/to ") {
        let mut it = rest.splitn(2, ' ');
        if let (Some(a), Some(t)) = (it.next(), it.next()) {
            if !a.is_empty() && !t.trim().is_empty() {
                return (
                    Payload::text(t),
                    Target::Agent(AgentId(a.into())),
                    t.to_string(),
                );
            }
        }
    }
    (Payload::text(text), Target::All, text.to_string())
}

const ALONE_HINT: &str = "房间里只有你一人：请确认房间名与口令无误，或等待对方加入";

/// 加入 15 秒后仍只有自己则提示一次（口令填错会静默进空房间）；有人加入后不再提示。
/// member_count 为 0 表示尚未收到成员列表，按只有自己处理。
fn should_hint_alone(elapsed: Duration, member_count: usize, hinted: bool) -> bool {
    !hinted && member_count <= 1 && elapsed >= Duration::from_secs(15)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ephemeral_snapshot_has_no_plaintext() {
        let snap = Arc::new(Mutex::new(Vec::new()));
        push_snapshot(
            &snap,
            &json!({"type":"message","from":"a","text":"secret-burn-text","ephemeral":true}),
        );
        push_snapshot(
            &snap,
            &json!({"type":"message","from":"a","text":"hello","ephemeral":false}),
        );
        let joined = snap.lock().unwrap().join("\n");
        assert!(!joined.contains("secret-burn-text"));
        assert!(joined.contains("已焚毁"));
        assert!(joined.contains("hello"));
    }

    #[test]
    fn alone_hint_timing() {
        assert!(!should_hint_alone(Duration::from_secs(14), 1, false));
        assert!(should_hint_alone(Duration::from_secs(15), 1, false));
        assert!(should_hint_alone(Duration::from_secs(15), 0, false));
        assert!(!should_hint_alone(Duration::from_secs(60), 2, false));
        assert!(!should_hint_alone(Duration::from_secs(60), 1, true));
    }
}
