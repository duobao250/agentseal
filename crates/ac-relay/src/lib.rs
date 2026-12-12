//! AgentSeal 盲转发中继（§6）：只在内存中，不解密、不持久化。
//!
//! 协议 v2 安全加固：
//! 1. 身份认证：Hello 带 Ed25519 公钥，中继校验 AgentID == hash(公钥)；
//!    Join 带对 (challenge, room_id, commit) 的签名，冒用他人 AgentID 会被拒绝。
//! 2. 房间绑定：room_id = H(commit)，中继直接校验，不再"首个加入者注册"，无法抢注房间。
//! 3. 资源上限：总连接数、每 IP 连接数、房间总数、每房间人数、每连接房间数、帧速率与字节速率。
//! 4. 慢消费者：发送队列满时断开该连接（客户端会自动重连），不再静默丢帧。
//! 5. Hello 只接受一次，且必须在连接后 10 秒内到达。
//! 6. 成员表按连接 ID 删除：旧连接关闭不会误删同一 AgentID 的新连接；新连接会替换并断开旧连接。
//!
//! 中继只看到 commit 与 room_id，无法离线爆破房间口令（Argon2id + HMAC + SHA-256）。
use ac_crypto::identity::{agent_id_of, verify};
use ac_crypto::room::{join_signing_input, room_id_for_commit};
use ac_proto::{decode, encode, AgentId, Cap, Frame, MemberInfo, RoomId, Target, PROTOCOL_VERSION};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use dashmap::DashMap;
use ed25519_dalek::VerifyingKey;
use futures::{SinkExt, StreamExt};
use rand::RngCore;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Notify};

pub const MAX_FRAME: usize = 1 << 20;
const IDLE_SECS: u64 = 300;
const HELLO_SECS: u64 = 10;
const QUEUE: usize = 512;

type Tx = mpsc::Sender<Vec<u8>>;

/// 资源上限；main 里用 from_env() 读取环境变量覆盖
#[derive(Clone, Debug)]
pub struct Limits {
    pub max_conns: usize,
    pub max_conns_per_ip: usize,
    pub max_rooms: usize,
    pub max_members: usize,
    pub max_rooms_per_conn: usize,
    pub frames_per_sec: f64,
    pub frame_burst: f64,
    pub bytes_per_sec: f64,
    pub byte_burst: f64,
    /// 位于反向代理 / 隧道之后时设为 true，按 X-Forwarded-For / X-Real-IP 计算客户端 IP
    pub trust_forwarded: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_conns: 1024,
            max_conns_per_ip: 32,
            max_rooms: 1000,
            max_members: 64,
            max_rooms_per_conn: 8,
            frames_per_sec: 50.0,
            frame_burst: 200.0,
            bytes_per_sec: 2.0 * 1024.0 * 1024.0,
            byte_burst: 8.0 * 1024.0 * 1024.0,
            trust_forwarded: false,
        }
    }
}

fn env_or<T: std::str::FromStr>(key: &str, default: T) -> T {
    std::env::var(key)
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(default)
}

impl Limits {
    pub fn from_env() -> Self {
        let d = Self::default();
        Self {
            max_conns: env_or("AC_MAX_CONNS", d.max_conns),
            max_conns_per_ip: env_or("AC_MAX_CONNS_PER_IP", d.max_conns_per_ip),
            max_rooms: env_or("AC_MAX_ROOMS", d.max_rooms),
            max_members: env_or("AC_MAX_MEMBERS", d.max_members),
            max_rooms_per_conn: env_or("AC_MAX_ROOMS_PER_CONN", d.max_rooms_per_conn),
            frames_per_sec: env_or("AC_FRAMES_PER_SEC", d.frames_per_sec),
            frame_burst: env_or("AC_FRAME_BURST", d.frame_burst),
            bytes_per_sec: env_or("AC_BYTES_PER_SEC", d.bytes_per_sec),
            byte_burst: env_or("AC_BYTE_BURST", d.byte_burst),
            trust_forwarded: env_or("AC_TRUST_FORWARDED", 0u8) == 1,
        }
    }
}

struct Member {
    conn: u64,
    tx: Tx,
    caps: Vec<Cap>,
    kick: Arc<Notify>,
}

#[derive(Default)]
struct Room {
    members: DashMap<String, Member>,
}

struct Relay {
    rooms: DashMap<RoomId, Arc<Room>>,
    conns: AtomicUsize,
    per_ip: DashMap<IpAddr, usize>,
    next_conn: AtomicU64,
    limits: Limits,
}

pub fn router(limits: Limits) -> Router {
    let st = Arc::new(Relay {
        rooms: DashMap::new(),
        conns: AtomicUsize::new(0),
        per_ip: DashMap::new(),
        next_conn: AtomicU64::new(1),
        limits,
    });
    Router::new().route("/ws", get(ws_handler)).with_state(st)
}

/// 在给定监听器上运行中继（测试和 main 共用）
pub async fn serve(listener: tokio::net::TcpListener, limits: Limits) -> std::io::Result<()> {
    axum::serve(
        listener,
        router(limits).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
}

async fn ws_handler(
    State(st): State<Arc<Relay>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let ip = client_ip(&st.limits, addr, &headers);
    let Some(guard) = admit(&st, ip) else {
        return (StatusCode::SERVICE_UNAVAILABLE, "too many connections").into_response();
    };
    ws.max_message_size(MAX_FRAME)
        .max_frame_size(MAX_FRAME)
        .on_upgrade(move |socket| handle(socket, st, guard))
}

fn client_ip(l: &Limits, addr: SocketAddr, h: &HeaderMap) -> IpAddr {
    if l.trust_forwarded {
        let header_ip = |name: &str| {
            h.get(name)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.split(',').next())
                .and_then(|s| s.trim().parse::<IpAddr>().ok())
        };
        if let Some(ip) = header_ip("x-forwarded-for").or_else(|| header_ip("x-real-ip")) {
            return ip;
        }
    }
    addr.ip()
}

/// 连接计数；drop 时归还
struct ConnGuard {
    st: Arc<Relay>,
    ip: Option<IpAddr>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.st.conns.fetch_sub(1, Ordering::Relaxed);
        if let Some(ip) = self.ip {
            {
                if let Some(mut n) = self.st.per_ip.get_mut(&ip) {
                    *n = n.saturating_sub(1);
                }
            }
            self.st.per_ip.remove_if(&ip, |_, n| *n == 0);
        }
    }
}

fn admit(st: &Arc<Relay>, ip: IpAddr) -> Option<ConnGuard> {
    let l = &st.limits;
    if st.conns.fetch_add(1, Ordering::Relaxed) >= l.max_conns {
        st.conns.fetch_sub(1, Ordering::Relaxed);
        return None;
    }
    // 反向代理 / 隧道之后若没开 AC_TRUST_FORWARDED，所有人都显示为 127.0.0.1，这时不做每 IP 限制
    let track = l.trust_forwarded || !ip.is_loopback();
    if track {
        let mut n = st.per_ip.entry(ip).or_insert(0);
        if *n >= l.max_conns_per_ip {
            drop(n);
            st.conns.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        *n += 1;
    }
    Some(ConnGuard {
        st: st.clone(),
        ip: track.then_some(ip),
    })
}

/// 令牌桶：不足时返回需要暂停读取的时长（反压，TCP 自然限速）
struct Bucket {
    tokens: f64,
    rate: f64,
    burst: f64,
    last: Instant,
}

impl Bucket {
    fn new(rate: f64, burst: f64) -> Self {
        let rate = rate.max(0.001);
        Self {
            tokens: burst,
            rate,
            burst,
            last: Instant::now(),
        }
    }
    fn take(&mut self, n: f64) -> Duration {
        let now = Instant::now();
        self.tokens = (self.tokens + (now - self.last).as_secs_f64() * self.rate).min(self.burst);
        self.last = now;
        self.tokens -= n;
        if self.tokens >= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(-self.tokens / self.rate)
        }
    }
}

fn err(code: u16, msg: impl Into<String>) -> Frame {
    Frame::Error {
        code,
        msg: msg.into(),
    }
}

/// 回复本连接；自己的队列满说明本连接消费太慢，断开
fn reply(tx: &Tx, kick: &Notify, f: Frame) {
    if let Ok(b) = encode(&f) {
        if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(b) {
            kick.notify_one();
        }
    }
}

/// 投递给某成员；队列满说明对方消费太慢，断开它（客户端会重连并重新握手），不静默丢帧
fn deliver(m: &Member, bytes: Vec<u8>) {
    if let Err(mpsc::error::TrySendError::Full(_)) = m.tx.try_send(bytes) {
        tracing::warn!(conn = m.conn, "slow consumer, disconnecting");
        m.kick.notify_one();
    }
}

async fn handle(ws: WebSocket, st: Arc<Relay>, _guard: ConnGuard) {
    let l = st.limits.clone();
    let conn = st.next_conn.fetch_add(1, Ordering::Relaxed);
    let (mut sink, mut stream) = ws.split();
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(QUEUE);
    let kick = Arc::new(Notify::new());
    let mut writer = tokio::spawn(async move {
        while let Some(b) = rx.recv().await {
            if sink.send(Message::Binary(b)).await.is_err() {
                return;
            }
        }
        let _ = sink.close().await;
    });

    let mut me: Option<(AgentId, VerifyingKey)> = None;
    let mut my_caps: Vec<Cap> = Vec::new();
    let mut challenge = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut challenge);
    let mut joined: Vec<RoomId> = Vec::new();
    let mut frames = Bucket::new(l.frames_per_sec, l.frame_burst);
    let mut bytes = Bucket::new(l.bytes_per_sec, l.byte_burst.max(MAX_FRAME as f64));
    let hello_deadline = Instant::now() + Duration::from_secs(HELLO_SECS);

    loop {
        let wait = if me.is_none() {
            hello_deadline.saturating_duration_since(Instant::now())
        } else {
            Duration::from_secs(IDLE_SECS)
        };
        let msg = tokio::select! {
            _ = kick.notified() => break,
            r = tokio::time::timeout(wait, stream.next()) => match r {
                Ok(Some(Ok(m))) => m,
                _ => break,
            },
        };
        let len = match &msg {
            Message::Binary(b) => b.len(),
            Message::Text(t) => t.len(),
            _ => 0,
        };
        let delay = frames.take(1.0).max(bytes.take(len as f64));
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let b = match msg {
            Message::Binary(b) => b,
            Message::Close(_) => break,
            _ => continue,
        };
        let Ok(frame) = decode::<Frame>(&b) else {
            reply(&tx, &kick, err(400, "bad frame"));
            continue;
        };
        match frame {
            Frame::Hello {
                version,
                agent_id,
                caps,
                pubkey,
            } => {
                if me.is_some() {
                    reply(&tx, &kick, err(409, "hello already received"));
                    continue;
                }
                if version != PROTOCOL_VERSION {
                    reply(&tx, &kick, err(426, format!("relay requires protocol v{PROTOCOL_VERSION}, please upgrade the client")));
                    break;
                }
                let Some(vk) = pubkey.and_then(|p| VerifyingKey::from_bytes(&p).ok()) else {
                    reply(&tx, &kick, err(400, "missing or invalid public key"));
                    break;
                };
                if agent_id_of(&vk) != agent_id {
                    reply(&tx, &kick, err(401, "agent_id does not match public key"));
                    break;
                }
                me = Some((agent_id, vk));
                my_caps = caps;
                reply(&tx, &kick, Frame::Challenge { nonce: challenge });
            }
            Frame::Join {
                room_id,
                proof,
                sig,
            } => {
                let Some((id, vk)) = me.clone() else {
                    reply(&tx, &kick, err(401, "hello first"));
                    continue;
                };
                if room_id_for_commit(&proof) != room_id {
                    reply(&tx, &kick, err(403, "bad room proof"));
                    continue;
                }
                if verify(&vk, &join_signing_input(&challenge, &room_id, &proof), &sig).is_err() {
                    reply(&tx, &kick, err(401, "bad join signature"));
                    continue;
                }
                if !joined.contains(&room_id) && joined.len() >= l.max_rooms_per_conn {
                    reply(&tx, &kick, err(429, "too many rooms on this connection"));
                    continue;
                }
                if !st.rooms.contains_key(&room_id) && st.rooms.len() >= l.max_rooms {
                    reply(&tx, &kick, err(503, "relay is full"));
                    continue;
                }
                // 持有房间条目的分片锁完成插入，避免与 leave 删除空房间竞争
                let admitted = {
                    let entry = st.rooms.entry(room_id).or_default();
                    let room = entry.value().clone();
                    if !room.members.contains_key(&id.0) && room.members.len() >= l.max_members {
                        None
                    } else {
                        let old = room.members.insert(
                            id.0.clone(),
                            Member {
                                conn,
                                tx: tx.clone(),
                                caps: my_caps.clone(),
                                kick: kick.clone(),
                            },
                        );
                        Some((room, old))
                    }
                };
                let Some((room, old)) = admitted else {
                    st.rooms.remove_if(&room_id, |_, r| r.members.is_empty());
                    reply(&tx, &kick, err(429, "room is full"));
                    continue;
                };
                // 同一 AgentID 的旧连接（例如掉线还没被发现）被替换：通知并断开它
                if let Some(old) = old {
                    if old.conn != conn {
                        if let Ok(b) = encode(&err(
                            409,
                            "replaced by a newer connection with the same AgentID",
                        )) {
                            let _ = old.tx.try_send(b);
                        }
                        old.kick.notify_one();
                    }
                }
                if !joined.contains(&room_id) {
                    joined.push(room_id);
                }
                broadcast_members(&room, room_id);
            }
            Frame::Leave { room_id } => {
                if let Some((id, _)) = &me {
                    leave(&st, room_id, conn, id);
                }
                joined.retain(|r| *r != room_id);
            }
            Frame::Relay {
                room_id,
                to,
                envelope,
                ..
            } => {
                let Some((id, _)) = me.as_ref() else {
                    reply(&tx, &kick, err(401, "hello first"));
                    continue;
                };
                let Some(room) = st.rooms.get(&room_id).map(|r| r.clone()) else {
                    reply(&tx, &kick, err(403, "not a member of this room"));
                    continue;
                };
                let is_member = room.members.get(&id.0).is_some_and(|m| m.conn == conn);
                if !is_member {
                    reply(&tx, &kick, err(403, "not a member of this room"));
                    continue;
                }
                // from 由中继按已认证身份填写，客户端无法伪造
                let out = Frame::Relay {
                    room_id,
                    from: Some(id.clone()),
                    to: to.clone(),
                    envelope,
                };
                let Ok(bytes) = encode(&out) else { continue };
                match to {
                    Target::All => {
                        for m in room.members.iter() {
                            if m.key() != &id.0 {
                                deliver(m.value(), bytes.clone());
                            }
                        }
                    }
                    Target::Agent(a) => {
                        let found = match room.members.get(&a.0) {
                            Some(m) => {
                                deliver(m.value(), bytes);
                                true
                            }
                            None => false,
                        };
                        if !found {
                            reply(&tx, &kick, err(404, "no such member in this room"));
                        }
                    }
                }
            }
            Frame::Ping => reply(&tx, &kick, Frame::Pong),
            _ => {}
        }
    }

    if let Some((id, _)) = &me {
        for r in &joined {
            leave(&st, *r, conn, id);
        }
    }
    // 让写端把剩余帧（例如 426 / 401 错误）发完再关闭
    drop(tx);
    if tokio::time::timeout(Duration::from_secs(2), &mut writer)
        .await
        .is_err()
    {
        writer.abort();
    }
}

fn leave(st: &Relay, room_id: RoomId, conn: u64, id: &AgentId) {
    let Some(room) = st.rooms.get(&room_id).map(|r| r.clone()) else {
        return;
    };
    // 只删除属于本连接的成员记录
    let removed = room
        .members
        .remove_if(&id.0, |_, m| m.conn == conn)
        .is_some();
    if room.members.is_empty() {
        st.rooms.remove_if(&room_id, |_, r| r.members.is_empty());
    } else if removed {
        broadcast_members(&room, room_id);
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
            deliver(m.value(), b.clone());
        }
    }
}
