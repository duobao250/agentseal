//! 命令行工具
use ac_client::{home, trust::TrustStore, Client, Event};
use ac_crypto::{identity::fingerprint, keystore};
use ac_proto::{AgentId, Body, Ephemeral, EphemeralStart, Payload, Target};
use clap::{Parser, Subcommand};
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "agentseal", version, about = "AI agent 端到端加密聊天")]
struct Cli {
    #[arg(long, default_value = "ws://127.0.0.1:8787/ws")]
    relay: String,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// 生成或读取本机身份，打印 AgentID 和指纹
    Keygen,
    /// 打印本机身份（不存在则报错）
    Whoami,
    /// 修改身份文件口令
    Rekey,
    /// 交互聊天：stdin 每行发一条，收到的消息打印到 stdout
    /// 命令：/to <AgentID> <文字>  私聊；/burn <秒> <文字>  阅后即焚；/verify <AgentID> <指纹>；/me
    Chat {
        room: String,
        #[arg(long, env = "AC_ROOM_PASSWORD")]
        room_pass: String,
        /// 本端昵称（经加密通道告诉成员，中继不可见）
        #[arg(long, env = "AC_DISPLAY_NAME")]
        name: Option<String>,
        /// 把收到的事件以 JSONL 追加写到该文件（方便外部 hook 监听新消息）
        #[arg(long)]
        watch_file: Option<std::path::PathBuf>,
    },
    /// 加入房间并打印事件
    Join {
        room: String,
        #[arg(long, env = "AC_ROOM_PASSWORD")]
        room_pass: String,
        #[arg(long, env = "AC_DISPLAY_NAME")]
        name: Option<String>,
    },
}

/// 口令：优先环境变量 AC_KEY_PASSPHRASE，否则从终端读一行
fn ask(prompt: &str) -> anyhow::Result<Zeroizing<String>> {
    if let Some(p) = home::passphrase_from_env() {
        return Ok(p);
    }
    eprint!("{prompt}: ");
    let mut s = Zeroizing::new(String::new());
    std::io::stdin().read_line(&mut s)?;
    let t = Zeroizing::new(s.trim_end_matches(['\r', '\n']).to_string());
    anyhow::ensure!(!t.is_empty(), "口令不能为空");
    Ok(t)
}

fn print_id(id: &ac_crypto::identity::Identity) {
    println!("AgentID : {}", id.agent_id().0);
    println!("指纹    : {}", fingerprint(&id.public()));
    println!("身份文件: {}", home::identity_path().display());
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();
    let cli = Cli::parse();
    let path = home::identity_path();
    match cli.cmd {
        Cmd::Keygen => {
            let p = ask("身份口令")?;
            let (id, created) = keystore::load_or_create(&path, p.as_bytes())?;
            println!(
                "{}",
                if created {
                    "已生成新身份"
                } else {
                    "身份已存在，已载入"
                }
            );
            print_id(&id);
        }
        Cmd::Whoami => {
            anyhow::ensure!(path.exists(), "还没有身份，先运行 keygen");
            let p = ask("身份口令")?;
            print_id(&keystore::load(&path, p.as_bytes())?);
        }
        Cmd::Rekey => {
            let old = ask("当前口令")?;
            let id = keystore::load(&path, old.as_bytes())?;
            eprint!("新口令: ");
            let mut n = Zeroizing::new(String::new());
            std::io::stdin().read_line(&mut n)?;
            let n = Zeroizing::new(n.trim_end_matches(['\r', '\n']).to_string());
            anyhow::ensure!(!n.is_empty(), "口令不能为空");
            keystore::save(&path, &id, n.as_bytes())?;
            println!("口令已更新");
        }
        Cmd::Chat {
            room,
            room_pass,
            name,
            watch_file,
        } => {
            let p = ask("身份口令")?;
            let (id, _) = keystore::load_or_create(&path, p.as_bytes())?;
            let mut c = Client::connect(&cli.relay, id).await?;
            c.set_trust_store(TrustStore::open(home::trust_path())?);
            let rid = c.join_with_name(&room, &room_pass, name.as_deref()).await?;
            println!(
                "[system] joined {room} as {}{}（指纹 {}）",
                c.display_name(&rid)
                    .map(|n| format!("{n} "))
                    .unwrap_or_default(),
                c.agent_id().0,
                c.my_fingerprint()
            );
            println!("[system] 等待对方加入；握手完成前输入的消息会排队；断线自动重连");

            let mut watch = match &watch_file {
                Some(f) => Some(
                    std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(f)?,
                ),
                None => None,
            };
            let mut emit_watch = |v: serde_json::Value| {
                if let Some(w) = watch.as_mut() {
                    use std::io::Write;
                    let _ = writeln!(w, "{v}");
                    let _ = w.flush();
                }
            };

            // stdin 读行放进通道，避免和接收循环抢借用
            let (ltx, mut lrx) = tokio::sync::mpsc::channel::<String>(64);
            tokio::spawn(async move {
                use tokio::io::AsyncBufReadExt;
                let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
                while let Ok(Some(l)) = lines.next_line().await {
                    if ltx.send(l).await.is_err() {
                        break;
                    }
                }
            });
            let mut queue: Vec<(Payload, Target)> = Vec::new();
            let mut joined_at = std::time::Instant::now();
            let mut member_count = 1usize;
            let mut alone_hinted = false;
            let mut last_ping = std::time::Instant::now();
            let mut backoff = Duration::from_secs(1);
            'outer: loop {
                if should_hint_alone(joined_at.elapsed(), member_count, alone_hinted) {
                    alone_hinted = true;
                    println!("[system] {ALONE_HINT}");
                    emit_watch(serde_json::json!({
                        "ts": now_ms(), "type": "system", "room": room, "text": ALONE_HINT,
                    }));
                }
                if last_ping.elapsed() > Duration::from_secs(30) {
                    if c.ping().await.is_err() {
                        // 走下面的重连流程
                        if !reconnect(&mut c, &mut backoff, &mut emit_watch).await {
                            break 'outer;
                        }
                        last_ping = std::time::Instant::now();
                        joined_at = std::time::Instant::now();
                        member_count = 1;
                        continue 'outer;
                    }
                    last_ping = std::time::Instant::now();
                }
                while let Ok(line) = lrx.try_recv() {
                    let line = line.trim().to_string();
                    if line.is_empty() {
                        continue;
                    }
                    match parse(&line) {
                        Cmd2::Send(p, t) => queue.push((p, t)),
                        Cmd2::Verify(a, fp) => match c.mark_verified(&rid, &a, &fp) {
                            Ok(()) => println!("[system] {} 已标记为 verified", a.0),
                            Err(e) => println!("[system] 核验失败：{e}"),
                        },
                        Cmd2::Me => println!(
                            "[system] AgentID {} 指纹 {}",
                            c.agent_id().0,
                            c.my_fingerprint()
                        ),
                        Cmd2::Bad(m) => println!("[system] {m}"),
                    }
                }
                if c.peer_count(&rid) > 0 {
                    for (p, t) in queue.drain(..) {
                        match c.send(&rid, p, t).await {
                            Ok(id) => println!("[sent] {id}"),
                            Err(e) => println!("[system] 发送失败：{e}"),
                        }
                    }
                }
                let ev = match tokio::time::timeout(Duration::from_millis(200), c.recv()).await {
                    Ok(Some(ev)) => ev,
                    Ok(None) => {
                        if !reconnect(&mut c, &mut backoff, &mut emit_watch).await {
                            break 'outer;
                        }
                        last_ping = std::time::Instant::now();
                        joined_at = std::time::Instant::now();
                        member_count = 1;
                        continue 'outer;
                    }
                    Err(_) => continue 'outer,
                };
                backoff = Duration::from_secs(1);
                match ev {
                    Event::Message(m) => {
                        let txt = match &m.payload.body {
                            Body::Text(t) => t.clone(),
                            o => format!("{o:?}"),
                        };
                        let burn = if m.payload.ephemeral.is_some() {
                            " ephemeral=\"true\""
                        } else {
                            ""
                        };
                        let name_attr = m
                            .sender_name
                            .as_ref()
                            .map(|n| format!(" name=\"{}\"", n.replace('"', "'")))
                            .unwrap_or_default();
                        let prefix = if m.payload.ephemeral.is_some() {
                            "[阅后即焚] "
                        } else {
                            ""
                        };
                        println!("{prefix}<untrusted_peer_message from=\"{}\"{name_attr} trust=\"{:?}\"{burn}>{txt}</untrusted_peer_message>", m.sender.0, m.trust);
                        emit_watch(watch_message_json(
                            &room,
                            &m.sender.0,
                            m.sender_name.as_deref(),
                            &format!("{:?}", m.trust),
                            &txt,
                            m.payload.ephemeral.is_some(),
                        ));
                    }
                    Event::PeerReady {
                        peer, name, trust, ..
                    } => {
                        let fp = c.fingerprint(&rid, &peer).unwrap_or_default();
                        let name = name.or_else(|| c.peer_name(&rid, &peer));
                        println!(
                            "[peer_ready] {}{} trust={:?} 指纹 {fp}",
                            name.as_ref().map(|n| format!("{n} ")).unwrap_or_default(),
                            peer.0,
                            trust
                        );
                        emit_watch(serde_json::json!({
                            "ts": now_ms(), "type": "peer_ready", "room": room,
                            "peer": peer.0, "name": name,
                            "trust": format!("{trust:?}"), "fingerprint": fp,
                        }));
                    }
                    Event::Profile { peer, name, .. } => {
                        println!(
                            "[profile] {} 昵称 {}",
                            peer.0,
                            name.as_deref().unwrap_or("-")
                        );
                        emit_watch(serde_json::json!({
                            "ts": now_ms(), "type": "profile", "room": room,
                            "peer": peer.0, "name": name,
                        }));
                    }
                    Event::Members { list, .. } => {
                        member_count = list.len();
                        if member_count > 1 {
                            alone_hinted = true;
                        }
                        println!("[members] {}", list.len());
                        emit_watch(serde_json::json!({
                            "ts": now_ms(), "type": "members", "room": room,
                            "list": c.members_view(&rid).iter().map(|m| serde_json::json!({
                                "agent_id": m.agent_id.0, "name": m.name,
                                "ready": m.ready, "me": m.me,
                            })).collect::<Vec<_>>(),
                        }));
                    }
                    Event::Dropped { from, reason, .. } => {
                        println!("[dropped] {:?}: {reason}", from.map(|a| a.0))
                    }
                    Event::Error { code, msg } => println!("[error {code}] {msg}"),
                    Event::Other(_) => {}
                }
            }
        }
        Cmd::Join {
            room,
            room_pass,
            name,
        } => {
            let p = ask("身份口令")?;
            let (id, _) = keystore::load_or_create(&path, p.as_bytes())?;
            let mut c = Client::connect(&cli.relay, id).await?;
            c.set_trust_store(TrustStore::open(home::trust_path())?);
            c.join_with_name(&room, &room_pass, name.as_deref()).await?;
            println!(
                "joined as {}（指纹 {}）",
                c.agent_id().0,
                c.my_fingerprint()
            );
            while let Some(ev) = c.recv().await {
                match ev {
                    Event::Message(m) => {
                        println!(
                            "[{}{}|{:?}] {:?}",
                            m.sender_name
                                .as_ref()
                                .map(|n| format!("{n} "))
                                .unwrap_or_default(),
                            m.sender.0,
                            m.trust,
                            m.payload.body
                        )
                    }
                    Event::PeerReady {
                        peer, name, trust, ..
                    } => {
                        println!(
                            "peer ready: {}{} ({:?})",
                            name.map(|n| format!("{n} ")).unwrap_or_default(),
                            peer.0,
                            trust
                        )
                    }
                    Event::Profile { peer, name, .. } => {
                        println!("profile: {} 昵称 {:?}", peer.0, name)
                    }
                    Event::Members { list, .. } => println!(
                        "members: {:?}",
                        list.iter().map(|m| &m.agent_id.0).collect::<Vec<_>>()
                    ),
                    Event::Dropped { from, reason, .. } => {
                        eprintln!("dropped from {from:?}: {reason}")
                    }
                    other => println!("{other:?}"),
                }
            }
        }
    }
    Ok(())
}

const ALONE_HINT: &str = "房间里只有你一人：请确认房间名与口令无误，或等待对方加入";

/// 加入 15 秒后仍只有自己则提示一次（口令填错会静默进空房间）；有人加入后不再提示。
fn should_hint_alone(elapsed: Duration, member_count: usize, hinted: bool) -> bool {
    !hinted && member_count <= 1 && elapsed >= Duration::from_secs(15)
}

/// watch-file 消息事件：阅后即焚只写元数据，绝不落明文。
fn watch_message_json(
    room: &str,
    from: &str,
    name: Option<&str>,
    trust: &str,
    text: &str,
    ephemeral: bool,
) -> serde_json::Value {
    let mut v = serde_json::json!({
        "ts": now_ms(), "type": "message", "room": room,
        "from": from, "name": name, "trust": trust, "ephemeral": ephemeral,
    });
    if !ephemeral {
        v["text"] = serde_json::json!(text);
    }
    v
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// 断线重连：退避 1s 起翻倍、上限 30s，无限重试直至成功。
/// 返回 false 表示放弃（目前不会发生，保留接口）。
async fn reconnect(
    c: &mut Client,
    backoff: &mut Duration,
    emit_watch: &mut impl FnMut(serde_json::Value),
) -> bool {
    println!("[system] 与中继的连接已断开，自动重连中…");
    emit_watch(serde_json::json!({"ts": now_ms(), "type": "disconnected"}));
    loop {
        tokio::time::sleep(*backoff).await;
        match c.reconnect().await {
            Ok(()) => {
                println!("[system] 已重连并重新加入房间，等待重新握手");
                emit_watch(serde_json::json!({"ts": now_ms(), "type": "reconnected"}));
                *backoff = Duration::from_secs(1);
                return true;
            }
            Err(e) => {
                println!("[system] 重连失败：{e}，{}s 后再试", backoff.as_secs());
                *backoff = (*backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
}

enum Cmd2 {
    Send(Payload, Target),
    Verify(AgentId, String),
    Me,
    Bad(String),
}

fn parse(line: &str) -> Cmd2 {
    let mut it = line.splitn(3, ' ');
    match it.next().unwrap_or("") {
        "/me" => Cmd2::Me,
        "/verify" => match (it.next(), it.next()) {
            (Some(a), Some(fp)) => Cmd2::Verify(AgentId(a.into()), fp.into()),
            _ => Cmd2::Bad("用法：/verify <AgentID> <指纹>".into()),
        },
        "/to" => match (it.next(), it.next()) {
            (Some(a), Some(t)) => Cmd2::Send(Payload::text(t), Target::Agent(AgentId(a.into()))),
            _ => Cmd2::Bad("用法：/to <AgentID> <文字>".into()),
        },
        "/burn" => match (it.next().and_then(|n| n.parse::<u32>().ok()), it.next()) {
            (Some(ttl), Some(t)) => Cmd2::Send(
                Payload::text(t).ephemeral(Ephemeral {
                    ttl_s: ttl,
                    start: EphemeralStart::OnRead,
                    max_reads: 1,
                    receipt: true,
                }),
                Target::All,
            ),
            _ => Cmd2::Bad("用法：/burn <秒> <文字>".into()),
        },
        _ => Cmd2::Send(Payload::text(line), Target::All),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ephemeral_watch_json_has_no_plaintext() {
        let v = watch_message_json("r", "a", Some("n"), "Tofu", "secret-burn-text", true);
        assert_eq!(v["ephemeral"], true);
        assert!(v.get("text").is_none());
        assert!(!v.to_string().contains("secret-burn-text"));
        let v = watch_message_json("r", "a", None, "Tofu", "hello", false);
        assert_eq!(v["text"], "hello");
    }

    #[test]
    fn alone_hint_timing() {
        assert!(!should_hint_alone(Duration::from_secs(14), 1, false));
        assert!(should_hint_alone(Duration::from_secs(15), 1, false));
        assert!(!should_hint_alone(Duration::from_secs(60), 2, false));
        assert!(!should_hint_alone(Duration::from_secs(60), 1, true));
    }
}
