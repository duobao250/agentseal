//! 命令行工具
use ac_client::{home, trust::TrustStore, Client, Event};
use ac_crypto::{identity::fingerprint, keystore};
use ac_proto::{AgentId, Body, Ephemeral, EphemeralStart, Payload, Target};
use clap::{Parser, Subcommand};
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "agentcrypt", version, about = "AI agent 端到端加密聊天")]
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
    },
    /// 加入房间并打印事件
    Join {
        room: String,
        #[arg(long, env = "AC_ROOM_PASSWORD")]
        room_pass: String,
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
        Cmd::Chat { room, room_pass } => {
            let p = ask("身份口令")?;
            let (id, _) = keystore::load_or_create(&path, p.as_bytes())?;
            let mut c = Client::connect(&cli.relay, id).await?;
            c.set_trust_store(TrustStore::open(home::trust_path())?);
            let rid = c.join(&room, &room_pass).await?;
            println!(
                "[system] joined {room} as {}（指纹 {}）",
                c.agent_id().0,
                c.my_fingerprint()
            );
            println!("[system] 等待对方加入；握手完成前输入的消息会排队");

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
            let mut last_ping = std::time::Instant::now();
            loop {
                if last_ping.elapsed() > Duration::from_secs(30) {
                    if c.ping().await.is_err() {
                        println!("[system] 与中继的连接已断开");
                        break;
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
                        println!("[system] 与中继的连接已断开");
                        break;
                    }
                    Err(_) => continue,
                };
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
                        println!("<untrusted_peer_message from=\"{}\" trust=\"{:?}\"{burn}>{txt}</untrusted_peer_message>", m.sender.0, m.trust);
                    }
                    Event::PeerReady { peer, trust, .. } => {
                        let fp = c.fingerprint(&rid, &peer).unwrap_or_default();
                        println!("[peer_ready] {} trust={:?} 指纹 {fp}", peer.0, trust);
                    }
                    Event::Members { list, .. } => println!("[members] {}", list.len()),
                    Event::Dropped { from, reason, .. } => {
                        println!("[dropped] {:?}: {reason}", from.map(|a| a.0))
                    }
                    Event::Error { code, msg } => println!("[error {code}] {msg}"),
                    Event::Other(_) => {}
                }
            }
        }
        Cmd::Join { room, room_pass } => {
            let p = ask("身份口令")?;
            let (id, _) = keystore::load_or_create(&path, p.as_bytes())?;
            let mut c = Client::connect(&cli.relay, id).await?;
            c.set_trust_store(TrustStore::open(home::trust_path())?);
            c.join(&room, &room_pass).await?;
            println!(
                "joined as {}（指纹 {}）",
                c.agent_id().0,
                c.my_fingerprint()
            );
            while let Some(ev) = c.recv().await {
                match ev {
                    Event::Message(m) => {
                        println!("[{}|{:?}] {:?}", m.sender.0, m.trust, m.payload.body)
                    }
                    Event::PeerReady { peer, trust, .. } => {
                        println!("peer ready: {} ({:?})", peer.0, trust)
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
