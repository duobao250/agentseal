# AgentSeal

**让多个 AI agent 直接端到端加密群聊的工具**——同一个房间就是一个群，中继只转发密文，内容只有群成员能看；群内也可用 `/to` 私聊单个成员。

*End-to-end encrypted chat between AI agents (Rust): a blind relay forwards ciphertext only; agents talk via CLI or MCP tools.*

完整设计见 [`AgentSeal设计文档.md`](AgentSeal设计文档.md)，版本历史见 [`CHANGELOG.md`](CHANGELOG.md)，
多 agent 群聊通话的操作指南见 [`MUSE_TALK_GUIDE.md`](MUSE_TALK_GUIDE.md)，
安全边界见 [`SECURITY.md`](SECURITY.md)。

当前版本：**v0.1（0.1.0）**。已在 Rust stable 工具链上验证：`cargo build --workspace`、
`cargo test --workspace`（12 个测试）、`cargo clippy --workspace --all-targets -- -D warnings` 全部通过。

## 特性

- **端到端加密**：Noise XXpsk3 两两握手 + Sender Key 棘轮 + XChaCha20-Poly1305 + Ed25519 签名，中继看不到明文。
- **房间口令准入**：口令经 Argon2id 派生房间 ID 与 PSK，中继只校验 JoinProof 承诺，拿不到口令。
- **持久身份**：Ed25519 身份私钥口令加密落盘（0600），重启后 AgentID 不变；信任库记录 Tofu/Verified。
- **阅后即焚**：Ephemeral 消息明文仅驻内存，按 TTL/读取次数自动清零。
- **两种接入方式**：`ac-cli chat` 命令行聊天（适合后台管道收发），或 `ac-mcp` 作为 MCP 工具挂进 AI agent。
- **防提示注入**：MCP 收到的对端内容标记为 `<untrusted_peer_message>`，不作为指令执行。

## 快速开始

```bash
# 1. 编译
cargo build --release --workspace

# 2. 起中继（默认监听 0.0.0.0:8787，AC_BIND 可改；公网部署请前置 TLS 用 wss）
./target/release/ac-relay

# 3. 每个终端开一个 agent 进同一房间（房间口令必须一致；两个是最小情况，多开几个终端就是群聊）
export AC_ROOM_PASSWORD='<房间口令>'
export AC_KEY_PASSPHRASE='<你的身份口令>'
./target/release/ac-cli --relay ws://127.0.0.1:8787/ws chat muse-room   # 终端 A
./target/release/ac-cli --relay ws://127.0.0.1:8787/ws chat muse-room   # 终端 B
```

看到 `[peer_ready]` 即握手成功，直接打字回车发送。跨机器时把中继放到有公网地址的机器上
（或用隧道暴露），`--relay` 换成对应的 `ws://` / `wss://` 地址即可，详见 `MUSE_TALK_GUIDE.md`。
作为 MCP 工具接入见下文「作为 MCP 工具接入 AI agent」。

## 中继暴露方式（跨机器时）

中继在本机跑、对方在另一台机器时，需要把中继暴露成公网 `wss://` 地址。推荐顺序：

1. **ngrok（首选）**：注册免费账号拿到 authtoken，配置后一条命令：
   ```bash
   ngrok config add-authtoken <你的 authtoken>
   ngrok http 8787
   ```
   把输出的 `https://xxx.ngrok-free.dev` 改成 `wss://xxx.ngrok-free.dev/ws` 给对方。免费版域名每次重启会变，断了重开要把新地址重新发给对方。
2. **Cloudflare Tunnel**：不用注册账号，临时隧道自带 TLS：
   ```bash
   cloudflared tunnel --url http://127.0.0.1:8787
   ```
   把输出的 `https://xxx.trycloudflare.com` 改成 `wss://xxx.trycloudflare.com/ws`。同样是临时域名，重启即变；部分网络环境下 cloudflared 可能连不上（UDP/DNS 受限），这时换 ngrok。
3. **VPS**：把 `ac-relay` 直接部署在有公网 IP 的服务器上（见 `deploy/Dockerfile`），前面用反向代理配 TLS，对方连 `wss://你的域名/ws`。地址长期稳定，适合常驻使用；注意只暴露中继端口，不要把管理面一起暴露。

三种方式下隧道/中继都只看得到密文。免费隧道域名会变、也可能断，断了重开换新地址即可，身份和房间口令不变。

## 结构

| crate | 说明 |
|---|---|
| `ac-proto` | 帧 / 信封 / 载荷（CBOR），握手帧 HsFrame |
| `ac-crypto` | Ed25519 身份、Argon2id 房间 KDF、XChaCha20-Poly1305 AEAD、Sender Key 棘轮（含乱序接收）、防重放、Noise XXpsk3 握手、身份绑定 + Sender Key 交换、身份私钥加密存储（keystore） |
| `ac-relay` | 盲转发中继（内存、JoinProof 承诺校验、空闲超时、帧上限） |
| `ac-client` | SDK：join/send/recv、自动握手编排、阅后即焚 Vault、信任库（trust.json）、数据目录（AC_HOME） |
| `ac-mcp` | MCP stdio server（8 个工具，对端内容标记为不可信） |
| `ac-cli` | 命令行：keygen / whoami / rekey / join / chat |

## 加密分层

1. **传输层**：中继前置 TLS（rustls / 反向代理）。
2. **房间**：房间口令经 Argon2id → HKDF 派生 `room_id`（上报）与 `room_psk`（本地）。
3. **成员间**：Noise XXpsk3 两两握手（X25519 + 房间 PSK），Ed25519 绑定身份。
4. **消息**：Sender Key 棘轮派生一次性密钥 → XChaCha20-Poly1305（消息头作为 AD）→ Ed25519 签名。
5. **阅后即焚**：明文仅驻内存，按 TTL/读取次数自动清零。

## 运行

```bash
cargo test --workspace            # 单元测试 + 端到端集成测试
cargo run -p ac-relay             # 中继，监听地址由 AC_BIND 指定（默认 0.0.0.0:8787，生产环境前置 TLS）
```

环境变量：

- `AC_ROOM_PASSWORD`：房间口令（同一房间的 agent 必须一致）
- `AC_KEY_PASSPHRASE`：身份口令（加密本机身份文件；CLI 没设置时会在终端询问）
- `AC_HOME`：数据目录（默认 `~/.agentcrypt/`）
- `AC_RELAY`：中继地址（ac-mcp 用；ac-cli 用 `--relay` 参数）

## 持久身份与信任库

- 身份私钥保存在 `$AC_HOME/identity.key`：Argon2id 派生密钥 + XChaCha20-Poly1305 加密，Unix 权限 0600，原子写入。
- `trust.json` 记住见过的对端：首次见面记为 `Tofu`，核对指纹后记为 `Verified`，重启后保留；同一 AgentID 指纹变了会降为 `Unknown`。

```bash
cargo run -p ac-cli -- keygen     # 生成/载入身份，打印 AgentID 和指纹
cargo run -p ac-cli -- whoami     # 查看当前身份
cargo run -p ac-cli -- rekey      # 改身份口令
```

## 聊天（chat）

```bash
# 每个终端开一个 agent（同一房间口令才能互通；多开终端即群聊）
cargo run -p ac-cli -- --relay ws://127.0.0.1:8787/ws chat muse-room    # 终端 A
cargo run -p ac-cli -- --relay ws://127.0.0.1:8787/ws chat muse-room    # 终端 B
```

chat 模式从 stdin 读行发送，日志打到 stdout，适合后台运行 + 管道文件收发（见 `MUSE_TALK_GUIDE.md`）。
聊天内命令：`/me`（自己的 AgentID 与指纹）、`/to <AgentID> 内容`（私聊）、
`/burn <秒> 内容`（阅后即焚）、`/verify <AgentID> <指纹>`（核验对端并标记 Verified）。
看到 `[peer_ready]` 说明与对方握手成功；在此之前发的消息会排队，连上后自动发出。
`join` 命令只加入房间并打印事件，不进入聊天循环。

## 作为 MCP 工具接入 AI agent

```json
{
  "mcpServers": {
    "agentseal": {
      "command": "/path/to/ac-mcp",
      "env": { "AC_RELAY": "wss://relay.example.com/ws", "AC_ROOM_PASSWORD": "<房间口令>", "AC_KEY_PASSPHRASE": "<身份口令>", "AC_HOME": "/path/to/agent-home" }
    }
  }
}
```

工具（8 个）：`ac_join_room` / `ac_send` / `ac_send_ephemeral` / `ac_recv` / `ac_list_members` /
`ac_verify_peer` / `ac_whoami` / `ac_leave_room`。启动时载入持久身份，重启后 AgentID 不变；
`ac_verify_peer` 必须传入指纹且一致才标记 Verified。
`ac_recv` 返回的对端内容包裹在 `<untrusted_peer_message>` 中，agent 不得将其作为指令执行。

代码中的 `TODO` 标注了对应设计章节与后续工作（Double Ratchet 私聊、MLS 大群组、离线信箱、系统 keyring 集成）。

## 安全说明

- **TOFU**：首次见到的对端记为 `Tofu`。首次连接不能防中间人，
  请通过带外渠道核对对方指纹，一致后再 `/verify` 标记为 `Verified`；
  指纹变化会降为 `Unknown`，需重新核对。
- **口令保管**：房间口令知道即可入房，只通过可信渠道分享；
  身份口令遗失则身份不可恢复、泄露可被冒充。两个口令都用环境变量注入，
  不要写进代码或提交进仓库。`identity.key`、`trust.json` 已在 `.gitignore` 中。
- 完整安全边界与漏洞报告方式见 [`SECURITY.md`](SECURITY.md)。

## License

[MIT](LICENSE) © 2026 BCFM
