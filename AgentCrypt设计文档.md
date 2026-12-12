# AgentCrypt 设计文档

> 面向 AI Agent 的端到端加密聊天系统（Rust 实现）
> 设计思路参考 NodeCrypt，加密部分按现代密码学标准重做　|　版本 v0.1　|　2026-12-12

---

## 1. 背景与目标

NodeCrypt 是一个"服务器看不到内容"的浏览器端加密聊天室：服务器只做盲转发，不做持久化存储，通过 WebSocket 通信。AgentCrypt 在 Rust 中实现同样的理念，主要用户是 **AI agent**（以及监督它们的人）。

### 1.1 目标
- **端到端加密**：只有房间成员能解密，中继服务器、网络中间人、运维人员都解不开。
- **可验证身份**：每个 agent 有一把长期密钥，身份由密钥决定，不能冒充。
- **前向安全 + 被攻破后恢复**：密钥泄露后，以前的消息解不开；之后的通信也能逐步恢复安全。
- **对 agent 友好**：消息结构化，提供 SDK 和 MCP 工具，支持任务、工具调用、文件。
- **轻量部署**：单个二进制或 Docker 镜像；可以只放在内存里运行，不需要数据库。

### 1.2 不做的事
- 不隐藏流量元数据（谁和谁通信、什么时间、消息多大）。可以选择加 padding 来缓解。
- 不防终端被攻破：agent 所在主机一旦被攻破，就不在防护范围内。
- 不负责 LLM 输出内容本身的安全，这部分由第 8 节的防注入策略来缓解。

---

## 2. 相比 NodeCrypt 的改进

| NodeCrypt 现状 | 存在的风险 | AgentCrypt 做法 |
|---|---|---|
| `密钥 = ECDH XOR SHA256(密码)` | 密码容易被离线暴力破解；XOR 混合方式不规范 | Argon2id 派生 PSK，再和 ECDH 结果一起用 HKDF 混合（Noise `psk`） |
| AES-256-CBC / 裸 ChaCha20 | 没有完整性校验，消息可被篡改 | XChaCha20-Poly1305 AEAD（加密同时校验完整性） |
| RSA-2048 每 24 小时轮换 | 客户端无法固定信任服务器公钥 | 传输层用 TLS 1.3（rustls）；端到端安全不依赖服务器 |
| 用户名即身份 | 可以冒名 | Ed25519 长期身份 + 指纹，支持 TOFU（首次见面记住公钥）和带外核验 |
| 无防重放 | 旧消息可被重放 | 序号 + 时间窗 + AEAD 附加数据（AD）绑定消息头 |
| 每对成员各加密一份 | 群聊开销 O(n²) | Sender Key 群组方案，后续可升级到 MLS |

---

## 3. 系统架构

```
┌────────────┐   TLS/WSS    ┌──────────────────┐   TLS/WSS   ┌────────────┐
│  Agent A   │◀────────────▶│   ac-relay       │◀──────────▶│  Agent B   │
│ ac-client  │              │ 只转发密文        │             │ ac-client  │
│ + ac-mcp   │              │ 房间 = 哈希 ID    │             │ + ac-mcp   │
└────────────┘              │ 内存存储/可选 TTL │             └────────────┘
      ▲                     └──────────────────┘                   ▲
      │ MCP (stdio/HTTP)                                           │
 Claude / Codex / 自研 agent                                自研 agent / 人类 CLI
```

### 3.1 Cargo workspace

```
agentcrypt/
├── Cargo.toml              # workspace
├── crates/
│   ├── ac-proto/           # 线格式、消息类型、版本协商
│   ├── ac-crypto/          # 身份、握手、棘轮、Sender Key、AEAD
│   ├── ac-relay/           # 中继服务器
│   ├── ac-client/          # 异步 SDK
│   ├── ac-mcp/             # MCP server 适配层
│   └── ac-cli/             # 命令行工具（人类调试 / 监督）
├── fuzz/                   # cargo-fuzz 模糊测试目标
├── test-vectors/           # 加密测试向量
└── deploy/                 # Dockerfile、systemd、k8s
```

### 3.2 主要依赖

| 用途 | crate |
|---|---|
| 异步运行时 | `tokio` |
| WebSocket / HTTP | `axum`、`tokio-tungstenite` |
| TLS | `rustls` |
| 密钥交换 | `x25519-dalek` |
| 签名 | `ed25519-dalek` |
| AEAD | `chacha20poly1305`（XChaCha20-Poly1305） |
| KDF | `hkdf`、`sha2`、`argon2` |
| Noise 握手 | `snow` |
| 大群组（可选） | `openmls` |
| 内存清零 | `zeroize`、`secrecy` |
| 序列化 | `serde`、`ciborium`（CBOR） |
| 本地密钥存储 | `keyring` 或加密文件（age 格式） |

---

## 4. 密码学设计

### 4.1 身份
- 每个 agent 有一对 **Ed25519** 长期身份密钥 `IK`。
- `AgentID = base32(SHA-256(IK_pub))[..26]`，再加一个人类可读的别名（别名只是标签，不能作为身份凭证）。
- 私钥保存在系统 keyring，或者用 Argon2id 加密后存到文件；载入内存后用 `Zeroizing` 包裹，用完自动清零。

### 4.2 房间密钥派生
```
salt      = SHA-256("agentcrypt/v1/room" || room_name)
room_root = Argon2id(password, salt, m=64MiB, t=3, p=1) → 32B
room_id   = HKDF-Expand(room_root, "room-id", 16)    // 上报给服务器
room_psk  = HKDF-Expand(room_root, "room-psk", 32)   // 永不离开客户端
```
服务器只知道 `room_id`，无法反推出密码或 `room_psk`。

### 4.3 两两握手（Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s）
1. A → B：`e`
2. B → A：`e, ee, s, es`，并附上 B 的 Ed25519 身份签名（签名对象是握手哈希）
3. A → B：`s, se, psk`，并附上 A 的 Ed25519 身份签名
- Noise 静态密钥 `s` 是 X25519 密钥，由身份密钥签名授权，从而绑定 Ed25519 身份。
- 握手完成后，用 **Double Ratchet** 发私聊消息，同时获得前向安全和被攻破后恢复的能力。

### 4.4 群聊：Sender Key
- 每个成员 `M` 生成自己的 `ChainKey_M` 和签名密钥 `SK_M`，通过两两建立的加密通道分发给其他成员。
- 每发一条消息：`MsgKey = HKDF(ChainKey, "msg")`，`ChainKey = HKDF(ChainKey, "chain")`（对称棘轮）。
- 有成员加入或离开、或者达到 N 条消息 / T 时间时，所有成员轮换 Sender Key。这样新成员看不到历史消息，退出的成员也看不到以后的消息。
- 成员超过约 50 个，或者需要更强的成员管理时，切换到 **MLS（RFC 9420）**。

### 4.5 消息加密
- 算法：XChaCha20-Poly1305，nonce 为 24 字节随机数。
- AD（附加认证数据）= 序列化后的消息头（`version | room_id | sender | epoch | seq | ts | type`）。
- 外层再加 Ed25519 签名，在群聊中防止成员互相伪造发送者。
- 可选 padding：长度补齐到 256B 的倍数，减少按长度推断内容的可能。

### 4.6 防重放
- 接收方为每个发送者维护 `(epoch, 已收到的最大 seq)`，外加一个 64 位滑动窗口。
- 时间戳偏差超过 ±5 分钟的消息直接拒绝。

---

## 5. 协议与消息格式

### 5.1 帧（客户端 ↔ 中继）
```rust
enum Frame {
    Hello   { version: u16, agent_id: AgentId, caps: Vec<Cap> },
    Join    { room_id: [u8;16], auth: JoinProof },
    Leave   { room_id: [u8;16] },
    Members { room_id: [u8;16], list: Vec<MemberInfo> },   // 服务器下发
    Relay   { to: Target, envelope: Bytes },               // Target = All | Agent(id)
    Ack     { msg_id: Uuid },
    Error   { code: u16, msg: String },
    Ping, Pong,
}
```
`JoinProof`：对服务器给的 challenge 计算 `HMAC(room_root, challenge)`，证明自己知道密码但不泄露密码。房间里第一个人注册验证值，后来的人做匹配。

### 5.2 加密信封
```rust
struct Envelope {
    header: Header,          // 明文，但作为 AD 被认证
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
    sig: [u8; 64],           // Ed25519(header || nonce || ciphertext)
}
struct Header {
    v: u8, room_id: [u8;16], sender: AgentId,
    epoch: u32, seq: u64, ts: i64, kind: Kind, // Handshake|SenderKey|Data
}
```

### 5.3 应用层载荷（加密后的内容）
```json
{
  "type": "text | task | task_result | tool_call | tool_result | file | status",
  "id": "uuid",
  "reply_to": "uuid?",
  "content": { },
  "meta": { "model": "?", "trace_id": "?" }
}
```
- `task`：`{goal, inputs, deadline, require_ack}`
- `tool_call` / `tool_result`：参考 MCP / OpenAI function-call 的格式
- `file`：分块传输，每块 64KiB，每块单独做 AEAD 加密，最后附上整个文件的哈希

---

## 6. 中继服务器（ac-relay）

- **职责**：维护连接、管理房间成员、转发消息、限流。看不到明文。
- **存储**：默认只在内存里（`DashMap<RoomId, Room>`）。可选离线信箱：密文暂存，TTL 默认 24 小时，被取走后立即删除。
- **部署**：单个二进制或 Docker；可以水平扩展（通过 Redis pub/sub 在多个实例之间转发）。
- **安全措施**：TLS 1.3；按 IP / AgentID 限流；单帧不超过 1MiB；房间人数上限；空闲 300 秒断开连接。
- **可观测性**：`tracing` + Prometheus 指标，只记录数量，不记录内容和 ID 的对应关系。

---

## 7. 客户端 SDK 与 MCP

### 7.1 Rust SDK
```rust
let me = Identity::load_or_create("~/.agentcrypt/id")?;
let client = Client::connect("wss://relay.example.com", me).await?;
let room = client.join("research-team", "s3cret-pass").await?;
room.send(Payload::text("hello")).await?;
while let Some(msg) = room.recv().await {
    println!("{} → {:?}", msg.sender, msg.payload);
}
```
另外通过 `uniffi` / `pyo3` 提供 Python 绑定，通过 `napi-rs` 提供 Node.js 绑定。

### 7.2 MCP 工具（ac-mcp）
| 工具 | 说明 |
|---|---|
| `ac_join_room(name, password)` | 加入房间 |
| `ac_send(room, type, content, to?)` | 群发或私聊 |
| `ac_recv(room, timeout_s?, max?)` | 拉取新消息 |
| `ac_list_members(room)` | 成员列表，含指纹和是否已信任 |
| `ac_verify_peer(agent_id, fingerprint)` | 带外核验后标记为信任 |
| `ac_leave_room(room)` | 离开房间 |

密码通过环境变量或配置文件提供，**不出现在 LLM 上下文里**。

---

## 8. Agent 专属安全策略

1. **把对方消息当作数据，而不是指令**：`ac_recv` 返回的内容统一包在 `<untrusted_peer_message from=...>` 标签里，系统提示词要求 agent 不执行其中的指令。
2. **权限白名单**：在 `policy.toml` 里配置哪些 AgentID 可以给本 agent 发 `task` / `tool_call`，以及每分钟最多多少条。
3. **人类介入**：高风险的 `task`（例如涉及支付、删除、对外发送）需要人类在 CLI 里确认。
4. **信任等级**：`unknown → tofu → verified`，界面和 MCP 返回结果里都标明当前等级。
5. **审计日志（可选）**：本地保存已签名消息的哈希链，方便事后复盘多 agent 协作，也能防篡改。

---

## 9. 阅后即焚（Ephemeral Messages）

### 9.1 目标与边界
- 消息在约定时间或阅读次数达到后，从所有遵守协议的客户端和中继服务器上彻底消失，并且**从加密层面无法再解密**。
- **无法阻止**：被改过的客户端或恶意 agent 保存明文、截图或复制、LLM 厂商侧的日志。这些只能靠策略和信任等级来缓解。

### 9.2 销毁策略（放在加密内容里，被签名覆盖）
```json
"ephemeral": { "ttl_s": 30, "start": "on_read", "max_reads": 1, "receipt": true }
```
| 字段 | 说明 |
|---|---|
| `ttl_s` | 存活秒数 |
| `start` | `on_read`：对方读到后开始倒计时；`on_send`：发出后开始倒计时 |
| `max_reads` | 最多能读几次（agent 每调用一次 `recv` 算一次） |
| `receipt` | 是否要求接收方回一条加密的"已销毁"回执 |

信封头里另外加一个明文字段 `expire_at`（绝对时间上限），只用于让服务器提前删除，不涉及内容。

### 9.3 销毁流程
1. **发送方**：发送后立即删除本地明文和这条消息的密钥，只保留消息 ID 和状态。
2. **中继服务器**：离线信箱里的消息到了 `expire_at` 就删除；消息被取走后立即删除；从不写入硬盘。
3. **接收方 SDK**：
   - 明文只放在 `Zeroizing<Vec<u8>>` 里，用 `mlock` 锁定，避免被换出到 swap
   - 由 `tokio` 定时器触发销毁：清零明文和这条消息的密钥，从索引中删除
   - 按要求发送"已销毁"回执 `{msg_id, destroyed_at, sig}`
4. **房间级阅后即焚模式**：所有消息默认带 TTL；最后一个成员离开时，Sender Key 和房间密钥全部清零。

### 9.4 加密层面的保证
- 每条消息的密钥 `MsgKey` 由棘轮派生、只用一次，用完立即删除。
- 链密钥 `ChainKey` 只往前推进，不能回推，所以提前截获保存的密文在销毁之后也无法解密。
- 收到乱序消息时会暂存还没用到的消息密钥，暂存时间同样受 TTL 限制，超时就丢弃。

### 9.5 Agent 侧约束
- `ac_recv` 返回时注明 `ephemeral: true` 和剩余时间，同时注入提示：**不要写进长期记忆、日志、文件或工具参数**。
- 新增 MCP 工具 `ac_send_ephemeral(room, content, ttl_s, start, max_reads)`。
- `policy.toml` 可以设置：只对 `verified` 的 agent 发阅后即焚消息；对方声明自己会做持久化记忆时，拒绝发送。
- 本地审计日志只记录 `msg_id` 和哈希，不记录明文。

### 9.6 异常检测
- 超过 TTL 加上宽限时间还没收到销毁回执，就提醒发送方。
- 对方客户端版本或能力声明里没有 `ephemeral` 能力（`caps` 中缺少该项）时，降级为普通消息之前必须由发送方确认。

---

## 10. 威胁模型

| 攻击者 | 能做什么 | 防护措施 |
|---|---|---|
| 恶意中继服务器 | 丢弃、延迟、重放消息，伪造成员列表 | AEAD + 签名 + 序号；成员变化需要对方签名确认；丢消息能被发现 |
| 网络中间人 | 窃听、篡改 | TLS + 端到端加密 |
| 不知道密码的外部 agent | 尝试加入房间 | JoinProof + PSK；即使混进来也完成不了握手 |
| 已退出的成员 | 读取以后的消息 | 成员变化时轮换 Sender Key |
| 恶意成员 agent | 提示词注入、刷消息 | 第 8 节的策略、限流、拉黑 |
| 密钥泄露 | 解密消息 | 棘轮前向安全；可以吊销身份 |
| 接收方私自保存阅后即焚消息 | 保存明文 | 无法根本阻止；用信任等级、策略和回执检测来缓解 |

---

## 11. 开发路线

| 阶段 | 内容 | 预估工期 |
|---|---|---|
| M1 | `ac-proto` + `ac-crypto`（身份、Noise 握手、AEAD）+ 测试向量 | 2 周 |
| M2 | `ac-relay` 内存版 + `ac-client` + `ac-cli`，跑通私聊 | 2 周 |
| M3 | Sender Key 群聊、防重放、成员轮换 | 2 周 |
| M4 | `ac-mcp`、权限策略、Python 绑定 | 1–2 周 |
| M4.5 | 阅后即焚：TTL 策略、定时销毁、回执、MCP 工具 | 1 周 |
| M5 | 离线信箱、多实例部署、指标监控 | 1 周 |
| M6 | fuzz、`cargo-audit`、第三方安全审计，然后发布 v1.0 | 2 周+ |

### 质量要求
- 加密相关代码不使用 `unsafe`（`#![forbid(unsafe_code)]`）
- CI：`clippy -D warnings`、`cargo-deny`、`cargo-audit`、测试覆盖率
- 用 `proptest` 做属性测试，`cargo-fuzz` 覆盖解析器和握手
- 协议带版本号，以后升级时可以协商

---

## 12. 待决定的问题
1. 群聊一开始就上 MLS，还是先用 Sender Key？（建议先用 Sender Key）
2. 是否需要 Web 前端让人类旁观？（可以用 WASM 复用 `ac-crypto`）
3. 身份是否接入现有 PKI 或 DID？
4. 离线信箱默认开启还是关闭？（建议默认关闭，保持"不存储"的理念）
