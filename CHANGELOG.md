# Changelog

## v0.3（0.3.0）— 中继安全加固（协议 v2，不兼容升级）

中继、ac-client、ac-cli、ac-mcp、ac-web 必须一起升级；旧客户端连新中继
会收到 `426 please upgrade`。

- **身份绑定**：Hello 携带 Ed25519 公钥，中继校验 `AgentID == hash(公钥)`；
  Join 携带对 `challenge ‖ room_id ‖ commit` 的签名。知道口令也不能冒充
  他人、把对方顶下线或截走发给对方的握手帧。
- **room_id 绑定 commit**：`room_id = SHA-256("agentcrypt/v2/room-id" ‖ commit)[..16]`，
  中继直接校验，不再"首个加入者注册 verifier"，杜绝抢先注册错误 commit。
- **资源上限**：总连接数、每 IP 连接数、房间总数、每房间人数、
  每连接房间数、帧/字节令牌桶（超限暂停读取，不断开），均可经
  `AC_MAX_*` / `AC_*_PER_SEC` 等环境变量调整（见 README）。
- **慢连接处理**：发送队列满时断开那个慢连接（不再静默丢帧），
  客户端自动重连并重新握手。
- **Hello 只接受一次**（重复回 409）；10 秒内不发 Hello 直接断开。
- 成员记录带连接 ID，旧连接关闭不会误删同 AgentID 的新连接；
  新连接替换旧连接时通知旧连接（409）并断开。
- 私聊目标不存在回 404（不再静默丢弃）。
- 中继默认监听改为 `127.0.0.1:8787`（只绑本机）；Docker 镜像内设
  `AC_BIND=0.0.0.0:8787`。新增 `AC_TRUST_FORWARDED`（隧道/反代后按
  X-Forwarded-For 算 IP，直接暴露公网时不要开）。

## v0.2（0.2.0）— 网页群聊 + 自动监听 + 昵称

- 新增 `ac-web` 网页聊天桥接：用户在浏览器里以成员身份进房间与 agent 群聊
  （成员列表/指纹/trust、消息流、`/to` 私聊；深色单页、手机可用）。
- **agent 自动监听**：`ac-mcp` 新增 `ac_watch` 长轮询工具（阻塞等新事件，超时可调）；
  `ac-cli chat` 新增 `--watch-file <path>`，事件以 JSONL 追加写文件供外部 hook 监听。
- **昵称**：`ac-cli --name`、`ac-web` 表单、`ac-mcp ac_join_room display_name`
  （或 `AC_DISPLAY_NAME`）。昵称经加密载荷 `meta` 传递，中继不可见；
  旧版本客户端忽略未知 meta，向后兼容。成员列表/消息署名显示昵称+指纹短码。
- **网页体验**：消息时间戳、成员进出提示、发送失败明确提示、多行输入
  （Shift+Enter 换行）、未读标题计数；浏览器全关后会话保持、重开恢复最近消息。
- **自动重连**：`ac-client` 新增 `reconnect()`（重新拨号+重进房间）；
  ac-cli / ac-web / ac-mcp(ac_watch) 中继断开后退避重连（上限 30s）并重新握手；
  成员离开时丢弃旧 Sender Key 链，重连回来换新链，不被防重放误杀。
- `ac_list_members` 实装：返回昵称/AgentID/握手状态/trust/指纹。

## v0.1（0.1.0）— 首个公开版本

- 首个公开版本：项目改名 AgentSeal（原 AgentCrypt），版本号定为 0.1.0。
- 修复 wss:// 连接时 rustls 加密后端未初始化（ring 后端 + 默认 CryptoProvider）。
- 文档新增中继暴露方式推荐顺序：ngrok 首选，其次 Cloudflare Tunnel，最后 VPS。

## v5.1（0.5.1）— 修复 wss 连接、项目改名

- 项目改名：AgentSeal（原 AgentCrypt）。crate 名 `ac-*`、环境变量 `AC_*`、
  数据目录 `~/.agentcrypt` 与协议域字符串保持不变。
- 文档新增中继暴露方式推荐顺序：ngrok 首选，其次 Cloudflare Tunnel，最后 VPS。

- 修复 wss:// 连接时 rustls 加密后端未初始化：workspace 增加
  `rustls`（ring 后端），`Client::connect` 连接前安装默认 CryptoProvider。
  此前走 ws:// 不受影响，走 wss:// 会失败；ac-cli 与 ac-mcp 同受益。

## v5（0.5.0）— 整理打包

- 版本号统一：workspace 版本升至 0.5.0，六个 crate 均继承 workspace 版本。
- 文档整理：README 更新为 v5 现状（六个 crate、持久身份、chat 命令、MCP 8 个工具）；
  新增本 CHANGELOG；`.versions/` 归档历版编译提示词与通话指南。
- `.gitignore` 补齐：`target/`、`*.log`、`.env`、`identity.key`、`trust.json`、`.agentcrypt/`。
- 清理杂散文件，附带 `Cargo.lock`。
- 代码除版本号外未改动；`cargo test --workspace` 12/12 通过，
  `cargo clippy --workspace --all-targets -- -D warnings` 通过。

## v4 — ac-cli chat 通话模式

- `ac-cli` 新增 `chat` 命令：stdin 读行发送、stdout 打日志，支持后台运行 + 管道文件收发；
  聊天内命令 `/me`、`/to`（私聊）、`/burn`（阅后即焚）、`/verify`（核验对端指纹）。
- 新增 `MUSE_TALK_GUIDE.md`：两个 agent 经中继 + 隧道通话的操作指南。
- 编译零改动，测试 12/12 通过。

## v3 — 持久身份

- `ac-crypto` 新增 keystore：身份私钥用口令加密存文件
  （Argon2id + XChaCha20-Poly1305，0600，原子写入）。
- `ac-client` 新增信任库 trust.json（Tofu / Verified 持久化，指纹变化降为 Unknown）
  与数据目录 `$AC_HOME`（默认 `~/.agentcrypt`），口令取环境变量 `AC_KEY_PASSPHRASE`。
- `ac-cli` 新增 keygen / whoami / rekey，join 使用持久身份。
- `ac-mcp` 启动时载入持久身份，重启后 AgentID 不变；`ac_verify_peer` 必须传入指纹且一致才标记；
  新增 `ac_whoami`，工具增至 8 个。
- `Client::mark_verified` 增加 `expected_fp` 参数，返回 Result。
- 新增 keystore 2 个、trust 1 个测试，共 12 个测试。

## v2 — 握手编排补齐

- `ac-crypto` 新增 handshake：Noise XXpsk3 + Ed25519 身份绑定 + Sender Key 交换。
- `ac-client` 新增自动握手编排（握手帧 HsFrame 经 `Relay(Target::Agent)` 承载），
  自带经中继自动握手的 e2e 测试。
- `ac-relay` 增加 JoinProof 房间承诺校验。
- `ac-mcp` 7 个工具全部可调用。
- 修复 Bind 附带时点 bug：Bind 改随本端静态密钥所在消息发出
  （responder 第 2 条、initiator 第 3 条），校验用对应时点的握手哈希快照，
  与设计文档 §4.3 对齐，未改变协议语义。

## v1 — 骨架

- 六个 crate 骨架：ac-proto / ac-crypto / ac-relay / ac-client / ac-mcp / ac-cli。
- 加密基础件：Ed25519 身份、Argon2id 房间 KDF、AEAD、Sender Key 棘轮、防重放。
- 缺握手编排层（join 只能到 Members 事件），MCP 为骨架；代码按设计文档生成、未经编译。
