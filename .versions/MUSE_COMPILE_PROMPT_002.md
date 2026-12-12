# 任务：编译 AgentCrypt v2（完整版）

这是新版 `agentcrypt-v2.zip`，不是你上次编译的那版。上次那版缺握手编排、MCP 是骨架；v2 已补齐：
- `ac-crypto/src/handshake.rs`：Noise XXpsk3 + Ed25519 身份绑定 + Sender Key 交换
- `ac-client/src/orchestrate.rs`：自动握手编排（握手帧 `HsFrame` 通过 `Relay(Target::Agent)` 承载）
- `ac-relay`：JoinProof 房间承诺校验
- `ac-mcp`：7 个工具全部可调用
- 已合入你上次的修复（clap env、`Message::Binary(b)`、rust-version 继承、clippy allow），脱敏损坏的两行已改名为 `room_pass` 规避。

## 步骤
1. 解压到**新目录**，`cargo build --workspace`，最小改动修复报错。
2. `cargo test --workspace`。本版自带 `handshake_tests::full_handshake_and_sender_key` 和 `tests/e2e.rs::two_agents_handshake_and_chat`（这次是**经中继自动握手**，不在测试里手动交换），请用自带的，不要用你上次补写的版本覆盖。
3. `cargo clippy --workspace --all-targets -- -D warnings`
4. 冒烟：中继绑 127.0.0.1，两个 `ac-cli join demo`，确认出现 Members 事件且没有 `Dropped`/握手错误。若想验收发消息，可在 ac-cli 加一个从 stdin 读行并 `send` 的最小循环（可选，说明即可）。
5. 再做一次 MCP 冒烟：启动 ac-mcp，发 `initialize`、`tools/list`、`tools/call ac_join_room`。

## 原则（同上次）
不改加密算法、协议语义、安全检查；不删测试；不加 unsafe。
**握手编排是新写的，最可能出逻辑问题**：如果 e2e 测试失败，请先定位是哪一步（Members→start、Noise 三条往返、SenderKey 交换、add_peer、open），把失败点和日志告诉我，再决定是否修改；修改 orchestrate.rs / handshake.rs 时须逐条说明。

## 交付
Cargo.lock、修复后的 zip、改动说明、test/clippy/冒烟输出。
