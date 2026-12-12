# 任务：编译并修复 AgentCrypt（Rust 端到端加密聊天）

你会收到一个名为 `agentcrypt` 的 Rust Cargo workspace（zip）。这是一个面向 AI agent 的端到端加密聊天系统，代码是按设计文档生成的、**从未编译过**。请在装有 Rust 工具链的机器上把它编译通过、测试跑绿。

## 环境准备
```bash
# 需要 Rust stable 1.80+
rustup update stable
unzip agentcrypt.zip && cd agentcrypt
```

## 步骤
1. `cargo build --workspace 2>&1 | tee build.log`
2. 逐条修复编译错误。**只做让代码编译通过所必需的最小改动**，不要改动加密算法、协议语义、消息顺序或安全检查逻辑（这些见 `AgentCrypt设计文档.md`，是有意为之）。
3. `cargo test --workspace` —— 必须全部通过，重点是：
   - `ac-crypto` 的 `handshake_tests::full_handshake_and_sender_key`（两两握手 + 身份互验 + Sender Key 交换）
   - `ac-client` 的集成测试 `e2e::two_agents_handshake_and_chat`（两个 agent 经中继完成握手并收发一条加密消息）
   - aead / replay / sender_key / envelope 各单元测试
4. `cargo clippy --workspace -- -D warnings`，修掉 warning（同样只做最小改动）。
5. 冒烟测试：
   ```bash
   cargo run -p ac-relay &                       # 后台起中继
   export AC_ROOM_PASSWORD=test-pass
   # 用 ac-cli 开两个 join，确认能看到对方加入（Members 事件）并完成握手
   cargo run -p ac-cli -- join demo &
   cargo run -p ac-cli -- join demo
   ```

## 已知的高风险点（大概率需要你调整）
按这些库的**实际已安装版本**的 API 来改，版本号以能编译为准：
- **crate 版本**：`Cargo.toml` 里的版本是预估的。若某版本不存在或 API 对不上，改成最近的可用版本。重点怀疑对象：`axum`(0.7 的 `ws`/`WebSocketUpgrade::on_upgrade`、`axum::serve`)、`tokio-tungstenite`(0.24 的 `Message::Binary` 现在可能要 `Bytes` 而非 `Vec<u8>`)、`snow`(0.9 的 `Builder::psk`/`get_remote_static`/`get_handshake_hash` 签名)、`chacha20poly1305`(0.10 的 `aead::Payload` 导入路径)、`argon2`(0.5 的 `hash_password_into`)、`ed25519-dalek` 与 `x25519-dalek`(2.x 的 feature 开关)。
- **WebSocket 消息类型**：`Message::Binary(b.into())` 在不同 tungstenite 版本里 `b` 可能需要是 `Vec<u8>` 或 `bytes::Bytes`；两处（`ac-relay`、`ac-client`、测试中的 `mini_relay`）都要一致。
- **`snow` 的 API 名称**：`get_remote_static()` / `get_handshake_hash()` / `into_transport_mode()` 在你装到的版本里名字或返回类型可能不同，照实改。`Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s` 这个 pattern 字符串必须被 `snow` 接受。
- **`zeroize` 派生**：`sender_key.rs`、`room.rs` 用了 `#[derive(Zeroize, ZeroizeOnDrop)]` 与 `#[zeroize(skip)]`，确认 `zeroize` 的 `derive` feature 已开（workspace 里已加 `features=["derive"]`）。
- **serde 对 `[u8; 64]` / `Bytes`**：`ac-proto` 的 `Envelope::sig` 用了自定义 `sig_serde`；`ciborium` 对定长数组的处理若报错，优先改 `sig_serde` 而不是改字段类型。
- **`anyhow`/`thiserror` 的 `?` 传播**：个别 `From` 可能缺失，按报错补 `#[from]` 或 `map_err`。

## 修复原则
- 不要删测试来"让它通过"。测试失败说明逻辑有问题，要么修实现，要么告诉我哪条测试的假设不对。
- 不要引入 `unsafe`（各 crate 顶部有 `#![forbid(unsafe_code)]`，保留它）。
- 改完后给我：① 最终 `cargo test` 的输出；② 你改了哪些文件、每处为什么改（尤其任何涉及加密/协议的改动，要单独说明确认没有改变语义）；③ 冒烟测试结果。

## 交付
把修复后的整个 workspace 打包回传，并附一份简短的"改动说明"。
