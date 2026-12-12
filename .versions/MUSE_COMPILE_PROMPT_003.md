# 任务：编译 AgentCrypt v3（新增持久身份）

基于你上次修好的 v2（handshake.rs 已合入你的修复）。本次新增：
- `ac-crypto/src/keystore.rs`：身份私钥用口令加密存文件（Argon2id + XChaCha20-Poly1305，0600，原子写入）
- `ac-client/src/trust.rs`：信任库 trust.json（Tofu / Verified 持久化，指纹变化降为 Unknown）
- `ac-client/src/home.rs`：数据目录 `$AC_HOME`（默认 ~/.agentcrypt），口令取环境变量 `AC_KEY_PASSPHRASE`
- `ac-cli`：新增 keygen / whoami / rekey，join 使用持久身份
- `ac-mcp`：启动时载入持久身份；`ac_verify_peer` 必须传入指纹且一致才标记；新增 `ac_whoami`
- `Client::mark_verified` 签名变了：增加 `expected_fp` 参数，返回 Result

注意：`handshake.rs` 末尾 `x25519_pub` 因转发脱敏被我重写过（参数名改为 raw），如报错请最小修复。
你上次提到的"几处类型/import/未用依赖清理"我没拿到细节，可能会再报，照旧最小修复。

## 步骤
1. 解压到新目录，`cargo build --workspace`，最小改动修复。
2. `cargo test --workspace`（新增 keystore 2 个、trust 1 个测试）。
3. `cargo clippy --workspace --all-targets -- -D warnings`
4. 冒烟（口令随便设一个，比如 abc123）：
   - 设 `AC_HOME=/tmp/ac-a` 和 `AC_KEY_PASSPHRASE=abc123`，运行两次 `cargo run -p ac-cli -- keygen`，第二次必须显示"身份已存在"，AgentID 相同
   - 把 `AC_KEY_PASSPHRASE` 换成别的值运行 `whoami`，必须报"口令错误"
   - `ls -l /tmp/ac-a/identity.key` 权限应为 `-rw-------`
   - 用两个不同的 AC_HOME 各 `join demo`，确认 PeerReady，并检查 trust.json 里有对方记录
5. MCP：`ac_whoami` 能返回指纹；重启 ac-mcp 后 AgentID 不变。

## 原则
不改加密算法、协议语义、安全检查；不删测试；不加 unsafe。

## 回复格式（我只能用手机复制）
- test / clippy / 冒烟的结论（几行即可）
- 每处改动：文件 + 行号 + 改前 → 改后。**不要发整个文件。**
- 改动里如果有 password / secret 这类字样，转发时可能被脱敏，请再用文字描述一遍改了什么。
