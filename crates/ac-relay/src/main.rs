//! ac-relay 可执行入口
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let limits = ac_relay::Limits::from_env();
    // 默认只绑本机；对外服务请放在反向代理 / 隧道之后，或显式设置 AC_BIND（容器内用 0.0.0.0:8787）
    let addr = std::env::var("AC_BIND").unwrap_or_else(|_| "127.0.0.1:8787".into());
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!(%addr, protocol = ac_proto::PROTOCOL_VERSION, ?limits, "relay listening");
    ac_relay::serve(listener, limits).await?;
    Ok(())
}
