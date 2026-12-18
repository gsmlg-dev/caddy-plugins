//! Run both loopback listeners over one HTTPS forward proxy.
use anyhow::{Context, Result};
use gsmlg_vpn_client::{
    dialer::Dialer,
    forward_proxy::{Config, ForwardProxy},
    inbound,
};
use std::{env, sync::Arc, time::Duration};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = env::args().skip(1);
    let mut config = Config::new(
        args.next().context("missing proxy host:port")?,
        args.next().context("missing proxy TLS server name")?,
        env::var("PROXY_USER")?,
        env::var("PROXY_PASSWORD")?,
    );
    config.ca_file = args.next().unwrap_or_default();
    if let Ok(ms) = env::var("PROXY_H3_TIMEOUT_MS") {
        config.h3_timeout = Duration::from_millis(ms.parse()?);
    }
    let proxy = Arc::new(ForwardProxy::new(config, Dialer::default())?);
    let mut events = proxy.subscribe();
    let http = TcpListener::bind("127.0.0.1:0").await?;
    let socks = TcpListener::bind("127.0.0.1:0").await?;
    println!("{} {}", http.local_addr()?, socks.local_addr()?);
    let observe = async {
        loop {
            match events.recv().await {
                Ok(Ok(selection)) => eprintln!("{selection:?}"),
                Ok(Err(error)) => eprintln!("{error}"),
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => break,
            }
        }
    };
    let result = tokio::select! {
        result = inbound::http_proxy(proxy.clone(), http) => result,
        result = inbound::socks(proxy.clone(), socks) => result,
        result = tokio::signal::ctrl_c() => result.map_err(Into::into),
        _ = observe => Ok(()),
    };
    proxy.close().await;
    result
}
