use anyhow::{Context, Result, bail};
use bytes::Bytes;
use clap::{Parser, Subcommand, ValueEnum};
use gsmlg_vpn_client::{config::Config, engine::Engine, transport::TaskGuard};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    task::JoinSet,
};

#[derive(Parser)]
#[command(
    name = "gsmlg-vpn",
    version,
    about = "Independent GSMLG VPN client: QUIC DATAGRAM, HTTP/3 and HTTP/2"
)]
struct Cli {
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[arg(long, global = true)]
    outbound: Option<String>,
    #[arg(long,global=true,value_parser=["quic","h3","h2"])]
    protocol: Option<String>,
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Validate configuration without network access or changing routes.
    Validate,
    /// Start configured TUN, SOCKS5, HTTP and DNS listeners.
    Run,
    /// Authenticate an IP association and show the negotiated transport and configuration.
    Probe,
    /// Send one IP or UDP datagram; print the received datagram as hexadecimal JSON.
    PacketProbe {
        #[arg(long, value_enum, default_value = "ip")]
        mode: PacketMode,
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        packet: String,
    },
    /// Send hexadecimal bytes over a TCP flow and receive the same number of bytes.
    TcpProbe {
        #[arg(long)]
        target: String,
        #[arg(long)]
        data: String,
        #[arg(long)]
        receive_bytes: Option<usize>,
    },
}
#[derive(Clone, Copy, ValueEnum)]
enum PacketMode {
    Ip,
    Udp,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    if let Err(error) = execute(Cli::parse()).await {
        eprintln!("error: {error:#}");
        std::process::exit(1);
    }
}
async fn execute(cli: Cli) -> Result<()> {
    let mut config = Config::load(cli.config.as_deref().context("--config is required")?)?;
    if let Some(protocol) = cli.protocol {
        for outbound in config.outbounds.values_mut() {
            outbound.protocols = vec![protocol.clone()];
        }
    }
    if matches!(cli.command, Command::Validate) {
        config.validate()?;
        println!("{}", serde_json::json!({"valid":true}));
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    let _routes = if matches!(cli.command, Command::Run) {
        Some(gsmlg_vpn_client::platform::prepare(&mut config).await?)
    } else {
        None
    };
    let outbound = cli
        .outbound
        .unwrap_or_else(|| config.default_outbound.clone());
    let engine = Engine::new(config)?;
    match cli.command {
        Command::Validate => unreachable!(),
        Command::Run => run(engine).await,
        Command::Probe => {
            let tunnel = engine.ip(&outbound, 1280).await?;
            println!(
                "{}",
                serde_json::json!({"protocol":tunnel.protocol,"info":tunnel.info})
            );
            Ok(())
        }
        Command::PacketProbe {
            mode,
            target,
            packet,
        } => {
            let data = decode_hex(&packet)?;
            let mut tunnel = match mode {
                PacketMode::Ip => {
                    gsmlg_vpn_protocol::ip_addresses(&data)?;
                    engine.ip(&outbound, 1280).await?
                }
                PacketMode::Udp => {
                    engine
                        .udp_via(
                            &outbound,
                            target
                                .as_deref()
                                .context("UDP packet-probe requires --target")?,
                        )
                        .await?
                }
            };
            tunnel.send.send(Bytes::from(data)).await?;
            let received = tokio::time::timeout(Duration::from_secs(15), tunnel.receive.recv())
                .await
                .context("packet response timeout")?
                .context("packet association closed before response")?;
            println!(
                "{}",
                serde_json::json!({"protocol":tunnel.protocol,"packet_hex":encode_hex(&received),"info":tunnel.info})
            );
            Ok(())
        }
        Command::TcpProbe {
            target,
            data,
            receive_bytes,
        } => {
            let data = decode_hex(&data)?;
            let n = receive_bytes.unwrap_or(data.len());
            if n > 1024 * 1024 {
                bail!("receive_bytes exceeds 1 MiB");
            }
            let (name, remote) = engine.select(&outbound).await?;
            let protocol = remote.as_ref().map(|r| r.protocol()).unwrap_or("direct");
            let mut stream = if let Some(remote) = remote {
                remote.tcp(&target).await?
            } else {
                engine.tcp_via(&name, &target).await?
            };
            let mut result = vec![0; n];
            tokio::time::timeout(Duration::from_secs(15), async {
                stream.write_all(&data).await?;
                stream.shutdown().await?;
                stream.read_exact(&mut result).await?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .context("TCP response timeout")??;
            println!(
                "{}",
                serde_json::json!({"protocol":protocol,"data_hex":encode_hex(&result)})
            );
            Ok(())
        }
    }
}
async fn run(engine: Arc<Engine>) -> Result<()> {
    let _health = TaskGuard(engine.start_health_checks());
    let mut tasks = JoinSet::new();
    if !engine.config.socks_listen.is_empty() {
        let listener = TcpListener::bind(&engine.config.socks_listen)
            .await
            .context("bind SOCKS listener")?;
        tracing::info!(address=%listener.local_addr()?,"SOCKS5 listening");
        tasks.spawn(gsmlg_vpn_client::inbound::socks(engine.clone(), listener));
    }
    if !engine.config.http_listen.is_empty() {
        let listener = TcpListener::bind(&engine.config.http_listen)
            .await
            .context("bind HTTP listener")?;
        tracing::info!(address=%listener.local_addr()?,"HTTP proxy listening");
        tasks.spawn(gsmlg_vpn_client::inbound::http_proxy(
            engine.clone(),
            listener,
        ));
    }
    if !engine.config.dns_listen.is_empty() {
        let udp = UdpSocket::bind(&engine.config.dns_listen)
            .await
            .context("bind DNS UDP listener")?;
        let tcp = TcpListener::bind(udp.local_addr()?)
            .await
            .context("bind DNS TCP listener")?;
        tasks.spawn(gsmlg_vpn_client::dns::udp(engine.clone(), udp));
        tasks.spawn(gsmlg_vpn_client::dns::tcp(engine.clone(), tcp));
    }
    if engine.config.tun.is_some() {
        tasks.spawn(gsmlg_vpn_client::tun::run(engine.clone()));
    }
    if tasks.is_empty() {
        bail!("run requires at least one configured inbound");
    }
    let result = tokio::select! {
        result=tasks.join_next()=>{
            match result {Some(Ok(Err(error)))=>Err(error), Some(Err(error))=>Err(error.into()), _=>Err(anyhow::anyhow!("inbound exited unexpectedly"))}
        },
        signal=stop_signal()=>signal,
    };
    engine.events.begin_shutdown();
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    engine.events.shutdown().await;
    result
}
async fn stop_signal() -> Result<()> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {signal=tokio::signal::ctrl_c()=>signal?,_=terminate.recv()=>{}}
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;
    Ok(())
}
fn decode_hex(value: &str) -> Result<Vec<u8>> {
    if !value.len().is_multiple_of(2)
        || value.len() > 2 * 1024 * 1024
        || !value.bytes().all(|b| b.is_ascii_hexdigit())
    {
        bail!("invalid hexadecimal payload");
    }
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).context("invalid hexadecimal payload"))
        .collect()
}
fn encode_hex(value: &[u8]) -> String {
    value.iter().map(|b| format!("{b:02x}")).collect()
}
