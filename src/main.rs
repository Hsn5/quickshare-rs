#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use prost::Message;
use tokio::net::TcpListener;
use tracing::{error, info};

use quickshare_rs::ble::BleFastInit;
use quickshare_rs::mdns::{
    discover_peers, gen_endpoint_id, parse_mdns_endpoint_info, DeviceType, MdnsAdvertiser,
};
use quickshare_rs::p2p::list_lan_interfaces;
use quickshare_rs::proto::offline::OfflineFrame;
use quickshare_rs::session::{
    run_inbound_session, run_outbound_session, OutboundPayload, SessionConfig,
};

#[derive(Parser, Debug)]
#[command(
    name = "quickshare-rs",
    version,
    about = "Accountless Rust Quick Share desktop app & CLI with Direct P2P preference"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run headless Quick Share protocol daemon with localhost HTTP/SSE API for QuickShareUI.exe
    Daemon {
        /// Optional localhost TCP port for the HTTP API (0 = auto)
        #[arg(long)]
        port: Option<u16>,
    },
    /// Start receiver, advertise over mDNS (_FC9F5ED42C8A._tcp.local.), and accept incoming transfers
    Receive {
        #[arg(long, default_value = "NEON-QuickShare")]
        name: String,
        #[arg(long, default_value_t = 0)]
        port: u16,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        auto_accept: bool,
        #[arg(long, default_value_t = true)]
        prefer_p2p: bool,
        #[arg(long)]
        bind: Option<IpAddr>,
    },
    /// Discover nearby Quick Share devices via mDNS, ranked with Direct P2P first
    Discover {
        #[arg(long, default_value_t = 5)]
        timeout: u64,
    },
    /// Send one or more files to a Quick Share peer (by IP:port or mDNS device name)
    Send {
        #[arg(required = true)]
        files: Vec<PathBuf>,
        #[arg(long)]
        to: String,
        #[arg(long, default_value = "NEON-QuickShare")]
        name: String,
        #[arg(long, default_value_t = true)]
        prefer_p2p: bool,
        #[arg(long)]
        os_wifi_connect: bool,
        #[arg(long, default_value_t = 5)]
        timeout: u64,
    },
    /// Send a text or URL snippet to a Quick Share peer
    SendText {
        text: String,
        #[arg(long)]
        to: String,
        #[arg(long, default_value = "NEON-QuickShare")]
        name: String,
        #[arg(long, default_value_t = true)]
        prefer_p2p: bool,
        #[arg(long, default_value_t = 5)]
        timeout: u64,
    },
    /// Decode raw Quick Share mDNS TXT `n=` records or hex OfflineFrames
    Inspect {
        #[arg(long)]
        mdns_n: Option<String>,
        #[arg(long)]
        frame_hex: Option<String>,
    },
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match cli.cmd {
        None => {
            if let Ok(exe) = std::env::current_exe() {
                if let Some(ui) = exe.parent().map(|p| p.join("QuickShareUI.exe")) {
                    if ui.exists() {
                        let _ = std::process::Command::new(ui).spawn();
                        return Ok(());
                    }
                }
            }
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(quickshare_rs::daemon::run_daemon(None))
        }
        Some(cmd) => {
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(run_cli(cmd))
        }
    }
}

async fn run_cli(cmd: Command) -> Result<()> {
    match cmd {
        Command::Daemon { port } => {
            quickshare_rs::daemon::run_daemon(port).await?
        }
        Command::Receive {
            name,
            port,
            out,
            auto_accept,
            prefer_p2p,
            bind,
        } => {
            let out_dir = out.unwrap_or_else(|| {
                dirs::download_dir().unwrap_or_else(|| PathBuf::from("./downloads"))
            });
            let bind_ip = bind.unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
            let listener = TcpListener::bind(SocketAddr::new(bind_ip, port)).await?;
            let local_addr = listener.local_addr()?;
            let endpoint_id = gen_endpoint_id();

            let adv_ips: Vec<IpAddr> = list_lan_interfaces()
                .into_iter()
                .map(|i| IpAddr::V4(i.ip))
                .collect();
            let advertiser = Arc::new(MdnsAdvertiser::start(
                endpoint_id,
                local_addr.port(),
                DeviceType::Laptop,
                &name,
                &adv_ips,
            )?);
            let _ble = BleFastInit::start_receiver_watcher(
                endpoint_id,
                DeviceType::Laptop as u8,
                &name,
                {
                    let adv = advertiser.clone();
                    move || adv.reannounce()
                },
            )
            .ok();
            println!(
                "Listening on {local_addr} as '{name}' (mDNS _FC9F5ED42C8A._tcp.local. + BLE 0xFE2C, no account required)"
            );
            println!("Saving incoming files to: {}", out_dir.display());

            let cfg = SessionConfig {
                device_name: name,
                device_type: DeviceType::Laptop,
                prefer_p2p,
                os_wifi_connect: false,
                direct_ap: None,
                lazy_p2p_ap: prefer_p2p,
            };

            let mut reannounce_tick = tokio::time::interval(Duration::from_secs(3));
            reannounce_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                tokio::select! {
                    _ = reannounce_tick.tick() => {
                        advertiser.reannounce();
                    }
                    _ = tokio::signal::ctrl_c() => {
                        println!("\nShutting down receiver.");
                        break;
                    }
                    accepted = listener.accept() => {
                        let (stream, peer) = accepted?;
                        info!("Accepted TCP connection from {peer}");
                        let res = run_inbound_session(stream, &out_dir, &cfg, None, |rname, pin, summary| {
                            if auto_accept {
                                println!("Auto-accepting from '{rname}' [PIN {pin}]: {summary}");
                                return true;
                            }
                            print!("Incoming from '{rname}' [PIN {pin}]: {summary}\nAccept? [y/N]: ");
                            let _ = io::stdout().flush();
                            let mut line = String::new();
                            if io::stdin().read_line(&mut line).is_ok() {
                                matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
                            } else {
                                false
                            }
                        }).await;
                        match res {
                            Ok(done) => {
                                println!(
                                    "Transfer complete from '{}' [PIN {}] (p2p_upgraded={}): {} file(s), {} text(s)",
                                    done.remote_name,
                                    done.pin_code,
                                    done.upgraded_to_p2p,
                                    done.files.len(),
                                    done.texts.len()
                                );
                                for t in &done.texts {
                                    println!("  [TEXT] {t}");
                                }
                            }
                            Err(e) => error!("Inbound session error: {e:#}"),
                        }
                    }
                }
            }
            advertiser.stop();
        }
        Command::Discover { timeout } => {
            println!("Scanning _FC9F5ED42C8A._tcp.local. for {timeout}s...");
            let peers = discover_peers(Duration::from_secs(timeout)).await?;
            if peers.is_empty() {
                println!("No Quick Share peers found.");
            } else {
                for p in peers {
                    println!(
                        "- {} ({:?}) | tier={:?} | addrs={:?}",
                        p.name, p.device_type, p.best_tier, p.addrs
                    );
                }
            }
        }
        Command::Send {
            files,
            to,
            name,
            prefer_p2p,
            os_wifi_connect,
            timeout,
        } => {
            let addr = resolve_target(&to, Duration::from_secs(timeout)).await?;
            let cfg = SessionConfig {
                device_name: name,
                device_type: DeviceType::Laptop,
                prefer_p2p,
                os_wifi_connect,
                direct_ap: None,
                lazy_p2p_ap: false,
            };
            let res = run_outbound_session(addr, OutboundPayload::Files(files), &cfg).await?;
            println!(
                "Sent {} bytes to {} [PIN {}] (p2p_upgraded={})",
                res.bytes_sent, res.remote_name, res.pin_code, res.upgraded_to_p2p
            );
        }
        Command::SendText {
            text,
            to,
            name,
            prefer_p2p,
            timeout,
        } => {
            let addr = resolve_target(&to, Duration::from_secs(timeout)).await?;
            let cfg = SessionConfig {
                device_name: name,
                device_type: DeviceType::Laptop,
                prefer_p2p,
                os_wifi_connect: false,
                direct_ap: None,
                lazy_p2p_ap: false,
            };
            let res = run_outbound_session(addr, OutboundPayload::Text(text), &cfg).await?;
            println!(
                "Sent {} bytes of text to {} [PIN {}] (p2p_upgraded={})",
                res.bytes_sent, res.remote_name, res.pin_code, res.upgraded_to_p2p
            );
        }
        Command::Inspect { mdns_n, frame_hex } => {
            if let Some(n) = mdns_n {
                let (dt, name) = parse_mdns_endpoint_info(&n)?;
                println!("DeviceType: {dt:?}\nDeviceName: {name}");
            }
            if let Some(hx) = frame_hex {
                let bytes = hex::decode(hx.trim())?;
                let frame = OfflineFrame::decode(bytes.as_slice())?;
                println!("{frame:#?}");
            }
        }
    }
    Ok(())
}

async fn resolve_target(target: &str, timeout: Duration) -> Result<SocketAddr> {
    if let Ok(addr) = target.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let peers = discover_peers(timeout).await?;
    let needle = target.to_ascii_lowercase();
    for p in peers {
        if p.name.to_ascii_lowercase().contains(&needle) {
            if let Some(addr) = p.best_addr() {
                return Ok(addr);
            }
        }
    }
    bail!("Could not resolve target '{target}' as IP:port or discovered mDNS peer")
}
