use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use rand::RngCore;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};

use crate::ble::BleFastInit;
use crate::config::{is_windows_startup_enabled, set_windows_startup, AppConfig};
use crate::mdns::{
    discover_peers_streaming, gen_endpoint_id, DeviceType, DiscoveredPeer, MdnsAdvertiser,
};
use crate::p2p::{classify_ip, list_local_interfaces, DirectApConfig, LocalInterface, TransportTier};
use crate::qr_drop::QrDropServer;
use crate::session::{
    run_inbound_session_with_progress, run_outbound_session_with_progress, OutboundPayload,
    SessionConfig, TransferProgress,
};
use crate::wifi_direct::WiFiDirectAp;

#[derive(Clone)]
struct RecentEntry {
    title: String,
    subtitle: String,
    kind: String, // "file" | "text"
    value: String,
}

struct PendingConsentState {
    remote_name: String,
    pin: String,
    summary: String,
    responder: Option<oneshot::Sender<bool>>,
}

struct DaemonState {
    version: u64,
    config: AppConfig,
    startup_enabled: bool,
    running: bool,
    receiver_addr: Option<SocketAddr>,
    is_p2p: bool,
    p2p_ssid: Option<String>,
    p2p_pass: Option<String>,
    p2p_wifi_qr: Option<String>,
    qr_url: Option<String>,
    scanning: bool,
    sending: bool,
    send_stage: Option<String>,
    last_warning: Option<String>,
    active_transfer: Option<TransferProgress>,
    peers: Vec<DiscoveredPeer>,
    queued_files: Vec<PathBuf>,
    recent: Vec<RecentEntry>,
    pending_consent: Option<PendingConsentState>,
    interfaces: Vec<LocalInterface>,
    logs: Vec<String>,
    receiver_stop: Option<watch::Sender<bool>>,
    shutdown_tx: Option<watch::Sender<bool>>,
}

impl DaemonState {
    fn push_log(&mut self, msg: impl Into<String>) {
        self.logs.push(msg.into());
        if self.logs.len() > 250 {
            let drain = self.logs.len() - 250;
            self.logs.drain(0..drain);
        }
    }
}

#[derive(Clone)]
struct DaemonCtx {
    state: Arc<Mutex<DaemonState>>,
    ver_tx: watch::Sender<u64>,
    shared_qr_files: Arc<Mutex<Vec<PathBuf>>>,
}

impl DaemonCtx {
    fn bump(&self) {
        let ver = {
            let mut st = self.state.lock().unwrap();
            st.version = st.version.wrapping_add(1);
            st.version
        };
        let _ = self.ver_tx.send(ver);
    }

    fn log(&self, msg: impl Into<String>) {
        {
            let mut st = self.state.lock().unwrap();
            st.push_log(msg);
        }
        self.bump();
    }
}

pub async fn run_daemon(port: Option<u16>) -> Result<()> {
    let cfg = AppConfig::load();
    let startup_enabled = is_windows_startup_enabled();
    let interfaces = list_local_interfaces();
    let (ver_tx, _) = watch::channel(1u64);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let mut initial_logs = vec![
        "QuickShare RS Rust daemon ready — no account, Direct P2P enabled.".to_string(),
    ];
    if let Some(first) = interfaces.first() {
        initial_logs.push(format!(
            "Primary interface: {} ({}) [{:?}]",
            first.name, first.ip, first.tier
        ));
    }

    let state = Arc::new(Mutex::new(DaemonState {
        version: 1,
        config: cfg,
        startup_enabled,
        running: false,
        receiver_addr: None,
        is_p2p: false,
        p2p_ssid: None,
        p2p_pass: None,
        p2p_wifi_qr: None,
        qr_url: None,
        scanning: false,
        sending: false,
        send_stage: None,
        last_warning: None,
        active_transfer: None,
        peers: Vec::new(),
        queued_files: Vec::new(),
        recent: Vec::new(),
        pending_consent: None,
        interfaces,
        logs: initial_logs,
        receiver_stop: None,
        shutdown_tx: Some(shutdown_tx),
    }));

    let ctx = DaemonCtx {
        state,
        ver_tx,
        shared_qr_files: Arc::new(Mutex::new(Vec::new())),
    };

    let mut token_bytes = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut token_bytes);
    let token = hex::encode(token_bytes);

    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port.unwrap_or(0));
    let api_listener = TcpListener::bind(bind_addr).await?;
    let api_addr = api_listener.local_addr()?;

    write_daemon_info(api_addr.port(), &token);
    println!("DAEMON_READY port={} token={}", api_addr.port(), token);

    start_receiver_task(&ctx);

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            res = api_listener.accept() => {
                if let Ok((stream, _)) = res {
                    let c = ctx.clone();
                    let tok = token.clone();
                    tokio::spawn(async move {
                        let _ = handle_http_conn(stream, c, tok).await;
                    });
                }
            }
        }
    }

    stop_receiver_task(&ctx);
    remove_daemon_info();
    Ok(())
}

fn daemon_info_path() -> PathBuf {
    let base = dirs::config_dir().unwrap_or_else(|| PathBuf::from("."));
    base.join("QuickShareRS").join("daemon.json")
}

fn write_daemon_info(port: u16, token: &str) {
    let p = daemon_info_path();
    if let Some(parent) = p.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let body = format!("{{\"port\":{port},\"token\":\"{token}\"}}");
    let _ = std::fs::write(p, body);
}

fn remove_daemon_info() {
    let _ = std::fs::remove_file(daemon_info_path());
}

fn stop_receiver_task(ctx: &DaemonCtx) {
    let stop_tx = {
        let mut st = ctx.state.lock().unwrap();
        st.receiver_stop.take()
    };
    if let Some(tx) = stop_tx {
        let _ = tx.send(true);
    }
}

fn start_receiver_task(ctx: &DaemonCtx) {
    let (stop_tx, mut stop_rx, cfg) = {
        let mut st = ctx.state.lock().unwrap();
        if st.receiver_stop.is_some() {
            return;
        }
        let (tx, rx) = watch::channel(false);
        st.receiver_stop = Some(tx.clone());
        st.running = true;
        (tx, rx, st.config.clone())
    };
    let _ = stop_tx;
    ctx.bump();

    let c = ctx.clone();
    tokio::spawn(async move {
        let _p2p_ap = if cfg.p2p_ap_enabled {
            match WiFiDirectAp::start() {
                Ok(ap) => {
                    let wifi_qr = ap.wifi_qr_payload();
                    {
                        let mut st = c.state.lock().unwrap();
                        st.p2p_ssid = Some(ap.ssid.clone());
                        st.p2p_pass = Some(ap.password.clone());
                        st.p2p_wifi_qr = Some(wifi_qr);
                        st.is_p2p = true;
                        st.push_log(format!("Direct P2P Hotspot active: SSID={}", ap.ssid));
                    }
                    c.bump();
                    tokio::time::sleep(Duration::from_millis(600)).await;
                    Some(ap)
                }
                Err(e) => {
                    c.log(format!(
                        "Direct P2P Hotspot unavailable ({e:#}), using Wi-Fi LAN"
                    ));
                    None
                }
            }
        } else {
            None
        };

        let listener =
            match TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)).await {
                Ok(l) => l,
                Err(e) => {
                    {
                        let mut st = c.state.lock().unwrap();
                        st.running = false;
                        st.receiver_stop = None;
                        st.push_log(format!("Bind failed: {e}"));
                    }
                    c.bump();
                    return;
                }
            };
        let local_addr = match listener.local_addr() {
            Ok(a) => a,
            Err(e) => {
                {
                    let mut st = c.state.lock().unwrap();
                    st.running = false;
                    st.receiver_stop = None;
                    st.push_log(format!("local_addr failed: {e}"));
                }
                c.bump();
                return;
            }
        };

        let endpoint_id = gen_endpoint_id();
        let ifaces = list_local_interfaces();
        let adv_ips: Vec<IpAddr> = ifaces.iter().map(|i| IpAddr::V4(i.ip)).collect();
        let p2p_ip = if _p2p_ap.is_some() {
            ifaces
                .iter()
                .find(|i| i.tier == TransportTier::DirectP2p)
                .map(|i| IpAddr::V4(i.ip))
                .unwrap_or(IpAddr::V4(Ipv4Addr::new(192, 168, 137, 1)))
        } else {
            adv_ips
                .first()
                .copied()
                .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
        };
        let display_addr = SocketAddr::new(p2p_ip, local_addr.port());

        let advertiser = match MdnsAdvertiser::start(
            endpoint_id,
            local_addr.port(),
            DeviceType::Laptop,
            &cfg.device_name,
            &adv_ips,
        ) {
            Ok(a) => Arc::new(std::sync::Mutex::new(a)),
            Err(e) => {
                {
                    let mut st = c.state.lock().unwrap();
                    st.running = false;
                    st.receiver_stop = None;
                    st.push_log(format!("mDNS advertise failed: {e}"));
                }
                c.bump();
                return;
            }
        };

        // Best-effort app-based Windows Firewall rule for the ephemeral listener port
        let c_fw = c.clone();
        tokio::task::spawn_blocking(move || {
            if let Some(msg) = ensure_windows_firewall_rule() {
                c_fw.log(msg);
            }
        });

        let _ble = BleFastInit::start_receiver_watcher(
            endpoint_id,
            DeviceType::Laptop as u8,
            &cfg.device_name,
            {
                let adv = advertiser.clone();
                move || {
                    if let Ok(a) = adv.lock() {
                        a.reannounce();
                    }
                }
            },
        )
        .ok();

        let _qr = match QrDropServer::start_with_progress(
            cfg.out_dir.clone(),
            display_addr.ip(),
            c.shared_qr_files.clone(),
            {
                let c_qr = c.clone();
                move |msg| {
                    let mut st = c_qr.state.lock().unwrap();
                    if let Some(rest) = msg.strip_prefix("QR Drop received file: ") {
                        if let Some((path_str, size_part)) = rest.rsplit_once(" (") {
                            let path = PathBuf::from(path_str);
                            let fname = path
                                .file_name()
                                .map(|s| s.to_string_lossy().to_string())
                                .unwrap_or_else(|| path_str.to_string());
                            st.recent.insert(
                                0,
                                RecentEntry {
                                    title: fname,
                                    subtitle: format!("QR Drop • ({size_part}"),
                                    kind: "file".to_string(),
                                    value: path_str.to_string(),
                                },
                            );
                        }
                    } else if let Some(txt) = msg.strip_prefix("QR Drop received text: ") {
                        let preview: String = txt.chars().take(60).collect();
                        st.recent.insert(
                            0,
                            RecentEntry {
                                title: preview,
                                subtitle: "QR Drop • Text".to_string(),
                                kind: "text".to_string(),
                                value: txt.to_string(),
                            },
                        );
                    }
                    if st.recent.len() > 50 {
                        st.recent.truncate(50);
                    }
                    st.push_log(msg);
                    drop(st);
                    c_qr.bump();
                }
            },
            {
                let c_prog = c.clone();
                move |prog| {
                    {
                        let mut st = c_prog.state.lock().unwrap();
                        st.active_transfer = prog;
                    }
                    c_prog.bump();
                }
            },
        )
        .await
        {
            Ok((srv, url)) => {
                {
                    let mut st = c.state.lock().unwrap();
                    st.qr_url = Some(url.clone());
                    st.push_log(format!("QR Drop ready: {url}"));
                }
                c.bump();
                Some(srv)
            }
            Err(e) => {
                c.log(format!("QR Drop server failed: {e:#}"));
                None
            }
        };

        {
            let mut st = c.state.lock().unwrap();
            st.receiver_addr = Some(display_addr);
            st.is_p2p = _p2p_ap.is_some() || classify_ip(display_addr.ip()) == TransportTier::DirectP2p;
            st.interfaces = ifaces.clone();
            st.push_log(format!(
                "Receiver listening on {display_addr} (mDNS _FC9F5ED42C8A._tcp.local.)"
            ));
        }
        c.bump();

        let direct_ap = _p2p_ap.as_ref().map(|ap| {
            let ap_ip = ifaces
                .iter()
                .find(|i| i.tier == TransportTier::DirectP2p)
                .map(|i| i.ip);
            DirectApConfig {
                ssid: ap.ssid.clone(),
                password: ap.password.clone(),
                ip: ap_ip,
            }
        });

        let sess_cfg = SessionConfig {
            device_name: cfg.device_name.clone(),
            device_type: DeviceType::Laptop,
            prefer_p2p: cfg.prefer_p2p,
            os_wifi_connect: false,
            direct_ap,
        };

        let mut last_iface_ips: Vec<Ipv4Addr> = ifaces.iter().map(|i| i.ip).collect();
        last_iface_ips.sort();

        let mut reannounce_tick = tokio::time::interval(Duration::from_secs(10));
        reannounce_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = reannounce_tick.tick() => {
                    let cur_ifaces = list_local_interfaces();
                    let mut cur_ips: Vec<Ipv4Addr> = cur_ifaces.iter().map(|i| i.ip).collect();
                    cur_ips.sort();
                    if cur_ips != last_iface_ips {
                        let new_adv: Vec<IpAddr> = cur_ifaces.iter().map(|i| IpAddr::V4(i.ip)).collect();
                        if let Ok(mut adv) = advertiser.lock() {
                            if let Err(e) = adv.update_ips(&new_adv) {
                                c.log(format!("mDNS interface update failed: {e}"));
                            } else {
                                c.log(format!("Interfaces changed; re-announced mDNS on {} IP(s)", new_adv.len()));
                            }
                        }
                        {
                            let mut st = c.state.lock().unwrap();
                            st.interfaces = cur_ifaces;
                        }
                        c.bump();
                        last_iface_ips = cur_ips;
                    } else if let Ok(adv) = advertiser.lock() {
                        adv.reannounce();
                    }
                }
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, peer)) => {
                            c.log(format!("Incoming TCP from {peer}"));
                            let c_in = c.clone();
                            let c_in_prog = c.clone();
                            let c_done = c.clone();
                            let out_dir = cfg.out_dir.clone();
                            let sess_clone = sess_cfg.clone();
                            tokio::spawn(async move {
                                let res = run_inbound_session_with_progress(
                                    stream,
                                    &out_dir,
                                    &sess_clone,
                                    None,
                                    move |rname, pin, summary| {
                                        let c_cons = c_in.clone();
                                        async move {
                                            let auto = {
                                                let st = c_cons.state.lock().unwrap();
                                                st.config.auto_accept
                                            };
                                            if auto {
                                                c_cons.log(format!(
                                                    "Auto-accepted '{rname}' [PIN {pin}]: {summary}"
                                                ));
                                                return true;
                                            }
                                            let (tx, rx) = oneshot::channel();
                                            {
                                                let mut st = c_cons.state.lock().unwrap();
                                                st.pending_consent = Some(PendingConsentState {
                                                    remote_name: rname.clone(),
                                                    pin: pin.clone(),
                                                    summary: summary.clone(),
                                                    responder: Some(tx),
                                                });
                                                st.push_log(format!(
                                                    "Incoming transfer from '{rname}' [PIN {pin}]: {summary}"
                                                ));
                                            }
                                            c_cons.bump();
                                            rx.await.unwrap_or(false)
                                        }
                                    },
                                    move |prog| {
                                        {
                                            let mut st = c_in_prog.state.lock().unwrap();
                                            st.active_transfer = Some(prog);
                                        }
                                        c_in_prog.bump();
                                    },
                                ).await;
                                match res {
                                    Ok(done) => {
                                        let mut st = c_done.state.lock().unwrap();
                                        st.active_transfer = None;
                                        for path in &done.files {
                                            let fname = path.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
                                            let size = std::fs::metadata(path).map(|m| human_bytes(m.len())).unwrap_or_default();
                                            st.recent.insert(0, RecentEntry {
                                                title: fname,
                                                subtitle: format!("Quick Share • {} • {}", done.remote_name, size),
                                                kind: "file".to_string(),
                                                value: path.to_string_lossy().to_string(),
                                            });
                                        }
                                        for t in &done.texts {
                                            let preview: String = t.chars().take(60).collect();
                                            st.recent.insert(0, RecentEntry {
                                                title: preview,
                                                subtitle: format!("Quick Share • {} • Text", done.remote_name),
                                                kind: "text".to_string(),
                                                value: t.clone(),
                                            });
                                        }
                                        if st.recent.len() > 50 {
                                            st.recent.truncate(50);
                                        }
                                        if let Some(ref perr) = done.partial_error {
                                            let wmsg = format!(
                                                "Partial transfer ({} file(s) saved): {}",
                                                done.files.len(),
                                                perr
                                            );
                                            st.last_warning = Some(wmsg.clone());
                                            st.push_log(wmsg);
                                        } else {
                                            st.push_log(format!(
                                                "Received from '{}' [PIN {}] (p2p={}): {} file(s), {} text(s)",
                                                done.remote_name, done.pin_code, done.upgraded_to_p2p, done.files.len(), done.texts.len()
                                            ));
                                        }
                                        drop(st);
                                        c_done.bump();
                                    }
                                    Err(e) => {
                                        {
                                            let mut st = c_done.state.lock().unwrap();
                                            st.active_transfer = None;
                                        }
                                        c_done.log(format!("Inbound error: {e:#}"));
                                    }
                                }
                            });
                        }
                        Err(e) => {
                            c.log(format!("Accept error: {e}"));
                            break;
                        }
                    }
                }
            }
        }

        if let Ok(adv) = advertiser.lock() {
            adv.stop();
        }
        {
            let mut st = c.state.lock().unwrap();
            st.running = false;
            st.receiver_addr = None;
            st.receiver_stop = None;
            st.is_p2p = false;
            st.p2p_ssid = None;
            st.p2p_pass = None;
            st.p2p_wifi_qr = None;
            st.qr_url = None;
            st.push_log("Receiver stopped.");
        }
        c.bump();
    });
}

async fn handle_http_conn(mut stream: TcpStream, ctx: DaemonCtx, expected_token: String) -> Result<()> {
    let mut reader = BufReader::new(&mut stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).await? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = request_line.trim().split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let method = parts[0].to_string();
    let full_path = parts[1].to_string();

    let mut content_length: usize = 0;
    let mut header_token = String::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if kl == "content-length" {
                content_length = val.parse().unwrap_or(0).min(2 * 1024 * 1024);
            } else if kl == "x-token" {
                header_token = val.to_string();
            }
        }
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).await?;
    }

    let (path, query) = full_path
        .split_once('?')
        .map(|(p, q)| (p.to_string(), q.to_string()))
        .unwrap_or((full_path, String::new()));

    let query_token = query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == "token")
        .map(|(_, v)| v.to_string())
        .unwrap_or_default();

    if header_token != expected_token && query_token != expected_token {
        write_http_resp(&mut stream, "401 Unauthorized", "text/plain", b"Unauthorized").await?;
        return Ok(());
    }

    match (method.as_str(), path.as_str()) {
        ("GET", "/api/state") => {
            let json = {
                let st = ctx.state.lock().unwrap();
                serialize_state_json(&st)
            };
            write_http_resp(&mut stream, "200 OK", "application/json; charset=utf-8", json.as_bytes()).await?;
        }
        ("GET", "/api/qr.bmp") => {
            let kind = query
                .split('&')
                .filter_map(|kv| kv.split_once('='))
                .find(|(k, _)| *k == "kind")
                .map(|(_, v)| v)
                .unwrap_or("drop");
            let data = {
                let st = ctx.state.lock().unwrap();
                if kind == "wifi" {
                    st.p2p_wifi_qr.clone()
                } else {
                    st.qr_url.clone()
                }
            };
            if let Some(payload) = data {
                if let Some(bmp) = render_qr_bmp(&payload) {
                    write_http_resp(&mut stream, "200 OK", "image/bmp", &bmp).await?;
                    return Ok(());
                }
            }
            write_http_resp(&mut stream, "404 Not Found", "text/plain", b"No QR").await?;
        }
        ("GET", "/api/events") => {
            let mut rx = ctx.ver_tx.subscribe();
            let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n";
            stream.write_all(hdr.as_bytes()).await?;
            let init_ver = *rx.borrow();
            stream
                .write_all(format!("data: {init_ver}\n\n").as_bytes())
                .await?;
            stream.flush().await?;
            while rx.changed().await.is_ok() {
                let v = *rx.borrow();
                if stream
                    .write_all(format!("data: {v}\n\n").as_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
                if stream.flush().await.is_err() {
                    break;
                }
            }
        }
        ("POST", "/api/receiver/start") => {
            start_receiver_task(&ctx);
            write_http_resp(&mut stream, "200 OK", "text/plain", b"OK").await?;
        }
        ("POST", "/api/receiver/stop") => {
            stop_receiver_task(&ctx);
            write_http_resp(&mut stream, "200 OK", "text/plain", b"OK").await?;
        }
        ("POST", "/api/scan") => {
            let already = {
                let mut st = ctx.state.lock().unwrap();
                if st.scanning {
                    true
                } else {
                    st.scanning = true;
                    st.push_log("Scanning nearby (BLE 0xFE2C wake + mDNS _FC9F5ED42C8A._tcp.local., 6s)...");
                    false
                }
            };
            if !already {
                ctx.bump();
                let c = ctx.clone();
                let c_part = ctx.clone();
                tokio::spawn(async move {
                    match discover_peers_streaming(Duration::from_secs(6), move |partial| {
                        {
                            let mut st = c_part.state.lock().unwrap();
                            st.peers = partial;
                        }
                        c_part.bump();
                    })
                    .await
                    {
                        Ok(list) => {
                            let mut st = c.state.lock().unwrap();
                            st.push_log(format!("Discovery found {} peer(s).", list.len()));
                            st.peers = list;
                            st.scanning = false;
                        }
                        Err(e) => {
                            let mut st = c.state.lock().unwrap();
                            st.push_log(format!("Discovery error: {e:#}"));
                            st.scanning = false;
                        }
                    }
                    c.bump();
                });
            }
            write_http_resp(&mut stream, "200 OK", "text/plain", b"OK").await?;
        }
        ("POST", "/api/files/set") => {
            let text = String::from_utf8_lossy(&body);
            let paths: Vec<PathBuf> = text
                .lines()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty())
                .map(PathBuf::from)
                .collect();
            *ctx.shared_qr_files.lock().unwrap() = paths.clone();
            {
                let mut st = ctx.state.lock().unwrap();
                st.queued_files = paths;
            }
            ctx.bump();
            write_http_resp(&mut stream, "200 OK", "text/plain", b"OK").await?;
        }
        ("POST", "/api/send/files") => {
            let target = String::from_utf8_lossy(&body).trim().to_string();
            start_outbound(&ctx, &target, None);
            write_http_resp(&mut stream, "200 OK", "text/plain", b"OK").await?;
        }
        ("POST", "/api/send/text") => {
            let raw = String::from_utf8_lossy(&body);
            let (target, txt) = raw.split_once('\n').unwrap_or((raw.trim(), ""));
            start_outbound(&ctx, target.trim(), Some(txt.to_string()));
            write_http_resp(&mut stream, "200 OK", "text/plain", b"OK").await?;
        }
        ("POST", "/api/consent") => {
            let decision = String::from_utf8_lossy(&body).trim().eq_ignore_ascii_case("accept");
            let responder = {
                let mut st = ctx.state.lock().unwrap();
                st.pending_consent.take().and_then(|mut c| c.responder.take())
            };
            if let Some(tx) = responder {
                let _ = tx.send(decision);
            }
            ctx.bump();
            write_http_resp(&mut stream, "200 OK", "text/plain", b"OK").await?;
        }
        ("POST", "/api/config") => {
            let raw = String::from_utf8_lossy(&body);
            let mut restart_receiver = false;
            {
                let mut st = ctx.state.lock().unwrap();
                let old_name = st.config.device_name.clone();
                let old_ap = st.config.p2p_ap_enabled;
                let old_startup = st.startup_enabled;
                for line in raw.lines() {
                    if let Some((k, v)) = line.split_once('=') {
                        let key = k.trim();
                        let val = v.trim();
                        match key {
                            "device_name" if !val.is_empty() => st.config.device_name = val.to_string(),
                            "light_mode" => st.config.light_mode = val == "true",
                            "prefer_p2p" => st.config.prefer_p2p = val == "true",
                            "p2p_ap_enabled" => st.config.p2p_ap_enabled = val == "true",
                            "os_wifi_connect" => st.config.os_wifi_connect = val == "true",
                            "auto_accept" => st.config.auto_accept = val == "true",
                            "close_to_tray" => st.config.close_to_tray = val == "true",
                            "out_dir" if !val.is_empty() => st.config.out_dir = PathBuf::from(val),
                            "startup_enabled" => st.startup_enabled = val == "true",
                            _ => {}
                        }
                    }
                }
                let _ = st.config.save();
                if st.startup_enabled != old_startup {
                    let _ = set_windows_startup(st.startup_enabled);
                }
                if (st.config.device_name != old_name || st.config.p2p_ap_enabled != old_ap)
                    && st.receiver_stop.is_some()
                {
                    restart_receiver = true;
                }
            }
            if restart_receiver {
                stop_receiver_task(&ctx);
                tokio::time::sleep(Duration::from_millis(200)).await;
                start_receiver_task(&ctx);
            } else {
                ctx.bump();
            }
            write_http_resp(&mut stream, "200 OK", "text/plain", b"OK").await?;
        }
        ("POST", "/api/interfaces/refresh") => {
            {
                let mut st = ctx.state.lock().unwrap();
                st.interfaces = list_local_interfaces();
            }
            ctx.bump();
            write_http_resp(&mut stream, "200 OK", "text/plain", b"OK").await?;
        }
        ("POST", "/api/logs/clear") => {
            {
                let mut st = ctx.state.lock().unwrap();
                st.logs.clear();
            }
            ctx.bump();
            write_http_resp(&mut stream, "200 OK", "text/plain", b"OK").await?;
        }
        ("POST", "/api/shutdown") => {
            write_http_resp(&mut stream, "200 OK", "text/plain", b"BYE").await?;
            let tx = {
                let mut st = ctx.state.lock().unwrap();
                st.shutdown_tx.take()
            };
            if let Some(tx) = tx {
                let _ = tx.send(true);
            }
        }
        _ => {
            write_http_resp(&mut stream, "404 Not Found", "text/plain", b"Not Found").await?;
        }
    }
    Ok(())
}

fn start_outbound(ctx: &DaemonCtx, target: &str, text_payload: Option<String>) {
    let Ok(addr) = target.parse::<SocketAddr>() else {
        ctx.log("Invalid target address. Select a peer or enter IP:port.");
        return;
    };
    let (payload, sess_cfg) = {
        let mut st = ctx.state.lock().unwrap();
        if st.sending {
            return;
        }
        let pl = if let Some(t) = text_payload {
            OutboundPayload::Text(t)
        } else {
            if st.queued_files.is_empty() {
                return;
            }
            OutboundPayload::Files(st.queued_files.clone())
        };
        st.sending = true;
        st.send_stage = Some(format!("Connecting to {addr}..."));
        st.push_log(format!("Connecting to {addr}..."));
        let sc = SessionConfig {
            device_name: st.config.device_name.clone(),
            device_type: DeviceType::Laptop,
            prefer_p2p: st.config.prefer_p2p,
            os_wifi_connect: st.config.os_wifi_connect,
            direct_ap: None,
        };
        (pl, sc)
    };
    ctx.bump();

    struct SendingGuard {
        ctx: DaemonCtx,
    }
    impl Drop for SendingGuard {
        fn drop(&mut self) {
            let mut st = self
                .ctx
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            st.sending = false;
            st.send_stage = None;
            st.active_transfer = None;
            drop(st);
            self.ctx.bump();
        }
    }

    let c = ctx.clone();
    tokio::spawn(async move {
        let _sending_guard = SendingGuard { ctx: c.clone() };
        let c_log = c.clone();
        let c_prog = c.clone();
        let res = run_outbound_session_with_progress(
            addr,
            payload,
            &sess_cfg,
            move |stage| {
                {
                    let mut st = c_log.state.lock().unwrap();
                    st.send_stage = Some(stage.clone());
                    st.push_log(stage);
                }
                c_log.bump();
            },
            move |prog| {
                {
                    let mut st = c_prog.state.lock().unwrap();
                    st.active_transfer = Some(prog);
                }
                c_prog.bump();
            },
        )
        .await;
        {
            let mut st = c.state.lock().unwrap();
            match res {
                Ok(sent) => st.push_log(format!(
                    "Sent {} to {} [PIN {}] (p2p={})",
                    human_bytes(sent.bytes_sent),
                    sent.remote_name,
                    sent.pin_code,
                    sent.upgraded_to_p2p
                )),
                Err(e) => st.push_log(format!("Send failed: {e:#}")),
            }
        }
    });
}

async fn write_http_resp(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> Result<()> {
    let hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(hdr.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_opt_str(opt: Option<&str>) -> String {
    match opt {
        Some(s) => json_str(s),
        None => "null".to_string(),
    }
}

fn serialize_state_json(st: &DaemonState) -> String {
    let mut out = String::with_capacity(4096);
    out.push('{');
    out.push_str(&format!("\"version\":{},", st.version));
    out.push_str(&format!("\"running\":{},", st.running));
    let addr_s = st.receiver_addr.map(|a| a.to_string());
    out.push_str(&format!("\"receiver_addr\":{},", json_opt_str(addr_s.as_deref())));
    out.push_str(&format!("\"is_p2p\":{},", st.is_p2p));
    out.push_str(&format!("\"p2p_ssid\":{},", json_opt_str(st.p2p_ssid.as_deref())));
    out.push_str(&format!("\"p2p_pass\":{},", json_opt_str(st.p2p_pass.as_deref())));
    out.push_str(&format!("\"qr_url\":{},", json_opt_str(st.qr_url.as_deref())));
    out.push_str(&format!("\"scanning\":{},", st.scanning));
    out.push_str(&format!("\"sending\":{},", st.sending));
    out.push_str(&format!("\"send_stage\":{},", json_opt_str(st.send_stage.as_deref())));
    out.push_str(&format!("\"last_warning\":{},", json_opt_str(st.last_warning.as_deref())));
    out.push_str(&format!("\"startup_enabled\":{},", st.startup_enabled));

    out.push_str("\"config\":{");
    out.push_str(&format!("\"device_name\":{},", json_str(&st.config.device_name)));
    out.push_str(&format!("\"light_mode\":{},", st.config.light_mode));
    out.push_str(&format!("\"prefer_p2p\":{},", st.config.prefer_p2p));
    out.push_str(&format!("\"p2p_ap_enabled\":{},", st.config.p2p_ap_enabled));
    out.push_str(&format!("\"os_wifi_connect\":{},", st.config.os_wifi_connect));
    out.push_str(&format!("\"auto_accept\":{},", st.config.auto_accept));
    out.push_str(&format!("\"close_to_tray\":{},", st.config.close_to_tray));
    out.push_str(&format!(
        "\"out_dir\":{}",
        json_str(&st.config.out_dir.to_string_lossy())
    ));
    out.push_str("},");

    if let Some(c) = &st.pending_consent {
        out.push_str(&format!(
            "\"pending_consent\":{{\"remote_name\":{},\"pin\":{},\"summary\":{}}},",
            json_str(&c.remote_name),
            json_str(&c.pin),
            json_str(&c.summary)
        ));
    } else {
        out.push_str("\"pending_consent\":null,");
    }

    if let Some(t) = &st.active_transfer {
        let pct = if t.total_bytes > 0 {
            ((t.bytes_done as f64 / t.total_bytes as f64) * 100.0).min(100.0)
        } else {
            0.0
        };
        out.push_str(&format!(
            "\"active_transfer\":{{\"direction\":{},\"file_name\":{},\"peer_name\":{},\"bytes_done\":{},\"total_bytes\":{},\"bytes_done_human\":{},\"total_bytes_human\":{},\"percent\":{:.1},\"speed_bps\":{:.1},\"speed_human\":{},\"eta_secs\":{:.1}}},",
            json_str(&t.direction),
            json_str(&t.file_name),
            json_str(&t.peer_name),
            t.bytes_done,
            t.total_bytes,
            json_str(&human_bytes(t.bytes_done)),
            json_str(&human_bytes(t.total_bytes)),
            pct,
            t.speed_bps,
            json_str(&format_speed(t.speed_bps)),
            t.eta_secs,
        ));
    } else {
        out.push_str("\"active_transfer\":null,");
    }

    out.push_str("\"peers\":[");
    for (i, p) in st.peers.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let addr = p.best_addr().map(|a| a.to_string()).unwrap_or_default();
        let tier = match p.best_tier {
            TransportTier::DirectP2p => "DirectP2p",
            TransportTier::WifiLan => "WifiLan",
            TransportTier::Other => "Other",
        };
        out.push_str(&format!(
            "{{\"name\":{},\"device_type\":{},\"addr\":{},\"tier\":{}}}",
            json_str(&p.name),
            json_str(&format!("{:?}", p.device_type)),
            json_str(&addr),
            json_str(tier)
        ));
    }
    out.push_str("],");

    out.push_str("\"queued_files\":[");
    for (i, path) in st.queued_files.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let name = path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| path.display().to_string());
        let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        out.push_str(&format!(
            "{{\"path\":{},\"name\":{},\"size\":{},\"size_human\":{}}}",
            json_str(&path.to_string_lossy()),
            json_str(&name),
            size,
            json_str(&human_bytes(size))
        ));
    }
    out.push_str("],");

    out.push_str("\"recent\":[");
    for (i, r) in st.recent.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"title\":{},\"subtitle\":{},\"kind\":{},\"value\":{}}}",
            json_str(&r.title),
            json_str(&r.subtitle),
            json_str(&r.kind),
            json_str(&r.value)
        ));
    }
    out.push_str("],");

    out.push_str("\"interfaces\":[");
    for (i, iface) in st.interfaces.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let tier = match iface.tier {
            TransportTier::DirectP2p => "DirectP2p",
            TransportTier::WifiLan => "WifiLan",
            TransportTier::Other => "Other",
        };
        out.push_str(&format!(
            "{{\"ip\":{},\"name\":{},\"tier\":{}}}",
            json_str(&iface.ip.to_string()),
            json_str(&iface.name),
            json_str(tier)
        ));
    }
    out.push_str("],");

    out.push_str("\"logs\":[");
    let start = st.logs.len().saturating_sub(200);
    for (i, l) in st.logs[start..].iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json_str(l));
    }
    out.push_str("]}");
    out
}

fn render_qr_bmp(data: &str) -> Option<Vec<u8>> {
    let code = qrcode::QrCode::new(data.as_bytes()).ok()?;
    let w = code.width();
    let quiet = 2usize;
    let dim = w + quiet * 2;
    let row_stride = (dim * 3).div_ceil(4) * 4;
    let pixel_bytes = row_stride * dim;
    let file_size = 54 + pixel_bytes;

    let mut bmp = Vec::with_capacity(file_size);
    bmp.extend_from_slice(b"BM");
    bmp.extend_from_slice(&(file_size as u32).to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&54u32.to_le_bytes());
    bmp.extend_from_slice(&40u32.to_le_bytes());
    bmp.extend_from_slice(&(dim as i32).to_le_bytes());
    bmp.extend_from_slice(&(dim as i32).to_le_bytes());
    bmp.extend_from_slice(&1u16.to_le_bytes());
    bmp.extend_from_slice(&24u16.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&(pixel_bytes as u32).to_le_bytes());
    bmp.extend_from_slice(&2835u32.to_le_bytes());
    bmp.extend_from_slice(&2835u32.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());

    for row in (0..dim).rev() {
        let mut written = 0usize;
        for col in 0..dim {
            let dark = if row >= quiet && row < quiet + w && col >= quiet && col < quiet + w {
                code[(col - quiet, row - quiet)] == qrcode::Color::Dark
            } else {
                false
            };
            let v = if dark { 0u8 } else { 255u8 };
            bmp.push(v);
            bmp.push(v);
            bmp.push(v);
            written += 3;
        }
        while written < row_stride {
            bmp.push(0);
            written += 1;
        }
    }
    Some(bmp)
}

fn format_speed(bps: f64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    if bps >= MB {
        format!("{:.1} MB/s", bps / MB)
    } else if bps >= KB {
        format!("{:.0} KB/s", bps / KB)
    } else {
        format!("{:.0} B/s", bps)
    }
}

fn human_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(target_os = "windows")]
fn ensure_windows_firewall_rule() -> Option<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    const RULE_NAME: &str = "QuickShare-RS";

    let exe = std::env::current_exe().ok()?;
    let exe_str = exe.to_string_lossy().to_string();

    let show = std::process::Command::new("netsh")
        .args(["advfirewall", "firewall", "show", "rule", &format!("name={RULE_NAME}"), "verbose"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    if let Ok(out) = show {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
            if text.contains(&exe_str.to_ascii_lowercase()) {
                return None;
            }
            let _ = std::process::Command::new("netsh")
                .args(["advfirewall", "firewall", "delete", "rule", &format!("name={RULE_NAME}")])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }
    }

    let add = std::process::Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={RULE_NAME}"),
            "dir=in",
            "action=allow",
            &format!("program={exe_str}"),
            "enable=yes",
            "profile=private,domain",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    match add {
        Ok(out) if out.status.success() => {
            Some(format!("Added Windows Firewall inbound rule for {exe_str}"))
        }
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let detail = if err.is_empty() { stdout } else { err };
            Some(format!(
                "Windows Firewall rule not added (run as Administrator if blocked): {detail}"
            ))
        }
        Err(e) => Some(format!("Windows Firewall check failed: {e}")),
    }
}

#[cfg(not(target_os = "windows"))]
fn ensure_windows_firewall_rule() -> Option<String> {
    None
}
