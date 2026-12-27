use std::collections::HashMap;
use std::io::SeekFrom;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use prost::Message;
use rand::{Rng, RngCore};
use tokio::fs::{self, File};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info, warn};

use crate::crypto::{SecureChannel, Ukey2ClientHandshake, Ukey2ServerHandshake};
use crate::mdns::{encode_endpoint_info_bytes, parse_endpoint_info_bytes, DeviceType};
use crate::p2p::{
    build_medium_metadata, build_p2p_socket_upgrade_frame, build_upgrade_frame_for_ap,
    classify_ip, extract_upgrade_candidate, is_allowed_upgrade_addr, list_local_interfaces,
    plan_direct_upgrade, preferred_local_ip_for_peer, preferred_mediums, try_join_p2p_wifi,
    DirectApConfig, TransportTier,
};
use crate::wifi_direct::WiFiDirectAp;
use crate::proto::offline::{
    BandwidthUpgradeNegotiationFrame, BwuEventType, ClientIntroduction, ClientIntroductionAck,
    ConnectionRequestFrame, ConnectionResponseFrame, ControlEventType, ControlMessage,
    DisconnectionFrame, KeepAliveFrame, OfflineFrame, OfflineFrameType, OfflineV1Frame,
    OfflineVersion, OsInfo, OsType, PacketType, PayloadChunk, PayloadHeader, PayloadTransferFrame,
    PayloadType, ResponseStatus, SafeToClosePriorChannel, UpgradePathInfo, CHUNK_FLAG_LAST,
};
use crate::proto::sharing::{
    FileMetadata, FileType, IntroductionFrame, PairedKeyEncryptionFrame, PairedKeyResultFrame,
    PairedKeyResultStatus, SharingConnectionResponseFrame, SharingFrame, SharingFrameType,
    SharingResponseStatus, SharingV1Frame, SharingVersion, TextMetadata, TextType,
};

const MAX_FRAME_LEN: usize = 5 * 1024 * 1024;
const FILE_CHUNK_SIZE: usize = 512 * 1024;
const PAYLOAD_ACK_INTERVAL: u64 = 8 * 1024 * 1024;
const DEFAULT_KEEPALIVE_INTERVAL_MS: u64 = 5000;
const DEFAULT_KEEPALIVE_TIMEOUT_MS: u64 = 120_000;
pub const IDLE_READ_TIMEOUT: Duration = Duration::from_secs(120);
pub const DEFAULT_SESSION_TIMEOUT: Duration = Duration::from_secs(7200);

#[derive(Debug, Clone)]
pub struct SessionConfig {
    pub device_name: String,
    pub device_type: DeviceType,
    pub prefer_p2p: bool,
    pub os_wifi_connect: bool,
    pub direct_ap: Option<DirectApConfig>,
    pub lazy_p2p_ap: bool,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            device_name: "quickshare-rs".to_string(),
            device_type: DeviceType::Laptop,
            prefer_p2p: true,
            os_wifi_connect: false,
            direct_ap: None,
            lazy_p2p_ap: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ReceivedTransfer {
    pub remote_name: String,
    pub remote_type: DeviceType,
    pub pin_code: String,
    pub files: Vec<PathBuf>,
    pub texts: Vec<String>,
    pub upgraded_to_p2p: bool,
    pub partial_error: Option<String>,
}

#[derive(Debug, Clone)]
pub enum OutboundPayload {
    Files(Vec<PathBuf>),
    Text(String),
}

#[derive(Debug, Clone)]
pub struct SentTransfer {
    pub remote_name: String,
    pub pin_code: String,
    pub bytes_sent: u64,
    pub upgraded_to_p2p: bool,
}

#[derive(Debug, Clone)]
pub struct TransferProgress {
    pub direction: String, // "send" | "receive"
    pub file_name: String,
    pub peer_name: String,
    pub bytes_done: u64,
    pub total_bytes: u64,
    pub speed_bps: f64,
    pub eta_secs: f64,
}

pub fn make_progress(
    direction: &str,
    file_name: &str,
    peer_name: &str,
    bytes_done: u64,
    total_bytes: u64,
    started: Instant,
) -> TransferProgress {
    let elapsed = started.elapsed().as_secs_f64().max(0.001);
    let speed_bps = bytes_done as f64 / elapsed;
    let eta_secs = if speed_bps > 1.0 && total_bytes > bytes_done {
        (total_bytes - bytes_done) as f64 / speed_bps
    } else {
        0.0
    };
    TransferProgress {
        direction: direction.to_string(),
        file_name: file_name.to_string(),
        peer_name: peer_name.to_string(),
        bytes_done,
        total_bytes,
        speed_bps,
        eta_secs,
    }
}

#[derive(Debug)]
struct IncomingFile {
    path: PathBuf,
    part_path: PathBuf,
    file: Option<File>,
    expected_size: Option<u64>,
    received: u64,
    last_acked: u64,
}

/// Ensures any registered `.part` files are deleted even if the session future
/// is cancelled/dropped by `tokio::time::timeout`.
#[derive(Clone, Default)]
struct PartFileCleanupGuard {
    paths: Arc<StdMutex<Vec<PathBuf>>>,
}

impl PartFileCleanupGuard {
    fn register(&self, path: PathBuf) {
        if let Ok(mut list) = self.paths.lock() {
            if !list.contains(&path) {
                list.push(path);
            }
        }
    }

    fn unregister(&self, path: &Path) {
        if let Ok(mut list) = self.paths.lock() {
            list.retain(|p| p != path);
        }
    }
}

impl Drop for PartFileCleanupGuard {
    fn drop(&mut self) {
        if Arc::strong_count(&self.paths) == 1 {
            if let Ok(mut list) = self.paths.lock() {
                for p in list.drain(..) {
                    let _ = std::fs::remove_file(&p);
                }
            }
        }
    }
}

/// Tracks optional outbound payload acknowledgements (`PAYLOAD_ACK` and
/// deprecated `CONTROL/PAYLOAD_RECEIVED_ACK`) without requiring them for completion.
#[derive(Debug, Default)]
pub(crate) struct OutboundAckTracker {
    pending_acks: HashMap<i64, u64>,
    peer_error: Option<String>,
}

impl OutboundAckTracker {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn track(&mut self, pid: i64, size: u64) {
        self.pending_acks.insert(pid, size);
    }

    pub(crate) fn handle_payload_transfer(&mut self, pt: &PayloadTransferFrame) {
        let pkt_type = PacketType::try_from(pt.packet_type.unwrap_or(0));
        match pkt_type {
            Ok(PacketType::PayloadAck) => {
                let pid = pt
                    .payload_header
                    .as_ref()
                    .and_then(|h| h.id)
                    .unwrap_or(0);
                self.pending_acks.remove(&pid);
            }
            Ok(PacketType::Control) => {
                if let Some(cm) = pt.control_message.as_ref() {
                    match ControlEventType::try_from(cm.event.unwrap_or(0)) {
                        Ok(ControlEventType::PayloadReceivedAck) => {
                            let pid = pt
                                .payload_header
                                .as_ref()
                                .and_then(|h| h.id)
                                .unwrap_or(0);
                            let ack_off = cm.offset.unwrap_or(0).max(0) as u64;
                            if self
                                .pending_acks
                                .get(&pid)
                                .copied()
                                .is_some_and(|exp| ack_off >= exp)
                            {
                                self.pending_acks.remove(&pid);
                            }
                        }
                        Ok(ControlEventType::PayloadError) => {
                            self.peer_error = Some("Peer reported PayloadError".to_string());
                        }
                        Ok(ControlEventType::PayloadCanceled) => {
                            self.peer_error = Some("Peer reported PayloadCanceled".to_string());
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    #[cfg(test)]
    pub(crate) fn is_pending_empty(&self) -> bool {
        self.pending_acks.is_empty()
    }

    pub(crate) fn finish(&mut self, all_bytes_written: bool) -> Result<()> {
        self.pending_acks.clear();
        if let Some(err) = self.peer_error.take() {
            bail!("{err}");
        }
        if !all_bytes_written {
            bail!("Transfer incomplete: not all payload bytes were written");
        }
        Ok(())
    }
}

impl Drop for OutboundAckTracker {
    fn drop(&mut self) {
        self.pending_acks.clear();
    }
}

fn make_part_path(dest: &Path) -> PathBuf {
    let mut os = dest.as_os_str().to_os_string();
    os.push(".part");
    PathBuf::from(os)
}

async fn cleanup_part_files(
    files_map: &mut HashMap<i64, IncomingFile>,
    part_guard: &PartFileCleanupGuard,
) {
    for (_, mut inc) in files_map.drain() {
        drop(inc.file.take());
        let _ = fs::remove_file(&inc.part_path).await;
        part_guard.unregister(&inc.part_path);
    }
}

/// Read a 4-byte big-endian length-prefixed frame.
pub async fn read_frame(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_LEN {
        bail!("Invalid frame length: {len}");
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

/// Read a frame with an idle read timeout.
pub async fn read_frame_timed(stream: &mut TcpStream, timeout: Duration) -> Result<Vec<u8>> {
    tokio::time::timeout(timeout, read_frame(stream))
        .await
        .map_err(|_| anyhow!("Frame read timed out after {}s", timeout.as_secs()))?
}

/// Cancel-safe length-prefixed frame reader for use inside `tokio::select!`.
/// Buffered bytes are retained across cancelled polls so keepalives or timers
/// never corrupt an in-flight frame.
pub struct FrameReader {
    buf: Vec<u8>,
}

impl FrameReader {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(64 * 1024),
        }
    }

    pub fn clear(&mut self) {
        self.buf.clear();
    }

    pub async fn next_frame(&mut self, stream: &mut TcpStream) -> Result<Vec<u8>> {
        loop {
            if self.buf.len() >= 4 {
                let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]])
                    as usize;
                if len == 0 || len > MAX_FRAME_LEN {
                    bail!("Invalid frame length: {len}");
                }
                if self.buf.len() >= 4 + len {
                    let frame = self.buf[4..4 + len].to_vec();
                    self.buf.drain(0..4 + len);
                    return Ok(frame);
                }
                self.buf.reserve((4 + len).saturating_sub(self.buf.len()));
            }
            let n = stream.read_buf(&mut self.buf).await?;
            if n == 0 {
                bail!("early eof");
            }
        }
    }

    pub async fn next_frame_timed(
        &mut self,
        stream: &mut TcpStream,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        tokio::time::timeout(timeout, self.next_frame(stream))
            .await
            .map_err(|_| anyhow!("Frame read timed out after {}s", timeout.as_secs()))?
    }
}

impl Default for FrameReader {
    fn default() -> Self {
        Self::new()
    }
}

/// Write a 4-byte big-endian length-prefixed frame.
pub async fn write_frame(stream: &mut TcpStream, data: &[u8]) -> Result<()> {
    let len = u32::try_from(data.len()).context("frame too large")?;
    let mut out = Vec::with_capacity(4 + data.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    stream.write_all(&out).await?;
    stream.flush().await?;
    Ok(())
}

async fn send_encrypted_offline(
    stream: &mut TcpStream,
    ch: &mut SecureChannel,
    frame: &OfflineFrame,
) -> Result<()> {
    let raw = ch.encrypt_frame(frame)?;
    write_frame(stream, &raw).await
}

async fn send_sharing_frame(
    stream: &mut TcpStream,
    ch: &mut SecureChannel,
    sharing: &SharingFrame,
) -> Result<()> {
    let data = sharing.encode_to_vec();
    let payload_id: i64 = rand::thread_rng().r#gen();
    let total = data.len() as i64;
    let header = PayloadHeader {
        id: Some(payload_id),
        r#type: Some(PayloadType::Bytes as i32),
        total_size: Some(total),
        is_sensitive: Some(false),
        ..Default::default()
    };

    let data_frame = OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::PayloadTransfer as i32),
            payload_transfer: Some(PayloadTransferFrame {
                packet_type: Some(PacketType::Data as i32),
                payload_header: Some(header.clone()),
                payload_chunk: Some(PayloadChunk {
                    flags: Some(0),
                    offset: Some(0),
                    body: Some(data),
                    index: None,
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    send_encrypted_offline(stream, ch, &data_frame).await?;

    let last_frame = OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::PayloadTransfer as i32),
            payload_transfer: Some(PayloadTransferFrame {
                packet_type: Some(PacketType::Data as i32),
                payload_header: Some(header),
                payload_chunk: Some(PayloadChunk {
                    flags: Some(CHUNK_FLAG_LAST),
                    offset: Some(total),
                    body: Some(Vec::new()),
                    index: None,
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    send_encrypted_offline(stream, ch, &last_frame).await
}

fn current_os_type() -> i32 {
    #[cfg(target_os = "windows")]
    {
        OsType::Windows as i32
    }
    #[cfg(target_os = "macos")]
    {
        OsType::Apple as i32
    }
    #[cfg(target_os = "linux")]
    {
        OsType::Linux as i32
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        OsType::UnknownOsType as i32
    }
}

fn make_keepalive_ping() -> OfflineFrame {
    OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::KeepAlive as i32),
            keep_alive: Some(KeepAliveFrame {
                ack: Some(false),
                timeout_millis: None,
            }),
            ..Default::default()
        }),
    }
}

fn negotiate_keepalive_durations(
    interval_ms: Option<i32>,
    timeout_ms: Option<i32>,
) -> (Duration, Duration) {
    let interval = interval_ms
        .filter(|&v| v > 0)
        .map(|v| (v as u64).clamp(1000, 60_000))
        .unwrap_or(DEFAULT_KEEPALIVE_INTERVAL_MS);
    let timeout = timeout_ms
        .filter(|&v| v > 0)
        .map(|v| (v as u64).clamp(5000, 300_000))
        .unwrap_or(DEFAULT_KEEPALIVE_TIMEOUT_MS)
        .max(interval.saturating_mul(2));
    (
        Duration::from_millis(interval),
        Duration::from_millis(timeout),
    )
}

fn make_keepalive_ack() -> OfflineFrame {
    OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::KeepAlive as i32),
            keep_alive: Some(KeepAliveFrame {
                ack: Some(true),
                timeout_millis: None,
            }),
            ..Default::default()
        }),
    }
}

fn make_disconnection_request() -> OfflineFrame {
    OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::Disconnection as i32),
            disconnection: Some(DisconnectionFrame {
                request_safe_to_disconnect: Some(true),
                ack_safe_to_disconnect: Some(false),
            }),
            ..Default::default()
        }),
    }
}

fn make_disconnection_ack() -> OfflineFrame {
    OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::Disconnection as i32),
            disconnection: Some(DisconnectionFrame {
                request_safe_to_disconnect: Some(false),
                ack_safe_to_disconnect: Some(true),
            }),
            ..Default::default()
        }),
    }
}

fn make_payload_received_ack(header: &PayloadHeader, offset: i64) -> OfflineFrame {
    OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::PayloadTransfer as i32),
            payload_transfer: Some(PayloadTransferFrame {
                packet_type: Some(PacketType::Control as i32),
                payload_header: Some(header.clone()),
                payload_chunk: None,
                control_message: Some(ControlMessage {
                    event: Some(ControlEventType::PayloadReceivedAck as i32),
                    offset: Some(offset),
                }),
            }),
            ..Default::default()
        }),
    }
}

fn make_payload_error(header: &PayloadHeader, offset: i64) -> OfflineFrame {
    OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::PayloadTransfer as i32),
            payload_transfer: Some(PayloadTransferFrame {
                packet_type: Some(PacketType::Control as i32),
                payload_header: Some(header.clone()),
                payload_chunk: None,
                control_message: Some(ControlMessage {
                    event: Some(ControlEventType::PayloadError as i32),
                    offset: Some(offset),
                }),
            }),
            ..Default::default()
        }),
    }
}

async fn initiate_disconnection(stream: &mut TcpStream, channel: &mut SecureChannel) {
    let _ = send_encrypted_offline(stream, channel, &make_disconnection_request()).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, read_frame(stream)).await {
            Ok(Ok(raw)) => {
                if let Ok(offline) = channel.decrypt_frame(&raw) {
                    if let Some(v1) = offline.v1 {
                        match OfflineFrameType::try_from(v1.r#type.unwrap_or(0)) {
                            Ok(OfflineFrameType::KeepAlive) => {
                                if !v1.keep_alive.and_then(|k| k.ack).unwrap_or(false) {
                                    let _ = send_encrypted_offline(
                                        stream,
                                        channel,
                                        &make_keepalive_ack(),
                                    )
                                    .await;
                                }
                            }
                            Ok(OfflineFrameType::Disconnection) => {
                                if v1
                                    .disconnection
                                    .as_ref()
                                    .and_then(|d| d.ack_safe_to_disconnect)
                                    .unwrap_or(false)
                                {
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => break,
        }
    }
}

fn make_bwu_last_write() -> OfflineFrame {
    OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::BandwidthUpgradeNegotiation as i32),
            bandwidth_upgrade_negotiation: Some(BandwidthUpgradeNegotiationFrame {
                event_type: Some(BwuEventType::LastWriteToPriorChannel as i32),
                ..Default::default()
            }),
            ..Default::default()
        }),
    }
}

fn make_bwu_safe_to_close() -> OfflineFrame {
    OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::BandwidthUpgradeNegotiation as i32),
            bandwidth_upgrade_negotiation: Some(BandwidthUpgradeNegotiationFrame {
                event_type: Some(BwuEventType::SafeToClosePriorChannel as i32),
                safe_to_close_prior_channel: Some(SafeToClosePriorChannel {
                    sta_frequency: Some(5180),
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
    }
}

fn make_bwu_upgrade_failure(upgrade_path_info: Option<UpgradePathInfo>) -> OfflineFrame {
    OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::BandwidthUpgradeNegotiation as i32),
            bandwidth_upgrade_negotiation: Some(BandwidthUpgradeNegotiationFrame {
                event_type: Some(BwuEventType::UpgradeFailure as i32),
                upgrade_path_info,
                ..Default::default()
            }),
            ..Default::default()
        }),
    }
}

/// Handle an inbound Quick Share receiver session over `stream`.
/// `consent_fn` is called with `(remote_name, pin_code, summary)` and returns `true` to accept.
pub async fn run_inbound_session<F>(
    stream: TcpStream,
    out_dir: &Path,
    cfg: &SessionConfig,
    p2p_upgrade_bind: Option<SocketAddr>,
    mut consent_fn: F,
) -> Result<ReceivedTransfer>
where
    F: FnMut(&str, &str, &str) -> bool,
{
    run_inbound_session_async(stream, out_dir, cfg, p2p_upgrade_bind, |r, p, s| {
        let accepted = consent_fn(&r, &p, &s);
        async move { accepted }
    })
    .await
}

/// Async-consent variant of `run_inbound_session` for GUI / channel-driven approval.
pub async fn run_inbound_session_async<F, Fut>(
    stream: TcpStream,
    out_dir: &Path,
    cfg: &SessionConfig,
    p2p_upgrade_bind: Option<SocketAddr>,
    consent_fn: F,
) -> Result<ReceivedTransfer>
where
    F: FnMut(String, String, String) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    run_inbound_session_with_progress(stream, out_dir, cfg, p2p_upgrade_bind, consent_fn, |_| {})
        .await
}

/// Async-consent inbound session with throttled live `TransferProgress` callbacks.
pub async fn run_inbound_session_with_progress<F, Fut, P>(
    stream: TcpStream,
    out_dir: &Path,
    cfg: &SessionConfig,
    p2p_upgrade_bind: Option<SocketAddr>,
    consent_fn: F,
    progress_fn: P,
) -> Result<ReceivedTransfer>
where
    F: FnMut(String, String, String) -> Fut,
    Fut: std::future::Future<Output = bool>,
    P: FnMut(TransferProgress),
{
    let part_guard = PartFileCleanupGuard::default();
    let res = tokio::time::timeout(
        DEFAULT_SESSION_TIMEOUT,
        run_inbound_session_inner(
            stream,
            out_dir,
            cfg,
            p2p_upgrade_bind,
            consent_fn,
            progress_fn,
            part_guard.clone(),
        ),
    )
    .await;
    match res {
        Ok(inner) => inner,
        Err(_) => {
            drop(part_guard);
            bail!(
                "Inbound session exceeded overall {}s deadline",
                DEFAULT_SESSION_TIMEOUT.as_secs()
            );
        }
    }
}

async fn run_inbound_session_inner<F, Fut, P>(
    mut stream: TcpStream,
    out_dir: &Path,
    cfg: &SessionConfig,
    p2p_upgrade_bind: Option<SocketAddr>,
    mut consent_fn: F,
    mut progress_fn: P,
    part_guard: PartFileCleanupGuard,
) -> Result<ReceivedTransfer>
where
    F: FnMut(String, String, String) -> Fut,
    Fut: std::future::Future<Output = bool>,
    P: FnMut(TransferProgress),
{
    fs::create_dir_all(out_dir).await?;
    let local_endpoint_id: String = rand::thread_rng()
        .sample_iter(&rand::distributions::Alphanumeric)
        .take(4)
        .map(char::from)
        .collect();

    // 1. Read ConnectionRequestFrame
    let req_bytes = read_frame_timed(&mut stream, IDLE_READ_TIMEOUT)
        .await
        .context("[stage: inbound ConnectionRequest]")?;
    let req_frame = OfflineFrame::decode(req_bytes.as_slice()).context("decode ConnectionRequest")?;
    let conn_req = req_frame
        .v1
        .and_then(|v| v.connection_request)
        .ok_or_else(|| anyhow!("Missing ConnectionRequestFrame"))?;
    let peer_endpoint_id = conn_req.endpoint_id.clone();
    let peer_mediums = conn_req.mediums.clone();
    let (ka_interval, ka_timeout) = negotiate_keepalive_durations(
        conn_req.keep_alive_interval_millis,
        conn_req.keep_alive_timeout_millis,
    );
    let ka_timeout = ka_timeout.max(IDLE_READ_TIMEOUT);
    let (remote_type, remote_name) = conn_req
        .endpoint_info
        .as_deref()
        .and_then(|b| parse_endpoint_info_bytes(b).ok())
        .unwrap_or((
            DeviceType::Unknown,
            conn_req
                .endpoint_name
                .clone()
                .unwrap_or_else(|| "Unknown".to_string()),
        ));
    info!(
        "Inbound connection from '{}' ({:?}) via {:?}",
        remote_name,
        remote_type,
        stream.peer_addr().ok()
    );

    // 2. UKEY2 handshake (Server side)
    let client_init_bytes = read_frame_timed(&mut stream, IDLE_READ_TIMEOUT)
        .await
        .context("[stage: inbound UKEY2 ClientInit]")?;
    let (server_hs, server_init_bytes) = match Ukey2ServerHandshake::accept_client_init(&client_init_bytes)
    {
        Ok(ok) => ok,
        Err(alert) => {
            let _ = write_frame(&mut stream, &alert).await;
            bail!("[stage: inbound UKEY2] ClientInit rejected");
        }
    };
    write_frame(&mut stream, &server_init_bytes)
        .await
        .context("[stage: inbound UKEY2 ServerInit]")?;

    let client_finish_bytes = read_frame_timed(&mut stream, IDLE_READ_TIMEOUT)
        .await
        .context("[stage: inbound UKEY2 ClientFinish]")?;
    let mut channel = server_hs
        .finish(&client_finish_bytes)
        .context("[stage: inbound UKEY2 finish]")?;
    let pin_code = channel.pin_code.clone();
    info!("UKEY2 established with '{remote_name}' | PIN: {pin_code}");

    // 3. Read client's ConnectionResponse(ACCEPT) and send ours
    let peer_resp_bytes = read_frame_timed(&mut stream, IDLE_READ_TIMEOUT)
        .await
        .context("[stage: inbound ConnectionResponse]")?;
    let peer_resp = OfflineFrame::decode(peer_resp_bytes.as_slice())?;
    let peer_is_android = peer_resp
        .v1
        .as_ref()
        .and_then(|v| v.connection_response.as_ref())
        .and_then(|r| r.os_info.as_ref())
        .and_then(|o| o.r#type)
        == Some(OsType::Android as i32);
    let peer_accepted = peer_resp
        .v1
        .as_ref()
        .and_then(|v| v.connection_response.as_ref())
        .map(|r| {
            r.response == Some(ResponseStatus::Accept as i32)
                || (r.response.is_none() && r.status.unwrap_or(0) == 0)
        })
        .unwrap_or(false);
    if !peer_accepted {
        bail!("Peer rejected Nearby Connection");
    }

    let our_resp = OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::ConnectionResponse as i32),
            connection_response: Some(ConnectionResponseFrame {
                status: Some(0),
                response: Some(ResponseStatus::Accept as i32),
                os_info: Some(OsInfo {
                    r#type: Some(current_os_type()),
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    write_frame(&mut stream, &our_resp.encode_to_vec()).await?;

    // 4. Send PairedKeyEncryption (no Google account — random 6-byte hash + 72-byte signed_data)
    let mut hash = [0u8; 6];
    let mut sig = [0u8; 72];
    rand::thread_rng().fill_bytes(&mut hash);
    rand::thread_rng().fill_bytes(&mut sig);
    let paired_enc = SharingFrame {
        version: Some(SharingVersion::V1 as i32),
        v1: Some(SharingV1Frame {
            r#type: Some(SharingFrameType::PairedKeyEncryption as i32),
            paired_key_encryption: Some(PairedKeyEncryptionFrame {
                secret_id_hash: Some(hash.to_vec()),
                signed_data: Some(sig.to_vec()),
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    send_sharing_frame(&mut stream, &mut channel, &paired_enc).await?;

    // 5. Optionally offer Direct P2P upgrade:
    //    - Explicit `cfg.direct_ap`: offer only if its backend matches a peer-supported medium.
    //    - `cfg.lazy_p2p_ap`: start the exact AP backend matching the planned medium lazily,
    //      and tear it down on upgrade timeout, failure, or session end.
    //    - `p2p_upgrade_bind` (tests / explicit bind) or LAN interface on the peer's subnet
    //      (never `192.168.137.1` / hotspot subnet for WIFI_LAN).
    let mut upgraded_to_p2p = false;
    let mut active_lazy_ap: Option<WiFiDirectAp> = None;
    let upgrade_offer: Option<(TcpListener, BandwidthUpgradeNegotiationFrame, IpAddr, u16)> =
        if cfg.prefer_p2p {
            if let Some(ap) = cfg.direct_ap.as_ref() {
                let ap_v4 = ap
                    .ip
                    .or_else(|| {
                        list_local_interfaces()
                            .into_iter()
                            .find(|i| i.tier == TransportTier::DirectP2p)
                            .map(|i| i.ip)
                    })
                    .unwrap_or(std::net::Ipv4Addr::new(192, 168, 137, 1));
                let listener = TcpListener::bind(SocketAddr::new(
                    IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                    0,
                ))
                .await
                .ok();
                if let Some(listener) = listener {
                    let port = listener.local_addr()?.port();
                    build_upgrade_frame_for_ap(&peer_mediums, ap, ap_v4, port)
                        .map(|bwu| (listener, bwu, IpAddr::V4(ap_v4), port))
                } else {
                    None
                }
            } else if cfg.lazy_p2p_ap {
                if let Some(target_medium) = plan_direct_upgrade(&peer_mediums, true) {
                    match tokio::task::spawn_blocking(move || {
                        WiFiDirectAp::start_for_medium(target_medium)
                    })
                    .await
                    {
                        Ok(Ok(ap)) => {
                            let ap_cfg = DirectApConfig {
                                kind: ap.kind(),
                                ssid: ap.ssid.clone(),
                                password: ap.password.clone(),
                                ip: list_local_interfaces()
                                    .into_iter()
                                    .find(|i| i.tier == TransportTier::DirectP2p)
                                    .map(|i| i.ip),
                            };
                            let ap_v4 = ap_cfg
                                .ip
                                .unwrap_or(std::net::Ipv4Addr::new(192, 168, 137, 1));
                            let listener = TcpListener::bind(SocketAddr::new(
                                IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                                0,
                            ))
                            .await
                            .ok();
                            if let Some(listener) = listener {
                                let port = listener.local_addr()?.port();
                                if let Some(bwu) =
                                    build_upgrade_frame_for_ap(&peer_mediums, &ap_cfg, ap_v4, port)
                                {
                                    active_lazy_ap = Some(ap);
                                    Some((listener, bwu, IpAddr::V4(ap_v4), port))
                                } else {
                                    drop(ap);
                                    None
                                }
                            } else {
                                drop(ap);
                                None
                            }
                        }
                        Ok(Err(e)) => {
                            warn!("Lazy AP start for {target_medium:?} failed: {e:#}; staying on prior channel");
                            None
                        }
                        Err(e) => {
                            warn!("Lazy AP join error: {e}; staying on prior channel");
                            None
                        }
                    }
                } else {
                    None
                }
            } else if let Some(bind_addr) = p2p_upgrade_bind {
                if let Ok(listener) = TcpListener::bind(bind_addr).await {
                    let local = listener.local_addr()?;
                    if let IpAddr::V4(v4) = local.ip() {
                        let bwu = build_p2p_socket_upgrade_frame(v4, local.port());
                        Some((listener, bwu, local.ip(), local.port()))
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else if let Some(lan_iface) =
                preferred_local_ip_for_peer(stream.peer_addr().ok().map(|a| a.ip()))
            {
                let current_local = stream.local_addr().map(|a| a.ip()).ok();
                let same_subnet = match stream.peer_addr().map(|a| a.ip()).ok() {
                    Some(IpAddr::V4(pv4)) => lan_iface.ip.octets()[..3] == pv4.octets()[..3],
                    _ => false,
                };
                if same_subnet && current_local != Some(IpAddr::V4(lan_iface.ip)) {
                    if let Ok(listener) =
                        TcpListener::bind(SocketAddr::new(IpAddr::V4(lan_iface.ip), 0)).await
                    {
                        let local = listener.local_addr()?;
                        let bwu = build_p2p_socket_upgrade_frame(lan_iface.ip, local.port());
                        Some((listener, bwu, local.ip(), local.port()))
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

    let mut pending_upgrade_listener: Option<(TcpListener, String, tokio::time::Instant)> = None;
    let mut pending_new_stream: Option<TcpStream> = None;
    if let Some((listener, mut bwu, ip, port)) = upgrade_offer {
        let mut token_bytes = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut token_bytes);
        let upgrade_token = hex::encode(token_bytes);
        if !peer_is_android {
            bwu.client_introduction = Some(ClientIntroduction {
                endpoint_id: None,
                supports_disabling_encryption: None,
                last_endpoint_id: Some(upgrade_token.clone()),
            });
        }
        info!("Offering Direct P2P bandwidth upgrade to {ip}:{port}");
        let bwu_frame = OfflineFrame {
            version: Some(OfflineVersion::V1 as i32),
            v1: Some(OfflineV1Frame {
                r#type: Some(OfflineFrameType::BandwidthUpgradeNegotiation as i32),
                bandwidth_upgrade_negotiation: Some(bwu),
                ..Default::default()
            }),
        };
        send_encrypted_offline(&mut stream, &mut channel, &bwu_frame).await?;
        pending_upgrade_listener = Some((
            listener,
            upgrade_token,
            tokio::time::Instant::now() + Duration::from_secs(45),
        ));
    }

    // 6. Main encrypted message loop
    let mut byte_buffers: HashMap<i64, Vec<u8>> = HashMap::new();
    let mut files_map: HashMap<i64, IncomingFile> = HashMap::new();
    let mut text_payload_ids: HashMap<i64, String> = HashMap::new();
    let mut completed_files: Vec<PathBuf> = Vec::new();
    let mut completed_texts: Vec<String> = Vec::new();
    let mut partial_errors: Vec<String> = Vec::new();
    let mut accepted_transfer = false;
    let mut total_inbound_bytes: u64 = 0;
    let mut bytes_received: u64 = 0;
    let mut recv_started: Option<Instant> = None;
    let mut last_progress_emit = Instant::now() - Duration::from_secs(1);
    let mut keepalive_ticker = tokio::time::interval(ka_interval);
    keepalive_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive_ticker.tick().await;
    let mut last_peer_activity = tokio::time::Instant::now();
    let mut reader = FrameReader::new();

    let loop_res: Result<()> = async {
        loop {
        // Expire short-lived upgrade listener if its window has elapsed
        if let Some((_, _, deadline)) = pending_upgrade_listener.as_ref() {
            if tokio::time::Instant::now() >= *deadline {
                warn!("BWU upgrade listener expired without authenticated peer connection");
                pending_upgrade_listener = None;
                active_lazy_ap = None;
            }
        }
        // If a P2P upgrade listener is active, race incoming upgrade connection against old stream
        let ka_deadline = last_peer_activity + ka_timeout;
        let raw_msg = if let Some((listener, expected_token, upgrade_deadline)) =
            pending_upgrade_listener.as_ref()
        {
            tokio::select! {
                _ = tokio::time::sleep_until(*upgrade_deadline) => {
                    warn!("BWU upgrade listener window elapsed");
                    pending_upgrade_listener = None;
                    active_lazy_ap = None;
                    continue;
                }
                res = listener.accept() => {
                    let (mut new_stream, peer_addr) = res?;
                    info!("Accepted P2P upgrade socket from {peer_addr}");
                    // Expect authenticated ClientIntroduction on new socket
                    let Ok(intro_raw) = read_frame_timed(&mut new_stream, Duration::from_secs(15)).await else {
                        warn!("Rejected upgrade socket from {peer_addr}: failed to read ClientIntroduction");
                        continue;
                    };
                    let Ok(intro_frame) = OfflineFrame::decode(intro_raw.as_slice()) else {
                        warn!("Rejected upgrade socket from {peer_addr}: invalid OfflineFrame");
                        continue;
                    };
                    let client_intro = intro_frame
                        .v1
                        .as_ref()
                        .and_then(|v| v.bandwidth_upgrade_negotiation.as_ref())
                        .filter(|b| b.event_type == Some(BwuEventType::ClientIntroduction as i32))
                        .and_then(|b| b.client_introduction.as_ref());
                    let Some(client_intro) = client_intro else {
                        warn!("Rejected upgrade socket from {peer_addr}: expected ClientIntroduction");
                        continue;
                    };
                    if let Some(expected_ep) = peer_endpoint_id.as_deref() {
                        if client_intro.endpoint_id.as_deref() != Some(expected_ep) {
                            warn!(
                                "Rejected upgrade socket from {peer_addr}: endpoint_id mismatch (expected {expected_ep}, got {:?})",
                                client_intro.endpoint_id
                            );
                            continue;
                        }
                    }
                    if !peer_is_android
                        && client_intro.last_endpoint_id.as_deref() != Some(expected_token.as_str())
                    {
                        warn!("Rejected upgrade socket from {peer_addr}: upgrade token mismatch");
                        continue;
                    }
                    let ack_frame = OfflineFrame {
                        version: Some(OfflineVersion::V1 as i32),
                        v1: Some(OfflineV1Frame {
                            r#type: Some(OfflineFrameType::BandwidthUpgradeNegotiation as i32),
                            bandwidth_upgrade_negotiation: Some(BandwidthUpgradeNegotiationFrame {
                                event_type: Some(BwuEventType::ClientIntroductionAck as i32),
                                client_introduction_ack: Some(ClientIntroductionAck {}),
                                ..Default::default()
                            }),
                            ..Default::default()
                        }),
                    };
                    write_frame(&mut new_stream, &ack_frame.encode_to_vec()).await?;
                    // Hold new_stream until peer sends LastWriteToPriorChannel on old stream
                    pending_new_stream = Some(new_stream);
                    pending_upgrade_listener = None;
                    last_peer_activity = tokio::time::Instant::now();
                    continue;
                }
                _ = keepalive_ticker.tick() => {
                    let _ = send_encrypted_offline(&mut stream, &mut channel, &make_keepalive_ping()).await;
                    continue;
                }
                _ = tokio::time::sleep_until(ka_deadline) => {
                    bail!("Peer keepalive timeout ({} ms) exceeded", ka_timeout.as_millis());
                }
                msg = reader.next_frame_timed(&mut stream, IDLE_READ_TIMEOUT) => {
                    last_peer_activity = tokio::time::Instant::now();
                    msg?
                }
            }
        } else {
            tokio::select! {
                _ = keepalive_ticker.tick() => {
                    let _ = send_encrypted_offline(&mut stream, &mut channel, &make_keepalive_ping()).await;
                    continue;
                }
                _ = tokio::time::sleep_until(ka_deadline) => {
                    bail!("Peer keepalive timeout ({} ms) exceeded", ka_timeout.as_millis());
                }
                res = reader.next_frame_timed(&mut stream, IDLE_READ_TIMEOUT) => {
                    match res {
                        Ok(m) => {
                            last_peer_activity = tokio::time::Instant::now();
                            m
                        }
                        Err(_) if accepted_transfer && files_map.is_empty() && text_payload_ids.is_empty() => {
                            break;
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
        };

        let offline = channel.decrypt_frame(&raw_msg)?;
        let Some(v1) = offline.v1 else { continue };
        match OfflineFrameType::try_from(v1.r#type.unwrap_or(0)) {
            Ok(OfflineFrameType::KeepAlive) => {
                if let Some(ka) = v1.keep_alive {
                    if !ka.ack.unwrap_or(false) {
                        send_encrypted_offline(&mut stream, &mut channel, &make_keepalive_ack())
                            .await?;
                    }
                }
            }
            Ok(OfflineFrameType::Disconnection) => {
                info!("Peer sent Disconnection");
                if v1
                    .disconnection
                    .as_ref()
                    .and_then(|d| d.request_safe_to_disconnect)
                    .unwrap_or(false)
                    && !v1
                        .disconnection
                        .as_ref()
                        .and_then(|d| d.ack_safe_to_disconnect)
                        .unwrap_or(false)
                {
                    let _ = send_encrypted_offline(
                        &mut stream,
                        &mut channel,
                        &make_disconnection_ack(),
                    )
                    .await;
                }
                break;
            }
            Ok(OfflineFrameType::BandwidthUpgradeNegotiation) => {
                if let Some(bwu) = v1.bandwidth_upgrade_negotiation {
                    if bwu.event_type == Some(BwuEventType::LastWriteToPriorChannel as i32) {
                        if let Some(new_stream) = pending_new_stream.take() {
                            let safe_frame = make_bwu_safe_to_close();
                            let _ = send_encrypted_offline(&mut stream, &mut channel, &safe_frame)
                                .await;
                            stream = new_stream;
                            reader.clear();
                            upgraded_to_p2p = true;
                            info!("Swapped active transport to Direct P2P channel");
                        }
                    } else if bwu.event_type == Some(BwuEventType::UpgradePathAvailable as i32) {
                        let peer_sa = stream.peer_addr().unwrap_or_else(|_| {
                            SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
                        });
                        if let Some(new_stream) =
                            handle_upgrade_path_available(&local_endpoint_id, peer_sa, &bwu, cfg)
                                .await
                        {
                            let last_write = make_bwu_last_write();
                            let _ = send_encrypted_offline(&mut stream, &mut channel, &last_write)
                                .await;
                            stream = new_stream;
                            reader.clear();
                            upgraded_to_p2p = true;
                        } else {
                            let fail_frame = make_bwu_upgrade_failure(bwu.upgrade_path_info);
                            let _ = send_encrypted_offline(&mut stream, &mut channel, &fail_frame)
                                .await;
                        }
                    } else if bwu.event_type == Some(BwuEventType::UpgradeFailure as i32) {
                        let failed_med = bwu
                            .upgrade_path_info
                            .as_ref()
                            .and_then(|u| u.medium)
                            .unwrap_or(0);
                        warn!(
                            "Peer reported BWU UpgradeFailure for medium={failed_med}; staying on prior channel"
                        );
                        pending_upgrade_listener = None;
                        active_lazy_ap = None;
                    } else if bwu.event_type == Some(BwuEventType::UpgradePathRequest as i32) {
                        info!("Peer sent BWU UpgradePathRequest");
                    }
                }
            }
            Ok(OfflineFrameType::PayloadTransfer) => {
                let Some(pt) = v1.payload_transfer else { continue };
                let Some(header) = pt.payload_header else { continue };
                let Some(chunk) = pt.payload_chunk else { continue };
                let pid = header.id.unwrap_or(0);
                let is_last = (chunk.flags.unwrap_or(0) & CHUNK_FLAG_LAST) != 0;

                match PayloadType::try_from(header.r#type.unwrap_or(0)) {
                    Ok(PayloadType::Bytes) => {
                        let buf = byte_buffers.entry(pid).or_default();
                        if let Some(body) = &chunk.body {
                            buf.extend_from_slice(body);
                        }
                        if is_last {
                            let full = byte_buffers.remove(&pid).unwrap_or_default();
                            if text_payload_ids.remove(&pid).is_some() {
                                let text = String::from_utf8_lossy(&full).to_string();
                                info!("Received text payload ({} chars)", text.len());
                                let _ = send_encrypted_offline(
                                    &mut stream,
                                    &mut channel,
                                    &make_payload_received_ack(&header, full.len() as i64),
                                )
                                .await;
                                completed_texts.push(text);
                                if files_map.is_empty() && text_payload_ids.is_empty() {
                                    initiate_disconnection(&mut stream, &mut channel).await;
                                    break;
                                }
                            } else if let Ok(sframe) = SharingFrame::decode(full.as_slice()) {
                                if let Some(sv1) = sframe.v1 {
                                    match SharingFrameType::try_from(sv1.r#type.unwrap_or(0)) {
                                        Ok(SharingFrameType::PairedKeyEncryption) => {
                                            // No Google account: reply Unable
                                            let res = SharingFrame {
                                                version: Some(SharingVersion::V1 as i32),
                                                v1: Some(SharingV1Frame {
                                                    r#type: Some(
                                                        SharingFrameType::PairedKeyResult as i32,
                                                    ),
                                                    paired_key_result: Some(PairedKeyResultFrame {
                                                        status: Some(
                                                            PairedKeyResultStatus::Unable as i32,
                                                        ),
                                                        os_type: Some(current_os_type()),
                                                    }),
                                                    ..Default::default()
                                                }),
                                            };
                                            send_sharing_frame(&mut stream, &mut channel, &res)
                                                .await?;
                                        }
                                        Ok(SharingFrameType::PairedKeyResult) => {
                                            debug!("Peer PairedKeyResult: {:?}", sv1.paired_key_result);
                                        }
                                        Ok(SharingFrameType::Introduction) => {
                                            if let Some(intro) = sv1.introduction {
                                                let mut summary_parts = Vec::new();
                                                for fm in &intro.file_metadata {
                                                    let name = fm
                                                        .name
                                                        .as_deref()
                                                        .unwrap_or("unnamed.bin");
                                                    let safe_name = Path::new(name)
                                                        .file_name()
                                                        .unwrap_or_else(|| {
                                                            std::ffi::OsStr::new("unnamed.bin")
                                                        });
                                                    let dest = unique_path(out_dir.join(safe_name));
                                                    let fpid = fm.payload_id.unwrap_or(0);
                                                    let expected_size = fm
                                                        .size
                                                        .filter(|&s| s >= 0)
                                                        .map(|s| s as u64);
                                                    match expected_size {
                                                        Some(sz) => summary_parts.push(format!(
                                                            "{} ({} bytes)",
                                                            dest.display(),
                                                            sz
                                                        )),
                                                        None => summary_parts.push(format!(
                                                            "{} (unknown size)",
                                                            dest.display()
                                                        )),
                                                    }
                                                    let part_path = make_part_path(&dest);
                                                    files_map.insert(
                                                        fpid,
                                                        IncomingFile {
                                                            path: dest,
                                                            part_path,
                                                            file: None,
                                                            expected_size,
                                                            received: 0,
                                                            last_acked: 0,
                                                        },
                                                    );
                                                }
                                                for tm in &intro.text_metadata {
                                                    let tpid = tm.payload_id.unwrap_or(0);
                                                    let title = tm
                                                        .text_title
                                                        .clone()
                                                        .unwrap_or_else(|| "Text".to_string());
                                                    summary_parts
                                                        .push(format!("Text: \"{title}\""));
                                                    text_payload_ids.insert(tpid, title);
                                                }

                                                let summary = summary_parts.join(", ");
                                                let consent_fut = consent_fn(
                                                    remote_name.clone(),
                                                    pin_code.clone(),
                                                    summary,
                                                );
                                                tokio::pin!(consent_fut);
                                                let accept = loop {
                                                    tokio::select! {
                                                        accepted = &mut consent_fut => break accepted,
                                                        _ = keepalive_ticker.tick() => {
                                                            let _ = send_encrypted_offline(&mut stream, &mut channel, &make_keepalive_ping()).await;
                                                        }
                                                        frame_res = reader.next_frame_timed(&mut stream, IDLE_READ_TIMEOUT) => {
                                                            last_peer_activity = tokio::time::Instant::now();
                                                            let raw_keep = frame_res.context("[stage: inbound waiting for consent]")?;
                                                            let off = channel.decrypt_frame(&raw_keep)?;
                                                            let Some(kv1) = off.v1 else { continue };
                                                            match OfflineFrameType::try_from(kv1.r#type.unwrap_or(0)) {
                                                                Ok(OfflineFrameType::KeepAlive) => {
                                                                    if !kv1.keep_alive.and_then(|k| k.ack).unwrap_or(false) {
                                                                        send_encrypted_offline(&mut stream, &mut channel, &make_keepalive_ack()).await?;
                                                                    }
                                                                }
                                                                Ok(OfflineFrameType::Disconnection) => {
                                                                    bail!("Transfer cancelled by sender while waiting for consent");
                                                                }
                                                                Ok(OfflineFrameType::PayloadTransfer) => {
                                                                    if let Some(pt) = kv1.payload_transfer {
                                                                        if let (Some(hdr), Some(chk)) = (pt.payload_header, pt.payload_chunk) {
                                                                            if PayloadType::try_from(hdr.r#type.unwrap_or(0)) == Ok(PayloadType::Bytes) {
                                                                                let cpid = hdr.id.unwrap_or(0);
                                                                                let is_c_last = (chk.flags.unwrap_or(0) & CHUNK_FLAG_LAST) != 0;
                                                                                let cbuf = byte_buffers.entry(cpid).or_default();
                                                                                if let Some(b) = &chk.body {
                                                                                    cbuf.extend_from_slice(b);
                                                                                }
                                                                                if is_c_last {
                                                                                    let full_c = byte_buffers.remove(&cpid).unwrap_or_default();
                                                                                    if let Ok(csf) = SharingFrame::decode(full_c.as_slice()) {
                                                                                        if csf.v1.and_then(|s| s.r#type) == Some(SharingFrameType::Cancel as i32) {
                                                                                            bail!("Transfer cancelled by sender while waiting for consent");
                                                                                        }
                                                                                    }
                                                                                }
                                                                            }
                                                                        }
                                                                    }
                                                                }
                                                                _ => {}
                                                            }
                                                        }
                                                    }
                                                };
                                                let status = if accept {
                                                    accepted_transfer = true;
                                                    total_inbound_bytes = files_map
                                                        .values()
                                                        .filter_map(|i| i.expected_size)
                                                        .sum();
                                                    recv_started = Some(Instant::now());
                                                    for inc in files_map.values_mut() {
                                                        part_guard.register(inc.part_path.clone());
                                                        inc.file = Some(
                                                            File::create(&inc.part_path).await?,
                                                        );
                                                    }
                                                    SharingResponseStatus::Accept
                                                } else {
                                                    SharingResponseStatus::Reject
                                                };
                                                let resp = SharingFrame {
                                                    version: Some(SharingVersion::V1 as i32),
                                                    v1: Some(SharingV1Frame {
                                                        r#type: Some(
                                                            SharingFrameType::Response as i32,
                                                        ),
                                                        connection_response: Some(
                                                            SharingConnectionResponseFrame {
                                                                status: Some(status as i32),
                                                            },
                                                        ),
                                                        ..Default::default()
                                                    }),
                                                };
                                                send_sharing_frame(&mut stream, &mut channel, &resp)
                                                    .await?;
                                                if !accept {
                                                    bail!("Transfer rejected by user");
                                                }
                                            }
                                        }
                                        Ok(SharingFrameType::Cancel) => {
                                            bail!("Transfer cancelled by sender");
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                    Ok(PayloadType::File) => {
                        if let Some(inc) = files_map.get_mut(&pid) {
                            let fname = inc
                                .path
                                .file_name()
                                .map(|s| s.to_string_lossy().to_string())
                                .unwrap_or_else(|| "file".to_string());
                            if let (Some(f), Some(body)) = (inc.file.as_mut(), chunk.body.as_ref())
                            {
                                let offset = chunk.offset.unwrap_or(0).max(0) as u64;
                                f.seek(SeekFrom::Start(offset)).await?;
                                f.write_all(body).await?;
                                inc.received = inc.received.saturating_add(body.len() as u64);
                                bytes_received = bytes_received.saturating_add(body.len() as u64);
                                if !is_last
                                    && inc.received.saturating_sub(inc.last_acked)
                                        >= PAYLOAD_ACK_INTERVAL
                                {
                                    let ack = make_payload_received_ack(
                                        &header,
                                        inc.received as i64,
                                    );
                                    let _ = send_encrypted_offline(&mut stream, &mut channel, &ack)
                                        .await;
                                    inc.last_acked = inc.received;
                                }
                                if total_inbound_bytes > 0
                                    && (last_progress_emit.elapsed() >= Duration::from_millis(100)
                                        || bytes_received >= total_inbound_bytes)
                                {
                                    let st = recv_started.get_or_insert_with(Instant::now);
                                    progress_fn(make_progress(
                                        "receive",
                                        &fname,
                                        &remote_name,
                                        bytes_received,
                                        total_inbound_bytes,
                                        *st,
                                    ));
                                    last_progress_emit = Instant::now();
                                }
                            }
                            if is_last {
                                if let Some(mut finished) = files_map.remove(&pid) {
                                    if let Some(mut f) = finished.file.take() {
                                        f.flush().await?;
                                    }
                                    let size_ok = finished
                                        .expected_size
                                        .map_or(true, |exp| finished.received == exp);
                                    if size_ok {
                                        fs::rename(&finished.part_path, &finished.path).await?;
                                        part_guard.unregister(&finished.part_path);
                                        let _ = send_encrypted_offline(
                                            &mut stream,
                                            &mut channel,
                                            &make_payload_received_ack(
                                                &header,
                                                finished.received as i64,
                                            ),
                                        )
                                        .await;
                                        info!(
                                            "Saved file {} ({} / {:?} bytes)",
                                            finished.path.display(),
                                            finished.received,
                                            finished.expected_size
                                        );
                                        completed_files.push(finished.path);
                                    } else {
                                        let exp = finished.expected_size.unwrap_or(0);
                                        let _ = fs::remove_file(&finished.part_path).await;
                                        part_guard.unregister(&finished.part_path);
                                        let _ = send_encrypted_offline(
                                            &mut stream,
                                            &mut channel,
                                            &make_payload_error(
                                                &header,
                                                finished.received as i64,
                                            ),
                                        )
                                        .await;
                                        let msg = format!(
                                            "Size mismatch for {}: received {} of {} bytes",
                                            finished.path.display(),
                                            finished.received,
                                            exp
                                        );
                                        warn!("{msg}");
                                        partial_errors.push(msg);
                                    }
                                }
                                if files_map.is_empty() && text_payload_ids.is_empty() {
                                    initiate_disconnection(&mut stream, &mut channel).await;
                                    break;
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        }
        Ok(())
    }
    .await;

    if !files_map.is_empty() && loop_res.is_ok() {
        let incomplete_names: Vec<String> = files_map
            .values()
            .map(|f| {
                f.path
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| "file".to_string())
            })
            .collect();
        partial_errors.push(format!(
            "Incomplete file(s) aborted: {}",
            incomplete_names.join(", ")
        ));
    }
    cleanup_part_files(&mut files_map, &part_guard).await;
    drop(active_lazy_ap);

    if let Err(e) = loop_res {
        partial_errors.push(format!("{e:#}"));
    }

    let partial_error = if partial_errors.is_empty() {
        None
    } else {
        let combined = partial_errors.join("; ");
        if completed_files.is_empty() && completed_texts.is_empty() {
            bail!("{combined}");
        }
        Some(combined)
    };

    Ok(ReceivedTransfer {
        remote_name,
        remote_type,
        pin_code,
        files: completed_files,
        texts: completed_texts,
        upgraded_to_p2p,
        partial_error,
    })
}

/// Connect to a Quick Share receiver at `addr` and send files or text with no account needed.
pub async fn run_outbound_session(
    addr: SocketAddr,
    payload: OutboundPayload,
    cfg: &SessionConfig,
) -> Result<SentTransfer> {
    run_outbound_session_with_log(addr, payload, cfg, |_| {}).await
}

/// Connect to a Quick Share receiver at `addr` and stream progress milestones via `log_fn`.
pub async fn run_outbound_session_with_log<F>(
    addr: SocketAddr,
    payload: OutboundPayload,
    cfg: &SessionConfig,
    log_fn: F,
) -> Result<SentTransfer>
where
    F: FnMut(String),
{
    run_outbound_session_with_progress(addr, payload, cfg, log_fn, |_| {}).await
}

/// Connect to a Quick Share receiver at `addr` with milestone logging and throttled `TransferProgress` callbacks.
pub async fn run_outbound_session_with_progress<F, P>(
    addr: SocketAddr,
    payload: OutboundPayload,
    cfg: &SessionConfig,
    log_fn: F,
    progress_fn: P,
) -> Result<SentTransfer>
where
    F: FnMut(String),
    P: FnMut(TransferProgress),
{
    tokio::time::timeout(
        DEFAULT_SESSION_TIMEOUT,
        run_outbound_session_inner(addr, payload, cfg, log_fn, progress_fn),
    )
    .await
    .map_err(|_| {
        anyhow!(
            "Outbound session exceeded overall {}s deadline",
            DEFAULT_SESSION_TIMEOUT.as_secs()
        )
    })?
}

async fn run_outbound_session_inner<F, P>(
    addr: SocketAddr,
    payload: OutboundPayload,
    cfg: &SessionConfig,
    mut log_fn: F,
    mut progress_fn: P,
) -> Result<SentTransfer>
where
    F: FnMut(String),
    P: FnMut(TransferProgress),
{
    let mut stream = TcpStream::connect(addr)
        .await
        .with_context(|| format!("[stage: TCP connect to {addr}]"))?;
    log_fn(format!("TCP connected to {addr}"));
    let endpoint_id: String = rand::thread_rng()
        .sample_iter(&rand::distributions::Alphanumeric)
        .take(4)
        .map(char::from)
        .collect();
    let endpoint_info = encode_endpoint_info_bytes(cfg.device_type, &cfg.device_name);
    let advertise_p2p = cfg.prefer_p2p;

    // 1. Send ConnectionRequestFrame
    let conn_req = OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::ConnectionRequest as i32),
            connection_request: Some(ConnectionRequestFrame {
                endpoint_id: Some(endpoint_id.clone()),
                endpoint_name: Some(cfg.device_name.clone()),
                handshake_data: None,
                nonce: Some(rand::thread_rng().r#gen()),
                mediums: preferred_mediums(advertise_p2p),
                endpoint_info: Some(endpoint_info),
                medium_metadata: if advertise_p2p {
                    Some(build_medium_metadata(true))
                } else {
                    None
                },
                keep_alive_interval_millis: Some(DEFAULT_KEEPALIVE_INTERVAL_MS as i32),
                keep_alive_timeout_millis: Some(DEFAULT_KEEPALIVE_TIMEOUT_MS as i32),
            }),
            ..Default::default()
        }),
    };
    write_frame(&mut stream, &conn_req.encode_to_vec())
        .await
        .context("[stage: send ConnectionRequest]")?;

    // 2. UKEY2 Client handshake
    let (client_hs, client_init) = Ukey2ClientHandshake::start()?;
    write_frame(&mut stream, &client_init)
        .await
        .context("[stage: send UKEY2 ClientInit]")?;

    let server_init = read_frame_timed(&mut stream, IDLE_READ_TIMEOUT)
        .await
        .context("[stage: read UKEY2 ServerInit]")?;
    let (client_finish, mut channel) = client_hs
        .finish(&server_init)
        .context("[stage: verify UKEY2 ServerInit]")?;
    write_frame(&mut stream, &client_finish)
        .await
        .context("[stage: send UKEY2 ClientFinish]")?;
    let pin_code = channel.pin_code.clone();
    info!("UKEY2 established | PIN: {pin_code}");
    log_fn(format!("UKEY2 encrypted [PIN {pin_code}]"));

    // 3. Exchange ConnectionResponse(ACCEPT)
    let our_resp = OfflineFrame {
        version: Some(OfflineVersion::V1 as i32),
        v1: Some(OfflineV1Frame {
            r#type: Some(OfflineFrameType::ConnectionResponse as i32),
            connection_response: Some(ConnectionResponseFrame {
                status: Some(0),
                response: Some(ResponseStatus::Accept as i32),
                os_info: Some(OsInfo {
                    r#type: Some(current_os_type()),
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    write_frame(&mut stream, &our_resp.encode_to_vec())
        .await
        .context("[stage: send ConnectionResponse]")?;

    let peer_resp_bytes = read_frame_timed(&mut stream, IDLE_READ_TIMEOUT)
        .await
        .context("[stage: read peer ConnectionResponse]")?;
    let peer_resp = OfflineFrame::decode(peer_resp_bytes.as_slice())
        .context("[stage: decode peer ConnectionResponse]")?;
    let peer_accepted = peer_resp
        .v1
        .as_ref()
        .and_then(|v| v.connection_response.as_ref())
        .map(|r| {
            r.response == Some(ResponseStatus::Accept as i32)
                || (r.response.is_none() && r.status.unwrap_or(0) == 0)
        })
        .unwrap_or(false);
    if !peer_accepted {
        bail!("[stage: ConnectionResponse] Receiver rejected Nearby Connection");
    }

    // 4. Send PairedKeyEncryption (no Google account)
    let mut hash = [0u8; 6];
    let mut sig = [0u8; 72];
    rand::thread_rng().fill_bytes(&mut hash);
    rand::thread_rng().fill_bytes(&mut sig);
    let paired_enc = SharingFrame {
        version: Some(SharingVersion::V1 as i32),
        v1: Some(SharingV1Frame {
            r#type: Some(SharingFrameType::PairedKeyEncryption as i32),
            paired_key_encryption: Some(PairedKeyEncryptionFrame {
                secret_id_hash: Some(hash.to_vec()),
                signed_data: Some(sig.to_vec()),
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    send_sharing_frame(&mut stream, &mut channel, &paired_enc)
        .await
        .context("[stage: send PairedKeyEncryption]")?;

    // 5. Wait for peer's PairedKeyEncryption AND PairedKeyResult (in any order) + optional BWU
    let (ka_interval, ka_timeout) = negotiate_keepalive_durations(None, None);
    let ka_timeout = ka_timeout.max(IDLE_READ_TIMEOUT);
    let mut keepalive_ticker = tokio::time::interval(ka_interval);
    keepalive_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive_ticker.tick().await;
    let mut last_peer_activity = tokio::time::Instant::now();
    let mut reader = FrameReader::new();

    let mut upgraded_to_p2p = false;
    let mut pending_new_stream: Option<TcpStream> = None;
    let mut byte_buffers: HashMap<i64, Vec<u8>> = HashMap::new();
    let mut got_peer_paired_enc = false;
    let mut got_peer_paired_res = false;
    while !got_peer_paired_enc || !got_peer_paired_res || pending_new_stream.is_some() {
        let ka_deadline = last_peer_activity + ka_timeout;
        let raw = tokio::select! {
            _ = keepalive_ticker.tick() => {
                let _ = send_encrypted_offline(&mut stream, &mut channel, &make_keepalive_ping()).await;
                continue;
            }
            _ = tokio::time::sleep_until(ka_deadline) => {
                bail!("[stage: PairedKey] Peer keepalive timeout ({} ms) exceeded", ka_timeout.as_millis());
            }
            res = reader.next_frame_timed(&mut stream, IDLE_READ_TIMEOUT) => {
                last_peer_activity = tokio::time::Instant::now();
                res.context("[stage: PairedKey handshake]")?
            }
        };
        let offline = channel
            .decrypt_frame(&raw)
            .context("[stage: decrypt PairedKey frame]")?;
        let Some(v1) = offline.v1 else { continue };
        match OfflineFrameType::try_from(v1.r#type.unwrap_or(0)) {
            Ok(OfflineFrameType::KeepAlive) => {
                if !v1.keep_alive.and_then(|k| k.ack).unwrap_or(false) {
                    send_encrypted_offline(&mut stream, &mut channel, &make_keepalive_ack())
                        .await?;
                }
            }
            Ok(OfflineFrameType::Disconnection) => {
                bail!("[stage: PairedKey] Peer disconnected");
            }
            Ok(OfflineFrameType::BandwidthUpgradeNegotiation) => {
                if let Some(bwu) = v1.bandwidth_upgrade_negotiation {
                    if bwu.event_type == Some(BwuEventType::UpgradePathAvailable as i32) {
                        if let Some(new_stream) =
                            handle_upgrade_path_available(&endpoint_id, addr, &bwu, cfg).await
                        {
                            let _ = send_encrypted_offline(
                                &mut stream,
                                &mut channel,
                                &make_bwu_last_write(),
                            )
                            .await;
                            pending_new_stream = Some(new_stream);
                        } else {
                            let _ = send_encrypted_offline(
                                &mut stream,
                                &mut channel,
                                &make_bwu_upgrade_failure(bwu.upgrade_path_info),
                            )
                            .await;
                        }
                    } else if bwu.event_type == Some(BwuEventType::SafeToClosePriorChannel as i32)
                    {
                        if let Some(new_stream) = pending_new_stream.take() {
                            stream = new_stream;
                            reader.clear();
                            upgraded_to_p2p = true;
                        }
                    }
                }
            }
            Ok(OfflineFrameType::PayloadTransfer) => {
                let Some(pt) = v1.payload_transfer else { continue };
                let Some(header) = pt.payload_header else { continue };
                let Some(chunk) = pt.payload_chunk else { continue };
                let pid = header.id.unwrap_or(0);
                let is_last = (chunk.flags.unwrap_or(0) & CHUNK_FLAG_LAST) != 0;
                let buf = byte_buffers.entry(pid).or_default();
                if let Some(body) = &chunk.body {
                    buf.extend_from_slice(body);
                }
                if is_last {
                    let full = byte_buffers.remove(&pid).unwrap_or_default();
                    if let Ok(sf) = SharingFrame::decode(full.as_slice()) {
                        if let Some(sv1) = sf.v1 {
                            match SharingFrameType::try_from(sv1.r#type.unwrap_or(0)) {
                                Ok(SharingFrameType::PairedKeyEncryption) => {
                                    got_peer_paired_enc = true;
                                    let res = SharingFrame {
                                        version: Some(SharingVersion::V1 as i32),
                                        v1: Some(SharingV1Frame {
                                            r#type: Some(SharingFrameType::PairedKeyResult as i32),
                                            paired_key_result: Some(PairedKeyResultFrame {
                                                status: Some(PairedKeyResultStatus::Unable as i32),
                                                os_type: Some(current_os_type()),
                                            }),
                                            ..Default::default()
                                        }),
                                    };
                                    send_sharing_frame(&mut stream, &mut channel, &res)
                                        .await
                                        .context("[stage: send PairedKeyResult]")?;
                                }
                                Ok(SharingFrameType::PairedKeyResult) => {
                                    got_peer_paired_res = true;
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    log_fn("PairedKey handshake OK".to_string());

    // 6. Send IntroductionFrame
    let mut file_entries: Vec<(i64, PathBuf, u64)> = Vec::new();
    let mut text_entry: Option<(i64, String)> = None;
    let intro = match payload {
        OutboundPayload::Files(paths) => {
            let mut metas = Vec::with_capacity(paths.len());
            for path in paths {
                let meta = fs::metadata(&path)
                    .await
                    .with_context(|| format!("stat {}", path.display()))?;
                let size = meta.len();
                let pid: i64 = rand::thread_rng().r#gen();
                let meta_id: i64 = rand::thread_rng().r#gen();
                let name = path
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| "file.bin".to_string());
                let mime = mime_guess::from_path(&path)
                    .first_or_octet_stream()
                    .essence_str()
                    .to_string();
                let ftype = if mime.starts_with("image/") {
                    FileType::Image
                } else if mime.starts_with("video/") {
                    FileType::Video
                } else if mime.starts_with("audio/") {
                    FileType::Audio
                } else {
                    FileType::Document
                };
                metas.push(FileMetadata {
                    name: Some(name),
                    r#type: Some(ftype as i32),
                    payload_id: Some(pid),
                    size: Some(size as i64),
                    mime_type: Some(mime),
                    id: Some(meta_id),
                    parent_folder: None,
                });
                file_entries.push((pid, path, size));
            }
            IntroductionFrame {
                file_metadata: metas,
                start_transfer: None,
                ..Default::default()
            }
        }
        OutboundPayload::Text(text) => {
            let pid: i64 = rand::thread_rng().r#gen();
            let meta_id: i64 = rand::thread_rng().r#gen();
            let preview: String = text.chars().take(64).collect();
            let ttype = if text.starts_with("http://") || text.starts_with("https://") {
                TextType::Url
            } else {
                TextType::Text
            };
            let len = text.len() as i64;
            text_entry = Some((pid, text));
            IntroductionFrame {
                text_metadata: vec![TextMetadata {
                    text_title: Some(preview),
                    r#type: Some(ttype as i32),
                    payload_id: Some(pid),
                    size: Some(len),
                    id: Some(meta_id),
                }],
                start_transfer: None,
                ..Default::default()
            }
        }
    };

    let intro_sharing = SharingFrame {
        version: Some(SharingVersion::V1 as i32),
        v1: Some(SharingV1Frame {
            r#type: Some(SharingFrameType::Introduction as i32),
            introduction: Some(intro),
            ..Default::default()
        }),
    };
    send_sharing_frame(&mut stream, &mut channel, &intro_sharing)
        .await
        .context("[stage: send IntroductionFrame]")?;
    log_fn("Introduction sent — waiting for receiver to Accept...".to_string());

    // 7. Wait for receiver's SharingConnectionResponseFrame(Accept)
    let mut accepted = false;
    while !accepted || pending_new_stream.is_some() {
        let ka_deadline = last_peer_activity + ka_timeout;
        let raw = tokio::select! {
            _ = keepalive_ticker.tick() => {
                let _ = send_encrypted_offline(&mut stream, &mut channel, &make_keepalive_ping()).await;
                continue;
            }
            _ = tokio::time::sleep_until(ka_deadline) => {
                bail!("[stage: waiting for Accept] Peer keepalive timeout ({} ms) exceeded", ka_timeout.as_millis());
            }
            res = reader.next_frame_timed(&mut stream, IDLE_READ_TIMEOUT) => {
                last_peer_activity = tokio::time::Instant::now();
                res.context("[stage: waiting for receiver Accept]")?
            }
        };
        let offline = channel
            .decrypt_frame(&raw)
            .context("[stage: decrypt Accept response]")?;
        let Some(v1) = offline.v1 else { continue };
        match OfflineFrameType::try_from(v1.r#type.unwrap_or(0)) {
            Ok(OfflineFrameType::KeepAlive) => {
                if !v1.keep_alive.and_then(|k| k.ack).unwrap_or(false) {
                    send_encrypted_offline(&mut stream, &mut channel, &make_keepalive_ack())
                        .await?;
                }
            }
            Ok(OfflineFrameType::Disconnection) => {
                bail!("[stage: waiting for Accept] Peer disconnected");
            }
            Ok(OfflineFrameType::BandwidthUpgradeNegotiation) => {
                if let Some(bwu) = v1.bandwidth_upgrade_negotiation {
                    if bwu.event_type == Some(BwuEventType::UpgradePathAvailable as i32) {
                        if let Some(new_stream) =
                            handle_upgrade_path_available(&endpoint_id, addr, &bwu, cfg).await
                        {
                            let _ = send_encrypted_offline(
                                &mut stream,
                                &mut channel,
                                &make_bwu_last_write(),
                            )
                            .await;
                            pending_new_stream = Some(new_stream);
                        } else {
                            let _ = send_encrypted_offline(
                                &mut stream,
                                &mut channel,
                                &make_bwu_upgrade_failure(bwu.upgrade_path_info),
                            )
                            .await;
                        }
                    } else if bwu.event_type == Some(BwuEventType::SafeToClosePriorChannel as i32)
                    {
                        if let Some(new_stream) = pending_new_stream.take() {
                            stream = new_stream;
                            reader.clear();
                            upgraded_to_p2p = true;
                        }
                    }
                }
            }
            Ok(OfflineFrameType::PayloadTransfer) => {
                let Some(pt) = v1.payload_transfer else { continue };
                let Some(header) = pt.payload_header else { continue };
                let Some(chunk) = pt.payload_chunk else { continue };
                let pid = header.id.unwrap_or(0);
                let is_last = (chunk.flags.unwrap_or(0) & CHUNK_FLAG_LAST) != 0;
                let buf = byte_buffers.entry(pid).or_default();
                if let Some(body) = &chunk.body {
                    buf.extend_from_slice(body);
                }
                if is_last {
                    let full = byte_buffers.remove(&pid).unwrap_or_default();
                    if let Ok(sf) = SharingFrame::decode(full.as_slice()) {
                        if let Some(sv1) = sf.v1 {
                            if sv1.r#type == Some(SharingFrameType::Response as i32) {
                                let status = sv1
                                    .connection_response
                                    .and_then(|r| r.status)
                                    .unwrap_or(0);
                                if status == SharingResponseStatus::Accept as i32 {
                                    accepted = true;
                                } else {
                                    bail!(
                                        "[stage: receiver response] Declined transfer (status={status})"
                                    );
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    log_fn("Receiver accepted — streaming payload...".to_string());

    // 8. Stream file or text payloads
    let total_bytes: u64 = file_entries.iter().map(|(_, _, sz)| *sz).sum();
    let send_started = Instant::now();
    let mut last_progress_emit = Instant::now() - Duration::from_secs(1);
    let mut last_ka_sent = Instant::now();
    let peer_label = addr.to_string();
    let mut bytes_sent: u64 = 0;
    let mut ack_tracker = OutboundAckTracker::new();
    for (pid, path, size) in file_entries {
        let mut f = File::open(&path).await?;
        let fname = path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "file.bin".to_string());
        let header = PayloadHeader {
            id: Some(pid),
            r#type: Some(PayloadType::File as i32),
            total_size: Some(size as i64),
            is_sensitive: Some(false),
            file_name: Some(fname.clone()),
            ..Default::default()
        };

        let mut buf = vec![0u8; FILE_CHUNK_SIZE];
        let mut offset: u64 = 0;
        loop {
            let n = f.read(&mut buf).await?;
            if n == 0 {
                let last_frame = OfflineFrame {
                    version: Some(OfflineVersion::V1 as i32),
                    v1: Some(OfflineV1Frame {
                        r#type: Some(OfflineFrameType::PayloadTransfer as i32),
                        payload_transfer: Some(PayloadTransferFrame {
                            packet_type: Some(PacketType::Data as i32),
                            payload_header: Some(header.clone()),
                            payload_chunk: Some(PayloadChunk {
                                flags: Some(CHUNK_FLAG_LAST),
                                offset: Some(offset as i64),
                                body: Some(Vec::new()),
                                index: None,
                            }),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                };
                send_encrypted_offline(&mut stream, &mut channel, &last_frame)
                    .await
                    .context("[stage: send file LAST_CHUNK]")?;
                ack_tracker.track(pid, offset);
                break;
            }
            let data_frame = OfflineFrame {
                version: Some(OfflineVersion::V1 as i32),
                v1: Some(OfflineV1Frame {
                    r#type: Some(OfflineFrameType::PayloadTransfer as i32),
                    payload_transfer: Some(PayloadTransferFrame {
                        packet_type: Some(PacketType::Data as i32),
                        payload_header: Some(header.clone()),
                        payload_chunk: Some(PayloadChunk {
                            flags: Some(0),
                            offset: Some(offset as i64),
                            body: Some(buf[..n].to_vec()),
                            index: None,
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            };
            send_encrypted_offline(&mut stream, &mut channel, &data_frame)
                .await
                .context("[stage: send file chunk]")?;
            offset += n as u64;
            bytes_sent += n as u64;
            if last_ka_sent.elapsed() >= ka_interval {
                let _ = send_encrypted_offline(&mut stream, &mut channel, &make_keepalive_ping()).await;
                last_ka_sent = Instant::now();
            }
            if total_bytes > 0
                && (last_progress_emit.elapsed() >= Duration::from_millis(100)
                    || bytes_sent >= total_bytes)
            {
                progress_fn(make_progress(
                    "send",
                    &fname,
                    &peer_label,
                    bytes_sent,
                    total_bytes,
                    send_started,
                ));
                last_progress_emit = Instant::now();
            }
        }
    }

    if let Some((pid, text)) = text_entry {
        let raw = text.into_bytes();
        let total = raw.len() as i64;
        let header = PayloadHeader {
            id: Some(pid),
            r#type: Some(PayloadType::Bytes as i32),
            total_size: Some(total),
            is_sensitive: Some(false),
            ..Default::default()
        };
        let frame = OfflineFrame {
            version: Some(OfflineVersion::V1 as i32),
            v1: Some(OfflineV1Frame {
                r#type: Some(OfflineFrameType::PayloadTransfer as i32),
                payload_transfer: Some(PayloadTransferFrame {
                    packet_type: Some(PacketType::Data as i32),
                    payload_header: Some(header.clone()),
                    payload_chunk: Some(PayloadChunk {
                        flags: Some(0),
                        offset: Some(0),
                        body: Some(raw),
                        index: None,
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };
        send_encrypted_offline(&mut stream, &mut channel, &frame)
            .await
            .context("[stage: send text payload]")?;
        let last = OfflineFrame {
            version: Some(OfflineVersion::V1 as i32),
            v1: Some(OfflineV1Frame {
                r#type: Some(OfflineFrameType::PayloadTransfer as i32),
                payload_transfer: Some(PayloadTransferFrame {
                    packet_type: Some(PacketType::Data as i32),
                    payload_header: Some(header),
                    payload_chunk: Some(PayloadChunk {
                        flags: Some(CHUNK_FLAG_LAST),
                        offset: Some(total),
                        body: Some(Vec::new()),
                        index: None,
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };
        send_encrypted_offline(&mut stream, &mut channel, &last)
            .await
            .context("[stage: send text LAST_CHUNK]")?;
        ack_tracker.track(pid, total as u64);
        bytes_sent += total as u64;
    }

    // Wait briefly for optional PAYLOAD_ACK / PAYLOAD_RECEIVED_ACK or clean Disconnection.
    // All bytes are already written, so missing acks are NOT a failure; only explicit
    // PayloadError / PayloadCanceled from the peer fails the transfer.
    let disconnect_deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let remaining = disconnect_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            let _ = send_encrypted_offline(
                &mut stream,
                &mut channel,
                &make_disconnection_request(),
            )
            .await;
            break;
        }
        match tokio::time::timeout(remaining, reader.next_frame(&mut stream)).await {
            Ok(Ok(raw)) => {
                if let Ok(offline) = channel.decrypt_frame(&raw) {
                    if let Some(v1) = offline.v1 {
                        match OfflineFrameType::try_from(v1.r#type.unwrap_or(0)) {
                            Ok(OfflineFrameType::PayloadTransfer) => {
                                if let Some(pt) = v1.payload_transfer {
                                    ack_tracker.handle_payload_transfer(&pt);
                                    if ack_tracker.peer_error.is_some() {
                                        break;
                                    }
                                }
                            }
                            Ok(OfflineFrameType::KeepAlive) => {
                                if !v1.keep_alive.and_then(|k| k.ack).unwrap_or(false) {
                                    let _ = send_encrypted_offline(
                                        &mut stream,
                                        &mut channel,
                                        &make_keepalive_ack(),
                                    )
                                    .await;
                                }
                            }
                            Ok(OfflineFrameType::Disconnection) => {
                                if v1
                                    .disconnection
                                    .as_ref()
                                    .and_then(|d| d.request_safe_to_disconnect)
                                    .unwrap_or(false)
                                {
                                    let _ = send_encrypted_offline(
                                        &mut stream,
                                        &mut channel,
                                        &make_disconnection_ack(),
                                    )
                                    .await;
                                }
                                break;
                            }
                            _ => {}
                        }
                    }
                }
            }
            Ok(Err(_)) => {
                // Receiver closed socket cleanly after receiving all bytes.
                break;
            }
            Err(_) => {
                let _ = send_encrypted_offline(
                    &mut stream,
                    &mut channel,
                    &make_disconnection_request(),
                )
                .await;
                break;
            }
        }
    }

    ack_tracker.finish(true)?;

    Ok(SentTransfer {
        remote_name: addr.to_string(),
        pin_code,
        bytes_sent,
        upgraded_to_p2p,
    })
}

async fn handle_upgrade_path_available(
    endpoint_id: &str,
    peer_addr: SocketAddr,
    bwu: &BandwidthUpgradeNegotiationFrame,
    cfg: &SessionConfig,
) -> Option<TcpStream> {
    let info = bwu.upgrade_path_info.as_ref()?;
    let cand = extract_upgrade_candidate(info)?;
    let upgrade_token = bwu
        .client_introduction
        .as_ref()
        .and_then(|c| c.last_endpoint_id.clone());

    if cfg.os_wifi_connect {
        if let (Some(ssid), Some(pass)) = (cand.ssid.as_deref(), cand.password.as_deref()) {
            let _ = try_join_p2p_wifi(ssid, pass).await;
        }
    }

    for addr in cand.addrs {
        if !is_allowed_upgrade_addr(peer_addr.ip(), addr.ip(), cand.medium) {
            warn!(
                "Rejected BWU upgrade candidate {addr}: outside peer {} subnet",
                peer_addr.ip()
            );
            continue;
        }
        if let Ok(Ok(mut new_stream)) =
            tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(addr)).await
        {
            let intro = OfflineFrame {
                version: Some(OfflineVersion::V1 as i32),
                v1: Some(OfflineV1Frame {
                    r#type: Some(OfflineFrameType::BandwidthUpgradeNegotiation as i32),
                    bandwidth_upgrade_negotiation: Some(BandwidthUpgradeNegotiationFrame {
                        event_type: Some(BwuEventType::ClientIntroduction as i32),
                        client_introduction: Some(ClientIntroduction {
                            endpoint_id: Some(endpoint_id.to_string()),
                            supports_disabling_encryption: Some(false),
                            last_endpoint_id: upgrade_token.clone(),
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            };
            if write_frame(&mut new_stream, &intro.encode_to_vec())
                .await
                .is_err()
            {
                continue;
            }
            if info.supports_client_introduction_ack.unwrap_or(false) {
                let Ok(ack_raw) =
                    read_frame_timed(&mut new_stream, Duration::from_secs(8)).await
                else {
                    continue;
                };
                if OfflineFrame::decode(ack_raw.as_slice()).is_err() {
                    continue;
                }
            }
            info!("Upgraded transport to {addr} (tier={:?})", classify_ip(addr.ip()));
            return Some(new_stream);
        }
    }
    warn!("BWU upgrade candidates unreachable, staying on prior channel");
    None
}

fn unique_path(path: PathBuf) -> PathBuf {
    if !path.exists() {
        return path;
    }
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let ext = path.extension().map(|e| e.to_string_lossy().to_string());
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    for i in 1..10_000 {
        let name = match &ext {
            Some(e) => format!("{stem} ({i}).{e}"),
            None => format!("{stem} ({i})"),
        };
        let candidate = parent.join(name);
        if !candidate.exists() {
            return candidate;
        }
    }
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keepalive_durations_respect_peer_values() {
        assert_eq!(
            negotiate_keepalive_durations(Some(4000), Some(20_000)),
            (Duration::from_millis(4000), Duration::from_millis(20_000))
        );
        assert_eq!(
            negotiate_keepalive_durations(None, None),
            (
                Duration::from_millis(DEFAULT_KEEPALIVE_INTERVAL_MS),
                Duration::from_millis(DEFAULT_KEEPALIVE_TIMEOUT_MS),
            )
        );
    }

    #[tokio::test]
    async fn read_frame_timed_errors_on_idle_peer() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _server = tokio::spawn(async move {
            let (_s, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        let err = read_frame_timed(&mut client, Duration::from_millis(50)).await;
        assert!(err.is_err());
    }

    #[tokio::test]
    async fn frame_reader_is_cancel_safe_across_select() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let payload: Vec<u8> = (0u32..4096).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();

        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut framed = Vec::with_capacity(4 + payload.len());
            framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            framed.extend_from_slice(&payload);
            let split = 137;
            s.write_all(&framed[..split]).await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(120)).await;
            s.write_all(&framed[split..]).await.unwrap();
            s.flush().await.unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let mut reader = FrameReader::new();
        let mut tick = tokio::time::interval(Duration::from_millis(25));
        let mut cancelled_ticks = 0usize;
        let received = loop {
            tokio::select! {
                _ = tick.tick() => {
                    cancelled_ticks += 1;
                }
                res = reader.next_frame(&mut client) => {
                    break res.unwrap();
                }
            }
        };
        assert!(cancelled_ticks >= 2, "expected multiple select cancellations");
        assert_eq!(received, expected);
        server.await.unwrap();
    }

    #[test]
    fn outbound_ack_tracker_succeeds_with_no_ack() {
        let mut tracker = OutboundAckTracker::new();
        tracker.track(101, 4096);
        assert!(!tracker.is_pending_empty());
        assert!(tracker.finish(true).is_ok());
        assert!(tracker.is_pending_empty());
    }

    #[test]
    fn outbound_ack_tracker_handles_payload_ack_and_received_ack() {
        let mut tracker = OutboundAckTracker::new();
        tracker.track(10, 500);
        tracker.track(20, 1024);

        // Modern PacketType::PayloadAck
        let pt1 = PayloadTransferFrame {
            packet_type: Some(PacketType::PayloadAck as i32),
            payload_header: Some(PayloadHeader {
                id: Some(10),
                ..Default::default()
            }),
            payload_chunk: None,
            control_message: None,
        };
        tracker.handle_payload_transfer(&pt1);

        // Legacy Control / PayloadReceivedAck
        let pt2 = PayloadTransferFrame {
            packet_type: Some(PacketType::Control as i32),
            payload_header: Some(PayloadHeader {
                id: Some(20),
                ..Default::default()
            }),
            payload_chunk: None,
            control_message: Some(ControlMessage {
                event: Some(ControlEventType::PayloadReceivedAck as i32),
                offset: Some(1024),
            }),
        };
        tracker.handle_payload_transfer(&pt2);

        assert!(tracker.is_pending_empty());
        assert!(tracker.finish(true).is_ok());
    }

    #[test]
    fn outbound_ack_tracker_succeeds_on_clean_disconnect_and_clears_pending() {
        let mut tracker = OutboundAckTracker::new();
        tracker.track(99, 8192);
        // Simulate clean disconnect before any ack arrives
        assert!(tracker.finish(true).is_ok());
        assert!(tracker.is_pending_empty());
    }

    #[test]
    fn outbound_ack_tracker_fails_on_payload_error() {
        let mut tracker = OutboundAckTracker::new();
        tracker.track(55, 100);
        let pt = PayloadTransferFrame {
            packet_type: Some(PacketType::Control as i32),
            payload_header: Some(PayloadHeader {
                id: Some(55),
                ..Default::default()
            }),
            payload_chunk: None,
            control_message: Some(ControlMessage {
                event: Some(ControlEventType::PayloadError as i32),
                offset: Some(10),
            }),
        };
        tracker.handle_payload_transfer(&pt);
        assert!(tracker.finish(true).is_err());
        assert!(tracker.is_pending_empty());
    }

    #[tokio::test]
    async fn part_cleanup_guard_removes_part_on_timeout() {
        let tmp = std::env::temp_dir().join("quickshare_rs_timeout_part_test.bin.part");
        std::fs::write(&tmp, b"partial").unwrap();
        let guard = PartFileCleanupGuard::default();
        guard.register(tmp.clone());

        let timed = tokio::time::timeout(Duration::from_millis(30), async {
            let _g = guard.clone();
            tokio::time::sleep(Duration::from_secs(5)).await;
        })
        .await;
        assert!(timed.is_err());
        assert!(tmp.exists(), "still registered until outer guard drops");
        drop(guard);
        assert!(!tmp.exists(), "outer timeout drop must delete .part file");
    }
}
