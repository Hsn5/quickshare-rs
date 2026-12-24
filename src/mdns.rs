use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use anyhow::{anyhow, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use mdns_sd::{AddrType, ServiceDaemon, ServiceEvent, ServiceInfo};
use rand::Rng;
use tokio::sync::mpsc;

use crate::p2p::{classify_ip, TransportTier};

pub const SERVICE_TYPE: &str = "_FC9F5ED42C8A._tcp.local.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceType {
    Unknown = 0,
    Phone = 1,
    Tablet = 2,
    Laptop = 3,
}

impl DeviceType {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Phone,
            2 => Self::Tablet,
            3 => Self::Laptop,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DiscoveredPeer {
    pub fullname: String,
    pub name: String,
    pub device_type: DeviceType,
    pub addrs: Vec<SocketAddr>,
    pub best_tier: TransportTier,
}

impl DiscoveredPeer {
    pub fn best_addr(&self) -> Option<SocketAddr> {
        self.addrs.first().copied()
    }
}

/// Generate a 4-byte ASCII alphanumeric endpoint ID (`A-Z0-9`), matching Nearby Connections.
pub fn gen_endpoint_id() -> [u8; 4] {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = rand::thread_rng();
    [
        ALPHABET[rng.gen_range(0..ALPHABET.len())],
        ALPHABET[rng.gen_range(0..ALPHABET.len())],
        ALPHABET[rng.gen_range(0..ALPHABET.len())],
        ALPHABET[rng.gen_range(0..ALPHABET.len())],
    ]
}

/// Build the 10-byte Quick Share mDNS instance name encoded in URL-safe base64 (no padding).
pub fn gen_mdns_name(endpoint_id: [u8; 4]) -> String {
    let mut raw = Vec::with_capacity(10);
    raw.push(0x23); // PCP
    raw.extend_from_slice(&endpoint_id);
    raw.extend_from_slice(&[0xFC, 0x9F, 0x5E]); // Service ID hash
    raw.extend_from_slice(&[0x00, 0x00]);
    URL_SAFE_NO_PAD.encode(raw)
}

/// Build the `n=` TXT record value (`Version|Visibility|DeviceType|Reserved` + 16 random bytes + len + name).
pub fn gen_mdns_endpoint_info(device_type: DeviceType, device_name: &str) -> String {
    let raw = encode_endpoint_info_bytes(device_type, device_name);
    URL_SAFE_NO_PAD.encode(raw)
}

/// Encode raw `endpoint_info` bytes used in both mDNS TXT `n=` and `ConnectionRequestFrame.endpoint_info`.
pub fn encode_endpoint_info_bytes(device_type: DeviceType, device_name: &str) -> Vec<u8> {
    let mut raw = Vec::with_capacity(18 + device_name.len());
    raw.push(((device_type as u8) & 0x07) << 1);
    let mut random = [0u8; 16];
    rand::thread_rng().fill(&mut random);
    raw.extend_from_slice(&random);
    let name_bytes = device_name.as_bytes();
    let len = name_bytes.len().min(255);
    raw.push(len as u8);
    raw.extend_from_slice(&name_bytes[..len]);
    raw
}

/// Parse the base64 `n=` TXT property into `(DeviceType, device_name)`.
pub fn parse_mdns_endpoint_info(encoded: &str) -> Result<(DeviceType, String)> {
    let decoded = URL_SAFE_NO_PAD.decode(encoded)?;
    parse_endpoint_info_bytes(&decoded)
}

/// Parse raw `endpoint_info` bytes into `(DeviceType, device_name)`.
pub fn parse_endpoint_info_bytes(bytes: &[u8]) -> Result<(DeviceType, String)> {
    if bytes.len() < 18 {
        return Err(anyhow!("endpoint_info too short: {} bytes", bytes.len()));
    }
    let device_type = DeviceType::from_u8((bytes[0] >> 1) & 0x07);
    let name_len = bytes[17] as usize;
    if name_len == 0 {
        return Ok((device_type, "Quick Share Device".to_string()));
    }
    if 18 + name_len > bytes.len() {
        return Err(anyhow!("endpoint_info name length out of bounds"));
    }
    let name = String::from_utf8(bytes[18..18 + name_len].to_vec())?;
    let name = if name.trim().is_empty() {
        "Quick Share Device".to_string()
    } else {
        name
    };
    Ok((device_type, name))
}

/// Advertise this host over mDNS `_FC9F5ED42C8A._tcp.local.`.
pub struct MdnsAdvertiser {
    daemon: ServiceDaemon,
    service_info: ServiceInfo,
    fullname: String,
    instance: String,
    host: String,
    port: u16,
    n_record: String,
}

impl MdnsAdvertiser {
    pub fn start(
        endpoint_id: [u8; 4],
        port: u16,
        device_type: DeviceType,
        device_name: &str,
        ips: &[IpAddr],
    ) -> Result<Self> {
        let daemon = ServiceDaemon::new()?;
        let instance = gen_mdns_name(endpoint_id);
        let n_record = gen_mdns_endpoint_info(device_type, device_name);
        let props = [("n", n_record.as_str())];
        let host = format!("{instance}._FC9F5ED42C8A._tcp.local.");

        let mut info = ServiceInfo::new(SERVICE_TYPE, &instance, &host, ips, port, &props[..])?;
        if ips.is_empty() {
            info = info.enable_addr_auto(AddrType::V4);
        }
        let fullname = info.get_fullname().to_string();
        daemon.register(info.clone())?;
        Ok(Self {
            daemon,
            service_info: info,
            fullname,
            instance,
            host,
            port,
            n_record,
        })
    }

    /// Re-announce the mDNS service with unsolicited broadcast so Android discovers it immediately.
    pub fn reannounce(&self) {
        if self.daemon.register_resend(&self.fullname).is_err() {
            let _ = self.daemon.register(self.service_info.clone());
        }
    }

    /// Update advertised IP addresses when local network interfaces change.
    pub fn update_ips(&mut self, ips: &[IpAddr]) -> Result<()> {
        if let Ok(rx) = self.daemon.unregister(&self.fullname) {
            let _ = rx.recv_timeout(Duration::from_millis(300));
        }
        let props = [("n", self.n_record.as_str())];
        let mut info = ServiceInfo::new(
            SERVICE_TYPE,
            &self.instance,
            &self.host,
            ips,
            self.port,
            &props[..],
        )?;
        if ips.is_empty() {
            info = info.enable_addr_auto(AddrType::V4);
        }
        self.fullname = info.get_fullname().to_string();
        self.service_info = info.clone();
        self.daemon.register(info)?;
        Ok(())
    }

    pub fn stop(&self) {
        if let Ok(rx) = self.daemon.unregister(&self.fullname) {
            let _ = rx.recv_timeout(Duration::from_millis(500));
        }
        let _ = self.daemon.shutdown();
    }
}

/// Discover nearby Quick Share peers via mDNS, ranking Direct P2P addresses ahead of LAN addresses.
pub async fn discover_peers(timeout: Duration) -> Result<Vec<DiscoveredPeer>> {
    discover_peers_streaming(timeout, |_| {}).await
}

/// Discover nearby Quick Share peers with BLE `0xFE2C` Fast Initiation wake and live streaming updates.
pub async fn discover_peers_streaming<F>(
    timeout: Duration,
    mut on_update: F,
) -> Result<Vec<DiscoveredPeer>>
where
    F: FnMut(Vec<DiscoveredPeer>),
{
    let _fast_init = crate::ble::BleFastInit::start_sender_fast_init().ok();
    let daemon = ServiceDaemon::new()?;
    let receiver = daemon.browse(SERVICE_TYPE)?;
    let local_ips = local_non_loopback_ips();

    let (tx, mut rx) = mpsc::channel::<ServiceEvent>(64);
    tokio::task::spawn_blocking(move || {
        while let Ok(ev) = receiver.recv() {
            if tx.blocking_send(ev).is_err() {
                break;
            }
        }
    });

    let mut peers: HashMap<String, DiscoveredPeer> = HashMap::new();
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);

    loop {
        tokio::select! {
            _ = &mut deadline => break,
            ev = rx.recv() => {
                let Some(ev) = ev else { break };
                match ev {
                    ServiceEvent::ServiceResolved(info) => {
                        let port = info.get_port();
                        let fallback_host = info
                            .get_hostname()
                            .trim_end_matches('.')
                            .trim_end_matches(".local")
                            .to_string();
                        let (dt, name) = info
                            .get_property("n")
                            .and_then(|n_prop| parse_mdns_endpoint_info(n_prop.val_str()).ok())
                            .unwrap_or_else(|| {
                                let label = if fallback_host.is_empty() {
                                    "Quick Share Device".to_string()
                                } else {
                                    fallback_host
                                };
                                (DeviceType::Unknown, label)
                            });

                        let mut addrs: Vec<SocketAddr> = info
                            .get_addresses_v4()
                            .into_iter()
                            .filter(|ip| !ip.is_loopback() && !local_ips.contains(ip))
                            .map(|ip| SocketAddr::new(IpAddr::V4(*ip), port))
                            .collect();
                        if addrs.is_empty() {
                            continue;
                        }
                        addrs.sort_by_key(|a| classify_ip(a.ip()));
                        let best_tier = classify_ip(addrs[0].ip());

                        let fullname = info.get_fullname().to_string();
                        peers.insert(fullname.clone(), DiscoveredPeer {
                            fullname,
                            name,
                            device_type: dt,
                            addrs,
                            best_tier,
                        });
                        let mut list: Vec<DiscoveredPeer> = peers.values().cloned().collect();
                        list.sort_by_key(|p| p.best_tier);
                        on_update(list);
                    }
                    ServiceEvent::ServiceRemoved(_, fullname) => {
                        if peers.remove(&fullname).is_some() {
                            let mut list: Vec<DiscoveredPeer> = peers.values().cloned().collect();
                            list.sort_by_key(|p| p.best_tier);
                            on_update(list);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    let _ = daemon.shutdown();
    let mut list: Vec<DiscoveredPeer> = peers.into_values().collect();
    list.sort_by_key(|p| p.best_tier);
    Ok(list)
}

fn local_non_loopback_ips() -> Vec<Ipv4Addr> {
    if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|iface| match iface.ip() {
            IpAddr::V4(v4) if !v4.is_loopback() => Some(v4),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mdns_endpoint_info_roundtrip() {
        let encoded = gen_mdns_endpoint_info(DeviceType::Laptop, "NEON-PC");
        let (dt, name) = parse_mdns_endpoint_info(&encoded).unwrap();
        assert_eq!(dt, DeviceType::Laptop);
        assert_eq!(name, "NEON-PC");
    }

    #[test]
    fn mdns_service_name_format() {
        let name = gen_mdns_name([0x41, 0x42, 0x43, 0x44]);
        let raw = URL_SAFE_NO_PAD.decode(&name).unwrap();
        assert_eq!(raw.len(), 10);
        assert_eq!(raw[0], 0x23);
        assert_eq!(&raw[1..5], b"ABCD");
        assert_eq!(&raw[5..8], &[0xFC, 0x9F, 0x5E]);
    }
}
