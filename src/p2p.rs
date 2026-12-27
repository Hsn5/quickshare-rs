use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use if_addrs::IfAddr;
use tracing::{info, warn};

use crate::proto::offline::{
    BandwidthUpgradeNegotiationFrame, BwuEventType, Medium, MediumMetadata, MediumRole,
    ServiceAddress, UpgradePathInfo, WifiDirectAuthType, WifiDirectCredentials,
    WifiHotspotCredentials, WifiLanSocket,
};
use crate::wifi_direct::ApBackendKind;

/// Transport priority tier. Lower enum variant = higher preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TransportTier {
    /// Wi-Fi Direct / SoftAP / Direct P2P subnet (e.g. 192.168.49.x, 192.168.137.x, 169.254.x.x).
    DirectP2p = 0,
    /// Standard local Wi-Fi / Ethernet LAN.
    WifiLan = 1,
    /// Loopback / other.
    Other = 2,
}

#[derive(Debug, Clone)]
pub struct LocalInterface {
    pub name: String,
    pub ip: Ipv4Addr,
    pub tier: TransportTier,
}

/// Classify an IPv4 address (and optional OS interface name) into Direct P2P vs Wi-Fi LAN.
pub fn classify_iface(name: &str, ip: Ipv4Addr) -> TransportTier {
    if ip.is_loopback() || ip.is_link_local() {
        return TransportTier::Other;
    }
    let lower = name.to_ascii_lowercase();
    if lower.contains("direct")
        || lower.contains("p2p")
        || lower.contains("hotspot")
        || lower.contains("local area connection*")
    {
        return TransportTier::DirectP2p;
    }
    classify_ip(IpAddr::V4(ip))
}

/// Classify an IP address by subnet into Direct P2P vs Wi-Fi LAN.
pub fn classify_ip(ip: IpAddr) -> TransportTier {
    let IpAddr::V4(v4) = ip else {
        return TransportTier::WifiLan;
    };
    let o = v4.octets();
    if v4.is_loopback() || v4.is_link_local() {
        return TransportTier::Other;
    }
    // Android Wi-Fi Direct GO (192.168.49.0/24) or Windows Mobile Hotspot / SoftAP (192.168.137.0/24).
    if o[0] == 192 && o[1] == 168 && (o[2] == 49 || o[2] == 137) {
        return TransportTier::DirectP2p;
    }
    TransportTier::WifiLan
}

/// Returns true if the adapter name belongs to a virtual/tunnel interface that should not be advertised.
pub fn is_virtual_adapter_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "hyper-v",
        "vethernet",
        "wsl",
        "vmware",
        "vmnet",
        "virtualbox",
        "vbox",
        "docker",
        "tailscale",
        "zerotier",
        "wireguard",
        "nordlynx",
        "tap-",
        "tun",
        "bluetooth",
        "teredo",
        "isatap",
        "loopback",
        "npcap",
    ]
    .iter()
    .any(|pat| lower.contains(pat))
}

/// Enumerate physical, non-loopback, non-APIPA IPv4 interfaces sorted with Direct P2P first.
pub fn list_local_interfaces() -> Vec<LocalInterface> {
    let mut out: Vec<LocalInterface> = if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|iface| match iface.addr {
            IfAddr::V4(v4)
                if !v4.ip.is_loopback()
                    && !v4.ip.is_link_local()
                    && !v4.ip.is_multicast()
                    && !v4.ip.is_unspecified()
                    && !is_virtual_adapter_name(&iface.name) =>
            {
                Some(LocalInterface {
                    tier: classify_iface(&iface.name, v4.ip),
                    name: iface.name,
                    ip: v4.ip,
                })
            }
            _ => None,
        })
        .collect();
    out.sort_by_key(|i| i.tier);
    out
}

/// Enumerate non-hotspot LAN IPv4 interfaces (excludes `192.168.137.0/24`, `192.168.49.0/24`,
/// and Direct/Hotspot adapters so WIFI_LAN never advertises an unroutable hotspot address).
pub fn list_lan_interfaces() -> Vec<LocalInterface> {
    list_local_interfaces()
        .into_iter()
        .filter(|i| i.tier != TransportTier::DirectP2p)
        .collect()
}

/// Pick the highest-priority local IPv4 interface (Direct P2P preferred over LAN).
pub fn preferred_local_ip() -> Option<LocalInterface> {
    list_local_interfaces().into_iter().next()
}

/// Pick the best LAN interface for a given peer IP, preferring the same `/24` subnet
/// and never returning a Direct P2P / hotspot interface (`192.168.137.x` / `192.168.49.x`).
pub fn preferred_local_ip_for_peer(peer_ip: Option<IpAddr>) -> Option<LocalInterface> {
    let ifaces = list_lan_interfaces();
    if let Some(IpAddr::V4(pv4)) = peer_ip {
        if let Some(same) = ifaces
            .iter()
            .find(|i| i.ip.octets()[..3] == pv4.octets()[..3])
        {
            return Some(same.clone());
        }
    }
    ifaces.into_iter().next()
}

/// Preferred mediums advertised in `ConnectionRequestFrame`, ordered by P2P priority.
pub fn preferred_mediums(prefer_p2p: bool) -> Vec<i32> {
    if prefer_p2p {
        vec![
            Medium::WifiDirect as i32,
            Medium::WifiHotspot as i32,
            Medium::WifiLan as i32,
        ]
    } else {
        vec![Medium::WifiLan as i32]
    }
}

/// Build `MediumMetadata` advertising P2P capabilities and best LAN IP.
/// Never advertises an auth type (e.g. `WIFI_DIRECT_WITH_DEVICE_NAME`) that our upgrade frame cannot satisfy.
pub fn build_medium_metadata(prefer_p2p: bool) -> MediumMetadata {
    let best_ip = preferred_local_ip_for_peer(None).map(|i| i.ip.octets().to_vec());
    MediumMetadata {
        supports_5_ghz: Some(true),
        ip_address: best_ip,
        supports_6_ghz: Some(false),
        ap_frequency: Some(5180),
        medium_role: Some(MediumRole {
            support_wifi_direct_group_owner: Some(prefer_p2p),
            support_wifi_direct_group_client: Some(prefer_p2p),
            support_wifi_hotspot_host: Some(prefer_p2p),
            support_wifi_hotspot_client: Some(prefer_p2p),
        }),
        supported_wifi_direct_auth_types: if prefer_p2p {
            vec![WifiDirectAuthType::WifiDirectWithPassword as i32]
        } else {
            vec![]
        },
        ..Default::default()
    }
}

/// Verify that every advertised `WifiDirectAuthType` in `MediumMetadata` can be satisfied
/// by the credentials carried in `bwu`'s `WifiDirectCredentials`.
pub fn validate_direct_credentials_consistency(
    meta: &MediumMetadata,
    bwu: &BandwidthUpgradeNegotiationFrame,
) -> Result<(), &'static str> {
    let Some(creds) = bwu
        .upgrade_path_info
        .as_ref()
        .and_then(|u| u.wifi_direct_credentials.as_ref())
    else {
        return Ok(());
    };
    for &auth in &meta.supported_wifi_direct_auth_types {
        if auth == WifiDirectAuthType::WifiDirectWithPassword as i32 {
            let ok = creds.ssid.as_deref().is_some_and(|s| !s.is_empty())
                && creds.password.as_deref().is_some_and(|p| p.len() >= 8);
            if !ok {
                return Err("WIFI_DIRECT_WITH_PASSWORD advertised without ssid+password");
            }
        } else if auth == WifiDirectAuthType::WifiDirectWithDeviceName as i32 {
            let ok = creds.device_name.as_deref().is_some_and(|d| !d.is_empty())
                && creds.pin.as_deref().is_some_and(|p| !p.is_empty());
            if !ok {
                return Err("WIFI_DIRECT_WITH_DEVICE_NAME advertised without device_name+pin");
            }
        } else if auth == WifiDirectAuthType::WifiDirectWithPin as i32 {
            let ok = creds.pin.as_deref().is_some_and(|p| !p.is_empty());
            if !ok {
                return Err("WIFI_DIRECT_WITH_PIN advertised without pin");
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectApConfig {
    pub kind: ApBackendKind,
    pub ssid: String,
    pub password: String,
    pub ip: Option<Ipv4Addr>,
}

/// Build an `UPGRADE_PATH_AVAILABLE` BWU frame for Wi-Fi Direct SoftAP (`Medium::WifiDirect`).
pub fn build_wifi_direct_upgrade_frame(
    ap: &DirectApConfig,
    gateway_ip: Ipv4Addr,
    port: u16,
) -> BandwidthUpgradeNegotiationFrame {
    BandwidthUpgradeNegotiationFrame {
        event_type: Some(BwuEventType::UpgradePathAvailable as i32),
        upgrade_path_info: Some(UpgradePathInfo {
            medium: Some(Medium::WifiDirect as i32),
            wifi_direct_credentials: Some(WifiDirectCredentials {
                ssid: Some(ap.ssid.clone()),
                password: Some(ap.password.clone()),
                port: Some(port as i32),
                frequency: Some(0),
                gateway: Some(gateway_ip.to_string()),
                ..Default::default()
            }),
            supports_disabling_encryption: Some(false),
            supports_client_introduction_ack: Some(true),
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// Build an `UPGRADE_PATH_AVAILABLE` BWU frame for Windows Legacy SoftAP (`Medium::WifiHotspot`).
pub fn build_wifi_hotspot_upgrade_frame(
    ap: &DirectApConfig,
    gateway_ip: Ipv4Addr,
    port: u16,
) -> BandwidthUpgradeNegotiationFrame {
    BandwidthUpgradeNegotiationFrame {
        event_type: Some(BwuEventType::UpgradePathAvailable as i32),
        upgrade_path_info: Some(UpgradePathInfo {
            medium: Some(Medium::WifiHotspot as i32),
            wifi_hotspot_credentials: Some(WifiHotspotCredentials {
                ssid: Some(ap.ssid.clone()),
                password: Some(ap.password.clone()),
                port: Some(port as i32),
                gateway: Some(gateway_ip.to_string()),
                frequency: Some(0),
                address_candidates: vec![ServiceAddress {
                    ip_address: Some(gateway_ip.octets().to_vec()),
                    port: Some(port as i32),
                }],
            }),
            supports_disabling_encryption: Some(false),
            supports_client_introduction_ack: Some(true),
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// Decide which direct medium/AP backend to start for a peer based on its advertised mediums.
pub fn plan_direct_upgrade(peer_mediums: &[i32], prefer_p2p: bool) -> Option<Medium> {
    if !prefer_p2p {
        return None;
    }
    if peer_mediums.is_empty() || peer_mediums.contains(&(Medium::WifiHotspot as i32)) {
        Some(Medium::WifiHotspot)
    } else if peer_mediums.contains(&(Medium::WifiDirect as i32)) {
        Some(Medium::WifiDirect)
    } else {
        None
    }
}

/// Build the BWU upgrade frame matching an already-started AP backend.
/// Returns `None` if the started backend does not match any medium the peer supports,
/// so we never advertise a mismatched medium.
pub fn build_upgrade_frame_for_ap(
    peer_mediums: &[i32],
    ap: &DirectApConfig,
    gateway_ip: Ipv4Addr,
    port: u16,
) -> Option<BandwidthUpgradeNegotiationFrame> {
    let supports_hotspot =
        peer_mediums.is_empty() || peer_mediums.contains(&(Medium::WifiHotspot as i32));
    let supports_direct =
        peer_mediums.is_empty() || peer_mediums.contains(&(Medium::WifiDirect as i32));
    match ap.kind {
        ApBackendKind::MobileHotspot if supports_hotspot => {
            Some(build_wifi_hotspot_upgrade_frame(ap, gateway_ip, port))
        }
        ApBackendKind::WiFiDirect if supports_direct => {
            Some(build_wifi_direct_upgrade_frame(ap, gateway_ip, port))
        }
        _ => None,
    }
}

/// Build an `UPGRADE_PATH_AVAILABLE` BWU frame pointing to a direct IPv4 socket (e.g. active P2P interface).
pub fn build_p2p_socket_upgrade_frame(ip: Ipv4Addr, port: u16) -> BandwidthUpgradeNegotiationFrame {
    let addr = ServiceAddress {
        ip_address: Some(ip.octets().to_vec()),
        port: Some(port as i32),
    };
    BandwidthUpgradeNegotiationFrame {
        event_type: Some(BwuEventType::UpgradePathAvailable as i32),
        upgrade_path_info: Some(UpgradePathInfo {
            medium: Some(Medium::WifiLan as i32),
            wifi_lan_socket: Some(WifiLanSocket {
                ip_address: Some(ip.octets().to_vec()),
                wifi_port: Some(port as i32),
                address_candidates: vec![addr],
            }),
            supports_disabling_encryption: Some(false),
            supports_client_introduction_ack: Some(true),
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// Check whether a BWU upgrade candidate IP is allowed for a session with `peer_ip`.
pub fn is_allowed_upgrade_addr(peer_ip: IpAddr, candidate_ip: IpAddr, medium: i32) -> bool {
    if peer_ip.is_loopback() {
        return candidate_ip.is_loopback();
    }
    if candidate_ip.is_loopback() || candidate_ip.is_unspecified() || candidate_ip.is_multicast() {
        return false;
    }
    let same_subnet = match (peer_ip, candidate_ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) => a.octets()[..3] == b.octets()[..3],
        (IpAddr::V6(a), IpAddr::V6(b)) => a.segments()[..4] == b.segments()[..4],
        _ => false,
    };
    if same_subnet {
        return true;
    }
    if (medium == Medium::WifiDirect as i32 || medium == Medium::WifiHotspot as i32)
        && classify_ip(candidate_ip) == TransportTier::DirectP2p
    {
        return true;
    }
    false
}

/// Extract ordered `(SocketAddr, optional_ssid, optional_password)` upgrade candidates from `UpgradePathInfo`.
#[derive(Debug, Clone)]
pub struct UpgradeCandidate {
    pub medium: i32,
    pub addrs: Vec<SocketAddr>,
    pub ssid: Option<String>,
    pub password: Option<String>,
}

pub fn extract_upgrade_candidate(info: &UpgradePathInfo) -> Option<UpgradeCandidate> {
    let medium = info.medium.unwrap_or(Medium::UnknownMedium as i32);
    if let Some(wd) = &info.wifi_direct_credentials {
        let mut addrs = Vec::new();
        if let (Some(gw), Some(port)) = (&wd.gateway, wd.port) {
            if let Ok(ip) = gw.parse::<IpAddr>() {
                addrs.push(SocketAddr::new(ip, port as u16));
            }
        }
        return Some(UpgradeCandidate {
            medium,
            addrs,
            ssid: wd.ssid.clone(),
            password: wd.password.clone(),
        });
    }
    if let Some(hs) = &info.wifi_hotspot_credentials {
        let mut addrs = parse_service_addresses(&hs.address_candidates);
        if let (Some(gw), Some(port)) = (&hs.gateway, hs.port) {
            if let Ok(ip) = gw.parse::<IpAddr>() {
                let sa = SocketAddr::new(ip, port as u16);
                if !addrs.contains(&sa) {
                    addrs.push(sa);
                }
            }
        }
        return Some(UpgradeCandidate {
            medium,
            addrs,
            ssid: hs.ssid.clone(),
            password: hs.password.clone(),
        });
    }
    if let Some(lan) = &info.wifi_lan_socket {
        let mut addrs = parse_service_addresses(&lan.address_candidates);
        if let (Some(ip_bytes), Some(port)) = (&lan.ip_address, lan.wifi_port) {
            if let Some(ip) = bytes_to_ip(ip_bytes) {
                let sa = SocketAddr::new(ip, port as u16);
                if !addrs.contains(&sa) {
                    addrs.push(sa);
                }
            }
        }
        addrs.sort_by_key(|a| classify_ip(a.ip()));
        return Some(UpgradeCandidate {
            medium,
            addrs,
            ssid: None,
            password: None,
        });
    }
    None
}

fn parse_service_addresses(candidates: &[ServiceAddress]) -> Vec<SocketAddr> {
    candidates
        .iter()
        .filter_map(|c| {
            let ip = bytes_to_ip(c.ip_address.as_deref()?)?;
            let port = c.port? as u16;
            Some(SocketAddr::new(ip, port))
        })
        .collect()
}

fn bytes_to_ip(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => Some(IpAddr::V4(Ipv4Addr::new(
            bytes[0], bytes[1], bytes[2], bytes[3],
        ))),
        16 => {
            let arr: [u8; 16] = bytes.try_into().ok()?;
            Some(IpAddr::V6(arr.into()))
        }
        _ => None,
    }
}

/// Validate Wi-Fi SSID (1..=32 bytes, no control chars) and WPA2 passphrase (8..=63 chars, no control chars).
pub fn validate_wifi_credentials(ssid: &str, password: &str) -> Result<(), &'static str> {
    if ssid.is_empty() || ssid.len() > 32 {
        return Err("SSID must be 1..=32 bytes");
    }
    if ssid.chars().any(|c| c.is_control()) {
        return Err("SSID contains invalid control characters");
    }
    if password.len() < 8 || password.len() > 63 {
        return Err("Password must be 8..=63 characters");
    }
    if password.chars().any(|c| c.is_control()) {
        return Err("Password contains invalid control characters");
    }
    Ok(())
}

/// Escape XML special characters (`&`, `<`, `>`, `"`, `'`) before interpolating into a WLAN profile.
pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// Best-effort OS Wi-Fi SoftAP/Direct join helper (Windows `netsh wlan` / Linux `nmcli`).
/// Only invoked if `--os-wifi-connect` is explicitly enabled and SSID/password are provided.
pub async fn try_join_p2p_wifi(ssid: &str, password: &str) -> bool {
    if let Err(reason) = validate_wifi_credentials(ssid, password) {
        warn!("Refusing P2P Wi-Fi association due to invalid credentials: {reason}");
        return false;
    }
    info!("Attempting OS Wi-Fi P2P association to SSID '{ssid}'");
    #[cfg(target_os = "windows")]
    {
        let esc_ssid = xml_escape(ssid);
        let esc_pass = xml_escape(password);
        let profile_xml = format!(
            r#"<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>{esc_ssid}</name>
  <SSIDConfig><SSID><name>{esc_ssid}</name></SSID></SSIDConfig>
  <connectionType>ESS</connectionType>
  <connectionMode>manual</connectionMode>
  <MSM><security>
    <authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption><useOneX>false</useOneX></authEncryption>
    <sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>{esc_pass}</keyMaterial></sharedKey>
  </security></MSM>
</WLANProfile>"#
        );
        let tmp = std::env::temp_dir().join("quickshare_p2p_profile.xml");
        if std::fs::write(&tmp, profile_xml).is_err() {
            return false;
        }
        let add = tokio::process::Command::new("netsh")
            .args(["wlan", "add", "profile", &format!("filename={}", tmp.display())])
            .output()
            .await;
        let _ = std::fs::remove_file(&tmp);
        if !add.map(|o| o.status.success()).unwrap_or(false) {
            warn!("netsh wlan add profile failed");
            return false;
        }
        let conn = tokio::process::Command::new("netsh")
            .args(["wlan", "connect", &format!("name={ssid}")])
            .output()
            .await;
        let connected = conn.map(|o| o.status.success()).unwrap_or(false);
        let _ = tokio::process::Command::new("netsh")
            .args(["wlan", "delete", "profile", &format!("name={ssid}")])
            .output()
            .await;
        return connected;
    }
    #[cfg(target_os = "linux")]
    {
        let out = tokio::process::Command::new("nmcli")
            .args(["device", "wifi", "connect", ssid, "password", password])
            .output()
            .await;
        return out.map(|o| o.status.success()).unwrap_or(false);
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = (ssid, password);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p2p_subnet_outranks_lan() {
        let p2p = classify_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 49, 1)));
        let softap = classify_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 137, 1)));
        let apipa = classify_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 10, 5)));
        let lan = classify_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)));

        assert_eq!(p2p, TransportTier::DirectP2p);
        assert_eq!(softap, TransportTier::DirectP2p);
        assert_eq!(apipa, TransportTier::Other);
        assert_eq!(lan, TransportTier::WifiLan);
        assert!(p2p < lan);
        assert!(lan < apipa);
    }

    #[test]
    fn extract_bwu_candidates_orders_p2p_first() {
        let info = UpgradePathInfo {
            medium: Some(Medium::WifiLan as i32),
            wifi_lan_socket: Some(WifiLanSocket {
                ip_address: Some(vec![192, 168, 1, 20]),
                wifi_port: Some(9000),
                address_candidates: vec![
                    ServiceAddress {
                        ip_address: Some(vec![192, 168, 1, 20]),
                        port: Some(9000),
                    },
                    ServiceAddress {
                        ip_address: Some(vec![192, 168, 49, 1]),
                        port: Some(9000),
                    },
                ],
            }),
            ..Default::default()
        };
        let cand = extract_upgrade_candidate(&info).unwrap();
        assert_eq!(
            cand.addrs[0],
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 49, 1)), 9000)
        );
    }

    #[test]
    fn preferred_mediums_only_implemented() {
        assert_eq!(preferred_mediums(false), vec![Medium::WifiLan as i32]);
        assert_eq!(
            preferred_mediums(true),
            vec![
                Medium::WifiDirect as i32,
                Medium::WifiHotspot as i32,
                Medium::WifiLan as i32,
            ]
        );
    }

    #[test]
    fn build_wifi_direct_upgrade_frame_sets_wifi_direct_medium() {
        let ap = DirectApConfig {
            kind: ApBackendKind::WiFiDirect,
            ssid: "DIRECT-QS-TEST".to_string(),
            password: "pass1234".to_string(),
            ip: Some(Ipv4Addr::new(192, 168, 137, 1)),
        };
        let frame = build_wifi_direct_upgrade_frame(&ap, Ipv4Addr::new(192, 168, 137, 1), 45555);
        let info = frame.upgrade_path_info.unwrap();
        assert_eq!(info.medium, Some(Medium::WifiDirect as i32));
        let creds = info.wifi_direct_credentials.unwrap();
        assert_eq!(creds.ssid.as_deref(), Some("DIRECT-QS-TEST"));
        assert_eq!(creds.gateway.as_deref(), Some("192.168.137.1"));
        assert_eq!(creds.port, Some(45555));
    }

    #[test]
    fn upgrade_addr_must_match_peer_subnet() {
        let peer: IpAddr = "192.168.1.42".parse().unwrap();
        assert!(is_allowed_upgrade_addr(
            peer,
            "192.168.1.99".parse().unwrap(),
            Medium::WifiLan as i32
        ));
        assert!(!is_allowed_upgrade_addr(
            peer,
            "10.0.0.5".parse().unwrap(),
            Medium::WifiLan as i32
        ));
        assert!(!is_allowed_upgrade_addr(
            peer,
            "127.0.0.1".parse().unwrap(),
            Medium::WifiLan as i32
        ));
        assert!(is_allowed_upgrade_addr(
            peer,
            "192.168.137.1".parse().unwrap(),
            Medium::WifiDirect as i32
        ));
        assert!(is_allowed_upgrade_addr(
            "127.0.0.1".parse().unwrap(),
            "127.0.0.1".parse().unwrap(),
            Medium::WifiLan as i32
        ));
    }

    #[test]
    fn virtual_adapters_filtered_out() {
        assert!(is_virtual_adapter_name("vEthernet (WSL (Hyper-V firewall))"));
        assert!(is_virtual_adapter_name("VMware Network Adapter VMnet8"));
        assert!(is_virtual_adapter_name("VirtualBox Host-Only Ethernet Adapter"));
        assert!(is_virtual_adapter_name("Tailscale"));
        assert!(!is_virtual_adapter_name("Wi-Fi"));
        assert!(!is_virtual_adapter_name("Ethernet"));
        assert!(!is_virtual_adapter_name("Local Area Connection* 10"));
    }

    #[test]
    fn wifi_credentials_validation_and_xml_escape() {
        assert!(validate_wifi_credentials("DIRECT-QS-12", "pass1234").is_ok());
        assert!(validate_wifi_credentials("", "pass1234").is_err());
        assert!(validate_wifi_credentials("DIRECT-QS", "short").is_err());
        assert!(validate_wifi_credentials("bad\nssid", "pass1234").is_err());
        assert_eq!(xml_escape("a&b<c>\"d'"), "a&amp;b&lt;c&gt;&quot;d&apos;");
    }

    #[test]
    fn medium_metadata_and_wifi_direct_frame_are_consistent() {
        let meta = build_medium_metadata(true);
        assert_eq!(
            meta.supported_wifi_direct_auth_types,
            vec![WifiDirectAuthType::WifiDirectWithPassword as i32]
        );
        let ap = DirectApConfig {
            kind: ApBackendKind::WiFiDirect,
            ssid: "DIRECT-QS-AUTH".to_string(),
            password: "pass12345".to_string(),
            ip: Some(Ipv4Addr::new(192, 168, 49, 1)),
        };
        let frame = build_wifi_direct_upgrade_frame(&ap, Ipv4Addr::new(192, 168, 49, 1), 41000);
        assert!(validate_direct_credentials_consistency(&meta, &frame).is_ok());

        // Mismatched metadata claiming WITH_DEVICE_NAME must be rejected
        let mut bad_meta = meta.clone();
        bad_meta
            .supported_wifi_direct_auth_types
            .push(WifiDirectAuthType::WifiDirectWithDeviceName as i32);
        assert!(validate_direct_credentials_consistency(&bad_meta, &frame).is_err());
    }

    #[test]
    fn ap_backend_and_medium_decision_never_mismatches() {
        let gw = Ipv4Addr::new(192, 168, 137, 1);
        let hs_ap = DirectApConfig {
            kind: ApBackendKind::MobileHotspot,
            ssid: "DIRECT-QS-AP".to_string(),
            password: "secretpassword".to_string(),
            ip: Some(gw),
        };
        let wd_ap = DirectApConfig {
            kind: ApBackendKind::WiFiDirect,
            ssid: "DIRECT-QS-WD".to_string(),
            password: "secretpassword".to_string(),
            ip: Some(gw),
        };

        assert_eq!(
            plan_direct_upgrade(&[Medium::WifiHotspot as i32], true),
            Some(Medium::WifiHotspot)
        );
        assert_eq!(
            plan_direct_upgrade(&[Medium::WifiDirect as i32], true),
            Some(Medium::WifiDirect)
        );
        assert_eq!(
            plan_direct_upgrade(&[Medium::WifiLan as i32], true),
            None
        );

        let frame = build_upgrade_frame_for_ap(&[Medium::WifiHotspot as i32], &hs_ap, gw, 54321)
            .unwrap();
        assert_eq!(
            frame.upgrade_path_info.unwrap().medium,
            Some(Medium::WifiHotspot as i32)
        );

        // MobileHotspot AP must NEVER be offered as WifiDirect
        assert!(
            build_upgrade_frame_for_ap(&[Medium::WifiDirect as i32], &hs_ap, gw, 54321).is_none()
        );
        // WiFiDirect AP must NEVER be offered as WifiHotspot
        assert!(
            build_upgrade_frame_for_ap(&[Medium::WifiHotspot as i32], &wd_ap, gw, 54321).is_none()
        );
        // Matching WiFiDirect AP succeeds
        let wd_frame =
            build_upgrade_frame_for_ap(&[Medium::WifiDirect as i32], &wd_ap, gw, 54321).unwrap();
        assert_eq!(
            wd_frame.upgrade_path_info.unwrap().medium,
            Some(Medium::WifiDirect as i32)
        );
    }

    #[test]
    fn lan_interfaces_exclude_hotspot_subnet() {
        for iface in list_lan_interfaces() {
            assert_ne!(iface.tier, TransportTier::DirectP2p);
            assert_ne!(
                iface.ip.octets()[..3],
                [192, 168, 137],
                "LAN list must not include hotspot subnet"
            );
            assert_ne!(
                iface.ip.octets()[..3],
                [192, 168, 49],
                "LAN list must not include Wi-Fi Direct GO subnet"
            );
        }
    }
}
