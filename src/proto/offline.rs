#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum OfflineVersion {
    UnknownVersion = 0,
    V1 = 1,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct OfflineFrame {
    #[prost(enumeration = "OfflineVersion", optional, tag = "1")]
    pub version: Option<i32>,
    #[prost(message, optional, tag = "2")]
    pub v1: Option<OfflineV1Frame>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum OfflineFrameType {
    UnknownFrameType = 0,
    ConnectionRequest = 1,
    ConnectionResponse = 2,
    PayloadTransfer = 3,
    BandwidthUpgradeNegotiation = 4,
    KeepAlive = 5,
    Disconnection = 6,
    PairedKeyEncryption = 7,
    AuthenticationMessage = 8,
    AuthenticationResult = 9,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct OfflineV1Frame {
    #[prost(enumeration = "OfflineFrameType", optional, tag = "1")]
    pub r#type: Option<i32>,
    #[prost(message, optional, tag = "2")]
    pub connection_request: Option<ConnectionRequestFrame>,
    #[prost(message, optional, tag = "3")]
    pub connection_response: Option<ConnectionResponseFrame>,
    #[prost(message, optional, tag = "4")]
    pub payload_transfer: Option<PayloadTransferFrame>,
    #[prost(message, optional, tag = "5")]
    pub bandwidth_upgrade_negotiation: Option<BandwidthUpgradeNegotiationFrame>,
    #[prost(message, optional, tag = "6")]
    pub keep_alive: Option<KeepAliveFrame>,
    #[prost(message, optional, tag = "7")]
    pub disconnection: Option<DisconnectionFrame>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum Medium {
    UnknownMedium = 0,
    Mdns = 1,
    Bluetooth = 2,
    WifiHotspot = 3,
    Ble = 4,
    WifiLan = 5,
    WifiAware = 6,
    Nfc = 7,
    WifiDirect = 8,
    WebRtc = 9,
    BleL2cap = 10,
    Usb = 11,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ConnectionRequestFrame {
    #[prost(string, optional, tag = "1")]
    pub endpoint_id: Option<String>,
    #[prost(string, optional, tag = "2")]
    pub endpoint_name: Option<String>,
    #[prost(bytes = "vec", optional, tag = "3")]
    pub handshake_data: Option<Vec<u8>>,
    #[prost(int32, optional, tag = "4")]
    pub nonce: Option<i32>,
    #[prost(enumeration = "Medium", repeated, packed = "false", tag = "5")]
    pub mediums: Vec<i32>,
    #[prost(bytes = "vec", optional, tag = "6")]
    pub endpoint_info: Option<Vec<u8>>,
    #[prost(message, optional, tag = "7")]
    pub medium_metadata: Option<MediumMetadata>,
    #[prost(int32, optional, tag = "8")]
    pub keep_alive_interval_millis: Option<i32>,
    #[prost(int32, optional, tag = "9")]
    pub keep_alive_timeout_millis: Option<i32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum ResponseStatus {
    UnknownResponseStatus = 0,
    Accept = 1,
    Reject = 2,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ConnectionResponseFrame {
    #[prost(int32, optional, tag = "1")]
    pub status: Option<i32>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub handshake_data: Option<Vec<u8>>,
    #[prost(enumeration = "ResponseStatus", optional, tag = "3")]
    pub response: Option<i32>,
    #[prost(message, optional, tag = "4")]
    pub os_info: Option<OsInfo>,
    #[prost(int32, optional, tag = "5")]
    pub multiplex_socket_bitmask: Option<i32>,
    #[prost(int32, optional, tag = "7")]
    pub safe_to_disconnect_version: Option<i32>,
    #[prost(int32, optional, tag = "9")]
    pub keep_alive_timeout_millis: Option<i32>,
    #[prost(string, optional, tag = "10")]
    pub wifi_direct_device_name: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum PacketType {
    UnknownPacketType = 0,
    Data = 1,
    Control = 2,
    PayloadAck = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum PayloadType {
    UnknownPayloadType = 0,
    Bytes = 1,
    File = 2,
    Stream = 3,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct PayloadHeader {
    #[prost(int64, optional, tag = "1")]
    pub id: Option<i64>,
    #[prost(enumeration = "PayloadType", optional, tag = "2")]
    pub r#type: Option<i32>,
    #[prost(int64, optional, tag = "3")]
    pub total_size: Option<i64>,
    #[prost(bool, optional, tag = "4")]
    pub is_sensitive: Option<bool>,
    #[prost(string, optional, tag = "5")]
    pub file_name: Option<String>,
    #[prost(string, optional, tag = "6")]
    pub parent_folder: Option<String>,
    #[prost(int64, optional, tag = "7")]
    pub last_modified_timestamp_millis: Option<i64>,
}

pub const CHUNK_FLAG_LAST: i32 = 0x1;

#[derive(Clone, PartialEq, prost::Message)]
pub struct PayloadChunk {
    #[prost(int32, optional, tag = "1")]
    pub flags: Option<i32>,
    #[prost(int64, optional, tag = "2")]
    pub offset: Option<i64>,
    #[prost(bytes = "vec", optional, tag = "3")]
    pub body: Option<Vec<u8>>,
    #[prost(int32, optional, tag = "4")]
    pub index: Option<i32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum ControlEventType {
    UnknownEventType = 0,
    PayloadError = 1,
    PayloadCanceled = 2,
    PayloadReceivedAck = 3,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ControlMessage {
    #[prost(enumeration = "ControlEventType", optional, tag = "1")]
    pub event: Option<i32>,
    #[prost(int64, optional, tag = "2")]
    pub offset: Option<i64>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct PayloadTransferFrame {
    #[prost(enumeration = "PacketType", optional, tag = "1")]
    pub packet_type: Option<i32>,
    #[prost(message, optional, tag = "2")]
    pub payload_header: Option<PayloadHeader>,
    #[prost(message, optional, tag = "3")]
    pub payload_chunk: Option<PayloadChunk>,
    #[prost(message, optional, tag = "4")]
    pub control_message: Option<ControlMessage>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ServiceAddress {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub ip_address: Option<Vec<u8>>,
    #[prost(int32, optional, tag = "2")]
    pub port: Option<i32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum BwuEventType {
    UnknownEventType = 0,
    UpgradePathAvailable = 1,
    LastWriteToPriorChannel = 2,
    SafeToClosePriorChannel = 3,
    ClientIntroduction = 4,
    UpgradeFailure = 5,
    ClientIntroductionAck = 6,
    UpgradePathRequest = 7,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct WifiHotspotCredentials {
    #[prost(string, optional, tag = "1")]
    pub ssid: Option<String>,
    #[prost(string, optional, tag = "2")]
    pub password: Option<String>,
    #[prost(int32, optional, tag = "3")]
    pub port: Option<i32>,
    #[prost(string, optional, tag = "4")]
    pub gateway: Option<String>,
    #[prost(int32, optional, tag = "5")]
    pub frequency: Option<i32>,
    #[prost(message, repeated, tag = "6")]
    pub address_candidates: Vec<ServiceAddress>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct WifiLanSocket {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub ip_address: Option<Vec<u8>>,
    #[prost(int32, optional, tag = "2")]
    pub wifi_port: Option<i32>,
    #[prost(message, repeated, tag = "3")]
    pub address_candidates: Vec<ServiceAddress>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct WifiDirectCredentials {
    #[prost(string, optional, tag = "1")]
    pub ssid: Option<String>,
    #[prost(string, optional, tag = "2")]
    pub password: Option<String>,
    #[prost(int32, optional, tag = "3")]
    pub port: Option<i32>,
    #[prost(int32, optional, tag = "4")]
    pub frequency: Option<i32>,
    #[prost(string, optional, tag = "5")]
    pub gateway: Option<String>,
    #[prost(bytes = "vec", optional, tag = "6")]
    pub ip_v6_address: Option<Vec<u8>>,
    #[prost(string, optional, tag = "8")]
    pub pin: Option<String>,
    #[prost(string, optional, tag = "9")]
    pub device_name: Option<String>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct UpgradePathInfo {
    #[prost(enumeration = "Medium", optional, tag = "1")]
    pub medium: Option<i32>,
    #[prost(message, optional, tag = "2")]
    pub wifi_hotspot_credentials: Option<WifiHotspotCredentials>,
    #[prost(message, optional, tag = "3")]
    pub wifi_lan_socket: Option<WifiLanSocket>,
    #[prost(message, optional, tag = "6")]
    pub wifi_direct_credentials: Option<WifiDirectCredentials>,
    #[prost(bool, optional, tag = "7")]
    pub supports_disabling_encryption: Option<bool>,
    #[prost(bool, optional, tag = "9")]
    pub supports_client_introduction_ack: Option<bool>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ClientIntroduction {
    #[prost(string, optional, tag = "1")]
    pub endpoint_id: Option<String>,
    #[prost(bool, optional, tag = "2")]
    pub supports_disabling_encryption: Option<bool>,
    #[prost(string, optional, tag = "3")]
    pub last_endpoint_id: Option<String>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ClientIntroductionAck {}

#[derive(Clone, PartialEq, prost::Message)]
pub struct SafeToClosePriorChannel {
    #[prost(int32, optional, tag = "1")]
    pub sta_frequency: Option<i32>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct BandwidthUpgradeNegotiationFrame {
    #[prost(enumeration = "BwuEventType", optional, tag = "1")]
    pub event_type: Option<i32>,
    #[prost(message, optional, tag = "2")]
    pub upgrade_path_info: Option<UpgradePathInfo>,
    #[prost(message, optional, tag = "3")]
    pub client_introduction: Option<ClientIntroduction>,
    #[prost(message, optional, tag = "4")]
    pub client_introduction_ack: Option<ClientIntroductionAck>,
    #[prost(message, optional, tag = "5")]
    pub safe_to_close_prior_channel: Option<SafeToClosePriorChannel>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct KeepAliveFrame {
    #[prost(bool, optional, tag = "1")]
    pub ack: Option<bool>,
    #[prost(uint32, optional, tag = "2")]
    pub timeout_millis: Option<u32>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct DisconnectionFrame {
    #[prost(bool, optional, tag = "1")]
    pub request_safe_to_disconnect: Option<bool>,
    #[prost(bool, optional, tag = "2")]
    pub ack_safe_to_disconnect: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum WifiDirectAuthType {
    WifiDirectTypeUnknown = 0,
    WifiDirectWithPassword = 1,
    WifiDirectWithPin = 2,
    WifiDirectWithDeviceName = 3,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct MediumRole {
    #[prost(bool, optional, tag = "1")]
    pub support_wifi_direct_group_owner: Option<bool>,
    #[prost(bool, optional, tag = "2")]
    pub support_wifi_direct_group_client: Option<bool>,
    #[prost(bool, optional, tag = "3")]
    pub support_wifi_hotspot_host: Option<bool>,
    #[prost(bool, optional, tag = "4")]
    pub support_wifi_hotspot_client: Option<bool>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct MediumMetadata {
    #[prost(bool, optional, tag = "1")]
    pub supports_5_ghz: Option<bool>,
    #[prost(string, optional, tag = "2")]
    pub bssid: Option<String>,
    #[prost(bytes = "vec", optional, tag = "3")]
    pub ip_address: Option<Vec<u8>>,
    #[prost(bool, optional, tag = "4")]
    pub supports_6_ghz: Option<bool>,
    #[prost(int32, optional, tag = "6")]
    pub ap_frequency: Option<i32>,
    #[prost(message, optional, tag = "12")]
    pub medium_role: Option<MediumRole>,
    #[prost(enumeration = "WifiDirectAuthType", repeated, packed = "true", tag = "13")]
    pub supported_wifi_direct_auth_types: Vec<i32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum OsType {
    UnknownOsType = 0,
    Android = 1,
    ChromeOs = 2,
    Windows = 3,
    Apple = 4,
    Linux = 100,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct OsInfo {
    #[prost(enumeration = "OsType", optional, tag = "1")]
    pub r#type: Option<i32>,
}
