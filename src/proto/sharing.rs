#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum SharingVersion {
    UnknownVersion = 0,
    V1 = 1,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct SharingFrame {
    #[prost(enumeration = "SharingVersion", optional, tag = "1")]
    pub version: Option<i32>,
    #[prost(message, optional, tag = "2")]
    pub v1: Option<SharingV1Frame>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum SharingFrameType {
    UnknownFrameType = 0,
    Introduction = 1,
    Response = 2,
    PairedKeyEncryption = 3,
    PairedKeyResult = 4,
    CertificateInfo = 5,
    Cancel = 6,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct SharingV1Frame {
    #[prost(enumeration = "SharingFrameType", optional, tag = "1")]
    pub r#type: Option<i32>,
    #[prost(message, optional, tag = "2")]
    pub introduction: Option<IntroductionFrame>,
    #[prost(message, optional, tag = "3")]
    pub connection_response: Option<SharingConnectionResponseFrame>,
    #[prost(message, optional, tag = "4")]
    pub paired_key_encryption: Option<PairedKeyEncryptionFrame>,
    #[prost(message, optional, tag = "5")]
    pub paired_key_result: Option<PairedKeyResultFrame>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum FileType {
    Unknown = 0,
    Image = 1,
    Video = 2,
    AndroidApp = 3,
    Audio = 4,
    Document = 5,
    ContactCard = 6,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct FileMetadata {
    #[prost(string, optional, tag = "1")]
    pub name: Option<String>,
    #[prost(enumeration = "FileType", optional, tag = "2")]
    pub r#type: Option<i32>,
    #[prost(int64, optional, tag = "3")]
    pub payload_id: Option<i64>,
    #[prost(int64, optional, tag = "4")]
    pub size: Option<i64>,
    #[prost(string, optional, tag = "5")]
    pub mime_type: Option<String>,
    #[prost(int64, optional, tag = "6")]
    pub id: Option<i64>,
    #[prost(string, optional, tag = "7")]
    pub parent_folder: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum TextType {
    Unknown = 0,
    Text = 1,
    Url = 2,
    Address = 3,
    PhoneNumber = 4,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct TextMetadata {
    #[prost(string, optional, tag = "2")]
    pub text_title: Option<String>,
    #[prost(enumeration = "TextType", optional, tag = "3")]
    pub r#type: Option<i32>,
    #[prost(int64, optional, tag = "4")]
    pub payload_id: Option<i64>,
    #[prost(int64, optional, tag = "5")]
    pub size: Option<i64>,
    #[prost(int64, optional, tag = "6")]
    pub id: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum WifiSecurityType {
    UnknownSecurityType = 0,
    Open = 1,
    WpaPsk = 2,
    Wep = 3,
    Sae = 4,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct WifiCredentialsMetadata {
    #[prost(string, optional, tag = "2")]
    pub ssid: Option<String>,
    #[prost(enumeration = "WifiSecurityType", optional, tag = "3")]
    pub security_type: Option<i32>,
    #[prost(int64, optional, tag = "4")]
    pub payload_id: Option<i64>,
    #[prost(int64, optional, tag = "5")]
    pub id: Option<i64>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct IntroductionFrame {
    #[prost(message, repeated, tag = "1")]
    pub file_metadata: Vec<FileMetadata>,
    #[prost(message, repeated, tag = "2")]
    pub text_metadata: Vec<TextMetadata>,
    #[prost(string, optional, tag = "3")]
    pub required_package: Option<String>,
    #[prost(message, repeated, tag = "4")]
    pub wifi_credentials_metadata: Vec<WifiCredentialsMetadata>,
    #[prost(bool, optional, tag = "6")]
    pub start_transfer: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum SharingResponseStatus {
    Unknown = 0,
    Accept = 1,
    Reject = 2,
    NotEnoughSpace = 3,
    UnsupportedAttachmentType = 4,
    TimedOut = 5,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct SharingConnectionResponseFrame {
    #[prost(enumeration = "SharingResponseStatus", optional, tag = "1")]
    pub status: Option<i32>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct PairedKeyEncryptionFrame {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub signed_data: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub secret_id_hash: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "3")]
    pub optional_signed_data: Option<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum PairedKeyResultStatus {
    Unknown = 0,
    Success = 1,
    Fail = 2,
    Unable = 3,
    ShouldProvision = 4,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct PairedKeyResultFrame {
    #[prost(enumeration = "PairedKeyResultStatus", optional, tag = "1")]
    pub status: Option<i32>,
    #[prost(int32, optional, tag = "2")]
    pub os_type: Option<i32>,
}
