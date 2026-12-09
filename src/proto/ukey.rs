#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum Ukey2MessageType {
    UnknownDoNotUse = 0,
    Alert = 1,
    ClientInit = 2,
    ServerInit = 3,
    ClientFinish = 4,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Ukey2Message {
    #[prost(enumeration = "Ukey2MessageType", optional, tag = "1")]
    pub message_type: Option<i32>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub message_data: Option<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum AlertType {
    BadMessage = 1,
    BadMessageType = 2,
    IncorrectMessage = 3,
    BadMessageData = 4,
    BadVersion = 100,
    BadRandom = 101,
    BadHandshakeCipher = 102,
    BadNextProtocol = 103,
    BadPublicKey = 104,
    InternalError = 200,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Ukey2Alert {
    #[prost(enumeration = "AlertType", optional, tag = "1")]
    pub r#type: Option<i32>,
    #[prost(string, optional, tag = "2")]
    pub error_message: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum Ukey2HandshakeCipher {
    Reserved = 0,
    P256Sha512 = 100,
    Curve25519Sha512 = 200,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct CipherCommitment {
    #[prost(enumeration = "Ukey2HandshakeCipher", optional, tag = "1")]
    pub handshake_cipher: Option<i32>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub commitment: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Ukey2ClientInit {
    #[prost(int32, optional, tag = "1")]
    pub version: Option<i32>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub random: Option<Vec<u8>>,
    #[prost(message, repeated, tag = "3")]
    pub cipher_commitments: Vec<CipherCommitment>,
    #[prost(string, optional, tag = "4")]
    pub next_protocol: Option<String>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Ukey2ServerInit {
    #[prost(int32, optional, tag = "1")]
    pub version: Option<i32>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub random: Option<Vec<u8>>,
    #[prost(enumeration = "Ukey2HandshakeCipher", optional, tag = "3")]
    pub handshake_cipher: Option<i32>,
    #[prost(bytes = "vec", optional, tag = "4")]
    pub public_key: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Ukey2ClientFinished {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub public_key: Option<Vec<u8>>,
}
