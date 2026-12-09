#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum GcmMessageType {
    EncryptionKeyInstruction = 1,
    AuthTokenMessage = 2,
    AuthTokenVerify = 3,
    DeviceInfoUpdate = 7,
    DeviceToDeviceResponderHelloPayload = 12,
    DeviceToDeviceMessage = 13,
    LoginNotification = 101,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct GcmMetadata {
    #[prost(enumeration = "GcmMessageType", required, tag = "1")]
    pub r#type: i32,
    #[prost(int32, optional, tag = "2")]
    pub version: Option<i32>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct DeviceToDeviceMessage {
    #[prost(bytes = "vec", optional, tag = "1")]
    pub message: Option<Vec<u8>>,
    #[prost(int32, optional, tag = "2")]
    pub sequence_number: Option<i32>,
}
