use aes::Aes256;
use anyhow::{anyhow, bail, Context, Result};
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use num_bigint::{BigUint, ToBigInt};
use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::rand_core::OsRng;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::{EncodedPoint, PublicKey, SecretKey};
use prost::Message;
use rand::RngCore;
use sha2::{Digest, Sha256, Sha512};

use crate::proto::d2d::{DeviceToDeviceMessage, GcmMessageType, GcmMetadata};
use crate::proto::offline::OfflineFrame;
use crate::proto::securemessage::{
    EcP256PublicKey, EncScheme, GenericPublicKey, Header, HeaderAndBody, PublicKeyType,
    SecureMessage, SigScheme,
};
use crate::proto::ukey::{
    AlertType, CipherCommitment, Ukey2Alert, Ukey2ClientFinished, Ukey2ClientInit,
    Ukey2HandshakeCipher, Ukey2Message, Ukey2MessageType, Ukey2ServerInit,
};

type HmacSha256 = Hmac<Sha256>;
type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;

const NEXT_PROTOCOL: &str = "AES_256_CBC-HMAC_SHA256";
const D2D_SALT_HEX: &str = "82AA55A0D397F88346CA1CEE8D3909B95F13FA7DEB1D4AB38376B8256DA85510";
const KEY_SALT_HEX: &str = "BF9D2A53C63616D75DB0A7165B91C1EF73E537F2427405FA23610A4BE657642E";

/// Role in the UKEY2 key exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

/// Authenticated and encrypted D2D channel derived from a completed UKEY2 handshake.
#[derive(Debug, Clone)]
pub struct SecureChannel {
    send_enc_key: [u8; 32],
    send_hmac_key: [u8; 32],
    recv_enc_key: [u8; 32],
    recv_hmac_key: [u8; 32],
    send_seq: i32,
    recv_seq: i32,
    pub pin_code: String,
}

impl SecureChannel {
    /// Derive session keys and 4-digit PIN from UKEY2 handshake transcript.
    pub fn from_ukey2(
        role: Role,
        local_priv: &SecretKey,
        peer_generic_pub: &GenericPublicKey,
        raw_client_init: &[u8],
        raw_server_init: &[u8],
    ) -> Result<Self> {
        let peer_pub = decode_generic_p256(peer_generic_pub)?;
        let shared = diffie_hellman(local_priv.to_nonzero_scalar(), peer_pub.as_affine());
        let derived_secret = Sha256::digest(shared.raw_secret_bytes());

        let mut ukey_info = Vec::with_capacity(raw_client_init.len() + raw_server_init.len());
        ukey_info.extend_from_slice(raw_client_init);
        ukey_info.extend_from_slice(raw_server_init);

        let auth_string = hkdf_sha256(b"UKEY2 v1 auth", &derived_secret, &ukey_info, 32)?;
        let next_secret = hkdf_sha256(b"UKEY2 v1 next", &derived_secret, &ukey_info, 32)?;

        let d2d_salt = hex::decode(D2D_SALT_HEX)?;
        let d2d_client = hkdf_sha256(&d2d_salt, &next_secret, b"client", 32)?;
        let d2d_server = hkdf_sha256(&d2d_salt, &next_secret, b"server", 32)?;

        let key_salt = hex::decode(KEY_SALT_HEX)?;
        let client_enc = hkdf_sha256(&key_salt, &d2d_client, b"ENC:2", 32)?;
        let client_hmac = hkdf_sha256(&key_salt, &d2d_client, b"SIG:1", 32)?;
        let server_enc = hkdf_sha256(&key_salt, &d2d_server, b"ENC:2", 32)?;
        let server_hmac = hkdf_sha256(&key_salt, &d2d_server, b"SIG:1", 32)?;

        let (send_enc, send_hmac, recv_enc, recv_hmac) = match role {
            Role::Client => (client_enc, client_hmac, server_enc, server_hmac),
            Role::Server => (server_enc, server_hmac, client_enc, client_hmac),
        };

        Ok(Self {
            send_enc_key: send_enc.try_into().map_err(|_| anyhow!("bad key len"))?,
            send_hmac_key: send_hmac.try_into().map_err(|_| anyhow!("bad key len"))?,
            recv_enc_key: recv_enc.try_into().map_err(|_| anyhow!("bad key len"))?,
            recv_hmac_key: recv_hmac.try_into().map_err(|_| anyhow!("bad key len"))?,
            send_seq: 0,
            recv_seq: 0,
            pin_code: to_four_digit_pin(&auth_string),
        })
    }

    /// Encrypt and sign an `OfflineFrame` into a serialized `SecureMessage`.
    pub fn encrypt_frame(&mut self, frame: &OfflineFrame) -> Result<Vec<u8>> {
        self.send_seq += 1;
        let d2d = DeviceToDeviceMessage {
            message: Some(frame.encode_to_vec()),
            sequence_number: Some(self.send_seq),
        };
        let plaintext = d2d.encode_to_vec();

        let mut iv = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut iv);

        let encrypted = Aes256CbcEnc::new((&self.send_enc_key).into(), (&iv).into())
            .encrypt_padded_vec_mut::<Pkcs7>(&plaintext);

        let hb = HeaderAndBody {
            header: Header {
                signature_scheme: SigScheme::HmacSha256 as i32,
                encryption_scheme: EncScheme::Aes256Cbc as i32,
                verification_key_id: None,
                decryption_key_id: None,
                iv: Some(iv.to_vec()),
                public_metadata: Some(
                    GcmMetadata {
                        r#type: GcmMessageType::DeviceToDeviceMessage as i32,
                        version: Some(1),
                    }
                    .encode_to_vec(),
                ),
                associated_data_length: None,
            },
            body: encrypted,
        };
        let hb_bytes = hb.encode_to_vec();

        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.send_hmac_key)?;
        mac.update(&hb_bytes);
        let signature = mac.finalize().into_bytes().to_vec();

        let smsg = SecureMessage {
            header_and_body: hb_bytes,
            signature,
        };
        Ok(smsg.encode_to_vec())
    }

    /// Verify, decrypt, and decode a serialized `SecureMessage` into an `OfflineFrame`.
    pub fn decrypt_frame(&mut self, raw: &[u8]) -> Result<OfflineFrame> {
        let smsg = SecureMessage::decode(raw).context("decode SecureMessage")?;

        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.recv_hmac_key)?;
        mac.update(&smsg.header_and_body);
        mac.verify_slice(&smsg.signature)
            .map_err(|_| anyhow!("SecureMessage HMAC verification failed"))?;

        let hb = HeaderAndBody::decode(smsg.header_and_body.as_slice())
            .context("decode HeaderAndBody")?;
        let iv_slice = hb
            .header
            .iv
            .as_deref()
            .ok_or_else(|| anyhow!("SecureMessage missing IV"))?;
        let iv: [u8; 16] = iv_slice
            .try_into()
            .map_err(|_| anyhow!("Invalid IV length: {}", iv_slice.len()))?;

        let decrypted = Aes256CbcDec::new((&self.recv_enc_key).into(), (&iv).into())
            .decrypt_padded_vec_mut::<Pkcs7>(&hb.body)
            .map_err(|e| anyhow!("AES-256-CBC decrypt failed: {e}"))?;

        let d2d = DeviceToDeviceMessage::decode(decrypted.as_slice())
            .context("decode DeviceToDeviceMessage")?;
        self.recv_seq += 1;
        let seq = d2d.sequence_number.unwrap_or_default();
        if seq != self.recv_seq {
            bail!(
                "D2D sequence number mismatch: got {seq}, expected {}",
                self.recv_seq
            );
        }

        let payload = d2d.message.unwrap_or_default();
        OfflineFrame::decode(payload.as_slice()).context("decode inner OfflineFrame")
    }
}

/// Client-side UKEY2 state machine.
pub struct Ukey2ClientHandshake {
    priv_key: SecretKey,
    raw_client_init: Vec<u8>,
    raw_client_finish: Vec<u8>,
}

impl Ukey2ClientHandshake {
    /// Start a client UKEY2 handshake and return `(state, raw_client_init_frame)`.
    pub fn start() -> Result<(Self, Vec<u8>)> {
        let priv_key = SecretKey::random(&mut OsRng);
        let pub_generic = encode_generic_p256(&priv_key.public_key())?;

        let client_finish = Ukey2ClientFinished {
            public_key: Some(pub_generic.encode_to_vec()),
        };
        let client_finish_msg = Ukey2Message {
            message_type: Some(Ukey2MessageType::ClientFinish as i32),
            message_data: Some(client_finish.encode_to_vec()),
        };
        let raw_client_finish = client_finish_msg.encode_to_vec();
        let commitment = Sha512::digest(&raw_client_finish).to_vec();

        let mut random = vec![0u8; 32];
        rand::thread_rng().fill_bytes(&mut random);

        let client_init = Ukey2ClientInit {
            version: Some(1),
            random: Some(random),
            cipher_commitments: vec![CipherCommitment {
                handshake_cipher: Some(Ukey2HandshakeCipher::P256Sha512 as i32),
                commitment: Some(commitment),
            }],
            next_protocol: Some(NEXT_PROTOCOL.to_string()),
        };
        let client_init_msg = Ukey2Message {
            message_type: Some(Ukey2MessageType::ClientInit as i32),
            message_data: Some(client_init.encode_to_vec()),
        };
        let raw_client_init = client_init_msg.encode_to_vec();

        Ok((
            Self {
                priv_key,
                raw_client_init: raw_client_init.clone(),
                raw_client_finish,
            },
            raw_client_init,
        ))
    }

    /// Process `Ukey2ServerInit` and return `(raw_client_finish_frame, SecureChannel)`.
    pub fn finish(self, raw_server_init: &[u8]) -> Result<(Vec<u8>, SecureChannel)> {
        let msg = Ukey2Message::decode(raw_server_init).context("decode Ukey2Message")?;
        if msg.message_type != Some(Ukey2MessageType::ServerInit as i32) {
            bail!("Expected Ukey2 ServerInit, got {:?}", msg.message_type);
        }
        let server_init = Ukey2ServerInit::decode(msg.message_data.unwrap_or_default().as_slice())
            .context("decode Ukey2ServerInit")?;
        if server_init.version != Some(1) {
            bail!("Unsupported UKEY2 server version: {:?}", server_init.version);
        }
        if server_init.handshake_cipher != Some(Ukey2HandshakeCipher::P256Sha512 as i32) {
            bail!(
                "Unsupported server cipher: {:?}",
                server_init.handshake_cipher
            );
        }
        let peer_pub = GenericPublicKey::decode(
            server_init
                .public_key
                .as_deref()
                .ok_or_else(|| anyhow!("ServerInit missing public_key"))?,
        )
        .context("decode server GenericPublicKey")?;

        let channel = SecureChannel::from_ukey2(
            Role::Client,
            &self.priv_key,
            &peer_pub,
            &self.raw_client_init,
            raw_server_init,
        )?;
        Ok((self.raw_client_finish, channel))
    }
}

/// Server-side UKEY2 state machine.
pub struct Ukey2ServerHandshake {
    priv_key: SecretKey,
    commitment: Vec<u8>,
    raw_client_init: Vec<u8>,
    raw_server_init: Vec<u8>,
}

impl Ukey2ServerHandshake {
    /// Process `Ukey2ClientInit` and return `(state, raw_server_init_frame)` or a `Ukey2Alert` on error.
    pub fn accept_client_init(raw_client_init: &[u8]) -> std::result::Result<(Self, Vec<u8>), Vec<u8>> {
        let msg = match Ukey2Message::decode(raw_client_init) {
            Ok(m) => m,
            Err(_) => return Err(build_alert(AlertType::BadMessage)),
        };
        if msg.message_type != Some(Ukey2MessageType::ClientInit as i32) {
            return Err(build_alert(AlertType::BadMessageType));
        }
        let client_init = match Ukey2ClientInit::decode(msg.message_data.unwrap_or_default().as_slice()) {
            Ok(ci) => ci,
            Err(_) => return Err(build_alert(AlertType::BadMessageData)),
        };
        if client_init.version != Some(1) {
            return Err(build_alert(AlertType::BadVersion));
        }
        if client_init.random.as_deref().map(|r| r.len()).unwrap_or(0) != 32 {
            return Err(build_alert(AlertType::BadRandom));
        }
        let commitment = match client_init
            .cipher_commitments
            .into_iter()
            .find(|c| c.handshake_cipher == Some(Ukey2HandshakeCipher::P256Sha512 as i32))
            .and_then(|c| c.commitment)
        {
            Some(c) => c,
            None => return Err(build_alert(AlertType::BadHandshakeCipher)),
        };
        if client_init.next_protocol.as_deref() != Some(NEXT_PROTOCOL) {
            return Err(build_alert(AlertType::BadNextProtocol));
        }

        let priv_key = SecretKey::random(&mut OsRng);
        let pub_generic = match encode_generic_p256(&priv_key.public_key()) {
            Ok(p) => p,
            Err(_) => return Err(build_alert(AlertType::InternalError)),
        };

        let mut random = vec![0u8; 32];
        rand::thread_rng().fill_bytes(&mut random);

        let server_init = Ukey2ServerInit {
            version: Some(1),
            random: Some(random),
            handshake_cipher: Some(Ukey2HandshakeCipher::P256Sha512 as i32),
            public_key: Some(pub_generic.encode_to_vec()),
        };
        let server_init_msg = Ukey2Message {
            message_type: Some(Ukey2MessageType::ServerInit as i32),
            message_data: Some(server_init.encode_to_vec()),
        };
        let raw_server_init = server_init_msg.encode_to_vec();

        Ok((
            Self {
                priv_key,
                commitment,
                raw_client_init: raw_client_init.to_vec(),
                raw_server_init: raw_server_init.clone(),
            },
            raw_server_init,
        ))
    }

    /// Verify `Ukey2ClientFinished` against commitment and derive `SecureChannel`.
    pub fn finish(self, raw_client_finish: &[u8]) -> Result<SecureChannel> {
        let msg = Ukey2Message::decode(raw_client_finish).context("decode ClientFinish")?;
        if msg.message_type != Some(Ukey2MessageType::ClientFinish as i32) {
            bail!("Expected Ukey2 ClientFinish, got {:?}", msg.message_type);
        }
        let digest = Sha512::digest(raw_client_finish);
        if digest.as_slice() != self.commitment.as_slice() {
            bail!("UKEY2 commitment mismatch");
        }
        let finished = Ukey2ClientFinished::decode(msg.message_data.unwrap_or_default().as_slice())
            .context("decode Ukey2ClientFinished")?;
        let peer_pub = GenericPublicKey::decode(
            finished
                .public_key
                .as_deref()
                .ok_or_else(|| anyhow!("ClientFinished missing public_key"))?,
        )
        .context("decode client GenericPublicKey")?;

        SecureChannel::from_ukey2(
            Role::Server,
            &self.priv_key,
            &peer_pub,
            &self.raw_client_init,
            &self.raw_server_init,
        )
    }
}

fn build_alert(atype: AlertType) -> Vec<u8> {
    let alert = Ukey2Alert {
        r#type: Some(atype as i32),
        error_message: None,
    };
    Ukey2Message {
        message_type: Some(Ukey2MessageType::Alert as i32),
        message_data: Some(alert.encode_to_vec()),
    }
    .encode_to_vec()
}

pub fn encode_generic_p256(public_key: &PublicKey) -> Result<GenericPublicKey> {
    let point = public_key.to_encoded_point(false);
    let x = point.x().ok_or_else(|| anyhow!("Missing P256 X"))?;
    let y = point.y().ok_or_else(|| anyhow!("Missing P256 Y"))?;
    Ok(GenericPublicKey {
        r#type: PublicKeyType::EcP256 as i32,
        ec_p256_public_key: Some(EcP256PublicKey {
            x: encode_signed_coordinate(x),
            y: encode_signed_coordinate(y),
        }),
    })
}

fn encode_signed_coordinate(unsigned: &[u8]) -> Vec<u8> {
    let big = BigUint::from_bytes_be(unsigned)
        .to_bigint()
        .expect("BigUint to BigInt is infallible");
    big.to_signed_bytes_be()
}

fn decode_generic_p256(generic: &GenericPublicKey) -> Result<PublicKey> {
    if generic.r#type != PublicKeyType::EcP256 as i32 {
        bail!("Unsupported public key type: {}", generic.r#type);
    }
    let ec = generic
        .ec_p256_public_key
        .as_ref()
        .ok_or_else(|| anyhow!("Missing ec_p256_public_key"))?;
    let mut sec1 = Vec::with_capacity(65);
    sec1.push(0x04);
    sec1.extend_from_slice(&normalize_coord_32(&ec.x)?);
    sec1.extend_from_slice(&normalize_coord_32(&ec.y)?);
    let encoded = EncodedPoint::from_bytes(sec1)?;
    Option::from(PublicKey::from_encoded_point(&encoded))
        .ok_or_else(|| anyhow!("Invalid P-256 point"))
}

/// Normalize big-endian two's-complement coordinate bytes to an exact 32-byte unsigned scalar.
fn normalize_coord_32(bytes: &[u8]) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    if bytes.len() > 32 {
        let offset = bytes.len() - 32;
        if bytes[..offset].iter().any(|&b| b != 0) {
            bail!("P-256 coordinate overflows 32 bytes");
        }
        out.copy_from_slice(&bytes[offset..]);
    } else {
        let start = 32 - bytes.len();
        out[start..].copy_from_slice(bytes);
    }
    Ok(out)
}

fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], len: usize) -> Result<Vec<u8>> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = vec![0u8; len];
    hk.expand(info, &mut okm)
        .map_err(|e| anyhow!("HKDF expand failed: {e}"))?;
    Ok(okm)
}

/// Google Nearby Connections 4-digit verification PIN from UKEY2 `auth_string`.
pub fn to_four_digit_pin(bytes: &[u8]) -> String {
    const MODULO: i32 = 9973;
    const MULTIPLIER: i32 = 31;

    let mut hash: i32 = 0;
    let mut mult: i32 = 1;
    for &b in bytes {
        let signed = (b as i8) as i32;
        hash = (hash + signed * mult) % MODULO;
        mult = (mult * MULTIPLIER) % MODULO;
    }
    format!("{:04}", hash.abs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::offline::{KeepAliveFrame, OfflineFrame, OfflineFrameType, OfflineV1Frame, OfflineVersion};

    #[test]
    fn ukey2_handshake_and_secure_channel_roundtrip() {
        let (client_hs, client_init) = Ukey2ClientHandshake::start().unwrap();
        let (server_hs, server_init) = Ukey2ServerHandshake::accept_client_init(&client_init)
            .expect("server accept client init");
        let (client_finish, mut client_ch) = client_hs.finish(&server_init).unwrap();
        let mut server_ch = server_hs.finish(&client_finish).unwrap();

        assert_eq!(client_ch.pin_code.len(), 4);
        assert_eq!(client_ch.pin_code, server_ch.pin_code);

        let frame = OfflineFrame {
            version: Some(OfflineVersion::V1 as i32),
            v1: Some(OfflineV1Frame {
                r#type: Some(OfflineFrameType::KeepAlive as i32),
                keep_alive: Some(KeepAliveFrame {
                    ack: Some(true),
                    timeout_millis: Some(5000),
                }),
                ..Default::default()
            }),
        };

        let wire = client_ch.encrypt_frame(&frame).unwrap();
        let smsg = SecureMessage::decode(wire.as_slice()).unwrap();
        let hb = HeaderAndBody::decode(smsg.header_and_body.as_slice()).unwrap();
        let gcm = GcmMetadata::decode(hb.header.public_metadata.unwrap().as_slice()).unwrap();
        assert_eq!(gcm.r#type, 13);

        let decoded = server_ch.decrypt_frame(&wire).unwrap();
        assert_eq!(decoded, frame);

        // Tamper detection
        let mut tampered = wire.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(server_ch.decrypt_frame(&tampered).is_err());

        // Sequence replay rejection
        assert!(server_ch.decrypt_frame(&wire).is_err());
    }

    #[test]
    fn normalize_short_and_signed_coordinates() {
        let short = vec![0x12, 0x34];
        let norm = normalize_coord_32(&short).unwrap();
        assert_eq!(norm[30], 0x12);
        assert_eq!(norm[31], 0x34);
        assert!(norm[..30].iter().all(|&b| b == 0));

        let mut signed = vec![0x00];
        signed.extend_from_slice(&[0xAA; 32]);
        let norm2 = normalize_coord_32(&signed).unwrap();
        assert_eq!(norm2, [0xAA; 32]);
    }
}
