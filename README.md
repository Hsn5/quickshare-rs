# quickshare-rs

Accountless, pure-Rust reverse-engineered implementation of **Google Quick Share** (Nearby Connections + Nearby Sharing) with **Direct P2P preference** over local Wi-Fi/LAN.

## Protocol Architecture
1. **Discovery (`src/mdns.rs`)**:
   - Advertises and browses `_FC9F5ED42C8A._tcp.local.` via mDNS.
   - Encodes/decodes the base64url `n=` TXT record (`Version|Visibility|DeviceType|Reserved` + 16 random bytes + UTF-8 device name).
2. **Transport & Crypto (`src/crypto.rs`)**:
   - 4-byte big-endian length-prefixed Protobuf frames (`src/proto/`).
   - **UKEY2** (`P256_SHA512`, `AES_256_CBC-HMAC_SHA256`) ECDH key exchange + HKDF-SHA256 session key derivation + 4-digit verification PIN.
   - **SecureMessage** (`AES-256-CBC` + PKCS7 + `HMAC-SHA256`) wrapping `DeviceToDeviceMessage` with monotonic sequence numbers.
3. **Accountless Sharing (`src/session.rs`)**:
   - Exchanges random `PairedKeyEncryptionFrame` tokens and responds with `PairedKeyResultFrame::Unable` (no Google account or cloud certificate required).
   - Streams `IntroductionFrame`, `ConnectionResponseFrame`, and 512 KiB `PayloadTransferFrame` file/text chunks.
4. **Direct P2P Preference (`src/p2p.rs`)**:
   - Ranks `DirectP2p` interfaces/subnets (`192.168.49.0/24`, `192.168.137.0/24`, `169.254.0.0/16`, `p2p`/`direct`/`hotspot` adapters) above `WifiLan`.
   - Advertises `[WIFI_DIRECT, WIFI_HOTSPOT, WIFI_LAN]` in `ConnectionRequestFrame.mediums` and `MediumMetadata`.
   - Implements live `BandwidthUpgradeNegotiationFrame` (`UPGRADE_PATH_AVAILABLE` -> `CLIENT_INTRODUCTION` -> `CLIENT_INTRODUCTION_ACK` -> `LAST_WRITE_TO_PRIOR_CHANNEL` -> `SAFE_TO_CLOSE_PRIOR_CHANNEL`) to swap sockets mid-session without re-running UKEY2.

## Build & Run
```powershell
cargo test
cargo build --release
.\target\release\quickshare-rs.exe receive --name "MyPC" --auto-accept
.\target\release\quickshare-rs.exe discover
.\target\release\quickshare-rs.exe send --to "MyPC" .\file.bin
.\target\release\quickshare-rs.exe send-text --to 192.168.1.50:12345 "hello"
```
