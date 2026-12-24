#[cfg(target_os = "windows")]
mod imp {
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use anyhow::{Context, Result};
    use rand::RngCore;
    use tracing::{debug, info, warn};
    use windows::Devices::Bluetooth::Advertisement::{
        BluetoothLEAdvertisementDataSection, BluetoothLEAdvertisementPublisher,
        BluetoothLEAdvertisementReceivedEventArgs, BluetoothLEAdvertisementWatcher,
        BluetoothLEScanningMode,
    };
    use windows::Foundation::TypedEventHandler;
    use windows::Storage::Streams::{DataReader, DataWriter};

    const QS_SVC_HASH: [u8; 3] = [0xFC, 0x9F, 0x5E];
    const QS_CONN_MAC_EXTRA: [u8; 8] = [0xFC, 0x41, 0x16, 0xB6, 0x17, 0x20, 0x00, 0x00];
    // Capability prefix + implemented mediums only (WifiLan=0x05, Mdns=0x01; omits Ble/WifiAware/Nfc)
    const QS_MEDIUMS_TRAILING: [u8; 51] = [
        0x62, 0xF1, 0x03, 0x00, 0x82, 0x3F, 0xA0, 0x17, 0xFD, 0xF1, 0x70, 0x59, 0x6E, 0x1E, 0xD3,
        0x4D, 0xE0, 0x92, 0x56, 0x4D, 0x66, 0xD4, 0x29, 0x0F, 0x0F, 0x8F, 0x15, 0x05, 0x34, 0x7B,
        0x13, 0x23, 0x01, 0xEA, 0x7F, 0x92, 0xA8, 0xD8, 0xD4, 0x61, 0x84, 0x15, 0x05, 0x3F, 0x00,
        0x00, 0x83, 0x15, 0x01, 0x15, 0x7C,
    ];

    fn load_or_create_ble_identity() -> [u8; 16] {
        if let Some(dir) = dirs::config_dir() {
            let path = dir.join("quickshare-rs").join("ble_identity.bin");
            if let Ok(bytes) = std::fs::read(&path) {
                if bytes.len() == 16 {
                    let mut id = [0u8; 16];
                    id.copy_from_slice(&bytes);
                    return id;
                }
            }
            let mut id = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut id);
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(&path, &id);
            return id;
        }
        let mut id = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut id);
        id
    }

    fn build_fef3_service_data(
        endpoint_id: [u8; 4],
        device_type: u8,
        device_name: &str,
    ) -> Vec<u8> {
        let identity = load_or_create_ble_identity();
        let mut einfo = Vec::new();
        einfo.push((1 << 5) | ((device_type & 0x7) << 1));
        einfo.extend_from_slice(&identity);
        let name = device_name.as_bytes();
        let name_len = name.len().min(255);
        einfo.push(name_len as u8);
        einfo.extend_from_slice(&name[..name_len]);

        let mut data = Vec::new();
        data.push(0x23);
        data.extend_from_slice(&QS_SVC_HASH);
        data.extend_from_slice(&endpoint_id);
        data.push(einfo.len() as u8);
        data.extend_from_slice(&einfo);
        data.extend_from_slice(&QS_CONN_MAC_EXTRA);

        let mut sd = Vec::new();
        sd.push(0xF3);
        sd.push(0xFE);
        sd.push(0x48);
        sd.extend_from_slice(&QS_SVC_HASH);
        sd.extend_from_slice(&(data.len() as u32).to_be_bytes());
        sd.extend_from_slice(&data);
        sd.extend_from_slice(&QS_MEDIUMS_TRAILING);
        sd
    }

    pub struct BleFastInit {
        publisher: Option<BluetoothLEAdvertisementPublisher>,
        watcher: Option<BluetoothLEAdvertisementWatcher>,
    }

    unsafe impl Send for BleFastInit {}
    unsafe impl Sync for BleFastInit {}

    impl BleFastInit {
        /// Start `0xFE2C` watcher + best-effort `0xFEF3` extended BLE receiver advertisement.
        pub fn start_receiver_watcher<F>(
            endpoint_id: [u8; 4],
            device_type: u8,
            device_name: &str,
            on_peer_ble: F,
        ) -> Result<Self>
        where
            F: Fn() + Send + Sync + 'static,
        {
            let publisher = match start_fef3_publisher(endpoint_id, device_type, device_name) {
                Ok(p) => {
                    info!("BLE 0xFEF3 receiver extended advertiser started");
                    Some(p)
                }
                Err(e) => {
                    warn!("BLE 0xFEF3 extended advertiser unavailable: {e:#}");
                    None
                }
            };

            let watcher = match start_watcher(on_peer_ble) {
                Ok(w) => {
                    info!("BLE Fast Initiation (0xFE2C) receiver watcher started");
                    Some(w)
                }
                Err(e) => {
                    warn!("BLE 0xFE2C watcher unavailable: {e:#}");
                    None
                }
            };

            Ok(Self { publisher, watcher })
        }

        pub fn is_advertising(&self) -> bool {
            self.publisher.is_some()
        }

        pub fn is_watching(&self) -> bool {
            self.watcher.is_some()
        }

        /// Broadcast a legacy BLE `0xFE2C` Fast Initiation beacon to wake nearby Android/Samsung Quick Share receivers.
        pub fn start_sender_fast_init() -> Result<Self> {
            let publisher = BluetoothLEAdvertisementPublisher::new()
                .context("BluetoothLEAdvertisementPublisher::new")?;
            let raw: [u8; 14] = [
                0x2C, 0xFE, 0xFC, 0x12, 0x8E, 0x01, 0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ];
            let writer = DataWriter::new().context("DataWriter::new")?;
            writer.WriteBytes(&raw).context("WriteBytes")?;
            let buf = writer.DetachBuffer().context("DetachBuffer")?;
            let section = BluetoothLEAdvertisementDataSection::Create(0x16, &buf)
                .context("BluetoothLEAdvertisementDataSection::Create")?;
            let adv = publisher.Advertisement().context("Advertisement")?;
            adv.DataSections()
                .context("DataSections")?
                .Append(&section)
                .context("Append section")?;
            publisher.Start().context("publisher.Start")?;
            info!("BLE 0xFE2C Fast Initiation sender beacon started");
            Ok(Self {
                publisher: Some(publisher),
                watcher: None,
            })
        }
    }

    impl Drop for BleFastInit {
        fn drop(&mut self) {
            if let Some(p) = self.publisher.take() {
                let _ = p.Stop();
            }
            if let Some(w) = self.watcher.take() {
                let _ = w.Stop();
            }
        }
    }

    fn start_fef3_publisher(
        endpoint_id: [u8; 4],
        device_type: u8,
        device_name: &str,
    ) -> Result<BluetoothLEAdvertisementPublisher> {
        let publisher = BluetoothLEAdvertisementPublisher::new()
            .context("BluetoothLEAdvertisementPublisher::new")?;
        publisher
            .SetUseExtendedAdvertisement(true)
            .context("SetUseExtendedAdvertisement")?;

        let raw = build_fef3_service_data(endpoint_id, device_type, device_name);
        let writer = DataWriter::new().context("DataWriter::new")?;
        writer.WriteBytes(&raw).context("WriteBytes")?;
        let buf = writer.DetachBuffer().context("DetachBuffer")?;

        let section = BluetoothLEAdvertisementDataSection::Create(0x16, &buf)
            .context("BluetoothLEAdvertisementDataSection::Create")?;
        let adv = publisher.Advertisement().context("Advertisement")?;
        adv.DataSections()
            .context("DataSections")?
            .Append(&section)
            .context("Append section")?;
        publisher.Start().context("publisher.Start")?;
        Ok(publisher)
    }

    fn start_watcher<F>(on_peer_ble: F) -> Result<BluetoothLEAdvertisementWatcher>
    where
        F: Fn() + Send + Sync + 'static,
    {
        let watcher = BluetoothLEAdvertisementWatcher::new()
            .context("BluetoothLEAdvertisementWatcher::new")?;
        let _ = watcher.SetScanningMode(BluetoothLEScanningMode::Passive);

        let last_fire = Arc::new(Mutex::new(Instant::now() - Duration::from_secs(10)));
        let cb = Arc::new(on_peer_ble);

        let handler = TypedEventHandler::<
            BluetoothLEAdvertisementWatcher,
            BluetoothLEAdvertisementReceivedEventArgs,
        >::new(move |_sender, args| {
            let Some(args) = args.as_ref() else {
                return Ok(());
            };
            let Ok(adv) = args.Advertisement() else {
                return Ok(());
            };
            let Ok(sections) = adv.DataSections() else {
                return Ok(());
            };
            let count = sections.Size().unwrap_or(0);
            for idx in 0..count {
                let Ok(sec) = sections.GetAt(idx) else {
                    continue;
                };
                if sec.DataType().unwrap_or(0) != 0x16 {
                    continue;
                }
                let Ok(buf) = sec.Data() else { continue };
                let len = buf.Length().unwrap_or(0) as usize;
                if len < 2 {
                    continue;
                }
                let Ok(reader) = DataReader::FromBuffer(&buf) else {
                    continue;
                };
                let mut head = [0u8; 2];
                if reader.ReadBytes(&mut head).is_ok() && head == [0x2C, 0xFE] {
                    let mut guard = last_fire.lock().unwrap();
                    if guard.elapsed() >= Duration::from_secs(2) {
                        *guard = Instant::now();
                        drop(guard);
                        debug!("Detected nearby Quick Share BLE 0xFE2C beacon, re-announcing mDNS");
                        cb();
                    }
                    break;
                }
            }
            Ok(())
        });

        watcher.Received(&handler).context("watcher.Received")?;
        watcher.Start().context("watcher.Start")?;
        Ok(watcher)
    }
}

#[cfg(not(target_os = "windows"))]
mod imp {
    use anyhow::Result;

    pub struct BleFastInit;

    impl BleFastInit {
        pub fn start_receiver_watcher<F>(
            _endpoint_id: [u8; 4],
            _device_type: u8,
            _device_name: &str,
            _on_peer_ble: F,
        ) -> Result<Self>
        where
            F: Fn() + Send + Sync + 'static,
        {
            Ok(Self)
        }

        pub fn is_advertising(&self) -> bool {
            false
        }

        pub fn is_watching(&self) -> bool {
            false
        }

        pub fn start_sender_fast_init() -> Result<Self> {
            Ok(Self)
        }
    }
}

pub use imp::BleFastInit;
