#[cfg(target_os = "windows")]
mod imp {
    use std::time::{Duration, Instant};

    use anyhow::{anyhow, Context, Result};
    use rand::Rng;
    use tracing::{info, warn};
    use super::format_wifi_qr;
    use windows::core::HSTRING;
    use windows::Devices::WiFiDirect::{
        WiFiDirectAdvertisementListenStateDiscoverability, WiFiDirectAdvertisementPublisher,
        WiFiDirectAdvertisementPublisherStatus,
    };
    use windows::Networking::Connectivity::NetworkInformation;
    use windows::Networking::NetworkOperators::{
        NetworkOperatorTetheringManager, TetheringOperationStatus, TetheringOperationalState,
    };
    use windows::Security::Credentials::PasswordCredential;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ApBackendKind {
        MobileHotspot,
        WiFiDirect,
    }

    enum ApBackend {
        MobileHotspot {
            manager: NetworkOperatorTetheringManager,
            we_started: bool,
        },
        WiFiDirect(WiFiDirectAdvertisementPublisher),
    }

    pub struct WiFiDirectAp {
        backend: ApBackend,
        pub ssid: String,
        pub password: String,
    }

    unsafe impl Send for WiFiDirectAp {}
    unsafe impl Sync for WiFiDirectAp {}

    fn gen_clean_creds() -> (String, String) {
        let mut rng = rand::thread_rng();
        let suffix: String = (0..4)
            .map(|_| rng.sample(rand::distributions::Alphanumeric) as char)
            .collect();
        let pass: String = (0..12)
            .map(|_| rng.sample(rand::distributions::Alphanumeric) as char)
            .collect();
        (format!("DIRECT-QS-{suffix}"), pass)
    }

    impl WiFiDirectAp {
        /// Start a Direct P2P AP. Prefers Windows Mobile Hotspot (`NetworkOperatorTetheringManager`)
        /// because it avoids the 120s `WFD_GROUP_OWNER_PROFILE` deauth cycle and keeps internet
        /// routing up so Android doesn't drop the connection. Falls back to `WiFiDirectAp`.
        pub fn start() -> Result<Self> {
            match Self::start_mobile_hotspot() {
                Ok(ap) => Ok(ap),
                Err(e) => {
                    warn!("Windows Mobile Hotspot unavailable ({e:#}); falling back to Wi-Fi Direct GO");
                    Self::start_wifi_direct_legacy()
                }
            }
        }

        /// Start the specific AP backend required for the negotiated Nearby Connections medium.
        /// Never silently substitutes a different backend whose wire credentials wouldn't match.
        pub fn start_for_medium(medium: crate::proto::offline::Medium) -> Result<Self> {
            match medium {
                crate::proto::offline::Medium::WifiHotspot => Self::start_mobile_hotspot(),
                crate::proto::offline::Medium::WifiDirect => Self::start_wifi_direct_legacy(),
                other => Err(anyhow!("No AP backend implemented for medium {other:?}")),
            }
        }

        pub fn kind(&self) -> ApBackendKind {
            match &self.backend {
                ApBackend::MobileHotspot { .. } => ApBackendKind::MobileHotspot,
                ApBackend::WiFiDirect(_) => ApBackendKind::WiFiDirect,
            }
        }

        fn start_mobile_hotspot() -> Result<Self> {
            let profile = NetworkInformation::GetInternetConnectionProfile()
                .context("GetInternetConnectionProfile (no active internet profile)")?;
            let manager = NetworkOperatorTetheringManager::CreateFromConnectionProfile(&profile)
                .context("NetworkOperatorTetheringManager::CreateFromConnectionProfile")?;

            let state = manager
                .TetheringOperationalState()
                .context("TetheringOperationalState")?;

            let we_started = if state == TetheringOperationalState::On {
                false
            } else {
                let cfg = manager
                    .GetCurrentAccessPointConfiguration()
                    .context("GetCurrentAccessPointConfiguration")?;
                let cur_ssid = cfg.Ssid().ok().map(|s| s.to_string()).unwrap_or_default();
                let cur_pass = cfg
                    .Passphrase()
                    .ok()
                    .map(|s| s.to_string())
                    .unwrap_or_default();
                if cur_ssid.is_empty() || cur_pass.len() < 8 {
                    let (new_ssid, new_pass) = gen_clean_creds();
                    cfg.SetSsid(&HSTRING::from(&new_ssid))
                        .context("SetSsid")?;
                    cfg.SetPassphrase(&HSTRING::from(&new_pass))
                        .context("SetPassphrase")?;
                    manager
                        .ConfigureAccessPointAsync(&cfg)
                        .context("ConfigureAccessPointAsync")?
                        .get()
                        .context("ConfigureAccessPointAsync::get")?;
                }
                let res = manager
                    .StartTetheringAsync()
                    .context("StartTetheringAsync")?
                    .get()
                    .context("StartTetheringAsync::get")?;
                let status = res.Status().context("TetheringOperationResult::Status")?;
                if status != TetheringOperationStatus::Success {
                    return Err(anyhow!("StartTetheringAsync failed: status={status:?}"));
                }
                true
            };

            let active_cfg = manager
                .GetCurrentAccessPointConfiguration()
                .context("read active hotspot config")?;
            let ssid = active_cfg.Ssid().context("active Ssid")?.to_string();
            let password = active_cfg
                .Passphrase()
                .context("active Passphrase")?
                .to_string();
            if ssid.is_empty() || password.is_empty() {
                if we_started {
                    let _ = manager.StopTetheringAsync().and_then(|op| op.get());
                }
                return Err(anyhow!("Mobile Hotspot returned empty SSID or passphrase"));
            }

            info!(
                "Windows Mobile Hotspot active (we_started={we_started}): SSID={ssid}"
            );
            Ok(Self {
                backend: ApBackend::MobileHotspot {
                    manager,
                    we_started,
                },
                ssid,
                password,
            })
        }

        fn start_wifi_direct_legacy() -> Result<Self> {
            let publisher = WiFiDirectAdvertisementPublisher::new()
                .context("WiFiDirectAdvertisementPublisher::new")?;
            let adv = publisher.Advertisement().context("Advertisement")?;
            adv.SetListenStateDiscoverability(
                WiFiDirectAdvertisementListenStateDiscoverability::Intensive,
            )
            .context("SetListenStateDiscoverability")?;
            adv.SetIsAutonomousGroupOwnerEnabled(true)
                .context("SetIsAutonomousGroupOwnerEnabled")?;

            let legacy = adv.LegacySettings().context("LegacySettings")?;
            legacy.SetIsEnabled(true).context("LegacySettings::SetIsEnabled")?;

            let (desired_ssid, desired_pass) = gen_clean_creds();
            legacy
                .SetSsid(&HSTRING::from(&desired_ssid))
                .context("LegacySettings::SetSsid")?;
            let cred = PasswordCredential::new().context("PasswordCredential::new")?;
            cred.SetPassword(&HSTRING::from(&desired_pass))
                .context("PasswordCredential::SetPassword")?;
            legacy
                .SetPassphrase(&cred)
                .context("LegacySettings::SetPassphrase")?;

            publisher.Start().context("WiFiDirectAdvertisementPublisher::Start")?;

            // Wait for the publisher to reach Started before reading back active credentials.
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                match publisher.Status() {
                    Ok(WiFiDirectAdvertisementPublisherStatus::Started) => break,
                    Ok(WiFiDirectAdvertisementPublisherStatus::Aborted) => {
                        return Err(anyhow!("Wi-Fi Direct AP publisher aborted by Windows"));
                    }
                    _ if Instant::now() >= deadline => {
                        break;
                    }
                    _ => std::thread::sleep(Duration::from_millis(50)),
                }
            }

            let actual_ssid = legacy
                .Ssid()
                .ok()
                .map(|s| s.to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or(desired_ssid);
            let actual_pass = legacy
                .Passphrase()
                .ok()
                .and_then(|p| p.Password().ok())
                .map(|s| s.to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or(desired_pass);

            info!("Wi-Fi Direct Group Owner SoftAP started: SSID={actual_ssid}");

            Ok(Self {
                backend: ApBackend::WiFiDirect(publisher),
                ssid: actual_ssid,
                password: actual_pass,
            })
        }

        pub fn wifi_qr_payload(&self) -> String {
            format_wifi_qr(&self.ssid, &self.password)
        }
    }

    impl Drop for WiFiDirectAp {
        fn drop(&mut self) {
            match &self.backend {
                ApBackend::MobileHotspot {
                    manager,
                    we_started,
                } => {
                    if *we_started {
                        let _ = manager.StopTetheringAsync().and_then(|op| op.get());
                    }
                }
                ApBackend::WiFiDirect(publisher) => {
                    let _ = publisher.Stop();
                }
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod imp {
    use anyhow::{anyhow, Result};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ApBackendKind {
        MobileHotspot,
        WiFiDirect,
    }

    pub struct WiFiDirectAp {
        pub ssid: String,
        pub password: String,
    }

    impl WiFiDirectAp {
        pub fn start() -> Result<Self> {
            Err(anyhow!("Wi-Fi Direct AP is only supported on Windows"))
        }

        pub fn start_for_medium(_medium: crate::proto::offline::Medium) -> Result<Self> {
            Err(anyhow!("Wi-Fi Direct AP is only supported on Windows"))
        }

        pub fn kind(&self) -> ApBackendKind {
            ApBackendKind::WiFiDirect
        }

        pub fn wifi_qr_payload(&self) -> String {
            format_wifi_qr(&self.ssid, &self.password)
        }
    }
}

pub use imp::{ApBackendKind, WiFiDirectAp};

pub fn format_wifi_qr(ssid: &str, password: &str) -> String {
    format!(
        "WIFI:T:WPA;S:{};P:{};;",
        escape_wifi_field(ssid),
        escape_wifi_field(password)
    )
}

fn escape_wifi_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(ch, '\\' | ';' | ',' | ':' | '"') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wifi_qr_escapes_special_chars() {
        let qr = format_wifi_qr("DIRECT-abPC;1", "pass:word\\x");
        assert_eq!(qr, "WIFI:T:WPA;S:DIRECT-abPC\\;1;P:pass\\:word\\\\x;;");
    }
}
