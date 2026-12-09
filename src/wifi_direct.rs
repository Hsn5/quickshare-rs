#[cfg(target_os = "windows")]
mod imp {
    use anyhow::{Context, Result};
    use tracing::info;
    use super::format_wifi_qr;
    use windows::Devices::WiFiDirect::{
        WiFiDirectAdvertisementListenStateDiscoverability, WiFiDirectAdvertisementPublisher,
    };

    pub struct WiFiDirectAp {
        publisher: WiFiDirectAdvertisementPublisher,
        pub ssid: String,
        pub password: String,
    }

    unsafe impl Send for WiFiDirectAp {}
    unsafe impl Sync for WiFiDirectAp {}

    impl WiFiDirectAp {
        /// Start a Windows Wi-Fi Direct Autonomous Group Owner (Legacy SoftAP) so phones
        /// can connect directly to this PC without going through a Wi-Fi router.
        pub fn start() -> Result<Self> {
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

            let ssid = legacy.Ssid().context("LegacySettings::Ssid")?.to_string();
            let password = legacy
                .Passphrase()
                .context("LegacySettings::Passphrase")?
                .Password()
                .context("PasswordCredential::Password")?
                .to_string();

            publisher.Start().context("WiFiDirectAdvertisementPublisher::Start")?;
            info!("Wi-Fi Direct Group Owner SoftAP started: SSID={ssid}");

            Ok(Self {
                publisher,
                ssid,
                password,
            })
        }

        pub fn wifi_qr_payload(&self) -> String {
            format_wifi_qr(&self.ssid, &self.password)
        }
    }

    impl Drop for WiFiDirectAp {
        fn drop(&mut self) {
            let _ = self.publisher.Stop();
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod imp {
    use anyhow::{anyhow, Result};

    pub struct WiFiDirectAp {
        pub ssid: String,
        pub password: String,
    }

    impl WiFiDirectAp {
        pub fn start() -> Result<Self> {
            Err(anyhow!("Wi-Fi Direct AP is only supported on Windows"))
        }

        pub fn wifi_qr_payload(&self) -> String {
            format_wifi_qr(&self.ssid, &self.password)
        }
    }
}

pub use imp::WiFiDirectAp;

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
