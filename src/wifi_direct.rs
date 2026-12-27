#[cfg(target_os = "windows")]
mod imp {
    use std::time::{Duration, Instant};

    use anyhow::{anyhow, Context, Result};
    use rand::Rng;
    use tracing::info;
    use super::format_wifi_qr;
    use windows::core::HSTRING;
    use windows::Devices::WiFiDirect::{
        WiFiDirectAdvertisementListenStateDiscoverability, WiFiDirectAdvertisementPublisher,
        WiFiDirectAdvertisementPublisherStatus,
    };
    use windows::Security::Credentials::PasswordCredential;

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

            // Set explicit clean alphanumeric SSID/password before Start() so Windows
            // doesn't regenerate a different passphrase after the publisher transitions to Started.
            let mut rng = rand::thread_rng();
            let suffix: String = (0..4)
                .map(|_| rng.sample(rand::distributions::Alphanumeric) as char)
                .collect();
            let desired_ssid = format!("DIRECT-QS-{suffix}");
            let desired_pass: String = (0..12)
                .map(|_| rng.sample(rand::distributions::Alphanumeric) as char)
                .collect();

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
                publisher,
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
