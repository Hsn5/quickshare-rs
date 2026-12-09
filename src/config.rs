use std::path::PathBuf;

use anyhow::Result;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppConfig {
    pub device_name: String,
    pub light_mode: bool,
    pub prefer_p2p: bool,
    pub p2p_ap_enabled: bool,
    pub os_wifi_connect: bool,
    pub auto_accept: bool,
    pub close_to_tray: bool,
    pub out_dir: PathBuf,
}

impl Default for AppConfig {
    fn default() -> Self {
        let out_dir = dirs::download_dir().unwrap_or_else(|| PathBuf::from("./downloads"));
        let default_name = format!(
            "QuickShare-{}",
            std::env::var("COMPUTERNAME")
                .or_else(|_| std::env::var("HOSTNAME"))
                .unwrap_or_else(|_| "PC".to_string())
        );
        Self {
            device_name: default_name,
            light_mode: false,
            prefer_p2p: true,
            p2p_ap_enabled: false,
            os_wifi_connect: false,
            auto_accept: false,
            close_to_tray: true,
            out_dir,
        }
    }
}

pub fn app_data_dir() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("QuickShareRS")
}

pub fn config_path() -> PathBuf {
    app_data_dir().join("config.ini")
}

impl AppConfig {
    pub fn load() -> Self {
        Self::load_from(&config_path())
    }

    pub fn load_from(path: &std::path::Path) -> Self {
        let mut cfg = Self::default();
        let Ok(raw) = std::fs::read_to_string(path) else {
            return cfg;
        };
        for line in raw.lines() {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let k = k.trim();
            let v = v.trim();
            match k {
                "device_name" if !v.is_empty() => cfg.device_name = v.to_string(),
                "light_mode" => cfg.light_mode = v == "true",
                "prefer_p2p" => cfg.prefer_p2p = v == "true",
                "p2p_ap_enabled" => cfg.p2p_ap_enabled = v == "true",
                "os_wifi_connect" => cfg.os_wifi_connect = v == "true",
                "auto_accept" => cfg.auto_accept = v == "true",
                "close_to_tray" => cfg.close_to_tray = v == "true",
                "out_dir" if !v.is_empty() => cfg.out_dir = PathBuf::from(v),
                _ => {}
            }
        }
        cfg
    }

    pub fn save(&self) -> Result<()> {
        self.save_to(&config_path())
    }

    pub fn save_to(&self, path: &std::path::Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let body = format!(
            "device_name={}\nlight_mode={}\nprefer_p2p={}\np2p_ap_enabled={}\nos_wifi_connect={}\nauto_accept={}\nclose_to_tray={}\nout_dir={}\n",
            self.device_name,
            self.light_mode,
            self.prefer_p2p,
            self.p2p_ap_enabled,
            self.os_wifi_connect,
            self.auto_accept,
            self.close_to_tray,
            self.out_dir.display()
        );
        std::fs::write(path, body)?;
        Ok(())
    }
}

#[cfg(target_os = "windows")]
fn startup_shortcut_path() -> Option<PathBuf> {
    let appdata = std::env::var_os("APPDATA")?;
    Some(
        PathBuf::from(appdata)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup")
            .join("QuickShare RS.lnk"),
    )
}

pub fn is_windows_startup_enabled() -> bool {
    #[cfg(target_os = "windows")]
    {
        startup_shortcut_path()
            .map(|p| p.exists())
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

pub fn set_windows_startup(enabled: bool) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        let Some(lnk) = startup_shortcut_path() else {
            return Ok(());
        };
        if !enabled {
            let _ = std::fs::remove_file(&lnk);
            return Ok(());
        }
        let exe = std::env::current_exe()?;
        let ui_exe = exe.parent().map(|p| p.join("QuickShareUI.exe"));
        let (target_exe, target_args) = match ui_exe {
            Some(ref p) if p.exists() => (p.as_path(), "--background"),
            _ => (exe.as_path(), "gui --background"),
        };
        let workdir = exe
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
            .unwrap_or_else(|| std::path::Path::new("."));
        let ico = workdir.join("assets").join("quickshare.ico");
        let icon_arg = if ico.exists() {
            format!("{},0", ico.display())
        } else {
            format!("{},0", target_exe.display())
        };
        let ps = format!(
            "$ws = New-Object -ComObject WScript.Shell; $sc = $ws.CreateShortcut('{}'); $sc.TargetPath = '{}'; $sc.Arguments = '{}'; $sc.WorkingDirectory = '{}'; $sc.IconLocation = '{}'; $sc.Save()",
            lnk.display().to_string().replace('\'', "''"),
            target_exe.display().to_string().replace('\'', "''"),
            target_args,
            workdir.display().to_string().replace('\'', "''"),
            icon_arg.replace('\'', "''"),
        );
        let _ = std::process::Command::new("powershell")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps])
            .status();
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = enabled;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_roundtrip_test() {
        let tmp = std::env::temp_dir().join("quickshare_rs_cfg_test.ini");
        let orig = AppConfig {
            device_name: "NEON-Box".to_string(),
            light_mode: true,
            prefer_p2p: true,
            p2p_ap_enabled: true,
            os_wifi_connect: false,
            auto_accept: true,
            close_to_tray: true,
            out_dir: PathBuf::from("C:\\Temp\\Drop"),
        };
        orig.save_to(&tmp).unwrap();
        let loaded = AppConfig::load_from(&tmp);
        assert_eq!(orig, loaded);
        let _ = std::fs::remove_file(&tmp);
    }
}
