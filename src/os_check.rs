use std::process::Command;

#[derive(Debug, Clone)]
pub struct OsInfo {
    pub display_name: String,
    pub supported: bool,
    pub is_pro_or_higher: bool,
}

pub fn evaluate_windows_os(edition_id: &str, build_number: u32) -> OsInfo {
    let is_win11 = build_number >= 22000;
    let is_win10 = (10240..22000).contains(&build_number);
    let ed = edition_id.to_lowercase();
    let is_pro = ed.contains("professional") || ed.contains("enterprise") || ed.contains("education");
    let is_home = ed.contains("core") || ed.contains("home");

    let display_name = if is_win11 {
        if is_pro {
            "Windows 11 Pro".into()
        } else if is_home {
            "Windows 11 Home".into()
        } else {
            format!("Windows 11 {}", edition_id)
        }
    } else if is_win10 {
        if is_pro {
            "Windows 10 Pro".into()
        } else if is_home {
            "Windows 10 Home".into()
        } else {
            format!("Windows 10 {}", edition_id)
        }
    } else {
        format!("Windows (Build {})", build_number)
    };

    // Only allow: Windows 11 Home, Windows 10 Pro, Windows 11 Pro (and Pro-equivalent Enterprise/Education)
    let supported = (is_win11 && (is_home || is_pro)) || (is_win10 && is_pro);

    OsInfo {
        display_name,
        supported,
        is_pro_or_higher: is_pro,
    }
}

pub fn detect_current_os() -> OsInfo {
    #[cfg(target_os = "windows")]
    {
        let mut cmd = Command::new("powershell");
        cmd.args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            r#"$k = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'; "$($k.EditionID)|$($k.CurrentBuildNumber)""#,
        ]);
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000);
        }
        let raw = cmd
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        let parts: Vec<&str> = raw.split('|').collect();
        let edition = parts.first().copied().unwrap_or("Unknown");
        let build: u32 = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        evaluate_windows_os(edition, build)
    }

    #[cfg(target_os = "macos")]
    {
        OsInfo {
            display_name: "macOS".into(),
            supported: true,
            is_pro_or_higher: false,
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        OsInfo {
            display_name: "Linux".into(),
            supported: true,
            is_pro_or_higher: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_allows_win11_home_and_win10_or_11_pro() {
        assert!(evaluate_windows_os("Core", 22631).supported); // Windows 11 Home
        assert!(evaluate_windows_os("Professional", 22631).supported); // Windows 11 Pro
        assert!(evaluate_windows_os("Professional", 19045).supported); // Windows 10 Pro

        assert!(!evaluate_windows_os("Core", 19045).supported); // Windows 10 Home -> blocked
        assert!(!evaluate_windows_os("Core", 9600).supported); // Windows 8.1 -> blocked
        assert!(!evaluate_windows_os("Professional", 7601).supported); // Windows 7 -> blocked
    }
}
