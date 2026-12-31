use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

const REMOTE_KEYS_URL: &str =
    "https://raw.githubusercontent.com/averyjames189-code/GitEasy/main/keys.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyStatus {
    Valid,
    Disabled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedLicense {
    pub key: String,
    pub status: KeyStatus,
}

#[derive(Debug, Clone, Deserialize)]
struct RemoteKeyRegistry {
    #[serde(default)]
    revoked_keys: Vec<String>,
}

fn license_file_path() -> PathBuf {
    let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
    let dir = base.join("GitEasy");
    let _ = fs::create_dir_all(&dir);
    dir.join("license.json")
}

pub fn load_saved_license() -> Option<SavedLicense> {
    fs::read_to_string(license_file_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
}

pub fn save_license(lic: &SavedLicense) {
    if let Ok(json) = serde_json::to_string_pretty(lic) {
        let _ = fs::write(license_file_path(), json);
    }
}

/// Evaluate a key against a list of revoked keys (case-insensitive, trimmed).
pub fn evaluate_key_against_list(key: &str, revoked: &[String]) -> KeyStatus {
    let needle = key.trim();
    if needle.is_empty() {
        return KeyStatus::Disabled;
    }
    if revoked.iter().any(|r| r.trim().eq_ignore_ascii_case(needle)) {
        KeyStatus::Disabled
    } else {
        KeyStatus::Valid
    }
}

/// Check the saved key against the remote GitHub `keys.json` revocation list.
/// Persists the updated status locally so revoked keys stay disabled even offline.
pub fn check_and_update_key_status(key: &str) -> KeyStatus {
    let trimmed = key.trim().to_string();
    if trimmed.is_empty() {
        return KeyStatus::Disabled;
    }

    let remote_status = ureq::get(REMOTE_KEYS_URL)
        .timeout(Duration::from_secs(8))
        .set("User-Agent", "GitEasy/0.1")
        .call()
        .ok()
        .and_then(|resp| resp.into_string().ok())
        .and_then(|body| serde_json::from_str::<RemoteKeyRegistry>(&body).ok())
        .map(|reg| evaluate_key_against_list(&trimmed, &reg.revoked_keys));

    let final_status = match remote_status {
        Some(s) => s,
        None => {
            // Offline fallback: preserve cached status (a revoked key stays Disabled offline)
            load_saved_license()
                .filter(|saved| saved.key.eq_ignore_ascii_case(&trimmed))
                .map(|saved| saved.status)
                .unwrap_or(KeyStatus::Valid)
        }
    };

    save_license(&SavedLicense {
        key: trimmed,
        status: final_status.clone(),
    });
    final_status
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_key_is_allowed_and_revoked_key_is_disabled() {
        let revoked = vec!["GITEASY-REVOKED-123".to_string(), "KEY-999".to_string()];
        assert_eq!(
            evaluate_key_against_list("GITEASY-ACTIVE-001", &revoked),
            KeyStatus::Valid
        );
        assert_eq!(
            evaluate_key_against_list("GITEASY-REVOKED-123", &revoked),
            KeyStatus::Disabled
        );
        assert_eq!(
            evaluate_key_against_list("  key-999  ", &revoked),
            KeyStatus::Disabled
        );
        assert_eq!(evaluate_key_against_list("", &revoked), KeyStatus::Disabled);
    }
}
