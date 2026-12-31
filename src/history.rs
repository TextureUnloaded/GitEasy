use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

const MAX_HISTORY: usize = 25;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub name: String,
    pub path: String,
    pub risk_level: String,
    pub scanned_at: String,
    pub installed: bool,
    pub sha256: Option<String>,
}

pub struct HistoryManager {
    file_path: PathBuf,
}

impl HistoryManager {
    pub fn new() -> Self {
        let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
        let dir = base.join("GitEasy");
        let _ = fs::create_dir_all(&dir);
        Self {
            file_path: dir.join("history.json"),
        }
    }

    #[cfg(test)]
    pub fn with_path(file_path: PathBuf) -> Self {
        Self { file_path }
    }

    pub fn list(&self) -> Vec<HistoryEntry> {
        fs::read_to_string(&self.file_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn record(
        &self,
        name: &str,
        path: &Path,
        risk_level: &str,
        installed: bool,
        sha256: Option<String>,
    ) -> Vec<HistoryEntry> {
        let mut entries = self.list();
        let path_str = path.display().to_string();
        entries.retain(|e| e.path != path_str);
        entries.insert(
            0,
            HistoryEntry {
                name: name.to_string(),
                path: path_str,
                risk_level: risk_level.to_string(),
                scanned_at: Utc::now().format("%Y-%m-%d %H:%M UTC").to_string(),
                installed,
                sha256,
            },
        );
        entries.truncate(MAX_HISTORY);
        if let Ok(json) = serde_json::to_string_pretty(&entries) {
            let _ = fs::write(&self.file_path, json);
        }
        entries
    }

    pub fn clear(&self) {
        let _ = fs::remove_file(&self.file_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_records_deduplicates_and_clears() {
        let tmp = std::env::temp_dir().join(format!(
            "giteasy_hist_{}.json",
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let mgr = HistoryManager::with_path(tmp.clone());
        let p = Path::new("C:\\Temp\\demo_repo");

        mgr.record("demo_repo", p, "Very Low", false, Some("abc123".into()));
        let list = mgr.record("demo_repo", p, "Very Low", true, Some("abc123".into()));
        assert_eq!(list.len(), 1);
        assert!(list[0].installed);

        mgr.clear();
        assert!(mgr.list().is_empty());
        let _ = fs::remove_file(&tmp);
    }
}
