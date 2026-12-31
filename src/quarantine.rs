use crate::scanner::ScanReport;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub entry_id: String,
    pub name: String,
    pub original_path: String,
    pub quarantined_at: String,
    pub verdict: String,
    pub risk_score: u32,
    pub finding_count: usize,
    pub top_reasons: Vec<String>,
    pub archive_file: String,
    pub was_directory: bool,
}

pub struct QuarantineManager {
    pub vault_dir: PathBuf,
    manifest_path: PathBuf,
}

impl QuarantineManager {
    pub fn new() -> Self {
        let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
        let vault_dir = base.join("GitEasy").join("Quarantine");
        let _ = fs::create_dir_all(&vault_dir);
        let manifest_path = vault_dir.join("manifest.json");
        Self {
            vault_dir,
            manifest_path,
        }
    }

    pub fn list_entries(&self) -> Vec<QuarantineEntry> {
        fs::read_to_string(&self.manifest_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn save_manifest(&self, entries: &[QuarantineEntry]) -> io::Result<()> {
        let json = serde_json::to_string_pretty(entries)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        fs::write(&self.manifest_path, json)
    }

    pub fn is_protected_system_dir(target: &Path) -> bool {
        let canon = fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
        if canon.parent().is_none() {
            return true; // Drive root like C:\ or /
        }
        let protected: Vec<PathBuf> = [
            dirs::home_dir(),
            dirs::download_dir(),
            dirs::desktop_dir(),
            dirs::document_dir(),
            dirs::picture_dir(),
            dirs::video_dir(),
            dirs::audio_dir(),
        ]
        .into_iter()
        .flatten()
        .map(|p| fs::canonicalize(&p).unwrap_or(p))
        .collect();

        protected.iter().any(|p| *p == canon)
    }

    pub fn quarantine_path(
        &self,
        target: &Path,
        report: Option<&ScanReport>,
        remove_original: bool,
    ) -> Result<QuarantineEntry, String> {
        if !target.exists() {
            return Err(format!("Path does not exist: {}", target.display()));
        }
        if Self::is_protected_system_dir(target) {
            return Err(format!(
                "Refusing to quarantine protected folder '{}'. Please select a specific project subfolder or .zip archive instead!",
                target.display()
            ));
        }
        let _ = fs::create_dir_all(&self.vault_dir);

        let name = target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown")
            .to_string();
        let entry_id = format!("{:x}", Utc::now().timestamp_nanos_opt().unwrap_or(0));
        let short_id = &entry_id[entry_id.len().saturating_sub(10)..];
        let archive_file = format!("{}_{}.quarantine", name, short_id);
        let archive_path = self.vault_dir.join(&archive_file);
        let was_dir = target.is_dir();

        let file = File::create(&archive_path).map_err(|e| e.to_string())?;
        let mut zip = ZipWriter::new(file);
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        if was_dir {
            for entry in WalkDir::new(target).into_iter().flatten() {
                let p = entry.path();
                if p.is_file() {
                    let rel = p.strip_prefix(target).unwrap_or(p);
                    let rel_str = rel.to_string_lossy().replace('\\', "/");
                    zip.start_file(rel_str, options).map_err(|e| e.to_string())?;
                    let mut f = File::open(p).map_err(|e| e.to_string())?;
                    io::copy(&mut f, &mut zip).map_err(|e| e.to_string())?;
                }
            }
        } else {
            zip.start_file(&name, options).map_err(|e| e.to_string())?;
            let mut f = File::open(target).map_err(|e| e.to_string())?;
            io::copy(&mut f, &mut zip).map_err(|e| e.to_string())?;
        }
        zip.finish().map_err(|e| e.to_string())?;

        let mut top_reasons = Vec::new();
        if let Some(r) = report {
            for f in &r.findings {
                let reason = format!("[{}] {}", f.severity.label(), f.title);
                if !top_reasons.contains(&reason) {
                    top_reasons.push(reason);
                }
                if top_reasons.len() >= 5 {
                    break;
                }
            }
        }

        let entry = QuarantineEntry {
            entry_id: short_id.to_string(),
            name,
            original_path: target.display().to_string(),
            quarantined_at: Utc::now().format("%Y-%m-%d %H:%M UTC").to_string(),
            verdict: report.map(|r| r.verdict.label().to_string()).unwrap_or_else(|| "DANGEROUS".into()),
            risk_score: report.map(|r| r.risk_score).unwrap_or(100),
            finding_count: report.map(|r| r.findings.len()).unwrap_or(0),
            top_reasons,
            archive_file,
            was_directory: was_dir,
        };

        let mut entries = self.list_entries();
        entries.insert(0, entry.clone());
        self.save_manifest(&entries).map_err(|e| e.to_string())?;

        if remove_original {
            if was_dir {
                fs::remove_dir_all(target).map_err(|e| e.to_string())?;
            } else {
                fs::remove_file(target).map_err(|e| e.to_string())?;
            }
        }

        Ok(entry)
    }

    pub fn restore_entry(&self, entry_id: &str) -> Result<PathBuf, String> {
        let mut entries = self.list_entries();
        let pos = entries
            .iter()
            .position(|e| e.entry_id == entry_id)
            .ok_or_else(|| "Quarantine entry not found".to_string())?;
        let entry = entries[pos].clone();

        let archive_path = self.vault_dir.join(&entry.archive_file);
        let file = File::open(&archive_path).map_err(|e| e.to_string())?;
        let mut archive = ZipArchive::new(file).map_err(|e| e.to_string())?;
        let dest = PathBuf::from(&entry.original_path);

        if entry.was_directory {
            fs::create_dir_all(&dest).map_err(|e| e.to_string())?;
            for i in 0..archive.len() {
                let mut zf = archive.by_index(i).map_err(|e| e.to_string())?;
                let out_rel = zf
                    .enclosed_name()
                    .ok_or_else(|| "Blocked unsafe path in quarantine archive".to_string())?;
                let out_path = dest.join(out_rel);
                if zf.is_dir() {
                    fs::create_dir_all(&out_path).map_err(|e| e.to_string())?;
                } else {
                    if let Some(parent) = out_path.parent() {
                        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                    }
                    let mut out = File::create(&out_path).map_err(|e| e.to_string())?;
                    io::copy(&mut zf, &mut out).map_err(|e| e.to_string())?;
                }
            }
        } else if archive.len() > 0 {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            let mut zf = archive.by_index(0).map_err(|e| e.to_string())?;
            let mut out = File::create(&dest).map_err(|e| e.to_string())?;
            io::copy(&mut zf, &mut out).map_err(|e| e.to_string())?;
        }

        let _ = fs::remove_file(&archive_path);
        entries.remove(pos);
        self.save_manifest(&entries).map_err(|e| e.to_string())?;
        Ok(dest)
    }

    pub fn delete_entry(&self, entry_id: &str) {
        let mut entries = self.list_entries();
        if let Some(pos) = entries.iter().position(|e| e.entry_id == entry_id) {
            let archive_path = self.vault_dir.join(&entries[pos].archive_file);
            let _ = fs::remove_file(archive_path);
            entries.remove(pos);
            let _ = self.save_manifest(&entries);
        }
    }
}
