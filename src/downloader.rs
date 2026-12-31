use chrono::Utc;
use flate2::read::GzDecoder;
use regex::Regex;
use serde_json::Value;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;
use tar::Archive;
use zip::ZipArchive;

pub fn default_workspace_dir() -> PathBuf {
    let dir = dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("GitEasy_Projects");
    let _ = fs::create_dir_all(&dir);
    dir
}

pub fn default_downloads_dir() -> PathBuf {
    dirs::download_dir().unwrap_or_else(|| {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("Downloads")
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownloadSource {
    GitHub { owner: String, repo: String },
    GitLab { path: String, name: String },
    Codeberg { owner: String, repo: String },
    Bitbucket { owner: String, repo: String },
    Modrinth { slug: String },
    Thunderstore { namespace: String, name: String },
    PyPI { package: String },
    Npm { package: String },
    SourceForge { project: String },
    ItchIo { url: String, slug: String },
    DirectUrl { url: String, filename: String },
}

pub fn parse_download_source(input: &str) -> Result<DownloadSource, String> {
    let text = input.trim();
    if text.is_empty() {
        return Err("Enter a URL or owner/repo first.".into());
    }

    // 1. Direct file download URL (ends with known archive/binary/script extension)
    let lower = text.to_lowercase();
    let is_http = lower.starts_with("http://") || lower.starts_with("https://");
    let url_no_query = text.split('?').next().unwrap_or(text);
    let url_no_query_lower = url_no_query.to_lowercase();
    let direct_exts = [
        ".zip", ".tar.gz", ".tgz", ".jar", ".whl", ".mrpack", ".exe", ".msi", ".dll", ".dmg",
        ".pkg", ".ps1", ".sh", ".py", ".js", ".bat",
    ];
    if is_http && direct_exts.iter().any(|e| url_no_query_lower.ends_with(e)) {
        let filename = url_no_query
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("download.bin")
            .to_string();
        return Ok(DownloadSource::DirectUrl {
            url: text.to_string(),
            filename,
        });
    }

    // 2. GitHub (URL or owner/repo)
    let gh_re = Regex::new(
        r"^(?:https?://)?(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:/.*)?$",
    )
    .unwrap();
    let short_re = Regex::new(r"^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)$").unwrap();
    if let Some(cap) = gh_re.captures(text).or_else(|| short_re.captures(text)) {
        return Ok(DownloadSource::GitHub {
            owner: cap[1].to_string(),
            repo: cap[2].to_string(),
        });
    }

    // 3. GitLab
    let gl_re = Regex::new(
        r"^(?:https?://)?(?:www\.)?gitlab\.com/([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+?)(?:\.git)?(?:/-/.*|/)?$",
    )
    .unwrap();
    if let Some(cap) = gl_re.captures(text) {
        let path = cap[1].to_string();
        let name = path.rsplit('/').next().unwrap_or("repo").to_string();
        return Ok(DownloadSource::GitLab { path, name });
    }

    // 4. Codeberg
    let cb_re = Regex::new(
        r"^(?:https?://)?(?:www\.)?codeberg\.org/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:/.*)?$",
    )
    .unwrap();
    if let Some(cap) = cb_re.captures(text) {
        return Ok(DownloadSource::Codeberg {
            owner: cap[1].to_string(),
            repo: cap[2].to_string(),
        });
    }

    // 5. Bitbucket
    let bb_re = Regex::new(
        r"^(?:https?://)?(?:www\.)?bitbucket\.org/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:/.*)?$",
    )
    .unwrap();
    if let Some(cap) = bb_re.captures(text) {
        return Ok(DownloadSource::Bitbucket {
            owner: cap[1].to_string(),
            repo: cap[2].to_string(),
        });
    }

    // 6. itch.io (e.g. https://creator.itch.io/game-name)
    let itch_re =
        Regex::new(r"^(?:https?://)?([A-Za-z0-9_-]+)\.itch\.io/([A-Za-z0-9_.-]+)(?:/.*)?$")
            .unwrap();
    if let Some(cap) = itch_re.captures(text) {
        let url = if is_http {
            text.to_string()
        } else {
            format!("https://{}", text)
        };
        return Ok(DownloadSource::ItchIo {
            url,
            slug: format!("{}-{}", &cap[1], &cap[2]),
        });
    }

    // 7. Modrinth (mods, plugins, modpacks, datapacks)
    let modrinth_re = Regex::new(
        r"^(?:https?://)?(?:www\.)?modrinth\.com/(?:mod|plugin|datapack|modpack|resourcepack|shader)/([A-Za-z0-9_.-]+)(?:/.*)?$",
    )
    .unwrap();
    if let Some(cap) = modrinth_re.captures(text) {
        return Ok(DownloadSource::Modrinth {
            slug: cap[1].to_string(),
        });
    }

    // 8. Thunderstore (Unity / BepInEx / Lethal Company / RoR2 mods)
    let ts_re = Regex::new(
        r"^(?:https?://)?(?:www\.)?thunderstore\.io/(?:c/[A-Za-z0-9_-]+/)?p/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)(?:/.*)?$",
    )
    .unwrap();
    if let Some(cap) = ts_re.captures(text) {
        return Ok(DownloadSource::Thunderstore {
            namespace: cap[1].to_string(),
            name: cap[2].to_string(),
        });
    }

    // 9. PyPI
    let pypi_re =
        Regex::new(r"^(?:https?://)?(?:www\.)?pypi\.org/project/([A-Za-z0-9_.-]+)(?:/.*)?$")
            .unwrap();
    if let Some(cap) = pypi_re.captures(text) {
        return Ok(DownloadSource::PyPI {
            package: cap[1].to_string(),
        });
    }

    // 10. npm
    let npm_re = Regex::new(
        r"^(?:https?://)?(?:www\.)?npmjs\.com/package/((?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+)(?:/.*)?$",
    )
    .unwrap();
    if let Some(cap) = npm_re.captures(text) {
        return Ok(DownloadSource::Npm {
            package: cap[1].to_string(),
        });
    }

    // 11. SourceForge
    let sf_re = Regex::new(
        r"^(?:https?://)?(?:www\.)?sourceforge\.net/projects/([A-Za-z0-9_.-]+)(?:/.*)?$",
    )
    .unwrap();
    if let Some(cap) = sf_re.captures(text) {
        return Ok(DownloadSource::SourceForge {
            project: cap[1].to_string(),
        });
    }

    Err(
        "Unsupported URL. Supported: GitHub, GitLab, Codeberg, Bitbucket, itch.io, Modrinth, Thunderstore, PyPI, npm, SourceForge, or any direct .zip/.exe/.jar/.tar.gz URL."
            .into(),
    )
}

pub fn safe_extract_zip(zip_path: &Path, dest_dir: &Path) -> Result<PathBuf, String> {
    fs::create_dir_all(dest_dir).map_err(|e| e.to_string())?;
    let file = File::open(zip_path).map_err(|e| e.to_string())?;
    let mut archive = ZipArchive::new(file).map_err(|e| e.to_string())?;

    for i in 0..archive.len() {
        let mut zf = archive.by_index(i).map_err(|e| e.to_string())?;
        let out_rel = zf
            .enclosed_name()
            .ok_or_else(|| format!("Blocked unsafe zip path traversal: {}", zf.name()))?;
        let out_path = dest_dir.join(out_rel);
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

    unwrap_single_subdir(dest_dir)
}

pub fn safe_extract_targz(tar_path: &Path, dest_dir: &Path) -> Result<PathBuf, String> {
    fs::create_dir_all(dest_dir).map_err(|e| e.to_string())?;
    let file = File::open(tar_path).map_err(|e| e.to_string())?;
    let gz = GzDecoder::new(file);
    let mut archive = Archive::new(gz);

    let entries = archive.entries().map_err(|e| e.to_string())?;
    for entry_res in entries {
        let mut entry = entry_res.map_err(|e| e.to_string())?;
        let rel = entry.path().map_err(|e| e.to_string())?.into_owned();
        if rel.is_absolute()
            || rel
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(format!("Blocked unsafe tar path traversal: {}", rel.display()));
        }
        let out_path = dest_dir.join(&rel);
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        entry.unpack(&out_path).map_err(|e| e.to_string())?;
    }

    unwrap_single_subdir(dest_dir)
}

fn unwrap_single_subdir(dest_dir: &Path) -> Result<PathBuf, String> {
    let entries: Vec<PathBuf> = fs::read_dir(dest_dir)
        .map_err(|e| e.to_string())?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()) != Some("__MACOSX"))
        .collect();

    if entries.len() == 1 && entries[0].is_dir() {
        return Ok(entries[0].clone());
    }
    Ok(dest_dir.to_path_buf())
}

fn friendly_network_error(url: &str, err: ureq::Error) -> String {
    match err {
        ureq::Error::Transport(t) => {
            let kind = format!("{:?}", t.kind());
            if kind.contains("Dns")
                || kind.contains("ConnectionFailed")
                || kind.contains("Io")
                || kind.contains("ProxyConnect")
            {
                format!(
                    "Internet unavailable: could not reach {}. Check your internet connection and try again.",
                    url
                )
            } else {
                format!(
                    "Network error while contacting {}: {}. Check your connection and try again.",
                    url, t
                )
            }
        }
        ureq::Error::Status(code, resp) => {
            format!(
                "Download failed (HTTP {} {}): {}",
                code,
                resp.status_text(),
                url
            )
        }
    }
}

fn download_file(url: &str, dest: &Path) -> Result<(), String> {
    let resp = ureq::get(url)
        .timeout(Duration::from_secs(20))
        .set("User-Agent", "GitEasy/1.0")
        .call()
        .map_err(|e| friendly_network_error(url, e))?;
    let mut reader = resp.into_reader();
    let mut out = File::create(dest).map_err(|e| e.to_string())?;
    if let Err(e) = io::copy(&mut reader, &mut out) {
        drop(out);
        let _ = fs::remove_file(dest);
        return Err(format!(
            "Internet connection interrupted while downloading {}: {}",
            url, e
        ));
    }
    Ok(())
}

fn fetch_json(url: &str) -> Result<Value, String> {
    let resp = ureq::get(url)
        .timeout(Duration::from_secs(20))
        .set("User-Agent", "GitEasy/1.0")
        .call()
        .map_err(|e| friendly_network_error(url, e))?;
    let text = resp.into_string().map_err(|e| e.to_string())?;
    serde_json::from_str(&text).map_err(|e| format!("Invalid JSON response: {}", e))
}

fn unique_extract_dir(name: &str) -> PathBuf {
    let workspace = default_workspace_dir();
    let safe_name: String = name
        .chars()
        .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    let mut dir = workspace.join(&safe_name);
    if dir.exists() {
        dir = workspace.join(format!("{}_{}", safe_name, Utc::now().timestamp()));
    }
    dir
}

/// Download from GitHub, GitLab, Codeberg, Bitbucket, itch.io, Modrinth, Thunderstore,
/// PyPI, npm, SourceForge, or any direct download URL, then extract/prepare for scanning.
pub fn download_from_url(input: &str) -> Result<PathBuf, String> {
    let source = parse_download_source(input)?;
    let workspace = default_workspace_dir();

    match source {
        DownloadSource::GitHub { owner, repo } => {
            let zip_path = workspace.join(format!("{}-{}.zip", owner, repo));
            let api_url = format!("https://api.github.com/repos/{}/{}/zipball", owner, repo);
            download_file(&api_url, &zip_path)?;
            let extract_dir = unique_extract_dir(&repo);
            let res = safe_extract_zip(&zip_path, &extract_dir)?;
            let _ = fs::remove_file(&zip_path);
            Ok(res)
        }
        DownloadSource::GitLab { path, name } => {
            let zip_path = workspace.join(format!("{}.zip", name));
            let main_url = format!("https://gitlab.com/{}/-/archive/main/{}-main.zip", path, name);
            let master_url = format!(
                "https://gitlab.com/{}/-/archive/master/{}-master.zip",
                path, name
            );
            download_file(&main_url, &zip_path).or_else(|_| download_file(&master_url, &zip_path))?;
            let extract_dir = unique_extract_dir(&name);
            let res = safe_extract_zip(&zip_path, &extract_dir)?;
            let _ = fs::remove_file(&zip_path);
            Ok(res)
        }
        DownloadSource::Codeberg { owner, repo } => {
            let zip_path = workspace.join(format!("{}-{}.zip", owner, repo));
            let main_url = format!("https://codeberg.org/{}/{}/archive/main.zip", owner, repo);
            let master_url = format!("https://codeberg.org/{}/{}/archive/master.zip", owner, repo);
            download_file(&main_url, &zip_path).or_else(|_| download_file(&master_url, &zip_path))?;
            let extract_dir = unique_extract_dir(&repo);
            let res = safe_extract_zip(&zip_path, &extract_dir)?;
            let _ = fs::remove_file(&zip_path);
            Ok(res)
        }
        DownloadSource::Bitbucket { owner, repo } => {
            let zip_path = workspace.join(format!("{}-{}.zip", owner, repo));
            let url = format!("https://bitbucket.org/{}/{}/get/HEAD.zip", owner, repo);
            download_file(&url, &zip_path)?;
            let extract_dir = unique_extract_dir(&repo);
            let res = safe_extract_zip(&zip_path, &extract_dir)?;
            let _ = fs::remove_file(&zip_path);
            Ok(res)
        }
        DownloadSource::Modrinth { slug } => {
            let api_url = format!("https://api.modrinth.com/v2/project/{}/version", slug);
            let versions = fetch_json(&api_url)?;
            let file_obj = versions
                .as_array()
                .and_then(|arr| arr.first())
                .and_then(|v| v.get("files"))
                .and_then(|f| f.as_array())
                .and_then(|arr| arr.first())
                .ok_or_else(|| format!("No downloadable files found on Modrinth for '{}'", slug))?;
            let dl_url = file_obj
                .get("url")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing Modrinth file URL".to_string())?;
            let fname = file_obj
                .get("filename")
                .and_then(|v| v.as_str())
                .unwrap_or("modrinth_mod.jar");
            let dl_path = workspace.join(fname);
            download_file(dl_url, &dl_path)?;
            prepare_local_target(&dl_path)
        }
        DownloadSource::Thunderstore { namespace, name } => {
            let api_url = format!(
                "https://thunderstore.io/api/experimental/package/{}/{}/",
                namespace, name
            );
            let pkg = fetch_json(&api_url)?;
            let dl_url = pkg
                .get("latest")
                .and_then(|l| l.get("download_url"))
                .and_then(|u| u.as_str())
                .ok_or_else(|| {
                    format!(
                        "No latest download found on Thunderstore for {}/{}",
                        namespace, name
                    )
                })?;
            let zip_path = workspace.join(format!("{}-{}.zip", namespace, name));
            download_file(dl_url, &zip_path)?;
            let extract_dir = unique_extract_dir(&format!("{}-{}", namespace, name));
            let res = safe_extract_zip(&zip_path, &extract_dir)?;
            let _ = fs::remove_file(&zip_path);
            Ok(res)
        }
        DownloadSource::PyPI { package } => {
            let api_url = format!("https://pypi.org/pypi/{}/json", package);
            let data = fetch_json(&api_url)?;
            let urls = data
                .get("urls")
                .and_then(|u| u.as_array())
                .ok_or_else(|| format!("No release files found on PyPI for '{}'", package))?;
            // Prefer source tarball or wheel
            let chosen = urls
                .iter()
                .find(|u| u.get("packagetype").and_then(|p| p.as_str()) == Some("sdist"))
                .or_else(|| urls.first())
                .ok_or_else(|| format!("No downloadable PyPI file for '{}'", package))?;
            let dl_url = chosen
                .get("url")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing PyPI file URL".to_string())?;
            let fname = chosen
                .get("filename")
                .and_then(|v| v.as_str())
                .unwrap_or("pypi_pkg.tar.gz");
            let dl_path = workspace.join(fname);
            download_file(dl_url, &dl_path)?;
            let res = prepare_local_target(&dl_path)?;
            let _ = fs::remove_file(&dl_path);
            Ok(res)
        }
        DownloadSource::Npm { package } => {
            let api_url = format!("https://registry.npmjs.org/{}/latest", package);
            let data = fetch_json(&api_url)?;
            let tarball = data
                .get("dist")
                .and_then(|d| d.get("tarball"))
                .and_then(|t| t.as_str())
                .ok_or_else(|| format!("No tarball URL found on npm for '{}'", package))?;
            let safe_pkg = package.replace('/', "_").replace('@', "");
            let tgz_path = workspace.join(format!("{}.tgz", safe_pkg));
            download_file(tarball, &tgz_path)?;
            let extract_dir = unique_extract_dir(&safe_pkg);
            let res = safe_extract_targz(&tgz_path, &extract_dir)?;
            let _ = fs::remove_file(&tgz_path);
            Ok(res)
        }
        DownloadSource::SourceForge { project } => {
            let url = format!(
                "https://sourceforge.net/projects/{}/files/latest/download",
                project
            );
            let resp = ureq::get(&url)
                .set("User-Agent", "GitEasy/1.0")
                .call()
                .map_err(|e| format!("SourceForge download failed: {}", e))?;
            let final_url = resp.get_url().to_string();
            let fname = final_url
                .split('?')
                .next()
                .unwrap_or("")
                .rsplit('/')
                .next()
                .filter(|s| s.contains('.'))
                .unwrap_or("sourceforge_download.zip")
                .to_string();
            let dl_path = workspace.join(&fname);
            let mut reader = resp.into_reader();
            let mut out = File::create(&dl_path).map_err(|e| e.to_string())?;
            io::copy(&mut reader, &mut out).map_err(|e| e.to_string())?;
            drop(out);
            prepare_local_target(&dl_path)
        }
        DownloadSource::ItchIo { url, slug } => {
            // Fetch itch.io page to look for direct public upload links; if gated behind itch.io's
            // interactive download button, open it in the browser so Downloads Watcher auto-scans it!
            let page_html = ureq::get(&url)
                .set("User-Agent", "GitEasy/1.0")
                .call()
                .ok()
                .and_then(|r| r.into_string().ok())
                .unwrap_or_default();

            let direct_re = Regex::new(
                r#"https://[A-Za-z0-9._/-]+\.itch\.zone/[A-Za-z0-9._/%?=&-]+\.(?:zip|exe|tar\.gz)"#,
            )
            .unwrap();
            if let Some(m) = direct_re.find(&page_html) {
                let dl_url = m.as_str();
                let fname = format!("{}.zip", slug);
                let dl_path = workspace.join(&fname);
                download_file(dl_url, &dl_path)?;
                return prepare_local_target(&dl_path);
            }

            // Open itch.io page in the user's browser; Downloads Watcher catches the downloaded file automatically
            open_url_in_browser(&url);
            Err(format!(
                "Opened {} in your browser! Click Download on itch.io — GitEasy's Downloads Watcher will automatically detect and offer to scan the file the second it finishes downloading.",
                url
            ))
        }
        DownloadSource::DirectUrl { url, filename } => {
            let dl_path = workspace.join(&filename);
            download_file(&url, &dl_path)?;
            prepare_local_target(&dl_path)
        }
    }
}

pub fn open_url_in_browser(url: &str) {
    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(url).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}

/// Accept a folder, archive (.zip, .tar.gz, .tgz, .jar, .whl, .mrpack), or single file (.exe, script, etc.).
pub fn prepare_local_target(path: &Path) -> Result<PathBuf, String> {
    if !path.exists() {
        return Err(format!("Path does not exist: {}", path.display()));
    }
    if path.is_dir() {
        return Ok(path.to_path_buf());
    }

    let name_lower = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_lowercase())
        .unwrap_or_default();
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("archive");

    if name_lower.ends_with(".tar.gz") || name_lower.ends_with(".tgz") {
        let dest = unique_extract_dir(stem);
        return safe_extract_targz(path, &dest);
    }

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_lowercase())
        .unwrap_or_default();

    if matches!(ext.as_str(), "zip" | "jar" | "whl" | "mrpack") {
        let dest = unique_extract_dir(stem);
        return safe_extract_zip(path, &dest);
    }

    // Single standalone file (e.g., .exe, .msi, .dll, .ps1, .sh, .py, .dmg, .pkg):
    // Return it directly so the scanner inspects its actual bytes/code!
    Ok(path.to_path_buf())
}

/// Cross-platform "Show in Folder" (Finder on macOS, Explorer on Windows, xdg-open on Linux).
pub fn show_in_folder(path: &Path) {
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg("-R").arg(path).spawn();
    }
    #[cfg(target_os = "windows")]
    {
        let arg = format!("/select,{}", path.display());
        let _ = Command::new("explorer").arg(arg).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let target = if path.is_dir() {
            path
        } else {
            path.parent().unwrap_or(path)
        };
        let _ = Command::new("xdg-open").arg(target).spawn();
    }
}

pub fn start_downloads_watcher(enabled: Arc<AtomicBool>) -> mpsc::Receiver<PathBuf> {
    let (tx, rx) = mpsc::channel();
    let watch_dir = default_downloads_dir();

    thread::spawn(move || {
        let mut seen = snapshot_downloads(&watch_dir);
        loop {
            thread::sleep(Duration::from_millis(2500));
            if !enabled.load(Ordering::Relaxed) {
                seen = snapshot_downloads(&watch_dir);
                continue;
            }
            let current = snapshot_downloads(&watch_dir);
            for item in current.difference(&seen) {
                thread::sleep(Duration::from_millis(600));
                if item.exists() {
                    let _ = tx.send(item.clone());
                }
            }
            seen = current;
        }
    });

    rx
}

fn snapshot_downloads(dir: &Path) -> HashSet<PathBuf> {
    let mut set = HashSet::new();
    let Ok(rd) = fs::read_dir(dir) else {
        return set;
    };
    let watch_exts = [
        "zip", "gz", "tgz", "jar", "whl", "mrpack", "exe", "msi", "dmg", "pkg", "ps1", "sh", "bat",
    ];
    for entry in rd.flatten() {
        let p = entry.path();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.ends_with(".crdownload")
            || name.ends_with(".part")
            || name.ends_with(".tmp")
            || name.ends_with(".download")
        {
            continue;
        }
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_lowercase())
            .unwrap_or_default();
        if p.is_dir() || watch_exts.contains(&ext.as_str()) {
            set.insert(p);
        }
    }
    set
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internet_unavailable_displays_meaningful_error() {
        let tmp = std::env::temp_dir().join("giteasy_net_test.bin");
        let err = download_file("https://nonexistent.invalid/repo.zip", &tmp).unwrap_err();
        let lower = err.to_lowercase();
        assert!(
            lower.contains("internet unavailable") || lower.contains("network error"),
            "Unexpected error message: {}",
            err
        );
        assert!(!tmp.exists());
    }

    #[test]
    fn parses_all_major_download_platforms() {
        assert!(matches!(
            parse_download_source("https://github.com/BepInEx/BepInEx").unwrap(),
            DownloadSource::GitHub { .. }
        ));
        assert!(matches!(
            parse_download_source("https://gitlab.com/group/my-app").unwrap(),
            DownloadSource::GitLab { .. }
        ));
        assert!(matches!(
            parse_download_source("https://codeberg.org/user/tool").unwrap(),
            DownloadSource::Codeberg { .. }
        ));
        assert!(matches!(
            parse_download_source("https://cooldev.itch.io/awesome-game").unwrap(),
            DownloadSource::ItchIo { .. }
        ));
        assert!(matches!(
            parse_download_source("https://modrinth.com/mod/sodium").unwrap(),
            DownloadSource::Modrinth { .. }
        ));
        assert!(matches!(
            parse_download_source("https://thunderstore.io/c/lethal-company/p/BepInEx/BepInExPack/").unwrap(),
            DownloadSource::Thunderstore { .. }
        ));
        assert!(matches!(
            parse_download_source("https://pypi.org/project/requests/").unwrap(),
            DownloadSource::PyPI { .. }
        ));
        assert!(matches!(
            parse_download_source("https://www.npmjs.com/package/vite").unwrap(),
            DownloadSource::Npm { .. }
        ));
        assert!(matches!(
            parse_download_source("https://sourceforge.net/projects/sevenzip/").unwrap(),
            DownloadSource::SourceForge { .. }
        ));
        assert!(matches!(
            parse_download_source("https://example.com/files/tool.exe").unwrap(),
            DownloadSource::DirectUrl { .. }
        ));
    }
}
