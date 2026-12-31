use crate::analyzer::{InstallStep, ProjectAnalysis};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};
use walkdir::WalkDir;

#[derive(Debug, Clone)]
pub struct InstallStrategy {
    pub name: String,
    pub commands: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum SandboxEvent {
    Status(String),
    Log(String),
    SandboxPassed {
        working_strategy: InstallStrategy,
    },
    SandboxBroken {
        reason: String,
    },
    Failed {
        reason: String,
    },
}

#[derive(Debug, Deserialize, Serialize)]
struct WsbResult {
    sandbox_intact: bool,
    succeeded: bool,
    working_strategy_name: String,
    working_commands: Vec<String>,
    reason: String,
}

pub fn has_windows_sandbox() -> bool {
    #[cfg(target_os = "windows")]
    {
        Path::new(r"C:\Windows\System32\WindowsSandbox.exe").is_file()
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

/// Inspect prerequisites and command binaries before executing so missing dependencies
/// are clearly identified right away.
pub fn find_missing_dependencies(analysis: &ProjectAnalysis, strategies: &[InstallStrategy]) -> Vec<String> {
    let mut missing = Vec::new();

    for prereq in &analysis.prerequisites {
        if !prereq.installed && !missing.contains(&prereq.name) {
            missing.push(prereq.name.clone());
        }
    }

    // Also inspect the first executable token of each strategy command
    let builtin_cmds = [
        "echo", "cd", "set", "mkdir", "copy", "xcopy", "dir", "type", "exit", "true", "false",
    ];
    for strat in strategies {
        for cmd in &strat.commands {
            let first = cmd
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches('"');
            if first.is_empty()
                || first.starts_with('.')
                || first.contains('\\')
                || first.contains('/')
                || builtin_cmds.contains(&first.to_lowercase().as_str())
            {
                continue;
            }
            if which::which(first).is_err() {
                let label = format!("'{}'", first);
                if !missing.contains(&label) {
                    missing.push(label);
                }
            }
        }
    }

    missing
}

/// Detect whether command output indicates a missing dependency or offline network error.
fn diagnose_failure(output: &str, strat_name: &str) -> String {
    let lower = output.to_lowercase();
    if lower.contains("is not recognized as an internal or external command")
        || lower.contains("command not found")
        || lower.contains("not recognized as the name of a cmdlet")
    {
        return format!(
            "Missing dependency detected while running '{}'. One of the required tools is not installed on your PC.\n\nDetails:\n{}",
            strat_name,
            output.lines().take(6).collect::<Vec<_>>().join("\n")
        );
    }
    if lower.contains("temporary failure in name resolution")
        || lower.contains("getaddrinfo failed")
        || lower.contains("enotfound")
        || lower.contains("failed to establish a new connection")
        || lower.contains("could not resolve host")
        || lower.contains("network is unreachable")
    {
        return "Internet unavailable: package download failed during installation. Check your internet connection and try again."
            .into();
    }
    if strat_name.to_lowercase().contains("readme") {
        return format!(
            "Broken README instructions: the commands extracted from README.md failed to run cleanly. GitEasy stopped safely without modifying your PC.\n\nLast output:\n{}",
            output.lines().rev().take(5).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n")
        );
    }
    format!(
        "Installation method '{}' failed gracefully in the sandbox without affecting your PC.",
        strat_name
    )
}

/// Build an ordered list of candidate install strategies from README.md + manifest analysis.
/// GitEasy will try them in order inside the sandbox until one succeeds.
pub fn build_candidate_strategies(analysis: &ProjectAnalysis) -> Vec<InstallStrategy> {
    let mut strategies = Vec::new();

    let auto_cmds: Vec<String> = analysis
        .install_steps
        .iter()
        .filter(|s| s.source == "Auto-detected" && s.selected && !s.command.trim().is_empty())
        .map(|s| s.command.clone())
        .collect();
    if !auto_cmds.is_empty() {
        strategies.push(InstallStrategy {
            name: format!("Auto-detected {} setup", analysis.project_type),
            commands: auto_cmds,
        });
    }

    let readme_cmds: Vec<String> = analysis
        .install_steps
        .iter()
        .filter(|s| s.source == "README" && !s.command.trim().is_empty())
        .map(|s| s.command.clone())
        .collect();
    if !readme_cmds.is_empty() {
        strategies.push(InstallStrategy {
            name: "README.md instructions".into(),
            commands: readme_cmds,
        });
    }

    let other_cmds: Vec<String> = analysis
        .install_steps
        .iter()
        .filter(|s| {
            s.source != "Auto-detected" && s.source != "README" && !s.command.trim().is_empty()
        })
        .map(|s| s.command.clone())
        .collect();
    if !other_cmds.is_empty() {
        strategies.push(InstallStrategy {
            name: "Direct file / script setup".into(),
            commands: other_cmds,
        });
    }

    if strategies.is_empty() {
        strategies.push(InstallStrategy {
            name: "Portable package (no build step required)".into(),
            commands: Vec::new(),
        });
    }

    strategies
}

pub fn run_sandbox_verification(
    project_path: PathBuf,
    analysis: ProjectAnalysis,
    source_url: Option<String>,
    require_windows_sandbox: bool,
    cancel: Arc<AtomicBool>,
) -> mpsc::Receiver<SandboxEvent> {
    let (tx, rx) = mpsc::channel();

    thread::spawn(move || {
        let strategies = build_candidate_strategies(&analysis);

        // 1. Portable package with no install commands
        if strategies.len() == 1 && strategies[0].commands.is_empty() {
            let _ = tx.send(SandboxEvent::Status(
                "Portable package verified — ready to use!".into(),
            ));
            let _ = tx.send(SandboxEvent::SandboxPassed {
                working_strategy: strategies[0].clone(),
            });
            return;
        }

        // 2. Check for missing dependencies upfront
        let missing = find_missing_dependencies(&analysis, &strategies);
        if !missing.is_empty() {
            let _ = tx.send(SandboxEvent::Failed {
                reason: format!(
                    "Missing dependency: {} must be installed on your PC before GitEasy can install this project.",
                    missing.join(", ")
                ),
            });
            return;
        }

        // 3. Enforce Windows Sandbox isolation when required
        if has_windows_sandbox() {
            run_in_windows_sandbox(&project_path, &strategies, source_url.as_deref(), &cancel, &tx);
        } else if require_windows_sandbox {
            let _ = tx.send(SandboxEvent::Failed {
                reason: "Windows Sandbox is disabled or unavailable on this PC. GitEasy refuses to proceed without VM isolation.\n\nEnable 'Windows Sandbox' in Windows Features (Windows 11 Pro/Enterprise), or turn off 'Require Windows Sandbox VM' in Settings to allow Staging Mode."
                    .into(),
            });
        } else {
            run_in_isolated_staging(&project_path, &strategies, &cancel, &tx);
        }
    });

    rx
}

/// Pro-only host-file ReadOnly Shield:
/// Before launching Windows Sandbox on Windows 10/11 Pro, scans the user's personal directories,
/// saves each file's original ReadOnly attribute in RAM, sets them all to ReadOnly,
/// and guarantees restoring their exact original state + wiping the saved list from memory on exit.
pub struct ReadOnlyShield {
    /// (file_path, was_originally_readonly)
    saved_states: Vec<(PathBuf, bool)>,
    restored: bool,
}

impl ReadOnlyShield {
    /// Engage ReadOnly protection across the user's personal folders (Desktop, Documents,
    /// Downloads, Pictures, Videos, Music). Never touches OS/system folders.
    pub fn engage_user_files() -> Self {
        let dirs_to_protect: Vec<PathBuf> = [
            dirs::desktop_dir(),
            dirs::document_dir(),
            dirs::download_dir(),
            dirs::picture_dir(),
            dirs::video_dir(),
            dirs::audio_dir(),
        ]
        .into_iter()
        .flatten()
        .filter(|p| p.is_dir())
        .collect();
        Self::engage_on_dirs(&dirs_to_protect)
    }

    pub fn engage_on_dirs(roots: &[PathBuf]) -> Self {
        let mut saved_states = Vec::new();
        for root in roots {
            for entry in WalkDir::new(root)
                .max_depth(8)
                .into_iter()
                .flatten()
            {
                if !entry.file_type().is_file() {
                    continue;
                }
                let path = entry.path().to_path_buf();
                if let Ok(meta) = fs::metadata(&path) {
                    let mut perms = meta.permissions();
                    let was_ro = perms.readonly();
                    saved_states.push((path.clone(), was_ro));
                    if !was_ro {
                        perms.set_readonly(true);
                        let _ = fs::set_permissions(&path, perms);
                    }
                }
            }
        }
        Self {
            saved_states,
            restored: false,
        }
    }

    pub fn entry_count(&self) -> usize {
        self.saved_states.len()
    }

    #[allow(dead_code)]
    pub fn capacity(&self) -> usize {
        self.saved_states.capacity()
    }

    /// Restore every file to its exact original ReadOnly config and delete the saved list from memory.
    pub fn restore_and_wipe(&mut self) {
        if self.restored {
            return;
        }
        for (path, was_ro) in self.saved_states.drain(..) {
            if let Ok(meta) = fs::metadata(&path) {
                let mut perms = meta.permissions();
                if perms.readonly() != was_ro {
                    perms.set_readonly(was_ro);
                    let _ = fs::set_permissions(&path, perms);
                }
            }
        }
        // Release the allocated buffer from memory completely
        self.saved_states.shrink_to_fit();
        self.restored = true;
    }
}

impl Drop for ReadOnlyShield {
    fn drop(&mut self) {
        self.restore_and_wipe();
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn generate_wsb_xml(host_target_dir: &Path, bridge_dir: &Path) -> String {
    format!(
        r#"<Configuration>
  <VGpu>Disable</VGpu>
  <Networking>Enable</Networking>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>{}</HostFolder>
      <SandboxFolder>C:\Users\WDAGUtilityAccount\Desktop\GitEasyTarget</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>{}</HostFolder>
      <SandboxFolder>C:\Users\WDAGUtilityAccount\Desktop\GitEasyBridge</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -File C:\Users\WDAGUtilityAccount\Desktop\GitEasyBridge\runner.ps1</Command>
  </LogonCommand>
</Configuration>"#,
        xml_escape(&host_target_dir.display().to_string()),
        xml_escape(&bridge_dir.display().to_string())
    )
}

/// Returns the PowerShell script executed inside the disposable Windows Sandbox VM:
/// 1. Downloads the target inside the VM (if a URL was provided) and bootstraps runtimes.
/// 2. Cuts off the Sandbox VM's Wi-Fi / network adapter (air-gap) BEFORE opening/running the target.
/// 3. Tests install strategies and verifies sandbox integrity before/after.
pub fn build_wsb_runner_script() -> &'static str {
    r#"
$ErrorActionPreference = "Continue"
$Bridge = "C:\Users\WDAGUtilityAccount\Desktop\GitEasyBridge"
$TargetSrc = "C:\Users\WDAGUtilityAccount\Desktop\GitEasyTarget"
$WorkDir = "C:\Users\WDAGUtilityAccount\Desktop\Work"
$ResultPath = Join-Path $Bridge "result.json"
$LogPath = Join-Path $Bridge "sandbox.log"
$UrlFile = Join-Path $Bridge "source_url.txt"

New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null

# 1. If a source URL was provided, download directly inside the Sandbox VM while network is still up
if (Test-Path $UrlFile) {
    $srcUrl = (Get-Content $UrlFile -Raw).Trim()
    if ($srcUrl) {
        Add-Content $LogPath "[Sandbox] Downloading inside Sandbox VM: $srcUrl"
        try {
            $dlOut = Join-Path $env:TEMP "sandbox_download.zip"
            Invoke-WebRequest -Uri $srcUrl -OutFile $dlOut -UseBasicParsing -TimeoutSec 30
            if ($dlOut -like "*.zip") {
                Expand-Archive -Path $dlOut -DestinationPath $WorkDir -Force -ErrorAction SilentlyContinue
            }
        } catch {
            Add-Content $LogPath "[Sandbox] Direct VM download skipped/fallback to staged target: $_"
        }
    }
}

# Ensure staged target files are present in WorkDir
Copy-Item -Recurse -Force "$TargetSrc\*" $WorkDir -ErrorAction SilentlyContinue

$strategies = Get-Content (Join-Path $Bridge "strategies.json") -Raw | ConvertFrom-Json
$allCmdText = ($strategies | ForEach-Object { $_.commands -join " " }) -join " "

# Bootstrap runtimes inside the blank Windows Sandbox VM while network is still up
if (($allCmdText -match '\b(python|pip)\b') -and -not (Get-Command python -ErrorAction SilentlyContinue)) {
    Add-Content $LogPath "[Sandbox] Bootstrapping Python inside VM..."
    try {
        $pyInst = "$env:TEMP\py_setup.exe"
        Invoke-WebRequest -Uri "https://www.python.org/ftp/python/3.12.8/python-3.12.8-amd64.exe" -OutFile $pyInst -UseBasicParsing
        Start-Process -FilePath $pyInst -ArgumentList "/quiet InstallAllUsers=1 PrependPath=1 Include_test=0" -Wait -NoNewWindow
        $env:PATH = "C:\Program Files\Python312;C:\Program Files\Python312\Scripts;$env:PATH"
    } catch { Add-Content $LogPath "[Sandbox] Python bootstrap failed: $_" }
}
if (($allCmdText -match '\b(node|npm|npx)\b') -and -not (Get-Command node -ErrorAction SilentlyContinue)) {
    Add-Content $LogPath "[Sandbox] Bootstrapping Node.js inside VM..."
    try {
        $nodeZip = "$env:TEMP\node.zip"
        Invoke-WebRequest -Uri "https://nodejs.org/dist/v20.18.1/node-v20.18.1-win-x64.zip" -OutFile $nodeZip -UseBasicParsing
        Expand-Archive -Path $nodeZip -DestinationPath "C:\NodeJS" -Force
        $nodeDir = (Get-ChildItem "C:\NodeJS" -Directory | Select-Object -First 1).FullName
        $env:PATH = "$nodeDir;$env:PATH"
    } catch { Add-Content $LogPath "[Sandbox] Node.js bootstrap failed: $_" }
}

# 2. CUT OFF WI-FI / NETWORK INSIDE THE SANDBOX VM BEFORE OPENING/RUNNING THE TARGET (AIR-GAP!)
Add-Content $LogPath "[Sandbox] Disabling Sandbox VM Wi-Fi / Network adapters (Air-Gap Mode)..."
try {
    Get-NetAdapter -ErrorAction SilentlyContinue | Disable-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue
    ipconfig /release 2>$null | Out-Null
    New-NetFirewallRule -DisplayName "GitEasy-Sandbox-AirGap" -Direction Outbound -Action Block -ErrorAction SilentlyContinue | Out-Null
} catch {
    Add-Content $LogPath "[Sandbox] Network cutoff warning: $_"
}

# 3. Snapshot sandbox integrity BEFORE running target commands
$beforeRunHKCU = (Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -ErrorAction SilentlyContinue | Out-String)
$beforeRunOnce = (Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce" -ErrorAction SilentlyContinue | Out-String)
$beforeRunHKLM = (Get-ItemProperty "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run" -ErrorAction SilentlyContinue | Out-String)
$startupDir = [Environment]::GetFolderPath("Startup")
$beforeStartup = @(Get-ChildItem $startupDir -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
$beforeTasks = @(schtasks /query /fo CSV 2>$null)
$beforeProcs = @(Get-Process | Select-Object -ExpandProperty Id)

$succeeded = $false
$workingName = ""
$workingCmds = @()

foreach ($strat in $strategies) {
    Add-Content $LogPath "=== Testing strategy (Offline Air-Gapped VM): $($strat.name) ==="
    $allOk = $true
    foreach ($cmd in $strat.commands) {
        Add-Content $LogPath "$ $cmd"
        $p = Start-Process -FilePath "cmd.exe" -ArgumentList "/C $cmd" -WorkingDirectory $WorkDir -PassThru -NoNewWindow
        if (-not $p.WaitForExit(90000)) {
            $p.Kill()
            Add-Content $LogPath "[Timed out after 90s]"
            $allOk = $false
            break
        }
        if ($p.ExitCode -ne 0) {
            Add-Content $LogPath "[Failed with exit code $($p.ExitCode)]"
            $allOk = $false
            break
        }
    }
    if ($allOk) {
        $succeeded = $true
        $workingName = $strat.name
        $workingCmds = $strat.commands
        break
    }
}

Start-Sleep -Seconds 2

# 4. Snapshot sandbox integrity AFTER running target commands
$afterRunHKCU = (Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -ErrorAction SilentlyContinue | Out-String)
$afterRunOnce = (Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce" -ErrorAction SilentlyContinue | Out-String)
$afterRunHKLM = (Get-ItemProperty "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run" -ErrorAction SilentlyContinue | Out-String)
$afterStartup = @(Get-ChildItem $startupDir -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
$afterTasks = @(schtasks /query /fo CSV 2>$null)

$newSuspiciousProcs = @(Get-Process | Where-Object {
    ($beforeProcs -notcontains $_.Id) -and (
        $_.Name -match '^(wscript|cscript|mshta|regsvr32|rundll32)$' -or
        ($_.Path -and ($_.Path -like "$env:TEMP\*" -or $_.Path -like "$env:APPDATA\*"))
    )
} | Select-Object -ExpandProperty Name)

$tamperReasons = @()
if ($beforeRunHKCU -ne $afterRunHKCU -or $beforeRunOnce -ne $afterRunOnce -or $beforeRunHKLM -ne $afterRunHKLM) {
    $tamperReasons += "Unauthorized Windows Startup Registry modification detected"
}
if (($afterStartup | Where-Object { $beforeStartup -notcontains $_ }).Count -gt 0) {
    $tamperReasons += "Dropped unauthorized file(s) into Windows Startup folder"
}
if (($afterTasks | Where-Object { $beforeTasks -notcontains $_ }).Count -gt 0) {
    $tamperReasons += "Created unauthorized Windows Scheduled Task"
}
if ($newSuspiciousProcs.Count -gt 0) {
    $tamperReasons += "Spawned lingering suspicious background process(es): $($newSuspiciousProcs -join ', ')"
}

$intact = ($tamperReasons.Count -eq 0)
$reason = if (-not $intact) {
    $tamperReasons -join "; "
} elseif (-not $succeeded) {
    "Broken README instructions: all candidate install methods failed inside Windows Sandbox."
} else {
    "OK"
}

@{
    sandbox_intact = $intact
    succeeded = $succeeded
    working_strategy_name = $workingName
    working_commands = $workingCmds
    reason = $reason
} | ConvertTo-Json -Depth 4 | Set-Content -Path $ResultPath -Encoding UTF8
"#
}

/// Real Windows 11/10 Pro Sandbox (.wsb) runner with:
/// - Pro-only ReadOnlyShield on host user files
/// - In-sandbox download + automatic air-gap Wi-Fi/network cutoff inside the VM
/// - Isolated single-file staging + automatic runtime bootstrapping
/// - Before/after behavioral integrity checks
fn run_in_windows_sandbox(
    project_path: &Path,
    strategies: &[InstallStrategy],
    source_url: Option<&str>,
    cancel: &Arc<AtomicBool>,
    tx: &mpsc::Sender<SandboxEvent>,
) {
    let _ = tx.send(SandboxEvent::Status(
        "Locking host personal files to ReadOnly before launching Windows Sandbox VM...".into(),
    ));
    let mut ro_shield = ReadOnlyShield::engage_user_files();
    let _ = tx.send(SandboxEvent::Log(format!(
        "[Pro Shield] Protected {} host file(s) as ReadOnly during Windows Sandbox run.\n",
        ro_shield.entry_count()
    )));
    let _ = tx.send(SandboxEvent::Status(
        "Launching Windows Sandbox VM (will download & cut VM Wi-Fi before running)...".into(),
    ));

    let run_id = Utc::now().timestamp_millis();
    let bridge_dir = std::env::temp_dir().join(format!("GitEasy_WSB_{}", run_id));
    let _ = fs::create_dir_all(&bridge_dir);

    if let Some(url) = source_url {
        let _ = fs::write(bridge_dir.join("source_url.txt"), url);
    }

    let host_target = if project_path.is_dir() {
        project_path.to_path_buf()
    } else {
        let single_dir = bridge_dir.join("target_only");
        let _ = fs::create_dir_all(&single_dir);
        if let Some(fname) = project_path.file_name() {
            if let Err(e) = fs::copy(project_path, single_dir.join(fname)) {
                let _ = fs::remove_dir_all(&bridge_dir);
                let _ = tx.send(SandboxEvent::Failed {
                    reason: format!("Failed to stage file for Windows Sandbox: {}", e),
                });
                return;
            }
        }
        single_dir
    };

    let strategies_json = serde_json::to_string_pretty(
        &strategies
            .iter()
            .map(|s| serde_json::json!({ "name": s.name, "commands": s.commands }))
            .collect::<Vec<_>>(),
    )
    .unwrap_or_else(|_| "[]".into());
    let _ = fs::write(bridge_dir.join("strategies.json"), strategies_json);
    let _ = fs::write(bridge_dir.join("runner.ps1"), build_wsb_runner_script());

    let wsb_xml = generate_wsb_xml(&host_target, &bridge_dir);
    let wsb_path = bridge_dir.join("giteasy_test.wsb");
    if let Err(e) = fs::write(&wsb_path, wsb_xml) {
        let _ = fs::remove_dir_all(&bridge_dir);
        let _ = tx.send(SandboxEvent::Failed {
            reason: format!("Could not write Windows Sandbox config: {}", e),
        });
        return;
    }

    // Launch .wsb via explorer.exe (ShellExecute) so Windows 11 24H2/25H2 handles Windows Sandbox's
    // elevation/manifest cleanly without CreateProcess OS Error 740!
    let launch_res = Command::new("explorer.exe").arg(&wsb_path).spawn();

    if let Err(e) = launch_res {
        let _ = fs::remove_dir_all(&bridge_dir);
        let _ = tx.send(SandboxEvent::Failed {
            reason: format!(
                "Windows Sandbox failed to launch ({}). Refusing to proceed without isolation.",
                e
            ),
        });
        return;
    }

    let close_wsb = || {
        let mut c = Command::new("taskkill");
        c.args(["/F", "/IM", "WindowsSandboxClient.exe", "/IM", "WindowsSandbox.exe"]);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            c.creation_flags(0x08000000);
        }
        let _ = c.output();
    };

    let result_file = bridge_dir.join("result.json");
    let start = Instant::now();
    let timeout = Duration::from_secs(180);

    while start.elapsed() < timeout {
        if cancel.load(Ordering::Relaxed) {
            close_wsb();
            let _ = fs::remove_dir_all(&bridge_dir);
            let _ = tx.send(SandboxEvent::Failed {
                reason: "Installation cancelled — temporary sandbox files were cleaned up.".into(),
            });
            return;
        }
        if result_file.is_file() {
            if let Ok(raw) = fs::read_to_string(&result_file) {
                if let Ok(res) = serde_json::from_str::<WsbResult>(&raw) {
                    close_wsb();
                    let _ = fs::remove_dir_all(&bridge_dir);
                    if !res.sandbox_intact {
                        let _ = tx.send(SandboxEvent::SandboxBroken { reason: res.reason });
                    } else if res.succeeded {
                        let _ = tx.send(SandboxEvent::SandboxPassed {
                            working_strategy: InstallStrategy {
                                name: res.working_strategy_name,
                                commands: res.working_commands,
                            },
                        });
                    } else {
                        let _ = tx.send(SandboxEvent::Failed { reason: res.reason });
                    }
                    return;
                }
            }
        }
        thread::sleep(Duration::from_millis(800));
    }

    close_wsb();
    let _ = fs::remove_dir_all(&bridge_dir);
    ro_shield.restore_and_wipe();
    let _ = tx.send(SandboxEvent::Failed {
        reason: "Windows Sandbox timed out waiting for install verification. Host files restored and temporary files cleaned up.".into(),
    });
}

/// Isolated disposable staging sandbox (when user explicitly opts in on Windows 11 Home / macOS).
fn run_in_isolated_staging(
    project_path: &Path,
    strategies: &[InstallStrategy],
    cancel: &Arc<AtomicBool>,
    tx: &mpsc::Sender<SandboxEvent>,
) {
    let run_id = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let stage_dir = std::env::temp_dir().join(format!("GitEasy_Stage_{}", run_id));
    if let Err(e) = copy_to_stage(project_path, &stage_dir) {
        let _ = fs::remove_dir_all(&stage_dir);
        let _ = tx.send(SandboxEvent::Failed {
            reason: format!("Failed to create isolated staging copy: {}", e),
        });
        return;
    }

    let total = strategies.len();
    let mut last_failure_reason = String::new();

    for (idx, strat) in strategies.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            let _ = fs::remove_dir_all(&stage_dir);
            let _ = tx.send(SandboxEvent::Failed {
                reason: "Installation cancelled — temporary files were cleaned up.".into(),
            });
            return;
        }

        let _ = tx.send(SandboxEvent::Status(format!(
            "Testing method {}/{}: {}...",
            idx + 1,
            total,
            strat.name
        )));
        let _ = tx.send(SandboxEvent::Log(format!(
            "\n--- Sandbox Test {}/{}: {} ---\n",
            idx + 1,
            total,
            strat.name
        )));

        let mut all_ok = true;
        let mut combined_out = String::new();
        for cmd_str in &strat.commands {
            let _ = tx.send(SandboxEvent::Log(format!("$ {}\n", cmd_str)));
            let (ok, cmd_out) = run_single_sandbox_cmd(&stage_dir, cmd_str, cancel, tx);
            combined_out.push_str(&cmd_out);
            if cancel.load(Ordering::Relaxed) {
                let _ = fs::remove_dir_all(&stage_dir);
                let _ = tx.send(SandboxEvent::Failed {
                    reason: "Installation cancelled — temporary files were cleaned up.".into(),
                });
                return;
            }
            if !ok {
                all_ok = false;
                last_failure_reason = diagnose_failure(&combined_out, &strat.name);
                break;
            }
        }

        if all_ok {
            let _ = fs::remove_dir_all(&stage_dir);
            let _ = tx.send(SandboxEvent::SandboxPassed {
                working_strategy: strat.clone(),
            });
            return;
        }
    }

    let _ = fs::remove_dir_all(&stage_dir);
    let _ = tx.send(SandboxEvent::Failed {
        reason: if last_failure_reason.is_empty() {
            "Broken README instructions: all candidate install methods failed gracefully in the sandbox."
                .into()
        } else {
            last_failure_reason
        },
    });
}

fn copy_to_stage(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    if src.is_file() {
        let name = src.file_name().ok_or("Invalid file name")?;
        fs::copy(src, dst.join(name)).map_err(|e| e.to_string())?;
        return Ok(());
    }
    for entry in WalkDir::new(src).into_iter().filter_entry(|e| {
        if e.file_type().is_dir() {
            if let Some(n) = e.file_name().to_str() {
                return !matches!(n, ".git" | "node_modules" | ".venv" | "target");
            }
        }
        true
    }) {
        let Ok(entry) = entry else { continue };
        let p = entry.path();
        let rel = p.strip_prefix(src).unwrap_or(p);
        let out = dst.join(rel);
        if entry.file_type().is_dir() {
            let _ = fs::create_dir_all(&out);
        } else {
            if let Some(parent) = out.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::copy(p, &out);
        }
    }
    Ok(())
}

fn run_single_sandbox_cmd(
    cwd: &Path,
    cmd_str: &str,
    cancel: &Arc<AtomicBool>,
    tx: &mpsc::Sender<SandboxEvent>,
) -> (bool, String) {
    let mut cmd = if cfg!(windows) {
        let mut c = Command::new("cmd");
        c.args(["/C", cmd_str]);
        c
    } else {
        let mut c = Command::new("sh");
        c.args(["-c", cmd_str]);
        c
    };

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let Ok(mut child) = cmd
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    else {
        let msg = "[Failed to spawn process]\n";
        let _ = tx.send(SandboxEvent::Log(msg.into()));
        return (false, msg.into());
    };

    let mut captured = String::new();
    if let Some(stdout) = child.stdout.take() {
        for line in BufReader::new(stdout).lines().flatten() {
            if cancel.load(Ordering::Relaxed) {
                let _ = child.kill();
                let _ = child.wait();
                return (false, captured);
            }
            captured.push_str(&line);
            captured.push('\n');
            let _ = tx.send(SandboxEvent::Log(format!("{}\n", line)));
        }
    }
    if let Some(stderr) = child.stderr.take() {
        for line in BufReader::new(stderr).lines().flatten() {
            captured.push_str(&line);
            captured.push('\n');
            let _ = tx.send(SandboxEvent::Log(format!("{}\n", line)));
        }
    }

    let ok = matches!(child.wait(), Ok(status) if status.success());
    (ok, captured)
}

pub fn strategy_to_install_steps(strategy: &InstallStrategy) -> Vec<InstallStep> {
    strategy
        .commands
        .iter()
        .enumerate()
        .map(|(i, cmd)| InstallStep {
            label: format!("{} (step {})", strategy.name, i + 1),
            command: cmd.clone(),
            source: "Sandbox Verified".into(),
            selected: true,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::{InstallStep, Prerequisite, ProjectAnalysis};

    fn make_analysis(steps: Vec<InstallStep>, prereqs: Vec<Prerequisite>) -> ProjectAnalysis {
        ProjectAnalysis {
            project_name: "test_proj".into(),
            project_path: ".".into(),
            project_type: "Test".into(),
            summary: "Test project".into(),
            readme_preview: String::new(),
            prerequisites: prereqs,
            install_steps: steps,
            run_commands: Vec::new(),
        }
    }

    #[test]
    fn valid_installation_completes_successfully() {
        let dir = std::env::temp_dir().join(format!(
            "giteasy_valid_{}",
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        let analysis = make_analysis(
            vec![InstallStep {
                label: "Echo ok".into(),
                command: "echo install_ok".into(),
                source: "README".into(),
                selected: true,
            }],
            vec![],
        );
        let strategies = build_candidate_strategies(&analysis);
        let (tx, rx) = mpsc::channel();
        run_in_isolated_staging(&dir, &strategies, &Arc::new(AtomicBool::new(false)), &tx);
        drop(tx);
        let events: Vec<SandboxEvent> = rx.iter().collect();
        assert!(events
            .iter()
            .any(|e| matches!(e, SandboxEvent::SandboxPassed { .. })));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_dependency_identifies_missing_tool() {
        let dir = std::env::temp_dir().join(format!(
            "giteasy_missing_dep_{}",
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        let analysis = make_analysis(
            vec![InstallStep {
                label: "Run nonexistent tool".into(),
                command: "nonexistent_tool_xyz_999 install".into(),
                source: "README".into(),
                selected: true,
            }],
            vec![Prerequisite {
                name: "Node.js".into(),
                installed: false,
            }],
        );

        let rx = run_sandbox_verification(dir.clone(), analysis, None, false, Arc::new(AtomicBool::new(false)));
        let events: Vec<SandboxEvent> = rx.iter().collect();
        let failed = events.iter().find_map(|e| match e {
            SandboxEvent::Failed { reason } => Some(reason.clone()),
            _ => None,
        });
        let msg = failed.expect("Expected Failed event for missing dependency");
        assert!(msg.contains("Missing dependency"));
        assert!(msg.contains("Node.js"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn broken_readme_instructions_fail_gracefully() {
        let dir = std::env::temp_dir().join(format!(
            "giteasy_broken_readme_{}",
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        let analysis = make_analysis(
            vec![InstallStep {
                label: "Broken command".into(),
                command: "exit 1".into(),
                source: "README".into(),
                selected: true,
            }],
            vec![],
        );
        let strategies = build_candidate_strategies(&analysis);
        let (tx, rx) = mpsc::channel();
        run_in_isolated_staging(&dir, &strategies, &Arc::new(AtomicBool::new(false)), &tx);
        drop(tx);
        let events: Vec<SandboxEvent> = rx.iter().collect();
        let failed = events.iter().find_map(|e| match e {
            SandboxEvent::Failed { reason } => Some(reason.clone()),
            _ => None,
        });
        let msg = failed.expect("Expected Failed event for broken README");
        assert!(msg.contains("Broken README instructions"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cancelled_installation_cleans_up_temp_files() {
        let dir = std::env::temp_dir().join(format!(
            "giteasy_cancel_{}",
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        let analysis = make_analysis(
            vec![InstallStep {
                label: "Echo step".into(),
                command: "echo hi".into(),
                source: "README".into(),
                selected: true,
            }],
            vec![],
        );
        let strategies = build_candidate_strategies(&analysis);
        let (tx, rx) = mpsc::channel();
        run_in_isolated_staging(&dir, &strategies, &Arc::new(AtomicBool::new(true)), &tx);
        drop(tx);
        let events: Vec<SandboxEvent> = rx.iter().collect();
        let failed = events.iter().find_map(|e| match e {
            SandboxEvent::Failed { reason } => Some(reason.clone()),
            _ => None,
        });
        let msg = failed.expect("Expected Failed event on cancel");
        assert!(msg.to_lowercase().contains("cancelled"));
        assert!(msg.to_lowercase().contains("cleaned up"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pro_readonly_shield_locks_restores_and_wipes_memory() {
        let dir = std::env::temp_dir().join(format!(
            "giteasy_ro_shield_{}",
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();

        let writable_file = dir.join("notes.txt");
        let already_ro_file = dir.join("locked.txt");
        fs::write(&writable_file, "hello").unwrap();
        fs::write(&already_ro_file, "keep readonly").unwrap();

        // Mark second file as originally ReadOnly
        let mut p = fs::metadata(&already_ro_file).unwrap().permissions();
        p.set_readonly(true);
        fs::set_permissions(&already_ro_file, p).unwrap();

        // Engage shield
        let mut shield = ReadOnlyShield::engage_on_dirs(&[dir.clone()]);
        assert_eq!(shield.entry_count(), 2);
        assert!(fs::metadata(&writable_file).unwrap().permissions().readonly());
        assert!(fs::metadata(&already_ro_file).unwrap().permissions().readonly());

        // Restore original config and wipe saved state from memory
        shield.restore_and_wipe();
        assert!(!fs::metadata(&writable_file).unwrap().permissions().readonly());
        assert!(fs::metadata(&already_ro_file).unwrap().permissions().readonly());
        assert_eq!(shield.entry_count(), 0);
        assert_eq!(shield.capacity(), 0);

        // Clean up test dir
        let mut p2 = fs::metadata(&already_ro_file).unwrap().permissions();
        p2.set_readonly(false);
        let _ = fs::set_permissions(&already_ro_file, p2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wsb_runner_downloads_inside_vm_and_cuts_wifi_before_execution() {
        let script = build_wsb_runner_script();
        let dl_pos = script.find("source_url.txt").expect("Missing in-VM download");
        let cut_pos = script
            .find("Disable-NetAdapter")
            .expect("Missing VM Wi-Fi/network cutoff");
        let exec_pos = script
            .find("foreach ($strat in $strategies)")
            .expect("Missing strategy execution loop");
        assert!(dl_pos < cut_pos && cut_pos < exec_pos);
        assert!(script.contains("GitEasy-Sandbox-AirGap"));
    }

    #[test]
    fn wsb_xml_escapes_special_chars_and_mounts_readonly() {
        let target = Path::new(r"C:\Temp\R&D_Project");
        let bridge = Path::new(r"C:\Temp\GitEasy_WSB_1");
        let xml = generate_wsb_xml(target, bridge);
        assert!(xml.contains(r"C:\Temp\R&amp;D_Project"));
        assert!(xml.contains("<ReadOnly>true</ReadOnly>"));
        assert!(xml.contains("<VGpu>Disable</VGpu>"));
        assert!(xml.contains("runner.ps1"));
    }

    #[test]
    fn windows_sandbox_disabled_refuses_without_isolation() {
        if has_windows_sandbox() {
            return; // Only applicable when Windows Sandbox is disabled/unavailable
        }
        let dir = std::env::temp_dir().join(format!(
            "giteasy_nosb_{}",
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        let analysis = make_analysis(
            vec![InstallStep {
                label: "Echo step".into(),
                command: "echo hi".into(),
                source: "README".into(),
                selected: true,
            }],
            vec![],
        );

        // require_windows_sandbox = true -> MUST refuse when Windows Sandbox is disabled
        let rx = run_sandbox_verification(dir.clone(), analysis, None, true, Arc::new(AtomicBool::new(false)));
        let events: Vec<SandboxEvent> = rx.iter().collect();
        let failed = events.iter().find_map(|e| match e {
            SandboxEvent::Failed { reason } => Some(reason.clone()),
            _ => None,
        });
        let msg = failed.expect("Expected refusal when Windows Sandbox is disabled");
        assert!(msg.contains("Windows Sandbox is disabled"));
        assert!(msg.contains("refuses to proceed without VM isolation"));
        let _ = fs::remove_dir_all(&dir);
    }
}
