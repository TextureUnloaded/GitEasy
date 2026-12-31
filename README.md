# GitEasy

**GitEasy** is a fast, native, cross-platform desktop app written in **Rust** (`eframe`/`egui`) for safely downloading, scanning, quarantining, and installing repositories, mods, and packages on **macOS (Apple Silicon & Intel)**, **Windows**, and **Linux**.

## Features

- **Multi-Platform Downloader:** Paste links from **GitHub**, **GitLab**, **Codeberg**, **Bitbucket**, **itch.io**, **Modrinth**, **Thunderstore**, **PyPI**, **npm**, **SourceForge**, or any direct `.zip` / `.tar.gz` / `.jar` / `.whl` / `.exe` URL.
- **Deep Content & Binary Security Scanner:** Reads actual file magic bytes, internal PE/Mach-O/ELF strings & APIs, Shannon entropy, and multi-line code behavior—catching masqueraded executables (`readme.txt` hiding an `.exe`), malicious `safeinstaller.exe` payloads, obfuscated scripts, and macOS/Windows stealers without false-flagging clean frameworks like BepInEx.
- **Quarantine Vault:** Prompts to isolate dangerous projects into non-executable `.quarantine` archives (with protected system folder guards for `Downloads`/`Desktop`/`Documents`/Home).
- **Reads How to Make It Work & Guided Installer:** Parses `README.md` and project manifests, checks installed prerequisites, and runs reviewed install steps with live console output.
- **Custom Live `.mp4` Wallpapers & Glassmorphic UI:** Drag & drop any `.mp4`, `.mov`, `.webm`, `.gif`, `.png`, or `.jpg` to set a live custom wallpaper behind frosted-glass cards (with a built-in animated Aurora Cyber-Grid fallback).

## Building Locally

### macOS (`GitEasy.app` + `.zip`)
```bash
chmod +x scripts/bundle_macos.sh
./scripts/bundle_macos.sh 1.0.0
```

### Windows (`GitEasy.exe` + `.zip`)
```powershell
.\scripts\build_windows.ps1
```

## Automatic GitHub Releases

Push a version tag (e.g. `git tag v1.0.0 && git push origin v1.0.0`) and `.github/workflows/release.yml` automatically builds and attaches:
- `GitEasy-v1.0.0-macos-arm64.zip` (Apple Silicon `.app`)
- `GitEasy-v1.0.0-macos-x86_64.zip` (Intel Mac `.app`)
- `GitEasy.exe` + `GitEasy-v1.0.0-windows-x86_64.zip`
- `GitEasy-linux-x86_64.tar.gz`
