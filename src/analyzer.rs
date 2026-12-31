use regex::Regex;
use serde_json::Value;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct Prerequisite {
    pub name: String,
    pub installed: bool,
}

#[derive(Debug, Clone)]
pub struct InstallStep {
    pub label: String,
    pub command: String,
    pub source: String,
    pub selected: bool,
}

#[derive(Debug, Clone)]
pub struct ProjectAnalysis {
    pub project_name: String,
    #[allow(dead_code)]
    pub project_path: String,
    pub project_type: String,
    pub summary: String,
    pub readme_preview: String,
    pub prerequisites: Vec<Prerequisite>,
    pub install_steps: Vec<InstallStep>,
    #[allow(dead_code)]
    pub run_commands: Vec<String>,
}

fn check_tool(name: &str, bin: &str) -> Prerequisite {
    Prerequisite {
        name: name.to_string(),
        installed: which::which(bin).is_ok(),
    }
}

fn find_readme(root: &Path) -> Option<String> {
    for name in ["README.md", "readme.md", "Readme.md", "README.rst", "README.txt", "README"] {
        let p = root.join(name);
        if p.is_file() {
            if let Ok(text) = fs::read_to_string(p) {
                return Some(text);
            }
        }
    }
    None
}

fn extract_summary(readme: &str) -> String {
    if readme.trim().is_empty() {
        return "No README found in this repository.".into();
    }
    let mut in_code = false;
    let mut buf = Vec::new();
    for line in readme.lines() {
        let s = line.trim();
        if s.starts_with("```") {
            in_code = !in_code;
            continue;
        }
        if in_code {
            continue;
        }
        if s.is_empty() {
            if !buf.is_empty() {
                break;
            }
            continue;
        }
        if s.starts_with('#') || s.starts_with("[![") || s.starts_with("![") || s.starts_with('<') {
            continue;
        }
        buf.push(s);
    }
    if buf.is_empty() {
        return "README present (no summary paragraph detected).".into();
    }
    let joined = buf.join(" ");
    if joined.len() > 300 {
        format!("{}...", &joined[..300])
    } else {
        joined
    }
}

fn extract_readme_commands(readme: &str) -> (Vec<String>, Vec<String>) {
    let mut install_cmds = Vec::new();
    let mut run_cmds = Vec::new();
    if readme.is_empty() {
        return (install_cmds, run_cmds);
    }

    let install_re = Regex::new(r"(?i)^#{1,4}\s+.*?(install|setup|getting\s+started|quick\s*start|build|dependencies)").unwrap();
    let run_re = Regex::new(r"(?i)^#{1,4}\s+.*?(usage|run|running|start|launch|how\s+to\s+use)").unwrap();
    let fence_re = Regex::new(r"(?s)```([a-zA-Z0-9_-]*)\n(.*?)```").unwrap();

    let prefixes = [
        "pip ", "pip3 ", "python ", "python3 ", "npm ", "npx ", "yarn ", "pnpm ", "bun ",
        "cargo ", "go ", "make", "cmake ", "brew ", "poetry ", "uv ", "docker ", "./", ".\\",
    ];

    let mut sections: Vec<(String, String)> = Vec::new();
    let mut heading = String::new();
    let mut body = Vec::new();
    for line in readme.lines() {
        if line.trim_start().starts_with('#') {
            if !body.is_empty() {
                sections.push((heading.clone(), body.join("\n")));
                body.clear();
            }
            heading = line.trim().to_string();
        } else {
            body.push(line);
        }
    }
    if !body.is_empty() {
        sections.push((heading, body.join("\n")));
    }

    for (h, b) in sections {
        let is_install = install_re.is_match(&h);
        let is_run = run_re.is_match(&h);
        if !is_install && !is_run {
            continue;
        }
        for cap in fence_re.captures_iter(&b) {
            let lang = cap.get(1).map(|m| m.as_str().to_lowercase()).unwrap_or_default();
            if !["", "sh", "bash", "shell", "zsh", "powershell", "ps1", "cmd", "console"]
                .contains(&lang.as_str())
            {
                continue;
            }
            let block = cap.get(2).map(|m| m.as_str()).unwrap_or("");
            for raw in block.lines() {
                let mut cmd = raw.trim();
                if cmd.is_empty() || cmd.starts_with('#') || cmd.starts_with("//") {
                    continue;
                }
                if let Some(stripped) = cmd.strip_prefix("$ ").or_else(|| cmd.strip_prefix("> ")) {
                    cmd = stripped.trim();
                }
                let lower = cmd.to_lowercase();
                if lower.starts_with("git clone ") || lower.starts_with("cd ") {
                    continue;
                }
                if prefixes.iter().any(|p| lower.starts_with(p)) {
                    let s = cmd.to_string();
                    if is_run && !is_install {
                        if !run_cmds.contains(&s) {
                            run_cmds.push(s);
                        }
                    } else if !install_cmds.contains(&s) {
                        install_cmds.push(s);
                    }
                }
            }
        }
    }

    (install_cmds, run_cmds)
}

pub fn analyze_project(root: &Path) -> ProjectAnalysis {
    let project_name = root
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("Project")
        .to_string();

    if root.is_file() {
        let ext = root
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase();
        let mut steps = Vec::new();
        if matches!(ext.as_str(), "exe" | "msi") {
            steps.push(InstallStep {
                label: format!("Run installer ({})", project_name),
                command: format!("\"{}\"", root.display()),
                source: "Detected File".into(),
                selected: false,
            });
        }
        return ProjectAnalysis {
            project_name,
            project_path: root.display().to_string(),
            project_type: format!("Single File (.{})", if ext.is_empty() { "bin" } else { &ext }),
            summary: "Standalone downloaded file scanned directly by its binary/code contents.".into(),
            readme_preview: String::new(),
            prerequisites: Vec::new(),
            install_steps: steps,
            run_commands: Vec::new(),
        };
    }

    let readme = find_readme(root).unwrap_or_default();

    let mut types = Vec::new();
    let mut prereqs = Vec::new();
    let mut steps = Vec::new();
    let mut run_cmds = Vec::new();

    // Node.js
    if root.join("package.json").is_file() {
        types.push("Node.js");
        prereqs.push(check_tool("Node.js", "node"));
        prereqs.push(check_tool("npm", "npm"));
        if root.join("pnpm-lock.yaml").is_file() {
            steps.push(InstallStep {
                label: "Install Node dependencies (pnpm)".into(),
                command: "pnpm install".into(),
                source: "Auto-detected".into(),
                selected: true,
            });
        } else if root.join("yarn.lock").is_file() {
            steps.push(InstallStep {
                label: "Install Node dependencies (yarn)".into(),
                command: "yarn install".into(),
                source: "Auto-detected".into(),
                selected: true,
            });
        } else {
            steps.push(InstallStep {
                label: "Install Node dependencies (npm)".into(),
                command: "npm install".into(),
                source: "Auto-detected".into(),
                selected: true,
            });
        }
        if let Ok(text) = fs::read_to_string(root.join("package.json")) {
            if let Ok(val) = serde_json::from_str::<Value>(&text) {
                if let Some(scripts) = val.get("scripts").and_then(|s| s.as_object()) {
                    if scripts.contains_key("build") {
                        steps.push(InstallStep {
                            label: "Build project".into(),
                            command: "npm run build".into(),
                            source: "Auto-detected".into(),
                            selected: false,
                        });
                    }
                    for key in ["start", "dev"] {
                        if scripts.contains_key(key) {
                            run_cmds.push(format!("npm run {}", key));
                        }
                    }
                }
            }
        }
    }

    // Python (OS-aware venv commands for macOS/Linux vs Windows!)
    let has_req = root.join("requirements.txt").is_file();
    let has_pyproj = root.join("pyproject.toml").is_file();
    let has_setup = root.join("setup.py").is_file();
    if has_req || has_pyproj || has_setup {
        types.push("Python");
        let py_bin = if cfg!(windows) {
            "python"
        } else if which::which("python3").is_ok() {
            "python3"
        } else {
            "python"
        };
        prereqs.push(check_tool("Python", py_bin));

        let venv_pip = if cfg!(windows) {
            r".venv\Scripts\pip.exe"
        } else {
            ".venv/bin/pip"
        };
        let venv_py = if cfg!(windows) {
            r".venv\Scripts\python.exe"
        } else {
            ".venv/bin/python"
        };

        steps.push(InstallStep {
            label: "Create isolated Python virtual environment (.venv)".into(),
            command: format!("{} -m venv .venv", py_bin),
            source: "Auto-detected".into(),
            selected: true,
        });
        if has_req {
            steps.push(InstallStep {
                label: "Install Python requirements into .venv".into(),
                command: format!("{} install -r requirements.txt", venv_pip),
                source: "Auto-detected".into(),
                selected: true,
            });
        } else {
            steps.push(InstallStep {
                label: "Install Python package into .venv".into(),
                command: format!("{} install -e .", venv_pip),
                source: "Auto-detected".into(),
                selected: true,
            });
        }
        for entry in ["main.py", "app.py", "run.py"] {
            if root.join(entry).is_file() {
                run_cmds.push(format!("{} {}", venv_py, entry));
                break;
            }
        }
    }

    // Rust
    if root.join("Cargo.toml").is_file() {
        types.push("Rust");
        prereqs.push(check_tool("Cargo (Rust)", "cargo"));
        steps.push(InstallStep {
            label: "Build Rust project (release)".into(),
            command: "cargo build --release".into(),
            source: "Auto-detected".into(),
            selected: true,
        });
        run_cmds.push("cargo run --release".into());
    }

    // Go
    if root.join("go.mod").is_file() {
        types.push("Go");
        prereqs.push(check_tool("Go", "go"));
        steps.push(InstallStep {
            label: "Build Go module".into(),
            command: "go build .".into(),
            source: "Auto-detected".into(),
            selected: true,
        });
        run_cmds.push("go run .".into());
    }

    // CMake / Make
    if root.join("CMakeLists.txt").is_file() {
        types.push("C/C++ (CMake)");
        prereqs.push(check_tool("CMake", "cmake"));
        steps.push(InstallStep {
            label: "Configure CMake".into(),
            command: "cmake -B build".into(),
            source: "Auto-detected".into(),
            selected: true,
        });
        steps.push(InstallStep {
            label: "Compile CMake project".into(),
            command: "cmake --build build".into(),
            source: "Auto-detected".into(),
            selected: true,
        });
    } else if root.join("Makefile").is_file() && types.is_empty() {
        types.push("Make");
        prereqs.push(check_tool("Make", "make"));
        steps.push(InstallStep {
            label: "Build with Make".into(),
            command: "make".into(),
            source: "Auto-detected".into(),
            selected: true,
        });
    }

    // Merge README commands
    let (readme_install, readme_run) = extract_readme_commands(&readme);
    for cmd in readme_install {
        if !steps.iter().any(|s| s.command.eq_ignore_ascii_case(&cmd)) {
            let short: String = cmd.chars().take(48).collect();
            steps.push(InstallStep {
                label: format!("README: {}", short),
                command: cmd,
                source: "README".into(),
                selected: steps.is_empty(),
            });
        }
    }
    for cmd in readme_run {
        if !run_cmds.contains(&cmd) {
            run_cmds.push(cmd);
        }
    }

    let readme_preview: String = readme.chars().take(1800).collect();

    ProjectAnalysis {
        project_name,
        project_path: root.display().to_string(),
        project_type: if types.is_empty() {
            "Generic Project".into()
        } else {
            types.join(" + ")
        },
        summary: extract_summary(&readme),
        readme_preview,
        prerequisites: prereqs,
        install_steps: steps,
        run_commands: run_cmds,
    }
}
