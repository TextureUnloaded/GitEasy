use crate::analyzer::InstallStep;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;

pub enum InstallEvent {
    Output(String),
    Finished(bool, String),
}

pub fn run_install_steps(
    cwd: PathBuf,
    steps: Vec<InstallStep>,
    cancel_flag: Arc<AtomicBool>,
) -> mpsc::Receiver<InstallEvent> {
    let (tx, rx) = mpsc::channel();

    thread::spawn(move || {
        let selected: Vec<InstallStep> = steps
            .into_iter()
            .filter(|s| s.selected && !s.command.trim().is_empty())
            .collect();

        if selected.is_empty() {
            let _ = tx.send(InstallEvent::Finished(
                false,
                "No installation steps selected.".into(),
            ));
            return;
        }

        let total = selected.len();
        for (idx, step) in selected.into_iter().enumerate() {
            if cancel_flag.load(Ordering::Relaxed) {
                let _ = tx.send(InstallEvent::Output("\n[Cancelled by user]\n".into()));
                let _ = tx.send(InstallEvent::Finished(false, "Installation cancelled.".into()));
                return;
            }

            let _ = tx.send(InstallEvent::Output(format!(
                "\n=== Step {}/{}: {} ===\n$ {}\n",
                idx + 1,
                total,
                step.label,
                step.command
            )));

            let mut cmd = if cfg!(windows) {
                let mut c = Command::new("cmd");
                c.args(["/C", &step.command]);
                c
            } else {
                let mut c = Command::new("sh");
                c.args(["-c", &step.command]);
                c
            };

            let child_res = cmd
                .current_dir(&cwd)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn();

            let mut child = match child_res {
                Ok(c) => c,
                Err(e) => {
                    let msg = format!("Failed to start command: {}", e);
                    let _ = tx.send(InstallEvent::Output(format!("{}\n", msg)));
                    let _ = tx.send(InstallEvent::Finished(false, msg));
                    return;
                }
            };

            if let Some(stdout) = child.stdout.take() {
                let reader = BufReader::new(stdout);
                for line in reader.lines().flatten() {
                    if cancel_flag.load(Ordering::Relaxed) {
                        let _ = child.kill();
                        break;
                    }
                    let _ = tx.send(InstallEvent::Output(format!("{}\n", line)));
                }
            }

            if let Some(stderr) = child.stderr.take() {
                let reader = BufReader::new(stderr);
                for line in reader.lines().flatten() {
                    let _ = tx.send(InstallEvent::Output(format!("{}\n", line)));
                }
            }

            let status = child.wait();
            if cancel_flag.load(Ordering::Relaxed) {
                let _ = tx.send(InstallEvent::Finished(false, "Installation cancelled.".into()));
                return;
            }

            match status {
                Ok(s) if s.success() => {}
                Ok(s) => {
                    let msg = format!("Step '{}' failed (exit code {:?}).", step.label, s.code());
                    let _ = tx.send(InstallEvent::Output(format!("\n[{}]\n", msg)));
                    let _ = tx.send(InstallEvent::Finished(false, msg));
                    return;
                }
                Err(e) => {
                    let msg = format!("Error waiting for step: {}", e);
                    let _ = tx.send(InstallEvent::Finished(false, msg));
                    return;
                }
            }
        }

        let _ = tx.send(InstallEvent::Output(
            "\n=== Installation completed successfully! ===\n".into(),
        ));
        let _ = tx.send(InstallEvent::Finished(
            true,
            "All selected installation steps completed successfully!".into(),
        ));
    });

    rx
}
