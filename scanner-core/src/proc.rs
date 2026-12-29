//! Single entry point for spawning child processes.
//!
//! Vigil is a GUI app with no console of its own, so on Windows every console
//! program it starts would otherwise flash its own terminal window. All child
//! processes must be created through hidden_command; a unit test enforces this.

use std::ffi::OsStr;
use std::process::Command;

/// Win32 CREATE_NO_WINDOW process creation flag.
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Create a Command that never opens a console window on Windows.
/// Callers must not set their own creation flags, which would replace this one.
pub fn hidden_command(program: impl AsRef<OsStr>) -> Command {
    #[allow(unused_mut)]
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    #[test]
    fn hidden_command_runs_and_captures_output() {
        let mut cmd = if cfg!(windows) {
            let mut c = hidden_command("cmd");
            c.args(["/C", "echo vigil"]);
            c
        } else {
            let mut c = hidden_command("echo");
            c.arg("vigil");
            c
        };
        let out = cmd.output().expect("spawn");
        assert!(String::from_utf8_lossy(&out.stdout).contains("vigil"));
    }

    #[test]
    fn no_command_spawn_bypasses_hidden_command() {
        let core = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let mut roots = vec![core.join("src")];
        let app = core.join("../src-tauri/src");
        if app.exists() {
            roots.push(app);
        }
        let forbidden = [concat!("Command", "::new"), concat!("creation", "_flags")];
        let mut offenders = Vec::new();
        let mut scanned = 0;
        for root in roots {
            for entry in walkdir::WalkDir::new(&root).into_iter().flatten() {
                let p: &Path = entry.path();
                if p.extension().and_then(|e| e.to_str()) != Some("rs") {
                    continue;
                }
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                // proc.rs is the helper; preview_server.rs is a local-only dev tool.
                if name == "proc.rs" || name == "preview_server.rs" {
                    continue;
                }
                scanned += 1;
                let src = std::fs::read_to_string(p).unwrap();
                for (i, line) in src.lines().enumerate() {
                    if forbidden.iter().any(|f| line.contains(f)) {
                        offenders.push(format!("{}:{}", p.display(), i + 1));
                    }
                }
            }
        }
        assert!(scanned > 10);
        assert!(
            offenders.is_empty(),
            "Use scanner_core::proc::hidden_command instead: {:?}",
            offenders
        );
    }
}
