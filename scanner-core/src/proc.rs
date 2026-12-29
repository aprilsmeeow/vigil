//! Single entry point for spawning child processes.
//!
//! Vigil is a GUI app with no console of its own, so on Windows every console
//! program it starts would otherwise flash its own terminal window. All child
//! processes must be created through hidden_command; a unit test enforces this.

use std::ffi::OsStr;
use std::io::Read;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// Win32 CREATE_NO_WINDOW process creation flag.
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Create a Command that never opens a console window on Windows.
/// Callers must not set their own creation flags, which would replace this one.
pub fn hidden_command(program: impl AsRef<OsStr>) -> Command {
    #[allow(unused_mut)]
    let mut cmd = Command::new(resolve(program.as_ref()));
    // Never inherit stdin; callers that feed input override this explicitly.
    cmd.stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
        // Children of an elevated Vigil must not pick up tools or modules from user-writable folders.
        if let (true, Some((win, sys))) = (crate::behavior::is_process_elevated(), system_dirs()) {
            let ps = sys.join("WindowsPowerShell").join("v1.0");
            cmd.env("PATH", format!("{};{};{};{}", sys.display(), win.display(), sys.join("Wbem").display(), ps.display()));
            cmd.env("PSModulePath", ps.join("Modules"));
            cmd.env("SystemRoot", win).env("windir", win).env("ComSpec", sys.join("cmd.exe"));
            cmd.env_remove("CURL_HOME").env_remove("XDG_CONFIG_HOME");
            cmd.current_dir(sys);
        }
    }
    cmd
}

/// Windows and System32 directories, asked from the OS rather than read from the environment.
#[cfg(windows)]
pub fn system_dirs() -> Option<&'static (std::path::PathBuf, std::path::PathBuf)> {
    use windows_sys::Win32::System::SystemInformation::{GetSystemDirectoryW, GetWindowsDirectoryW};
    static D: std::sync::OnceLock<Option<(std::path::PathBuf, std::path::PathBuf)>> = std::sync::OnceLock::new();
    D.get_or_init(|| {
        let get = |f: unsafe extern "system" fn(*mut u16, u32) -> u32| {
            let mut b = [0u16; 520];
            let n = unsafe { f(b.as_mut_ptr(), b.len() as u32) } as usize;
            (n > 0 && n < b.len()).then(|| std::path::PathBuf::from(String::from_utf16_lossy(&b[..n])))
        };
        Some((get(GetWindowsDirectoryW)?, get(GetSystemDirectoryW)?))
    })
    .as_ref()
}

/// Maps a bare tool name to its fixed location under System32.
pub fn system_tool(name: &str) -> Option<String> {
    if name.is_empty() || name.contains(['\\', '/', ':']) {
        return None;
    }
    let low = name.to_ascii_lowercase();
    let stem = low.strip_suffix(".exe").unwrap_or(&low);
    Some(match stem {
        "powershell" => "WindowsPowerShell\\v1.0\\powershell.exe".into(),
        _ => format!("{}.exe", stem),
    })
}

fn resolve(program: &OsStr) -> std::ffi::OsString {
    #[cfg(windows)]
    if let (Some((_, sys)), Some(rel)) = (system_dirs(), program.to_str().and_then(system_tool)) {
        let full = sys.join(rel);
        if full.is_file() {
            return full.into_os_string();
        }
    }
    program.to_os_string()
}

/// Like Command::output, but kills the child and returns an error after the timeout.
pub fn output_timeout(cmd: &mut Command, timeout: Duration) -> std::io::Result<Output> {
    let mut child = cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    fn drain<R: Read + Send + 'static>(r: Option<R>) -> std::sync::mpsc::Receiver<Vec<u8>> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut r) = r {
                let _ = r.read_to_end(&mut buf);
            }
            let _ = tx.send(buf);
        });
        rx
    }
    let out = drain(child.stdout.take());
    let err = drain(child.stderr.take());
    let start = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            crate::diag::log(format!("timeout: {} killed after {:?}", cmd.get_program().to_string_lossy(), timeout));
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "child process timed out"));
        }
        std::thread::sleep(Duration::from_millis(15));
    };
    let grace = Duration::from_secs(2);
    Ok(Output {
        status,
        stdout: out.recv_timeout(grace).unwrap_or_default(),
        stderr: err.recv_timeout(grace).unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn output_timeout_kills_hung_child() {
        let t = Instant::now();
        let r = output_timeout(hidden_command("sleep").arg("10"), Duration::from_millis(100));
        assert!(r.is_err());
        assert!(t.elapsed() < Duration::from_secs(3));
        let ok = output_timeout(hidden_command("echo").arg("hi"), Duration::from_secs(5)).unwrap();
        assert_eq!(ok.stdout, b"hi
");
    }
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
