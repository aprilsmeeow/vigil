//! User-mode Startup / Persistence Audit.
//! - Windows: inspects HKCU/HKLM Run & RunOnce, Startup folders, Scheduled Tasks (schtasks /query /fo XML),
//!   Services ImagePath, Winlogon Shell/Userinit, and IFEO Debugger entries — strictly user-mode.
//! - Non-Windows: provides realistic preview fixture entries (and supports auditing custom entries in tests).

use crate::authenticode::verify_authenticode;
use crate::models::{AuthenticodeInfo, SignatureStatus, StartupItem};
use crate::rules::analyze_bytes;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct RawStartupEntry {
    pub name: String,
    pub source: String,
    pub command: String,
    pub target_path: Option<String>,
}

/// Evaluate a raw startup entry: check file existence, path risk, encoded PowerShell,
/// Authenticode signature, and static threat scan of the target binary.
pub fn evaluate_startup_entry(raw: RawStartupEntry) -> StartupItem {
    let mut flags = Vec::new();
    let cmd_low = raw.command.to_ascii_lowercase();

    if cmd_low.contains("powershell")
        && (cmd_low.contains("-encodedcommand")
            || cmd_low.contains(" -enc ")
            || cmd_low.contains("-windowstyle hidden")
            || cmd_low.contains("-w hidden")
            || cmd_low.contains("downloadstring"))
    {
        flags.push("Encoded or hidden PowerShell command".to_string());
    }

    let target_str = raw
        .target_path
        .clone()
        .or_else(|| extract_executable_path(&raw.command));
    let mut target_exists = false;
    let mut signature = AuthenticodeInfo::default();
    let mut detection_summary = None;

    if let Some(ref tp) = target_str {
        let norm = tp.replace('/', "\\").to_ascii_lowercase();
        if norm.contains("\\temp\\")
            || norm.contains("\\appdata\\")
            || norm.contains("\\downloads\\")
        {
            flags.push("Target resides in Temp / AppData / Downloads".to_string());
        }

        let p = Path::new(tp);
        if p.exists() && p.is_file() {
            target_exists = true;
            if let Ok(bytes) = fs::read(p) {
                signature = verify_authenticode(p, &bytes);
                if matches!(
                    signature.status,
                    SignatureStatus::Unsigned | SignatureStatus::Invalid
                ) {
                    flags.push(format!("Unsigned or invalid signature ({:?})", signature.status));
                }
                if let Some(hit) = analyze_bytes(p, &bytes) {
                    flags.push(format!(
                        "Static scan flagged as {} ({}%)",
                        hit.classification.kind.display_label(),
                        hit.classification.confidence
                    ));
                    detection_summary = Some(hit.description);
                }
            }
        } else {
            flags.push("Target binary is missing on disk".to_string());
        }
    } else {
        flags.push("Could not resolve executable target path".to_string());
    }

    if raw.source.to_ascii_lowercase().contains("ifeo") {
        flags.push("Image File Execution Options (IFEO) debugger hijack vector".to_string());
    }

    let suspicious = !flags.is_empty();
    StartupItem {
        id: Uuid::new_v4().to_string(),
        name: raw.name,
        source: raw.source,
        command: raw.command,
        target_path: target_str,
        target_exists,
        signature,
        suspicious,
        flags,
        detection_summary,
    }
}

pub fn extract_executable_path(command: &str) -> Option<String> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return Some(rest[..end].to_string());
        }
    }
    let first = trimmed.split_whitespace().next()?;
    Some(first.to_string())
}

/// Run the user-mode startup / persistence audit.
/// Pass an optional sandbox_root (used in Linux preview mode to point fixture entries at sandbox files).
pub fn run_startup_audit(sandbox_root: Option<&Path>) -> Vec<StartupItem> {
    #[cfg(windows)]
    {
        let _ = sandbox_root;
        let raw_entries = collect_windows_startup_entries();
        raw_entries.into_iter().map(evaluate_startup_entry).collect()
    }
    #[cfg(not(windows))]
    {
        preview_fixture_startup_entries(sandbox_root)
            .into_iter()
            .map(evaluate_startup_entry)
            .collect()
    }
}

/// Preview fixture startup entries so non-Windows browser preview demonstrates all audit states.
pub fn preview_fixture_startup_entries(sandbox_root: Option<&Path>) -> Vec<RawStartupEntry> {
    let root = sandbox_root
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("/workspace/dev/preview-sandbox"));

    let dropper_path = root.join("AppData/Local/Temp/update_dropper.ps1");
    let signed_path = root.join("Tools/signed_utility.exe");
    let missing_path = root.join("AppData/Roaming/OldHelper/ghost_agent.exe");

    vec![
        RawStartupEntry {
            name: "VigilSignedUtility".to_string(),
            source: "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run".to_string(),
            command: format!("\"{}\" --tray", signed_path.to_string_lossy()),
            target_path: Some(signed_path.to_string_lossy().to_string()),
        },
        RawStartupEntry {
            name: "TempUpdateTask".to_string(),
            source: "Scheduled Task (\\Microsoft\\User\\TempUpdate)".to_string(),
            command: format!(
                "powershell.exe -WindowStyle Hidden -EncodedCommand SQBFAFgA -File \"{}\"",
                dropper_path.to_string_lossy()
            ),
            target_path: Some(dropper_path.to_string_lossy().to_string()),
        },
        RawStartupEntry {
            name: "SvcHelperUpdate".to_string(),
            source: "Startup Folder (shell:startup\\SvcHelperUpdate.lnk)".to_string(),
            command: format!("{}{}", root.join("AppData/Local/Temp/svchelper_payload.exe").to_string_lossy(), ""),
            target_path: Some(root.join("AppData/Local/Temp/svchelper_payload.exe").to_string_lossy().to_string()),
        },
        RawStartupEntry {
            name: "GhostPersistence".to_string(),
            source: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce".to_string(),
            command: format!("\"{}\"", missing_path.to_string_lossy()),
            target_path: Some(missing_path.to_string_lossy().to_string()),
        },
        RawStartupEntry {
            name: "NotepadDebugger".to_string(),
            source: "IFEO Debugger (HKLM\\...\\Image File Execution Options\\notepad.exe)".to_string(),
            command: format!("\"{}\"", root.join("Games/warthunder_esp_loader.exe").to_string_lossy()),
            target_path: Some(root.join("Games/warthunder_esp_loader.exe").to_string_lossy().to_string()),
        },
    ]
}

#[cfg(windows)]
fn collect_windows_startup_entries() -> Vec<RawStartupEntry> {
    use std::process::Command;

    let mut out = Vec::new();

    let reg_sources = [
        ("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "HKCU Run"),
        ("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "HKCU RunOnce"),
        ("HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "HKLM Run"),
        ("HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "HKLM RunOnce"),
        ("HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "Winlogon"),
    ];

    for (key, label) in reg_sources {
        if let Ok(res) = Command::new("reg").args(["query", key]).output() {
            if res.status.success() {
                let text = String::from_utf8_lossy(&res.stdout);
                for line in text.lines() {
                    let trimmed = line.trim();
                    if trimmed.contains("REG_SZ") || trimmed.contains("REG_EXPAND_SZ") {
                        let parts: Vec<&str> = trimmed.splitn(3, "    ").collect();
                        if parts.len() >= 3 {
                            let name = parts[0].trim();
                            if label == "Winlogon"
                                && !name.eq_ignore_ascii_case("Shell")
                                && !name.eq_ignore_ascii_case("Userinit")
                            {
                                continue;
                            }
                            let cmd = parts[2].trim().to_string();
                            out.push(RawStartupEntry {
                                name: name.to_string(),
                                source: format!("{} ({})", label, key),
                                command: cmd,
                                target_path: None,
                            });
                        }
                    }
                }
            }
        }
    }

    if let Ok(appdata) = std::env::var("APPDATA") {
        let user_startup = PathBuf::from(appdata)
            .join("Microsoft\\Windows\\Start Menu\\Programs\\Startup");
        collect_folder_startup(&user_startup, "User Startup Folder", &mut out);
    }
    let common_startup =
        PathBuf::from("C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup");
    collect_folder_startup(&common_startup, "Common Startup Folder", &mut out);

    if let Ok(res) = Command::new("schtasks")
        .args(["/query", "/fo", "XML"])
        .output()
    {
        if res.status.success() {
            let xml = String::from_utf8_lossy(&res.stdout);
            for chunk in xml.split("<Task ").skip(1).take(60) {
                if let Some(cmd) = extract_xml_tag(chunk, "Command") {
                    let args = extract_xml_tag(chunk, "Arguments").unwrap_or_default();
                    let full_cmd = if args.is_empty() {
                        cmd.clone()
                    } else {
                        format!("{} {}", cmd, args)
                    };
                    let uri = extract_xml_tag(chunk, "URI").unwrap_or_else(|| "ScheduledTask".to_string());
                    out.push(RawStartupEntry {
                        name: uri.clone(),
                        source: format!("Scheduled Task ({})", uri),
                        command: full_cmd,
                        target_path: Some(cmd),
                    });
                }
            }
        }
    }

    if let Ok(res) = Command::new("reg")
        .args([
            "query",
            "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options",
            "/v",
            "Debugger",
            "/s",
        ])
        .output()
    {
        if res.status.success() {
            let text = String::from_utf8_lossy(&res.stdout);
            let mut current_key = String::new();
            for line in text.lines() {
                let t = line.trim();
                if t.starts_with("HKEY_") {
                    current_key = t.to_string();
                } else if t.contains("Debugger") && t.contains("REG_SZ") {
                    let parts: Vec<&str> = t.splitn(3, "    ").collect();
                    if parts.len() >= 3 {
                        let target_exe = current_key.rsplit('\\').next().unwrap_or("unknown");
                        out.push(RawStartupEntry {
                            name: format!("IFEO: {}", target_exe),
                            source: "IFEO Debugger".to_string(),
                            command: parts[2].trim().to_string(),
                            target_path: None,
                        });
                    }
                }
            }
        }
    }

    out
}

#[cfg(windows)]
fn collect_folder_startup(dir: &Path, label: &str, out: &mut Vec<RawStartupEntry>) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                let name = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("item")
                    .to_string();
                let s = p.to_string_lossy().to_string();
                out.push(RawStartupEntry {
                    name,
                    source: label.to_string(),
                    command: s.clone(),
                    target_path: Some(s),
                });
            }
        }
    }
}

#[cfg(windows)]
fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim().to_string())
}
