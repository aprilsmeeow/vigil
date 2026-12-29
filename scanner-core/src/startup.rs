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
    evaluate_with_prior(raw, None)
}

const SIG_FLAG: &str = "Unsigned or invalid signature";
const SCAN_FLAG: &str = "Static scan flagged as";

fn evaluate_with_prior(raw: RawStartupEntry, prior: Option<&StartupItem>) -> StartupItem {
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

    let target_str = resolve_target(&raw);
    let mut in_appdata = false;
    let mut target_exists = false;
    let mut signature = AuthenticodeInfo::default();
    let mut detection_summary = None;

    if let Some(ref tp) = target_str {
        let norm = tp.replace('/', "\\").to_ascii_lowercase();
        in_appdata = norm.contains("\\appdata\\") && !norm.contains("\\temp\\") && !norm.contains("\\downloads\\");
        if norm.contains("\\temp\\")
            || norm.contains("\\appdata\\")
            || norm.contains("\\downloads\\")
        {
            flags.push("Target resides in Temp / AppData / Downloads".to_string());
        }

        let p = Path::new(tp);
        if let Some(prev) = prior {
            target_exists = true;
            signature = prev.signature.clone();
            detection_summary = prev.detection_summary.clone();
            flags.extend(
                prev.flags
                    .iter()
                    .filter(|f| f.starts_with(SIG_FLAG) || f.starts_with(SCAN_FLAG))
                    .cloned(),
            );
        } else if p.exists() && p.is_file() {
            target_exists = true;
            if let Ok(bytes) = fs::read(p) {
                signature = verify_authenticode(p, &bytes);
                if let Some(pkg) = crate::msix::package_signature(p, &bytes, &signature) {
                    signature = pkg;
                }
                if matches!(
                    signature.status,
                    SignatureStatus::Unsigned | SignatureStatus::Invalid
                ) {
                    flags.push(format!("Unsigned or invalid signature ({:?})", signature.status));
                }
                let hit = if crate::selfguard::is_own_path(p) { None } else { analyze_bytes(p, &bytes) };
                if let Some(hit) = hit.filter(|h| {
                    matches!(h.verdict, crate::models::ThreatVerdict::Harmful | crate::models::ThreatVerdict::Suspicious)
                        && crate::rules::survives_trust(h, p, &signature)
                }) {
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

    // Per-user apps such as Discord and Spotify install into AppData; that alone is normal
    // when the binary is validly signed or is a shortcut in the Startup folder.
    if in_appdata && (signature.status == SignatureStatus::Trusted || raw.source.contains("Startup Folder") && target_str.as_deref().is_some_and(|t| t.to_ascii_lowercase().ends_with(".lnk"))) {
        flags.retain(|f| !f.starts_with("Target resides in"));
    }

    if raw.source.starts_with("Winlogon") {
        let c = cmd_low.trim().trim_end_matches(',').trim();
        let expected = if raw.name.eq_ignore_ascii_case("Shell") { "explorer.exe" } else { "userinit.exe" };
        if c.contains(',') || !c.ends_with(expected) {
            flags.push(format!("Winlogon {} differs from the Windows default ({})", raw.name, expected));
        }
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
    // Unquoted paths may contain spaces: cut after the executable extension.
    let low = trimmed.to_ascii_lowercase();
    let mut best: Option<usize> = None;
    for ext in [".exe", ".com", ".bat", ".cmd", ".scr", ".dll", ".vbs", ".ps1", ".lnk", ".cpl"] {
        let mut from = 0;
        while let Some(i) = low[from..].find(ext) {
            let end = from + i + ext.len();
            if matches!(low.as_bytes().get(end), None | Some(b' ' | b',' | b'\t' | b'/')) {
                best = Some(best.map_or(end, |b| b.min(end)));
                break;
            }
            from = end;
        }
    }
    let path = match best {
        Some(end) if low.contains('\\') || !low[..end].contains(' ') => &trimmed[..end],
        _ => trimmed.split_whitespace().next()?,
    };
    Some(path.trim_end_matches(',').to_string())
}

fn expand_env(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(a) = rest.find('%') {
        out.push_str(&rest[..a]);
        let after = &rest[a + 1..];
        let Some(b) = after.find('%') else {
            out.push_str(&rest[a..]);
            return out;
        };
        match std::env::var(&after[..b]) {
            Ok(v) if b > 0 => {
                out.push_str(&v);
                rest = &after[b + 1..];
            }
            _ => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

fn resolve_target(raw: &RawStartupEntry) -> Option<String> {
    let t = match &raw.target_path {
        Some(t) => t.trim().trim_matches('"').to_string(),
        None => extract_executable_path(&raw.command)?,
    };
    let t = expand_env(t.trim().trim_end_matches(','));
    if cfg!(windows) {
        let low = t.to_ascii_lowercase();
        let windir = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        if low.starts_with("\\systemroot\\") || low.starts_with("\\??\\") || low.starts_with("system32\\") {
            return Some(crate::drivers::resolve_driver_path(&t, &windir));
        }
        if !t.contains('\\') && !t.contains('/') {
            let file = if Path::new(&t).extension().is_none() { format!("{}.exe", t) } else { t.clone() };
            let mut dirs = vec![PathBuf::from(&windir).join("System32"), PathBuf::from(&windir)];
            if let Some(p) = std::env::var_os("PATH") {
                dirs.extend(std::env::split_paths(&p));
            }
            if let Some(found) = dirs.into_iter().map(|d| d.join(&file)).find(|c| c.is_file()) {
                return Some(found.to_string_lossy().to_string());
            }
        }
    }
    Some(t)
}

/// Run the user-mode startup / persistence audit.
/// Pass an optional sandbox_root (used in Linux preview mode to point fixture entries at sandbox files).
pub fn run_startup_audit(sandbox_root: Option<&Path>) -> Vec<StartupItem> {
    #[cfg(windows)]
    {
        let _ = sandbox_root;
        let raw_entries = collect_windows_startup_entries();
        evaluate_entries(raw_entries)
    }
    #[cfg(not(windows))]
    {
        preview_fixture_startup_entries(sandbox_root)
            .into_iter()
            .map(evaluate_startup_entry)
            .collect()
    }
}

/// Evaluate entries, reusing the per-file analysis when several entries share a target.
#[cfg_attr(not(windows), allow(dead_code))]
fn evaluate_entries(raw_entries: Vec<RawStartupEntry>) -> Vec<StartupItem> {
    let mut seen: std::collections::HashMap<String, StartupItem> = std::collections::HashMap::new();
    raw_entries
        .into_iter()
        .map(|raw| {
            let target = resolve_target(&raw);
            let key = target.map(|t| t.to_ascii_lowercase());
            let prior = key.as_ref().and_then(|k| seen.get(k));
            let item = evaluate_with_prior(raw, prior);
            if let Some(k) = key {
                if item.target_exists && !seen.contains_key(&k) {
                    seen.insert(k, item.clone());
                }
            }
            item
        })
        .collect()
}

/// Target paths of startup entries, without reading or analysing the binaries.
pub fn startup_target_paths(sandbox_root: Option<&Path>) -> Vec<String> {
    #[cfg(windows)]
    let raw = {
        let _ = sandbox_root;
        collect_windows_startup_entries()
    };
    #[cfg(not(windows))]
    let raw = preview_fixture_startup_entries(sandbox_root);
    raw.into_iter()
        .filter_map(|r| resolve_target(&r))
        .collect()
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
pub(crate) mod registry {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, HKEY,
        KEY_READ, REG_EXPAND_SZ, REG_SZ,
    };
    pub use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn decode(bytes: &[u8]) -> String {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&u| u != 0)
            .collect();
        String::from_utf16_lossy(&units)
    }

    /// Read-only registry key handle.
    pub struct Key(HKEY);

    impl Drop for Key {
        fn drop(&mut self) {
            unsafe { RegCloseKey(self.0) };
        }
    }

    impl Key {
        pub fn open(root: HKEY, sub: &str) -> Option<Key> {
            let w = wide(sub);
            let mut h: HKEY = null_mut();
            let rc = unsafe { RegOpenKeyExW(root, w.as_ptr(), 0, KEY_READ, &mut h) };
            (rc == ERROR_SUCCESS).then(|| Key(h))
        }

        pub fn child(&self, sub: &str) -> Option<Key> {
            Key::open(self.0, sub)
        }

        /// All REG_SZ / REG_EXPAND_SZ values as (name, data).
        pub fn string_values(&self) -> Vec<(String, String)> {
            let mut out = Vec::new();
            let mut name = vec![0u16; 16384];
            let mut data = vec![0u8; 4096];
            let mut idx = 0u32;
            while idx < 10_000 {
                let mut name_len = name.len() as u32;
                let mut data_len = data.len() as u32;
                let mut ty = 0u32;
                let rc = unsafe {
                    RegEnumValueW(self.0, idx, name.as_mut_ptr(), &mut name_len, null(), &mut ty, data.as_mut_ptr(), &mut data_len)
                };
                if rc == ERROR_MORE_DATA && (data_len as usize) > data.len() && data_len < 1 << 20 {
                    data.resize(data_len as usize, 0);
                    continue;
                }
                if rc == ERROR_NO_MORE_ITEMS {
                    break;
                }
                if rc == ERROR_SUCCESS && (ty == REG_SZ || ty == REG_EXPAND_SZ) {
                    let n = String::from_utf16_lossy(&name[..name_len as usize]);
                    let d = decode(&data[..(data_len as usize).min(data.len())]);
                    out.push((n, d));
                }
                idx += 1;
            }
            out
        }

        pub fn any_string_value(&self, value: &str) -> Option<String> {
            self.read_string(value, true)
        }

        pub fn string_value(&self, value: &str) -> Option<String> {
            self.read_string(value, false)
        }

        fn read_string(&self, value: &str, expand: bool) -> Option<String> {
            let w = wide(value);
            let mut ty = 0u32;
            let mut len = 0u32;
            let rc = unsafe { RegQueryValueExW(self.0, w.as_ptr(), null(), &mut ty, null_mut(), &mut len) };
            if rc != ERROR_SUCCESS || !(ty == REG_SZ || (expand && ty == REG_EXPAND_SZ)) || len == 0 || len > 1 << 20 {
                return None;
            }
            let mut data = vec![0u8; len as usize];
            let rc = unsafe { RegQueryValueExW(self.0, w.as_ptr(), null(), &mut ty, data.as_mut_ptr(), &mut len) };
            (rc == ERROR_SUCCESS).then(|| decode(&data[..(len as usize).min(data.len())]))
        }

        pub fn subkeys(&self) -> Vec<String> {
            let mut out = Vec::new();
            let mut name = [0u16; 256];
            for idx in 0..10_000u32 {
                let mut len = name.len() as u32;
                let rc = unsafe {
                    RegEnumKeyExW(self.0, idx, name.as_mut_ptr(), &mut len, null(), null_mut(), null_mut(), null_mut())
                };
                if rc != ERROR_SUCCESS {
                    break;
                }
                out.push(String::from_utf16_lossy(&name[..len as usize]));
            }
            out
        }
    }
}

#[cfg(windows)]
fn collect_windows_startup_entries() -> Vec<RawStartupEntry> {
    use registry::{Key, HKEY_CURRENT_USER as HKCU, HKEY_LOCAL_MACHINE as HKLM};

    let mut out = Vec::new();

    let reg_sources = [
        (HKCU, "HKCU", "Software\\Microsoft\\Windows\\CurrentVersion\\Run", "HKCU Run"),
        (HKCU, "HKCU", "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "HKCU RunOnce"),
        (HKLM, "HKLM", "Software\\Microsoft\\Windows\\CurrentVersion\\Run", "HKLM Run"),
        (HKLM, "HKLM", "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "HKLM RunOnce"),
        (HKLM, "HKLM", "Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "Winlogon"),
    ];

    for (root, hive, sub, label) in reg_sources {
        let Some(key) = Key::open(root, sub) else { continue };
        for (name, data) in key.string_values() {
            let name = name.trim();
            let cmd = data.trim();
            if name.is_empty() || cmd.is_empty() {
                continue;
            }
            if label == "Winlogon"
                && !name.eq_ignore_ascii_case("Shell")
                && !name.eq_ignore_ascii_case("Userinit")
            {
                continue;
            }
            out.push(RawStartupEntry {
                name: name.to_string(),
                source: format!("{} ({}\\{})", label, hive, sub),
                command: cmd.to_string(),
                target_path: None,
            });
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

    if let Ok(res) = crate::proc::output_timeout(
        crate::proc::hidden_command("schtasks").args(["/query", "/fo", "XML"]),
        std::time::Duration::from_secs(20),
    )
    {
        if res.status.success() {
            let xml = String::from_utf8_lossy(&res.stdout);
            for chunk in xml.split("<Task ").skip(1).take(60) {
                if let Some(cmd) = extract_xml_tag(chunk, "Command") {
                    let cmd = cmd.trim_matches('"').to_string();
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

    if let Some(ifeo) = Key::open(
        HKLM,
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options",
    ) {
        // reg /s walked nested keys too (e.g. per-filter subkeys), so check two levels.
        let mut push = |target_exe: &str, key: &Key| {
            if let Some(dbg) = key.string_value("Debugger") {
                let dbg = dbg.trim();
                if !dbg.is_empty() {
                    out.push(RawStartupEntry {
                        name: format!("IFEO: {}", target_exe),
                        source: "IFEO Debugger".to_string(),
                        command: dbg.to_string(),
                        target_path: None,
                    });
                }
            }
        };
        for exe in ifeo.subkeys() {
            let Some(k) = ifeo.child(&exe) else { continue };
            push(&exe, &k);
            for nested in k.subkeys() {
                if let Some(n) = k.child(&nested) {
                    push(&nested, &n);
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
                if name.eq_ignore_ascii_case("desktop.ini") {
                    continue;
                }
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
