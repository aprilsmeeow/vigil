//! Startup self-integrity (Tamper alert), clean-shutdown marker, optional Microsoft
//! Defender status check, and Rootkit cross-view diff / Offline scan guidance.

use crate::quarantine::sha256_hex;
use crate::secrets::read_or_create_integrity_secret;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;

const INTEGRITY_MANIFEST_FILE: &str = "integrity_manifest.json";
const SESSION_STATE_FILE: &str = "session_state.json";

// ---------------------------------------------------------------------------
// Models
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IntegrityManifest {
    pub version: String,
    pub created_at: String,
    pub files: BTreeMap<String, String>, // path_key -> sha256
    pub hmac: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionState {
    pub running: bool,
    pub pid: u32,
    pub started_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clean_exit_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DefenderStatus {
    pub available: bool,
    pub antivirus_enabled: Option<bool>,
    pub realtime_enabled: Option<bool>,
    pub service_enabled: Option<bool>,
    pub disabled_warning: Option<String>,
    #[serde(default)]
    pub not_installed_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TamperFinding {
    pub file: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StartupIntegrityStatus {
    pub checked_at: String,
    pub integrity_ok: bool,
    pub tamper_findings: Vec<TamperFinding>,
    pub unexpected_shutdown: bool,
    pub unexpected_shutdown_message: Option<String>,
    pub defender: DefenderStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HiddenProcessFinding {
    pub pid: u32,
    pub name: String,
    pub seen_in: String,
    pub missing_from: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HiddenFileFinding {
    pub path: String,
    pub seen_in: String,
    pub missing_from: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RootkitIndicator {
    pub kind: String,
    pub summary: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RescueScannerOption {
    pub name: String,
    pub url: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RootkitAssessment {
    pub should_show_guidance: bool,
    pub indicators: Vec<RootkitIndicator>,
    pub summary: String,
    pub manual_steps: Vec<String>,
    #[serde(default = "default_true_bool")]
    pub defender_available: bool,
    #[serde(default)]
    pub rescue_scanners: Vec<RescueScannerOption>,
}

fn default_true_bool() -> bool {
    true
}

// ---------------------------------------------------------------------------
// Pure RFC 2104 HMAC-SHA256
// ---------------------------------------------------------------------------

pub fn compute_hmac_sha256(key: &[u8], data: &[u8]) -> String {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let mut h = Sha256::new();
        h.update(key);
        let d = h.finalize();
        k[..32].copy_from_slice(&d);
    } else {
        k[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    hex::encode(outer.finalize())
}

fn manifest_signing_payload(version: &str, created_at: &str, files: &BTreeMap<String, String>) -> Vec<u8> {
    let mut s = format!("v1|{}|{}", version, created_at);
    for (k, v) in files {
        s.push('|');
        s.push_str(k);
        s.push('=');
        s.push_str(v);
    }
    s.into_bytes()
}

pub fn build_signed_manifest(
    version: &str,
    files: BTreeMap<String, String>,
    secret: &[u8],
) -> IntegrityManifest {
    let created_at = Utc::now().to_rfc3339();
    let payload = manifest_signing_payload(version, &created_at, &files);
    let hmac = compute_hmac_sha256(secret, &payload);
    IntegrityManifest {
        version: version.to_string(),
        created_at,
        files,
        hmac,
    }
}

pub fn verify_manifest_hmac(manifest: &IntegrityManifest, secret: &[u8]) -> bool {
    let payload = manifest_signing_payload(&manifest.version, &manifest.created_at, &manifest.files);
    let expected = compute_hmac_sha256(secret, &payload);
    expected == manifest.hmac
}

/// Verify current file hashes against a previously signed manifest.
pub fn verify_integrity_files(
    manifest: &IntegrityManifest,
    current_hashes: &BTreeMap<String, String>,
    secret: &[u8],
) -> Vec<TamperFinding> {
    let mut findings = Vec::new();
    if !verify_manifest_hmac(manifest, secret) {
        findings.push(TamperFinding {
            file: INTEGRITY_MANIFEST_FILE.to_string(),
            detail: "Integrity manifest HMAC signature failed verification — the baseline file may have been modified.".to_string(),
        });
    }
    for (path, expected) in &manifest.files {
        match current_hashes.get(path) {
            Some(actual) if actual.eq_ignore_ascii_case(expected) => {}
            Some(actual) => {
                findings.push(TamperFinding {
                    file: path.clone(),
                    detail: format!(
                        "SHA-256 mismatch (expected {}…, got {}…)",
                        &expected[..expected.len().min(12)],
                        &actual[..actual.len().min(12)]
                    ),
                });
            }
            None => {
                findings.push(TamperFinding {
                    file: path.clone(),
                    detail: "Tracked file is missing or unreadable.".to_string(),
                });
            }
        }
    }
    findings
}

// ---------------------------------------------------------------------------
// Clean-Shutdown Marker
// ---------------------------------------------------------------------------

/// Check whether the previous session exited cleanly, then mark the current session as running.
/// Returns true if the previous session ended unexpectedly.
pub fn check_and_mark_session_start(data_dir: &Path, current_pid: u32) -> bool {
    let path = data_dir.join(SESSION_STATE_FILE);
    let unexpected = fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<SessionState>(&s).ok())
        .map(|st| st.running)
        .unwrap_or(false);

    let next = SessionState {
        running: true,
        pid: current_pid,
        started_at: Utc::now().to_rfc3339(),
        clean_exit_at: None,
    };
    let _ = fs::create_dir_all(data_dir);
    if let Ok(json) = serde_json::to_string_pretty(&next) {
        let _ = fs::write(&path, json);
    }
    unexpected
}

/// Write the clean-shutdown marker when Vigil exits normally.
pub fn mark_clean_shutdown(data_dir: &Path) {
    let path = data_dir.join(SESSION_STATE_FILE);
    let prev = fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<SessionState>(&s).ok());
    let next = SessionState {
        running: false,
        pid: std::process::id(),
        started_at: prev.map(|p| p.started_at).unwrap_or_else(|| Utc::now().to_rfc3339()),
        clean_exit_at: Some(Utc::now().to_rfc3339()),
    };
    let _ = fs::create_dir_all(data_dir);
    if let Ok(json) = serde_json::to_string_pretty(&next) {
        let _ = fs::write(&path, json);
    }
}

// ---------------------------------------------------------------------------
// Startup Integrity Check (Self-Hash + Shutdown + Defender)
// ---------------------------------------------------------------------------

fn tracked_files_for_install(data_dir: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Ok(bytes) = fs::read(&exe) {
            map.insert(exe.to_string_lossy().to_string(), sha256_hex(&bytes));
        }
    }
    // Also hash any mutable data files if present in data_dir (e.g. loldrivers_cache.json)
    let optional_data = ["loldrivers_cache.json", "loldrivers.json"];
    for name in optional_data {
        let p = data_dir.join(name);
        if let Ok(bytes) = fs::read(&p) {
            map.insert(p.to_string_lossy().to_string(), sha256_hex(&bytes));
        }
    }
    map
}

/// Admin mode runs the same build from a second location. Keep checking the recorded exe
/// where it was installed, and forget the protected copy once admin mode removed it.
pub fn follow_moved_exe(saved: &IntegrityManifest, current: &mut BTreeMap<String, String>, removed_ok: impl Fn(&Path) -> bool) {
    let keys: Vec<String> = saved.files.keys().filter(|k| !current.contains_key(*k)).cloned().collect();
    for k in keys {
        let p = Path::new(&k);
        if !k.to_ascii_lowercase().ends_with(".exe") {
            continue;
        }
        match fs::read(p) {
            Ok(b) => {
                current.insert(k, sha256_hex(&b));
            }
            Err(_) if removed_ok(p) && !p.exists() => {
                current.insert(k.clone(), saved.files[&k].clone());
            }
            Err(_) => {}
        }
    }
}

pub fn run_startup_integrity_check(data_dir: &Path, app_version: &str) -> StartupIntegrityStatus {
    let _ = fs::create_dir_all(data_dir);
    let unexpected = check_and_mark_session_start(data_dir, std::process::id());
    let secret = read_or_create_integrity_secret(data_dir).unwrap_or_else(|_| "fallback-local".to_string());

    let mut current_hashes = tracked_files_for_install(data_dir);
    let manifest_path = data_dir.join(INTEGRITY_MANIFEST_FILE);

    let tamper_findings = if let Ok(raw) = fs::read_to_string(&manifest_path) {
        if let Ok(saved) = serde_json::from_str::<IntegrityManifest>(&raw) {
            if saved.version != app_version {
                // Legitimate version update: re-baseline
                let fresh = build_signed_manifest(app_version, current_hashes, secret.as_bytes());
                if let Ok(json) = serde_json::to_string_pretty(&fresh) {
                    let _ = fs::write(&manifest_path, json);
                }
                Vec::new()
            } else {
                if verify_manifest_hmac(&saved, secret.as_bytes()) {
                    follow_moved_exe(&saved, &mut current_hashes, crate::elevation::is_protected_path);
                }
                verify_integrity_files(&saved, &current_hashes, secret.as_bytes())
            }
        } else {
            vec![TamperFinding {
                file: INTEGRITY_MANIFEST_FILE.to_string(),
                detail: "Integrity manifest is corrupted or unreadable.".to_string(),
            }]
        }
    } else {
        // First run: record and sign initial baseline
        let fresh = build_signed_manifest(app_version, current_hashes, secret.as_bytes());
        if let Ok(json) = serde_json::to_string_pretty(&fresh) {
            let _ = fs::write(&manifest_path, json);
        }
        Vec::new()
    };

    let defender = check_defender_status();

    StartupIntegrityStatus {
        checked_at: Utc::now().to_rfc3339(),
        integrity_ok: tamper_findings.is_empty(),
        tamper_findings,
        unexpected_shutdown: unexpected,
        unexpected_shutdown_message: if unexpected {
            Some("Vigil was closed unexpectedly last time — something may have killed it.".to_string())
        } else {
            None
        },
        defender,
    }
}

pub fn check_defender_status() -> DefenderStatus {
    #[cfg(windows)]
    {
        let out = crate::proc::output_timeout(crate::proc::hidden_command("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AMServiceEnabled | ConvertTo-Json -Compress",
            ]), std::time::Duration::from_secs(20));
        if let Ok(o) = out {
            if o.status.success() {
                let txt = String::from_utf8_lossy(&o.stdout);
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(txt.trim()) {
                    let av = v.get("AntivirusEnabled").and_then(|b| b.as_bool());
                    let rt = v.get("RealTimeProtectionEnabled").and_then(|b| b.as_bool());
                    let svc = v.get("AMServiceEnabled").and_then(|b| b.as_bool());
                    let disabled = av == Some(false) || rt == Some(false) || svc == Some(false);
                    return DefenderStatus {
                        available: true,
                        antivirus_enabled: av,
                        realtime_enabled: rt,
                        service_enabled: svc,
                        disabled_warning: if disabled {
                            Some("Microsoft Defender real-time protection appears to be disabled on this PC.".to_string())
                        } else {
                            None
                        },
                        not_installed_note: None,
                    };
                }
            }
        }
        DefenderStatus {
            available: false,
            antivirus_enabled: None,
            realtime_enabled: None,
            service_enabled: None,
            disabled_warning: None,
            not_installed_note: Some(
                "Microsoft Defender is not installed on this PC. Vigil scans on-demand (and monitors passively if Sentry is enabled), so no always-on real-time antivirus is currently active.".to_string(),
            ),
        }
    }
    #[cfg(not(windows))]
    {
        DefenderStatus {
            available: true,
            antivirus_enabled: Some(true),
            realtime_enabled: Some(true),
            service_enabled: Some(true),
            disabled_warning: None,
            not_installed_note: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Rootkit Cross-View Diff & Offline Scan Guidance
// ---------------------------------------------------------------------------

/// Compare process lists from Toolhelp32, NtQuerySystemInformation, and ETW-seen active PIDs.
/// Any non-kernel PID visible in NtQuerySystemInformation or ETW but missing from Toolhelp32
/// (or vice versa) is flagged as a potential hidden process.
pub fn diff_process_views(
    toolhelp: &[(u32, String)],
    nt_query: &[(u32, String)],
    etw_active: &[(u32, String)],
) -> Vec<HiddenProcessFinding> {
    let th_map: HashMap<u32, &str> = toolhelp.iter().map(|(p, n)| (*p, n.as_str())).collect();
    let nt_map: HashMap<u32, &str> = nt_query.iter().map(|(p, n)| (*p, n.as_str())).collect();
    let mut findings = Vec::new();
    let mut seen = HashSet::new();

    for (pid, name) in nt_query {
        if *pid <= 4 {
            continue;
        }
        if !th_map.contains_key(pid) && seen.insert(*pid) {
            findings.push(HiddenProcessFinding {
                pid: *pid,
                name: name.clone(),
                seen_in: "NtQuerySystemInformation".to_string(),
                missing_from: "Toolhelp32".to_string(),
            });
        }
    }
    for (pid, name) in etw_active {
        if *pid <= 4 {
            continue;
        }
        if !th_map.contains_key(pid) && seen.insert(*pid) {
            findings.push(HiddenProcessFinding {
                pid: *pid,
                name: name.clone(),
                seen_in: "ETW live stream".to_string(),
                missing_from: "Toolhelp32".to_string(),
            });
        }
    }
    for (pid, name) in toolhelp {
        if *pid <= 4 || nt_query.is_empty() {
            continue;
        }
        if !nt_map.contains_key(pid) && seen.insert(*pid) {
            findings.push(HiddenProcessFinding {
                pid: *pid,
                name: name.clone(),
                seen_in: "Toolhelp32".to_string(),
                missing_from: "NtQuerySystemInformation".to_string(),
            });
        }
    }
    findings
}

/// Compare two directory listing views (e.g. standard FindFirstFile vs alternate enumeration).
pub fn diff_directory_views(view_a: &[String], view_b: &[String]) -> Vec<HiddenFileFinding> {
    let set_a: HashSet<String> = view_a.iter().map(|s| s.to_ascii_lowercase()).collect();
    let set_b: HashSet<String> = view_b.iter().map(|s| s.to_ascii_lowercase()).collect();
    let mut out = Vec::new();
    for p in view_b {
        if !set_a.contains(&p.to_ascii_lowercase()) {
            out.push(HiddenFileFinding {
                path: p.clone(),
                seen_in: "Alternate directory query".to_string(),
                missing_from: "Standard directory listing".to_string(),
            });
        }
    }
    for p in view_a {
        if !set_b.contains(&p.to_ascii_lowercase()) {
            out.push(HiddenFileFinding {
                path: p.clone(),
                seen_in: "Standard directory listing".to_string(),
                missing_from: "Alternate directory query".to_string(),
            });
        }
    }
    out
}

pub fn assess_rootkit_indicators(
    hidden_procs: &[HiddenProcessFinding],
    hidden_files: &[HiddenFileFinding],
    vulnerable_drivers: &[String],
    tamper_status: Option<&StartupIntegrityStatus>,
) -> RootkitAssessment {
    let mut indicators = Vec::new();

    for hp in hidden_procs {
        indicators.push(RootkitIndicator {
            kind: "hidden_process".to_string(),
            summary: format!("Hidden process suspected: {} (PID {})", hp.name, hp.pid),
            detail: format!("Visible in {} but missing from {}.", hp.seen_in, hp.missing_from),
        });
    }
    for hf in hidden_files {
        indicators.push(RootkitIndicator {
            kind: "hidden_file".to_string(),
            summary: format!("Directory view mismatch: {}", hf.path),
            detail: format!("Visible in {} but missing from {}.", hf.seen_in, hf.missing_from),
        });
    }
    for drv in vulnerable_drivers {
        indicators.push(RootkitIndicator {
            kind: "vulnerable_driver".to_string(),
            summary: format!("Known vulnerable driver loaded: {}", drv),
            detail: "Attackers abuse vulnerable signed drivers (BYOVD) to load kernel-level rootkits.".to_string(),
        });
    }
    if let Some(st) = tamper_status {
        if !st.integrity_ok {
            indicators.push(RootkitIndicator {
                kind: "tamper_alert".to_string(),
                summary: "Vigil self-integrity check failed".to_string(),
                detail: st
                    .tamper_findings
                    .iter()
                    .map(|f| format!("{}: {}", f.file, f.detail))
                    .collect::<Vec<_>>()
                    .join("; "),
            });
        }
        if st.unexpected_shutdown {
            indicators.push(RootkitIndicator {
                kind: "unexpected_shutdown".to_string(),
                summary: "Vigil was closed unexpectedly last session".to_string(),
                detail: "Malware sometimes terminates security tools to avoid detection.".to_string(),
            });
        }
    }

    let defender_available = tamper_status.map(|s| s.defender.available).unwrap_or(true);
    let should_show = !indicators.is_empty();

    let rescue_scanners = vec![
        RescueScannerOption {
            name: "Kaspersky Rescue Disk".to_string(),
            url: "https://www.kaspersky.com/downloads/free-rescue-disk".to_string(),
            note: "Free bootable Linux rescue USB that scans Windows drives offline before Windows starts.".to_string(),
        },
        RescueScannerOption {
            name: "ESET SysRescue Live".to_string(),
            url: "https://www.eset.com/int/support/sysrescue/".to_string(),
            note: "Free bootable offline cleaner for stubborn rootkits and locked system infections.".to_string(),
        },
    ];

    let summary = if should_show {
        if defender_available {
            "Kernel-level malware (rootkits) can hide files, processes, and persistence from any normal user-mode app, including Vigil. Running Microsoft Defender Offline scans your PC before Windows loads.".to_string()
        } else {
            "Microsoft Defender is not installed on this PC, so Defender Offline is unavailable. To check for kernel-level rootkits before Windows loads, boot from a free USB rescue scanner such as Kaspersky Rescue Disk or ESET SysRescue Live.".to_string()
        }
    } else {
        "No rootkit indicators were observed in the current cross-view checks.".to_string()
    };

    let manual_steps = if defender_available {
        vec![
            "Open Windows Security (Start menu → Windows Security).".to_string(),
            "Select Virus & threat protection → Scan options.".to_string(),
            "Choose Microsoft Defender Antivirus (offline scan) and click Scan now.".to_string(),
            "Save your open work — your PC will restart into the offline scanner and take about 15 minutes.".to_string(),
        ]
    } else {
        vec![
            "On a clean PC, download Kaspersky Rescue Disk or ESET SysRescue Live (free ISO).".to_string(),
            "Write the ISO to a USB flash drive using Rufus or balenaEtcher.".to_string(),
            "Restart this PC, open the BIOS/UEFI boot menu (usually F12, F8, or Del), and boot from the USB drive.".to_string(),
            "Run a full offline scan of your Windows drive before Windows loads.".to_string(),
        ]
    };

    RootkitAssessment {
        should_show_guidance: should_show,
        indicators,
        summary,
        manual_steps,
        defender_available,
        rescue_scanners,
    }
}

/// Run a live cross-view process check on Windows (Toolhelp32 vs NtQuerySystemInformation).
pub fn run_live_process_cross_view(etw_pids: &[(u32, String)]) -> Vec<HiddenProcessFinding> {
    #[cfg(windows)]
    {
        let th = windows_xview::toolhelp_pids();
        let nt = windows_xview::nt_query_pids();
        diff_process_views(&th, &nt, etw_pids)
    }
    #[cfg(not(windows))]
    {
        let _ = etw_pids;
        Vec::new()
    }
}

/// Trigger Microsoft Defender Offline scan (`Start-MpWDOScan`).
/// MUST only be called after explicit user confirmation warning that the PC will restart!
pub fn run_defender_offline_scan() -> Result<String, String> {
    #[cfg(windows)]
    {
        let out = crate::proc::hidden_command("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-MpWDOScan",
            ])
            .output()
            .map_err(|e| format!("Failed to invoke PowerShell: {}", e))?;
        if out.status.success() {
            Ok("Microsoft Defender Offline scan scheduled — Windows will restart shortly.".to_string())
        } else {
            let err = String::from_utf8_lossy(&out.stderr);
            Err(format!(
                "Start-MpWDOScan requires administrator rights and Microsoft Defender enabled: {}",
                err.trim()
            ))
        }
    }
    #[cfg(not(windows))]
    {
        Ok("Preview mode: Start-MpWDOScan is only executed on Windows 11 after confirmation.".to_string())
    }
}

#[cfg(windows)]
mod windows_xview {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQuerySystemInformation(
            system_information_class: u32,
            system_information: *mut u8,
            system_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    pub fn toolhelp_pids() -> Vec<(u32, String)> {
        let mut out = Vec::new();
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE {
            return out;
        }
        let mut pe: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if unsafe { Process32FirstW(snap, &mut pe) } != 0 {
            loop {
                let end = pe.szExeFile.iter().position(|&c| c == 0).unwrap_or(pe.szExeFile.len());
                let name = String::from_utf16_lossy(&pe.szExeFile[..end]);
                out.push((pe.th32ProcessID, name));
                if unsafe { Process32NextW(snap, &mut pe) } == 0 {
                    break;
                }
            }
        }
        unsafe { CloseHandle(snap) };
        out
    }

    /// Read PIDs + ImageName via NtQuerySystemInformation(SystemProcessInformation = 5).
    pub fn nt_query_pids() -> Vec<(u32, String)> {
        const SYSTEM_PROCESS_INFORMATION: u32 = 5;
        let mut buf_size: u32 = 512 * 1024;
        let mut buf = vec![0u8; buf_size as usize];
        for _ in 0..4 {
            let mut needed: u32 = 0;
            let st = unsafe {
                NtQuerySystemInformation(
                    SYSTEM_PROCESS_INFORMATION,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut needed,
                )
            };
            if st == 0 {
                break;
            }
            // STATUS_INFO_LENGTH_MISMATCH = 0xC0000004
            if st as u32 == 0xC000_0004 {
                buf_size = needed.max(buf_size * 2).min(16 * 1024 * 1024);
                buf.resize(buf_size as usize, 0);
            } else {
                return Vec::new();
            }
        }

        // On x64 Windows SYSTEM_PROCESS_INFORMATION layout:
        //   0x00: NextEntryOffset (u32)
        //   0x38: ImageName (UNICODE_STRING: Length u16, MaxLength u16, pad u32, Buffer *const u16)
        //   0x50: UniqueProcessId (usize)
        let mut out = Vec::new();
        let mut off = 0usize;
        while off + 0x58 <= buf.len() {
            let next_off = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
            let pid = usize::from_le_bytes(buf[off + 0x50..off + 0x58].try_into().unwrap()) as u32;
            let name_len = u16::from_le_bytes(buf[off + 0x38..off + 0x3A].try_into().unwrap()) as usize;
            let name_ptr = usize::from_le_bytes(buf[off + 0x40..off + 0x48].try_into().unwrap()) as *const u16;
            let name = if !name_ptr.is_null() && name_len >= 2 && name_len < 1024 {
                let slice = unsafe { std::slice::from_raw_parts(name_ptr, name_len / 2) };
                String::from_utf16_lossy(slice)
            } else {
                String::new()
            };
            out.push((pid, name));
            if next_off == 0 {
                break;
            }
            off = off.saturating_add(next_off);
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_tamper_hmac_and_hash_verification() {
        let secret = b"per-install-secret-key-xyz";
        let mut baseline = BTreeMap::new();
        baseline.insert("Vigil.exe".to_string(), "aaaa111122223333".to_string());
        baseline.insert("loldrivers.json".to_string(), "bbbb444455556666".to_string());

        let manifest = build_signed_manifest("1.1.0", baseline.clone(), secret);
        assert!(verify_manifest_hmac(&manifest, secret));
        assert!(!verify_manifest_hmac(&manifest, b"wrong-key"));

        // Clean check passes
        assert!(verify_integrity_files(&manifest, &baseline, secret).is_empty());

        // Modified exe hash triggers finding
        let mut tampered = baseline.clone();
        tampered.insert("Vigil.exe".to_string(), "deadbeef00001111".to_string());
        let findings = verify_integrity_files(&manifest, &tampered, secret);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].file, "Vigil.exe");

        // Modified manifest HMAC triggers finding
        let mut forged = manifest.clone();
        forged.hmac = "0000".to_string();
        let forged_findings = verify_integrity_files(&forged, &baseline, secret);
        assert!(forged_findings.iter().any(|f| f.file == INTEGRITY_MANIFEST_FILE));
    }

    #[test]
    fn test_clean_shutdown_marker() {
        let dir = tempdir().unwrap();
        // First launch: no previous state -> not unexpected
        assert!(!check_and_mark_session_start(dir.path(), 1001));
        // Second launch without clean shutdown -> unexpected!
        assert!(check_and_mark_session_start(dir.path(), 1002));
        // Clean exit
        mark_clean_shutdown(dir.path());
        // Third launch after clean exit -> not unexpected
        assert!(!check_and_mark_session_start(dir.path(), 1003));
    }

    #[test]
    fn test_rootkit_cross_view_diff() {
        let th = vec![(100, "explorer.exe".into()), (200, "chrome.exe".into())];
        let nt = vec![
            (100, "explorer.exe".into()),
            (200, "chrome.exe".into()),
            (666, "rootkit_svc.exe".into()),
        ];
        let etw = vec![(777, "ghost.exe".into())];

        let hidden = diff_process_views(&th, &nt, &etw);
        assert_eq!(hidden.len(), 2);
        assert!(hidden.iter().any(|h| h.pid == 666 && h.seen_in == "NtQuerySystemInformation"));
        assert!(hidden.iter().any(|h| h.pid == 777 && h.seen_in == "ETW live stream"));

        let assessment = assess_rootkit_indicators(&hidden, &[], &["rtcore64.sys".into()], None);
        assert!(assessment.should_show_guidance);
        assert_eq!(assessment.indicators.len(), 3);
        assert!(!assessment.manual_steps.is_empty());
    }
}
