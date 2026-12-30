//! Startup self-integrity (Tamper alert), clean-shutdown marker, optional Microsoft
//! Defender status check, and Rootkit cross-view diff / Offline scan guidance.

use crate::quarantine::sha256_hex;
use crate::secrets::read_or_create_integrity_secret;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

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
    /// Last time this session was known to be alive (Unix ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_heartbeat_unix_ms: Option<i64>,
    /// Boot time observed by this session (Unix ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_unix_ms: Option<i64>,
    /// Set when Windows itself ended the session (shutdown, restart, logoff).
    #[serde(default)]
    pub ended_by_system: bool,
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

/// Check whether the previous session ended unexpectedly (killed), then mark the current session as running.
/// A session ended by Windows shutdown, restart, logoff or power-off is not unexpected.
/// Returns true if the previous session ended unexpectedly.
pub fn check_and_mark_session_start(data_dir: &Path, current_pid: u32) -> bool {
    check_previous_session(data_dir, current_pid) == PreviousExit::Unexpected
}

/// Classifies the previous session and starts a new one.
pub fn check_previous_session(data_dir: &Path, current_pid: u32) -> PreviousExit {
    let path = data_dir.join(SESSION_STATE_FILE);
    let prev = read_session(&path);
    let verdict = match prev.as_ref() {
        None => PreviousExit::Clean,
        Some(st) if !st.running => PreviousExit::Clean,
        Some(st) => {
            let last_seen = st
                .last_heartbeat_unix_ms
                .or_else(|| {
                    chrono::DateTime::parse_from_rfc3339(&st.started_at)
                        .ok()
                        .map(|t| t.timestamp_millis())
                })
                .unwrap_or_else(now_unix_ms);
            let boot = current_boot_unix_ms();
            // Boot time from GetTickCount64 can drift slightly; allow 2 minutes.
            let rebooted = cfg!(windows) && boot_is_after(boot, last_seen, 120_000);
            let (planned, power_loss) = if rebooted { (false, false) } else { shutdown_events_since(last_seen) };
            classify_previous_exit(
                true,
                ExitEvidence {
                    rebooted_since_heartbeat: rebooted,
                    planned_shutdown_event: planned,
                    power_loss_event: power_loss,
                },
            )
        }
    };
    let next = SessionState {
        running: true,
        pid: current_pid,
        started_at: Utc::now().to_rfc3339(),
        clean_exit_at: None,
        last_heartbeat_unix_ms: Some(now_unix_ms()),
        boot_unix_ms: Some(current_boot_unix_ms()),
        ended_by_system: false,
    };
    let _ = fs::create_dir_all(data_dir);
    write_session(&path, &next);
    verdict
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
        last_heartbeat_unix_ms: Some(now_unix_ms()),
        boot_unix_ms: Some(current_boot_unix_ms()),
        ended_by_system: false,
    };
    let _ = fs::create_dir_all(data_dir);
    write_session(&path, &next);
}

// ---------------------------------------------------------------------------
// Previous-session exit classification (shutdown / restart / logoff / power-off vs kill)
// ---------------------------------------------------------------------------

/// Evidence gathered on startup about what happened since the previous session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExitEvidence {
    /// The PC booted again after the previous session's last heartbeat.
    pub rebooted_since_heartbeat: bool,
    /// System log has a planned shutdown/restart/logoff (1074) or clean shutdown (6006)
    /// recorded after the last heartbeat.
    pub planned_shutdown_event: bool,
    /// System log has an unexpected shutdown (6008) or Kernel-Power 41 after the last heartbeat.
    pub power_loss_event: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreviousExit {
    Clean,
    SystemShutdown,
    Unexpected,
}

/// Classifies how the previous session ended.
pub fn classify_previous_exit(previous_running: bool, evidence: ExitEvidence) -> PreviousExit {
    if !previous_running {
        return PreviousExit::Clean;
    }
    if evidence.rebooted_since_heartbeat || evidence.planned_shutdown_event || evidence.power_loss_event {
        return PreviousExit::SystemShutdown;
    }
    PreviousExit::Unexpected
}

/// True when the current boot started after `last_seen_unix_ms` (the previous heartbeat).
pub fn boot_is_after(boot_unix_ms: i64, last_seen_unix_ms: i64, tolerance_ms: i64) -> bool {
    boot_unix_ms > last_seen_unix_ms + tolerance_ms
}

fn now_unix_ms() -> i64 {
    Utc::now().timestamp_millis()
}

/// Milliseconds since Windows started (0 elsewhere).
pub fn uptime_ms() -> u64 {
    #[cfg(windows)]
    {
        unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() }
    }
    #[cfg(not(windows))]
    {
        0
    }
}

fn current_boot_unix_ms() -> i64 {
    now_unix_ms() - uptime_ms() as i64
}

/// Reads recent System log events 1074, 6005, 6006, 6008 and 41 and reports which ones were
/// recorded after `since_unix_ms`. Native Windows Event Log API (wevtapi), no PowerShell.
#[cfg(windows)]
pub fn shutdown_events_since(since_unix_ms: i64) -> (bool, bool) {
    use windows_sys::Win32::System::EventLog::{
        EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender,
        EvtRenderEventXml,
    };
    let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let channel = wide("System");
    let query = wide("*[System[(EventID=1074 or EventID=6005 or EventID=6006 or EventID=6008 or EventID=41)]]");
    let mut planned = false;
    let mut power_loss = false;
    unsafe {
        let h = EvtQuery(
            0,
            channel.as_ptr(),
            query.as_ptr(),
            EvtQueryChannelPath | EvtQueryReverseDirection,
        );
        if h == 0 {
            return (false, false);
        }
        let mut events = [0isize; 16];
        let mut scanned = 0usize;
        'outer: loop {
            let mut returned = 0u32;
            if EvtNext(h, events.len() as u32, events.as_mut_ptr(), 2000, 0, &mut returned) == 0 || returned == 0 {
                break;
            }
            for &ev in events.iter().take(returned as usize) {
                scanned += 1;
                let mut used = 0u32;
                let mut count = 0u32;
                EvtRender(0, ev, EvtRenderEventXml, 0, std::ptr::null_mut(), &mut used, &mut count);
                let mut buf = vec![0u16; (used as usize / 2) + 1];
                let ok = EvtRender(
                    0,
                    ev,
                    EvtRenderEventXml,
                    (buf.len() * 2) as u32,
                    buf.as_mut_ptr() as *mut core::ffi::c_void,
                    &mut used,
                    &mut count,
                );
                let xml = if ok != 0 { String::from_utf16_lossy(&buf) } else { String::new() };
                EvtClose(ev);
                let Some(time) = xml_system_time_ms(&xml) else { continue };
                // Newest first: once events predate the heartbeat, stop.
                if time < since_unix_ms - 5_000 {
                    break 'outer;
                }
                match xml_event_id(&xml) {
                    Some(1074) | Some(6006) => planned = true,
                    Some(6008) | Some(41) => power_loss = true,
                    _ => {}
                }
                if scanned >= 200 {
                    break 'outer;
                }
            }
        }
        EvtClose(h);
    }
    (planned, power_loss)
}

#[cfg(not(windows))]
pub fn shutdown_events_since(_since_unix_ms: i64) -> (bool, bool) {
    (false, false)
}

/// Event ID from rendered event XML.
pub fn xml_event_id(xml: &str) -> Option<u32> {
    let start = xml.find("<EventID")?;
    let rest = &xml[start..];
    let open = rest.find('>')? + 1;
    let end = rest[open..].find('<')? + open;
    rest[open..end].trim().parse().ok()
}

/// SystemTime from rendered event XML, as Unix ms.
pub fn xml_system_time_ms(xml: &str) -> Option<i64> {
    let key = "SystemTime='";
    let key2 = "SystemTime=\"";
    let (start, quote) = match xml.find(key) {
        Some(i) => (i + key.len(), '\''),
        None => {
            let i = xml.find(key2)?;
            (i + key2.len(), '"')
        }
    };
    let rest = &xml[start..];
    let end = rest.find(quote)?;
    chrono::DateTime::parse_from_rfc3339(&rest[..end])
        .ok()
        .map(|t| t.timestamp_millis())
}

fn write_session(path: &Path, st: &SessionState) {
    if let Ok(json) = serde_json::to_string_pretty(st) {
        let tmp = path.with_extension("json.tmp");
        if fs::write(&tmp, json).is_ok() {
            let _ = fs::rename(&tmp, path);
        }
    }
}

fn read_session(path: &Path) -> Option<SessionState> {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<SessionState>(&s).ok())
}

/// Records a heartbeat for the running session (called about once a minute).
pub fn record_session_heartbeat(data_dir: &Path) {
    let path = data_dir.join(SESSION_STATE_FILE);
    if let Some(mut st) = read_session(path.as_path()) {
        if st.running && st.pid == std::process::id() {
            st.last_heartbeat_unix_ms = Some(now_unix_ms());
            st.boot_unix_ms = Some(current_boot_unix_ms());
            write_session(&path, &st);
        }
    }
}

/// Marks the running session clean because Windows is ending the session (shutdown, restart, logoff).
pub fn mark_system_end_session(data_dir: &Path) {
    let path = data_dir.join(SESSION_STATE_FILE);
    let prev = read_session(&path);
    let next = SessionState {
        running: false,
        pid: std::process::id(),
        started_at: prev.as_ref().map(|p| p.started_at.clone()).unwrap_or_else(|| Utc::now().to_rfc3339()),
        clean_exit_at: Some(Utc::now().to_rfc3339()),
        last_heartbeat_unix_ms: Some(now_unix_ms()),
        boot_unix_ms: Some(current_boot_unix_ms()),
        ended_by_system: true,
    };
    write_session(&path, &next);
}

/// Undoes [`mark_system_end_session`] when a shutdown was cancelled (WM_ENDSESSION with FALSE).
pub fn mark_session_running_again(data_dir: &Path) {
    let path = data_dir.join(SESSION_STATE_FILE);
    if let Some(mut st) = read_session(&path) {
        if st.ended_by_system && st.pid == std::process::id() {
            st.running = true;
            st.ended_by_system = false;
            st.clean_exit_at = None;
            write_session(&path, &st);
        }
    }
}

/// Starts the cheap heartbeat thread and, on Windows, a hidden message window that marks a
/// clean exit when Windows shuts down, restarts or logs off (works in tray-only mode too).
pub fn start_session_watchers(data_dir: PathBuf) {
    let hb_dir = data_dir.clone();
    let _ = std::thread::Builder::new()
        .name("vigil-session-heartbeat".into())
        .spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(60));
            record_session_heartbeat(&hb_dir);
        });
    #[cfg(windows)]
    {
        let _ = std::thread::Builder::new()
            .name("vigil-endsession-window".into())
            .spawn(move || endsession_window::run(data_dir));
    }
    #[cfg(not(windows))]
    let _ = data_dir;
}

#[cfg(windows)]
mod endsession_window {
    use std::path::PathBuf;
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, RegisterClassW,
        TranslateMessage, MSG, WM_ENDSESSION, WM_QUERYENDSESSION, WNDCLASSW,
    };

    static DATA_DIR: OnceLock<PathBuf> = OnceLock::new();

    unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        match msg {
            WM_QUERYENDSESSION => {
                if let Some(dir) = DATA_DIR.get() {
                    super::mark_system_end_session(dir);
                }
                1
            }
            WM_ENDSESSION => {
                if let Some(dir) = DATA_DIR.get() {
                    if wparam != 0 {
                        super::mark_system_end_session(dir);
                    } else {
                        super::mark_session_running_again(dir);
                    }
                }
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    pub fn run(data_dir: PathBuf) {
        let _ = DATA_DIR.set(data_dir);
        unsafe {
            let class_name: Vec<u16> = "VigilSessionEndWindow".encode_utf16().chain(Some(0)).collect();
            let hinst = GetModuleHandleW(std::ptr::null());
            let mut wc: WNDCLASSW = std::mem::zeroed();
            wc.lpfnWndProc = Some(wndproc);
            wc.hInstance = hinst;
            wc.lpszClassName = class_name.as_ptr();
            RegisterClassW(&wc);
            // Hidden top-level window (not message-only: message-only windows don't get
            // WM_QUERYENDSESSION).
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                class_name.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                hinst,
                std::ptr::null(),
            );
            if hwnd.is_null() {
                return;
            }
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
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


/// One process-list snapshot used to confirm hidden-process candidates.
#[derive(Debug, Clone, Default)]
pub struct ProcessViewSnapshot {
    /// (pid, creation time) from Toolhelp32. Creation time is None when it could not be read.
    pub toolhelp: Vec<(u32, Option<u64>)>,
    /// (pid, creation time) from NtQuerySystemInformation.
    pub nt_query: Vec<(u32, Option<u64>)>,
    /// PIDs confirmed alive with this creation time (OpenProcess + GetProcessTimes).
    pub alive: Vec<(u32, u64)>,
}

fn view_has(list: &[(u32, Option<u64>)], pid: u32) -> bool {
    list.iter().any(|(p, _)| *p == pid)
}

fn view_created(list: &[(u32, Option<u64>)], pid: u32) -> Option<u64> {
    list.iter().find(|(p, _)| *p == pid).and_then(|(_, c)| *c)
}

/// Keeps only candidates that are consistently missing across later snapshots, still alive,
/// and the same process instance (same creation time).
pub fn confirm_hidden_candidates(
    candidates: Vec<HiddenProcessFinding>,
    later: &[ProcessViewSnapshot],
) -> Vec<HiddenProcessFinding> {
    candidates
        .into_iter()
        .filter(|c| {
            if later.is_empty() {
                return false;
            }
            let mut created: Option<u64> = None;
            for snap in later {
                let in_th = view_has(&snap.toolhelp, c.pid);
                let in_nt = view_has(&snap.nt_query, c.pid);
                let consistent = if c.missing_from == "Toolhelp32" {
                    !in_th && in_nt
                } else {
                    in_th && !in_nt
                };
                if !consistent {
                    return false;
                }
                let Some((_, alive_created)) = snap.alive.iter().find(|(p, _)| *p == c.pid) else {
                    return false;
                };
                match created {
                    None => created = Some(*alive_created),
                    Some(prev) if prev != *alive_created => return false,
                    _ => {}
                }
                if let Some(nt_created) = view_created(&snap.nt_query, c.pid) {
                    if nt_created != *alive_created {
                        return false;
                    }
                }
            }
            true
        })
        .collect()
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
        // Re-snapshot to rule out short-lived processes that start or exit between the two views.
        let th1 = windows_xview::toolhelp_pids();
        let nt1 = windows_xview::nt_query_pids();
        let candidates = diff_process_views(&th1, &nt1, etw_pids);
        if candidates.is_empty() {
            return candidates;
        }
        let mut later = Vec::new();
        for round in 0..2 {
            if round == 1 {
                std::thread::sleep(std::time::Duration::from_millis(150));
            }
            let th = windows_xview::toolhelp_pids();
            let nt = windows_xview::nt_query_pids();
            let nt_times = windows_xview::nt_creation_times();
            let mut alive = Vec::new();
            for c in &candidates {
                if let Some(t) = windows_xview::process_creation_time(c.pid) {
                    alive.push((c.pid, t));
                }
            }
            later.push(ProcessViewSnapshot {
                toolhelp: th
                    .into_iter()
                    .map(|(p, _)| (p, windows_xview::process_creation_time(p)))
                    .collect(),
                nt_query: nt
                    .into_iter()
                    .map(|(p, _)| (p, nt_times.get(&p).copied()))
                    .collect(),
                alive,
            });
        }
        confirm_hidden_candidates(candidates, &later)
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

    /// Creation time (FILETIME ticks) of a live process, or None if it is gone or cannot be opened.
    pub fn process_creation_time(pid: u32) -> Option<u64> {
        use windows_sys::Win32::Foundation::FILETIME;
        use windows_sys::Win32::System::Threading::{GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let mut code = 0u32;
            let alive = GetExitCodeProcess(h, &mut code) != 0 && code == 259;
            let mut c: FILETIME = std::mem::zeroed();
            let mut e: FILETIME = std::mem::zeroed();
            let mut k: FILETIME = std::mem::zeroed();
            let mut u: FILETIME = std::mem::zeroed();
            let ok = GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) != 0;
            CloseHandle(h);
            if !alive || !ok {
                return None;
            }
            Some(((c.dwHighDateTime as u64) << 32) | c.dwLowDateTime as u64)
        }
    }

    /// Creation time recorded by NtQuerySystemInformation for `pid` (offset 0x20 on x64).
    pub fn nt_creation_time(_snapshot: &[(u32, String)], pid: u32) -> Option<u64> {
        nt_creation_times().get(&pid).copied()
    }

    pub fn nt_creation_times() -> std::collections::HashMap<u32, u64> {
        let mut map = std::collections::HashMap::new();
        const SYSTEM_PROCESS_INFORMATION: u32 = 5;
        let mut buf = vec![0u8; 1024 * 1024];
        for _ in 0..4 {
            let mut needed = 0u32;
            let st = unsafe { NtQuerySystemInformation(SYSTEM_PROCESS_INFORMATION, buf.as_mut_ptr(), buf.len() as u32, &mut needed) };
            if st == 0 { break; }
            if st as u32 == 0xC000_0004 {
                buf.resize((needed.max(buf.len() as u32 * 2)).min(16 * 1024 * 1024) as usize, 0);
            } else {
                return map;
            }
        }
        let mut off = 0usize;
        while off + 0x58 <= buf.len() {
            let next_off = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
            let pid = usize::from_le_bytes(buf[off + 0x50..off + 0x58].try_into().unwrap()) as u32;
            let created = i64::from_le_bytes(buf[off + 0x20..off + 0x28].try_into().unwrap()) as u64;
            map.insert(pid, created);
            if next_off == 0 { break; }
            off = off.saturating_add(next_off);
        }
        map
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

    #[test]
    fn previous_exit_distinguishes_shutdown_from_kill() {
        assert_eq!(classify_previous_exit(false, ExitEvidence::default()), PreviousExit::Clean);
        assert_eq!(classify_previous_exit(true, ExitEvidence::default()), PreviousExit::Unexpected);
        assert_eq!(
            classify_previous_exit(true, ExitEvidence { rebooted_since_heartbeat: true, ..Default::default() }),
            PreviousExit::SystemShutdown
        );
        assert_eq!(
            classify_previous_exit(true, ExitEvidence { planned_shutdown_event: true, ..Default::default() }),
            PreviousExit::SystemShutdown
        );
        assert_eq!(
            classify_previous_exit(true, ExitEvidence { power_loss_event: true, ..Default::default() }),
            PreviousExit::SystemShutdown
        );
        assert!(boot_is_after(2_000_000, 1_000_000, 120_000));
        assert!(!boot_is_after(1_000_000, 1_000_000, 120_000));
    }

    #[test]
    fn event_xml_parsing_reads_id_and_time() {
        let xml = "<Event><System><EventID>1074</EventID><TimeCreated SystemTime='2026-12-29T23:15:29.695901500Z'/></System></Event>";
        assert_eq!(xml_event_id(xml), Some(1074));
        assert!(xml_system_time_ms(xml).is_some());
    }

    #[test]
    fn system_end_session_marks_clean_and_cancel_restores_running() {
        let dir = tempdir().unwrap();
        assert!(!check_and_mark_session_start(dir.path(), 1));
        mark_system_end_session(dir.path());
        assert!(!check_and_mark_session_start(dir.path(), 2));
        mark_system_end_session(dir.path());
        mark_session_running_again(dir.path());
        assert!(check_and_mark_session_start(dir.path(), 3));
    }

    fn hidden(pid: u32, missing_from: &str) -> HiddenProcessFinding {
        HiddenProcessFinding {
            pid,
            name: "conhost.exe".into(),
            seen_in: "NtQuerySystemInformation".into(),
            missing_from: missing_from.into(),
        }
    }

    #[test]
    fn hidden_process_race_is_not_flagged_but_consistent_missing_is() {
        let gone = ProcessViewSnapshot {
            toolhelp: vec![],
            nt_query: vec![],
            alive: vec![],
        };
        assert!(confirm_hidden_candidates(vec![hidden(16448, "Toolhelp32")], &[gone.clone(), gone]).is_empty());

        let stable = ProcessViewSnapshot {
            toolhelp: vec![(10, Some(1))],
            nt_query: vec![(16448, Some(77)), (10, Some(1))],
            alive: vec![(16448, 77)],
        };
        let kept = confirm_hidden_candidates(vec![hidden(16448, "Toolhelp32")], &[stable.clone(), stable.clone()]);
        assert_eq!(kept.len(), 1);

        let reused = ProcessViewSnapshot {
            toolhelp: vec![],
            nt_query: vec![(16448, Some(88))],
            alive: vec![(16448, 88)],
        };
        assert!(confirm_hidden_candidates(vec![hidden(16448, "Toolhelp32")], &[stable, reused]).is_empty());

        let appeared = ProcessViewSnapshot {
            toolhelp: vec![(16448, Some(77))],
            nt_query: vec![(16448, Some(77))],
            alive: vec![(16448, 77)],
        };
        assert!(confirm_hidden_candidates(vec![hidden(16448, "Toolhelp32")], &[appeared.clone(), appeared]).is_empty());
    }

}
