//! User-mode ETW behavior monitoring, per-safe-file allowed-scope profiles,
//! privacy-sensitive resource detection, toast severity filtering, and opt-in
//! response actions (AlertOnly by default; optional AutoQuarantineOnViolation +
//! gated process termination).
//!
//! Strictly user-mode: no kernel driver, no Windows service, no network interception,
//! and never self-elevates silently.

use crate::memory::should_skip_process;
use crate::models::{
    AllowlistEntry, AppSettings, AuthenticodeInfo, BehaviorEvent, BehaviorProfile,
    BehaviorResponseAction, BehaviorViolationInfo, ClassificationDetail, ClassificationKind,
    Detection, ObservedResourceAccess, PrivateDataCategory, ResourceAccessReport, ResourceCapability, SeverityLevel,
    SignatureStatus, ThreatVerdict, ToastRecord, WatchActivityEntry,
};
use crate::rules::BehaviorTag;
use crate::severity::compute_severity_with_signature;
use crate::quarantine::QuarantineVault;
use crate::watch::WatchActivityStore;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// System processes that Vigil must NEVER terminate even when "Also stop the process" is enabled.
const PROTECTED_SYSTEM_PROCESSES: &[&str] = &[
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "svchost.exe",
    "dwm.exe",
    "explorer.exe",
    "fontdrvhost.exe",
    "memory compression",
    "msmpeng.exe",
    "nissrv.exe",
    "securityhealthservice.exe",
    "vigil.exe",
];

/// Returns true if a toast should fire for severity given the user's min_severity setting.
/// Clean results never emit a toast.
pub fn should_emit_toast(severity: SeverityLevel, min_severity: SeverityLevel) -> bool {
    severity >= min_severity
}

/// Quiet UX: never emit toasts for clean cheats or packer-only informational items.
pub fn should_emit_toast_for_detection(det: &Detection, min_severity: SeverityLevel) -> bool {
    if matches!(det.verdict, ThreatVerdict::CleanCheat | ThreatVerdict::Informational) {
        return false;
    }
    det.severity >= min_severity
}

/// Auto-detect common Steam and Gaijin / War Thunder game folders (read-only).
pub fn detect_game_folders(sandbox_root: Option<&Path>) -> Vec<String> {
    let mut folders = Vec::new();
    if let Some(root) = sandbox_root {
        let games = root.join("Games");
        if games.exists() {
            folders.push(games.to_string_lossy().to_string());
        }
    }

    #[cfg(windows)]
    {
        let candidates = [
            r"C:\Program Files (x86)\Steam\steamapps\common",
            r"C:\Program Files\Steam\steamapps\common",
            r"C:\Program Files (x86)\Steam\steamapps\common\War Thunder",
            r"C:\Program Files\WarThunder",
            r"C:\Games\WarThunder",
        ];
        for c in candidates {
            if Path::new(c).exists() && !folders.iter().any(|f| f.eq_ignore_ascii_case(c)) {
                folders.push(c.to_string());
            }
        }
        let vdf = Path::new(r"C:\Program Files (x86)\Steam\steamapps\libraryfolders.vdf");
        if let Ok(text) = fs::read_to_string(vdf) {
            for line in text.lines() {
                if line.contains("\"path\"") {
                    if let Some(val) = line.split('"').nth(3) {
                        let lib = format!(r"{}\steamapps\common", val.replace("\\\\", "\\"));
                        if !folders.iter().any(|f| f.eq_ignore_ascii_case(&lib)) {
                            folders.push(lib);
                        }
                    }
                }
            }
        }
    }

    folders
}

/// Build the default allowed-scope behavior profile for an allowlisted file:
/// - Its own parent folder
/// - Target game folder (auto-detected or user-picked)
/// - %TEMP%
/// - Per-app %AppData% folder
pub fn default_behavior_profile(
    image_path: Option<&str>,
    file_name: &str,
    game_folder: Option<&str>,
) -> BehaviorProfile {
    let mut allowed_paths = Vec::new();

    if let Some(img) = image_path {
        let trimmed = img.trim_end_matches(|c| c == '\\' || c == '/');
        if let Some(idx) = trimmed.rfind(|c| c == '\\' || c == '/') {
            let p = trimmed[..idx].to_string();
            if !p.is_empty() {
                allowed_paths.push(p);
            }
        }
    }

    if let Some(gf) = game_folder {
        if !gf.trim().is_empty() {
            allowed_paths.push(gf.to_string());
        }
    } else {
        for detected in detect_game_folders(None).into_iter().take(2) {
            allowed_paths.push(detected);
        }
    }

    allowed_paths.push("%TEMP%".to_string());
    let app_stem = Path::new(file_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("app");
    allowed_paths.push(format!("%APPDATA%\\{}", app_stem));

    BehaviorProfile {
        allowed_paths,
        allowed_resource_classes: vec![
            "Own Folder".to_string(),
            "Target Game Folder".to_string(),
            "Temp Directory".to_string(),
            "Per-App AppData".to_string(),
        ],
        grace_threshold: 3,
        response_action: None,
        also_stop_process: None,
        learning_until: None,
        learned_paths: Vec::new(),
    }
}

fn normalize_path_for_scope(raw: &str) -> String {
    let mut s = raw.trim().replace('/', "\\");
    let temp_val = std::env::var("TEMP")
        .or_else(|_| std::env::var("TMP"))
        .unwrap_or_else(|_| r"C:\Users\Default\AppData\Local\Temp".to_string());
    let appdata_val = std::env::var("APPDATA")
        .unwrap_or_else(|_| r"C:\Users\Default\AppData\Roaming".to_string());
    let local_appdata_val = std::env::var("LOCALAPPDATA")
        .unwrap_or_else(|_| r"C:\Users\Default\AppData\Local".to_string());

    for (token, val) in [
        ("%TEMP%", temp_val.as_str()),
        ("%TMP%", temp_val.as_str()),
        ("%APPDATA%", appdata_val.as_str()),
        ("%LOCALAPPDATA%", local_appdata_val.as_str()),
    ] {
        let lower = s.to_ascii_lowercase();
        let tlow = token.to_ascii_lowercase();
        if let Some(idx) = lower.find(&tlow) {
            s = format!("{}{}{}", &s[..idx], val.replace('/', "\\"), &s[idx + token.len()..]);
        }
    }

    while s.contains("\\\\") {
        s = s.replace("\\\\", "\\");
    }
    s.trim_end_matches('\\').to_ascii_lowercase()
}

/// Checks whether target_path falls inside the profile's allowed scope (including learned paths).
/// Rejects path traversal (..) and always treats private-data paths as outside scope.
pub fn is_path_in_allowed_scope(target_path: &str, profile: &BehaviorProfile) -> bool {
    let norm_target = normalize_path_for_scope(target_path);
    if norm_target.contains("\\..\\") || norm_target.ends_with("\\..") {
        return false;
    }

    if classify_private_data_path(target_path).is_some() {
        return false;
    }

    let has_temp_rule = profile
        .allowed_paths
        .iter()
        .any(|p| p.eq_ignore_ascii_case("%TEMP%") || p.eq_ignore_ascii_case("%TMP%"));
    if has_temp_rule
        && (norm_target.contains("\\appdata\\local\\temp\\")
            || norm_target.ends_with("\\appdata\\local\\temp")
            || norm_target.starts_with("\\tmp\\"))
    {
        return true;
    }

    for rule in profile.allowed_paths.iter().chain(profile.learned_paths.iter()) {
        let rlow = rule.trim().replace('/', "\\").to_ascii_lowercase();
        if let Some(rest) = rlow.strip_prefix("%appdata%\\") {
            let needle = format!("\\appdata\\roaming\\{}", rest.trim_end_matches('\\'));
            if norm_target.contains(&format!("{}\\", needle)) || norm_target.ends_with(&needle) {
                return true;
            }
        }
        let norm_rule = normalize_path_for_scope(rule);
        if norm_rule.is_empty() {
            continue;
        }
        if norm_target == norm_rule || norm_target.starts_with(&format!("{}\\", norm_rule)) {
            return true;
        }
    }
    false
}

/// Classifies privacy-sensitive paths across all required categories.
pub fn classify_private_data_path(target_path: &str) -> Option<PrivateDataCategory> {
    let p = target_path.replace('/', "\\").to_ascii_lowercase();

    // 1. Browser credential & cookie stores
    let is_chromium_dir = p.contains("\\google\\chrome\\user data\\")
        || p.contains("\\microsoft\\edge\\user data\\")
        || p.contains("\\bravesoftware\\brave-browser\\user data\\")
        || p.contains("\\opera software\\opera");
    if is_chromium_dir
        && (p.ends_with("\\login data")
            || p.ends_with("\\login data for account")
            || p.ends_with("\\cookies")
            || p.ends_with("\\local state")
            || p.ends_with("\\web data"))
    {
        return Some(PrivateDataCategory::BrowserCredentials);
    }
    if p.contains("\\mozilla\\firefox\\profiles\\")
        && (p.ends_with("\\logins.json")
            || p.ends_with("\\key4.db")
            || p.ends_with("\\cookies.sqlite"))
    {
        return Some(PrivateDataCategory::BrowserCredentials);
    }

    // 2. Discord token storage (discord, discordcanary, discordptb)
    if p.contains("\\discord\\local storage\\leveldb")
        || p.contains("\\discordcanary\\local storage\\leveldb")
        || p.contains("\\discordptb\\local storage\\leveldb")
        || p.contains("\\discorddevelopment\\local storage\\leveldb")
    {
        return Some(PrivateDataCategory::DiscordTokens);
    }

    // 3. Crypto wallets (Exodus, Electrum, MetaMask extension storage, wallet.dat)
    if p.contains("\\exodus\\exodus.wallet")
        || p.contains("\\electrum\\wallets")
        || p.contains("nkbihfbeogaeaoehlefnkodbefgpgknn")
        || p.ends_with("\\wallet.dat")
    {
        return Some(PrivateDataCategory::CryptoWallets);
    }

    // 4. SSH keys (.ssh)
    if p.contains("\\.ssh\\") || p.ends_with("\\.ssh") {
        return Some(PrivateDataCategory::SshKeys);
    }

    // 5. Windows Credential Manager & Vault folders
    if p.contains("\\microsoft\\credentials\\")
        || p.ends_with("\\microsoft\\credentials")
        || p.contains("\\microsoft\\vault\\")
        || p.ends_with("\\microsoft\\vault")
        || p.contains("\\microsoft\\protect\\")
    {
        return Some(PrivateDataCategory::WindowsCredentials);
    }

    // 6. Telegram tdata
    if p.contains("\\telegram desktop\\tdata") || p.contains("\\tdata\\") || p.ends_with("\\tdata") {
        return Some(PrivateDataCategory::TelegramData);
    }

    // 7. Steam ssfn / config/loginusers.vdf
    if (p.contains("\\steam\\") && (p.contains("\\ssfn") || p.ends_with("\\config\\loginusers.vdf")))
        || p.ends_with("loginusers.vdf")
    {
        return Some(PrivateDataCategory::SteamSession);
    }

    None
}

/// Checks imports or process memory bytes for keylogging, screen capture, or clipboard capture indicators.
pub fn detect_keylogging_and_capture_indicators(bytes: &[u8]) -> Vec<PrivateDataCategory> {
    let text = String::from_utf8_lossy(bytes);
    let mut found = Vec::new();

    let has_kb_hook = text.contains("SetWindowsHookEx")
        && (text.contains("WH_KEYBOARD_LL")
            || text.contains("user32")
            || text.contains("CallNextHookEx"));
    let has_key_poll = text.contains("GetAsyncKeyState") && text.contains("GetForegroundWindow");
    if has_kb_hook || has_key_poll {
        found.push(PrivateDataCategory::KeyloggingIndicator);
    }

    let has_screen_or_clip = text.contains("BitBlt")
        || text.contains("GetClipboardData")
        || text.contains("AddClipboardFormatListener");
    if has_screen_or_clip {
        found.push(PrivateDataCategory::ScreenOrClipboardCapture);
    }

    found
}

/// Heuristic for suspicious log/exfil files written in Temp or AppData containing
/// keystroke-like or credential-like markers.
pub fn is_suspicious_exfil_log_write(target_path: &str, content_sample: &[u8]) -> bool {
    let p = target_path.replace('/', "\\").to_ascii_lowercase();
    let in_temp_or_appdata =
        p.contains("\\temp\\") || p.contains("\\appdata\\") || p.starts_with("\\tmp\\");
    if !in_temp_or_appdata {
        return false;
    }
    let text = String::from_utf8_lossy(content_sample);
    let lower = text.to_ascii_lowercase();

    let keystroke_markers = ["[enter]", "[backspace]", "[tab]", "[shift]", "[ctrl]", "window:"];
    let keystroke_hits = keystroke_markers.iter().filter(|m| lower.contains(*m)).count();
    if keystroke_hits >= 2 {
        return true;
    }

    let cred_markers = [
        "password=",
        "passwd=",
        "token=",
        "mfa.",
        "-----begin openssh private key",
        "-----begin rsa private key",
        "cookie=",
        "login data",
    ];
    cred_markers.iter().any(|m| lower.contains(m))
}

/// Checks whether stopping an offending process is permitted.
/// - Requires BOTH effective_action == AutoQuarantineOnViolation AND also_stop == true.
/// - NEVER allows stopping anti-cheat-protected, Windows system/PPL, or Vigil's own process.
pub fn can_stop_process(
    effective_action: BehaviorResponseAction,
    also_stop: bool,
    process_name: &str,
    pid: u32,
    loaded_modules: &[String],
) -> Result<(), String> {
    if effective_action != BehaviorResponseAction::AutoQuarantineOnViolation {
        return Err(
            "Process termination is disabled unless Auto-quarantine on violation is enabled"
                .to_string(),
        );
    }
    if !also_stop {
        return Err("Also stop the process is turned off".to_string());
    }
    if pid <= 4 || pid == std::process::id() {
        return Err(format!("Refusing to stop protected system/self PID {}", pid));
    }
    let lower = process_name.to_ascii_lowercase();
    if PROTECTED_SYSTEM_PROCESSES.iter().any(|p| *p == lower) {
        return Err(format!(
            "Refusing to stop protected Windows/system process {}",
            process_name
        ));
    }
    if let Some(reason) = should_skip_process(
        process_name,
        pid,
        std::process::id(),
        loaded_modules,
        true,
        false,
    ) {
        return Err(format!("Refusing to stop protected process: {}", reason));
    }
    Ok(())
}

/// Returns true if the current process is elevated (Administrator on Windows).
/// Never self-elevates silently.
pub fn is_process_elevated() -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::{
            GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut ret_len = 0u32;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                &mut elev as *mut _ as *mut _,
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            );
            CloseHandle(token);
            ok != 0 && elev.TokenIsElevated != 0
        }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Relaunch Vigil with a UAC prompt ONLY when the user explicitly clicks
/// "Relaunch as Administrator". Never called automatically.
#[cfg(windows)]
pub fn relaunch_as_admin() -> Result<(), String> {
    relaunch_as_admin_with("")
}

/// Same UAC relaunch, passing fixed arguments to the elevated instance.
#[cfg(windows)]
pub fn relaunch_as_admin_with(args: &str) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    let params: Vec<u16> = args.encode_utf16().chain(Some(0)).collect();
    use windows_sys::Win32::UI::Shell::ShellExecuteW;

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let verb: Vec<u16> = std::ffi::OsStr::new("runas")
        .encode_wide()
        .chain(Some(0))
        .collect();
    let file: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let res = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            if args.is_empty() { std::ptr::null() } else { params.as_ptr() },
            std::ptr::null(),
            1,
        )
    };
    if (res as isize) <= 32 {
        return Err("UAC elevation was cancelled or failed".to_string());
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn relaunch_as_admin_with(_args: &str) -> Result<(), String> {
    relaunch_as_admin()
}

#[cfg(not(windows))]
pub fn relaunch_as_admin() -> Result<(), String> {
    Err("Relaunch as Administrator is a Windows 11 desktop action (simulated in preview)".to_string())
}

/// Terminate an offending process on Windows when explicitly permitted by can_stop_process.
#[cfg(windows)]
pub fn terminate_offending_process(
    effective_action: BehaviorResponseAction,
    also_stop: bool,
    process_name: &str,
    pid: u32,
    loaded_modules: &[String],
) -> Result<(), String> {
    can_stop_process(effective_action, also_stop, process_name, pid, loaded_modules)?;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if handle.is_null() {
            return Err(format!("Could not open PID {} for termination", pid));
        }
        let ok = TerminateProcess(handle, 1);
        CloseHandle(handle);
        if ok == 0 {
            return Err(format!("TerminateProcess failed for PID {}", pid));
        }
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn terminate_offending_process(
    effective_action: BehaviorResponseAction,
    also_stop: bool,
    process_name: &str,
    pid: u32,
    loaded_modules: &[String],
) -> Result<(), String> {
    can_stop_process(effective_action, also_stop, process_name, pid, loaded_modules)
}

/// Persistent quiet toast history store (no sounds, no nags, no clean-result toasts).
pub struct ToastHistoryStore {
    path: PathBuf,
}

impl ToastHistoryStore {
    pub fn new(data_dir: impl AsRef<Path>) -> Result<Self, std::io::Error> {
        fs::create_dir_all(data_dir.as_ref())?;
        Ok(Self {
            path: data_dir.as_ref().join("watch-toasts.json"),
        })
    }

    pub fn list(&self) -> Vec<ToastRecord> {
        if !self.path.exists() {
            return Vec::new();
        }
        fs::read_to_string(&self.path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn record(&self, toast: ToastRecord) -> Result<(), std::io::Error> {
        let mut items = self.list();
        items.insert(0, toast);
        items.truncate(50);
        let json = serde_json::to_string_pretty(&items).unwrap_or_else(|_| "[]".to_string());
        fs::write(&self.path, json)
    }
}

/// Result of evaluating a batch of observed behavior events for one watched safe file.
pub struct BehaviorEvalOutcome {
    pub learned_new_paths: Vec<String>,
    pub detection: Option<Detection>,
    pub toast: Option<ToastRecord>,
    pub process_stopped: bool,
}

/// Evaluates observed ETW (or simulated) events for a watched safe file against its behavior profile,
/// executes the configured response action (default: AlertOnly; optional AutoQuarantineOnViolation
/// + gated process termination), records evidence on any QuarantineEntry, and creates a ToastRecord
/// if severity >= settings.watch_toast_min_severity.
pub fn evaluate_behavior_events(
    entry: &mut AllowlistEntry,
    raw_events: Vec<BehaviorEvent>,
    settings: &AppSettings,
    data_dir: &Path,
    vault_dir: &Path,
    loaded_modules: &[String],
) -> BehaviorEvalOutcome {
    let mut dropped_scan_hits: Vec<Detection> = Vec::new();
    let profile = entry.behavior_profile.get_or_insert_with(|| {
        default_behavior_profile(entry.path.as_deref(), &entry.file_name, None)
    });

    let is_learning = profile
        .learning_until
        .as_deref()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc) > Utc::now())
        .unwrap_or(false);

    // Family Tree (live): record parent->child spawns and dropped executables from ETW-style events,
    // and queue dropped executables for an on-demand scan (scan only, never an automatic action).
    let mut raw_events = raw_events;
    let lineage_rt = crate::lineage::record_runtime_lineage_events(&mut raw_events, data_dir);
    if !lineage_rt.dropped_paths.is_empty() {
        let yara = crate::yara::YaraEngine::load_from_folders(&settings.yara_rule_folders);
        let (scanned, found) = crate::lineage::scan_queued_dropped_files(data_dir, Some(&yara));
        if let Ok(act) = WatchActivityStore::new(data_dir) {
            for p in &scanned {
                let hit = found.iter().find(|d| crate::lineage::norm(&d.file_path) == crate::lineage::norm(p));
                act.append(WatchActivityEntry {
                    id: Uuid::new_v4().to_string(),
                    timestamp: Utc::now().to_rfc3339(),
                    kind: "drop_scan".to_string(),
                    file_path: p.clone(),
                    summary: match hit {
                        Some(d) => format!(
                            "On-demand scan of dropped file {} — detected: {} ({}). No automatic action taken.",
                            Path::new(p).file_name().and_then(|n| n.to_str()).unwrap_or(p),
                            d.classification.kind.display_label(),
                            d.severity.display_label()
                        ),
                        None => format!(
                            "On-demand scan of dropped file {} — no detection.",
                            Path::new(p).file_name().and_then(|n| n.to_str()).unwrap_or(p)
                        ),
                    },
                    detection_id: hit.map(|d| d.id.clone()),
                });
            }
        }
        dropped_scan_hits = found;
    }

    let mut classified_events = Vec::new();
    let mut learned_new_paths = Vec::new();
    let mut outside_scope_count = 0u32;
    let mut private_cats: HashSet<PrivateDataCategory> = HashSet::new();
    let mut spawn_drop_violations = 0u32;

    for mut ev in raw_events {
        let priv_cat = ev
            .private_data_category
            .or_else(|| classify_private_data_path(&ev.target_path));
        ev.private_data_category = priv_cat;

        if is_learning && priv_cat.is_none() {
            if let Some(parent) = Path::new(&ev.target_path).parent() {
                let pstr = parent.to_string_lossy().to_string();
                if !pstr.is_empty()
                    && !is_path_in_allowed_scope(&ev.target_path, profile)
                    && !profile
                        .learned_paths
                        .iter()
                        .any(|p| p.eq_ignore_ascii_case(&pstr))
                {
                    profile.learned_paths.push(pstr.clone());
                    learned_new_paths.push(pstr);
                }
            }
            ev.outside_scope = false;
            classified_events.push(ev);
            continue;
        }

        let in_scope = is_path_in_allowed_scope(&ev.target_path, profile);
        ev.outside_scope = !in_scope || priv_cat.is_some();
        if ev.outside_scope {
            outside_scope_count += 1;
        }
        if let Some(c) = priv_cat {
            private_cats.insert(c);
        }
        // A safe-listed file that spawns an unexpected (out-of-scope) child, or drops an executable
        // outside its allowed scope, is a violation on its own.
        let is_spawn = matches!(ev.operation.to_ascii_lowercase().as_str(), "processstart" | "process_start" | "spawn");
        let op_l = ev.operation.to_ascii_lowercase();
        let is_drop = (op_l.contains("create") || op_l.contains("write") || op_l.contains("rename"))
            && crate::lineage::is_executable_type(&ev.target_path)
            && !ev.image_path.eq_ignore_ascii_case(&ev.target_path);
        // Dropping an executable counts as a violation wherever it lands; a child process counts
        // only when it is unexpected (outside the allowed scope).
        if is_drop || (is_spawn && ev.outside_scope) {
            spawn_drop_violations += 1;
        }
        classified_events.push(ev);
    }

    let threshold = if profile.grace_threshold > 0 {
        profile.grace_threshold
    } else {
        settings.watch_default_grace_threshold.max(1)
    };

    let triggered =
        !private_cats.is_empty() || outside_scope_count >= threshold || spawn_drop_violations > 0;
    if !triggered || classified_events.is_empty() {
        return BehaviorEvalOutcome {
            learned_new_paths,
            detection: None,
            toast: None,
            process_stopped: false,
        };
    }

    let first = &classified_events[0];
    let image_path = entry
        .path
        .clone()
        .unwrap_or_else(|| first.image_path.clone());
    let mut cats_vec: Vec<PrivateDataCategory> = private_cats.into_iter().collect();
    cats_vec.sort_by_key(|c| c.label());

    let severity = if !cats_vec.is_empty() {
        SeverityLevel::Critical
    } else {
        SeverityLevel::High
    };

    let effective_action = profile
        .response_action
        .unwrap_or(settings.watch_default_response_action);
    let effective_stop = profile
        .also_stop_process
        .unwrap_or(settings.watch_default_also_stop_process);

    let mut response_taken = "Alert only".to_string();
    let mut quarantine_id: Option<String> = None;
    let mut quarantined = false;
    let mut process_stopped = false;

    let summary_desc = if !cats_vec.is_empty() {
        let labels: Vec<&str> = cats_vec.iter().map(|c| c.label()).collect();
        format!(
            "Watched safe file {} (PID {}) accessed private data: {}.",
            entry.file_name,
            first.pid,
            labels.join(", ")
        )
    } else {
        format!(
            "Watched safe file {} (PID {}) accessed {} path(s) outside its allowed scope (threshold {}).",
            entry.file_name, first.pid, outside_scope_count, threshold
        )
    };

    if effective_action == BehaviorResponseAction::AutoQuarantineOnViolation {
        if effective_stop
            && terminate_offending_process(
                effective_action,
                effective_stop,
                &first.process_name,
                first.pid,
                loaded_modules,
            )
            .is_ok()
        {
            process_stopped = true;
        }

        let img_p = Path::new(&image_path);
        if img_p.exists() {
            if let Ok(vault) = QuarantineVault::new(vault_dir) {
                if let Ok(q_entry) = vault.quarantine_file_with_evidence(
                    img_p,
                    "Sentry Behavior Violation".to_string(),
                    severity,
                    summary_desc.clone(),
                    classified_events.clone(),
                ) {
                    quarantine_id = Some(q_entry.id);
                    quarantined = true;
                    response_taken = if process_stopped {
                        "Auto-quarantined + stopped process".to_string()
                    } else {
                        "Auto-quarantined".to_string()
                    };
                }
            }
        }
    }

    let sha256 = fs::read(&image_path)
        .map(|b| {
            let mut h = Sha256::new();
            h.update(&b);
            hex::encode(h.finalize())
        })
        .unwrap_or_else(|_| entry.sha256.clone());

    let mut evidence: Vec<String> = Vec::new();
    for c in &cats_vec {
        evidence.push(format!("Private data access: {}", c.label()));
    }
    evidence.push(format!(
        "Out-of-scope accesses: {} (grace threshold: {})",
        outside_scope_count, threshold
    ));
    evidence.push(format!("Response taken: {}", response_taken));

    let summary_desc = if spawn_drop_violations > 0 && cats_vec.is_empty() {
        if outside_scope_count < threshold {
            format!(
                "Watched safe file {} (PID {}) started an unexpected child process or dropped an executable ({} spawn/drop event(s)).",
                entry.file_name, first.pid, spawn_drop_violations
            )
        } else {
            format!(
                "{} It also started an unexpected child process or dropped an executable ({} spawn/drop event(s)).",
                summary_desc, spawn_drop_violations
            )
        }
    } else {
        summary_desc
    };

    // Opt-in: quarantine dropped executables together with the parent — only when the parent was
    // actually auto-quarantined (auto-quarantine is itself opt-in and OFF by default).
    let mut dropped_quarantined = 0usize;
    if quarantined
        && settings.watch_quarantine_dropped_with_parent
        && effective_action == BehaviorResponseAction::AutoQuarantineOnViolation
    {
        if let Ok(vault) = QuarantineVault::new(vault_dir) {
            let group = Uuid::new_v4().to_string();
            let mut ids: Vec<String> = quarantine_id.clone().into_iter().collect();
            for dp in &lineage_rt.dropped_paths {
                let p = Path::new(dp);
                if p.is_file() {
                    if let Ok(qe) = vault.quarantine_file(
                        p,
                        "Sentry Dropped File".to_string(),
                        severity,
                        format!("Dropped by {} (quarantined together with parent, opt-in)", entry.file_name),
                    ) {
                        ids.push(qe.id);
                        dropped_quarantined += 1;
                    }
                }
            }
            if dropped_quarantined > 0 {
                let _ = vault.set_family_group(&ids, &group);
                response_taken = format!("{} + {} dropped file(s)", response_taken, dropped_quarantined);
            }
        }
    }

    let violation_label = if spawn_drop_violations > 0 && cats_vec.is_empty() {
        "Spawn / Drop Violation".to_string()
    } else if !cats_vec.is_empty() {
        "Private Data Access Violation".to_string()
    } else {
        "Behavior Scope Violation".to_string()
    };
    let auth = AuthenticodeInfo {
        status: SignatureStatus::Unsigned,
        signer: None,
        detail: "Runtime behavior evaluation".to_string(),
        severity_modifier: 0,
    };
    let btags = vec![BehaviorTag {
        tag: "Sentry Behavior",
        risk_points: if !cats_vec.is_empty() { 95 } else { 80 },
        detail: summary_desc.clone(),
    }];
    let (_, severity_reasoning) = compute_severity_with_signature(
        ClassificationKind::Malicious,
        if !cats_vec.is_empty() { 96 } else { 88 },
        &btags,
        Path::new(&image_path),
        &auth,
    );
    let det_id = Uuid::new_v4().to_string();
    let mut detection = Detection {
        id: det_id.clone(),
        file_path: image_path.clone(),
        file_name: entry.file_name.clone(),
        file_size: fs::metadata(&image_path).map(|m| m.len()).unwrap_or(0),
        sha256,
        description: summary_desc.clone(),
        classification: ClassificationDetail {
            kind: ClassificationKind::Malicious,
            family: Some(violation_label.clone()),
            confidence: if !cats_vec.is_empty() { 96 } else { 88 },
            confidence_band: "Very High".to_string(),
            matched_indicators: evidence,
            yara_rules: vec![],
        },
        severity,
        severity_reasoning,
        resource_access: ResourceAccessReport {
            file_path: image_path.clone(),
            is_currently_running: !process_stopped,
            can_access: cats_vec
                .iter()
                .map(|c| ResourceCapability {
                    category: "Private Data".to_string(),
                    resource: c.label().to_string(),
                    access_level: "Observed (ETW)".to_string(),
                    evidence: "Observed during Sentry behavior monitoring".to_string(),
                })
                .collect(),
            has_accessed: classified_events
                .iter()
                .filter(|e| e.outside_scope)
                .map(|e| ObservedResourceAccess {
                    category: e
                        .private_data_category
                        .map(|c| c.label().to_string())
                        .unwrap_or_else(|| "Out-of-Scope File Access".to_string()),
                    resource: e.target_path.clone(),
                    source: "User-Mode ETW".to_string(),
                    detail: format!("{} (PID {}): {}", e.operation, e.pid, e.detail),
                    observed_at: Some(e.timestamp.clone()),
                })
                .collect(),
            observation_note: summary_desc.clone(),
        },
        quarantined,
        quarantine_id: quarantine_id.clone(),
        signature: auth,
        archive_path: None,
        allowlisted: false,
        memory_info: None,
        driver_info: None,
        previously_marked_safe: true,
        allowlist_entry_id: Some(entry.id.clone()),
        safe_file_diffs: vec![],
        behavior_info: Some(BehaviorViolationInfo {
            pid: first.pid,
            process_name: first.process_name.clone(),
            image_path,
            allowlist_entry_id: Some(entry.id.clone()),
            events: classified_events,
            outside_scope_count,
            private_data_categories: cats_vec,
            response_taken: response_taken.clone(),
            quarantine_id: quarantine_id.clone(),
        }),
        lineage: None,
            verdict: ThreatVerdict::Harmful,
            verdict_label: "Harmful (runtime behavior violation)".to_string(),
            harm_reasons: vec![],
            deletion: None,
    };

    // Attach a Family Tree built from the recorded runtime edges (+ dropped-file scan results)
    {
        let mut group: Vec<Detection> = vec![detection.clone()];
        for h in dropped_scan_hits {
            if !group.iter().any(|g| crate::lineage::norm(&g.file_path) == crate::lineage::norm(&h.file_path)) {
                group.push(h);
            }
        }
        crate::lineage::attach_lineage(&mut group, &[], &[], None, Some(data_dir));
        detection = group.remove(0);
    }

    if let Ok(act_store) = WatchActivityStore::new(data_dir) {
        let _ = act_store.append(WatchActivityEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now().to_rfc3339(),
            kind: "behavior_violation".to_string(),
            file_path: detection.file_path.clone(),
            summary: format!("{} ({})", summary_desc, response_taken),
            detection_id: Some(det_id.clone()),
        });
    }

    let toast = if should_emit_toast(severity, settings.watch_toast_min_severity) {
        let mut actions = vec!["Open".to_string()];
        if quarantine_id.is_some() {
            actions.push("Restore".to_string());
        }
        let t = ToastRecord {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now().to_rfc3339(),
            severity,
            title: format!(
                "Vigil: {} - {}",
                violation_label, entry.file_name
            ),
            body: format!("{} Action: {}.", summary_desc, response_taken),
            threat_id: Some(det_id),
            quarantine_id,
            actions,
        };
        if let Ok(ts) = ToastHistoryStore::new(data_dir) {
            let _ = ts.record(t.clone());
        }
        Some(t)
    } else {
        None
    };

    BehaviorEvalOutcome {
        learned_new_paths,
        detection: Some(detection),
        toast,
        process_stopped,
    }
}

/// Starts "Learn for N minutes" mode on a behavior profile.
pub fn enable_learning_window(profile: &mut BehaviorProfile, minutes: u32) -> String {
    let clamped = minutes.clamp(1, 120) as i64;
    let until = (Utc::now() + ChronoDuration::minutes(clamped)).to_rfc3339();
    profile.learning_until = Some(until.clone());
    until
}

/// Windows 11 user-mode ETW real-time consumer session configuration.
/// Uses Microsoft-Windows-Kernel-File, Microsoft-Windows-Kernel-Process, and
/// Microsoft-Windows-Kernel-Registry with kernel-side keyword filters and PID filtering
/// so idle CPU stays near 0%.
#[cfg(windows)]
pub mod etw_windows {
    use windows_sys::core::GUID;

    pub const KERNEL_FILE_PROVIDER: GUID = GUID {
        data1: 0xEDD08927,
        data2: 0x9CC4,
        data3: 0x4E65,
        data4: [0xB9, 0x70, 0xC2, 0x56, 0x0F, 0xB5, 0xC2, 0x89],
    };
    pub const KERNEL_PROCESS_PROVIDER: GUID = GUID {
        data1: 0x22FB2CD6,
        data2: 0x0E7B,
        data3: 0x422B,
        data4: [0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16],
    };
    pub const KERNEL_REGISTRY_PROVIDER: GUID = GUID {
        data1: 0x70EB4F03,
        data2: 0xC1DE,
        data3: 0x4F73,
        data4: [0xA0, 0x51, 0x33, 0xD1, 0x3D, 0x54, 0x13, 0xBD],
    };
    pub const KERNEL_FILE_KEYWORDS: u64 = 0x10 | 0x20 | 0x80 | 0x100 | 0x200;
    pub const KERNEL_PROCESS_KEYWORDS: u64 = 0x10;
}
