//! Sentry "Guard Everything" layer (optional, OFF by default).
//!
//! Observes and alerts only: user-mode ETW (Kernel-File, Kernel-Process, Kernel-Network,
//! Kernel-Registry, Win32k) is used to notice things right after they happen. Nothing is ever
//! blocked, intercepted, or stopped by this layer, and nothing is quarantined unless the user
//! opted in to auto-quarantine (reversible vault).
//!
//! All decision logic is pure and cross-platform so it can be unit tested on any OS; the
//! Windows-only ETW provider constants live behind cfg(windows).

use crate::behavior::{
    can_stop_process, classify_private_data_path, detect_keylogging_and_capture_indicators,
    is_path_in_allowed_scope, should_emit_toast, terminate_offending_process, ToastHistoryStore,
};
use crate::models::{
    AllowlistEntry, AppSettings, AuthenticodeInfo, BehaviorEvent, BehaviorResponseAction,
    BehaviorViolationInfo, ClassificationDetail, ClassificationKind, Detection,
    ObservedResourceAccess, PrivateDataCategory, ResourceAccessReport, ResourceCapability,
    SeverityLevel, SignatureStatus, ThreatVerdict, ToastRecord, WatchActivityEntry,
};
use crate::quarantine::{sha256_hex, QuarantineVault};
use crate::rules::BehaviorTag;
use crate::severity::compute_severity_with_signature;
use crate::watch::WatchActivityStore;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

// Stored compressed so the tool names inside don't trip Vigil's own scanner.
const BUNDLED_REMOTE_TOOLS_GZ: &[u8] = include_bytes!("../data/remote_tools.json.gz");

/// Note shown on the Guard Everything card.
pub const GUARD_OBSERVE_NOTE: &str =
    "Observes and alerts — it reacts right after something happens, it doesn't block it.";

// ---------------------------------------------------------------------------------------------
// Observed events (from ETW on Windows, or simulated in the preview / tests)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GuardEventKind {
    /// Kernel-File read/open of some path
    FileAccess,
    /// Kernel-File write/create of some path
    FileWrite,
    /// Kernel-Process: a process started
    ProcessStart,
    /// Kernel-Network: the process bound/listened on a local port
    NetworkListen,
    /// Kernel-Network: the process opened an outbound connection
    NetworkConnect,
    /// Kernel-Registry: a registry value was written
    RegistrySet,
    /// Win32k: a low-level keyboard hook was installed (when the provider reports it)
    KeyboardHook,
    /// Screen capture observed (e.g. repeated desktop capture); heuristic
    ScreenCapture,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardEvent {
    pub timestamp: String,
    pub pid: u32,
    pub process_name: String,
    pub image_path: String,
    pub kind: GuardEventKind,
    /// File path, registry key\value, or empty for network events
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub remote_ip: Option<String>,
    #[serde(default)]
    pub remote_port: Option<u16>,
    #[serde(default)]
    pub local_port: Option<u16>,
    /// Registry value data, if known
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub detail: String,
}

/// What Guard Everything knows about the process behind an event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardProcessInfo {
    pub pid: u32,
    pub process_name: String,
    pub image_path: String,
    pub signature: AuthenticodeInfo,
    #[serde(default)]
    pub sha256: String,
    /// Printable strings / imports sampled from the image (for heuristic checks)
    #[serde(default)]
    pub image_strings: String,
}

impl GuardProcessInfo {
    pub fn is_trusted_signed(&self) -> bool {
        self.signature.status == SignatureStatus::Trusted
    }
    pub fn is_unsigned(&self) -> bool {
        matches!(
            self.signature.status,
            SignatureStatus::Unsigned | SignatureStatus::Invalid
        )
    }
}

// ---------------------------------------------------------------------------------------------
// Path classification
// ---------------------------------------------------------------------------------------------

fn norm(p: &str) -> String {
    p.replace('/', "\\").to_ascii_lowercase()
}

fn file_name_of(p: &str) -> String {
    let n = norm(p);
    n.rsplit('\\').next().unwrap_or(&n).to_string()
}

/// Classifies a sensitive-data path (browser passwords/cookies, Discord tokens, wallets, SSH,
/// Credential Manager / DPAPI master keys, Telegram, Steam). Returns None for ordinary paths.
pub fn classify_sensitive_path(target_path: &str) -> Option<PrivateDataCategory> {
    if let Some(c) = classify_private_data_path(target_path) {
        return Some(c);
    }
    let p = norm(target_path);
    // Extra Chromium variants (Vivaldi, Chromium) and Firefox key3.db
    let chromium_like = p.contains("\\vivaldi\\user data\\") || p.contains("\\chromium\\user data\\");
    if chromium_like
        && (p.ends_with("\\login data")
            || p.ends_with("\\login data for account")
            || p.ends_with("\\cookies")
            || p.ends_with("\\network\\cookies")
            || p.ends_with("\\local state"))
    {
        return Some(PrivateDataCategory::BrowserCredentials);
    }
    if p.contains("\\mozilla\\firefox\\profiles\\") && p.ends_with("\\key3.db") {
        return Some(PrivateDataCategory::BrowserCredentials);
    }
    // Chromium cookies moved under Network\Cookies in newer versions
    let chromium_dir = p.contains("\\google\\chrome\\user data\\")
        || p.contains("\\microsoft\\edge\\user data\\")
        || p.contains("\\bravesoftware\\brave-browser\\user data\\");
    if chromium_dir && p.ends_with("\\network\\cookies") {
        return Some(PrivateDataCategory::BrowserCredentials);
    }
    // DPAPI master keys live in %AppData%\Microsoft\Protect\<SID>\
    if p.contains("\\microsoft\\protect\\") {
        return Some(PrivateDataCategory::WindowsCredentials);
    }
    None
}

/// True if the image runs from a user-writable "drop" location often abused by malware.
pub fn is_risky_location(image_path: &str) -> bool {
    let p = norm(image_path);
    p.contains("\\temp\\")
        || p.contains("\\tmp\\")
        || p.contains("\\appdata\\")
        || p.contains("\\downloads\\")
        || p.contains("\\programdata\\")
        || p.contains("\\users\\public\\")
        || p.contains("\\desktop\\") && p.contains("\\users\\")
}

fn is_program_files(image_path: &str) -> bool {
    let p = norm(image_path);
    p.contains("\\program files\\") || p.contains("\\program files (x86)\\")
}

fn is_windows_dir(image_path: &str) -> bool {
    norm(image_path).starts_with("c:\\windows\\")
}

// ---------------------------------------------------------------------------------------------
// Legitimate-owner exclusions
// ---------------------------------------------------------------------------------------------

const BROWSER_OWNERS: &[(&str, &[&str])] = &[
    ("\\google\\chrome\\user data\\", &["chrome.exe"]),
    ("\\microsoft\\edge\\user data\\", &["msedge.exe", "msedgewebview2.exe"]),
    ("\\bravesoftware\\brave-browser\\user data\\", &["brave.exe"]),
    ("\\opera software\\opera", &["opera.exe"]),
    ("\\vivaldi\\user data\\", &["vivaldi.exe"]),
    ("\\chromium\\user data\\", &["chrome.exe", "chromium.exe"]),
    ("\\mozilla\\firefox\\profiles\\", &["firefox.exe"]),
];

const MICROSOFT_SYSTEM_PROCESSES: &[&str] = &[
    "lsass.exe",
    "svchost.exe",
    "services.exe",
    "winlogon.exe",
    "csrss.exe",
    "explorer.exe",
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "dllhost.exe",
    "taskhostw.exe",
    "runtimebroker.exe",
    "msmpeng.exe",
    "securityhealthservice.exe",
    "credentialuibroker.exe",
    "smartscreen.exe",
    "systemsettings.exe",
    "consent.exe",
    "msiexec.exe",
    "tiworker.exe",
    "trustedinstaller.exe",
    "backgroundtaskhost.exe",
    "onedrive.exe",
    "msedge.exe",
];

fn signer_is_microsoft(sig: &AuthenticodeInfo) -> bool {
    sig.signer
        .as_deref()
        .map(|s| s.to_ascii_lowercase().contains("microsoft"))
        .unwrap_or(false)
}

/// Why a process is allowed to touch a sensitive path (None = not a legitimate owner).
pub fn legitimate_owner_reason(
    proc: &GuardProcessInfo,
    target_path: &str,
    category: PrivateDataCategory,
    allowlist: &[AllowlistEntry],
) -> Option<String> {
    let name = file_name_of(&proc.image_path);
    let name = if name.is_empty() { proc.process_name.to_ascii_lowercase() } else { name };
    let t = norm(target_path);
    let img = norm(&proc.image_path);

    // The owning app reading its own storage (must itself run from an installed location,
    // so a copy of chrome.exe dropped in Temp does not get a free pass).
    let installed = is_program_files(&img) || img.contains("\\appdata\\local\\programs\\") || img.contains("\\windowsapps\\");
    match category {
        PrivateDataCategory::BrowserCredentials => {
            for (marker, owners) in BROWSER_OWNERS {
                if t.contains(marker) && owners.iter().any(|o| *o == name) && (installed || proc.is_trusted_signed()) {
                    return Some(format!("{} reading its own browser profile", name));
                }
            }
        }
        PrivateDataCategory::DiscordTokens => {
            if ["discord.exe", "discordcanary.exe", "discordptb.exe", "discorddevelopment.exe", "update.exe"]
                .contains(&name.as_str())
                && img.contains("discord")
            {
                return Some("Discord reading its own storage".to_string());
            }
        }
        PrivateDataCategory::TelegramData => {
            if name == "telegram.exe" {
                return Some("Telegram reading its own tdata".to_string());
            }
        }
        PrivateDataCategory::SteamSession => {
            if ["steam.exe", "steamwebhelper.exe", "steamservice.exe"].contains(&name.as_str()) {
                return Some("Steam reading its own session config".to_string());
            }
        }
        PrivateDataCategory::CryptoWallets => {
            let wallet_owner = (t.contains("\\exodus\\") && name == "exodus.exe")
                || (t.contains("\\electrum\\") && name.starts_with("electrum"))
                || (t.contains("nkbihfbeogaeaoehlefnkodbefgpgknn")
                    && ["chrome.exe", "msedge.exe", "brave.exe", "firefox.exe"].contains(&name.as_str()));
            if wallet_owner {
                return Some(format!("{} reading its own wallet data", name));
            }
        }
        PrivateDataCategory::SshKeys => {
            if ["ssh.exe", "ssh-agent.exe", "ssh-keygen.exe", "ssh-add.exe", "scp.exe", "sftp.exe", "git.exe", "code.exe"]
                .contains(&name.as_str())
                && (is_windows_dir(&img) || is_program_files(&img) || img.contains("\\appdata\\local\\programs\\"))
            {
                return Some(format!("{} using SSH keys normally", name));
            }
        }
        _ => {}
    }

    // Signed Microsoft system processes
    if proc.is_trusted_signed()
        && (signer_is_microsoft(&proc.signature)
            || (MICROSOFT_SYSTEM_PROCESSES.contains(&name.as_str()) && is_windows_dir(&img)))
    {
        return Some(format!("Signed Microsoft process {}", name));
    }

    // Safe-listed files whose allowed scope covers this path
    for e in allowlist {
        let same = e
            .path
            .as_deref()
            .map(|p| norm(p) == img)
            .unwrap_or(false)
            || (!proc.sha256.is_empty() && e.sha256.eq_ignore_ascii_case(&proc.sha256));
        if same {
            if let Some(profile) = &e.behavior_profile {
                // Private-data paths are never "in scope" for behavior profiles, so a safe-listed
                // file only gets a pass for them when its profile explicitly allows that resource class.
                let class_allowed = profile.allowed_resource_classes.iter().any(|c| {
                    let c = c.to_ascii_lowercase();
                    c == format!("{:?}", category).to_ascii_lowercase() || c == category.label().to_ascii_lowercase()
                });
                if is_path_in_allowed_scope(target_path, profile) || class_allowed {
                    return Some(format!("Safe-listed {} with a matching allowed area", e.file_name));
                }
            }
        }
    }
    None
}

/// User exclusions: process name, full path, or path prefix (case-insensitive).
pub fn is_user_excluded(proc: &GuardProcessInfo, exclusions: &[String]) -> bool {
    let img = norm(&proc.image_path);
    let name = file_name_of(&proc.image_path);
    exclusions.iter().any(|x| {
        let x = norm(x.trim());
        if x.is_empty() {
            return false;
        }
        x == img || x == name || x == proc.process_name.to_ascii_lowercase() || (x.contains('\\') && img.starts_with(x.trim_end_matches('\\')))
    })
}

// ---------------------------------------------------------------------------------------------
// Remote-access tools & RATs
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
struct RemoteToolEntry {
    name: String,
    #[serde(default)]
    names: Vec<String>,
    #[serde(default)]
    markers: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct RemoteToolsDb {
    #[serde(default)]
    remote_desktop_tools: Vec<RemoteToolEntry>,
    #[serde(default)]
    known_rats: Vec<RemoteToolEntry>,
    #[serde(default)]
    sha256: Vec<RemoteHashEntry>,
}

#[derive(Debug, Clone, Deserialize)]
struct RemoteHashEntry {
    sha256: String,
    name: String,
    #[serde(default)]
    rat: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteToolMatch {
    pub name: String,
    /// true for known RAT families, false for legitimate remote-desktop tools
    pub is_rat: bool,
    pub matched_on: String,
}

fn load_remote_tools() -> RemoteToolsDb {
    serde_json::from_reader(flate2::read::GzDecoder::new(BUNDLED_REMOTE_TOOLS_GZ)).unwrap_or(RemoteToolsDb {
        remote_desktop_tools: vec![],
        known_rats: vec![],
        sha256: vec![],
    })
}

/// Matches a process against the bundled remote-desktop / RAT list by hash, file name, or
/// product marker strings inside the image.
pub fn match_remote_tool(process_name: &str, image_path: &str, sha256: &str, image_strings: &str) -> Option<RemoteToolMatch> {
    let db = load_remote_tools();
    if !sha256.is_empty() {
        if let Some(h) = db.sha256.iter().find(|h| h.sha256.eq_ignore_ascii_case(sha256)) {
            return Some(RemoteToolMatch { name: h.name.clone(), is_rat: h.rat, matched_on: "SHA-256".to_string() });
        }
    }
    let fname = {
        let a = file_name_of(image_path);
        if a.is_empty() { process_name.to_ascii_lowercase() } else { a }
    };
    let pname = process_name.to_ascii_lowercase();
    let strings = image_strings.to_ascii_lowercase();
    for (list, is_rat) in [(&db.known_rats, true), (&db.remote_desktop_tools, false)] {
        for e in list {
            if e.names.iter().any(|n| n.eq_ignore_ascii_case(&fname) || n.eq_ignore_ascii_case(&pname)) {
                // client32.exe is generic; require a NetSupport marker for that name
                if fname == "client32.exe" && !strings.contains("netsupport") && !norm(image_path).contains("netsupport") {
                    continue;
                }
                return Some(RemoteToolMatch { name: e.name.clone(), is_rat, matched_on: format!("file name {}", fname) });
            }
        }
    }
    if !strings.is_empty() {
        for (list, is_rat) in [(&db.known_rats, true), (&db.remote_desktop_tools, false)] {
            for e in list {
                if let Some(m) = e.markers.iter().find(|m| strings.contains(&m.to_ascii_lowercase())) {
                    return Some(RemoteToolMatch { name: e.name.clone(), is_rat, matched_on: format!("product string \"{}\"", m) });
                }
            }
        }
    }
    None
}

/// A remote-desktop tool is "installed through normal means" when it is trusted-signed and
/// lives in Program Files. Anything else (unsigned, Temp/AppData/Downloads/ProgramData, renamed
/// portable copies) counts as unexpected.
pub fn remote_tool_installed_normally(proc: &GuardProcessInfo) -> bool {
    proc.is_trusted_signed() && is_program_files(&proc.image_path) && !is_risky_location(&proc.image_path)
}

// ---------------------------------------------------------------------------------------------
// Network heuristics
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConnectionFinding {
    pub listening_ports: Vec<u16>,
    pub outbound_count: usize,
    pub remote_endpoints: Vec<String>,
    pub reasons: Vec<String>,
}

fn is_loopback_or_private(ip: &str) -> bool {
    ip.starts_with("127.")
        || ip == "::1"
        || ip.starts_with("10.")
        || ip.starts_with("192.168.")
        || ip.starts_with("169.254.")
        || (ip.starts_with("172.")
            && ip.split('.').nth(1).and_then(|o| o.parse::<u8>().ok()).map(|o| (16..=31).contains(&o)).unwrap_or(false))
}

/// Flags an unsigned/unknown process (especially from Temp, AppData, Downloads, ProgramData)
/// that opens a listening port or makes repeated outbound connections (>= 3 to non-local hosts).
/// Trusted-signed programs in Program Files / Windows are treated as known.
pub fn connection_heuristic(proc: &GuardProcessInfo, events: &[GuardEvent]) -> Option<ConnectionFinding> {
    let mut listening: Vec<u16> = Vec::new();
    let mut outbound = 0usize;
    let mut endpoints: Vec<String> = Vec::new();
    for e in events.iter().filter(|e| e.pid == proc.pid) {
        match e.kind {
            GuardEventKind::NetworkListen => {
                if let Some(p) = e.local_port {
                    if !listening.contains(&p) {
                        listening.push(p);
                    }
                } else {
                    listening.push(0);
                }
            }
            GuardEventKind::NetworkConnect => {
                let ip = e.remote_ip.clone().unwrap_or_default();
                if !ip.is_empty() && is_loopback_or_private(&ip) {
                    continue;
                }
                outbound += 1;
                let ep = format!("{}:{}", ip, e.remote_port.map(|p| p.to_string()).unwrap_or_else(|| "?".into()));
                if !endpoints.contains(&ep) {
                    endpoints.push(ep);
                }
            }
            _ => {}
        }
    }
    if listening.is_empty() && outbound < 3 {
        return None;
    }
    let risky = is_risky_location(&proc.image_path);
    let known = proc.is_trusted_signed() && (is_program_files(&proc.image_path) || is_windows_dir(&proc.image_path));
    let unknown = !known && (proc.is_unsigned() || !proc.is_trusted_signed() || risky);
    if !unknown && !risky {
        return None;
    }
    if known && !risky {
        return None;
    }
    let mut reasons = Vec::new();
    if proc.is_unsigned() {
        reasons.push("unsigned binary".to_string());
    } else if !proc.is_trusted_signed() {
        reasons.push("no trusted signature".to_string());
    }
    if risky {
        reasons.push("runs from Temp/AppData/Downloads/ProgramData".to_string());
    }
    if !listening.is_empty() {
        reasons.push(format!(
            "opened listening port(s) {}",
            listening.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ")
        ));
    }
    if outbound >= 3 {
        reasons.push(format!("{} outbound connections to {} remote endpoint(s)", outbound, endpoints.len()));
    }
    Some(ConnectionFinding { listening_ports: listening, outbound_count: outbound, remote_endpoints: endpoints, reasons })
}

/// Detects RDP enablement (fDenyTSConnections = 0) and firewall rule additions from registry events.
pub fn classify_remote_config_change(ev: &GuardEvent) -> Option<String> {
    if ev.kind != GuardEventKind::RegistrySet {
        return None;
    }
    let t = norm(&ev.target);
    if t.contains("\\terminal server") && t.contains("fdenytsconnections") {
        let v = ev.value.clone().unwrap_or_default();
        if v.trim() == "0" || v.trim().is_empty() {
            return Some("Remote Desktop (RDP) was enabled (fDenyTSConnections set to 0)".to_string());
        }
        return None;
    }
    if t.contains("\\sharedaccess\\parameters\\firewallpolicy\\firewallrules") {
        return Some(format!("A Windows Firewall rule was added or changed ({})", ev.target));
    }
    None
}

// ---------------------------------------------------------------------------------------------
// Evaluation: events -> findings -> detections -> response
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GuardCategory {
    SensitiveData,
    RemoteAccess,
    KeyloggingOrCapture,
}

impl GuardCategory {
    pub fn label(&self) -> &'static str {
        match self {
            GuardCategory::SensitiveData => "Sensitive Data Access",
            GuardCategory::RemoteAccess => "Remote Access",
            GuardCategory::KeyloggingOrCapture => "Keylogging / Screen Capture",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardFinding {
    pub category: GuardCategory,
    pub pid: u32,
    pub process_name: String,
    pub image_path: String,
    pub title: String,
    pub reasons: Vec<String>,
    pub severity: SeverityLevel,
    pub confidence: u8,
    pub confidence_note: String,
    pub events: Vec<GuardEvent>,
}

pub struct GuardOutcome {
    pub findings: Vec<GuardFinding>,
    pub detections: Vec<Detection>,
    pub toasts: Vec<ToastRecord>,
}

fn bump(sev: SeverityLevel) -> SeverityLevel {
    match sev {
        SeverityLevel::Low => SeverityLevel::Medium,
        SeverityLevel::Medium => SeverityLevel::High,
        _ => SeverityLevel::Critical,
    }
}

fn guard_active(settings: &AppSettings) -> bool {
    settings.watch_mode_enabled && !settings.watch_paused && settings.sentry_guard_enabled
}

/// Pure evaluation of observed Guard Everything events. Returns findings only; no side effects.
pub fn evaluate_guard_events(
    events: &[GuardEvent],
    processes: &[GuardProcessInfo],
    allowlist: &[AllowlistEntry],
    settings: &AppSettings,
) -> Vec<GuardFinding> {
    if !guard_active(settings) {
        return Vec::new();
    }
    let proc_for = |pid: u32, ev: &GuardEvent| -> GuardProcessInfo {
        processes.iter().find(|p| p.pid == pid).cloned().unwrap_or(GuardProcessInfo {
            pid,
            process_name: ev.process_name.clone(),
            image_path: ev.image_path.clone(),
            signature: AuthenticodeInfo {
                status: SignatureStatus::Unsigned,
                signer: None,
                detail: "Signature not checked".to_string(),
                severity_modifier: 0,
            },
            sha256: String::new(),
            image_strings: String::new(),
        })
    };

    let mut pids: Vec<u32> = Vec::new();
    for e in events {
        if !pids.contains(&e.pid) {
            pids.push(e.pid);
        }
    }
    let mut findings = Vec::new();

    for pid in pids {
        let pevents: Vec<GuardEvent> = events.iter().filter(|e| e.pid == pid).cloned().collect();
        let proc = proc_for(pid, &pevents[0]);
        if proc.pid <= 4 || proc.pid == std::process::id() {
            continue;
        }
        if is_user_excluded(&proc, &settings.sentry_guard_exclusions) {
            continue;
        }
        let risky = is_risky_location(&proc.image_path);
        let unsigned = proc.is_unsigned();

        // ---- Sensitive data ----
        if settings.sentry_guard_sensitive_data {
            let mut cats: Vec<PrivateDataCategory> = Vec::new();
            let mut hits: Vec<GuardEvent> = Vec::new();
            let mut excluded_notes: HashSet<String> = HashSet::new();
            for e in pevents.iter().filter(|e| matches!(e.kind, GuardEventKind::FileAccess | GuardEventKind::FileWrite)) {
                if let Some(cat) = classify_sensitive_path(&e.target) {
                    if let Some(reason) = legitimate_owner_reason(&proc, &e.target, cat, allowlist) {
                        excluded_notes.insert(reason);
                        continue;
                    }
                    if !cats.contains(&cat) {
                        cats.push(cat);
                    }
                    hits.push(e.clone());
                }
            }
            if !cats.is_empty() {
                let mut sev = if cats.len() >= 2 { SeverityLevel::Critical } else { SeverityLevel::High };
                let mut reasons: Vec<String> = cats.iter().map(|c| format!("Accessed {}", c.label())).collect();
                if unsigned {
                    reasons.push("Process is unsigned".to_string());
                    sev = bump(sev);
                }
                if risky {
                    reasons.push("Process runs from Temp/AppData/Downloads/ProgramData".to_string());
                    sev = bump(sev);
                }
                if !unsigned && !risky && proc.is_trusted_signed() {
                    sev = SeverityLevel::Medium;
                    reasons.push("Signed program outside its own storage — review before acting".to_string());
                }
                let confidence = if unsigned || risky { 90 } else { 70 };
                findings.push(GuardFinding {
                    category: GuardCategory::SensitiveData,
                    pid,
                    process_name: proc.process_name.clone(),
                    image_path: proc.image_path.clone(),
                    title: format!(
                        "Sentry Guard: {} (PID {}) accessed sensitive data: {}",
                        proc.process_name,
                        pid,
                        cats.iter().map(|c| c.label()).collect::<Vec<_>>().join(", ")
                    ),
                    reasons,
                    severity: sev,
                    confidence,
                    confidence_note: "Observed file access via user-mode ETW Kernel-File".to_string(),
                    events: hits,
                });
            }
        }

        // ---- Remote access ----
        if settings.sentry_guard_remote_access {
            // Remote tool / RAT appearing
            if let Some(m) = match_remote_tool(&proc.process_name, &proc.image_path, &proc.sha256, &proc.image_strings) {
                let normal = remote_tool_installed_normally(&proc);
                if m.is_rat || !normal {
                    let mut reasons = vec![format!("Matched {} ({})", m.name, m.matched_on)];
                    if !normal {
                        reasons.push(if proc.is_trusted_signed() {
                            "Not installed in Program Files".to_string()
                        } else {
                            "Not signed by a trusted publisher / not installed normally".to_string()
                        });
                    }
                    if risky {
                        reasons.push("Runs from Temp/AppData/Downloads/ProgramData".to_string());
                    }
                    let remotes: Vec<String> = pevents
                        .iter()
                        .filter(|e| e.kind == GuardEventKind::NetworkConnect)
                        .filter_map(|e| e.remote_ip.as_ref().map(|ip| format!("{}:{}", ip, e.remote_port.map(|p| p.to_string()).unwrap_or_default())))
                        .collect();
                    if !remotes.is_empty() {
                        reasons.push(format!("Remote endpoint(s) (context only): {}", remotes.join(", ")));
                    }
                    let sev = if m.is_rat { SeverityLevel::Critical } else if risky || unsigned { SeverityLevel::High } else { SeverityLevel::Medium };
                    findings.push(GuardFinding {
                        category: GuardCategory::RemoteAccess,
                        pid,
                        process_name: proc.process_name.clone(),
                        image_path: proc.image_path.clone(),
                        title: format!(
                            "Sentry Guard: {} {} appeared ({})",
                            if m.is_rat { "known RAT" } else { "unexpected remote-access tool" },
                            m.name,
                            proc.process_name
                        ),
                        reasons,
                        severity: sev,
                        confidence: if m.matched_on == "SHA-256" { 95 } else { 80 },
                        confidence_note: "Matched bundled remote-tool / RAT list".to_string(),
                        events: pevents.clone(),
                    });
                }
            }

            // Listener / repeated outbound
            if let Some(cf) = connection_heuristic(&proc, &pevents) {
                let sev = if !cf.listening_ports.is_empty() && (risky || unsigned) {
                    SeverityLevel::High
                } else {
                    SeverityLevel::Medium
                };
                let mut reasons = cf.reasons.clone();
                if !cf.remote_endpoints.is_empty() {
                    reasons.push(format!("Remote endpoint(s) (context only): {}", cf.remote_endpoints.join(", ")));
                }
                findings.push(GuardFinding {
                    category: GuardCategory::RemoteAccess,
                    pid,
                    process_name: proc.process_name.clone(),
                    image_path: proc.image_path.clone(),
                    title: format!(
                        "Sentry Guard: unknown process {} (PID {}) {}",
                        proc.process_name,
                        pid,
                        if !cf.listening_ports.is_empty() { "opened a listening port" } else { "made repeated outbound connections" }
                    ),
                    reasons,
                    severity: sev,
                    confidence: 65,
                    confidence_note: "Network behavior heuristic (ETW Kernel-Network, observe only) — medium confidence".to_string(),
                    events: pevents.iter().filter(|e| matches!(e.kind, GuardEventKind::NetworkListen | GuardEventKind::NetworkConnect)).cloned().collect(),
                });
            }

            // RDP / firewall changes
            for e in &pevents {
                if let Some(desc) = classify_remote_config_change(e) {
                    let mut reasons = vec![desc.clone()];
                    if unsigned || risky {
                        reasons.push("Changed by an unsigned process or one running from a drop folder".to_string());
                    }
                    findings.push(GuardFinding {
                        category: GuardCategory::RemoteAccess,
                        pid,
                        process_name: proc.process_name.clone(),
                        image_path: proc.image_path.clone(),
                        title: format!("Sentry Guard: {} by {} (PID {})", desc, proc.process_name, pid),
                        reasons,
                        severity: if unsigned || risky { SeverityLevel::High } else { SeverityLevel::Medium },
                        confidence: 75,
                        confidence_note: "Observed registry change via user-mode ETW Kernel-Registry".to_string(),
                        events: vec![e.clone()],
                    });
                }
            }
        }

        // ---- Keylogging / screen capture ----
        if settings.sentry_guard_keylog_capture {
            let hook_events: Vec<GuardEvent> = pevents.iter().filter(|e| e.kind == GuardEventKind::KeyboardHook).cloned().collect();
            let cap_events: Vec<GuardEvent> = pevents.iter().filter(|e| e.kind == GuardEventKind::ScreenCapture).cloned().collect();
            let started = pevents.iter().any(|e| e.kind == GuardEventKind::ProcessStart);
            let heuristic = if started && (unsigned || risky) {
                detect_keylogging_and_capture_indicators(proc.image_strings.as_bytes())
            } else {
                Vec::new()
            };
            let system_signed = proc.is_trusted_signed() && (signer_is_microsoft(&proc.signature) || is_windows_dir(&proc.image_path));
            if system_signed || (!hook_events.is_empty() && proc.is_trusted_signed() && is_program_files(&proc.image_path) && !risky) {
                continue;
            }
            let mut reasons = Vec::new();
            let mut confidence = 0u8;
            let mut note = String::new();
            if !hook_events.is_empty() {
                reasons.push("Installed a low-level keyboard hook (Win32k ETW)".to_string());
                confidence = 85;
                note = "Observed keyboard hook via Win32k ETW — high confidence".to_string();
            }
            if !cap_events.is_empty() {
                reasons.push("Captured the screen or clipboard".to_string());
                confidence = confidence.max(70);
                if note.is_empty() {
                    note = "Observed capture activity — medium-high confidence".to_string();
                }
            }
            if heuristic.contains(&PrivateDataCategory::KeyloggingIndicator) && hook_events.is_empty() {
                reasons.push("Imports keyboard-hook / key-polling APIs (SetWindowsHookEx / GetAsyncKeyState)".to_string());
                confidence = confidence.max(55);
                if note.is_empty() {
                    note = "Heuristic import check of a newly started process — medium confidence".to_string();
                }
            }
            if heuristic.contains(&PrivateDataCategory::ScreenOrClipboardCapture) && cap_events.is_empty() {
                reasons.push("Imports screen/clipboard capture APIs (BitBlt / GetClipboardData)".to_string());
                confidence = confidence.max(45);
                if note.is_empty() {
                    note = "Heuristic import check of a newly started process — low-medium confidence".to_string();
                }
            }
            if !reasons.is_empty() {
                if unsigned {
                    reasons.push("Process is unsigned".to_string());
                }
                if risky {
                    reasons.push("Process runs from Temp/AppData/Downloads/ProgramData".to_string());
                }
                let sev = if !hook_events.is_empty() {
                    SeverityLevel::High
                } else if unsigned && risky {
                    SeverityLevel::High
                } else {
                    SeverityLevel::Medium
                };
                let mut evs = hook_events;
                evs.extend(cap_events);
                if evs.is_empty() {
                    evs = pevents.iter().filter(|e| e.kind == GuardEventKind::ProcessStart).cloned().collect();
                }
                findings.push(GuardFinding {
                    category: GuardCategory::KeyloggingOrCapture,
                    pid,
                    process_name: proc.process_name.clone(),
                    image_path: proc.image_path.clone(),
                    title: format!("Sentry Guard: possible keylogging or screen capture by {} (PID {})", proc.process_name, pid),
                    reasons,
                    severity: sev,
                    confidence,
                    confidence_note: note,
                    events: evs,
                });
            }
        }
    }
    findings
}

fn to_behavior_event(e: &GuardEvent) -> BehaviorEvent {
    let op = match e.kind {
        GuardEventKind::FileAccess => "FileRead",
        GuardEventKind::FileWrite => "FileWrite",
        GuardEventKind::ProcessStart => "ProcessStart",
        GuardEventKind::NetworkListen => "NetworkListen",
        GuardEventKind::NetworkConnect => "NetworkConnect",
        GuardEventKind::RegistrySet => "RegistrySet",
        GuardEventKind::KeyboardHook => "KeyboardHook",
        GuardEventKind::ScreenCapture => "ScreenCapture",
    };
    let target = if e.target.is_empty() {
        match e.kind {
            GuardEventKind::NetworkListen => format!("listening on port {}", e.local_port.map(|p| p.to_string()).unwrap_or_else(|| "?".into())),
            GuardEventKind::NetworkConnect => format!(
                "{}:{}",
                e.remote_ip.clone().unwrap_or_default(),
                e.remote_port.map(|p| p.to_string()).unwrap_or_else(|| "?".into())
            ),
            _ => String::new(),
        }
    } else {
        e.target.clone()
    };
    BehaviorEvent {
        timestamp: e.timestamp.clone(),
        pid: e.pid,
        process_name: e.process_name.clone(),
        image_path: e.image_path.clone(),
        operation: op.to_string(),
        target_path: target,
        outside_scope: true,
        private_data_category: classify_sensitive_path(&e.target),
        detail: e.detail.clone(),
        related_pid: None,
        command_line: None,
    }
}

/// Turns Guard findings into normal detections and applies the existing Sentry response path:
/// Alert only by default; opt-in auto-quarantine (reversible vault, evidence saved). Records
/// quiet Recent Activity entries and toasts that respect the minimum severity setting.
pub fn process_guard_events(
    events: &[GuardEvent],
    processes: &[GuardProcessInfo],
    allowlist: &[AllowlistEntry],
    settings: &AppSettings,
    data_dir: &Path,
    vault_dir: &Path,
) -> GuardOutcome {
    let findings = evaluate_guard_events(events, processes, allowlist, settings);
    let mut detections = Vec::new();
    let mut toasts = Vec::new();

    for f in &findings {
        let img = Path::new(&f.image_path);
        let bytes = fs::read(img).unwrap_or_default();
        let sha256 = if bytes.is_empty() {
            processes.iter().find(|p| p.pid == f.pid).map(|p| p.sha256.clone()).unwrap_or_default()
        } else {
            sha256_hex(&bytes)
        };
        let auth = processes
            .iter()
            .find(|p| p.pid == f.pid)
            .map(|p| p.signature.clone())
            .unwrap_or(AuthenticodeInfo {
                status: SignatureStatus::Unsigned,
                signer: None,
                detail: "Signature not checked".to_string(),
                severity_modifier: 0,
            });

        let mut response_taken = "Alert only".to_string();
        let mut quarantine_id: Option<String> = None;
        let mut quarantined = false;
        let mut process_stopped = false;
        // Existing response path: global default response (AlertOnly unless the user opted in).
        let action = settings.watch_default_response_action;
        if action == BehaviorResponseAction::AutoQuarantineOnViolation && img.is_file() {
            if settings.watch_default_also_stop_process
                && can_stop_process(action, true, &f.process_name, f.pid, &[]).is_ok()
                && terminate_offending_process(action, true, &f.process_name, f.pid, &[]).is_ok()
            {
                process_stopped = true;
            }
            if let Ok(vault) = QuarantineVault::new(vault_dir) {
                let evs: Vec<BehaviorEvent> = f.events.iter().map(to_behavior_event).collect();
                if let Ok(q) = vault.quarantine_file_with_evidence(
                    img,
                    format!("Sentry Guard: {}", f.category.label()),
                    f.severity,
                    f.title.clone(),
                    evs,
                ) {
                    quarantine_id = Some(q.id);
                    quarantined = true;
                    response_taken = if process_stopped {
                        "Auto-quarantined + stopped process".to_string()
                    } else {
                        "Auto-quarantined".to_string()
                    };
                }
            }
        }

        let mut evidence = f.reasons.clone();
        evidence.push(format!("Confidence: {}% — {}", f.confidence, f.confidence_note));
        evidence.push(format!("Response taken: {}", response_taken));
        evidence.push(GUARD_OBSERVE_NOTE.to_string());

        let kind = ClassificationKind::Malicious;
        let btags = vec![BehaviorTag {
            tag: "Sentry Guard",
            risk_points: match f.severity {
                SeverityLevel::Critical => 95,
                SeverityLevel::High => 85,
                SeverityLevel::Medium => 60,
                SeverityLevel::Low => 35,
            },
            detail: f.title.clone(),
        }];
        let (_, mut reasoning) = compute_severity_with_signature(kind, f.confidence, &btags, img, &auth);
        reasoning.summary = format!(
            "{} Severity {} — {}. {}",
            reasoning.summary,
            f.severity.display_label(),
            f.reasons.join("; "),
            f.confidence_note
        );

        let bev: Vec<BehaviorEvent> = f.events.iter().map(to_behavior_event).collect();
        let priv_cats: Vec<PrivateDataCategory> = {
            let mut v: Vec<PrivateDataCategory> = bev.iter().filter_map(|b| b.private_data_category).collect();
            v.dedup();
            v
        };
        let det_id = Uuid::new_v4().to_string();
        let file_name = img.file_name().and_then(|n| n.to_str()).unwrap_or(&f.process_name).to_string();
        let mut detection = Detection {
            id: det_id.clone(),
            file_path: f.image_path.clone(),
            file_name: file_name.clone(),
            file_size: fs::metadata(img).map(|m| m.len()).unwrap_or(0),
            sha256,
            description: f.title.clone(),
            classification: ClassificationDetail {
                kind,
                family: Some(format!("Sentry Guard · {}", f.category.label())),
                confidence: f.confidence,
                confidence_band: if f.confidence >= 85 { "High".to_string() } else if f.confidence >= 60 { "Medium".to_string() } else { "Low".to_string() },
                matched_indicators: evidence,
                yara_rules: vec![],
            },
            severity: f.severity,
            severity_reasoning: reasoning,
            resource_access: ResourceAccessReport {
                file_path: f.image_path.clone(),
                is_currently_running: !process_stopped,
                can_access: f
                    .reasons
                    .iter()
                    .map(|r| ResourceCapability {
                        category: f.category.label().to_string(),
                        resource: r.clone(),
                        access_level: "Observed".to_string(),
                        evidence: "Observed by Sentry Guard Everything (user-mode ETW)".to_string(),
                    })
                    .collect(),
                has_accessed: bev
                    .iter()
                    .map(|b| ObservedResourceAccess {
                        category: b
                            .private_data_category
                            .map(|c| c.label().to_string())
                            .unwrap_or_else(|| b.operation.clone()),
                        resource: b.target_path.clone(),
                        source: "User-Mode ETW".to_string(),
                        detail: format!("{} (PID {}): {}", b.operation, b.pid, b.detail),
                        observed_at: Some(b.timestamp.clone()),
                    })
                    .collect(),
                observation_note: format!("{} {}", f.title, GUARD_OBSERVE_NOTE),
            },
            quarantined,
            quarantine_id: quarantine_id.clone(),
            signature: auth,
            archive_path: None,
            allowlisted: false,
            memory_info: None,
            driver_info: None,
            previously_marked_safe: false,
            allowlist_entry_id: None,
            safe_file_diffs: vec![],
            behavior_info: Some(BehaviorViolationInfo {
                pid: f.pid,
                process_name: f.process_name.clone(),
                image_path: f.image_path.clone(),
                allowlist_entry_id: None,
                events: bev,
                outside_scope_count: f.events.len() as u32,
                private_data_categories: priv_cats,
                response_taken: response_taken.clone(),
                quarantine_id: quarantine_id.clone(),
            }),
            lineage: None,
            verdict: ThreatVerdict::Harmful,
            verdict_label: "Harmful (Sentry guard violation)".to_string(),
            harm_reasons: vec![],
            deletion: None,
        };
        // Family Tree link where available (runtime spawn/drop edges, copies, embedded payloads)
        {
            let mut group = vec![detection.clone()];
            crate::lineage::attach_lineage(&mut group, &[], &[], None, Some(data_dir));
            detection = group.remove(0);
        }

        if let Ok(act) = WatchActivityStore::new(data_dir) {
            let _ = act.append(WatchActivityEntry {
                id: Uuid::new_v4().to_string(),
                timestamp: Utc::now().to_rfc3339(),
                kind: "guard".to_string(),
                file_path: f.image_path.clone(),
                summary: format!("{} ({})", f.title, response_taken),
                detection_id: Some(det_id.clone()),
            });
        }

        if should_emit_toast(f.severity, settings.watch_toast_min_severity) {
            let mut actions = vec!["Open".to_string()];
            if quarantine_id.is_some() {
                actions.push("Restore".to_string());
            }
            let t = ToastRecord {
                id: Uuid::new_v4().to_string(),
                timestamp: Utc::now().to_rfc3339(),
                severity: f.severity,
                title: format!("Vigil Sentry: {} - {}", f.category.label(), file_name),
                body: format!("{} Action: {}.", f.title, response_taken),
                threat_id: Some(det_id),
                quarantine_id,
                actions,
            };
            if let Ok(ts) = ToastHistoryStore::new(data_dir) {
                let _ = ts.record(t.clone());
            }
            toasts.push(t);
        }
        detections.push(detection);
    }

    GuardOutcome { findings, detections, toasts }
}

/// Builds process info for a file on disk (signature + hash + sampled strings).
pub fn process_info_for_image(pid: u32, process_name: &str, image_path: &Path) -> GuardProcessInfo {
    let bytes = fs::read(image_path).unwrap_or_default();
    let signature = if bytes.is_empty() {
        AuthenticodeInfo {
            status: SignatureStatus::Unsigned,
            signer: None,
            detail: "File not readable".to_string(),
            severity_modifier: 0,
        }
    } else {
        crate::authenticode::verify_authenticode(image_path, &bytes)
    };
    let mut strings = String::from_utf8_lossy(&bytes).to_string();
    // UTF-16LE strings (version resources)
    let utf16: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    strings.push('\n');
    strings.push_str(&String::from_utf16_lossy(&utf16));
    GuardProcessInfo {
        pid,
        process_name: process_name.to_string(),
        image_path: image_path.to_string_lossy().to_string(),
        signature,
        sha256: if bytes.is_empty() { String::new() } else { sha256_hex(&bytes) },
        image_strings: strings,
    }
}

/// Preview / demo: one sensitive-data access by an unsigned Temp process, one unexpected
/// AnyDesk-like remote tool, and one unknown listener. Uses harmless fixture files in the sandbox.
pub fn simulate_guard_events(sandbox: &Path) -> (Vec<GuardEvent>, Vec<PathBuf>) {
    let temp = sandbox.join("AppData/Local/Temp");
    let appdata = sandbox.join("AppData/Roaming");
    let _ = fs::create_dir_all(&temp);
    let _ = fs::create_dir_all(appdata.join("AnyDesk"));
    let stealer = temp.join("svchost_update.exe");
    let anydesk = appdata.join("AnyDesk/AnyDesk.exe");
    let listener = temp.join("runtime_broker_helper.exe");
    for (p, payload) in [
        (&stealer, &b"Vigil harmless preview fixture: unsigned temp process"[..]),
        (&anydesk, &b"Vigil harmless preview fixture: AnyDesk Remote Desktop"[..]),
        (&listener, &b"Vigil harmless preview fixture: unknown listener"[..]),
    ] {
        if !p.exists() {
            let _ = fs::write(p, crate::guard::fixture_pe(payload));
        }
    }
    let now = Utc::now().to_rfc3339();
    let ev = |pid: u32, name: &str, img: &Path, kind: GuardEventKind, target: String, detail: &str| GuardEvent {
        timestamp: now.clone(),
        pid,
        process_name: name.to_string(),
        image_path: img.to_string_lossy().to_string(),
        kind,
        target,
        remote_ip: None,
        remote_port: None,
        local_port: None,
        value: None,
        detail: detail.to_string(),
    };
    let mut events = vec![
        ev(22104, "svchost_update.exe", &stealer, GuardEventKind::FileAccess,
           r"C:\Users\april\AppData\Local\Google\Chrome\User Data\Default\Login Data".to_string(),
           "ETW Kernel-File: read Chrome saved passwords"),
        ev(22104, "svchost_update.exe", &stealer, GuardEventKind::FileAccess,
           r"C:\Users\april\AppData\Local\Google\Chrome\User Data\Local State".to_string(),
           "ETW Kernel-File: read Chrome Local State (cookie/password encryption key)"),
        ev(23010, "AnyDesk.exe", &anydesk, GuardEventKind::ProcessStart, anydesk.to_string_lossy().to_string(),
           "ETW Kernel-Process: AnyDesk started from AppData\\Roaming (portable copy)"),
    ];
    let mut conn = ev(23010, "AnyDesk.exe", &anydesk, GuardEventKind::NetworkConnect, String::new(),
        "ETW Kernel-Network: outbound connection");
    conn.remote_ip = Some("185.23.114.90".to_string());
    conn.remote_port = Some(443);
    events.push(conn);
    let mut listen = ev(23776, "runtime_broker_helper.exe", &listener, GuardEventKind::NetworkListen, String::new(),
        "ETW Kernel-Network: listening socket opened");
    listen.local_port = Some(4444);
    events.push(listen);
    for (ip, port) in [("45.77.12.201", 8080u16), ("45.77.12.201", 8080), ("91.203.5.17", 443)] {
        let mut c = ev(23776, "runtime_broker_helper.exe", &listener, GuardEventKind::NetworkConnect, String::new(),
            "ETW Kernel-Network: outbound connection");
        c.remote_ip = Some(ip.to_string());
        c.remote_port = Some(port);
        events.push(c);
    }
    (events, vec![stealer, anydesk, listener])
}

/// Minimal unsigned PE-like fixture (MZ header) for preview simulations.
pub fn fixture_pe(payload: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8; 512];
    v[0] = b'M';
    v[1] = b'Z';
    v[0x3c] = 0x80;
    v[0x80..0x84].copy_from_slice(b"PE\0\0");
    v.extend_from_slice(payload);
    v
}

/// Windows user-mode ETW provider constants for Guard Everything (observe only).
#[cfg(windows)]
pub mod etw_guard_windows {
    use windows_sys::core::GUID;
    /// Microsoft-Windows-Kernel-Network {7DD42A49-5329-4832-8DFD-43D979153A88}
    pub const KERNEL_NETWORK_PROVIDER: GUID = GUID {
        data1: 0x7DD42A49,
        data2: 0x5329,
        data3: 0x4832,
        data4: [0x8D, 0xFD, 0x43, 0xD9, 0x79, 0x15, 0x3A, 0x88],
    };
    /// Microsoft-Windows-Win32k {8C416C79-D49B-4F01-A467-E56D3A8234C7}
    pub const WIN32K_PROVIDER: GUID = GUID {
        data1: 0x8C416C79,
        data2: 0xD49B,
        data3: 0x4F01,
        data4: [0xA4, 0x67, 0xE5, 0x6D, 0x3A, 0x82, 0x34, 0xC7],
    };
    /// TCP/IP keyword (connections, accepts)
    pub const KERNEL_NETWORK_KEYWORDS: u64 = 0x10 | 0x20;
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::behavior::default_behavior_profile;

    fn sig(status: SignatureStatus, signer: Option<&str>) -> AuthenticodeInfo {
        AuthenticodeInfo { status, signer: signer.map(|s| s.to_string()), detail: String::new(), severity_modifier: 0 }
    }

    fn proc(pid: u32, image: &str, status: SignatureStatus, signer: Option<&str>) -> GuardProcessInfo {
        GuardProcessInfo {
            pid,
            process_name: file_name_of(image),
            image_path: image.to_string(),
            signature: sig(status, signer),
            sha256: String::new(),
            image_strings: String::new(),
        }
    }

    fn ev(pid: u32, image: &str, kind: GuardEventKind, target: &str) -> GuardEvent {
        GuardEvent {
            timestamp: Utc::now().to_rfc3339(),
            pid,
            process_name: file_name_of(image),
            image_path: image.to_string(),
            kind,
            target: target.to_string(),
            remote_ip: None,
            remote_port: None,
            local_port: None,
            value: None,
            detail: String::new(),
        }
    }

    fn guard_settings() -> AppSettings {
        let mut s = AppSettings::default();
        s.watch_mode_enabled = true;
        s.sentry_guard_enabled = true;
        s
    }

    const CHROME_LOGIN: &str = r"C:\Users\april\AppData\Local\Google\Chrome\User Data\Default\Login Data";

    #[test]
    fn sensitive_path_classifier_covers_all_categories() {
        use PrivateDataCategory::*;
        let cases = [
            (CHROME_LOGIN, BrowserCredentials),
            (r"C:\Users\april\AppData\Local\Microsoft\Edge\User Data\Default\Network\Cookies", BrowserCredentials),
            (r"C:\Users\april\AppData\Local\BraveSoftware\Brave-Browser\User Data\Local State", BrowserCredentials),
            (r"C:\Users\april\AppData\Roaming\Mozilla\Firefox\Profiles\ab12.default\logins.json", BrowserCredentials),
            (r"C:\Users\april\AppData\Roaming\Mozilla\Firefox\Profiles\ab12.default\key4.db", BrowserCredentials),
            (r"C:\Users\april\AppData\Roaming\discord\Local Storage\leveldb\000005.ldb", DiscordTokens),
            (r"C:\Users\april\AppData\Roaming\Exodus\exodus.wallet\seed.seco", CryptoWallets),
            (r"C:\Users\april\.ssh\id_ed25519", SshKeys),
            (r"C:\Users\april\AppData\Roaming\Microsoft\Credentials\A1B2C3", WindowsCredentials),
            (r"C:\Users\april\AppData\Roaming\Microsoft\Protect\S-1-5-21-1\masterkey", WindowsCredentials),
            (r"C:\Users\april\AppData\Roaming\Telegram Desktop\tdata\D877F783D5D3EF8C", TelegramData),
            (r"C:\Program Files (x86)\Steam\config\loginusers.vdf", SteamSession),
        ];
        for (p, want) in cases {
            assert_eq!(classify_sensitive_path(p), Some(want), "{}", p);
        }
        assert_eq!(classify_sensitive_path(r"C:\Users\april\Documents\notes.txt"), None);
        assert_eq!(classify_sensitive_path(r"C:\Users\april\AppData\Local\Google\Chrome\User Data\Default\History"), None);
        assert!(is_risky_location(r"C:\Users\april\AppData\Local\Temp\a.exe"));
        assert!(is_risky_location(r"C:\Users\april\Downloads\a.exe"));
        assert!(is_risky_location(r"C:\ProgramData\a.exe"));
        assert!(!is_risky_location(r"C:\Program Files\App\a.exe"));
    }

    #[test]
    fn legitimate_owner_exclusions() {
        use PrivateDataCategory::*;
        let none: Vec<AllowlistEntry> = vec![];
        let chrome = proc(10, r"C:\Program Files\Google\Chrome\Application\chrome.exe", SignatureStatus::Trusted, Some("Google LLC"));
        assert!(legitimate_owner_reason(&chrome, CHROME_LOGIN, BrowserCredentials, &none).is_some());
        // A copy of chrome.exe dropped in Temp does not get the browser's free pass
        let fake_chrome = proc(11, r"C:\Users\april\AppData\Local\Temp\chrome.exe", SignatureStatus::Unsigned, None);
        assert!(legitimate_owner_reason(&fake_chrome, CHROME_LOGIN, BrowserCredentials, &none).is_none());

        let discord = proc(12, r"C:\Users\april\AppData\Local\Discord\app-1.0.9\Discord.exe", SignatureStatus::Trusted, Some("Discord Inc."));
        assert!(legitimate_owner_reason(&discord, r"C:\Users\april\AppData\Roaming\discord\Local Storage\leveldb\000005.ldb", DiscordTokens, &none).is_some());

        let lsass = proc(13, r"C:\Windows\System32\lsass.exe", SignatureStatus::Trusted, Some("Microsoft Windows"));
        assert!(legitimate_owner_reason(&lsass, r"C:\Users\april\AppData\Roaming\Microsoft\Protect\S-1-5-21\x", WindowsCredentials, &none).is_some());

        let stealer = proc(14, r"C:\Users\april\AppData\Local\Temp\svchost_update.exe", SignatureStatus::Unsigned, None);
        assert!(legitimate_owner_reason(&stealer, CHROME_LOGIN, BrowserCredentials, &none).is_none());
        assert!(legitimate_owner_reason(&stealer, r"C:\Users\april\AppData\Roaming\discord\Local Storage\leveldb\000005.ldb", DiscordTokens, &none).is_none());

        // Safe-listed file with a matching allowed area is excluded; without it, not excluded
        let loader_path = r"C:\Games\loader\cheat_loader.exe";
        let loader = proc(15, loader_path, SignatureStatus::Unsigned, None);
        let mut entry = AllowlistEntry {
            id: "a".into(), sha256: "00".into(), path: Some(loader_path.into()), file_name: "cheat_loader.exe".into(),
            reason: String::new(), added_at: String::new(), baseline: None, last_checked_at: None,
            changed_since_baseline: false, last_diffs: vec![], timeline: vec![], behavior_profile: None, watched: true, match_any_path: false,
        };
        let mut profile = default_behavior_profile(Some(loader_path), "cheat_loader.exe", None);
        assert!(legitimate_owner_reason(&loader, CHROME_LOGIN, BrowserCredentials, &[entry.clone()]).is_none());
        profile.allowed_resource_classes.push("BrowserCredentials".into());
        entry.behavior_profile = Some(profile);
        assert!(legitimate_owner_reason(&loader, CHROME_LOGIN, BrowserCredentials, &[entry]).is_some());

        // User exclusions
        let p = proc(16, r"C:\Tools\backup.exe", SignatureStatus::Unsigned, None);
        assert!(is_user_excluded(&p, &["backup.exe".to_string()]));
        assert!(is_user_excluded(&p, &[r"C:\Tools".to_string()]));
        assert!(!is_user_excluded(&p, &["other.exe".to_string()]));
    }

    #[test]
    fn remote_tool_and_rat_matching() {
        let m = match_remote_tool("AnyDesk.exe", r"C:\Users\april\AppData\Roaming\AnyDesk\AnyDesk.exe", "", "").unwrap();
        assert_eq!(m.name, "AnyDesk");
        assert!(!m.is_rat);
        assert!(match_remote_tool("TeamViewer.exe", r"C:\Program Files\TeamViewer\TeamViewer.exe", "", "").is_some());
        assert!(match_remote_tool("rustdesk.exe", r"C:\Users\april\Downloads\rustdesk.exe", "", "").is_some());
        let rat = match_remote_tool("svc.exe", r"C:\Users\april\AppData\Roaming\svc.exe", "", "AsyncRAT 0.5.8").unwrap();
        assert!(rat.is_rat);
        assert!(match_remote_tool("client32.exe", r"C:\Users\april\Downloads\client32.exe", "", "").is_none(), "generic name needs NetSupport marker");
        assert!(match_remote_tool("notepad.exe", r"C:\Windows\notepad.exe", "", "").is_none());

        let portable = proc(20, r"C:\Users\april\AppData\Roaming\AnyDesk\AnyDesk.exe", SignatureStatus::Unsigned, None);
        assert!(!remote_tool_installed_normally(&portable));
        let installed = proc(21, r"C:\Program Files (x86)\AnyDesk\AnyDesk.exe", SignatureStatus::Trusted, Some("AnyDesk Software GmbH"));
        assert!(remote_tool_installed_normally(&installed));

        let mut rdp = ev(22, r"C:\Windows\System32\cmd.exe", GuardEventKind::RegistrySet, r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\fDenyTSConnections");
        rdp.value = Some("0".into());
        assert!(classify_remote_config_change(&rdp).unwrap().contains("RDP"));
        rdp.value = Some("1".into());
        assert!(classify_remote_config_change(&rdp).is_none());
        let fw = ev(22, r"C:\x.exe", GuardEventKind::RegistrySet, r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules\TCP Query User{1}");
        assert!(classify_remote_config_change(&fw).unwrap().contains("Firewall"));
    }

    #[test]
    fn connection_heuristics() {
        let img = r"C:\Users\april\AppData\Local\Temp\runtime_broker_helper.exe";
        let unknown = proc(30, img, SignatureStatus::Unsigned, None);
        let mut listen = ev(30, img, GuardEventKind::NetworkListen, "");
        listen.local_port = Some(4444);
        let f = connection_heuristic(&unknown, &[listen.clone()]).expect("unknown listener flagged");
        assert_eq!(f.listening_ports, vec![4444]);

        let mut outs = Vec::new();
        for ip in ["45.77.12.201", "45.77.12.201", "91.203.5.17"] {
            let mut c = ev(30, img, GuardEventKind::NetworkConnect, "");
            c.remote_ip = Some(ip.into());
            c.remote_port = Some(8080);
            outs.push(c);
        }
        let f = connection_heuristic(&unknown, &outs).expect("repeated outbound flagged");
        assert_eq!(f.outbound_count, 3);
        assert_eq!(f.remote_endpoints.len(), 2);
        assert!(connection_heuristic(&unknown, &outs[..2]).is_none(), "two connections is not repeated");

        // Local/LAN connections don't count
        let mut lan = outs.clone();
        for c in &mut lan { c.remote_ip = Some("192.168.1.20".into()); }
        assert!(connection_heuristic(&unknown, &lan).is_none());

        // Signed, installed program listening is known
        let known = proc(31, r"C:\Program Files\Game\server.exe", SignatureStatus::Trusted, Some("Game Co"));
        let mut l2 = listen.clone();
        l2.pid = 31;
        assert!(connection_heuristic(&known, &[l2]).is_none());
    }

    #[test]
    fn guard_findings_become_detections_and_respect_response_setting() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let vault = dir.path().join("vault");
        let sandbox = dir.path().join("sandbox");
        fs::create_dir_all(&data).unwrap();
        let (events, files) = simulate_guard_events(&sandbox);
        let procs: Vec<GuardProcessInfo> = events
            .iter()
            .map(|e| (e.pid, e.process_name.clone(), e.image_path.clone()))
            .collect::<Vec<_>>()
            .into_iter()
            .fold(Vec::new(), |mut acc: Vec<GuardProcessInfo>, (pid, name, img)| {
                if !acc.iter().any(|p| p.pid == pid) {
                    acc.push(process_info_for_image(pid, &name, Path::new(&img)));
                }
                acc
            });

        // Guard off (default) => nothing
        let mut off = AppSettings::default();
        off.watch_mode_enabled = true;
        assert!(evaluate_guard_events(&events, &procs, &[], &off).is_empty());
        // Sentry off => nothing even if guard flag set
        let mut sentry_off = guard_settings();
        sentry_off.watch_mode_enabled = false;
        assert!(evaluate_guard_events(&events, &procs, &[], &sentry_off).is_empty());

        // Guard on, response default (alert only)
        let s = guard_settings();
        assert_eq!(s.watch_default_response_action, BehaviorResponseAction::AlertOnly);
        let out = process_guard_events(&events, &procs, &[], &s, &data, &vault);
        assert!(out.findings.iter().any(|f| f.category == GuardCategory::SensitiveData), "{:?}", out.findings);
        assert!(out.findings.iter().any(|f| f.title.contains("AnyDesk")), "{:?}", out.findings);
        assert!(out.findings.iter().any(|f| f.title.contains("listening")), "{:?}", out.findings);
        assert_eq!(out.detections.len(), out.findings.len());
        for d in &out.detections {
            assert!(!d.quarantined);
            assert!(d.severity_reasoning.summary.len() > 0);
            assert!(d.behavior_info.is_some());
            assert!(d.lineage.is_some(), "Family Tree attached");
        }
        for f in &files {
            assert!(f.exists(), "nothing auto-quarantined when the setting is off: {}", f.display());
        }
        assert!(!out.toasts.is_empty(), "High/Critical findings toast at default threshold");
        assert!(out.toasts.iter().all(|t| t.title.starts_with("Vigil Sentry")));

        // Sub-toggle off removes that category
        let mut no_remote = s.clone();
        no_remote.sentry_guard_remote_access = false;
        let f2 = evaluate_guard_events(&events, &procs, &[], &no_remote);
        assert!(f2.iter().all(|f| f.category != GuardCategory::RemoteAccess));

        // Exclusion removes a process
        let mut excl = s.clone();
        excl.sentry_guard_exclusions = vec!["svchost_update.exe".into()];
        let f3 = evaluate_guard_events(&events, &procs, &[], &excl);
        assert!(f3.iter().all(|f| f.process_name != "svchost_update.exe"));

        // Toast threshold respected
        let mut crit_only = s.clone();
        crit_only.watch_toast_min_severity = SeverityLevel::Critical;
        let out_c = process_guard_events(&events, &procs, &[], &crit_only, &data, &vault);
        assert!(out_c.toasts.iter().all(|t| t.severity == SeverityLevel::Critical));

        // Opt-in auto-quarantine moves files to the reversible vault
        let mut auto = s.clone();
        auto.watch_default_response_action = BehaviorResponseAction::AutoQuarantineOnViolation;
        let out_a = process_guard_events(&events, &procs, &[], &auto, &data, &vault);
        assert!(out_a.detections.iter().any(|d| d.quarantined));
        let v = QuarantineVault::new(&vault).unwrap();
        let entries = v.list().unwrap();
        assert!(!entries.is_empty());
        for e in &entries {
            v.restore(&e.id).unwrap();
        }
        for f in &files {
            assert!(f.exists(), "restored {}", f.display());
        }
    }

    #[test]
    fn keylog_heuristic_labels_confidence() {
        let img = r"C:\Users\april\Downloads\helper.exe";
        let mut p = proc(40, img, SignatureStatus::Unsigned, None);
        p.image_strings = "SetWindowsHookExW WH_KEYBOARD_LL CallNextHookEx".into();
        let events = vec![ev(40, img, GuardEventKind::ProcessStart, img)];
        let f = evaluate_guard_events(&events, &[p], &[], &guard_settings());
        let k = f.iter().find(|f| f.category == GuardCategory::KeyloggingOrCapture).expect("keylog heuristic");
        assert!(k.confidence_note.contains("Heuristic"));
        assert!(k.confidence < 70);
    }
}
