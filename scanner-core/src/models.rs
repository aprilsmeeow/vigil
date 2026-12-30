use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassificationKind {
    Malicious,
    CheatLoader,
    ObfuscatedPacked,
}

impl ClassificationKind {
    pub fn display_label(&self) -> &'static str {
        match self {
            ClassificationKind::Malicious => "Malicious",
            ClassificationKind::CheatLoader => "Cheat Loader",
            ClassificationKind::ObfuscatedPacked => "Obfuscated / Packed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeverityLevel {
    Low,
    Medium,
    High,
    Critical,
}

impl SeverityLevel {
    pub fn display_label(&self) -> &'static str {
        match self {
            SeverityLevel::Low => "Low",
            SeverityLevel::Medium => "Medium",
            SeverityLevel::High => "High",
            SeverityLevel::Critical => "Critical",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatVerdict {
    /// Plain cheat/loader with no harmful traits detected ("Cheat, looks clean")
    CleanCheat,
    /// Informational / packer-only binary with no harmful traits
    Informational,
    /// Moderate risk or unusual persistence/traits worth reviewing
    Suspicious,
    /// Confirmed or strongly indicated harmful behavior (stealer, webhook exfil, RAT, miner, malware)
    Harmful,
}

impl Default for ThreatVerdict {
    fn default() -> Self {
        ThreatVerdict::Suspicious
    }
}

impl ThreatVerdict {
    pub fn display_label(&self) -> &'static str {
        match self {
            ThreatVerdict::CleanCheat => "Cheat, looks clean",
            ThreatVerdict::Informational => "Packed (no harmful traits)",
            ThreatVerdict::Suspicious => "Suspicious",
            ThreatVerdict::Harmful => "Harmful",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheatHarmReason {
    /// Machine category e.g. "discord_token_theft", "webhook_exfil", "browser_credential_theft",
    /// "crypto_miner", "crypto_clipper", "rat_remote_access", "ransomware_pattern", "unnecessary_persistence"
    pub category: String,
    /// Short human-readable label e.g. "steals Discord token"
    pub summary: String,
    /// Concrete static or behavioral evidence
    pub evidence: String,
    /// "harmful" | "suspicious"
    pub severity: String,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    Trusted,
    SignedUnverified,
    Unsigned,
    Invalid,
    NotApplicable,
}

impl Default for SignatureStatus {
    fn default() -> Self {
        SignatureStatus::NotApplicable
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthenticodeInfo {
    pub status: SignatureStatus,
    pub signer: Option<String>,
    pub detail: String,
    pub severity_modifier: i16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClassificationDetail {
    pub kind: ClassificationKind,
    pub family: Option<String>,
    pub confidence: u8,
    pub confidence_band: String,
    pub matched_indicators: Vec<String>,
    #[serde(default)]
    pub yara_rules: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeverityFactor {
    pub factor: String,
    pub score: u8,
    pub weight_pct: u8,
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeverityReasoning {
    pub composite_score: u8,
    pub signature_confidence: SeverityFactor,
    pub behavior_risk: SeverityFactor,
    pub file_location_risk: SeverityFactor,
    #[serde(default)]
    pub authenticode_modifier: i16,
    #[serde(default)]
    pub authenticode_note: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceCapability {
    pub category: String,
    pub resource: String,
    pub access_level: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObservedResourceAccess {
    pub category: String,
    pub resource: String,
    pub observed_at: Option<String>,
    pub source: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceAccessReport {
    pub file_path: String,
    pub is_currently_running: bool,
    pub can_access: Vec<ResourceCapability>,
    pub has_accessed: Vec<ObservedResourceAccess>,
    pub observation_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryDetectionInfo {
    pub pid: u32,
    pub process_name: String,
    pub base_address: String,
    pub region_size: u64,
    pub protection: String,
    pub backing_path: Option<String>,
    pub is_rwx: bool,
    pub is_unbacked: bool,
    pub is_hollowed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkippedProcess {
    pub pid: u32,
    pub process_name: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MemoryScanSummary {
    pub enabled: bool,
    pub is_elevated: bool,
    pub limited_coverage: bool,
    pub processes_scanned: u32,
    pub regions_inspected: u64,
    pub findings_count: u32,
    pub skipped_processes: Vec<SkippedProcess>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriverDetectionInfo {
    pub driver_name: String,
    pub service_name: Option<String>,
    pub is_loaded: bool,
    pub is_loldriver: bool,
    pub loldriver_family: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriverAuditItem {
    pub id: String,
    pub name: String,
    pub service_name: Option<String>,
    pub file_path: Option<String>,
    pub file_exists: bool,
    pub is_loaded: bool,
    pub sha256: Option<String>,
    pub signature: AuthenticodeInfo,
    pub is_loldriver: bool,
    pub loldriver_family: Option<String>,
    pub suspicious: bool,
    pub flags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeFileFieldDiff {
    pub field: String,
    pub baseline_value: String,
    pub current_value: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeFileBaseline {
    pub sha256: String,
    pub file_size: u64,
    pub mtime: Option<String>,
    pub last_accessed: Option<String>,
    pub zone_identifier: Option<String>,
    pub capabilities: Vec<String>,
    pub signature_status: SignatureStatus,
    pub signer: Option<String>,
    pub yara_rules: Vec<String>,
    pub in_startup: bool,
    pub startup_sources: Vec<String>,
    pub prefetch_run_count: Option<u32>,
    pub prefetch_last_run: Option<String>,
    pub captured_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeFileSnapshot {
    pub scanned_at: String,
    /// "unchanged" | "changed" | "missing"
    pub status: String,
    pub summary: String,
    pub diffs: Vec<SafeFileFieldDiff>,
}


// ---------------------------------------------------------------------------
// Lineage ("Family Tree")
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LineageNode {
    pub id: String,
    /// "file" | "process" | "persistence" | "embedded"
    pub kind: String,
    pub label: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub command_line: Option<String>,
    #[serde(default)]
    pub started_at: Option<String>,
    /// Set when this node is itself a detection in the same scan (UI jump target)
    #[serde(default)]
    pub detection_id: Option<String>,
    /// "self" | "parent" | "child" | "descendant" | "dropped" | "dropper" | "copy" | "embedded" | "persistence" | "running_instance"
    pub role: String,
    #[serde(default)]
    pub exists: bool,
    #[serde(default)]
    pub quarantined: bool,
    #[serde(default)]
    pub quarantine_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LineageEdge {
    pub from: String,
    pub to: String,
    /// "spawned" | "dropped" | "copied_self" | "persists_via" | "embedded"
    pub relation: String,
    /// "static" | "snapshot" | "etw"
    pub source: String,
    pub confidence: u8,
    #[serde(default)]
    pub timestamp: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LineageGraph {
    pub self_id: String,
    pub nodes: Vec<LineageNode>,
    pub edges: Vec<LineageEdge>,
    #[serde(default)]
    pub spawned_count: u32,
    #[serde(default)]
    pub dropped_count: u32,
    #[serde(default)]
    pub copies_count: u32,
    #[serde(default)]
    pub embedded_count: u32,
    #[serde(default)]
    pub persistence_count: u32,
    #[serde(default)]
    pub likely_dropped_by_count: u32,
    #[serde(default)]
    pub is_dropper: bool,
    #[serde(default)]
    pub is_self_replicating: bool,
    #[serde(default)]
    pub can_deploy: bool,
    #[serde(default)]
    pub dropper_indicators: Vec<String>,
    #[serde(default)]
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Detection {
    pub id: String,
    pub file_path: String,
    pub file_name: String,
    pub file_size: u64,
    pub sha256: String,
    pub description: String,
    pub classification: ClassificationDetail,
    pub severity: SeverityLevel,
    pub severity_reasoning: SeverityReasoning,
    pub resource_access: ResourceAccessReport,
    pub quarantined: bool,
    pub quarantine_id: Option<String>,
    #[serde(default)]
    pub signature: AuthenticodeInfo,
    #[serde(default)]
    pub archive_path: Option<String>,
    #[serde(default)]
    pub allowlisted: bool,
    #[serde(default)]
    pub memory_info: Option<MemoryDetectionInfo>,
    #[serde(default)]
    pub driver_info: Option<DriverDetectionInfo>,
    #[serde(default)]
    pub previously_marked_safe: bool,
    #[serde(default)]
    pub allowlist_entry_id: Option<String>,
    #[serde(default)]
    pub safe_file_diffs: Vec<SafeFileFieldDiff>,
    #[serde(default)]
    pub behavior_info: Option<BehaviorViolationInfo>,
    /// Family Tree: children, dropped files, copies, embedded payloads, persistence links
    #[serde(default)]
    pub lineage: Option<LineageGraph>,
    /// Cheat-aware verdict (CleanCheat / Informational / Suspicious / Harmful)
    #[serde(default)]
    pub verdict: ThreatVerdict,
    /// Specific human-readable verdict e.g. "Cheat, looks clean" or "Harmful (steals Discord token)"
    #[serde(default)]
    pub verdict_label: String,
    /// Specific cheat-harm / stealer / exfil reasons when present
    #[serde(default)]
    pub harm_reasons: Vec<CheatHarmReason>,
    /// Set when the user permanently deleted this file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deletion: Option<DeletionRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeletionRecord {
    /// "Deleted permanently" or "Scheduled for permanent deletion on reboot"
    pub status: String,
    pub at: String,
    #[serde(default)]
    pub on_reboot: bool,
    #[serde(default)]
    pub related: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgress {
    pub scan_id: String,
    pub target_path: String,
    pub files_scanned: u64,
    pub total_files: Option<u64>,
    pub threats_found: u64,
    pub current_file: String,
    pub elapsed_ms: u64,
    pub percent: f32,
    /// Human-readable stage, e.g. "Scanning files".
    #[serde(default)]
    pub phase: String,
    /// Files found so far while discovery is still running.
    #[serde(default)]
    pub files_discovered: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    Completed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupItem {
    pub id: String,
    pub name: String,
    pub source: String,
    pub command: String,
    pub target_path: Option<String>,
    pub target_exists: bool,
    pub signature: AuthenticodeInfo,
    pub suspicious: bool,
    pub flags: Vec<String>,
    pub detection_summary: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveNotice {
    pub archive_path: String,
    pub format: String,
    pub status: String,
    pub note: String,
    pub entries: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRecord {
    pub id: String,
    pub started_at: String,
    pub completed_at: String,
    pub target_path: String,
    #[serde(default = "default_scan_mode")]
    pub scan_mode: String,
    pub files_scanned: u64,
    pub threats_found: u64,
    #[serde(default)]
    pub suppressed_count: u64,
    pub duration_ms: u64,
    pub status: ScanStatus,
    pub detections: Vec<Detection>,
    #[serde(default)]
    pub startup_audit: Vec<StartupItem>,
    #[serde(default)]
    pub archive_notices: Vec<ArchiveNotice>,
    #[serde(default)]
    pub memory_summary: Option<MemoryScanSummary>,
    #[serde(default)]
    pub driver_audit: Vec<DriverAuditItem>,
    #[serde(default)]
    pub safe_files_changed: u32,
}

fn default_scan_mode() -> String {
    "custom".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: String,
    pub file_name: String,
    pub original_sha256: String,
    pub file_size: u64,
    pub quarantined_at: String,
    pub vault_file_name: String,
    pub classification_label: String,
    pub severity: SeverityLevel,
    pub description: String,
    #[serde(default)]
    pub triggering_events: Vec<BehaviorEvent>,
    /// Set when quarantined via "Quarantine family"; allows restoring the family together
    #[serde(default)]
    pub family_group_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreResult {
    pub id: String,
    pub restored_path: String,
    pub sha256_verified: bool,
    pub bytes_restored: u64,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    #[serde(default)]
    pub virustotal_api_key: String,
    #[serde(default)]
    pub malwarebazaar_auth_key: String,
    #[serde(default)]
    pub yara_rule_folders: Vec<String>,
    /// Skip anti-cheat protected processes and games (e.g. War Thunder) during memory scans by default
    #[serde(default = "default_true")]
    pub skip_anticheat_processes: bool,
    /// Opt-in passive Watch mode (OFF by default)
    #[serde(default)]
    pub watch_mode_enabled: bool,
    #[serde(default)]
    pub watch_paused: bool,
    #[serde(default)]
    pub watch_folders: Vec<String>,
    /// Optional 5-min low-frequency read-only process check for allowlisted files (OFF by default)
    #[serde(default)]
    pub watch_process_check_enabled: bool,
    /// Separate opt-in HKCU Run entry to start Vigil in tray at sign-in (OFF by default)
    #[serde(default)]
    pub start_in_tray_at_signin: bool,
    /// Minimum severity that triggers a native silent Windows toast (default: High)
    #[serde(default = "default_toast_min_severity")]
    pub watch_toast_min_severity: SeverityLevel,
    /// User-mode ETW behavior monitoring for allowlisted files (requires admin, OFF by default)
    #[serde(default)]
    pub watch_behavior_monitoring_enabled: bool,
    /// Global default response action for behavior violations (default: AlertOnly)
    #[serde(default)]
    pub watch_default_response_action: BehaviorResponseAction,
    /// Separate opt-in toggle to also terminate offending process (only valid with AutoQuarantineOnViolation)
    #[serde(default)]
    pub watch_default_also_stop_process: bool,
    /// Default number of out-of-scope accesses allowed before triggering a violation (private data triggers immediately)
    #[serde(default = "default_grace_threshold")]
    pub watch_default_grace_threshold: u32,
    /// Opt-in: when auto-quarantine acts on a violation, also quarantine executables it dropped (OFF by default)
    #[serde(default)]
    pub watch_quarantine_dropped_with_parent: bool,
    /// Sentry Guard Everything layer (optional, OFF by default; observes and alerts only)
    #[serde(default)]
    pub sentry_guard_enabled: bool,
    /// Guard sub-toggle: sensitive-data access by any process (on once Guard Everything is on)
    #[serde(default = "default_true")]
    pub sentry_guard_sensitive_data: bool,
    /// Guard sub-toggle: remote access / remote tools / listeners (on once Guard Everything is on)
    #[serde(default = "default_true")]
    pub sentry_guard_remote_access: bool,
    /// Guard sub-toggle: keylogging / screen capture indicators (on once Guard Everything is on)
    #[serde(default = "default_true")]
    pub sentry_guard_keylog_capture: bool,
    /// Guard exclusions: process names, full paths, or folder prefixes
    #[serde(default)]
    pub sentry_guard_exclusions: Vec<String>,
    /// User dismissed the "Defender real-time protection disabled" note. Kept across restarts and upgrades.
    #[serde(default)]
    pub defender_disabled_notice_dismissed: bool,
}

fn default_toast_min_severity() -> SeverityLevel {
    SeverityLevel::High
}

fn default_grace_threshold() -> u32 {
    3
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            virustotal_api_key: String::new(),
            malwarebazaar_auth_key: String::new(),
            yara_rule_folders: Vec::new(),
            skip_anticheat_processes: true,
            watch_mode_enabled: false,
            watch_paused: false,
            watch_folders: Vec::new(),
            watch_process_check_enabled: false,
            start_in_tray_at_signin: false,
            watch_toast_min_severity: SeverityLevel::High,
            watch_behavior_monitoring_enabled: false,
            watch_default_response_action: BehaviorResponseAction::AlertOnly,
            watch_default_also_stop_process: false,
            watch_default_grace_threshold: 3,
            watch_quarantine_dropped_with_parent: false,
            sentry_guard_enabled: false,
            sentry_guard_sensitive_data: true,
            sentry_guard_remote_access: true,
            sentry_guard_keylog_capture: true,
            sentry_guard_exclusions: Vec::new(),
            defender_disabled_notice_dismissed: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchActivityEntry {
    pub id: String,
    pub timestamp: String,
    /// "drift_alert" | "download_threat" | "process_check" | "info"
    pub kind: String,
    pub file_path: String,
    pub summary: String,
    pub detection_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchStatus {
    pub enabled: bool,
    pub paused: bool,
    pub active_watcher: bool,
    pub watched_folders: Vec<String>,
    pub process_check_enabled: bool,
    pub start_in_tray_at_signin: bool,
    pub recent_activity: Vec<WatchActivityEntry>,
    #[serde(default = "default_toast_min_severity")]
    pub toast_min_severity: SeverityLevel,
    #[serde(default)]
    pub behavior_monitoring_enabled: bool,
    #[serde(default)]
    pub is_elevated: bool,
    #[serde(default)]
    pub default_response_action: BehaviorResponseAction,
    #[serde(default)]
    pub default_also_stop_process: bool,
    #[serde(default = "default_grace_threshold")]
    pub default_grace_threshold: u32,
    #[serde(default)]
    pub recent_toasts: Vec<ToastRecord>,
    #[serde(default)]
    pub etw_status: EtwStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EtwStatus {
    pub running: bool,
    /// "running" | "stopped" | "needs_elevation" | "unsupported_os" | "error"
    pub state: String,
    pub session_name: String,
    pub events_per_minute: u64,
    #[serde(default)]
    pub last_event_at: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub dropped_events: u64,
}

impl Default for EtwStatus {
    fn default() -> Self {
        Self {
            running: false,
            state: "stopped".to_string(),
            session_name: "VigilSentry".to_string(),
            events_per_minute: 0,
            last_event_at: None,
            last_error: None,
            dropped_events: 0,
        }
    }
}


#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum BehaviorResponseAction {
    #[default]
    AlertOnly,
    AutoQuarantineOnViolation,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum PrivateDataCategory {
    BrowserCredentials,
    DiscordTokens,
    CryptoWallets,
    SshKeys,
    WindowsCredentials,
    TelegramData,
    SteamSession,
    KeyloggingIndicator,
    ScreenOrClipboardCapture,
    ExfilLogWrite,
}

impl PrivateDataCategory {
    pub fn label(&self) -> &'static str {
        match self {
            Self::BrowserCredentials => "Browser Credentials & Cookies",
            Self::DiscordTokens => "Discord Token Storage",
            Self::CryptoWallets => "Crypto Wallets",
            Self::SshKeys => "SSH Keys (.ssh)",
            Self::WindowsCredentials => "Windows Credential Manager / Vault",
            Self::TelegramData => "Telegram tdata",
            Self::SteamSession => "Steam Session / Login Config",
            Self::KeyloggingIndicator => "Keylogging Indicator",
            Self::ScreenOrClipboardCapture => "Screen / Clipboard Capture",
            Self::ExfilLogWrite => "Suspicious Exfil / Keystroke Log Write",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehaviorProfile {
    pub allowed_paths: Vec<String>,
    #[serde(default)]
    pub allowed_resource_classes: Vec<String>,
    #[serde(default = "default_grace_threshold")]
    pub grace_threshold: u32,
    #[serde(default)]
    pub response_action: Option<BehaviorResponseAction>,
    #[serde(default)]
    pub also_stop_process: Option<bool>,
    #[serde(default)]
    pub learning_until: Option<String>,
    #[serde(default)]
    pub learned_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehaviorEvent {
    pub timestamp: String,
    pub pid: u32,
    pub process_name: String,
    pub image_path: String,
    pub operation: String,
    pub target_path: String,
    pub outside_scope: bool,
    #[serde(default)]
    pub private_data_category: Option<PrivateDataCategory>,
    pub detail: String,
    /// For process-start events: PID of the started child process
    #[serde(default)]
    pub related_pid: Option<u32>,
    /// For process-start events: command line of the started child, if available
    #[serde(default)]
    pub command_line: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehaviorViolationInfo {
    pub pid: u32,
    pub process_name: String,
    pub image_path: String,
    #[serde(default)]
    pub allowlist_entry_id: Option<String>,
    pub events: Vec<BehaviorEvent>,
    pub outside_scope_count: u32,
    pub private_data_categories: Vec<PrivateDataCategory>,
    pub response_taken: String,
    #[serde(default)]
    pub quarantine_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToastRecord {
    pub id: String,
    pub timestamp: String,
    pub severity: SeverityLevel,
    pub title: String,
    pub body: String,
    #[serde(default)]
    pub threat_id: Option<String>,
    #[serde(default)]
    pub quarantine_id: Option<String>,
    #[serde(default)]
    pub actions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllowlistEntry {
    pub id: String,
    pub sha256: String,
    pub path: Option<String>,
    pub file_name: String,
    pub reason: String,
    pub added_at: String,
    #[serde(default)]
    pub baseline: Option<SafeFileBaseline>,
    #[serde(default)]
    pub last_checked_at: Option<String>,
    #[serde(default)]
    pub changed_since_baseline: bool,
    #[serde(default)]
    pub last_diffs: Vec<SafeFileFieldDiff>,
    #[serde(default)]
    pub timeline: Vec<SafeFileSnapshot>,
    #[serde(default)]
    pub behavior_profile: Option<BehaviorProfile>,
    /// Unified Mark safe: the file is allowlisted and watched by Sentry.
    #[serde(default)]
    pub watched: bool,
    /// Preserves the scope of older Mark safe entries that trusted a hash anywhere.
    #[serde(default, skip_serializing_if = "is_false")]
    pub match_any_path: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LolDriversStatus {
    pub source: String,
    pub updated_at: String,
    pub entry_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MalwareHashStatus {
    pub source: String,
    pub updated_at: String,
    pub entry_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReputationProviderResult {
    pub provider: String,
    pub status: String,
    pub detection_ratio: Option<String>,
    pub malicious_count: Option<u32>,
    pub total_engines: Option<u32>,
    pub family_names: Vec<String>,
    pub first_seen: Option<String>,
    pub permalink: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReputationLookupResponse {
    pub sha256: String,
    pub checked_at: String,
    pub providers: Vec<ReputationProviderResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YaraRuleSummary {
    pub name: String,
    pub file_path: String,
    pub description: Option<String>,
    pub classification_hint: Option<String>,
    pub string_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YaraLoadError {
    pub file_path: String,
    pub error: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct YaraStatusReport {
    pub folders: Vec<String>,
    pub loaded_rules: Vec<YaraRuleSummary>,
    pub errors: Vec<YaraLoadError>,
    pub supported_subset: String,
    #[serde(default)]
    pub bundled_rule_count: usize,
    #[serde(default)]
    pub user_rule_count: usize,
    #[serde(default)]
    pub skipped_bundled_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleFrequency {
    Daily,
    Weekly,
    Monthly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSchedule {
    pub id: String,
    pub name: String,
    pub frequency: ScheduleFrequency,
    pub time_hhmm: String,
    pub day_of_week: Option<u8>,
    pub day_of_month: Option<u8>,
    pub scan_mode: String,
    pub custom_path: Option<String>,
    pub enabled: bool,
    pub launch_at_scheduled_time: bool,
    pub task_registered: bool,
    pub task_name: String,
    pub next_run_at: String,
    pub last_run_at: Option<String>,
    pub last_result: Option<String>,
}

#[allow(dead_code)]
fn is_false(v: &bool) -> bool { !*v }
