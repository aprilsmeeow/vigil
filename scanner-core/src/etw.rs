//! Live user-mode ETW (Event Tracing for Windows) consumer for Vigil Sentry.
//!
//! Architecture:
//! - Observe-only: never blocks filesystem, process, or network operations.
//! - Uses `ferrisetw` on Windows (`#[cfg(windows)]`) to manage a real-time user-mode ETW session
//!   named `"VigilSentry"` across four providers:
//!     * `Microsoft-Windows-Kernel-Process` (process start/stop, image load)
//!     * `Microsoft-Windows-Kernel-File` (create/read/write/rename/delete/close + FileObject->name)
//!     * `Microsoft-Windows-Kernel-Network` (TCP/UDP connect, accept/listen, send)
//!     * `Microsoft-Windows-Win32k` (best-effort keyboard-hook indicators; falls back to heuristic)
//! - Event mapping, early filtering, FileObject resolution, PID caching, session lifecycle state
//!   machine, and toast rate limiting are implemented as pure cross-platform Rust with full unit
//!   test coverage on Linux and Windows.

use crate::allowlist::AllowlistStore;
use crate::authenticode::verify_authenticode;
use crate::behavior::{
    classify_private_data_path, evaluate_behavior_events, is_process_elevated, should_emit_toast,
    ToastHistoryStore,
};
use crate::guard::{
    classify_sensitive_path, is_risky_location, process_guard_events, GuardEvent, GuardEventKind,
    GuardProcessInfo,
};
use crate::lineage::{
    is_executable_type, norm, record_runtime_lineage_events, snapshot_processes, ProcInfo,
};
use crate::models::{
    AllowlistEntry, AppSettings, AuthenticodeInfo, BehaviorEvent, Detection, EtwStatus,
    SignatureStatus, ToastRecord,
};
use crate::quarantine::sha256_hex;
use chrono::Utc;
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Fixed ETW real-time session name used by Vigil Sentry.
pub const SESSION_NAME: &str = "VigilSentry";

/// Bounded channel capacity between ETW callbacks and the batch processor.
pub const ETW_CHANNEL_CAPACITY: usize = 2048;

/// Maximum batch size before flushing early.
pub const ETW_BATCH_MAX: usize = 64;

/// Maximum wait time before flushing a partial batch.
pub const ETW_BATCH_FLUSH_MS: u64 = 500;
/// How long the ETW processor reuses loaded settings and the allowlist.
pub const ETW_CONFIG_CACHE_MS: u64 = 3000;

/// Maximum cached FileObject -> path entries to keep memory bounded.
pub const MAX_FILE_OBJECTS: usize = 16_384;

/// ETW Provider GUIDs (u128 representation matching Windows GUID layout).
pub const GUID_KERNEL_PROCESS: u128 = 0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716;
pub const GUID_KERNEL_FILE: u128 = 0xedd08927_9cc4_4e65_b970_c2560fb5c289;
pub const GUID_KERNEL_NETWORK: u128 = 0x7dd42a49_5329_4832_8dfd_43d979153a88;
pub const GUID_WIN32K: u128 = 0x8c416c79_d49b_4f01_a467_e56d3aa8234c;

/// Provider keyword masks (kept narrow to minimize kernel-to-user event volume).
pub const KW_KERNEL_PROCESS: u64 = 0x10 | 0x40; // WINEVENT_KEYWORD_PROCESS | IMAGE
/// Kernel-File keywords for create/open (name), create, delete, rename and new file, plus close.
/// Read/write (FILEIO 0x20, READ 0x100, WRITE 0x200) are added only when a feature needs them.
pub const KW_KERNEL_FILE: u64 = 0x10 | 0x80 | 0x400 | 0x800 | 0x1000;
pub const KW_KERNEL_FILE_READ_WRITE: u64 = 0x20 | 0x100 | 0x200;

/// Which optional high-volume providers/keywords the session turns on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EtwProfile {
    /// File read/write events: needed by Behavior monitoring and Guard Everything.
    pub file_read_write: bool,
    /// Network and Win32k events: only Guard Everything uses them.
    pub network_and_hooks: bool,
}

impl EtwProfile {
    pub fn from_settings(s: &AppSettings) -> Self {
        Self {
            file_read_write: s.watch_behavior_monitoring_enabled || s.sentry_guard_enabled,
            network_and_hooks: s.sentry_guard_enabled,
        }
    }

    pub fn file_keywords(&self) -> u64 {
        if self.file_read_write { KW_KERNEL_FILE | KW_KERNEL_FILE_READ_WRITE } else { KW_KERNEL_FILE }
    }
}

/// Kernel-File event IDs the session asks Windows to deliver (provider-side event ID filter).
pub fn kernel_file_event_ids(profile: EtwProfile) -> Vec<u16> {
    let mut ids = vec![10, 11, 12, 14, 19, 26, 27, 30];
    if profile.file_read_write {
        ids.push(15);
        ids.push(16);
    }
    ids
}

/// Kernel-Process: start (1), stop (2), image load (5).
pub const KERNEL_PROCESS_EVENT_IDS: [u16; 3] = [1, 2, 5];
/// Kernel-Network: TCP/UDP connect, accept and listen. Send events are not used.
pub const KERNEL_NETWORK_EVENT_IDS: [u16; 4] = [12, 15, 28, 31];


/// True when Kernel-File CreateOptions carries a disposition that creates or overwrites a file.
/// The disposition is the high byte of CreateOptions: 0 SUPERSEDE, 1 OPEN, 2 CREATE,
/// 3 OPEN_IF, 4 OVERWRITE, 5 OVERWRITE_IF. OPEN_IF is excluded because it usually opens an
/// existing file and ETW does not say whether it created one.
pub fn create_options_create_or_overwrite(create_options: u32) -> bool {
    matches!((create_options >> 24) & 0xff, 0 | 2 | 4 | 5)
}

/// Cheap callback-side check mirroring the provider-side filters.
pub fn kernel_file_event_wanted(eid: u16, profile: EtwProfile) -> bool {
    matches!(eid, 10 | 11 | 12 | 14 | 19 | 26 | 27 | 30) || (profile.file_read_write && matches!(eid, 15 | 16))
}
pub const KW_KERNEL_NETWORK: u64 = 0x10 | 0x20; // TCPIP | UDPIP
pub const KW_WIN32K_INPUT: u64 = 0x2000;

// ---------------------------------------------------------------------------
// Pure Raw Event Model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawEtwEvent {
    ProcessStart {
        timestamp: String,
        parent_pid: u32,
        child_pid: u32,
        image_path: String,
        command_line: Option<String>,
    },
    ProcessStop {
        timestamp: String,
        pid: u32,
    },
    ImageLoad {
        timestamp: String,
        pid: u32,
        image_path: String,
    },
    FileCreate {
        timestamp: String,
        pid: u32,
        file_object: u64,
        file_name: String,
        is_new_file: bool,
    },
    FileRead {
        timestamp: String,
        pid: u32,
        file_object: u64,
        file_name: Option<String>,
    },
    FileWrite {
        timestamp: String,
        pid: u32,
        file_object: u64,
        file_name: Option<String>,
    },
    FileRename {
        timestamp: String,
        pid: u32,
        file_object: u64,
        file_name: Option<String>,
    },
    FileDelete {
        timestamp: String,
        pid: u32,
        file_object: u64,
        file_name: Option<String>,
    },
    FileClose {
        file_object: u64,
    },
    NetworkConnect {
        timestamp: String,
        pid: u32,
        remote_ip: String,
        remote_port: u16,
        local_port: Option<u16>,
        protocol: String,
    },
    NetworkAcceptOrListen {
        timestamp: String,
        pid: u32,
        local_port: u16,
        remote_ip: Option<String>,
        remote_port: Option<u16>,
        protocol: String,
    },
    NetworkSend {
        timestamp: String,
        pid: u32,
        remote_ip: String,
        remote_port: u16,
        protocol: String,
    },
    KeyboardHook {
        timestamp: String,
        pid: u32,
        detail: String,
    },
}

impl RawEtwEvent {
    /// Fills an empty timestamp (live callbacks leave it empty to avoid a clock read and
    /// string allocation per event; the processor stamps the batch once).
    pub fn stamp_if_empty(&mut self, ts: &str) {
        let slot = match self {
            RawEtwEvent::ProcessStart { timestamp, .. }
            | RawEtwEvent::ProcessStop { timestamp, .. }
            | RawEtwEvent::ImageLoad { timestamp, .. }
            | RawEtwEvent::FileCreate { timestamp, .. }
            | RawEtwEvent::FileRead { timestamp, .. }
            | RawEtwEvent::FileWrite { timestamp, .. }
            | RawEtwEvent::FileRename { timestamp, .. }
            | RawEtwEvent::FileDelete { timestamp, .. }
            | RawEtwEvent::NetworkConnect { timestamp, .. }
            | RawEtwEvent::NetworkAcceptOrListen { timestamp, .. }
            | RawEtwEvent::NetworkSend { timestamp, .. }
            | RawEtwEvent::KeyboardHook { timestamp, .. } => timestamp,
            RawEtwEvent::FileClose { .. } => return,
        };
        if slot.is_empty() {
            slot.push_str(ts);
        }
    }
}


// ---------------------------------------------------------------------------
// FileObject -> Path Resolution Table (with NT device path translation)
// ---------------------------------------------------------------------------

/// Translates an NT device path like `\Device\HarddiskVolume3\Users\April\file.txt`
/// into a DOS drive path like `C:\Users\April\file.txt` using `volume_map`.
pub fn normalize_nt_device_path(raw: &str, volume_map: &HashMap<String, String>) -> String {
    let trimmed = raw.trim().trim_start_matches(r"\\?\").trim_start_matches(r"\??\");
    let lower = trimmed.to_ascii_lowercase();
    for (dev_prefix, drive) in volume_map {
        let dev_lower = dev_prefix.to_ascii_lowercase();
        if lower.starts_with(&dev_lower) {
            let rest = &trimmed[dev_prefix.len()..];
            if rest.is_empty() || rest.starts_with('\\') || rest.starts_with('/') {
                return format!("{}{}", drive.trim_end_matches('\\'), rest);
            }
        }
    }
    trimmed.to_string()
}

/// Builds a map of NT device prefixes (e.g. `\Device\HarddiskVolume3`) to DOS drives (`C:`).
#[cfg(windows)]
pub fn query_dos_volume_map() -> HashMap<String, String> {
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
    let mut map = HashMap::new();
    let mut buf = vec![0u16; 512];
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let wide: Vec<u16> = drive.encode_utf16().chain(Some(0)).collect();
        let len = unsafe { QueryDosDeviceW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if len > 0 {
            let end = buf[..len as usize]
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(len as usize);
            let target = String::from_utf16_lossy(&buf[..end]);
            if !target.is_empty() {
                map.insert(target, drive);
            }
        }
    }
    map
}

#[cfg(not(windows))]
pub fn query_dos_volume_map() -> HashMap<String, String> {
    HashMap::new()
}

/// Bounded map from ETW `FileObject` pointer to resolved file path.
#[derive(Debug, Clone)]
pub struct FileObjectTable {
    map: HashMap<u64, String>,
    order: VecDeque<u64>,
    max_entries: usize,
    volume_map: HashMap<String, String>,
}

impl FileObjectTable {
    pub fn new(max_entries: usize, volume_map: HashMap<String, String>) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            max_entries: max_entries.max(16),
            volume_map,
        }
    }

    pub fn with_system_volumes() -> Self {
        Self::new(MAX_FILE_OBJECTS, query_dos_volume_map())
    }

    pub fn insert(&mut self, file_object: u64, raw_path: &str) -> String {
        let resolved = normalize_nt_device_path(raw_path, &self.volume_map);
        if file_object == 0 || resolved.is_empty() {
            return resolved;
        }
        if !self.map.contains_key(&file_object) {
            while self.map.len() >= self.max_entries {
                if let Some(oldest) = self.order.pop_front() {
                    self.map.remove(&oldest);
                } else {
                    break;
                }
            }
            self.order.push_back(file_object);
        }
        self.map.insert(file_object, resolved.clone());
        resolved
    }

    pub fn resolve(&mut self, file_object: u64, inline_name: Option<&str>) -> Option<String> {
        if let Some(name) = inline_name {
            if !name.trim().is_empty() {
                let normalized = normalize_nt_device_path(name, &self.volume_map);
                if file_object != 0 {
                    self.insert(file_object, &normalized);
                }
                return Some(normalized);
            }
        }
        self.map.get(&file_object).cloned()
    }

    pub fn remove(&mut self, file_object: u64) {
        self.map.remove(&file_object);
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

// ---------------------------------------------------------------------------
// PID -> Process Info Cache (Toolhelp32 seeded + lazy off-hot-path enrichment)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct CachedProcess {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub process_name: String,
    pub image_path: String,
    pub start_time: String,
    pub signature: Option<AuthenticodeInfo>,
    pub sha256: Option<String>,
    pub image_strings: Option<String>,
    pub loaded_modules: Vec<String>,
}

impl CachedProcess {
    pub fn is_microsoft_signed(&self) -> bool {
        let Some(ref sig) = self.signature else {
            return false;
        };
        if sig.status != SignatureStatus::Trusted {
            return false;
        }
        sig.signer
            .as_deref()
            .map(|s| {
                let l = s.to_ascii_lowercase();
                l.contains("microsoft") || l.contains("windows")
            })
            .unwrap_or(false)
    }

    pub fn to_guard_process_info(&self) -> GuardProcessInfo {
        GuardProcessInfo {
            pid: self.pid,
            process_name: self.process_name.clone(),
            image_path: self.image_path.clone(),
            signature: self.signature.clone().unwrap_or(AuthenticodeInfo {
                status: SignatureStatus::Unsigned,
                signer: None,
                detail: "Signature not yet checked".to_string(),
                severity_modifier: 0,
            }),
            sha256: self.sha256.clone().unwrap_or_default(),
            image_strings: self.image_strings.clone().unwrap_or_default(),
        }
    }
}

fn file_name_of(p: &str) -> String {
    p.rsplit(['\\', '/'])
        .next()
        .unwrap_or(p)
        .to_string()
}

/// Cache of active processes keyed by PID.
/// Seeded at session start from a Toolhelp32 snapshot, updated by ProcessStart/ProcessStop,
/// and enriched lazily (Authenticode + SHA-256) only when an event survives early filtering.
#[derive(Debug, Default)]
pub struct PidProcessCache {
    procs: HashMap<u32, CachedProcess>,
    volume_map: HashMap<String, String>,
}

impl PidProcessCache {
    pub fn new(volume_map: HashMap<String, String>) -> Self {
        Self {
            procs: HashMap::new(),
            volume_map,
        }
    }

    pub fn with_system_snapshot() -> Self {
        let mut cache = Self::new(query_dos_volume_map());
        let snap = snapshot_processes(None);
        cache.seed_from_snapshot(&snap);
        cache
    }

    pub fn seed_from_snapshot(&mut self, procs: &[ProcInfo]) {
        let now = Utc::now().to_rfc3339();
        for p in procs {
            let image = p
                .image_path
                .as_deref()
                .map(|raw| normalize_nt_device_path(raw, &self.volume_map))
                .unwrap_or_default();
            let name = if p.name.is_empty() {
                file_name_of(&image)
            } else {
                p.name.clone()
            };
            self.procs.insert(
                p.pid,
                CachedProcess {
                    pid: p.pid,
                    parent_pid: Some(p.parent_pid),
                    process_name: name,
                    image_path: image,
                    start_time: now.clone(),
                    signature: None,
                    sha256: None,
                    image_strings: None,
                    loaded_modules: Vec::new(),
                },
            );
        }
    }

    pub fn on_process_start(
        &mut self,
        pid: u32,
        parent_pid: u32,
        raw_image_path: &str,
        timestamp: &str,
    ) -> CachedProcess {
        let image = normalize_nt_device_path(raw_image_path, &self.volume_map);
        let name = file_name_of(&image);
        let entry = CachedProcess {
            pid,
            parent_pid: Some(parent_pid),
            process_name: name,
            image_path: image,
            start_time: timestamp.to_string(),
            signature: None,
            sha256: None,
            image_strings: None,
            loaded_modules: Vec::new(),
        };
        self.procs.insert(pid, entry.clone());
        entry
    }

    pub fn on_image_load(&mut self, pid: u32, raw_image_path: &str) {
        let mod_path = normalize_nt_device_path(raw_image_path, &self.volume_map);
        if let Some(p) = self.procs.get_mut(&pid) {
            if p.loaded_modules.len() < 128 && !p.loaded_modules.iter().any(|m| norm(m) == norm(&mod_path)) {
                p.loaded_modules.push(mod_path);
            }
        }
    }

    pub fn on_process_stop(&mut self, pid: u32) -> Option<CachedProcess> {
        self.procs.remove(&pid)
    }

    pub fn get(&self, pid: u32) -> Option<&CachedProcess> {
        self.procs.get(&pid)
    }

    pub fn insert_for_test(&mut self, proc_info: CachedProcess) {
        self.procs.insert(proc_info.pid, proc_info);
    }

    pub fn len(&self) -> usize {
        self.procs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.procs.is_empty()
    }

    /// Lazily computes Authenticode signature, SHA-256, and printable string sample
    /// off the hot ETW callback path (called only for events that survive early filtering).
    pub fn get_enriched(&mut self, pid: u32) -> Option<CachedProcess> {
        let entry = self.procs.get_mut(&pid)?;
        if (entry.signature.is_none() || entry.sha256.is_none()) && !entry.image_path.is_empty() {
            let path = Path::new(&entry.image_path);
            let bytes = fs::metadata(path)
                .ok()
                .filter(|m| m.is_file() && m.len() <= 64 * 1024 * 1024)
                .and_then(|_| fs::read(path).ok());

            if entry.signature.is_none() {
                if let Some(ref b) = bytes {
                    entry.signature = Some(verify_authenticode(path, b));
                } else {
                    entry.signature = Some(AuthenticodeInfo {
                        status: SignatureStatus::Unsigned,
                        signer: None,
                        detail: "Image not readable on disk".to_string(),
                        severity_modifier: 0,
                    });
                }
            }
            if entry.sha256.is_none() {
                if let Some(ref b) = bytes {
                    entry.sha256 = Some(sha256_hex(b));
                    let sample: String = b
                        .iter()
                        .take(256 * 1024)
                        .map(|&c| if (0x20..=0x7E).contains(&c) { c as char } else { ' ' })
                        .collect();
                    entry.image_strings = Some(sample);
                } else {
                    entry.sha256 = Some(String::new());
                }
            }
        }
        Some(entry.clone())
    }
}

// ---------------------------------------------------------------------------
// Early Event Filtering (keeps CPU low)
// ---------------------------------------------------------------------------

/// Find the allowlist entry ID corresponding to a process image path, if watched/safe-listed.
pub fn find_watched_allowlist_entry<'a>(
    image_path: &str,
    allowlist: &'a [AllowlistEntry],
) -> Option<&'a AllowlistEntry> {
    let img_norm = norm(image_path);
    if img_norm.is_empty() {
        return None;
    }
    allowlist.iter().find(|e| {
        e.path
            .as_deref()
            .map(|p| norm(p) == img_norm)
            .unwrap_or(false)
    })
}

/// Returns true if a file event should survive early filtering and be mapped/evaluated.
/// Keeps:
/// 1. Accesses to sensitive/private-data paths (passwords, cookies, Discord, wallets, .ssh, etc.)
/// 2. Executable writes/creates/renames (dropped payload tracking)
/// 3. Any file access performed by a safe-listed/watched file (Behavior monitoring)
/// 4. Any write targeting a watched folder or safe-listed file
pub fn should_keep_file_event(
    target_path: &str,
    is_write_op: bool,
    source_is_watched_safe_file: bool,
    watched_folders: &[String],
    allowlist: &[AllowlistEntry],
) -> bool {
    if target_path.trim().is_empty() {
        return false;
    }
    if source_is_watched_safe_file {
        return true;
    }
    if classify_private_data_path(target_path).is_some()
        || classify_sensitive_path(target_path).is_some()
    {
        return true;
    }
    if is_write_op && is_executable_type(target_path) {
        return true;
    }
    let index = SentryPathIndex::build(allowlist, watched_folders);
    should_keep_after_sensitive(target_path, is_write_op, &index)
}

fn should_keep_file_event_indexed(
    target_path: &str,
    is_write_op: bool,
    source_is_watched_safe_file: bool,
    index: &SentryPathIndex,
) -> bool {
    if target_path.trim().is_empty() {
        return false;
    }
    if source_is_watched_safe_file {
        return true;
    }
    if classify_private_data_path(target_path).is_some()
        || classify_sensitive_path(target_path).is_some()
    {
        return true;
    }
    if is_write_op && is_executable_type(target_path) {
        return true;
    }
    should_keep_after_sensitive(target_path, is_write_op, index)
}

fn should_keep_after_sensitive(target_path: &str, is_write_op: bool, index: &SentryPathIndex) -> bool {
    if is_write_op {
        let t_norm = norm(target_path);
        if index.in_watched_folder(&t_norm) || index.is_watched_target(&t_norm) {
            return true;
        }
    }
    false
}

/// Returns true if a network event should survive early filtering.
/// Keeps events from processes that are NOT signed by Microsoft, OR live in a user-writable/risky
/// location, OR are a watched safe-listed file.
pub fn should_keep_network_event(
    proc_info: &CachedProcess,
    source_is_watched_safe_file: bool,
) -> bool {
    if source_is_watched_safe_file {
        return true;
    }
    if is_risky_location(&proc_info.image_path) {
        return true;
    }
    !proc_info.is_microsoft_signed()
}

// ---------------------------------------------------------------------------
// Pure Batch Mapper: RawEtwEvent -> BehaviorEvent + GuardEvent + Lineage
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
pub struct MappedEtwBatch {
    /// Behavior events grouped by allowlist entry ID (for `behavior::evaluate_behavior_events`)
    pub behavior_by_entry: HashMap<String, Vec<BehaviorEvent>>,
    /// Runtime lineage events (ProcessStart + dropped executable writes) for `lineage::record_runtime_lineage_events`
    pub lineage_events: Vec<BehaviorEvent>,
    /// Guard Everything events for `guard::process_guard_events`
    pub guard_events: Vec<GuardEvent>,
    /// Enriched process info for every PID referenced in `guard_events`
    pub guard_processes: Vec<GuardProcessInfo>,
    /// Total raw events ingested in this batch
    pub raw_count: u64,
    /// Events that survived early filtering
    pub kept_count: u64,
}

fn push_guard_proc(list: &mut Vec<GuardProcessInfo>, proc_info: &CachedProcess) {
    if !list.iter().any(|p| p.pid == proc_info.pid) {
        list.push(proc_info.to_guard_process_info());
    }
}


/// Pre-normalized watched paths, built once per config reload instead of per event.
#[derive(Debug, Clone, Default)]
pub struct SentryPathIndex {
    /// normalized allowlist image path -> index into the allowlist slice
    watched: HashMap<String, usize>,
    folders: Vec<String>,
}

impl SentryPathIndex {
    pub fn build(allowlist: &[AllowlistEntry], watched_folders: &[String]) -> Self {
        let mut watched = HashMap::new();
        for (i, e) in allowlist.iter().enumerate() {
            if let Some(p) = e.path.as_deref() {
                let n = norm(p);
                if !n.is_empty() {
                    watched.entry(n).or_insert(i);
                }
            }
        }
        let folders = watched_folders
            .iter()
            .map(|f| norm(f))
            .filter(|f| !f.is_empty())
            .collect();
        Self { watched, folders }
    }

    pub fn watched_entry<'a>(&self, image_path: &str, allowlist: &'a [AllowlistEntry]) -> Option<&'a AllowlistEntry> {
        if self.watched.is_empty() {
            return None;
        }
        let img = norm(image_path);
        if img.is_empty() {
            return None;
        }
        self.watched.get(&img).and_then(|&i| allowlist.get(i))
    }

    fn is_watched_target(&self, t_norm: &str) -> bool {
        self.watched.contains_key(t_norm)
    }

    fn in_watched_folder(&self, t_norm: &str) -> bool {
        self.folders.iter().any(|f| t_norm.starts_with(f.as_str()))
    }
}

/// Pure function that maps a batch of raw ETW events into Vigil's Behavior, Guard, and Lineage
/// structs while maintaining `FileObjectTable` and `PidProcessCache`.
pub fn map_raw_event_batch(
    raw_events: &[RawEtwEvent],
    file_table: &mut FileObjectTable,
    pid_cache: &mut PidProcessCache,
    allowlist: &[AllowlistEntry],
    settings: &AppSettings,
) -> MappedEtwBatch {
    let index = SentryPathIndex::build(allowlist, &settings.watch_folders);
    map_raw_event_batch_indexed(raw_events, file_table, pid_cache, allowlist, settings, &index)
}

/// Same as [`map_raw_event_batch`] with a prebuilt watched-path index.
pub fn map_raw_event_batch_indexed(
    raw_events: &[RawEtwEvent],
    file_table: &mut FileObjectTable,
    pid_cache: &mut PidProcessCache,
    allowlist: &[AllowlistEntry],
    settings: &AppSettings,
    index: &SentryPathIndex,
) -> MappedEtwBatch {
    let mut out = MappedEtwBatch {
        raw_count: raw_events.len() as u64,
        ..Default::default()
    };

    let behavior_on = settings.watch_behavior_monitoring_enabled;
    let guard_on = settings.sentry_guard_enabled;

    for ev in raw_events {
        match ev {
            RawEtwEvent::ProcessStart {
                timestamp,
                parent_pid,
                child_pid,
                image_path,
                command_line,
            } => {
                let child = pid_cache.on_process_start(*child_pid, *parent_pid, image_path, timestamp);
                let parent = pid_cache.get(*parent_pid).cloned();

                // Record parent -> child spawn for lineage & watched-parent behavior
                if let Some(ref par) = parent {
                    let spawn_bev = BehaviorEvent {
                        timestamp: timestamp.clone(),
                        pid: par.pid,
                        process_name: par.process_name.clone(),
                        image_path: par.image_path.clone(),
                        operation: "ProcessStart".to_string(),
                        target_path: child.image_path.clone(),
                        outside_scope: false,
                        private_data_category: None,
                        detail: format!(
                            "ETW Kernel-Process: {} (PID {}) spawned {} (PID {})",
                            par.process_name, par.pid, child.process_name, child.pid
                        ),
                        related_pid: Some(child.pid),
                        command_line: command_line.clone(),
                    };

                    // Keep lineage spawn if parent is watched or in a risky location
                    let watched_parent = index.watched_entry(&par.image_path, allowlist);
                    if watched_parent.is_some()
                        || is_risky_location(&par.image_path)
                        || is_risky_location(&child.image_path)
                    {
                        out.lineage_events.push(spawn_bev.clone());
                        out.kept_count += 1;
                    }
                    if behavior_on {
                        if let Some(entry) = watched_parent {
                            out.behavior_by_entry
                                .entry(entry.id.clone())
                                .or_default()
                                .push(spawn_bev);
                        }
                    }
                }

                // Guard Everything: check newly started process (remote tool / keylogger heuristics)
                if guard_on && (is_risky_location(&child.image_path) || index.watched_entry(&child.image_path, allowlist).is_none()) {
                    if let Some(enriched) = pid_cache.get_enriched(child.pid) {
                        if !enriched.is_microsoft_signed() || is_risky_location(&enriched.image_path) {
                            push_guard_proc(&mut out.guard_processes, &enriched);
                            out.guard_events.push(GuardEvent {
                                timestamp: timestamp.clone(),
                                pid: enriched.pid,
                                process_name: enriched.process_name.clone(),
                                image_path: enriched.image_path.clone(),
                                kind: GuardEventKind::ProcessStart,
                                target: enriched.image_path.clone(),
                                remote_ip: None,
                                remote_port: None,
                                local_port: None,
                                value: command_line.clone(),
                                detail: format!("ETW Kernel-Process start: {}", enriched.process_name),
                            });
                            out.kept_count += 1;
                        }
                    }
                }
            }

            RawEtwEvent::ProcessStop { pid, .. } => {
                pid_cache.on_process_stop(*pid);
            }

            RawEtwEvent::ImageLoad { pid, image_path, .. } => {
                pid_cache.on_image_load(*pid, image_path);
            }

            RawEtwEvent::FileClose { file_object } => {
                file_table.remove(*file_object);
            }

            RawEtwEvent::FileCreate {
                timestamp,
                pid,
                file_object,
                file_name,
                is_new_file,
            } => {
                let resolved = file_table.insert(*file_object, file_name);
                if *is_new_file {
                    handle_file_op(
                        &mut out,
                        timestamp,
                        *pid,
                        "CreateNewFile",
                        &resolved,
                        true,
                        pid_cache,
                        allowlist,
                        settings,
                        index,
                    );
                }
            }

            RawEtwEvent::FileRead {
                timestamp,
                pid,
                file_object,
                file_name,
            } => {
                if let Some(resolved) = file_table.resolve(*file_object, file_name.as_deref()) {
                    handle_file_op(
                        &mut out,
                        timestamp,
                        *pid,
                        "Read",
                        &resolved,
                        false,
                        pid_cache,
                        allowlist,
                        settings,
                        index,
                    );
                }
            }

            RawEtwEvent::FileWrite {
                timestamp,
                pid,
                file_object,
                file_name,
            } => {
                if let Some(resolved) = file_table.resolve(*file_object, file_name.as_deref()) {
                    handle_file_op(
                        &mut out,
                        timestamp,
                        *pid,
                        "Write",
                        &resolved,
                        true,
                        pid_cache,
                        allowlist,
                        settings,
                        index,
                    );
                }
            }

            RawEtwEvent::FileRename {
                timestamp,
                pid,
                file_object,
                file_name,
            } => {
                if let Some(resolved) = file_table.resolve(*file_object, file_name.as_deref()) {
                    handle_file_op(
                        &mut out,
                        timestamp,
                        *pid,
                        "Rename",
                        &resolved,
                        true,
                        pid_cache,
                        allowlist,
                        settings,
                        index,
                    );
                }
            }

            RawEtwEvent::FileDelete {
                timestamp,
                pid,
                file_object,
                file_name,
            } => {
                let resolved = file_table.resolve(*file_object, file_name.as_deref());
                file_table.remove(*file_object);
                if let Some(path) = resolved {
                    handle_file_op(
                        &mut out,
                        timestamp,
                        *pid,
                        "Delete",
                        &path,
                        true,
                        pid_cache,
                        allowlist,
                        settings,
                        index,
                    );
                }
            }

            RawEtwEvent::NetworkConnect {
                timestamp,
                pid,
                remote_ip,
                remote_port,
                local_port,
                protocol,
            } => {
                if !guard_on {
                    continue;
                }
                if let Some(enriched) = pid_cache.get_enriched(*pid) {
                    let is_watched = index.watched_entry(&enriched.image_path, allowlist).is_some();
                    if should_keep_network_event(&enriched, is_watched) {
                        push_guard_proc(&mut out.guard_processes, &enriched);
                        out.guard_events.push(GuardEvent {
                            timestamp: timestamp.clone(),
                            pid: enriched.pid,
                            process_name: enriched.process_name.clone(),
                            image_path: enriched.image_path.clone(),
                            kind: GuardEventKind::NetworkConnect,
                            target: format!("{}:{}", remote_ip, remote_port),
                            remote_ip: Some(remote_ip.clone()),
                            remote_port: Some(*remote_port),
                            local_port: *local_port,
                            value: None,
                            detail: format!(
                                "ETW Kernel-Network ({} connect to {}:{})",
                                protocol, remote_ip, remote_port
                            ),
                        });
                        out.kept_count += 1;
                    }
                }
            }

            RawEtwEvent::NetworkAcceptOrListen {
                timestamp,
                pid,
                local_port,
                remote_ip,
                remote_port,
                protocol,
            } => {
                if !guard_on {
                    continue;
                }
                if let Some(enriched) = pid_cache.get_enriched(*pid) {
                    let is_watched = index.watched_entry(&enriched.image_path, allowlist).is_some();
                    if should_keep_network_event(&enriched, is_watched) {
                        push_guard_proc(&mut out.guard_processes, &enriched);
                        out.guard_events.push(GuardEvent {
                            timestamp: timestamp.clone(),
                            pid: enriched.pid,
                            process_name: enriched.process_name.clone(),
                            image_path: enriched.image_path.clone(),
                            kind: GuardEventKind::NetworkListen,
                            target: format!(":{}", local_port),
                            remote_ip: remote_ip.clone(),
                            remote_port: *remote_port,
                            local_port: Some(*local_port),
                            value: None,
                            detail: format!(
                                "ETW Kernel-Network ({} accept/listen on port {})",
                                protocol, local_port
                            ),
                        });
                        out.kept_count += 1;
                    }
                }
            }

            RawEtwEvent::NetworkSend {
                timestamp,
                pid,
                remote_ip,
                remote_port,
                protocol,
            } => {
                if !guard_on {
                    continue;
                }
                if let Some(enriched) = pid_cache.get_enriched(*pid) {
                    let is_watched = index.watched_entry(&enriched.image_path, allowlist).is_some();
                    if should_keep_network_event(&enriched, is_watched) {
                        push_guard_proc(&mut out.guard_processes, &enriched);
                        out.guard_events.push(GuardEvent {
                            timestamp: timestamp.clone(),
                            pid: enriched.pid,
                            process_name: enriched.process_name.clone(),
                            image_path: enriched.image_path.clone(),
                            kind: GuardEventKind::NetworkConnect,
                            target: format!("{}:{}", remote_ip, remote_port),
                            remote_ip: Some(remote_ip.clone()),
                            remote_port: Some(*remote_port),
                            local_port: None,
                            value: None,
                            detail: format!(
                                "ETW Kernel-Network ({} send to {}:{})",
                                protocol, remote_ip, remote_port
                            ),
                        });
                        out.kept_count += 1;
                    }
                }
            }

            RawEtwEvent::KeyboardHook {
                timestamp,
                pid,
                detail,
            } => {
                if !guard_on {
                    continue;
                }
                if let Some(enriched) = pid_cache.get_enriched(*pid) {
                    if !enriched.is_microsoft_signed() {
                        push_guard_proc(&mut out.guard_processes, &enriched);
                        out.guard_events.push(GuardEvent {
                            timestamp: timestamp.clone(),
                            pid: enriched.pid,
                            process_name: enriched.process_name.clone(),
                            image_path: enriched.image_path.clone(),
                            kind: GuardEventKind::KeyboardHook,
                            target: "WH_KEYBOARD_LL".to_string(),
                            remote_ip: None,
                            remote_port: None,
                            local_port: None,
                            value: None,
                            detail: format!("ETW Win32k keyboard hook: {}", detail),
                        });
                        out.kept_count += 1;
                    }
                }
            }
        }
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn handle_file_op(
    out: &mut MappedEtwBatch,
    timestamp: &str,
    pid: u32,
    operation: &str,
    target_path: &str,
    is_write_op: bool,
    pid_cache: &mut PidProcessCache,
    allowlist: &[AllowlistEntry],
    settings: &AppSettings,
    index: &SentryPathIndex,
) {
    let Some(proc_snap) = pid_cache.get(pid).cloned() else {
        return;
    };
    let _ = allowlist;
    let watched_entry = index.watched_entry(&proc_snap.image_path, allowlist);
    if !should_keep_file_event_indexed(
        target_path,
        is_write_op,
        watched_entry.is_some(),
        index,
    ) {
        return;
    }

    out.kept_count += 1;
    let priv_cat = classify_private_data_path(target_path)
        .or_else(|| classify_sensitive_path(target_path));

    let bev = BehaviorEvent {
        timestamp: timestamp.to_string(),
        pid: proc_snap.pid,
        process_name: proc_snap.process_name.clone(),
        image_path: proc_snap.image_path.clone(),
        operation: operation.to_string(),
        target_path: target_path.to_string(),
        outside_scope: false,
        private_data_category: priv_cat,
        detail: format!(
            "ETW Kernel-File {}: {} (PID {}) -> {}",
            operation, proc_snap.process_name, proc_snap.pid, target_path
        ),
        related_pid: None,
        command_line: None,
    };

    if is_write_op && is_executable_type(target_path) {
        out.lineage_events.push(bev.clone());
    }

    if settings.watch_behavior_monitoring_enabled {
        if let Some(entry) = watched_entry {
            out.behavior_by_entry
                .entry(entry.id.clone())
                .or_default()
                .push(bev);
        }
    }

    if settings.sentry_guard_enabled && (priv_cat.is_some() || (is_write_op && is_executable_type(target_path))) {
        if let Some(enriched) = pid_cache.get_enriched(pid) {
            push_guard_proc(&mut out.guard_processes, &enriched);
            out.guard_events.push(GuardEvent {
                timestamp: timestamp.to_string(),
                pid: enriched.pid,
                process_name: enriched.process_name.clone(),
                image_path: enriched.image_path.clone(),
                kind: if is_write_op {
                    GuardEventKind::FileWrite
                } else {
                    GuardEventKind::FileAccess
                },
                target: target_path.to_string(),
                remote_ip: None,
                remote_port: None,
                local_port: None,
                value: None,
                detail: format!("ETW Kernel-File {}", operation),
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Toast Rate Limiter (quiet by design)
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct ToastRateLimiter {
    window: Duration,
    max_per_key: usize,
    max_global: usize,
    per_key: HashMap<String, VecDeque<Instant>>,
    global: VecDeque<Instant>,
}

impl ToastRateLimiter {
    pub fn new(window: Duration, max_per_key: usize, max_global: usize) -> Self {
        Self {
            window,
            max_per_key: max_per_key.max(1),
            max_global: max_global.max(1),
            per_key: HashMap::new(),
            global: VecDeque::new(),
        }
    }

    pub fn default_quiet() -> Self {
        // Max 1 toast per (process + title) per 60s, max 6 toasts total per 60s.
        Self::new(Duration::from_secs(60), 1, 6)
    }

    pub fn allow(&mut self, key: &str, now: Instant) -> bool {
        self.prune(now);
        if self.global.len() >= self.max_global {
            return false;
        }
        let q = self.per_key.entry(key.to_string()).or_default();
        if q.len() >= self.max_per_key {
            return false;
        }
        q.push_back(now);
        self.global.push_back(now);
        true
    }

    fn prune(&mut self, now: Instant) {
        while let Some(&front) = self.global.front() {
            if now.saturating_duration_since(front) >= self.window {
                self.global.pop_front();
            } else {
                break;
            }
        }
        self.per_key.retain(|_, q| {
            while let Some(&front) = q.front() {
                if now.saturating_duration_since(front) >= self.window {
                    q.pop_front();
                } else {
                    break;
                }
            }
            !q.is_empty()
        });
    }
}

// ---------------------------------------------------------------------------
// Pure Session Lifecycle State Machine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EtwDesiredState {
    Running,
    NeedsElevation,
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EtwLifecycleAction {
    None,
    CleanupOrphanOnly,
    StartSession { cleanup_orphan_first: bool },
    StopSession,
}

#[derive(Debug)]
pub struct EtwSessionStateMachine {
    pub running: bool,
    pub state: String,
    pub orphan_cleaned_at_startup: bool,
    pub last_event_at: Option<String>,
    pub last_error: Option<String>,
    pub dropped_events: u64,
    event_timestamps: VecDeque<Instant>,
}

impl Default for EtwSessionStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl EtwSessionStateMachine {
    pub fn new() -> Self {
        Self {
            running: false,
            state: "stopped".to_string(),
            orphan_cleaned_at_startup: false,
            last_event_at: None,
            last_error: None,
            dropped_events: 0,
            event_timestamps: VecDeque::new(),
        }
    }

    /// Computes whether the live ETW consumer SHOULD be running for these settings & privilege.
    pub fn desired_state(settings: &AppSettings, is_elevated: bool) -> EtwDesiredState {
        let wants_etw = settings.watch_mode_enabled
            && !settings.watch_paused
            && (settings.watch_behavior_monitoring_enabled || settings.sentry_guard_enabled);
        if !wants_etw {
            EtwDesiredState::Stopped
        } else if !is_elevated {
            EtwDesiredState::NeedsElevation
        } else {
            EtwDesiredState::Running
        }
    }

    /// Reconciles current state against desired state and returns the exact lifecycle action
    /// the controller must take.
    pub fn reconcile(&mut self, settings: &AppSettings, is_elevated: bool) -> EtwLifecycleAction {
        let desired = Self::desired_state(settings, is_elevated);
        let need_orphan_cleanup = !self.orphan_cleaned_at_startup;
        self.orphan_cleaned_at_startup = true;

        match desired {
            EtwDesiredState::Running => {
                if self.running {
                    EtwLifecycleAction::None
                } else {
                    self.state = "starting".to_string();
                    EtwLifecycleAction::StartSession {
                        cleanup_orphan_first: need_orphan_cleanup,
                    }
                }
            }
            EtwDesiredState::NeedsElevation => {
                if self.running {
                    self.running = false;
                    self.state = "needs_elevation".to_string();
                    EtwLifecycleAction::StopSession
                } else {
                    self.state = "needs_elevation".to_string();
                    if need_orphan_cleanup {
                        EtwLifecycleAction::CleanupOrphanOnly
                    } else {
                        EtwLifecycleAction::None
                    }
                }
            }
            EtwDesiredState::Stopped => {
                if self.running {
                    self.running = false;
                    self.state = "stopped".to_string();
                    EtwLifecycleAction::StopSession
                } else {
                    self.state = "stopped".to_string();
                    if need_orphan_cleanup {
                        EtwLifecycleAction::CleanupOrphanOnly
                    } else {
                        EtwLifecycleAction::None
                    }
                }
            }
        }
    }

    pub fn mark_started(&mut self) {
        self.running = true;
        self.state = "running".to_string();
        self.last_error = None;
    }

    pub fn mark_stopped(&mut self) {
        self.running = false;
        if self.state == "running" || self.state == "starting" {
            self.state = "stopped".to_string();
        }
    }

    pub fn mark_error(&mut self, err: impl Into<String>) {
        self.running = false;
        self.state = "error".to_string();
        self.last_error = Some(err.into());
    }

    pub fn record_events(&mut self, count: u64, now: Instant, now_rfc3339: &str) {
        if count == 0 {
            return;
        }
        // Cap individual timestamps stored in the rolling 60s deque to keep memory tiny
        let push_n = count.min(4096);
        for _ in 0..push_n {
            self.event_timestamps.push_back(now);
        }
        self.last_event_at = Some(now_rfc3339.to_string());
        self.prune_window(now);
    }

    pub fn record_dropped(&mut self, count: u64) {
        self.dropped_events = self.dropped_events.saturating_add(count);
    }

    pub fn events_per_minute(&mut self, now: Instant) -> u64 {
        self.prune_window(now);
        self.event_timestamps.len() as u64
    }

    fn prune_window(&mut self, now: Instant) {
        let win = Duration::from_secs(60);
        while let Some(&front) = self.event_timestamps.front() {
            if now.saturating_duration_since(front) >= win {
                self.event_timestamps.pop_front();
            } else {
                break;
            }
        }
    }

    pub fn to_status(&mut self, now: Instant) -> EtwStatus {
        EtwStatus {
            running: self.running,
            state: self.state.clone(),
            session_name: SESSION_NAME.to_string(),
            events_per_minute: self.events_per_minute(now),
            last_event_at: self.last_event_at.clone(),
            last_error: self.last_error.clone(),
            dropped_events: self.dropped_events,
        }
    }
}

// ---------------------------------------------------------------------------
// Batch Evaluation Pipeline (shared by Windows live consumer & tests)
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
pub struct BatchDispatchResult {
    pub detections: Vec<Detection>,
    pub emitted_toasts: Vec<ToastRecord>,
    pub suppressed_toasts: usize,
}

/// Evaluates a mapped ETW batch through Vigil's Lineage, Behavior, and Guard pipelines,
/// and filters emitted toasts through `ToastRateLimiter`.
pub fn dispatch_mapped_batch(
    mut mapped: MappedEtwBatch,
    settings: &AppSettings,
    data_dir: &Path,
    vault_dir: &Path,
    pid_cache: &PidProcessCache,
    rate_limiter: &mut ToastRateLimiter,
    now: Instant,
) -> BatchDispatchResult {
    let mut res = BatchDispatchResult::default();

    // 1. Live lineage spawn / drop recording
    if !mapped.lineage_events.is_empty() {
        let _ = record_runtime_lineage_events(&mut mapped.lineage_events, data_dir);
    }

    // 2. Per-safe-file Behavior monitoring
    if settings.watch_behavior_monitoring_enabled && !mapped.behavior_by_entry.is_empty() {
        if let Ok(store) = AllowlistStore::new(data_dir) {
            if let Ok(mut entries) = store.list() {
                let mut changed = false;
                for entry in &mut entries {
                    if let Some(evs) = mapped.behavior_by_entry.remove(&entry.id) {
                        let first_pid = evs.first().map(|e| e.pid).unwrap_or(0);
                        let loaded_mods = pid_cache
                            .get(first_pid)
                            .map(|p| p.loaded_modules.as_slice())
                            .unwrap_or(&[]);
                        let outcome = evaluate_behavior_events(
                            entry,
                            evs,
                            settings,
                            data_dir,
                            vault_dir,
                            loaded_mods,
                        );
                        if !outcome.learned_new_paths.is_empty() {
                            if let Some(ref prof) = entry.behavior_profile {
                                let _ = store.update_behavior_profile(&entry.id, prof.clone());
                            }
                            changed = true;
                        }
                        if let Some(det) = outcome.detection {
                            res.detections.push(det);
                        }
                        if let Some(toast) = outcome.toast {
                            if should_emit_toast(toast.severity, settings.watch_toast_min_severity) {
                                let key = format!("beh:{}:{}", entry.id, toast.title);
                                if rate_limiter.allow(&key, now) {
                                    res.emitted_toasts.push(toast);
                                } else {
                                    res.suppressed_toasts += 1;
                                }
                            }
                        }
                    }
                }
                let _ = changed;
            }
        }
    }

    // 3. Guard Everything evaluation
    if settings.sentry_guard_enabled && !mapped.guard_events.is_empty() {
        let allowlist = AllowlistStore::new(data_dir)
            .and_then(|s| s.list())
            .unwrap_or_default();
        let outcome = process_guard_events(
            &mapped.guard_events,
            &mapped.guard_processes,
            &allowlist,
            settings,
            data_dir,
            vault_dir,
        );
        res.detections.extend(outcome.detections);
        for toast in outcome.toasts {
            if should_emit_toast(toast.severity, settings.watch_toast_min_severity) {
                let key = format!("guard:{}", toast.title);
                if rate_limiter.allow(&key, now) {
                    res.emitted_toasts.push(toast);
                } else {
                    res.suppressed_toasts += 1;
                }
            }
        }
    }

    if !res.emitted_toasts.is_empty() {
        if let Ok(ts) = ToastHistoryStore::new(data_dir) {
            for t in &res.emitted_toasts {
                let _ = ts.record(t.clone());
            }
        }
    }

    res
}

// ---------------------------------------------------------------------------
// Live ETW Consumer Controller
// ---------------------------------------------------------------------------

pub type ToastCallback = Arc<dyn Fn(ToastRecord) + Send + Sync>;

struct ActiveSessionHandle {
    stop_flag: Arc<AtomicBool>,
    #[cfg(windows)]
    trace: Option<ferrisetw::trace::UserTrace>,
    processor_thread: Option<std::thread::JoinHandle<()>>,
}

pub struct EtwConsumerController {
    sm: Arc<Mutex<EtwSessionStateMachine>>,
    active: Mutex<Option<ActiveSessionHandle>>,
    on_toast: Mutex<Option<ToastCallback>>,
    /// Profile the running session was started with.
    session_profile: Mutex<Option<EtwProfile>>,
}

impl Default for EtwConsumerController {
    fn default() -> Self {
        Self::new()
    }
}

impl EtwConsumerController {
    pub fn new() -> Self {
        Self {
            sm: Arc::new(Mutex::new(EtwSessionStateMachine::new())),
            active: Mutex::new(None),
            on_toast: Mutex::new(None),
            session_profile: Mutex::new(None),
        }
    }

    pub fn set_toast_callback(&self, cb: ToastCallback) {
        if let Ok(mut guard) = self.on_toast.lock() {
            *guard = Some(cb);
        }
    }

    pub fn status(&self) -> EtwStatus {
        let mut sm = self.sm.lock().unwrap();
        sm.to_status(Instant::now())
    }

    /// Reconciles the live ETW consumer with the current `AppSettings`.
    /// Safe to call repeatedly from the background loop or on settings changes.
    pub fn reconcile(&self, settings: &AppSettings, data_dir: &Path, vault_dir: &Path) {
        let elevated = is_process_elevated();
        let wanted = EtwProfile::from_settings(settings);
        let action = {
            let mut sm = self.sm.lock().unwrap();
            sm.reconcile(settings, elevated)
        };

        match action {
            EtwLifecycleAction::None => {
                // Behavior monitoring / Guard Everything changed: restart with the matching providers.
                let current = *self.session_profile.lock().unwrap_or_else(|p| p.into_inner());
                if matches!(EtwSessionStateMachine::desired_state(settings, elevated), EtwDesiredState::Running)
                    && current.is_some_and(|c| c != wanted)
                {
                    self.stop_live_session();
                    self.start_live_session(data_dir.to_path_buf(), vault_dir.to_path_buf(), wanted);
                }
            }
            EtwLifecycleAction::CleanupOrphanOnly => {
                self.stop_orphan_session();
            }
            EtwLifecycleAction::StartSession {
                cleanup_orphan_first,
            } => {
                if cleanup_orphan_first {
                    self.stop_orphan_session();
                }
                self.start_live_session(data_dir.to_path_buf(), vault_dir.to_path_buf(), wanted);
            }
            EtwLifecycleAction::StopSession => {
                self.stop_live_session();
            }
        }
    }

    /// Stops any active session cleanly (call on app quit and when Sentry is turned off).
    pub fn shutdown(&self) {
        self.stop_live_session();
        self.stop_orphan_session();
        if let Ok(mut sm) = self.sm.lock() {
            sm.mark_stopped();
        }
    }

    fn stop_orphan_session(&self) {
        #[cfg(windows)]
        {
            let _ = ferrisetw::trace::stop_trace_by_name(SESSION_NAME);
        }
    }

    fn stop_live_session(&self) {
        let handle = { self.active.lock().unwrap().take() };
        if let Some(mut h) = handle {
            h.stop_flag.store(true, Ordering::SeqCst);
            #[cfg(windows)]
            {
                if let Some(trace) = h.trace.take() {
                    let _ = trace.stop();
                }
                let _ = ferrisetw::trace::stop_trace_by_name(SESSION_NAME);
            }
            if let Some(jh) = h.processor_thread.take() {
                let _ = jh.join();
            }
        }
        if let Ok(mut sm) = self.sm.lock() {
            sm.mark_stopped();
        }
    }

    #[cfg(not(windows))]
    fn start_live_session(&self, _data_dir: PathBuf, _vault_dir: PathBuf, _profile: EtwProfile) {
        if let Ok(mut sm) = self.sm.lock() {
            sm.running = false;
            sm.state = "unsupported_os".to_string();
            sm.last_error = Some(
                "Live ETW tracing runs on Windows 11 (preview uses simulated events).".to_string(),
            );
        }
    }

    #[cfg(windows)]
    fn start_live_session(&self, data_dir: PathBuf, vault_dir: PathBuf, profile: EtwProfile) {
        *self.session_profile.lock().unwrap_or_else(|p| p.into_inner()) = Some(profile);
        use ferrisetw::parser::Parser;
        use ferrisetw::provider::{EventFilter, Provider};
        use ferrisetw::schema_locator::SchemaLocator;
        use ferrisetw::trace::UserTrace;
        use ferrisetw::{EventRecord, GUID};
        use std::net::IpAddr;
        use std::sync::mpsc;

        // Ensure no prior session is still running
        self.stop_live_session();

        let (tx, rx) = mpsc::sync_channel::<RawEtwEvent>(ETW_CHANNEL_CAPACITY);
        let stop_flag = Arc::new(AtomicBool::new(false));
        let sm_for_cb = Arc::clone(&self.sm);

        let send_ev = |tx: &mpsc::SyncSender<RawEtwEvent>,
                       sm: &Arc<Mutex<EtwSessionStateMachine>>,
                       ev: RawEtwEvent| {
            if tx.try_send(ev).is_err() {
                if let Ok(mut s) = sm.lock() {
                    s.record_dropped(1);
                }
            }
        };

        // 1. Microsoft-Windows-Kernel-Process
        let tx_proc = tx.clone();
        let sm_proc = Arc::clone(&sm_for_cb);
        let proc_provider = Provider::by_guid(GUID::from_u128(GUID_KERNEL_PROCESS))
            .any(KW_KERNEL_PROCESS)
            .level(4)
            .add_filter(EventFilter::ByEventIds(KERNEL_PROCESS_EVENT_IDS.to_vec()))
            .add_callback(move |record: &EventRecord, schema_locator: &SchemaLocator| {
                let eid = record.event_id();
                if !KERNEL_PROCESS_EVENT_IDS.contains(&eid) {
                    return;
                }
                let Ok(schema) = schema_locator.event_schema(record) else {
                    return;
                };
                let parser = Parser::create(record, &schema);
                let ts = String::new();
                match eid {
                    1 => {
                        let child_pid: u32 = parser
                            .try_parse("ProcessID")
                            .unwrap_or_else(|_| record.process_id());
                        let parent_pid: u32 = parser
                            .try_parse("ParentProcessID")
                            .unwrap_or_else(|_| record.process_id());
                        let image: String = parser.try_parse("ImageName").unwrap_or_default();
                        let cmd: Option<String> = parser.try_parse("CommandLine").ok();
                        send_ev(
                            &tx_proc,
                            &sm_proc,
                            RawEtwEvent::ProcessStart {
                                timestamp: ts,
                                parent_pid,
                                child_pid,
                                image_path: image,
                                command_line: cmd,
                            },
                        );
                    }
                    2 => {
                        let pid: u32 = parser
                            .try_parse("ProcessID")
                            .unwrap_or_else(|_| record.process_id());
                        send_ev(
                            &tx_proc,
                            &sm_proc,
                            RawEtwEvent::ProcessStop { timestamp: ts, pid },
                        );
                    }
                    5 => {
                        let pid: u32 = parser
                            .try_parse("ProcessID")
                            .unwrap_or_else(|_| record.process_id());
                        if let Ok(image) = parser.try_parse::<String>("ImageName") {
                            send_ev(
                                &tx_proc,
                                &sm_proc,
                                RawEtwEvent::ImageLoad {
                                    timestamp: ts,
                                    pid,
                                    image_path: image,
                                },
                            );
                        }
                    }
                    _ => {}
                }
            })
            .build();

        // 2. Microsoft-Windows-Kernel-File
        let tx_file = tx.clone();
        let sm_file = Arc::clone(&sm_for_cb);
        let file_provider = Provider::by_guid(GUID::from_u128(GUID_KERNEL_FILE))
            .any(profile.file_keywords())
            .level(4)
            .add_filter(EventFilter::ByEventIds(kernel_file_event_ids(profile)))
            .add_callback(move |record: &EventRecord, schema_locator: &SchemaLocator| {
                let eid = record.event_id();
                if !kernel_file_event_wanted(eid, profile) {
                    return;
                }
                let Ok(schema) = schema_locator.event_schema(record) else {
                    return;
                };
                let parser = Parser::create(record, &schema);
                let pid = record.process_id();
                let ts = String::new();
                let file_object: u64 = parser
                    .try_parse::<u64>("FileObject")
                    .or_else(|_| parser.try_parse::<u64>("FileKey"))
                    .unwrap_or(0);
                let file_name: Option<String> = parser
                    .try_parse::<String>("FileName")
                    .or_else(|_| parser.try_parse::<String>("OpenPath"))
                    .ok();

                let raw = match eid {
                    10 | 12 | 30 => {
                        let Some(name) = file_name else { return };
                        RawEtwEvent::FileCreate {
                            timestamp: ts,
                            pid,
                            file_object,
                            file_name: name,
                            // ID 12 (Create) fires for every open. Only ID 30 (CreateNewFile) or a
                            // create disposition that creates, supersedes or overwrites is a real creation.
                            is_new_file: eid == 30
                                || (eid == 12
                                    && parser
                                        .try_parse::<u32>("CreateOptions")
                                        .ok()
                                        .is_some_and(create_options_create_or_overwrite)),
                        }
                    }
                    14 => RawEtwEvent::FileClose { file_object },
                    15 => RawEtwEvent::FileRead {
                        timestamp: ts,
                        pid,
                        file_object,
                        file_name,
                    },
                    16 => RawEtwEvent::FileWrite {
                        timestamp: ts,
                        pid,
                        file_object,
                        file_name,
                    },
                    19 | 27 => RawEtwEvent::FileRename {
                        timestamp: ts,
                        pid,
                        file_object,
                        file_name,
                    },
                    11 | 26 => RawEtwEvent::FileDelete {
                        timestamp: ts,
                        pid,
                        file_object,
                        file_name,
                    },
                    _ => return,
                };
                send_ev(&tx_file, &sm_file, raw);
            })
            .build();

        // 3. Microsoft-Windows-Kernel-Network
        let tx_net = tx.clone();
        let sm_net = Arc::clone(&sm_for_cb);
        let net_provider = Provider::by_guid(GUID::from_u128(GUID_KERNEL_NETWORK))
            .add_filter(EventFilter::ByEventIds(KERNEL_NETWORK_EVENT_IDS.to_vec()))
            .any(KW_KERNEL_NETWORK)
            .level(4)
            .add_callback(move |record: &EventRecord, schema_locator: &SchemaLocator| {
                let eid = record.event_id();
                if !KERNEL_NETWORK_EVENT_IDS.contains(&eid) {
                    return;
                }
                let Ok(schema) = schema_locator.event_schema(record) else {
                    return;
                };
                let parser = Parser::create(record, &schema);
                let pid: u32 = parser
                    .try_parse("PID")
                    .unwrap_or_else(|_| record.process_id());
                let ts = String::new();
                let daddr: Option<String> = parser
                    .try_parse::<IpAddr>("daddr")
                    .map(|ip| ip.to_string())
                    .ok();
                let dport: u16 = parser.try_parse::<u16>("dport").unwrap_or(0);
                let sport: u16 = parser.try_parse::<u16>("sport").unwrap_or(0);
                let proto = if matches!(eid, 42 | 58) { "UDP" } else { "TCP" };

                let raw = match eid {
                    12 | 28 => RawEtwEvent::NetworkConnect {
                        timestamp: ts,
                        pid,
                        remote_ip: daddr.unwrap_or_default(),
                        remote_port: dport,
                        local_port: if sport > 0 { Some(sport) } else { None },
                        protocol: proto.to_string(),
                    },
                    15 | 31 => RawEtwEvent::NetworkAcceptOrListen {
                        timestamp: ts,
                        pid,
                        local_port: sport,
                        remote_ip: daddr,
                        remote_port: if dport > 0 { Some(dport) } else { None },
                        protocol: proto.to_string(),
                    },
                    10 | 26 | 42 | 58 => RawEtwEvent::NetworkSend {
                        timestamp: ts,
                        pid,
                        remote_ip: daddr.unwrap_or_default(),
                        remote_port: dport,
                        protocol: proto.to_string(),
                    },
                    _ => return,
                };
                send_ev(&tx_net, &sm_net, raw);
            })
            .build();

        // 4. Microsoft-Windows-Win32k (best-effort keyboard-hook indicator)
        let tx_w32 = tx;
        let sm_w32 = Arc::clone(&sm_for_cb);
        let win32k_provider = Provider::by_guid(GUID::from_u128(GUID_WIN32K))
            .any(KW_WIN32K_INPUT)
            .level(4)
            .add_callback(move |record: &EventRecord, _schema_locator: &SchemaLocator| {
                // Best-effort hook notification; heuristic in guard.rs remains active as fallback
                let name = record.event_name();
                if name.to_ascii_lowercase().contains("hook") {
                    send_ev(
                        &tx_w32,
                        &sm_w32,
                        RawEtwEvent::KeyboardHook {
                            timestamp: String::new(),
                            pid: record.process_id(),
                            detail: format!("Win32k event {} ({})", record.event_id(), name),
                        },
                    );
                }
            })
            .build();

        let mut builder = UserTrace::new()
            .named(SESSION_NAME.to_string())
            .stop_if_exist(true)
            .isolate_callback_panics()
            .enable(proc_provider)
            .enable(file_provider);
        // Network events are only used by Guard Everything. Win32k is not enabled: its
        // keyboard-hook events were never delivered to this session.
        if profile.network_and_hooks {
            builder = builder.enable(net_provider);
        } else {
            drop(net_provider);
        }

        let started = builder.start_and_process();
        let mut trace = match started {
            Ok(t) => t,
            Err(e) => {
                if let Ok(mut sm) = self.sm.lock() {
                    sm.mark_error(format!("Failed to start ETW session {}: {:?}", SESSION_NAME, e));
                }
                return;
            }
        };

        // Best-effort optional Win32k enable (never fails the session if unavailable)
        let _ = trace.enable_provider(win32k_provider);

        // Spawn batch processor thread
        let stop_for_proc = Arc::clone(&stop_flag);
        let sm_for_proc = Arc::clone(&self.sm);
        let on_toast = self.on_toast.lock().unwrap().clone();
        let processor_thread = std::thread::Builder::new()
            .name("vigil-etw-processor".to_string())
            .spawn(move || {
                let mut file_table = FileObjectTable::with_system_volumes();
                let mut pid_cache = PidProcessCache::with_system_snapshot();
                let mut rate_limiter = ToastRateLimiter::default_quiet();
                let mut batch: Vec<RawEtwEvent> = Vec::with_capacity(ETW_BATCH_MAX);
                let mut cached: Option<(Instant, AppSettings, Vec<AllowlistEntry>, SentryPathIndex)> = None;
                let flush_interval = Duration::from_millis(ETW_BATCH_FLUSH_MS);
                let mut last_flush = Instant::now();

                while !stop_for_proc.load(Ordering::SeqCst) {
                    match rx.recv_timeout(Duration::from_millis(100)) {
                        Ok(ev) => batch.push(ev),
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }

                    if batch.len() >= ETW_BATCH_MAX
                        || (!batch.is_empty() && last_flush.elapsed() >= flush_interval)
                    {
                        let now = Instant::now();
                        let now_rfc = Utc::now().to_rfc3339();
                        // Settings and the allowlist are re-read at most every few seconds
                        // instead of on every batch (each load reads and parses files).
                        let stale = cached
                            .as_ref()
                            .map(|(at, _, _, _)| at.elapsed() >= Duration::from_millis(ETW_CONFIG_CACHE_MS))
                            .unwrap_or(true);
                        if stale {
                            let settings = crate::settings::SettingsStore::new(&data_dir)
                                .and_then(|s| s.load())
                                .unwrap_or_default();
                            let allowlist = AllowlistStore::new(&data_dir)
                                .and_then(|s| s.list())
                                .unwrap_or_default();
                            let index = SentryPathIndex::build(&allowlist, &settings.watch_folders);
                            cached = Some((Instant::now(), settings, allowlist, index));
                        }
                        let (_, settings, allowlist, index) = cached.as_ref().expect("config loaded");
                        for ev in batch.iter_mut() {
                            ev.stamp_if_empty(&now_rfc);
                        }

                        let mapped = map_raw_event_batch_indexed(
                            &batch,
                            &mut file_table,
                            &mut pid_cache,
                            allowlist,
                            settings,
                            index,
                        );
                        if let Ok(mut sm) = sm_for_proc.lock() {
                            sm.record_events(mapped.raw_count, now, &now_rfc);
                        }
                        let dispatched = dispatch_mapped_batch(
                            mapped,
                            &settings,
                            &data_dir,
                            &vault_dir,
                            &pid_cache,
                            &mut rate_limiter,
                            now,
                        );
                        if let Some(ref cb) = on_toast {
                            for t in dispatched.emitted_toasts {
                                cb(t);
                            }
                        }
                        batch.clear();
                        last_flush = Instant::now();
                    }
                }
            })
            .ok();

        if let Ok(mut sm) = self.sm.lock() {
            sm.mark_started();
        }
        *self.active.lock().unwrap() = Some(ActiveSessionHandle {
            stop_flag,
            trace: Some(trace),
            processor_thread,
        });
    }
}

// ---------------------------------------------------------------------------
// Unit Tests (cross-platform: run on Linux & Windows)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::BehaviorProfile;
    use tempfile::tempdir;

    fn sample_volume_map() -> HashMap<String, String> {
        let mut m = HashMap::new();
        m.insert("\\Device\\HarddiskVolume3".to_string(), "C:".to_string());
        m
    }

    fn make_cached_proc(
        pid: u32,
        name: &str,
        image_path: &str,
        trusted_ms: bool,
    ) -> CachedProcess {
        CachedProcess {
            pid,
            parent_pid: Some(4),
            process_name: name.to_string(),
            image_path: image_path.to_string(),
            start_time: Utc::now().to_rfc3339(),
            signature: Some(if trusted_ms {
                AuthenticodeInfo {
                    status: SignatureStatus::Trusted,
                    signer: Some("Microsoft Windows".to_string()),
                    detail: "Signed by Microsoft".to_string(),
                    severity_modifier: -20,
                }
            } else {
                AuthenticodeInfo {
                    status: SignatureStatus::Unsigned,
                    signer: None,
                    detail: "Unsigned".to_string(),
                    severity_modifier: 0,
                }
            }),
            sha256: Some("deadbeef".to_string()),
            image_strings: Some(String::new()),
            loaded_modules: Vec::new(),
        }
    }

    #[test]
    fn file_object_table_resolves_nt_device_paths_and_evicts() {
        let mut table = FileObjectTable::new(16, sample_volume_map());
        let resolved = table.insert(
            0xABCD,
            "\\Device\\HarddiskVolume3\\Users\\April\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data",
        );
        assert_eq!(
            resolved,
            "C:\\Users\\April\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data"
        );
        assert_eq!(table.resolve(0xABCD, None).as_deref(), Some(resolved.as_str()));

        // Close removes mapping
        table.remove(0xABCD);
        assert!(table.resolve(0xABCD, None).is_none());

        // Bounded eviction at capacity 16
        for i in 1..=20u64 {
            table.insert(i, &format!("C:\\Temp\\f{}.txt", i));
        }
        assert_eq!(table.len(), 16);
        assert!(table.resolve(1, None).is_none());
        assert!(table.resolve(20, None).is_some());
    }

    #[test]
    fn pid_cache_seeds_tracks_start_stop_and_lazy_enriches() {
        let dir = tempdir().unwrap();
        let fake_exe = dir.path().join("tool.exe");
        fs::write(&fake_exe, b"MZhello_world_test_binary").unwrap();

        let mut cache = PidProcessCache::new(sample_volume_map());
        cache.seed_from_snapshot(&[ProcInfo {
            pid: 100,
            parent_pid: 4,
            name: "explorer.exe".to_string(),
            image_path: Some("\\Device\\HarddiskVolume3\\Windows\\explorer.exe".to_string()),
            command_line: None,
            started_at: None,
        }]);
        assert_eq!(cache.len(), 1);
        assert_eq!(
            cache.get(100).unwrap().image_path,
            "C:\\Windows\\explorer.exe"
        );

        cache.on_process_start(200, 100, fake_exe.to_str().unwrap(), "2026-12-28T18:00:00Z");
        assert!(cache.get(200).unwrap().sha256.is_none()); // Not hashed on hot path!

        let enriched = cache.get_enriched(200).unwrap();
        assert!(!enriched.sha256.as_deref().unwrap_or("").is_empty());
        assert!(enriched.signature.is_some());

        cache.on_image_load(200, "C:\\Windows\\System32\\ws2_32.dll");
        assert_eq!(cache.get(200).unwrap().loaded_modules.len(), 1);

        cache.on_process_stop(200);
        assert!(cache.get(200).is_none());
    }

    #[test]
    fn early_filter_keeps_sensitive_drops_and_watched_and_drops_noise() {
        let allowlist = vec![AllowlistEntry {
            id: "al-1".to_string(),
            sha256: "abc".to_string(),
            path: Some("C:\\Games\\loader.exe".to_string()),
            file_name: "loader.exe".to_string(),
            reason: "Safe".to_string(),
            added_at: Utc::now().to_rfc3339(),
            baseline: None,
            last_checked_at: None,
            changed_since_baseline: false,
            last_diffs: vec![],
            timeline: vec![],
            behavior_profile: Some(BehaviorProfile {
                allowed_paths: vec!["C:\\Games".to_string()],
                allowed_resource_classes: vec![],
                grace_threshold: 3,
                response_action: None,
                also_stop_process: None,
                learning_until: None,
                learned_paths: vec![],
            }),
            watched: true, match_any_path: false,
        }];

        // Noise: random non-sensitive read by non-watched process -> filtered out
        assert!(!should_keep_file_event(
            "C:\\Windows\\Fonts\\arial.ttf",
            false,
            false,
            &[],
            &allowlist
        ));
        // Sensitive path read -> kept
        assert!(should_keep_file_event(
            "C:\\Users\\April\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data",
            false,
            false,
            &[],
            &allowlist
        ));
        // Executable drop -> kept
        assert!(should_keep_file_event(
            "C:\\Users\\April\\AppData\\Local\\Temp\\payload.exe",
            true,
            false,
            &[],
            &allowlist
        ));
        // Non-watched process reading watched safe file -> filtered out; watched safe file reading anything -> kept
        assert!(should_keep_file_event(
            "C:\\Users\\April\\Documents\\notes.txt",
            false,
            true,
            &[],
            &allowlist
        ));

        // Network filter: Microsoft-signed system binary filtered out, unsigned / Temp kept
        let ms_proc = make_cached_proc(10, "svchost.exe", "C:\\Windows\\System32\\svchost.exe", true);
        let temp_proc = make_cached_proc(20, "rat.exe", "C:\\Users\\April\\AppData\\Local\\Temp\\rat.exe", false);
        assert!(!should_keep_network_event(&ms_proc, false));
        assert!(should_keep_network_event(&temp_proc, false));
    }

    #[test]
    fn event_mapper_routes_spawns_drops_sensitive_reads_network_and_hooks() {
        let mut file_table = FileObjectTable::new(128, sample_volume_map());
        let mut pid_cache = PidProcessCache::new(sample_volume_map());
        pid_cache.insert_for_test(make_cached_proc(
            500,
            "loader.exe",
            "C:\\Users\\April\\Downloads\\loader.exe",
            false,
        ));

        let allowlist = vec![AllowlistEntry {
            id: "entry-loader".to_string(),
            sha256: "deadbeef".to_string(),
            path: Some("C:\\Users\\April\\Downloads\\loader.exe".to_string()),
            file_name: "loader.exe".to_string(),
            reason: "Marked safe".to_string(),
            added_at: Utc::now().to_rfc3339(),
            baseline: None,
            last_checked_at: None,
            changed_since_baseline: false,
            last_diffs: vec![],
            timeline: vec![],
            behavior_profile: None,
            watched: true, match_any_path: false,
        }];

        let mut settings = AppSettings::default();
        settings.watch_mode_enabled = true;
        settings.watch_behavior_monitoring_enabled = true;
        settings.sentry_guard_enabled = true;

        let ts = "2026-12-28T18:05:00Z".to_string();
        let raw = vec![
            // Create FileObject for Chrome Login Data then read by FileObject only
            RawEtwEvent::FileCreate {
                timestamp: ts.clone(),
                pid: 500,
                file_object: 0x1111,
                file_name: "\\Device\\HarddiskVolume3\\Users\\April\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data".to_string(),
                is_new_file: false,
            },
            RawEtwEvent::FileRead {
                timestamp: ts.clone(),
                pid: 500,
                file_object: 0x1111,
                file_name: None,
            },
            // Drop an executable
            RawEtwEvent::FileWrite {
                timestamp: ts.clone(),
                pid: 500,
                file_object: 0x2222,
                file_name: Some("C:\\Users\\April\\AppData\\Local\\Temp\\child.exe".to_string()),
            },
            // Spawn child process
            RawEtwEvent::ProcessStart {
                timestamp: ts.clone(),
                parent_pid: 500,
                child_pid: 501,
                image_path: "C:\\Users\\April\\AppData\\Local\\Temp\\child.exe".to_string(),
                command_line: Some("child.exe --silent".to_string()),
            },
            // Network outbound connect + listen
            RawEtwEvent::NetworkConnect {
                timestamp: ts.clone(),
                pid: 500,
                remote_ip: "185.220.101.4".to_string(),
                remote_port: 4444,
                local_port: Some(51234),
                protocol: "TCP".to_string(),
            },
            RawEtwEvent::NetworkAcceptOrListen {
                timestamp: ts.clone(),
                pid: 500,
                local_port: 9001,
                remote_ip: None,
                remote_port: None,
                protocol: "TCP".to_string(),
            },
            // Keyboard hook
            RawEtwEvent::KeyboardHook {
                timestamp: ts.clone(),
                pid: 500,
                detail: "SetWindowsHookExW".to_string(),
            },
        ];

        let mapped = map_raw_event_batch(&raw, &mut file_table, &mut pid_cache, &allowlist, &settings);

        // Behavior events captured for the watched safe file (read + write + spawn)
        let beh = mapped.behavior_by_entry.get("entry-loader").unwrap();
        assert_eq!(beh.len(), 3);
        assert!(beh.iter().any(|e| e.operation == "Read" && e.private_data_category.is_some()));
        assert!(beh.iter().any(|e| e.operation == "Write" && e.target_path.ends_with("child.exe")));
        assert!(beh.iter().any(|e| e.operation == "ProcessStart" && e.related_pid == Some(501)));

        // Lineage events captured both drop and spawn
        assert_eq!(mapped.lineage_events.len(), 2);

        // Guard events captured sensitive read, drop, child start, connect, listen, keyboard hook
        assert!(mapped.guard_events.iter().any(|e| e.kind == GuardEventKind::FileAccess));
        assert!(mapped.guard_events.iter().any(|e| e.kind == GuardEventKind::FileWrite));
        assert!(mapped.guard_events.iter().any(|e| e.kind == GuardEventKind::NetworkConnect));
        assert!(mapped.guard_events.iter().any(|e| e.kind == GuardEventKind::NetworkListen));
        assert!(mapped.guard_events.iter().any(|e| e.kind == GuardEventKind::KeyboardHook));
    }

    #[test]
    fn session_lifecycle_state_machine_handles_orphan_elevation_toggle_and_epm() {
        let mut sm = EtwSessionStateMachine::new();
        let mut settings = AppSettings::default();

        // Startup with Sentry OFF -> orphan cleanup only
        assert_eq!(sm.reconcile(&settings, false), EtwLifecycleAction::CleanupOrphanOnly);
        assert_eq!(sm.state, "stopped");

        // Second reconcile with Sentry OFF -> no-op
        assert_eq!(sm.reconcile(&settings, false), EtwLifecycleAction::None);

        // Turn on Sentry + Guard without admin -> NeedsElevation (no start)
        settings.watch_mode_enabled = true;
        settings.sentry_guard_enabled = true;
        assert_eq!(sm.reconcile(&settings, false), EtwLifecycleAction::None);
        assert_eq!(sm.state, "needs_elevation");
        assert!(!sm.running);

        // Elevated -> StartSession
        assert_eq!(
            sm.reconcile(&settings, true),
            EtwLifecycleAction::StartSession {
                cleanup_orphan_first: false
            }
        );
        sm.mark_started();
        assert!(sm.running);
        assert_eq!(sm.state, "running");

        // Record events & check rolling 60s events_per_minute
        let t0 = Instant::now();
        sm.record_events(25, t0, "2026-12-28T18:10:00Z");
        assert_eq!(sm.events_per_minute(t0 + Duration::from_secs(10)), 25);
        assert_eq!(sm.events_per_minute(t0 + Duration::from_secs(61)), 0);

        // Pause Sentry -> StopSession
        settings.watch_paused = true;
        assert_eq!(sm.reconcile(&settings, true), EtwLifecycleAction::StopSession);
        sm.mark_stopped();
        assert!(!sm.running);
        assert_eq!(sm.state, "stopped");

        // Error state
        sm.mark_error("ACCESS_DENIED");
        assert_eq!(sm.state, "error");
        assert_eq!(sm.last_error.as_deref(), Some("ACCESS_DENIED"));
    }

    #[test]
    fn toast_rate_limiter_enforces_per_key_and_global_caps() {
        let mut lim = ToastRateLimiter::new(Duration::from_secs(60), 1, 3);
        let t0 = Instant::now();

        assert!(lim.allow("procA:priv", t0));
        // Duplicate key within window blocked
        assert!(!lim.allow("procA:priv", t0 + Duration::from_secs(5)));
        // Different keys allowed up to global cap (3)
        assert!(lim.allow("procB:net", t0 + Duration::from_secs(10)));
        assert!(lim.allow("procC:hook", t0 + Duration::from_secs(15)));
        // Global cap reached
        assert!(!lim.allow("procD:drop", t0 + Duration::from_secs(20)));
        // After window expires, allowed again
        assert!(lim.allow("procA:priv", t0 + Duration::from_secs(65)));
    }

    #[test]
    fn default_sentry_profile_drops_read_write_and_network_events() {
        let mut settings = AppSettings::default();
        settings.watch_behavior_monitoring_enabled = false;
        settings.sentry_guard_enabled = false;
        let p = EtwProfile::from_settings(&settings);
        assert!(!p.file_read_write);
        assert!(!p.network_and_hooks);
        assert_eq!(p.file_keywords() & KW_KERNEL_FILE_READ_WRITE, 0);
        assert_eq!(p.file_keywords() & KW_KERNEL_FILE, KW_KERNEL_FILE);
        let ids = kernel_file_event_ids(p);
        for id in [10, 11, 12, 14, 19, 26, 27, 30] {
            assert!(ids.contains(&id), "missing file event {id}");
            assert!(kernel_file_event_wanted(id, p));
        }
        assert!(!ids.contains(&15) && !ids.contains(&16));
        assert!(!kernel_file_event_wanted(15, p));
        assert!(!kernel_file_event_wanted(16, p));
        assert!(!kernel_file_event_wanted(13, p));
        assert!(!kernel_file_event_wanted(24, p));
        assert_eq!(KERNEL_PROCESS_EVENT_IDS, [1, 2, 5]);
        assert!(!KERNEL_NETWORK_EVENT_IDS.contains(&10));
        assert!(!KERNEL_NETWORK_EVENT_IDS.contains(&26));
    }

    #[test]
    fn behavior_or_guard_restores_read_write_and_guard_restores_network() {
        let mut settings = AppSettings::default();
        settings.watch_behavior_monitoring_enabled = true;
        settings.sentry_guard_enabled = false;
        let p = EtwProfile::from_settings(&settings);
        assert!(p.file_read_write);
        assert!(!p.network_and_hooks);
        assert!(kernel_file_event_wanted(15, p) && kernel_file_event_wanted(16, p));
        assert_ne!(p.file_keywords() & KW_KERNEL_FILE_READ_WRITE, 0);

        settings.watch_behavior_monitoring_enabled = false;
        settings.sentry_guard_enabled = true;
        let g = EtwProfile::from_settings(&settings);
        assert!(g.file_read_write && g.network_and_hooks);
        assert!(kernel_file_event_ids(g).contains(&15));
    }

    fn sample_allowlist_entry() -> AllowlistEntry {
        AllowlistEntry {
            id: "a".into(),
            sha256: "x".into(),
            path: Some("C:/Users/April/Downloads/Loader.exe".into()),
            file_name: "Loader.exe".into(),
            reason: "safe".into(),
            added_at: String::new(),
            baseline: None,
            last_checked_at: None,
            changed_since_baseline: false,
            last_diffs: vec![],
            timeline: vec![],
            behavior_profile: None,
            watched: true,
            match_any_path: false,
        }
    }

    #[test]
    fn path_index_matches_previous_watched_lookup() {
        let allowlist = vec![sample_allowlist_entry()];
        let folders = vec!["C:/Users/April/Downloads".into()];
        let index = SentryPathIndex::build(&allowlist, &folders);
        let img = r"c:\users\april\downloads\loader.exe";
        assert_eq!(
            index.watched_entry(img, &allowlist).map(|e| e.id.as_str()),
            find_watched_allowlist_entry(img, &allowlist).map(|e| e.id.as_str())
        );
        assert!(index.watched_entry(img, &allowlist).is_some());
        assert!(index.watched_entry(r"C:\Windows\notepad.exe", &allowlist).is_none());
        for (path, write) in [
            (r"C:\Users\April\Downloads\notes.txt", true),
            (r"C:\Users\April\Downloads\notes.txt", false),
            (r"C:\Users\April\Documents\notes.txt", true),
            (r"C:\Users\April\Downloads\Loader.exe", true),
        ] {
            assert_eq!(
                should_keep_file_event(path, write, false, &folders, &allowlist),
                should_keep_file_event_indexed(path, write, false, &index),
                "{path} write={write}"
            );
        }
        assert!(should_keep_file_event_indexed(r"C:\Users\April\Downloads\notes.txt", true, false, &index));
    }

    #[test]
    fn empty_timestamp_is_filled_once_per_batch() {
        let mut ev = RawEtwEvent::FileCreate {
            timestamp: String::new(),
            pid: 1,
            file_object: 2,
            file_name: r"C:\a.txt".into(),
            is_new_file: true,
        };
        ev.stamp_if_empty("2026-12-29T00:00:00Z");
        ev.stamp_if_empty("later");
        match ev {
            RawEtwEvent::FileCreate { timestamp, .. } => assert_eq!(timestamp, "2026-12-29T00:00:00Z"),
            _ => panic!("variant"),
        }
    }


    #[test]
    fn create_disposition_distinguishes_opens_from_creation() {
        assert!(!create_options_create_or_overwrite(1 << 24)); // FILE_OPEN
        assert!(!create_options_create_or_overwrite(3 << 24)); // FILE_OPEN_IF
        assert!(create_options_create_or_overwrite(2 << 24)); // FILE_CREATE
        assert!(create_options_create_or_overwrite(0)); // FILE_SUPERSEDE
        assert!(create_options_create_or_overwrite(4 << 24)); // FILE_OVERWRITE
        assert!(create_options_create_or_overwrite(5 << 24)); // FILE_OVERWRITE_IF
    }
}
