//! On-demand, scan-only directory & archive scanner.
//! Supports Quick / Full / Custom scan modes, YARA rule evaluation, Authenticode signature checks,
//! Allowlist suppression, safe Archive inspection (.zip recursive + .7z/.rar listing),
//! and optional Startup/Persistence auditing.
//! No real-time protection, no filesystem watchers, no background daemon, no auto-delete.

use crate::allowlist::AllowlistStore;
use crate::drivers::run_driver_audit;
use crate::hashes::MalwareHashDb;
use crate::memory::run_memory_scan;
use crate::archive::{inspect_archive, is_supported_archive};
use crate::authenticode::{inspect_pe_signature_bytes, verify_authenticode};
use crate::models::{
    AllowlistEntry, ArchiveNotice, CheatHarmReason, ClassificationDetail, ClassificationKind,
    Detection, ScanProgress, ScanRecord, ScanStatus, StartupItem, ThreatVerdict,
};
use crate::quarantine::sha256_hex;
use crate::resources::analyze_resource_access;
use crate::rules::analyze_bytes_with_yara;
use crate::severity::compute_severity_for_verdict;
use crate::startup::run_startup_audit;
use crate::yara::YaraEngine;
use chrono::Utc;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::collections::HashMap;
use std::sync::{mpsc, Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use uuid::Uuid;
use walkdir::WalkDir;

const MAX_INSPECT_FILE_BYTES: u64 = 25 * 1024 * 1024;
/// Protected executables are often larger than the general limit.
const MAX_INSPECT_EXE_BYTES: u64 = 150 * 1024 * 1024;

fn starts_with_mz(path: &Path) -> bool {
    use std::io::Read;
    let mut b = [0u8; 2];
    fs::File::open(path).and_then(|mut f| f.read_exact(&mut b)).is_ok() && &b == b"MZ"
}
const MAX_ARCHIVE_FILE_BYTES: u64 = 200 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub target_paths: Vec<PathBuf>,
    pub exclude_dirs: Vec<PathBuf>,
    pub label: String,
    pub scan_mode: String,
    pub yara_engine: Option<Arc<YaraEngine>>,
    pub allowlist: Vec<AllowlistEntry>,
    pub include_startup_audit: bool,
    pub startup_sandbox_root: Option<PathBuf>,
    /// Memory scan (Full & Custom modes only; ignored for Quick)
    pub include_memory_scan: bool,
    /// Driver audit (Full & Custom modes only; ignored for Quick)
    pub include_driver_audit: bool,
    pub skip_anticheat_processes: bool,
    /// App data directory used for LOLDrivers cache and safe-file re-checks
    pub data_dir: Option<PathBuf>,
}

impl ScanOptions {
    pub fn for_folder(path: impl Into<PathBuf>, exclude_dirs: Vec<PathBuf>) -> Self {
        let p = path.into();
        let label = p.to_string_lossy().to_string();
        Self {
            target_paths: vec![p],
            exclude_dirs,
            label,
            scan_mode: "custom".to_string(),
            yara_engine: None,
            allowlist: Vec::new(),
            include_startup_audit: false,
            startup_sandbox_root: None,
            include_memory_scan: false,
            include_driver_audit: false,
            skip_anticheat_processes: true,
            data_dir: None,
        }
    }
}

/// Folders under the Windows directory that full scans skip: component stores and caches.
const FULL_SCAN_SKIPPED_WINDOWS_DIRS: &[&str] = &[
    "WinSxS", "servicing", "Installer", "assembly", "Microsoft.NET\\assembly", "SoftwareDistribution\\Download",
    "System32\\DriverStore\\FileRepository", "System32\\CatRoot", "System32\\catroot2", "Logs", "Prefetch",
];

pub const FULL_SCAN_SCOPE_NOTE: &str = "All fixed drives, including Program Files. Skips Windows\\WinSxS and other system component stores, System Volume Information, Vigil's own folders, and media and game asset files.";

/// Folders excluded from a full scan for speed.
pub fn full_scan_exclusions(targets: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if cfg!(windows) {
        let windir = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into()));
        out.extend(FULL_SCAN_SKIPPED_WINDOWS_DIRS.iter().map(|d| windir.join(d)));
        for t in targets {
            out.push(t.join("System Volume Information"));
            out.push(t.join("WindowsApps"));
        }
    }
    out
}

/// Bulk media and game data that full-drive scans pass over.
fn is_bulk_asset(path: &Path) -> bool {
    let Some(e) = path.extension().and_then(|e| e.to_str()) else { return false };
    matches!(e.to_ascii_lowercase().as_str(),
        "mp4" | "mkv" | "avi" | "mov" | "webm" | "mp3" | "wav" | "flac" | "ogg" | "wem" | "bnk" | "jpg" | "jpeg"
        | "png" | "gif" | "bmp" | "webp" | "dds" | "tga" | "pak" | "vpk" | "ucas" | "utoc" | "uasset" | "uexp"
        | "ubulk" | "assets" | "ress" | "bundle" | "bsa" | "ba2" | "forge" | "bk2" | "bik" | "ttf" | "otf")
}

/// Full scan targets: every fixed drive.
pub fn default_full_scan_targets() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
        const DRIVE_FIXED: u32 = 3;
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string()).to_ascii_uppercase();
        let mask = unsafe { GetLogicalDrives() };
        let mut out = Vec::new();
        for i in 0..26u8 {
            if mask & (1 << i) == 0 {
                continue;
            }
            let root = format!("{}:\\", (b'A' + i) as char);
            let w: Vec<u16> = root.encode_utf16().chain(Some(0)).collect();
            if unsafe { GetDriveTypeW(w.as_ptr()) } == DRIVE_FIXED {
                if root.starts_with(&drive) { out.insert(0, PathBuf::from(root)) } else { out.push(PathBuf::from(root)) }
            }
        }
        if out.is_empty() {
            out.push(PathBuf::from(format!("{}\\", drive)));
        }
        out
    }
    #[cfg(not(windows))]
    {
        if let Ok(home) = std::env::var("HOME") {
            vec![PathBuf::from(home)]
        } else {
            vec![PathBuf::from("/tmp")]
        }
    }
}

/// Quick Scan targets: Downloads, Desktop, Temp, %AppData%, %LocalAppData%,
/// startup item target binaries, and running process images (user-mode).
pub fn default_quick_scan_targets(sandbox_root: Option<&Path>) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = Vec::new();

    #[cfg(windows)]
    {
        let _ = sandbox_root;
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let p = PathBuf::from(&profile);
            paths.push(p.join("Downloads"));
            paths.push(p.join("Desktop"));
        }
        if let Ok(tmp) = std::env::var("TEMP") {
            paths.push(PathBuf::from(tmp));
        }
        if let Ok(appdata) = std::env::var("APPDATA") {
            paths.push(PathBuf::from(appdata));
        }
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            paths.push(PathBuf::from(local));
        }
        paths.push(PathBuf::from("C:\\Windows\\Temp"));

        // Add running user-mode process image paths (native, no child process)
        for p in crate::lineage::snapshot_processes_light() {
            if let Some(img) = p.image_path {
                paths.push(PathBuf::from(img));
            }
        }
    }

    #[cfg(not(windows))]
    {
        let base = sandbox_root
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| {
                std::env::var("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|_| PathBuf::from("/tmp"))
            });
        for rel in ["Downloads", "Desktop", "AppData/Local/Temp", "AppData"] {
            let cand = base.join(rel);
            if cand.exists() {
                paths.push(cand);
            }
        }
        if paths.is_empty() && base.exists() {
            paths.push(base);
        }
    }

    // Also include existing startup item targets (paths only; no full audit needed here)
    {
        for tp in crate::startup::startup_target_paths(sandbox_root) {
            let pb = PathBuf::from(tp);
            if pb.exists() && !paths.iter().any(|existing| existing == &pb) {
                paths.push(pb);
            }
        }
    }

    // Deduplicate and keep existing paths
    let mut unique = Vec::new();
    for p in paths {
        if p.exists() && !unique.iter().any(|u| u == &p) {
            unique.push(p);
        }
    }
    unique
}

/// Inspect a single regular file on disk (without YARA / allowlist) — backwards-compatible helper.
pub fn scan_single_file(path: &Path) -> Option<Detection> {
    scan_single_file_with_context(path, None, &[]).0
}

/// Inspect a single file with optional YARA engine and allowlist.
/// Returns (Option<Detection>, suppressed: bool).
pub fn scan_single_file_with_context(
    path: &Path,
    yara: Option<&YaraEngine>,
    allowlist: &[AllowlistEntry],
) -> (Option<Detection>, bool) {
    scan_single_file_full(path, yara, None, allowlist)
}

pub fn scan_single_file_full(
    path: &Path,
    yara: Option<&YaraEngine>,
    hash_db: Option<&MalwareHashDb>,
    allowlist: &[AllowlistEntry],
) -> (Option<Detection>, bool) {
    if crate::selfguard::is_own_path(path) {
        return (None, false);
    }
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(_) => return (None, false),
    };
    if !meta.is_file() || meta.len() == 0 {
        return (None, false);
    }
    if meta.len() > MAX_INSPECT_FILE_BYTES && (meta.len() > MAX_INSPECT_EXE_BYTES || !starts_with_mz(path)) {
        return (None, false);
    }

    let data = match fs::read(path) {
        Ok(d) => d,
        Err(_) => return (None, false),
    };

    let sha256 = sha256_hex(&data);
    let path_str = path.to_string_lossy().to_string();
    if AllowlistStore::is_allowlisted(allowlist, &sha256, &path_str) {
        return (None, true);
    }

    // Check bundled/cached offline malware SHA-256 hash database first (O(1))
    let hash_matched = hash_db.map(|db| db.contains_sha256(&sha256)).unwrap_or(false);

    if !hash_matched && crate::selfguard::is_own_image(&data) {
        return (None, false);
    }

    let mut hit = match analyze_bytes_with_yara(path, &data, yara) {
        Some(h) => h,
        None if hash_matched => {
            let reason = CheatHarmReason {
                category: "known_malware_hash".to_string(),
                summary: "known malware SHA-256 hash".to_string(),
                evidence: format!("SHA-256 {} matched bundled active malware hash database", &sha256[..16]),
                severity: "harmful".to_string(),
            };
            crate::rules::AnalysisHit {
                description: format!(
                    "File SHA-256 ({}) matched Vigil's offline active malware hash database.",
                    &sha256[..16]
                ),
                classification: ClassificationDetail {
                    kind: ClassificationKind::Malicious,
                    family: Some("Known Malware (SHA-256 Hash Match)".to_string()),
                    confidence: 98,
                    confidence_band: "Very High".to_string(),
                    matched_indicators: vec![reason.evidence.clone()],
                    yara_rules: vec![],
                },
                behavior_tags: vec![crate::rules::BehaviorTag {
                    tag: "known_malware_hash",
                    risk_points: 95,
                    detail: "Matched known active malware SHA-256 hash list".to_string(),
                }],
                pe_info: None,
                extracted_strings: vec![],
                verdict: ThreatVerdict::Harmful,
                verdict_label: "Harmful (known malware hash)".to_string(),
                harm_reasons: vec![reason],
            }
        }
        None => return (None, false),
    };

    if hash_matched && hit.verdict != ThreatVerdict::Harmful {
        hit.verdict = ThreatVerdict::Harmful;
        hit.verdict_label = "Harmful (known malware hash)".to_string();
        hit.harm_reasons.insert(
            0,
            CheatHarmReason {
                category: "known_malware_hash".to_string(),
                summary: "known malware SHA-256 hash".to_string(),
                evidence: format!("SHA-256 {} matched offline malware hash database", &sha256[..16]),
                severity: "harmful".to_string(),
            },
        );
    }

    let signature = verify_authenticode(path, &data);
    // Store/MSIX package files have no embedded signature; trust them through the package signature.
    let signature = crate::msix::package_signature(path, &data, &signature).unwrap_or(signature);
    if !hash_matched && !crate::rules::survives_trust(&hit, path, &signature) {
        return (None, false);
    }
    crate::rules::apply_context(&mut hit, path, &data, &signature);
    let (severity, severity_reasoning) = compute_severity_for_verdict(
        hit.classification.kind,
        hit.verdict,
        hit.classification.confidence,
        &hit.behavior_tags,
        path,
        &signature,
    );

    let resource_access =
        analyze_resource_access(path, hit.pe_info.as_ref(), &hit.extracted_strings);

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown")
        .to_string();

    (
        Some(Detection {
            id: Uuid::new_v4().to_string(),
            file_path: path_str,
            file_name,
            file_size: meta.len(),
            sha256,
            description: hit.description,
            classification: hit.classification,
            severity,
            severity_reasoning,
            resource_access,
            quarantined: false,
            quarantine_id: None,
            signature,
            archive_path: None,
            allowlisted: false,
            memory_info: None,
            driver_info: None,
            previously_marked_safe: false,
            allowlist_entry_id: None,
            safe_file_diffs: vec![],
            behavior_info: None,
            lineage: None,
            verdict: hit.verdict,
            verdict_label: hit.verdict_label,
            harm_reasons: hit.harm_reasons,
            deletion: None,
        }),
        false,
    )
}

fn scan_archive_file(
    archive_path: &Path,
    yara: Option<&YaraEngine>,
    hash_db: Option<&MalwareHashDb>,
    allowlist: &[AllowlistEntry],
) -> (Vec<Detection>, Vec<ArchiveNotice>, u64) {
    let mut detections = Vec::new();
    let mut suppressed = 0u64;

    let size = fs::metadata(archive_path).map(|m| m.len()).unwrap_or(0);
    if size > MAX_ARCHIVE_FILE_BYTES {
        crate::diag::log(format!("skip (archive too large, {} bytes): {}", size, archive_path.display()));
        return (detections, vec![], 0);
    }

    let data = match fs::read(archive_path) {
        Ok(d) => d,
        Err(_) => return (detections, vec![], 0),
    };

    let archive_sha = sha256_hex(&data);
    let archive_str = archive_path.to_string_lossy().to_string();
    if AllowlistStore::is_allowlisted(allowlist, &archive_sha, &archive_str) {
        return (detections, vec![], 1);
    }

    let extracted = inspect_archive(archive_path, &data);
    for member in extracted.members {
        let member_sha = sha256_hex(&member.bytes);
        if AllowlistStore::is_allowlisted(allowlist, &member_sha, &member.display_path) {
            suppressed += 1;
            continue;
        }
        let inner_path = Path::new(&member.inner_name);
        if let Some(hit) = crate::rules::analyze_in_context(inner_path, archive_path, &member.bytes, yara) {
            let signature = inspect_pe_signature_bytes(&member.bytes);
            let mut hit = hit;
            if !hash_db.map(|db| db.contains_sha256(&member_sha)).unwrap_or(false)
                && !crate::rules::survives_trust(&hit, archive_path, &signature)
            {
                continue;
            }
            crate::rules::apply_context(&mut hit, archive_path, &member.bytes, &signature);
            if hash_db.map(|db| db.contains_sha256(&member_sha)).unwrap_or(false) {
                hit.verdict = ThreatVerdict::Harmful;
                hit.verdict_label = "Harmful (known malware hash)".to_string();
            }
            let (severity, severity_reasoning) = compute_severity_for_verdict(
                hit.classification.kind,
                hit.verdict,
                hit.classification.confidence,
                &hit.behavior_tags,
                archive_path,
                &signature,
            );
            let resource_access =
                analyze_resource_access(archive_path, hit.pe_info.as_ref(), &hit.extracted_strings);
            let file_name = Path::new(&member.inner_name)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&member.inner_name)
                .to_string();

            detections.push(Detection {
                id: Uuid::new_v4().to_string(),
                file_path: member.display_path,
                file_name,
                file_size: member.bytes.len() as u64,
                sha256: member_sha,
                description: format!("{} (detected inside archive)", hit.description),
                classification: hit.classification,
                severity,
                severity_reasoning,
                resource_access,
                quarantined: false,
                quarantine_id: None,
                signature,
                archive_path: Some(archive_str.clone()),
                allowlisted: false,
                memory_info: None,
                driver_info: None,
                previously_marked_safe: false,
                allowlist_entry_id: None,
                safe_file_diffs: vec![],
                behavior_info: None,
                lineage: None,
                verdict: hit.verdict,
                verdict_label: hit.verdict_label,
                harm_reasons: hit.harm_reasons,
                deletion: None,
            });
        }
    }

    (detections, extracted.notices, suppressed)
}

/// Limits and hooks for one scan run.
#[derive(Clone)]
pub struct ScanLimits {
    pub file_timeout: Duration,
    pub phase_timeout: Duration,
    pub workers: usize,
    /// Test hook invoked on the worker before each file is inspected.
    pub before_file: Option<Arc<dyn Fn(&Path) + Send + Sync>>,
}

impl Default for ScanLimits {
    fn default() -> Self {
        let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2);
        Self {
            file_timeout: Duration::from_secs(45),
            phase_timeout: Duration::from_secs(180),
            workers: (cores / 2).clamp(1, 4),
            before_file: None,
        }
    }
}

pub fn run_scan<F>(options: &ScanOptions, cancel_flag: Arc<AtomicBool>, on_progress: F) -> ScanRecord
where
    F: FnMut(ScanProgress),
{
    run_scan_with(&Uuid::new_v4().to_string(), options, cancel_flag, &ScanLimits::default(), on_progress)
}

pub enum Bounded<T> {
    Done(T),
    Cancelled,
    TimedOut,
    Failed,
}

/// Run work on its own thread, giving up on cancel or timeout. Abandoned work is
/// left to finish in the background and its result is discarded.
pub fn run_bounded<T: Send + 'static>(
    cancel: &AtomicBool,
    timeout: Duration,
    mut tick: impl FnMut(),
    work: impl FnOnce() -> T + Send + 'static,
) -> Bounded<T> {
    let (tx, rx) = mpsc::channel();
    if std::thread::Builder::new()
        .name("vigil-phase".into())
        .spawn(move || {
            let _ = tx.send(work());
        })
        .is_err()
    {
        return Bounded::Failed;
    }
    let start = Instant::now();
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Bounded::Cancelled;
        }
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(v) => return Bounded::Done(v),
            Err(mpsc::RecvTimeoutError::Disconnected) => return Bounded::Failed,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if start.elapsed() >= timeout {
                    return Bounded::TimedOut;
                }
                tick();
            }
        }
    }
}

/// Cloud-only placeholders (e.g. OneDrive) would be downloaded if read.
fn is_cloud_placeholder(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const OFFLINE: u32 = 0x1000;
        const RECALL_ON_OPEN: u32 = 0x40000;
        const RECALL_ON_DATA_ACCESS: u32 = 0x400000;
        meta.file_attributes() & (OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS) != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

#[derive(Default)]
struct Queue {
    files: Vec<(PathBuf, u64)>,
    next: usize,
    done: bool,
}

struct Shared {
    queue: Mutex<Queue>,
    ready: Condvar,
    stop: AtomicBool,
}

impl Shared {
    fn q(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn push(&self, batch: &mut Vec<(PathBuf, u64)>) {
        if !batch.is_empty() {
            self.q().files.append(batch);
            self.ready.notify_all();
        }
    }
    fn take(&self) -> Option<(usize, PathBuf)> {
        let mut q = self.q();
        loop {
            if self.stop.load(Ordering::Relaxed) {
                return None;
            }
            if q.next < q.files.len() {
                let i = q.next;
                q.next += 1;
                return Some((i, q.files[i].0.clone()));
            }
            if q.done {
                return None;
            }
            q = self.ready.wait_timeout(q, Duration::from_millis(100)).unwrap_or_else(|e| e.into_inner()).0;
        }
    }
    fn halt(&self) {
        self.stop.store(true, Ordering::Relaxed);
        self.ready.notify_all();
    }
}

fn discover(shared: &Shared, roots: &[PathBuf], exclude: &[PathBuf], skip_assets: bool) {
    let mut batch = Vec::new();
    let mut last = Instant::now();
    let mut cloud = 0u64;
    let mut errors = 0u64;
    let excluded = crate::selfguard::Exclusions::new(exclude);
    'roots: for root in roots {
        if shared.stop.load(Ordering::Relaxed) {
            break;
        }
        // Skip roots already covered by another root (quick scans overlap heavily).
        let covered = roots.iter().any(|o| o != root && root.starts_with(o) && o.is_dir());
        if covered {
            continue;
        }
        for entry in WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| !excluded.contains(e.path()))
        {
            if shared.stop.load(Ordering::Relaxed) {
                break 'roots;
            }
            let entry = match entry {
                Ok(e) => e,
                Err(_) => {
                    errors += 1;
                    continue;
                }
            };
            if !entry.file_type().is_file() || (skip_assets && is_bulk_asset(entry.path())) {
                continue;
            }
            let size = match entry.metadata() {
                Ok(m) => {
                    if is_cloud_placeholder(&m) {
                        cloud += 1;
                        continue;
                    }
                    m.len()
                }
                Err(_) => 0,
            };
            batch.push((entry.into_path(), size));
            if batch.len() >= 256 || last.elapsed() >= Duration::from_millis(50) {
                shared.push(&mut batch);
                last = Instant::now();
            }
        }
    }
    shared.push(&mut batch);
    shared.q().done = true;
    shared.ready.notify_all();
    crate::diag::log(format!(
        "discovery finished: {} files, {} cloud-only skipped, {} unreadable entries",
        shared.q().files.len(), cloud, errors
    ));
}

struct FileResult {
    detections: Vec<Detection>,
    notices: Vec<ArchiveNotice>,
    suppressed: u64,
}

enum Msg {
    Started(usize, PathBuf),
    Finished(usize, usize, PathBuf, Option<FileResult>),
    Exited(usize),
}

struct WorkerCtx {
    shared: Arc<Shared>,
    yara: Option<Arc<YaraEngine>>,
    hashes: Arc<MalwareHashDb>,
    allowlist: Vec<AllowlistEntry>,
    before_file: Option<Arc<dyn Fn(&Path) + Send + Sync>>,
}

fn spawn_worker(id: usize, ctx: Arc<WorkerCtx>, tx: mpsc::Sender<Msg>, retired: Arc<AtomicBool>) -> bool {
    std::thread::Builder::new()
        .name("vigil-worker".into())
        .spawn(move || {
            while !retired.load(Ordering::Relaxed) {
                let Some((idx, path)) = ctx.shared.take() else { break };
                if tx.send(Msg::Started(id, path.clone())).is_err() {
                    return;
                }
                let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    if let Some(h) = &ctx.before_file {
                        h(&path);
                    }
                    let y = ctx.yara.as_deref();
                    if is_supported_archive(&path) {
                        let (detections, notices, suppressed) = scan_archive_file(&path, y, Some(&ctx.hashes), &ctx.allowlist);
                        FileResult { detections, notices, suppressed }
                    } else {
                        let (d, s) = scan_single_file_full(&path, y, Some(&ctx.hashes), &ctx.allowlist);
                        FileResult { detections: d.into_iter().collect(), notices: vec![], suppressed: s as u64 }
                    }
                }))
                .ok();
                if retired.load(Ordering::Relaxed) || tx.send(Msg::Finished(id, idx, path, res)).is_err() {
                    return;
                }
            }
            let _ = tx.send(Msg::Exited(id));
        })
        .is_ok()
}

pub fn run_scan_with<F>(
    scan_id: &str,
    options: &ScanOptions,
    cancel_flag: Arc<AtomicBool>,
    limits: &ScanLimits,
    mut on_progress: F,
) -> ScanRecord
where
    F: FnMut(ScanProgress),
{
    let started_at = Utc::now().to_rfc3339();
    let start = Instant::now();
    crate::diag::log(format!("scan {} start mode={} targets={}", scan_id, options.scan_mode, options.target_paths.len()));
    for t in options.target_paths.iter().take(20) {
        crate::diag::log(format!("  target: {}", t.display()));
    }

    let shared = Arc::new(Shared { queue: Mutex::new(Queue::default()), ready: Condvar::new(), stop: AtomicBool::new(false) });
    let mut cancelled = cancel_flag.load(Ordering::Relaxed);
    let mut files_scanned = 0u64;
    let mut suppressed_count = 0u64;
    let mut threats = 0u64;
    let mut found: Vec<(usize, Detection)> = Vec::new();
    let mut archive_notices: Vec<ArchiveNotice> = Vec::new();
    let mut skipped = 0u64;

    let progress = |phase: &str, scanned: u64, total: Option<u64>, disc: u64, threats: u64, cur: &str, pct: f32| ScanProgress {
        scan_id: scan_id.to_string(),
        target_path: options.label.clone(),
        files_scanned: scanned,
        total_files: total,
        threats_found: threats,
        current_file: cur.to_string(),
        elapsed_ms: start.elapsed().as_millis() as u64,
        percent: pct,
        phase: phase.to_string(),
        files_discovered: disc,
    };

    if !cancelled {
        let (s2, roots, ex) = (shared.clone(), options.target_paths.clone(), options.exclude_dirs.clone());
        let skip_assets = cfg!(windows) && options.scan_mode == "full";
        if std::thread::Builder::new().name("vigil-discover".into()).spawn(move || discover(&s2, &roots, &ex, skip_assets)).is_err() {
            crate::diag::log("error: could not start discovery thread");
            shared.q().done = true;
        }
        let ctx = Arc::new(WorkerCtx {
            shared: shared.clone(),
            yara: options.yara_engine.clone(),
            hashes: MalwareHashDb::shared(options.data_dir.as_deref()),
            allowlist: options.allowlist.clone(),
            before_file: limits.before_file.clone(),
        });
        let (tx, rx) = mpsc::channel::<Msg>();
        // worker id -> (retire flag, current job)
        let mut workers: HashMap<usize, (Arc<AtomicBool>, Option<(Instant, PathBuf)>)> = HashMap::new();
        let mut next_id = 0usize;
        let mut abandoned = 0usize;
        let mut launch = |workers: &mut HashMap<usize, (Arc<AtomicBool>, Option<(Instant, PathBuf)>)>| {
            let flag = Arc::new(AtomicBool::new(false));
            if spawn_worker(next_id, ctx.clone(), tx.clone(), flag.clone()) {
                workers.insert(next_id, (flag, None));
            }
            next_id += 1;
        };
        for _ in 0..limits.workers.max(1) {
            launch(&mut workers);
        }
        if workers.is_empty() {
            crate::diag::log("error: could not start scan workers");
        }

        let mut last_emit = Instant::now();
        let mut last_log = Instant::now();
        let mut last_activity = Instant::now();
        let mut current = String::new();
        let mut best_pct = 0f32;
        while !workers.is_empty() {
            if cancel_flag.load(Ordering::Relaxed) {
                cancelled = true;
                break;
            }
            let mut emit = false;
            match rx.recv_timeout(Duration::from_millis(50)) {
                Ok(Msg::Started(id, p)) => {
                    if let Some(w) = workers.get_mut(&id) {
                        w.1 = Some((Instant::now(), p));
                    }
                    last_activity = Instant::now();
                }
                Ok(Msg::Finished(id, idx, p, res)) => {
                    if let Some(w) = workers.get_mut(&id) {
                        w.1 = None;
                        last_activity = Instant::now();
                        files_scanned += 1;
                        current = p.to_string_lossy().to_string();
                        emit = true;
                        match res {
                            Some(r) => {
                                threats += r.detections.len() as u64;
                                found.extend(r.detections.into_iter().map(|d| (idx, d)));
                                archive_notices.extend(r.notices);
                                suppressed_count += r.suppressed;
                            }
                            None => {
                                skipped += 1;
                                crate::diag::log(format!("skip (error while inspecting): {}", current));
                            }
                        }
                    }
                }
                Ok(Msg::Exited(id)) => {
                    workers.remove(&id);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }

            let stuck: Vec<usize> = workers
                .iter()
                .filter(|(_, w)| w.1.as_ref().map(|(t, _)| t.elapsed() >= limits.file_timeout).unwrap_or(false))
                .map(|(id, _)| *id)
                .collect();
            for id in stuck {
                if let Some((flag, Some((_, p)))) = workers.remove(&id) {
                    flag.store(true, Ordering::Relaxed);
                    files_scanned += 1;
                    skipped += 1;
                    abandoned += 1;
                    last_activity = Instant::now();
                    crate::diag::log(format!("skip (timed out after {:?}): {}", limits.file_timeout, p.display()));
                    if abandoned <= 16 {
                        launch(&mut workers);
                    } else {
                        crate::diag::log("too many timed-out files; not replacing worker");
                    }
                }
            }

            let (disc, done, idle) = {
                let q = shared.q();
                (q.files.len() as u64, q.done, q.next >= q.files.len())
            };
            if !done && idle && last_activity.elapsed() >= limits.phase_timeout {
                crate::diag::log("discovery stalled; continuing with files found so far");
                shared.q().done = true;
                shared.ready.notify_all();
            }
            if emit || last_emit.elapsed() >= Duration::from_millis(200) {
                last_emit = Instant::now();
                let pct = if disc > 0 { files_scanned as f32 / disc as f32 * 100.0 } else { 0.0 };
                best_pct = if done { pct.min(100.0) } else { best_pct.max(pct.min(95.0)) };
                let shown = if emit || !current.is_empty() && workers.values().all(|w| w.1.is_none()) {
                    current.clone()
                } else {
                    workers.values().find_map(|w| w.1.as_ref().map(|(_, p)| p.to_string_lossy().to_string())).unwrap_or_else(|| current.clone())
                };
                let phase = if disc == 0 && !done { "Finding files" } else { "Scanning files" };
                on_progress(progress(phase, files_scanned, done.then_some(disc), disc, threats, &shown, best_pct));
            }
            if last_log.elapsed() >= Duration::from_secs(15) {
                last_log = Instant::now();
                crate::diag::log(format!("progress: {} of {} files, {} threats, at {}", files_scanned, disc, threats, current));
            }
        }
    }
    shared.halt();
    cancelled |= cancel_flag.load(Ordering::Relaxed);
    let total = shared.q().files.len() as u64;
    crate::diag::log(format!(
        "files done: {} scanned of {}, {} skipped, {} threats, {} ms{}",
        files_scanned, total, skipped, threats, start.elapsed().as_millis(), if cancelled { " (cancelled)" } else { "" }
    ));
    if total == 0 && !cancelled {
        on_progress(progress("Scanning files", 0, Some(0), 0, 0, "", 100.0));
    }

    found.sort_by_key(|(i, _)| *i);
    let mut detections: Vec<Detection> = found.into_iter().map(|(_, d)| d).collect();

    // Runs one post-processing phase with a timeout and immediate cancellation.
    macro_rules! phase {
        ($name:expr, $work:expr) => {{
            if cancelled || cancel_flag.load(Ordering::Relaxed) {
                cancelled = true;
                None
            } else {
                let t = Instant::now();
                let n = detections.len() as u64;
                crate::diag::log(format!("phase: {}", $name));
                on_progress(progress($name, files_scanned, Some(total), total, n, "", 99.0));
                let mut last = Instant::now();
                let r = run_bounded(&cancel_flag, limits.phase_timeout, || {
                    if last.elapsed() >= Duration::from_millis(200) {
                        last = Instant::now();
                        on_progress(progress($name, files_scanned, Some(total), total, n, "", 99.0));
                    }
                }, $work);
                match r {
                    Bounded::Done(v) => {
                        crate::diag::log(format!("phase done: {} ({} ms)", $name, t.elapsed().as_millis()));
                        Some(v)
                    }
                    Bounded::Cancelled => { cancelled = true; None }
                    Bounded::TimedOut => { crate::diag::log(format!("phase skipped (timeout): {}", $name)); None }
                    Bounded::Failed => { crate::diag::log(format!("phase failed: {}", $name)); None }
                }
            }
        }};
    }

    let mut startup_audit: Vec<StartupItem> = Vec::new();
    if options.include_startup_audit {
        let root = options.startup_sandbox_root.clone();
        startup_audit = phase!("Checking startup items", move || run_startup_audit(root.as_deref())).unwrap_or_default();
    }

    // Full & Custom only: user-mode Memory Scan & Driver Audit (Quick stays fast)
    let is_quick = options.scan_mode.eq_ignore_ascii_case("quick");
    let mut memory_summary = None;
    let mut active_process_paths: Vec<String> = Vec::new();
    if !is_quick && options.include_memory_scan {
        let (skip, y, root) = (options.skip_anticheat_processes, options.yara_engine.clone(), options.startup_sandbox_root.clone());
        if let Some((mut d, summary, imgs)) = phase!("Scanning memory", move || run_memory_scan(skip, y.as_deref(), root.as_deref())) {
            detections.append(&mut d);
            memory_summary = Some(summary);
            active_process_paths = imgs;
        }
    }

    let mut driver_audit = Vec::new();
    if !is_quick && options.include_driver_audit {
        let (dd, root) = (options.data_dir.clone(), options.startup_sandbox_root.clone());
        if let Some((items, mut d)) = phase!("Auditing drivers", move || run_driver_audit(dd.as_deref(), root.as_deref())) {
            driver_audit = items;
            detections.append(&mut d);
        }
    }

    // Safe-file re-checks run during EVERY scan (Quick, Full, Custom)
    let mut safe_files_changed = 0u32;
    if let Some(ddir) = options.data_dir.clone() {
        let (y, sa) = (options.yara_engine.clone(), startup_audit.clone());
        let r = phase!("Re-checking safe files", move || {
            AllowlistStore::new(&ddir).and_then(|s| s.recheck_all(y.as_deref(), &sa, &active_process_paths)).map_err(|e| e.to_string())
        });
        match r {
            Some(Ok(mut d)) => {
                safe_files_changed = d.len() as u32;
                detections.append(&mut d);
            }
            Some(Err(e)) => crate::diag::log(format!("error re-checking safe files: {}", e)),
            None => {}
        }
    }

    // Family Tree (lineage): observational only.
    if !detections.is_empty() {
        let mut d = detections.clone();
        let sizes: std::collections::HashSet<u64> = d.iter().map(|x| x.file_size).collect();
        let inventory: Vec<(PathBuf, u64)> = shared.q().files.iter().filter(|(_, s)| sizes.contains(s)).cloned().collect();
        let (sa, root, dd) = (startup_audit.clone(), options.startup_sandbox_root.clone(), options.data_dir.clone());
        if let Some(d) = phase!("Building family tree", move || {
            crate::lineage::attach_lineage(&mut d, &inventory, &sa, root.as_deref(), dd.as_deref());
            d
        }) {
            detections = d;
        }
    }

    detections.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.classification.confidence.cmp(&a.classification.confidence))
    });
    if !cancelled {
        on_progress(progress("Finishing", files_scanned, Some(total), total, detections.len() as u64, "", 100.0));
    }

    ScanRecord {
        id: scan_id.to_string(),
        started_at,
        completed_at: Utc::now().to_rfc3339(),
        target_path: options.label.clone(),
        scan_mode: options.scan_mode.clone(),
        files_scanned,
        threats_found: detections.len() as u64,
        suppressed_count,
        duration_ms: start.elapsed().as_millis() as u64,
        status: if cancelled { ScanStatus::Cancelled } else { ScanStatus::Completed },
        detections,
        startup_audit,
        archive_notices,
        memory_summary,
        driver_audit,
        safe_files_changed,
    }
}
