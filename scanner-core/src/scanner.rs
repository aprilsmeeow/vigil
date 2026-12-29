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
use std::sync::Arc;
use std::time::Instant;
use uuid::Uuid;
use walkdir::WalkDir;

const MAX_INSPECT_FILE_BYTES: u64 = 25 * 1024 * 1024;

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

/// Default scan targets for Windows 11 25H2 Full System Scan (user-mode accessible areas).
pub fn default_full_scan_targets() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        let candidates = [
            PathBuf::from("C:\\Users"),
            PathBuf::from("C:\\ProgramData"),
            PathBuf::from("C:\\Windows\\Temp"),
        ];
        candidates.into_iter().filter(|p| p.exists()).collect()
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

        // Add running user-mode process image paths
        if let Ok(out) = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Get-Process | Where-Object { $_.Path } | Select-Object -ExpandProperty Path -Unique",
            ])
            .output()
        {
            if out.status.success() {
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    let t = line.trim();
                    if !t.is_empty() {
                        paths.push(PathBuf::from(t));
                    }
                }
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

    // Also include existing startup item targets
    for item in run_startup_audit(sandbox_root) {
        if let Some(tp) = item.target_path {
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

fn is_excluded(path: &Path, exclude_dirs: &[PathBuf]) -> bool {
    exclude_dirs.iter().any(|ex| path.starts_with(ex))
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
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(_) => return (None, false),
    };
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_INSPECT_FILE_BYTES {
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
        if let Some(hit) = analyze_bytes_with_yara(inner_path, &member.bytes, yara) {
            let signature = inspect_pe_signature_bytes(&member.bytes);
            let mut hit = hit;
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
            });
        }
    }

    (detections, extracted.notices, suppressed)
}

pub fn run_scan<F>(
    options: &ScanOptions,
    cancel_flag: Arc<AtomicBool>,
    mut on_progress: F,
) -> ScanRecord
where
    F: FnMut(ScanProgress),
{
    let scan_id = Uuid::new_v4().to_string();
    let started_at = Utc::now().to_rfc3339();
    let start_instant = Instant::now();

    let mut candidate_files: Vec<PathBuf> = Vec::new();
    for root in &options.target_paths {
        if cancel_flag.load(Ordering::Relaxed) {
            break;
        }
        if root.is_file() {
            if !is_excluded(root, &options.exclude_dirs) {
                candidate_files.push(root.clone());
            }
            continue;
        }
        for entry in WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| !is_excluded(e.path(), &options.exclude_dirs))
            .flatten()
        {
            if cancel_flag.load(Ordering::Relaxed) {
                break;
            }
            if entry.file_type().is_file() {
                candidate_files.push(entry.into_path());
            }
        }
    }

    // Inventory (path, size) for Family Tree self-copy correlation (hash only same-size files)
    let lineage_inventory: Vec<(PathBuf, u64)> = candidate_files
        .iter()
        .filter_map(|p| fs::metadata(p).ok().map(|m| (p.clone(), m.len())))
        .collect();

    let total_files = candidate_files.len() as u64;
    let mut files_scanned: u64 = 0;
    let mut suppressed_count: u64 = 0;
    let mut detections: Vec<Detection> = Vec::new();
    let mut archive_notices: Vec<ArchiveNotice> = Vec::new();
    let mut cancelled = cancel_flag.load(Ordering::Relaxed);
    let yara_ref = options.yara_engine.as_deref();
    let hash_db = MalwareHashDb::load(options.data_dir.as_deref());

    for file_path in candidate_files {
        if cancel_flag.load(Ordering::Relaxed) {
            cancelled = true;
            break;
        }

        if is_supported_archive(&file_path) {
            let (mut arch_dets, mut notices, sup) =
                scan_archive_file(&file_path, yara_ref, Some(&hash_db), &options.allowlist);
            detections.append(&mut arch_dets);
            archive_notices.append(&mut notices);
            suppressed_count += sup;
        } else {
            let (det_opt, sup) =
                scan_single_file_full(&file_path, yara_ref, Some(&hash_db), &options.allowlist);
            if sup {
                suppressed_count += 1;
            }
            if let Some(det) = det_opt {
                detections.push(det);
            }
        }

        files_scanned += 1;
        let percent = if total_files > 0 {
            ((files_scanned as f32) / (total_files as f32) * 100.0).min(100.0)
        } else {
            100.0
        };

        on_progress(ScanProgress {
            scan_id: scan_id.clone(),
            target_path: options.label.clone(),
            files_scanned,
            total_files: Some(total_files),
            threats_found: detections.len() as u64,
            current_file: file_path.to_string_lossy().to_string(),
            elapsed_ms: start_instant.elapsed().as_millis() as u64,
            percent,
        });
    }

    if total_files == 0 && !cancelled {
        on_progress(ScanProgress {
            scan_id: scan_id.clone(),
            target_path: options.label.clone(),
            files_scanned: 0,
            total_files: Some(0),
            threats_found: 0,
            current_file: String::new(),
            elapsed_ms: start_instant.elapsed().as_millis() as u64,
            percent: 100.0,
        });
    }

    let startup_audit: Vec<StartupItem> = if options.include_startup_audit && !cancelled {
        run_startup_audit(options.startup_sandbox_root.as_deref())
    } else {
        Vec::new()
    };

    // Full & Custom only: user-mode Memory Scan & Driver Audit (Quick stays fast)
    let is_quick = options.scan_mode.eq_ignore_ascii_case("quick");
    let mut memory_summary = None;
    let mut active_process_paths: Vec<String> = Vec::new();
    if !cancelled && !is_quick && options.include_memory_scan {
        let (mut mem_dets, summary, active_imgs) = run_memory_scan(
            options.skip_anticheat_processes,
            yara_ref,
            options.startup_sandbox_root.as_deref(),
        );
        detections.append(&mut mem_dets);
        memory_summary = Some(summary);
        active_process_paths = active_imgs;
    }

    let mut driver_audit = Vec::new();
    if !cancelled && !is_quick && options.include_driver_audit {
        let (items, mut drv_dets) = run_driver_audit(
            options.data_dir.as_deref(),
            options.startup_sandbox_root.as_deref(),
        );
        driver_audit = items;
        detections.append(&mut drv_dets);
    }

    // Safe-file re-checks run during EVERY scan (Quick, Full, Custom)
    let mut safe_files_changed = 0u32;
    if !cancelled {
        if let Some(ref ddir) = options.data_dir {
            if let Ok(al_store) = AllowlistStore::new(ddir) {
                if let Ok(mut drift_dets) =
                    al_store.recheck_all(yara_ref, &startup_audit, &active_process_paths)
                {
                    safe_files_changed = drift_dets.len() as u32;
                    detections.append(&mut drift_dets);
                }
            }
        }
    }

    // Family Tree (lineage): embedded payloads, self-copies, dropped siblings, persistence links,
    // process snapshot (read-only) and Watch-mode ETW spawn/drop edges. Observational only.
    if !cancelled {
        crate::lineage::attach_lineage(
            &mut detections,
            &lineage_inventory,
            &startup_audit,
            options.startup_sandbox_root.as_deref(),
            options.data_dir.as_deref(),
        );
    }

    detections.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.classification.confidence.cmp(&a.classification.confidence))
    });

    let duration_ms = start_instant.elapsed().as_millis() as u64;
    let completed_at = Utc::now().to_rfc3339();

    ScanRecord {
        id: scan_id,
        started_at,
        completed_at,
        target_path: options.label.clone(),
        scan_mode: options.scan_mode.clone(),
        files_scanned,
        threats_found: detections.len() as u64,
        suppressed_count,
        duration_ms,
        status: if cancelled {
            ScanStatus::Cancelled
        } else {
            ScanStatus::Completed
        },
        detections,
        startup_audit,
        archive_notices,
        memory_summary,
        driver_audit,
        safe_files_changed,
    }
}
