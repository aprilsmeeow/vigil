//! Persisted Allowlist / Safe-File Manager with Scan-Time Baseline & Drift Re-Checks.
//! Captures a rich baseline when a file is marked safe and compares all 8 drift conditions
//! during every subsequent scan (or when Sentry detects a change to an allowlisted file).
//! Never auto-deletes and never automatically removes an entry from the allowlist.

use crate::authenticode::verify_authenticode;
use crate::behavior::{default_behavior_profile, enable_learning_window};
use crate::models::{
    AllowlistEntry, AuthenticodeInfo, ClassificationDetail, ClassificationKind, Detection,
    ResourceAccessReport, ResourceCapability, SafeFileBaseline, SafeFileFieldDiff,
    SafeFileSnapshot, SignatureStatus, StartupItem, ThreatVerdict,
};
use crate::quarantine::sha256_hex;
use crate::resources::analyze_resource_access;
use crate::rules::{analyze_bytes_with_yara, BehaviorTag};
use crate::severity::compute_severity_with_signature;
use crate::yara::YaraEngine;
use chrono::{DateTime, Utc};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use thiserror::Error;
use uuid::Uuid;

const ALLOWLIST_FILE: &str = "allowlist.json";

#[derive(Debug, Error)]
pub enum AllowlistError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Allowlist entry not found: {0}")]
    NotFound(String),
}

fn fmt_time(st: SystemTime) -> String {
    let dt: DateTime<Utc> = st.into();
    dt.to_rfc3339()
}

fn read_zone_identifier(path: &Path) -> Option<String> {
    #[cfg(windows)]
    {
        let ads = format!("{}:Zone.Identifier", path.to_string_lossy());
        fs::read_to_string(&ads).ok().map(|s| s.trim().to_string())
    }
    #[cfg(not(windows))]
    {
        // Support sidecar .zone file in non-Windows tests/previews
        let sidecar = PathBuf::from(format!("{}.zone", path.to_string_lossy()));
        fs::read_to_string(sidecar).ok().map(|s| s.trim().to_string())
    }
}

fn read_prefetch_info(path: &Path) -> (Option<u32>, Option<String>) {
    #[cfg(windows)]
    {
        if let Some(fname) = path.file_name().and_then(|n| n.to_str()) {
            let prefix = format!("{}-", fname.to_ascii_uppercase());
            if let Ok(entries) = fs::read_dir("C:\\Windows\\Prefetch") {
                for entry in entries.flatten() {
                    if let Some(name) = entry.file_name().to_str() {
                        if name.to_ascii_uppercase().starts_with(&prefix) && name.ends_with(".pf") {
                            let last_run = entry
                                .metadata()
                                .ok()
                                .and_then(|m| m.modified().ok())
                                .map(fmt_time);
                            // Count matching prefetch files as readable run-count proxy when header is compressed
                            return (Some(1), last_run);
                        }
                    }
                }
            }
        }
        (None, None)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        (None, None)
    }
}

/// Capture a complete scan-time baseline for a file on disk.
pub fn capture_baseline(
    path: &Path,
    yara: Option<&YaraEngine>,
    startup_items: &[StartupItem],
) -> Option<SafeFileBaseline> {
    let meta = fs::metadata(path).ok()?;
    let bytes = fs::read(path).ok()?;
    let sha256 = sha256_hex(&bytes);
    let mtime = meta.modified().ok().map(fmt_time);
    // Read atime after our own read so capturing a baseline doesn't itself look like drift.
    let last_accessed = fs::metadata(path).ok().and_then(|m| m.accessed().ok()).or(meta.accessed().ok()).map(fmt_time);
    let zone_identifier = read_zone_identifier(path);

    let hit = analyze_bytes_with_yara(path, &bytes, yara);
    let pe_info = hit.as_ref().and_then(|h| h.pe_info.as_ref());
    let strings: Vec<String> = hit
        .as_ref()
        .map(|h| h.extracted_strings.clone())
        .unwrap_or_default();

    let res_report = analyze_resource_access(path, pe_info, &strings);
    let mut caps: BTreeSet<String> = BTreeSet::new();
    for c in &res_report.can_access {
        caps.insert(format!("{}: {}", c.category, c.resource));
    }

    let sig = verify_authenticode(path, &bytes);
    let mut yara_rules: BTreeSet<String> = BTreeSet::new();
    if let Some(ref h) = hit {
        for yr in &h.classification.yara_rules {
            yara_rules.insert(yr.clone());
        }
    }

    let path_str = path.to_string_lossy().to_string();
    let startup_sources: Vec<String> = startup_items
        .iter()
        .filter(|s| {
            s.target_path
                .as_deref()
                .map(|tp| tp.eq_ignore_ascii_case(&path_str))
                .unwrap_or(false)
        })
        .map(|s| format!("{} ({})", s.name, s.source))
        .collect();

    let (prefetch_run_count, prefetch_last_run) = read_prefetch_info(path);

    Some(SafeFileBaseline {
        sha256,
        file_size: meta.len(),
        mtime,
        last_accessed,
        zone_identifier,
        capabilities: caps.into_iter().collect(),
        signature_status: sig.status,
        signer: sig.signer,
        yara_rules: yara_rules.into_iter().collect(),
        in_startup: !startup_sources.is_empty(),
        startup_sources,
        prefetch_run_count,
        prefetch_last_run,
        captured_at: Utc::now().to_rfc3339(),
    })
}

/// Pure comparison of a stored baseline against a newly observed state across all 8 drift fields.
pub fn diff_safe_file_baseline(
    baseline: &SafeFileBaseline,
    current: &SafeFileBaseline,
    is_running_or_flagged_in_memory: bool,
    memory_note: Option<&str>,
) -> Vec<SafeFileFieldDiff> {
    let mut diffs = Vec::new();

    // 1. Hash changed
    if !baseline.sha256.eq_ignore_ascii_case(&current.sha256) {
        diffs.push(SafeFileFieldDiff {
            field: "SHA-256 Hash".to_string(),
            baseline_value: baseline.sha256.chars().take(16).collect(),
            current_value: current.sha256.chars().take(16).collect(),
            detail: "File contents changed since it was marked safe".to_string(),
        });
    }

    // 2. New capabilities or imports appeared
    let base_caps: BTreeSet<&str> = baseline.capabilities.iter().map(|s| s.as_str()).collect();
    let new_caps: Vec<String> = current
        .capabilities
        .iter()
        .filter(|c| !base_caps.contains(c.as_str()))
        .cloned()
        .collect();
    if !new_caps.is_empty() {
        diffs.push(SafeFileFieldDiff {
            field: "Capabilities / Imports".to_string(),
            baseline_value: format!("{} capability(ies)", baseline.capabilities.len()),
            current_value: format!("+{} new: {}", new_caps.len(), new_caps.join(", ")),
            detail: "New static API capabilities or imports appeared".to_string(),
        });
    }

    // 3. New YARA or signature hits
    let base_yara: BTreeSet<&str> = baseline.yara_rules.iter().map(|s| s.as_str()).collect();
    let new_yara: Vec<String> = current
        .yara_rules
        .iter()
        .filter(|y| !base_yara.contains(y.as_str()))
        .cloned()
        .collect();
    if !new_yara.is_empty() {
        diffs.push(SafeFileFieldDiff {
            field: "YARA / Signature Hits".to_string(),
            baseline_value: if baseline.yara_rules.is_empty() {
                "None".to_string()
            } else {
                baseline.yara_rules.join(", ")
            },
            current_value: new_yara.join(", "),
            detail: "New YARA or static signature rule matched this file".to_string(),
        });
    }

    // 4. Authenticode signature became invalid or was removed
    let sig_degraded = matches!(
        (baseline.signature_status, current.signature_status),
        (
            SignatureStatus::Trusted | SignatureStatus::SignedUnverified,
            SignatureStatus::Unsigned | SignatureStatus::Invalid
        )
    ) || (baseline.signature_status != SignatureStatus::Invalid
        && current.signature_status == SignatureStatus::Invalid);
    if sig_degraded {
        diffs.push(SafeFileFieldDiff {
            field: "Authenticode Signature".to_string(),
            baseline_value: format!("{:?}", baseline.signature_status),
            current_value: format!("{:?}", current.signature_status),
            detail: "Authenticode signature was removed or became invalid".to_string(),
        });
    }

    // 5. Appeared in startup / persistence entries
    if (!baseline.in_startup && current.in_startup)
        || current
            .startup_sources
            .iter()
            .any(|s| !baseline.startup_sources.contains(s))
    {
        diffs.push(SafeFileFieldDiff {
            field: "Startup / Persistence".to_string(),
            baseline_value: if baseline.startup_sources.is_empty() {
                "Not in startup".to_string()
            } else {
                baseline.startup_sources.join("; ")
            },
            current_value: current.startup_sources.join("; "),
            detail: "File now appears in Windows startup or persistence entries".to_string(),
        });
    }

    // 6. Running / loaded in a process or tied to a flagged memory region
    if is_running_or_flagged_in_memory {
        diffs.push(SafeFileFieldDiff {
            field: "Active Process / Memory".to_string(),
            baseline_value: "Not observed running".to_string(),
            current_value: memory_note
                .unwrap_or("Observed running/loaded in a live process or flagged memory region")
                .to_string(),
            detail: "Safe file is currently active in process memory".to_string(),
        });
    }

    // 7. Prefetch run count increased
    if let Some(cur_cnt) = current.prefetch_run_count {
        let base_cnt = baseline.prefetch_run_count.unwrap_or(0);
        if cur_cnt > base_cnt {
            diffs.push(SafeFileFieldDiff {
                field: "Prefetch Run Count".to_string(),
                baseline_value: base_cnt.to_string(),
                current_value: cur_cnt.to_string(),
                detail: "Windows Prefetch indicates this file executed since the baseline was captured"
                    .to_string(),
            });
        }
    }

    // 8. Last-access time or Zone.Identifier changed
    if baseline.zone_identifier != current.zone_identifier {
        diffs.push(SafeFileFieldDiff {
            field: "Zone.Identifier (MOTW)".to_string(),
            baseline_value: baseline
                .zone_identifier
                .clone()
                .unwrap_or_else(|| "None".to_string()),
            current_value: current
                .zone_identifier
                .clone()
                .unwrap_or_else(|| "None".to_string()),
            detail: "Mark-of-the-Web download origin metadata changed".to_string(),
        });
    } else if baseline.last_accessed.is_some()
        && current.last_accessed.is_some()
        && baseline.last_accessed != current.last_accessed
    {
        diffs.push(SafeFileFieldDiff {
            field: "Last Access Time".to_string(),
            baseline_value: baseline.last_accessed.clone().unwrap_or_default(),
            current_value: current.last_accessed.clone().unwrap_or_default(),
            detail: "Filesystem last-access timestamp (atime) changed since baseline".to_string(),
        });
    }

    diffs
}

/// Build a Threat Detection for a safe file that drifted from its baseline.
pub fn build_safe_file_drift_detection(
    entry: &AllowlistEntry,
    file_path: &Path,
    current: &SafeFileBaseline,
    diffs: Vec<SafeFileFieldDiff>,
) -> Detection {
    let field_names: Vec<String> = diffs.iter().map(|d| d.field.clone()).collect();
    let behavior_tags = vec![BehaviorTag {
        tag: "safe_file_drift",
        risk_points: if diffs.iter().any(|d| d.field == "SHA-256 Hash" || d.field == "Active Process / Memory") {
            85
        } else {
            65
        },
        detail: format!("Previously marked safe file changed: {}", field_names.join(", ")),
    }];

    let confidence: u8 = if diffs.len() >= 2 { 92 } else { 80 };
    let auth = AuthenticodeInfo {
        status: current.signature_status,
        signer: current.signer.clone(),
        detail: format!("Current signature status: {:?}", current.signature_status),
        severity_modifier: match current.signature_status {
            SignatureStatus::Trusted => -15,
            SignatureStatus::Invalid => 10,
            _ => 0,
        },
    };

    let (severity, severity_reasoning) = compute_severity_with_signature(
        ClassificationKind::Malicious,
        confidence,
        &behavior_tags,
        file_path,
        &auth,
    );

    let path_str = file_path.to_string_lossy().to_string();
    let description = format!(
        "Safe file changed ({} diff(s): {}): '{}' drifted from its recorded safe baseline.",
        diffs.len(),
        field_names.join(", "),
        entry.file_name
    );

    Detection {
        id: Uuid::new_v4().to_string(),
        file_path: path_str.clone(),
        file_name: entry.file_name.clone(),
        file_size: current.file_size,
        sha256: current.sha256.clone(),
        description,
        classification: ClassificationDetail {
            kind: ClassificationKind::Malicious,
            family: Some("Safe File Changed (Baseline Drift)".to_string()),
            confidence,
            confidence_band: if confidence >= 90 {
                "Very High".to_string()
            } else {
                "High".to_string()
            },
            matched_indicators: diffs
                .iter()
                .map(|d| format!("{}: {} -> {}", d.field, d.baseline_value, d.current_value))
                .collect(),
            yara_rules: current.yara_rules.clone(),
        },
        severity,
        severity_reasoning,
        resource_access: ResourceAccessReport {
            file_path: path_str,
            is_currently_running: diffs.iter().any(|d| d.field == "Active Process / Memory"),
            can_access: current
                .capabilities
                .iter()
                .map(|c| ResourceCapability {
                    category: "Baseline Capability".to_string(),
                    resource: c.clone(),
                    access_level: "Static".to_string(),
                    evidence: "Observed during safe-file re-check".to_string(),
                })
                .collect(),
            has_accessed: vec![],
            observation_note: "Scan-time snapshot comparison against the baseline recorded when this file was marked safe (not continuous monitoring unless Sentry is enabled).".to_string(),
        },
        quarantined: false,
        quarantine_id: None,
        signature: auth,
        archive_path: None,
        allowlisted: true,
        memory_info: None,
        driver_info: None,
        previously_marked_safe: true,
        allowlist_entry_id: Some(entry.id.clone()),
        safe_file_diffs: diffs,
        behavior_info: None,
        lineage: None,
        verdict: ThreatVerdict::Suspicious,
        verdict_label: "Suspicious (safe file changed since baseline)".to_string(),
        harm_reasons: vec![],
        deletion: None,
    }
}

pub struct AllowlistStore {
    path: PathBuf,
}

impl AllowlistStore {
    pub fn new(data_dir: impl Into<PathBuf>) -> Result<Self, AllowlistError> {
        let dir = data_dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Self {
            path: dir.join(ALLOWLIST_FILE),
        })
    }

    pub fn list(&self) -> Result<Vec<AllowlistEntry>, AllowlistError> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&self.path)?;
        if raw.trim().is_empty() {
            return Ok(Vec::new());
        }
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn add(
        &self,
        sha256: String,
        path: Option<String>,
        file_name: String,
        reason: String,
    ) -> Result<AllowlistEntry, AllowlistError> {
        self.add_with_baseline(sha256, path, file_name, reason, None, &[])
    }

    pub fn add_with_baseline(
        &self,
        sha256: String,
        path: Option<String>,
        file_name: String,
        reason: String,
        yara: Option<&YaraEngine>,
        startup_items: &[StartupItem],
    ) -> Result<AllowlistEntry, AllowlistError> {
        let mut entries = self.list()?;
        let sha_low = sha256.to_ascii_lowercase();
        if let Some(existing) = entries
            .iter()
            .find(|e| e.sha256.eq_ignore_ascii_case(&sha_low) && e.path == path)
        {
            return Ok(existing.clone());
        }

        let baseline = path
            .as_deref()
            .map(Path::new)
            .filter(|p| p.exists() && p.is_file())
            .and_then(|p| capture_baseline(p, yara, startup_items));

        let now = Utc::now().to_rfc3339();
        let initial_snap = SafeFileSnapshot {
            scanned_at: now.clone(),
            status: "unchanged".to_string(),
            summary: "Marked safe — initial scan-time baseline captured".to_string(),
            diffs: vec![],
        };

        let default_prof = default_behavior_profile(path.as_deref(), &file_name, None);
        let entry = AllowlistEntry {
            id: Uuid::new_v4().to_string(),
            sha256: sha_low,
            path,
            file_name,
            reason,
            added_at: now.clone(),
            baseline,
            last_checked_at: Some(now),
            changed_since_baseline: false,
            last_diffs: vec![],
            behavior_profile: Some(default_prof),
            timeline: vec![initial_snap],
        };
        entries.insert(0, entry.clone());
        self.write_all(&entries)?;
        Ok(entry)
    }


    /// One-click "Allow & watch": adds a cheat/file to the allowlist with baseline,
    /// configures its allowed scope (own folder + auto-detected game folders + Temp),
    /// and starts a Sentry learning window so Vigil alerts only on sensitive-data access
    /// or unusual outbound network activity.
    pub fn allow_and_watch(
        &self,
        sha256: &str,
        path: Option<&str>,
        file_name: &str,
        reason: &str,
        yara: Option<&YaraEngine>,
        startup_items: &[StartupItem],
        sandbox_root: Option<&Path>,
        learning_minutes: i64,
    ) -> Result<AllowlistEntry, AllowlistError> {
        let _ = (yara, startup_items);
        let mut entry = self.add(
            sha256.to_string(),
            path.map(|s| s.to_string()),
            file_name.to_string(),
            reason.to_string(),
        )?;
        let detected_games = crate::behavior::detect_game_folders(sandbox_root);
        let primary_game = detected_games.first().map(|s| s.as_str());
        let mut profile = default_behavior_profile(path, file_name, primary_game);
        for extra_gf in detected_games.iter().skip(1) {
            if !profile
                .allowed_paths
                .iter()
                .any(|p| p.eq_ignore_ascii_case(extra_gf))
            {
                profile.allowed_paths.push(extra_gf.clone());
            }
        }
        enable_learning_window(&mut profile, learning_minutes.max(5) as u32);
        entry.behavior_profile = Some(profile.clone());
        let _ = self.update_behavior_profile(&entry.id, profile)?;
        Ok(entry)
    }

    pub fn update_behavior_profile(
        &self,
        id: &str,
        profile: crate::models::BehaviorProfile,
    ) -> Result<AllowlistEntry, AllowlistError> {
        let mut entries = self.list()?;
        let entry = entries
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or_else(|| {
                AllowlistError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "Allowlist entry not found",
                ))
            })?;
        entry.behavior_profile = Some(profile);
        let cloned = entry.clone();
        self.write_all(&entries)?;
        Ok(cloned)
    }

    pub fn start_learning_mode(
        &self,
        id: &str,
        minutes: u32,
    ) -> Result<AllowlistEntry, AllowlistError> {
        let mut entries = self.list()?;
        let entry = entries
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or_else(|| {
                AllowlistError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "Allowlist entry not found",
                ))
            })?;
        let prof = entry.behavior_profile.get_or_insert_with(|| {
            default_behavior_profile(entry.path.as_deref(), &entry.file_name, None)
        });
        enable_learning_window(prof, minutes);
        let cloned = entry.clone();
        self.write_all(&entries)?;
        Ok(cloned)
    }

    /// "Keep safe (update baseline)": refreshes the stored baseline to the file's current state
    /// and clears the drift alert while keeping the timeline history.
    pub fn update_baseline(
        &self,
        id: &str,
        yara: Option<&YaraEngine>,
        startup_items: &[StartupItem],
    ) -> Result<AllowlistEntry, AllowlistError> {
        let mut entries = self.list()?;
        let entry = entries
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or_else(|| AllowlistError::NotFound(id.to_string()))?;

        let now = Utc::now().to_rfc3339();
        if let Some(ref p_str) = entry.path {
            let p = Path::new(p_str);
            if p.exists() {
                if let Some(new_base) = capture_baseline(p, yara, startup_items) {
                    entry.sha256 = new_base.sha256.clone();
                    entry.baseline = Some(new_base);
                }
            }
        }
        entry.changed_since_baseline = false;
        entry.last_diffs.clear();
        entry.last_checked_at = Some(now.clone());
        entry.timeline.insert(
            0,
            SafeFileSnapshot {
                scanned_at: now,
                status: "unchanged".to_string(),
                summary: "User chose 'Keep safe' — baseline updated to current file state".to_string(),
                diffs: vec![],
            },
        );
        entry.timeline.truncate(50);

        let cloned = entry.clone();
        self.write_all(&entries)?;
        Ok(cloned)
    }

    /// Re-check all allowlisted entries on disk, updating their scan-time timelines and returning
    /// Threat Detections for any file that drifted from its baseline.
    pub fn recheck_all(
        &self,
        yara: Option<&YaraEngine>,
        startup_items: &[StartupItem],
        active_process_paths: &[String],
    ) -> Result<Vec<Detection>, AllowlistError> {
        let mut entries = self.list()?;
        let mut drift_detections = Vec::new();
        let now = Utc::now().to_rfc3339();
        let mut mutated = false;

        for entry in &mut entries {
            let Some(ref p_str) = entry.path else {
                continue;
            };
            let p = Path::new(p_str);
            mutated = true;
            entry.last_checked_at = Some(now.clone());

            if !p.exists() {
                entry.timeline.insert(
                    0,
                    SafeFileSnapshot {
                        scanned_at: now.clone(),
                        status: "missing".to_string(),
                        summary: "File not present on disk during scan-time re-check".to_string(),
                        diffs: vec![],
                    },
                );
                entry.timeline.truncate(50);
                continue;
            }

            let Some(current) = capture_baseline(p, yara, startup_items) else {
                continue;
            };

            let baseline = match entry.baseline.as_ref() {
                Some(b) => b.clone(),
                None => {
                    entry.baseline = Some(current.clone());
                    continue;
                }
            };

            let is_active = active_process_paths
                .iter()
                .any(|ap| ap.eq_ignore_ascii_case(p_str));
            let diffs = diff_safe_file_baseline(&baseline, &current, is_active, None);

            if diffs.is_empty() {
                entry.changed_since_baseline = false;
                entry.last_diffs.clear();
                entry.timeline.insert(
                    0,
                    SafeFileSnapshot {
                        scanned_at: now.clone(),
                        status: "unchanged".to_string(),
                        summary: "Scan-time snapshot: matched baseline (no drift)".to_string(),
                        diffs: vec![],
                    },
                );
            } else {
                entry.changed_since_baseline = true;
                entry.last_diffs = diffs.clone();
                let summary = format!(
                    "Drift detected ({} field(s)): {}",
                    diffs.len(),
                    diffs.iter().map(|d| d.field.as_str()).collect::<Vec<_>>().join(", ")
                );
                entry.timeline.insert(
                    0,
                    SafeFileSnapshot {
                        scanned_at: now.clone(),
                        status: "changed".to_string(),
                        summary,
                        diffs: diffs.clone(),
                    },
                );
                drift_detections.push(build_safe_file_drift_detection(entry, p, &current, diffs));
            }
            entry.timeline.truncate(50);
        }

        if mutated {
            // Merge into the current list so edits made during the scan are kept.
            let _guard = crate::scan_control::write_lock("safe-file recheck");
            let mut latest = self.list()?;
            for cur in &mut latest {
                if let Some(done) = entries.iter().find(|e| e.id == cur.id && e.sha256 == cur.sha256) {
                    if done.last_checked_at.as_deref() == Some(now.as_str()) {
                        cur.last_checked_at = done.last_checked_at.clone();
                        cur.timeline = done.timeline.clone();
                        cur.baseline = done.baseline.clone();
                        cur.changed_since_baseline = done.changed_since_baseline;
                        cur.last_diffs = done.last_diffs.clone();
                    }
                }
            }
            self.write_all(&latest)?;
        }
        Ok(drift_detections)
    }

    pub fn remove(&self, id: &str) -> Result<bool, AllowlistError> {
        let mut entries = self.list()?;
        let before = entries.len();
        entries.retain(|e| e.id != id);
        if entries.len() != before {
            self.write_all(&entries)?;
            return Ok(true);
        }
        Ok(false)
    }

    pub fn is_allowlisted(entries: &[AllowlistEntry], sha256: &str, file_path: &str) -> bool {
        entries.iter().any(|e| {
            let hash_matches = e.sha256.eq_ignore_ascii_case(sha256);
            if !hash_matches {
                return false;
            }
            match &e.path {
                Some(p) if !p.is_empty() => p.eq_ignore_ascii_case(file_path),
                _ => true,
            }
        })
    }

    fn write_all(&self, entries: &[AllowlistEntry]) -> Result<(), AllowlistError> {
        let tmp = self.path.with_extension("json.tmp");
        let json = serde_json::to_string_pretty(entries)?;
        fs::write(&tmp, json)?;
        fs::rename(tmp, &self.path)?;
        Ok(())
    }
}
