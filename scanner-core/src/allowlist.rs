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
    let sig = crate::msix::package_signature(path, &bytes, &sig).unwrap_or(sig);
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

fn same_path(a: Option<&str>, b: Option<&str>) -> bool {
    a.unwrap_or("").eq_ignore_ascii_case(b.unwrap_or(""))
}

fn was_allow_and_watch(e: &AllowlistEntry) -> bool {
    e.reason == "Allowed & watched via one-click cheat protection"
}

fn watch_profile(
    path: Option<&str>,
    file_name: &str,
    games: &[String],
    learning_minutes: i64,
) -> crate::models::BehaviorProfile {
    let primary_game = games.first().map(|s| s.as_str());
    let mut profile = default_behavior_profile(path, file_name, primary_game);
    for extra in games.iter().skip(1) {
        if !profile.allowed_paths.iter().any(|p| p.eq_ignore_ascii_case(extra)) {
            profile.allowed_paths.push(extra.clone());
        }
    }
    enable_learning_window(&mut profile, learning_minutes.max(5) as u32);
    profile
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
            watched: false,
            match_any_path: false,
        };
        entries.insert(0, entry.clone());
        self.write_all(&entries)?;
        Ok(entry)
    }


    /// One-click "Mark safe": allowlists the file with a baseline,
    /// configures its allowed scope (own folder + auto-detected game folders + Temp),
    /// and starts a Sentry learning window.
    #[allow(clippy::too_many_arguments)]
    pub fn mark_safe(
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
        let path = path.map(|p| p.to_string());
        let existing = self.list()?.into_iter().find(|e| {
            e.sha256.eq_ignore_ascii_case(sha256) && same_path(e.path.as_deref(), path.as_deref())
        });
        let entry_id = if let Some(e) = existing {
            if e.watched {
                return Ok(e);
            }
            e.id
        } else {
            self.add_with_baseline(
                sha256.to_string(),
                path.clone(),
                file_name.to_string(),
                reason.to_string(),
                None,
                &[],
            )?.id
        };
        let _ = (yara, startup_items);
        let games = crate::behavior::detect_game_folders(sandbox_root);
        let mut entries = self.list()?;
        let entry = entries
            .iter_mut()
            .find(|e| e.id == entry_id)
            .ok_or_else(|| AllowlistError::NotFound(entry_id.clone()))?;
        entry.behavior_profile = Some(watch_profile(
            entry.path.as_deref(),
            &entry.file_name,
            &games,
            learning_minutes,
        ));
        entry.watched = true;
        let result = entry.clone();
        self.write_all(&entries)?;
        Ok(result)
    }

    /// Upgrade allowlist.json in place. The stored format remains a JSON array, and
    /// new fields are optional, so older data still loads. Idempotent.
    /// Returns the number of legacy entries converted.
    pub fn migrate_to_watched(&self) -> Result<usize, AllowlistError> {
        let mut entries = self.list()?;
        let legacy_count = entries.iter().filter(|e| !e.watched).count();
        if legacy_count == 0 {
            return Ok(0);
        }
        let dir = self.path.parent().unwrap_or_else(|| Path::new(".")).to_path_buf();

        #[derive(serde::Deserialize)]
        struct HistScan {
            #[serde(default)]
            detections: Vec<HistDetection>,
        }
        #[derive(serde::Deserialize)]
        struct HistDetection {
            #[serde(default)]
            sha256: String,
            #[serde(default)]
            file_path: String,
            #[serde(default)]
            file_name: String,
            #[serde(default)]
            archive_path: Option<String>,
        }

        let needs_history = entries
            .iter()
            .any(|e| !e.watched && e.path.as_deref().unwrap_or("").is_empty());
        let history: Vec<HistScan> = if needs_history {
            let hp = dir.join("scan_history.json");
            match fs::read_to_string(&hp) {
                Ok(raw) if !raw.trim().is_empty() => serde_json::from_str(&raw)?,
                _ => Vec::new(),
            }
        } else {
            Vec::new()
        };

        let games = crate::behavior::detect_game_folders(None);
        for entry in entries.iter_mut().filter(|e| !e.watched) {
            let previously_watched = was_allow_and_watch(entry);
            if entry.path.as_deref().unwrap_or("").is_empty() {
                // Older Mark safe entries stored only the hash by default.
                let mut candidates: Vec<&HistDetection> = history
                    .iter()
                    .flat_map(|r| r.detections.iter())
                    .filter(|d| d.sha256.eq_ignore_ascii_case(&entry.sha256) && !d.file_path.is_empty())
                    .collect();
                // history is newest first; prefer real files over archive members.
                candidates.sort_by_key(|d| {
                    (
                        d.archive_path.is_some() || !Path::new(&d.file_path).is_file(),
                        !d.file_name.eq_ignore_ascii_case(&entry.file_name),
                    )
                });
                entry.match_any_path = true;
                entry.path = candidates.first().map(|d| d.file_path.clone());
            }
            if entry.baseline.is_none() {
                if let Some(p) = entry.path.as_deref().map(Path::new).filter(|p| p.is_file()) {
                    if let Some(mut base) = capture_baseline(p, None, &[]) {
                        // Never silently trust contents that differ from what the user approved.
                        base.sha256 = entry.sha256.to_ascii_lowercase();
                        entry.baseline = Some(base);
                    }
                }
            }

            if !previously_watched || entry.behavior_profile.is_none() {
                let wanted = watch_profile(entry.path.as_deref(), &entry.file_name, &games, 15);
                match entry.behavior_profile.as_mut() {
                    Some(prof) => {
                        // Keep the user's existing profile; only add a recovered file's folder.
                        if entry.match_any_path {
                            if let Some(parent) = entry.path.as_deref().and_then(|p| p.rsplit_once(['/', char::from(92)]).map(|x| x.0.to_string())) {
                                if !parent.is_empty()
                                    && !prof.allowed_paths.iter().any(|x| x.eq_ignore_ascii_case(&parent))
                                {
                                    prof.allowed_paths.insert(0, parent);
                                }
                            }
                        }
                        if prof.learning_until.is_none() {
                            prof.learning_until = wanted.learning_until;
                        }
                    }
                    None => entry.behavior_profile = Some(wanted),
                }
                entry.timeline.insert(
                    0,
                    SafeFileSnapshot {
                        scanned_at: Utc::now().to_rfc3339(),
                        status: if entry.changed_since_baseline { "changed" } else { "unchanged" }.to_string(),
                        summary: "Marked safe file is now watched by Sentry".to_string(),
                        diffs: vec![],
                    },
                );
                entry.timeline.truncate(50);
            }
            entry.watched = true;
        }

        // The same file could previously exist in both forms. Keep one combined entry.
        let mut merged: Vec<AllowlistEntry> = Vec::new();
        for entry in entries {
            let found = merged.iter_mut().find(|m| {
                m.sha256.eq_ignore_ascii_case(&entry.sha256)
                    && (same_path(m.path.as_deref(), entry.path.as_deref())
                        || m.path.as_deref().unwrap_or("").is_empty()
                        || entry.path.as_deref().unwrap_or("").is_empty())
            });
            let Some(m) = found else {
                merged.push(entry);
                continue;
            };
            // Prefer an existing path-specific entry as the surviving record.
            let (keep, other) = if was_allow_and_watch(&entry) && !was_allow_and_watch(m)
                || (m.path.is_none() && entry.path.is_some())
            {
                (entry, m.clone())
            } else {
                (m.clone(), entry)
            };
            let mut keep = keep;
            keep.match_any_path = keep.match_any_path || other.match_any_path;
            if keep.baseline.is_none() {
                keep.baseline = other.baseline;
            }
            if other.changed_since_baseline && !keep.changed_since_baseline {
                keep.changed_since_baseline = true;
                keep.last_diffs = other.last_diffs;
            }
            match (keep.behavior_profile.as_mut(), other.behavior_profile) {
                (Some(k), Some(o)) => {
                    for p in o.allowed_paths {
                        if !k.allowed_paths.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
                            k.allowed_paths.push(p);
                        }
                    }
                    for p in o.learned_paths {
                        if !k.learned_paths.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
                            k.learned_paths.push(p);
                        }
                    }
                }
                (None, o) => keep.behavior_profile = o,
                _ => {}
            }
            *m = keep;
        }

        let backup = self.path.with_extension("json.pre-1.2.7.bak");
        if !backup.exists() {
            fs::copy(&self.path, &backup)?;
        }
        self.write_all(&merged)?;
        Ok(legacy_count)
    }

    /// Startup migration. Keeps the user's global Sentry setting unchanged.
    pub fn migrate_app_data(data_dir: &Path) -> Result<usize, String> {
        if !data_dir.join(ALLOWLIST_FILE).exists() {
            return Ok(0);
        }
        let _w = crate::scan_control::write_lock("allowlist migration");
        let store = Self::new(data_dir).map_err(|e| e.to_string())?;
        store.migrate_to_watched().map_err(|e| e.to_string())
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
            if e.match_any_path {
                return true;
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

#[cfg(test)]
mod unified_safe_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn migrates_legacy_safe_files_and_preserves_existing_watched_entries() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        fs::create_dir_all(&data).unwrap();

        let legacy = dir.path().join("legacy.exe");
        let watched = dir.path().join("watched.exe");
        let changed = dir.path().join("changed.exe");
        fs::write(&legacy, b"legacy harmless").unwrap();
        fs::write(&watched, b"watched harmless").unwrap();
        fs::write(&changed, b"changed since approved").unwrap();
        let lp = legacy.to_string_lossy().to_string();
        let wp = watched.to_string_lossy().to_string();
        let cp = changed.to_string_lossy().to_string();

        let store = AllowlistStore::new(&data).unwrap();
        let w = store
            .mark_safe(&sha256_hex(b"watched harmless"), Some(&wp), "watched.exe",
                "Allowed & watched via one-click cheat protection", None, &[], None, 15)
            .unwrap();
        let mut profile = w.behavior_profile.clone().unwrap();
        profile.allowed_paths = vec!["C:\\Custom".to_string()];
        profile.learned_paths = vec!["C:\\Learned".to_string()];
        let w = store.update_behavior_profile(&w.id, profile).unwrap();

        let mut wjson = serde_json::to_value(&w).unwrap();
        wjson.as_object_mut().unwrap().remove("watched");

        let lh = sha256_hex(b"legacy harmless");
        let approved_changed = sha256_hex(b"original approved");
        let legacy_data = json!([
            {
                "id": "legacy", "sha256": lh, "path": null, "file_name": "legacy.exe",
                "reason": "Marked safe by user", "added_at": "2026-01-01T00:00:00Z"
            },
            wjson.clone(),
            {
                "id": "duplicate", "sha256": w.sha256, "path": wp, "file_name": "watched.exe",
                "reason": "Marked safe by user", "added_at": "2026-01-01T00:00:00Z"
            },
            {
                "id": "changed", "sha256": approved_changed, "path": null, "file_name": "changed.exe",
                "reason": "Marked safe by user", "added_at": "2026-01-01T00:00:00Z"
            },
            {
                "id": "unknown", "sha256": "ab".repeat(32), "path": null, "file_name": "unknown.exe",
                "reason": "Marked safe by user", "added_at": "2026-01-01T00:00:00Z"
            }
        ]);
        let original = serde_json::to_string_pretty(&legacy_data).unwrap();
        fs::write(data.join(ALLOWLIST_FILE), &original).unwrap();
        fs::write(
            data.join("scan_history.json"),
            json!([{
                "id": "scan",
                "detections": [
                    {"sha256": lh, "file_path": lp, "file_name": "legacy.exe"},
                    {"sha256": approved_changed, "file_path": cp, "file_name": "changed.exe"}
                ]
            }]).to_string(),
        ).unwrap();

        assert_eq!(AllowlistStore::migrate_app_data(&data).unwrap(), 5);
        let entries = store.list().unwrap();
        assert_eq!(entries.len(), 4);
        assert!(entries.iter().all(|e| e.watched && e.behavior_profile.is_some()));

        let l = entries.iter().find(|e| e.id == "legacy").unwrap();
        assert_eq!(l.path.as_deref(), Some(lp.as_str()));
        assert_eq!(l.baseline.as_ref().unwrap().sha256, lh);
        assert!(l.behavior_profile.as_ref().unwrap().learning_until.is_some());
        // The older hash-wide rule still applies to copies of the same content.
        assert!(AllowlistStore::is_allowlisted(&entries, &lh, "/another/copy.exe"));

        let kept = entries.iter().find(|e| e.id == w.id).unwrap();
        assert_eq!(
            serde_json::to_value(&kept.baseline).unwrap(),
            serde_json::to_value(&w.baseline).unwrap()
        );
        let kp = kept.behavior_profile.as_ref().unwrap();
        assert!(kp.allowed_paths.contains(&"C:\\Custom".to_string()));
        assert!(kp.learned_paths.contains(&"C:\\Learned".to_string()));

        let unknown = entries.iter().find(|e| e.id == "unknown").unwrap();
        assert!(unknown.path.is_none());

        let drifts = store.recheck_all(None, &[], &[]).unwrap();
        assert!(drifts.iter().any(|d| d.file_path == cp));

        assert_eq!(
            fs::read_to_string(data.join("allowlist.json.pre-1.2.7.bak")).unwrap(),
            original
        );

        let before = serde_json::to_value(store.list().unwrap()).unwrap();
        assert_eq!(AllowlistStore::migrate_app_data(&data).unwrap(), 0);
        assert_eq!(serde_json::to_value(store.list().unwrap()).unwrap(), before);

        fs::write(&legacy, b"tampered legacy").unwrap();
        let alerts = crate::watch::handle_watched_file_event(&legacy, &data, None);
        assert!(alerts.iter().any(|d| d.file_path == lp));

        assert!(store.remove("legacy").unwrap());
        assert!(!store.list().unwrap().iter().any(|e| e.id == "legacy"));
        assert_eq!(AllowlistStore::migrate_app_data(&data).unwrap(), 0);
        assert!(!store.list().unwrap().iter().any(|e| e.id == "legacy"));
    }

    #[test]
    fn repeated_mark_safe_keeps_one_entry_and_its_profile() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("app.exe");
        fs::write(&file, b"harmless").unwrap();
        let path = file.to_string_lossy().to_string();
        let hash = sha256_hex(b"harmless");
        let store = AllowlistStore::new(dir.path().join("data")).unwrap();
        let first = store.mark_safe(&hash, Some(&path), "app.exe", "Marked safe by user", None, &[], None, 15).unwrap();
        let mut p = first.behavior_profile.clone().unwrap();
        p.allowed_paths.clear();
        store.update_behavior_profile(&first.id, p).unwrap();
        let second = store.mark_safe(&hash, Some(&path), "app.exe", "Marked safe by user", None, &[], None, 15).unwrap();
        assert_eq!(first.id, second.id);
        assert!(second.watched);
        assert!(second.behavior_profile.unwrap().allowed_paths.is_empty());
        assert_eq!(store.list().unwrap().len(), 1);
    }
}
