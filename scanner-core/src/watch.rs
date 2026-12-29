//! Opt-in Passive Watch Mode (OFF by default, low-noise, zero polling).
//! - Uses the `notify` crate (ReadDirectoryChangesW on Windows, inotify on Linux) for ~0% idle CPU.
//! - Debounces & coalesces rapid file events (2-second window) before hashing/scanning.
//! - Strictly passive: never blocks, locks, deletes, or auto-quarantines anything.
//! - Alerts ONLY on real findings; records a quiet in-app activity log (watch_activity.json).
//! - Separate opt-in "Start Vigil in tray at sign-in" HKCU Run entry (OFF by default).

use crate::allowlist::AllowlistStore;
use crate::archive::{inspect_archive, is_supported_archive};
use crate::models::{Detection, ThreatVerdict, WatchActivityEntry};
use crate::scanner::scan_single_file_with_context;
use crate::yara::YaraEngine;
use chrono::Utc;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use uuid::Uuid;

const ACTIVITY_FILE: &str = "watch_activity.json";
pub const DEFAULT_DEBOUNCE_MS: u64 = 2000;

/// Coalesces rapid filesystem events per path and emits paths only after `window` of quiet time.
#[derive(Debug)]
pub struct EventDebouncer {
    window: Duration,
    pending: HashMap<PathBuf, Instant>,
}

impl EventDebouncer {
    pub fn new(window: Duration) -> Self {
        Self {
            window,
            pending: HashMap::new(),
        }
    }

    pub fn record(&mut self, path: PathBuf, now: Instant) {
        self.pending.insert(path, now);
    }

    pub fn drain_ready(&mut self, now: Instant) -> Vec<PathBuf> {
        let mut ready = Vec::new();
        let window = self.window;
        self.pending.retain(|path, ts| {
            if now.duration_since(*ts) >= window {
                ready.push(path.clone());
                false
            } else {
                true
            }
        });
        ready.sort();
        ready
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }
}

pub struct WatchActivityStore {
    path: PathBuf,
}

impl WatchActivityStore {
    pub fn new(data_dir: impl Into<PathBuf>) -> Result<Self, std::io::Error> {
        let dir = data_dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Self {
            path: dir.join(ACTIVITY_FILE),
        })
    }

    pub fn list(&self) -> Vec<WatchActivityEntry> {
        fs::read_to_string(&self.path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default()
    }

    pub fn append(&self, entry: WatchActivityEntry) {
        let mut items = self.list();
        items.insert(0, entry);
        items.truncate(100);
        if let Ok(json) = serde_json::to_string_pretty(&items) {
            let tmp = self.path.with_extension("json.tmp");
            if fs::write(&tmp, json).is_ok() {
                let _ = fs::rename(tmp, &self.path);
            }
        }
    }
}

/// Handle a debounced file change event in passive Watch mode.
/// - If the path matches an allowlisted file, runs the safe-file drift check.
/// - Otherwise (e.g., new/modified file in Downloads), runs static + YARA scan (including ZIPs).
/// - Returns real findings ONLY (never alerts on clean files, never auto-quarantines).
pub fn handle_watched_file_event(
    path: &Path,
    data_dir: &Path,
    yara: Option<&YaraEngine>,
) -> Vec<Detection> {
    if !path.exists() || !path.is_file() || crate::selfguard::is_own_path(path) || (cfg!(windows) && crate::selfguard::is_under(path, data_dir)) {
        return Vec::new();
    }

    let path_str = path.to_string_lossy().to_string();
    let allowlist_store = match AllowlistStore::new(data_dir) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let entries = allowlist_store.list().unwrap_or_default();
    let activity = WatchActivityStore::new(data_dir).ok();

    // Case 1: Path matches a tracked allowlisted safe file -> run drift check
    let is_tracked_safe = entries.iter().any(|e| {
        e.path
            .as_deref()
            .map(|p| p.eq_ignore_ascii_case(&path_str))
            .unwrap_or(false)
    });

    if is_tracked_safe {
        if let Ok(drifts) = allowlist_store.recheck_all(yara, &[], &[]) {
            let matching: Vec<Detection> = drifts
                .into_iter()
                .filter(|d| d.file_path.eq_ignore_ascii_case(&path_str))
                .collect();
            for det in &matching {
                if let Some(ref act) = activity {
                    act.append(WatchActivityEntry {
                        id: Uuid::new_v4().to_string(),
                        timestamp: Utc::now().to_rfc3339(),
                        kind: "drift_alert".to_string(),
                        file_path: det.file_path.clone(),
                        summary: det.description.clone(),
                        detection_id: Some(det.id.clone()),
                    });
                }
            }
            return matching;
        }
        return Vec::new();
    }

    // Case 2: New or modified file in a watched folder (e.g. Downloads), including .zip archives
    let mut findings = Vec::new();
    if is_supported_archive(path) {
        if let Ok(data) = fs::read(path) {
            let extracted = inspect_archive(path, &data);
            for member in extracted.members {
                let inner_p = Path::new(&member.inner_name);
                if let Some(mut hit) = crate::rules::analyze_in_context(inner_p, path, &member.bytes, yara) {
                    let sig = crate::authenticode::inspect_pe_signature_bytes(&member.bytes);
                    if !crate::rules::survives_trust(&hit, path, &sig) {
                        continue;
                    }
                    crate::rules::apply_context(&mut hit, path, &member.bytes, &sig);
                    let (sev, reasoning) = crate::severity::compute_severity_for_verdict(
                        hit.classification.kind,
                        hit.verdict,
                        hit.classification.confidence,
                        &hit.behavior_tags,
                        path,
                        &sig,
                    );
                    let det = Detection {
                        id: Uuid::new_v4().to_string(),
                        file_path: member.display_path,
                        file_name: Path::new(&member.inner_name)
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or(&member.inner_name)
                            .to_string(),
                        file_size: member.bytes.len() as u64,
                        sha256: crate::quarantine::sha256_hex(&member.bytes),
                        description: format!("{} (detected in watched archive)", hit.description),
                        classification: hit.classification,
                        severity: sev,
                        severity_reasoning: reasoning,
                        resource_access: crate::resources::analyze_resource_access(
                            path,
                            hit.pe_info.as_ref(),
                            &hit.extracted_strings,
                        ),
                        quarantined: false,
                        quarantine_id: None,
                        signature: sig,
                        archive_path: Some(path_str.clone()),
                        allowlisted: false,
                        memory_info: None,
                        driver_info: None,
                        previously_marked_safe: false,
                        allowlist_entry_id: None,
                        safe_file_diffs: vec![],
                        behavior_info: None,
                        lineage: None,
                        verdict: ThreatVerdict::Suspicious,
                        verdict_label: "Suspicious (safe file drift)".to_string(),
                        harm_reasons: vec![],
                        deletion: None,
                    };
                    findings.push(det);
                }
            }
        }
    } else if let (Some(det), false) = scan_single_file_with_context(path, yara, &entries) {
        findings.push(det);
    }

    for det in &findings {
        if let Some(ref act) = activity {
            act.append(WatchActivityEntry {
                id: Uuid::new_v4().to_string(),
                timestamp: Utc::now().to_rfc3339(),
                kind: "download_threat".to_string(),
                file_path: det.file_path.clone(),
                summary: det.description.clone(),
                detection_id: Some(det.id.clone()),
            });
        }
    }

    findings
}

/// Default watched folders: user's Downloads folder (editable in Settings).
pub fn default_watch_folders(sandbox_root: Option<&Path>) -> Vec<String> {
    #[cfg(windows)]
    {
        let _ = sandbox_root;
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let dl = PathBuf::from(profile).join("Downloads");
            if dl.exists() {
                return vec![dl.to_string_lossy().to_string()];
            }
        }
        vec![]
    }
    #[cfg(not(windows))]
    {
        let dl = sandbox_root
            .map(|r| r.join("Downloads"))
            .unwrap_or_else(|| PathBuf::from("/workspace/dev/preview-sandbox/Downloads"));
        if dl.exists() {
            vec![dl.to_string_lossy().to_string()]
        } else {
            vec![]
        }
    }
}

/// Opt-in HKCU Run entry to start Vigil in system tray at sign-in (OFF by default; visible & removable).
pub fn set_start_in_tray_at_signin(enable: bool) -> Result<(), String> {
    if enable {
        let exe = crate::elevation::launcher_exe().unwrap_or_else(|| PathBuf::from("Vigil.exe"));
        return set_tray_autostart_for(&exe);
    }
    write_run_key(None)
}

pub fn set_tray_autostart_for(exe: &Path) -> Result<(), String> {
    write_run_key(Some(exe))
}

fn write_run_key(target: Option<&Path>) -> Result<(), String> {
    #[cfg(windows)]
    {
        use crate::proc::hidden_command;
        const RUN_KEY: &str = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
        if let Some(target) = target {
            let exe = target.to_string_lossy();
            let val = format!("\"{}\" --tray", exe);
            let out = crate::proc::output_timeout(
                hidden_command("reg").args(["add", RUN_KEY, "/v", "VigilTray", "/t", "REG_SZ", "/d", &val, "/f"]),
                std::time::Duration::from_secs(10),
            )
                .map_err(|e| e.to_string())?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
        } else {
            let _ = crate::proc::output_timeout(
                hidden_command("reg").args(["delete", RUN_KEY, "/v", "VigilTray", "/f"]),
                std::time::Duration::from_secs(10),
            );
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = target;
        Ok(())
    }
}
