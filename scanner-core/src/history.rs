//! Persisted Scan History Store (JSON in app data directory).

use crate::models::ScanRecord;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

const HISTORY_FILE: &str = "scan_history.json";

#[derive(Debug, Error)]
pub enum HistoryError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

pub struct ScanHistoryStore {
    path: PathBuf,
}


/// Drops stored safe-file drift findings whose only differences are volatile metadata
/// (Last Access Time, Prefetch Run Count), which older versions recorded when Vigil read the file.
pub fn drop_volatile_drift(records: &mut [ScanRecord]) {
    for r in records.iter_mut() {
        let before = r.detections.len();
        for d in r.detections.iter_mut() {
            d.safe_file_diffs
                .retain(|f| f.field != "Last Access Time" && f.field != "Prefetch Run Count");
        }
        r.detections.retain(|d| {
            !(d.previously_marked_safe
                && d.classification.family.as_deref() == Some("Safe File Changed (Baseline Drift)")
                && d.safe_file_diffs.is_empty()
                && d.description.contains("diff(s)"))
        });
        if r.detections.len() != before && r.detections.len() < before {
            // threats_found counts detections; keep it consistent when a stale finding is dropped.
            r.threats_found = r.threats_found.saturating_sub((before - r.detections.len()) as u64);
        }
    }
}

impl ScanHistoryStore {
    pub fn new(data_dir: impl Into<PathBuf>) -> Result<Self, HistoryError> {
        let dir = data_dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Self {
            path: dir.join(HISTORY_FILE),
        })
    }

    pub fn history_path(&self) -> &Path {
        &self.path
    }

    pub fn list(&self) -> Result<Vec<ScanRecord>, HistoryError> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&self.path)?;
        if raw.trim().is_empty() {
            return Ok(Vec::new());
        }
        let mut records: Vec<ScanRecord> = serde_json::from_str(&raw)?;
        let mut seen_scans = std::collections::HashSet::new();
        records.retain(|r| seen_scans.insert(r.id.clone()));
        for rec in &mut records {
            let mut seen_dets = std::collections::HashSet::new();
            rec.detections.retain(|d| seen_dets.insert(d.id.clone()));
            rec.threats_found = rec.detections.len() as u64;
        }
        drop_volatile_drift(&mut records);
        Ok(records)
    }

    pub fn get(&self, scan_id: &str) -> Result<Option<ScanRecord>, HistoryError> {
        Ok(self.list()?.into_iter().find(|r| r.id == scan_id))
    }

    pub fn save_record(&self, mut record: ScanRecord) -> Result<(), HistoryError> {
        // Deduplicate detections by ID while preserving order
        let mut seen = std::collections::HashSet::new();
        record.detections.retain(|d| seen.insert(d.id.clone()));
        record.threats_found = record.detections.len() as u64;

        let mut records = self.list()?;
        records.retain(|r| r.id != record.id);
        records.insert(0, record);
        records.truncate(200);
        self.write_all(&records)
    }

    pub fn mark_quarantined(
        &self,
        file_path: &str,
        quarantine_id: Option<String>,
    ) -> Result<(), HistoryError> {
        let mut records = self.list()?;
        let mut changed = false;
        for rec in &mut records {
            for det in &mut rec.detections {
                let matches_direct = det.file_path == file_path;
                let matches_archive = det.archive_path.as_deref() == Some(file_path);
                if matches_direct || matches_archive {
                    det.quarantined = quarantine_id.is_some();
                    det.quarantine_id = quarantine_id.clone();
                    changed = true;
                }
            }
        }
        if changed {
            self.write_all(&records)?;
        }
        Ok(())
    }

    /// Records a permanent deletion on every matching detection. sha256, when given, limits
    /// direct matches to the same content.
    pub fn mark_deleted(&self, file_path: &str, sha256: Option<&str>, rec: &crate::models::DeletionRecord) -> Result<(), HistoryError> {
        let mut records = self.list()?;
        let mut changed = false;
        let key = crate::lineage::norm(file_path);
        for r in &mut records {
            for d in &mut r.detections {
                let direct = d.archive_path.is_none() && crate::lineage::norm(&d.file_path) == key
                    && sha256.map_or(true, |h| h.is_empty() || d.sha256.is_empty() || d.sha256.eq_ignore_ascii_case(h));
                let outer = d.archive_path.as_deref().is_some_and(|a| crate::lineage::norm(a) == key);
                if direct || outer {
                    d.deletion = Some(rec.clone());
                    d.quarantined = false;
                    d.quarantine_id = None;
                    changed = true;
                }
            }
        }
        if changed {
            self.write_all(&records)?;
        }
        Ok(())
    }

    pub fn mark_allowlisted(&self, sha256: &str, is_safe: bool) -> Result<(), HistoryError> {
        let mut records = self.list()?;
        let mut changed = false;
        for rec in &mut records {
            for det in &mut rec.detections {
                if det.sha256.eq_ignore_ascii_case(sha256) {
                    det.allowlisted = is_safe;
                    changed = true;
                }
            }
        }
        if changed {
            self.write_all(&records)?;
        }
        Ok(())
    }


    /// After "Keep safe (update baseline)": clears the stored drift finding for this allowlist
    /// entry from every saved scan, so the card stays cleared when the scan is reopened.
    pub fn resolve_safe_file_drift(&self, entry_id: &str, path: Option<&str>) -> Result<usize, HistoryError> {
        let mut records = self.list()?;
        let mut removed = 0usize;
        let key = path.map(crate::lineage::norm);
        for r in &mut records {
            let before = r.detections.len();
            r.detections.retain(|d| {
                let drift = d.classification.family.as_deref() == Some("Safe File Changed (Baseline Drift)")
                    || !d.safe_file_diffs.is_empty();
                if !drift {
                    return true;
                }
                let id_match = d.allowlist_entry_id.as_deref() == Some(entry_id);
                let path_match = key.as_deref().is_some_and(|k| crate::lineage::norm(&d.file_path) == k);
                !(id_match || path_match)
            });
            removed += before - r.detections.len();
            r.threats_found = r.detections.len() as u64;
        }
        if removed > 0 {
            self.write_all(&records)?;
        }
        Ok(removed)
    }

    /// After "Remove from Marked safe": the stored drift card stops offering safe-file actions
    /// and no longer claims the file is marked safe.
    pub fn clear_safe_file_marks(&self, entry_id: &str, sha256: &str) -> Result<(), HistoryError> {
        let mut records = self.list()?;
        let mut changed = false;
        for r in &mut records {
            for d in &mut r.detections {
                let id_match = d.allowlist_entry_id.as_deref() == Some(entry_id);
                let hash_match = !sha256.is_empty() && d.sha256.eq_ignore_ascii_case(sha256);
                if id_match || (hash_match && (d.allowlisted || d.previously_marked_safe)) {
                    d.allowlisted = false;
                    d.previously_marked_safe = false;
                    d.allowlist_entry_id = None;
                    d.safe_file_diffs.clear();
                    changed = true;
                }
            }
        }
        if changed {
            self.write_all(&records)?;
        }
        Ok(())
    }

    fn write_all(&self, records: &[ScanRecord]) -> Result<(), HistoryError> {
        let tmp = self.path.with_extension("json.tmp");
        let json = serde_json::to_string(records)?;
        fs::write(&tmp, json)?;
        fs::rename(tmp, &self.path)?;
        Ok(())
    }
}

#[cfg(test)]
mod history_tests {
    use super::*;
    use crate::allowlist::build_safe_file_drift_detection;
    use crate::models::{AllowlistEntry, Detection, SafeFileBaseline, SafeFileFieldDiff, SignatureStatus};
    use std::path::Path;

    fn drift(field: &str) -> Detection {
        let entry = AllowlistEntry {
            id: "entry-1".into(),
            sha256: "abc".into(),
            path: Some(r"C:\Games\SteamWorkshop64.exe".into()),
            file_name: "SteamWorkshop64.exe".into(),
            reason: "safe".into(),
            added_at: String::new(),
            baseline: None,
            last_checked_at: None,
            changed_since_baseline: true,
            last_diffs: vec![],
            timeline: vec![],
            behavior_profile: None,
            watched: true,
            match_any_path: false,
        };
        let current = SafeFileBaseline {
            sha256: "abc".into(),
            file_size: 1,
            mtime: None,
            last_accessed: None,
            zone_identifier: None,
            capabilities: vec![],
            signature_status: SignatureStatus::Unsigned,
            signer: None,
            yara_rules: vec![],
            in_startup: false,
            startup_sources: vec![],
            prefetch_run_count: None,
            prefetch_last_run: None,
            captured_at: String::new(),
        };
        build_safe_file_drift_detection(
            &entry,
            Path::new(r"C:\Games\SteamWorkshop64.exe"),
            &current,
            vec![SafeFileFieldDiff {
                field: field.into(),
                baseline_value: "a".into(),
                current_value: "b".into(),
                detail: String::new(),
            }],
        )
    }

    fn record(dets: Vec<Detection>) -> ScanRecord {
        serde_json::from_value(serde_json::json!({
            "id": "scan1",
            "started_at": "t",
            "completed_at": "t",
            "target_path": "C:\\",
            "scan_mode": "quick",
            "files_scanned": 1,
            "threats_found": dets.len(),
            "duration_ms": 1,
            "status": "completed",
            "detections": dets,
        })).unwrap()
    }

    #[test]
    fn keep_safe_clears_stored_drift_and_access_time_only_findings_are_hidden() {
        let dir = tempfile::tempdir().unwrap();
        let store = ScanHistoryStore::new(dir.path()).unwrap();
        store.save_record(record(vec![drift("Last Access Time")])).unwrap();
        assert!(store.get("scan1").unwrap().unwrap().detections.is_empty());

        store.save_record(record(vec![drift("SHA-256 Hash")])).unwrap();
        assert_eq!(store.get("scan1").unwrap().unwrap().detections.len(), 1);
        let n = store
            .resolve_safe_file_drift("entry-1", Some(r"c:\games\steamworkshop64.exe"))
            .unwrap();
        assert_eq!(n, 1);
        assert!(store.get("scan1").unwrap().unwrap().detections.is_empty());

        store.save_record(record(vec![drift("SHA-256 Hash")])).unwrap();
        store.clear_safe_file_marks("entry-1", "abc").unwrap();
        let d = &store.get("scan1").unwrap().unwrap().detections[0];
        assert!(!d.allowlisted && !d.previously_marked_safe && d.safe_file_diffs.is_empty());
    }
}
