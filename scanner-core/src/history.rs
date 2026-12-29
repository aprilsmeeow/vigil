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

    fn write_all(&self, records: &[ScanRecord]) -> Result<(), HistoryError> {
        let tmp = self.path.with_extension("json.tmp");
        let json = serde_json::to_string(records)?;
        fs::write(&tmp, json)?;
        fs::rename(tmp, &self.path)?;
        Ok(())
    }
}
