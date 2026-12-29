//! Reversible Quarantine Vault. Quarantining never destroys data; only an explicit,
//! user-confirmed delete_permanently() does.
//! Moves detected files into an isolated vault directory neutralized with a magic header
//! and per-entry key stream so they cannot be executed accidentally, while preserving
//! exact SHA-256 integrity and metadata for clean byte-for-byte restoration.

use crate::models::{BehaviorEvent, QuarantineEntry, RestoreResult, SeverityLevel};
use chrono::Utc;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use uuid::Uuid;

const VAULT_MAGIC: &[u8; 8] = b"VIGILQVT";
const VAULT_VERSION: u8 = 1;
const MANIFEST_FILE: &str = "manifest.json";

#[derive(Debug, Error)]
pub enum QuarantineError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Source file does not exist: {0}")]
    FileNotFound(String),
    #[error("Quarantine entry not found: {0}")]
    EntryNotFound(String),
    #[error("Vault container corrupted or invalid magic header")]
    CorruptVaultFile,
    #[error("SHA-256 integrity mismatch on restore (expected {expected}, got {actual})")]
    IntegrityMismatch { expected: String, actual: String },
}

pub struct QuarantineVault {
    vault_dir: PathBuf,
}

impl QuarantineVault {
    pub fn new(vault_dir: impl Into<PathBuf>) -> Result<Self, QuarantineError> {
        let dir = vault_dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Self { vault_dir: dir })
    }

    pub fn vault_dir(&self) -> &Path {
        &self.vault_dir
    }

    fn manifest_path(&self) -> PathBuf {
        self.vault_dir.join(MANIFEST_FILE)
    }

    pub fn list(&self) -> Result<Vec<QuarantineEntry>, QuarantineError> {
        let path = self.manifest_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(path)?;
        if raw.trim().is_empty() {
            return Ok(Vec::new());
        }
        let entries: Vec<QuarantineEntry> = serde_json::from_str(&raw)?;
        Ok(entries)
    }

    fn save_manifest(&self, entries: &[QuarantineEntry]) -> Result<(), QuarantineError> {
        let tmp = self.vault_dir.join("manifest.json.tmp");
        let json = serde_json::to_string_pretty(entries)?;
        fs::write(&tmp, json)?;
        fs::rename(tmp, self.manifest_path())?;
        Ok(())
    }

    /// Quarantine a file by neutralizing its bytes into the vault and removing the original path.
    /// The file remains recoverable via `restore()`.
    pub fn quarantine_file(
        &self,
        original_path: &Path,
        classification_label: impl Into<String>,
        severity: SeverityLevel,
        description: impl Into<String>,
    ) -> Result<QuarantineEntry, QuarantineError> {
        self.quarantine_file_with_evidence(
            original_path,
            classification_label,
            severity,
            description,
            Vec::new(),
        )
    }

    pub fn quarantine_file_with_evidence(
        &self,
        original_path: &Path,
        classification_label: impl Into<String>,
        severity: SeverityLevel,
        description: impl Into<String>,
        triggering_events: Vec<BehaviorEvent>,
    ) -> Result<QuarantineEntry, QuarantineError> {
        if !original_path.exists() {
            return Err(QuarantineError::FileNotFound(
                original_path.to_string_lossy().to_string(),
            ));
        }

        let original_bytes = fs::read(original_path)?;
        let file_size = original_bytes.len() as u64;
        let original_sha256 = sha256_hex(&original_bytes);

        let id = Uuid::new_v4().to_string();
        let vault_file_name = format!("{}.qvault", id);
        let vault_file_path = self.vault_dir.join(&vault_file_name);

        // Derive a deterministic 32-byte key from id + sha256 for reversible neutralization
        let key = derive_key(&id, &original_sha256);
        let mut container = Vec::with_capacity(8 + 1 + 32 + original_bytes.len());
        container.extend_from_slice(VAULT_MAGIC);
        container.push(VAULT_VERSION);
        container.extend_from_slice(&key);
        for (i, &b) in original_bytes.iter().enumerate() {
            container.push(b ^ key[i % key.len()]);
        }

        // Write vault file first before removing original file so data is never lost
        fs::write(&vault_file_path, &container)?;

        let file_name = original_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown")
            .to_string();

        let entry = QuarantineEntry {
            id: id.clone(),
            original_path: original_path.to_string_lossy().to_string(),
            file_name,
            original_sha256,
            file_size,
            quarantined_at: Utc::now().to_rfc3339(),
            vault_file_name,
            classification_label: classification_label.into(),
            severity,
            description: description.into(),
            triggering_events,
            family_group_id: None,
        };

        let mut entries = self.list()?;
        entries.insert(0, entry.clone());
        self.save_manifest(&entries)?;

        // Remove original file only after vault file and manifest are safely persisted
        fs::remove_file(original_path)?;

        Ok(entry)
    }


    /// Finalize a file previously moved to a pending staging path on reboot into a normal
    /// reversible .qvault entry that restores back to `original_path`.
    pub fn quarantine_staged_file(
        &self,
        staged_path: &Path,
        original_path: impl Into<String>,
        classification_label: impl Into<String>,
        severity: SeverityLevel,
        description: impl Into<String>,
    ) -> Result<QuarantineEntry, QuarantineError> {
        if !staged_path.exists() {
            return Err(QuarantineError::FileNotFound(
                staged_path.to_string_lossy().to_string(),
            ));
        }

        let original_bytes = fs::read(staged_path)?;
        let file_size = original_bytes.len() as u64;
        let original_sha256 = sha256_hex(&original_bytes);
        let original_path_str = original_path.into();

        let id = Uuid::new_v4().to_string();
        let vault_file_name = format!("{}.qvault", id);
        let vault_file_path = self.vault_dir.join(&vault_file_name);

        let key = derive_key(&id, &original_sha256);
        let mut container = Vec::with_capacity(8 + 1 + 32 + original_bytes.len());
        container.extend_from_slice(VAULT_MAGIC);
        container.push(VAULT_VERSION);
        container.extend_from_slice(&key);
        for (i, &b) in original_bytes.iter().enumerate() {
            container.push(b ^ key[i % key.len()]);
        }

        fs::write(&vault_file_path, &container)?;

        let file_name = Path::new(&original_path_str)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown")
            .to_string();

        let entry = QuarantineEntry {
            id: id.clone(),
            original_path: original_path_str,
            file_name,
            original_sha256,
            file_size,
            quarantined_at: Utc::now().to_rfc3339(),
            vault_file_name,
            classification_label: classification_label.into(),
            severity,
            description: description.into(),
            triggering_events: Vec::new(),
            family_group_id: None,
        };

        let mut entries = self.list()?;
        entries.insert(0, entry.clone());
        self.save_manifest(&entries)?;

        fs::remove_file(staged_path)?;
        Ok(entry)
    }

    /// Tag vault entries as members of one quarantined family (for "Restore family").
    pub fn set_family_group(&self, ids: &[String], group: &str) -> Result<(), QuarantineError> {
        let mut entries = self.list()?;
        for e in entries.iter_mut() {
            if ids.iter().any(|i| i == &e.id) {
                e.family_group_id = Some(group.to_string());
            }
        }
        self.save_manifest(&entries)
    }

    /// Destroys one vault entry. Call only after the user confirms.
    pub fn delete_permanently(&self, id: &str) -> Result<QuarantineEntry, QuarantineError> {
        let mut entries = self.list()?;
        let pos = entries.iter().position(|e| e.id == id).ok_or_else(|| QuarantineError::EntryNotFound(id.to_string()))?;
        let entry = entries.remove(pos);
        // The manifest is user-writable, so only ever remove a plain .qvault file inside the vault.
        let name = entry.vault_file_name.as_str();
        if !name.ends_with(".qvault") || name.contains(['/', '\\', ':']) || name.starts_with('.') {
            return Err(QuarantineError::CorruptVaultFile);
        }
        match fs::remove_file(self.vault_dir.join(name)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        self.save_manifest(&entries)?;
        Ok(entry)
    }

    /// Restore a quarantined file byte-for-byte to its original path, verifying SHA-256.
    pub fn restore(&self, id: &str) -> Result<RestoreResult, QuarantineError> {
        let mut entries = self.list()?;
        let pos = entries
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| QuarantineError::EntryNotFound(id.to_string()))?;
        let entry = entries[pos].clone();

        let vault_file_path = self.vault_dir.join(&entry.vault_file_name);
        if !vault_file_path.exists() {
            return Err(QuarantineError::CorruptVaultFile);
        }

        let container = fs::read(&vault_file_path)?;
        if container.len() < 8 + 1 + 32
            || &container[0..8] != VAULT_MAGIC
            || container[8] != VAULT_VERSION
        {
            return Err(QuarantineError::CorruptVaultFile);
        }

        let key = &container[9..41];
        let payload = &container[41..];
        let mut restored = Vec::with_capacity(payload.len());
        for (i, &b) in payload.iter().enumerate() {
            restored.push(b ^ key[i % key.len()]);
        }

        let actual_sha256 = sha256_hex(&restored);
        if actual_sha256 != entry.original_sha256 {
            return Err(QuarantineError::IntegrityMismatch {
                expected: entry.original_sha256,
                actual: actual_sha256,
            });
        }

        let target = PathBuf::from(&entry.original_path);
        if let Some(parent) = target.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(&target, &restored)?;

        // Clean up vault file and manifest entry only after restore succeeded
        let _ = fs::remove_file(&vault_file_path);
        entries.remove(pos);
        self.save_manifest(&entries)?;

        Ok(RestoreResult {
            id: entry.id,
            restored_path: entry.original_path,
            sha256_verified: true,
            bytes_restored: restored.len() as u64,
        })
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn derive_key(id: &str, sha256: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"vigil-quarantine-v1:");
    hasher.update(id.as_bytes());
    hasher.update(b":");
    hasher.update(sha256.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}
