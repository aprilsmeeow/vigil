//! Bundled offline malware SHA-256 hash database + opt-in manual updater.
//!
//! - Bundled snapshot: top 15,000 multi-source active malware SHA-256 hashes from
//!   romainmarcoux/malicious-hash (MIT License, aggregates abuse.ch/MalwareBazaar & open feeds).
//! - Strictly offline during scans: zero background network requests.
//! - User-triggered Update refreshes from the open MIT feed and, if the user has configured
//!   a free abuse.ch Auth-Key in Settings, also merges recent MalwareBazaar hashes.

use crate::models::MalwareHashStatus;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

const BUNDLED_HASHES_TXT: &str = include_str!("../data/malware_hashes.txt");
const HASHES_CACHE_FILE: &str = "malware_hashes_cache.json";
const OPEN_FEED_URL: &str =
    "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-aa.txt";
const MALWAREBAZAAR_API_URL: &str = "https://mb-api.abuse.ch/api/v1/";
const MAX_CACHED_HASHES: usize = 25_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MalwareHashCache {
    source: String,
    updated_at: String,
    hashes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct MalwareHashDb {
    pub source: String,
    pub updated_at: String,
    hashes: HashSet<String>,
}

fn parse_hash_lines(raw: &str, limit: usize) -> Vec<String> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
            out.push(t.to_ascii_lowercase());
            if out.len() >= limit {
                break;
            }
        }
    }
    out
}

impl MalwareHashDb {
    /// Shared, process-wide instance. Rebuilt only when the on-disk cache file changes.
    pub fn shared(data_dir: Option<&Path>) -> std::sync::Arc<Self> {
        use crate::cache::{file_stamp, FileStamp, KeyedCache};
        static CACHE: KeyedCache<Option<FileStamp>, MalwareHashDb> = KeyedCache::new();
        let key = data_dir.and_then(|d| file_stamp(&d.join(HASHES_CACHE_FILE)));
        CACHE.get_or_load(key, || Self::load(data_dir))
    }

    /// Load from local cache if present, otherwise from the bundled offline snapshot.
    pub fn load(data_dir: Option<&Path>) -> Self {
        if let Some(dir) = data_dir {
            let cache_path = dir.join(HASHES_CACHE_FILE);
            if let Ok(raw) = fs::read_to_string(&cache_path) {
                if let Ok(cache) = serde_json::from_str::<MalwareHashCache>(&raw) {
                    if !cache.hashes.is_empty() {
                        return Self {
                            source: cache.source,
                            updated_at: cache.updated_at,
                            hashes: cache.hashes.into_iter().collect(),
                        };
                    }
                }
            }
        }

        let bundled = parse_hash_lines(BUNDLED_HASHES_TXT, MAX_CACHED_HASHES);
        Self {
            source: "Bundled offline snapshot (malicious-hash / abuse.ch)".to_string(),
            updated_at: "2026-12-28T00:00:00Z".to_string(),
            hashes: bundled.into_iter().collect(),
        }
    }

    pub fn contains_sha256(&self, sha256: &str) -> bool {
        let low = sha256.trim().to_ascii_lowercase();
        self.hashes.contains(&low)
    }

    pub fn len(&self) -> usize {
        self.hashes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }

    pub fn status(&self) -> MalwareHashStatus {
        MalwareHashStatus {
            source: self.source.clone(),
            updated_at: self.updated_at.clone(),
            entry_count: self.hashes.len(),
        }
    }
}

/// User-triggered update of the local malware SHA-256 hash list.
/// Fetches the open MIT-licensed multi-source feed and, when `abusech_auth_key` is provided,
/// also merges recent SHA-256 hashes from abuse.ch MalwareBazaar.
pub fn update_malware_hashes(
    data_dir: &Path,
    abusech_auth_key: Option<&str>,
) -> Result<MalwareHashStatus, String> {
    let mut merged: HashSet<String> = HashSet::new();
    let mut sources: Vec<&str> = Vec::new();

    // 1. Open MIT-licensed multi-source feed (no key required)
    let curl_bin = if cfg!(windows) { "curl.exe" } else { "curl" };
    let mut cmd = crate::proc::hidden_command(curl_bin);
    cmd.args(["-fsSL", "--max-time", "25", OPEN_FEED_URL]);
    if let Ok(out) = cmd.output() {
        if out.status.success() {
            let body = String::from_utf8_lossy(&out.stdout);
            let parsed = parse_hash_lines(&body, MAX_CACHED_HASHES);
            if !parsed.is_empty() {
                for h in parsed {
                    merged.insert(h);
                }
                sources.push("malicious-hash (MIT)");
            }
        }
    }

    // 2. Optional abuse.ch MalwareBazaar recent hashes when Auth-Key is configured
    if let Some(key) = abusech_auth_key.map(str::trim).filter(|k| !k.is_empty()) {
        // Pass Auth-Key via curl config on stdin so it never appears on the command line
        let mut mb_cmd = crate::proc::hidden_command(curl_bin);
        mb_cmd.args([
            "-fsSL",
            "--max-time",
            "20",
            "-X",
            "POST",
            "-d",
            "query=get_recent&selector=100",
            "-K",
            "-",
            MALWAREBAZAAR_API_URL,
        ]);
        mb_cmd.stdin(std::process::Stdio::piped());
        mb_cmd.stdout(std::process::Stdio::piped());
        mb_cmd.stderr(std::process::Stdio::piped());
        if let Ok(mut child) = mb_cmd.spawn() {
            if let Some(mut stdin) = child.stdin.take() {
                use std::io::Write;
                let _ = writeln!(stdin, "header = \"Auth-Key: {}\"", key);
            }
            if let Ok(out) = child.wait_with_output() {
                if out.status.success() {
                    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                        if let Some(arr) = val["data"].as_array() {
                            let mut added = 0usize;
                            for item in arr {
                                if let Some(sha) = item["sha256_hash"].as_str() {
                                    if sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                                        merged.insert(sha.to_ascii_lowercase());
                                        added += 1;
                                    }
                                }
                            }
                            if added > 0 {
                                sources.push("abuse.ch MalwareBazaar");
                            }
                        }
                    }
                }
            }
        }
    }

    if merged.is_empty() {
        return Err("Failed to fetch malware hash feed (check internet connection).".to_string());
    }

    let hashes_vec: Vec<String> = merged.into_iter().take(MAX_CACHED_HASHES).collect();
    let updated_at = Utc::now().to_rfc3339();
    let source = format!("Live update: {}", sources.join(" + "));
    let count = hashes_vec.len();

    let cache = MalwareHashCache {
        source: source.clone(),
        updated_at: updated_at.clone(),
        hashes: hashes_vec,
    };

    fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    let json = serde_json::to_string(&cache).map_err(|e| e.to_string())?;
    fs::write(data_dir.join(HASHES_CACHE_FILE), json).map_err(|e| e.to_string())?;

    Ok(MalwareHashStatus {
        source,
        updated_at,
        entry_count: count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_malware_hashes_load_and_lookup() {
        let db = MalwareHashDb::load(None);
        assert!(db.len() >= 10_000, "Expected >= 10,000 bundled hashes, got {}", db.len());
        let sample = db.hashes.iter().next().unwrap().clone();
        assert!(db.contains_sha256(&sample));
        assert!(db.contains_sha256(&sample.to_ascii_uppercase()));
        assert!(!db.contains_sha256("0000000000000000000000000000000000000000000000000000000000000000"));
    }
}
