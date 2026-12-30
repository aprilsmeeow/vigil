//! Persisted application settings (YARA rule folders, Sentry options, ...) stored in the app data dir.
//! API keys are NOT stored here: they live in Windows Credential Manager (see `secrets`).

use crate::models::AppSettings;
use crate::secrets::{self, ApiKeyKind};
use std::fs;
use std::path::PathBuf;
use thiserror::Error;

const SETTINGS_FILE: &str = "settings.json";

#[derive(Debug, Error)]
pub enum SettingsError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Credential storage error: {0}")]
    Secret(String),
}

pub struct SettingsStore {
    path: PathBuf,
}

fn key_slot(settings: &mut AppSettings, kind: ApiKeyKind) -> &mut String {
    match kind {
        ApiKeyKind::VirusTotal => &mut settings.virustotal_api_key,
        ApiKeyKind::MalwareBazaar => &mut settings.malwarebazaar_auth_key,
    }
}

impl SettingsStore {
    pub fn new(data_dir: impl Into<PathBuf>) -> Result<Self, SettingsError> {
        let dir = data_dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Self {
            path: dir.join(SETTINGS_FILE),
        })
    }

    fn dir(&self) -> PathBuf {
        secrets::data_dir_of(&self.path)
    }

    fn read_file(&self) -> Result<AppSettings, SettingsError> {
        if !self.path.exists() {
            return Ok(AppSettings::default());
        }
        let raw = fs::read_to_string(&self.path)?;
        if raw.trim().is_empty() {
            return Ok(AppSettings::default());
        }
        Ok(serde_json::from_str(&raw)?)
    }

    /// Load settings. Key fields are always empty here; use `load_for_ui` for masked
    /// values or `api_key` to read a stored key. Any plaintext keys left in
    /// settings.json by older versions are moved into secure storage and blanked.
    pub fn load(&self) -> Result<AppSettings, SettingsError> {
        let mut settings = self.read_file()?;
        self.migrate_plaintext_keys(&mut settings);
        // If migration failed, fall back to the legacy plaintext so lookups keep working.
        let dir = self.dir();
        for kind in ApiKeyKind::ALL {
            if !key_slot(&mut settings, kind).trim().is_empty()
                && secrets::read_key(&dir, kind).is_none()
            {
                let plain = key_slot(&mut settings, kind).trim().to_string();
                *key_slot(&mut settings, kind) = plain;
            } else {
                key_slot(&mut settings, kind).clear();
            }
        }
        Ok(settings)
    }

    /// Move plaintext keys from an older settings.json into secure storage, then blank
    /// them in the file. If secure storage fails, the plaintext is kept so the key is
    /// not lost, and it is retried on the next load.
    fn migrate_plaintext_keys(&self, settings: &mut AppSettings) {
        let dir = self.dir();
        let mut changed = false;
        for kind in ApiKeyKind::ALL {
            let slot = key_slot(settings, kind);
            let plain = slot.trim().to_string();
            if plain.is_empty() {
                if !slot.is_empty() {
                    slot.clear();
                    changed = true;
                }
                continue;
            }
            if secrets::write_key(&dir, kind, &plain).is_ok() {
                slot.clear();
                changed = true;
            }
        }
        if changed {
            // Any key that could not be migrated stays in the file until the next load.
            let _ = self.write_file(settings);
        }
    }

    /// Read one stored API key from secure storage (migrating legacy plaintext first).
    pub fn api_key(&self, kind: ApiKeyKind) -> Option<String> {
        let _ = self.load();
        secrets::read_key(&self.dir(), kind)
    }

    /// Settings for the UI: key fields hold only a mask ("••••1234") or "".
    pub fn load_for_ui(&self) -> Result<AppSettings, SettingsError> {
        let mut settings = self.load()?;
        let dir = self.dir();
        for kind in ApiKeyKind::ALL {
            let stored = secrets::read_key(&dir, kind).or_else(|| {
                // Legacy plaintext kept only if secure storage was unavailable.
                let legacy = key_slot(&mut settings, kind).trim().to_string();
                if legacy.is_empty() { None } else { Some(legacy) }
            });
            let masked = stored.map(|k| secrets::mask_key(&k)).unwrap_or_default();
            *key_slot(&mut settings, kind) = masked;
        }
        Ok(settings)
    }

    fn write_file(&self, settings: &AppSettings) -> Result<(), SettingsError> {
        let tmp = self.path.with_extension("json.tmp");
        let json = serde_json::to_string_pretty(settings)?;
        fs::write(&tmp, json)?;
        fs::rename(tmp, &self.path)?;
        Ok(())
    }

    /// Persist settings. Key fields are never written to settings.json.
    pub fn save(&self, settings: &AppSettings) -> Result<(), SettingsError> {
        let mut clean = settings.clone();
        // Never write keys to settings.json, except a legacy plaintext key that could
        // not be moved into secure storage yet (so it is not lost).
        let mut existing = self.read_file().unwrap_or_default();
        let dir = self.dir();
        for kind in ApiKeyKind::ALL {
            let legacy = key_slot(&mut existing, kind).trim().to_string();
            let keep = if !legacy.is_empty() && secrets::read_key(&dir, kind).is_none() {
                legacy
            } else {
                String::new()
            };
            *key_slot(&mut clean, kind) = keep;
        }
        self.write_file(&clean)
    }

    /// Atomically read, change and persist settings.
    pub fn update(
        &self,
        change: impl FnOnce(&mut AppSettings),
    ) -> Result<AppSettings, SettingsError> {
        let _guard = settings_lock();
        let mut settings = self.load()?;
        change(&mut settings);
        self.save(&settings)?;
        self.load()
    }

    /// The only user-facing switch that changes whether Sentry is enabled.
    pub fn set_watch_mode(&self, enabled: Option<bool>) -> Result<AppSettings, SettingsError> {
        self.update(|s| {
            s.watch_mode_enabled = enabled.unwrap_or(!s.watch_mode_enabled);
            if !s.watch_mode_enabled {
                s.watch_paused = false;
            }
        })
    }

    /// Save other preferences while retaining the separately managed Sentry state.
    /// A settings panel may hold an older snapshot loaded before the last toggle.
    ///
    /// Key fields in `settings` are values submitted by the UI: a masked value keeps
    /// the stored key, an empty value deletes it, anything else replaces it.
    /// Returns the UI view (masked keys).
    pub fn save_preferences(&self, mut settings: AppSettings) -> Result<AppSettings, SettingsError> {
        let _guard = settings_lock();
        let current = self.load()?;
        let dir = self.dir();
        for kind in ApiKeyKind::ALL {
            let submitted = key_slot(&mut settings, kind).clone();
            secrets::apply_submitted_key(&dir, kind, &submitted).map_err(SettingsError::Secret)?;
        }
        settings.watch_mode_enabled = current.watch_mode_enabled;
        settings.watch_paused = current.watch_paused;
        settings.defender_disabled_notice_dismissed =
            settings.defender_disabled_notice_dismissed || current.defender_disabled_notice_dismissed;
        self.save(&settings)?;
        self.load_for_ui()
    }
}

fn settings_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "vigil-settings-test-{}-{}-{}",
            name,
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn migrates_plaintext_keys_and_blanks_file() {
        let dir = temp_dir("migrate");
        fs::write(
            dir.join(SETTINGS_FILE),
            r#"{"virustotal_api_key":"vt-secret-1234abcd","malwarebazaar_auth_key":"mb-secret-9876wxyz","skip_anticheat_processes":false}"#,
        )
        .unwrap();
        let store = SettingsStore::new(&dir).unwrap();
        let loaded = store.load().unwrap();
        assert!(loaded.virustotal_api_key.is_empty());
        assert!(loaded.malwarebazaar_auth_key.is_empty());
        assert!(!loaded.skip_anticheat_processes);

        let on_disk = fs::read_to_string(dir.join(SETTINGS_FILE)).unwrap();
        assert!(!on_disk.contains("vt-secret-1234abcd"), "{on_disk}");
        assert!(!on_disk.contains("mb-secret-9876wxyz"), "{on_disk}");

        assert_eq!(
            store.api_key(ApiKeyKind::VirusTotal).as_deref(),
            Some("vt-secret-1234abcd")
        );
        assert_eq!(
            store.api_key(ApiKeyKind::MalwareBazaar).as_deref(),
            Some("mb-secret-9876wxyz")
        );

        let ui = store.load_for_ui().unwrap();
        assert_eq!(ui.virustotal_api_key, "••••abcd");
        assert_eq!(ui.malwarebazaar_auth_key, "••••wxyz");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn masked_save_keeps_key_new_value_replaces_empty_deletes() {
        let dir = temp_dir("save");
        let store = SettingsStore::new(&dir).unwrap();

        let mut s = AppSettings::default();
        s.virustotal_api_key = "first-key-aaaa1111".into();
        s.malwarebazaar_auth_key = "mb-key-bbbb2222".into();
        let ui = store.save_preferences(s).unwrap();
        assert_eq!(ui.virustotal_api_key, "••••1111");
        assert_eq!(ui.malwarebazaar_auth_key, "••••2222");
        let on_disk = fs::read_to_string(dir.join(SETTINGS_FILE)).unwrap();
        assert!(!on_disk.contains("aaaa1111") && !on_disk.contains("bbbb2222"));

        // Saving the UI snapshot back (masked) keeps both keys, e.g. from the Sentry tab.
        let mut again = ui.clone();
        again.watch_process_check_enabled = true;
        let ui2 = store.save_preferences(again).unwrap();
        assert!(ui2.watch_process_check_enabled);
        assert_eq!(
            store.api_key(ApiKeyKind::VirusTotal).as_deref(),
            Some("first-key-aaaa1111")
        );
        assert_eq!(
            store.api_key(ApiKeyKind::MalwareBazaar).as_deref(),
            Some("mb-key-bbbb2222")
        );

        // A new value replaces; an empty value deletes.
        let mut change = ui2.clone();
        change.virustotal_api_key = "second-key-cccc3333".into();
        change.malwarebazaar_auth_key = String::new();
        let ui3 = store.save_preferences(change).unwrap();
        assert_eq!(ui3.virustotal_api_key, "••••3333");
        assert_eq!(ui3.malwarebazaar_auth_key, "");
        assert_eq!(
            store.api_key(ApiKeyKind::VirusTotal).as_deref(),
            Some("second-key-cccc3333")
        );
        assert_eq!(store.api_key(ApiKeyKind::MalwareBazaar), None);

        // Internal saves never write keys to disk.
        let mut internal = store.load().unwrap();
        internal.virustotal_api_key = "should-not-be-written".into();
        store.save(&internal).unwrap();
        let on_disk = fs::read_to_string(dir.join(SETTINGS_FILE)).unwrap();
        assert!(!on_disk.contains("should-not-be-written"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn masking_rules() {
        assert_eq!(secrets::mask_key(""), "");
        assert_eq!(secrets::mask_key("abcd"), "••••");
        assert_eq!(secrets::mask_key("abcde"), "••••bcde");
        assert_eq!(secrets::mask_key("0123456789abcdef"), "••••cdef");
        assert!(secrets::is_masked_value("••••cdef"));
        assert!(!secrets::is_masked_value("cdef"));
    }
}
