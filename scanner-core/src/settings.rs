//! Persisted application settings (API keys and YARA rule folders) stored in app data dir.

use crate::models::AppSettings;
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
}

pub struct SettingsStore {
    path: PathBuf,
}

impl SettingsStore {
    pub fn new(data_dir: impl Into<PathBuf>) -> Result<Self, SettingsError> {
        let dir = data_dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Self {
            path: dir.join(SETTINGS_FILE),
        })
    }

    pub fn load(&self) -> Result<AppSettings, SettingsError> {
        if !self.path.exists() {
            return Ok(AppSettings::default());
        }
        let raw = fs::read_to_string(&self.path)?;
        if raw.trim().is_empty() {
            return Ok(AppSettings::default());
        }
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn save(&self, settings: &AppSettings) -> Result<(), SettingsError> {
        let tmp = self.path.with_extension("json.tmp");
        let json = serde_json::to_string_pretty(settings)?;
        fs::write(&tmp, json)?;
        fs::rename(tmp, &self.path)?;
        Ok(())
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
    pub fn save_preferences(&self, mut settings: AppSettings) -> Result<AppSettings, SettingsError> {
        let _guard = settings_lock();
        let current = self.load()?;
        settings.watch_mode_enabled = current.watch_mode_enabled;
        settings.watch_paused = current.watch_paused;
        self.save(&settings)?;
        Ok(settings)
    }
}

fn settings_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}
