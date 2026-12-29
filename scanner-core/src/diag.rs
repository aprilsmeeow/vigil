//! Small rotating diagnostic log. Disabled until init() is called by the app.
//! Only events, counts, timings and file paths are written; never file contents or keys.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const LOG_FILE: &str = "vigil.log";
pub const OLD_LOG_FILE: &str = "vigil.old.log";
const MAX_LOG_BYTES: u64 = 512 * 1024;

static DIR: Mutex<Option<PathBuf>> = Mutex::new(None);

/// Enable logging to <data_dir>/logs/vigil.log.
pub fn init(data_dir: &Path) {
    let dir = data_dir.join("logs");
    if fs::create_dir_all(&dir).is_ok() {
        *DIR.lock().unwrap_or_else(|e| e.into_inner()) = Some(dir);
    }
}

pub fn log(msg: impl AsRef<str>) {
    let guard = DIR.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(dir) = guard.as_ref() {
        append(dir, msg.as_ref(), MAX_LOG_BYTES);
    }
}

fn append(dir: &Path, msg: &str, max: u64) {
    let path = dir.join(LOG_FILE);
    if fs::metadata(&path).map(|m| m.len() >= max).unwrap_or(false) {
        let old = dir.join(OLD_LOG_FILE);
        let _ = fs::remove_file(&old);
        let _ = fs::rename(&path, &old);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
        let line: String = msg.chars().take(1000).map(|c| if c.is_control() { ' ' } else { c }).collect();
        let _ = writeln!(f, "{} {}", chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f"), line);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_rotates_and_stays_bounded() {
        let d = tempfile::tempdir().unwrap();
        for i in 0..200 {
            append(d.path(), &format!("line {}\nsecond", i), 1000);
        }
        assert!(d.path().join(OLD_LOG_FILE).exists());
        assert!(fs::metadata(d.path().join(LOG_FILE)).unwrap().len() < 1200);
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 2);
    }
}
