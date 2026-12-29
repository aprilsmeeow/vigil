//! Keeps Vigil from scanning its own executable, install folder and data.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

fn norm(p: &Path) -> String {
    let s = p.to_string_lossy().replace('/', "\\").to_lowercase();
    s.strip_prefix("\\\\?\\").unwrap_or(&s).trim_end_matches('\\').to_string()
}

struct Own {
    exe: Option<String>,
    exe_len: u64,
    exe_path: Option<PathBuf>,
    dirs: Vec<String>,
}

/// The folder holding the exe counts as an install folder only when it is dedicated to Vigil,
/// so running the portable exe from Downloads never hides Downloads.
pub fn install_dir_for(exe: &Path) -> Option<PathBuf> {
    let dir = exe.parent()?;
    let name = dir.file_name()?.to_string_lossy().to_lowercase();
    let installed = dir.join("Uninstall.exe").is_file() && dir.join("THIRD_PARTY_NOTICES.txt").is_file();
    (installed || name == "vigil").then(|| dir.to_path_buf())
}

fn own() -> &'static Own {
    static O: OnceLock<Own> = OnceLock::new();
    O.get_or_init(|| {
        let exe_path = std::env::current_exe().ok();
        let mut dirs = Vec::new();
        if cfg!(windows) {
            if let Some(d) = exe_path.as_deref().and_then(install_dir_for) {
                dirs.push(norm(&d));
            }
            if let Some(d) = crate::elevation::protected_dir() {
                dirs.push(norm(&d));
            }
            if let Ok(local) = std::env::var("LOCALAPPDATA") {
                dirs.push(norm(&Path::new(&local).join("Vigil")));
            }
        }
        Own {
            exe: exe_path.as_deref().map(norm),
            exe_len: exe_path.as_ref().and_then(|p| std::fs::metadata(p).ok()).map_or(0, |m| m.len()),
            exe_path,
            dirs,
        }
    })
}

/// Pre-normalized exclusion list for directory walks.
pub struct Exclusions(Vec<String>);

impl Exclusions {
    pub fn new(dirs: &[PathBuf]) -> Self {
        Self(dirs.iter().map(|d| norm(d)).collect())
    }
    pub fn contains(&self, path: &Path) -> bool {
        let o = own();
        let p = norm(path);
        o.exe.as_deref() == Some(p.as_str()) || o.dirs.iter().chain(&self.0).any(|d| under(&p, d))
    }
}

pub fn is_under(path: &Path, dir: &Path) -> bool {
    under(&norm(path), &norm(dir))
}

fn under(p: &str, d: &str) -> bool {
    !d.is_empty() && p.starts_with(d) && (p.len() == d.len() || p.as_bytes()[d.len()] == b'\\')
}

/// True for Vigil's own executable, install folder and data folder (which holds the vault).
pub fn is_own_path(path: &Path) -> bool {
    let o = own();
    let p = norm(path);
    o.exe.as_deref() == Some(p.as_str()) || o.dirs.iter().any(|d| under(&p, d))
}

/// True for a byte-identical copy of the running executable.
pub fn is_own_image(data: &[u8]) -> bool {
    let o = own();
    if data.len() as u64 != o.exe_len || o.exe_len == 0 {
        return false;
    }
    static H: OnceLock<Option<String>> = OnceLock::new();
    let h = H.get_or_init(|| o.exe_path.as_ref().and_then(|p| std::fs::read(p).ok()).map(|b| crate::quarantine::sha256_hex(&b)));
    h.as_deref() == Some(crate::quarantine::sha256_hex(data).as_str())
}
