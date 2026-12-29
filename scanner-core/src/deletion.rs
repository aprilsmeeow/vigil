//! Permanent deletion. Runs only when the user clicks "Delete permanently" and confirms.
//! Targets come from scan history or the vault, never from a free-form path.

use crate::history::ScanHistoryStore;
use crate::memory::{ANTICHEAT_MARKERS, PROTECTED_GAMES};
use crate::models::{DeletionRecord, Detection};
use crate::quarantine::{sha256_hex, QuarantineVault};
use crate::remediation::{find_running_processes_for_file, terminate_pid, PendingRebootStore};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

pub const DELETED: &str = "Deleted permanently";
pub const ON_REBOOT: &str = "Scheduled for permanent deletion on reboot";

fn norm(p: &str) -> String {
    let s = p.trim().replace('/', "\\").to_lowercase();
    let s = s.strip_prefix("\\\\?\\").or_else(|| s.strip_prefix("\\??\\")).unwrap_or(&s);
    s.trim_end_matches('\\').to_string()
}

fn under(p: &str, dir: &str) -> bool {
    !dir.is_empty() && (p == dir || (p.starts_with(dir) && p.as_bytes()[dir.len()] == b'\\'))
}

const ANTICHEAT_DIRS: &[&str] = &[
    "easyanticheat", "easyanticheat_eos", "battleye", "riot vanguard", "faceit", "faceit ac", "xigncode",
    "gameguard", "anticheatexpert", "eaanticheat", "ea anticheat", "wellbia.com", "equ8", "nprotect",
];

/// Pure guard. Returns why a path may never be permanently deleted.
pub fn protected_reason(path: &str, windir: &str, own_dirs: &[String]) -> Option<String> {
    let p = norm(path);
    let parts: Vec<&str> = p.split('\\').collect();
    let name = parts.last().copied().unwrap_or("");
    if p.is_empty() || name.is_empty() {
        return Some("This detection has no file on disk.".into());
    }
    if p.contains("://") || path.contains("://") {
        return Some("This detection isn't a file on disk.".into());
    }
    if parts.iter().any(|c| *c == ".." || *c == ".") || (p.len() > 2 && p[2..].contains(':')) {
        return Some("This path can't be checked safely.".into());
    }
    if own_dirs.iter().any(|d| under(&p, &norm(d)))
        || name == "vigil.exe" || name.starts_with("vigil_") && name.ends_with(".exe")
        || parts.iter().any(|c| *c == "vigil elevated")
    {
        return Some("Vigil's own files can't be deleted.".into());
    }
    let drive_root = parts.len() > 2 && parts[0].len() == 2 && parts[0].ends_with(':');
    if under(&p, &norm(windir))
        || (drive_root && matches!(parts[1], "windows" | "system volume information" | "recovery" | "boot" | "efi" | "$winreagent"))
        || parts.iter().any(|c| matches!(*c, "winsxs" | "system32" | "syswow64"))
        || (drive_root && parts[1] == "programdata" && parts.get(2) == Some(&"microsoft") && parts.get(3).is_some_and(|c| c.starts_with("windows defender")))
        || (drive_root && parts[1].starts_with("program files") && parts.get(2).is_some_and(|c| c.starts_with("windows defender")))
    {
        return Some("Windows system files can't be deleted.".into());
    }
    if ANTICHEAT_MARKERS.iter().any(|m| name.contains(m)) || parts.iter().any(|c| ANTICHEAT_DIRS.contains(c)) {
        return Some("Anti-cheat files can't be deleted.".into());
    }
    if PROTECTED_GAMES.contains(&name) || name.ends_with("-win64-shipping.exe") {
        return Some("Game executables can't be deleted.".into());
    }
    None
}

fn windir() -> String {
    #[cfg(windows)]
    if let Some((w, _)) = crate::proc::system_dirs() {
        return w.to_string_lossy().into_owned();
    }
    "C:\\Windows".into()
}

/// Full guard for a path on this machine, including links and short names.
pub fn guard(path: &str, data_dir: &Path) -> Option<String> {
    let mut own = vec![data_dir.to_string_lossy().into_owned()];
    if let Ok(exe) = std::env::current_exe() {
        own.push(exe.to_string_lossy().into_owned());
        if let Some(d) = crate::selfguard::install_dir_for(&exe) {
            own.push(d.to_string_lossy().into_owned());
        }
    }
    let w = windir();
    if let Some(r) = protected_reason(path, &w, &own) {
        return Some(r);
    }
    let p = Path::new(path);
    if !p.is_absolute() {
        return Some("This detection has no file on disk.".into());
    }
    if crate::selfguard::is_own_path(p) {
        return Some("Vigil's own files can't be deleted.".into());
    }
    if let Ok(real) = fs::canonicalize(p) {
        let real = real.to_string_lossy();
        if let Some(r) = protected_reason(&real, &w, &own) {
            return Some(r);
        }
        if crate::selfguard::is_own_path(Path::new(real.as_ref())) {
            return Some("Vigil's own files can't be deleted.".into());
        }
    }
    None
}

fn guard_detection(d: &Detection, data_dir: &Path) -> Option<String> {
    if d.deletion.is_some() {
        return Some("Already deleted.".into());
    }
    if d.memory_info.is_some() {
        return Some("Memory findings aren't files on disk.".into());
    }
    if d.driver_info.is_some() {
        return Some("Kernel drivers can't be deleted here.".into());
    }
    guard(target(d), data_dir)
}

fn target(d: &Detection) -> &str {
    d.archive_path.as_deref().unwrap_or(&d.file_path)
}

/// Dropped files and self-copies linked to a detection.
pub fn family_paths(d: &Detection) -> Vec<String> {
    let Some(g) = &d.lineage else { return vec![] };
    let mut out: Vec<String> = vec![];
    for e in &g.edges {
        let id = match e.relation.as_str() {
            "dropped" if e.from == g.self_id => &e.to,
            "copied_self" if e.from == g.self_id => &e.to,
            "copied_self" if e.to == g.self_id => &e.from,
            _ => continue,
        };
        let Some(n) = g.nodes.iter().find(|n| &n.id == id && n.kind == "file") else { continue };
        let Some(p) = &n.path else { continue };
        if norm(p) != norm(target(d)) && !out.iter().any(|o| norm(o) == norm(p)) {
            out.push(p.clone());
        }
    }
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct DeletePlan {
    pub path: String,
    pub blocked_reason: Option<String>,
    pub running: Vec<String>,
    pub family: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct DeleteResult {
    pub deleted: bool,
    pub scheduled: bool,
    pub locked: bool,
    pub stopped: usize,
    pub related_deleted: Vec<String>,
    pub skipped: Vec<String>,
    pub message: String,
}

fn find(data_dir: &Path, scan_id: &str, det_id: &str) -> Result<(ScanHistoryStore, Detection), String> {
    let store = ScanHistoryStore::new(data_dir).map_err(|e| e.to_string())?;
    let rec = store.get(scan_id).map_err(|e| e.to_string())?.ok_or("That scan is no longer in history.")?;
    let d = rec.detections.into_iter().find(|d| d.id == det_id).ok_or("That detection is no longer in history.")?;
    Ok((store, d))
}

/// Why each path is protected, for disabling buttons.
pub fn check_paths(paths: &[String], data_dir: &Path) -> Vec<Option<String>> {
    paths.iter().map(|p| guard(p, data_dir)).collect()
}

fn blocked(d: &Detection, data_dir: &Path, vault_dir: &Path) -> Option<String> {
    if let Some(r) = guard_detection(d, data_dir) {
        return Some(r);
    }
    let t = target(d);
    match fs::symlink_metadata(t) {
        Err(_) => return Some("The file is no longer on disk.".into()),
        Ok(m) if !m.file_type().is_file() => return Some("Only regular files can be deleted.".into()),
        _ => {}
    }
    if PendingRebootStore::new(vault_dir).list().iter().any(|e| e.status == "pending_reboot" && norm(&e.original_path) == norm(t)) {
        return Some("This file is already scheduled for quarantine on reboot.".into());
    }
    find_running_processes_for_file(t).into_iter().find_map(|p| p.protected_reason.map(|r| format!("Protected process: {}", r)))
}

fn deletable_family(d: &Detection, data_dir: &Path) -> Vec<String> {
    family_paths(d).into_iter()
        .filter(|p| guard(p, data_dir).is_none() && fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file()))
        .collect()
}

pub fn plan(data_dir: &Path, vault_dir: &Path, scan_id: &str, det_id: &str) -> Result<DeletePlan, String> {
    let (_, d) = find(data_dir, scan_id, det_id)?;
    let path = target(&d).to_string();
    let blocked_reason = blocked(&d, data_dir, vault_dir);
    if blocked_reason.is_some() {
        return Ok(DeletePlan { path, blocked_reason, running: vec![], family: vec![] });
    }
    Ok(DeletePlan {
        running: find_running_processes_for_file(&path).into_iter().map(|p| format!("{} (PID {})", p.name, p.pid)).collect(),
        family: deletable_family(&d, data_dir),
        path,
        blocked_reason,
    })
}

enum Fail {
    Locked,
    Other(String),
}

fn is_locked(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::PermissionDenied || (cfg!(windows) && matches!(e.raw_os_error(), Some(32 | 33 | 5)))
}

/// Stops the file's processes, then removes it with an ordinary delete.
fn stop_and_remove(path: &str, stopped: &mut usize) -> Result<(), Fail> {
    let procs = find_running_processes_for_file(path);
    if let Some(r) = procs.iter().find_map(|p| p.protected_reason.clone()) {
        return Err(Fail::Other(format!("Protected process: {}", r)));
    }
    for p in &procs {
        if terminate_pid(p.pid).is_ok() {
            *stopped += 1;
            crate::diag::log(format!("delete: stopped {} (PID {})", p.name, p.pid));
        }
    }
    let mut res = fs::remove_file(path);
    if !procs.is_empty() {
        // Windows can hold the image briefly after the process ends.
        for _ in 0..5 {
            if !res.as_ref().is_err_and(is_locked) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
            res = fs::remove_file(path);
        }
    }
    res.map_err(|e| if is_locked(&e) { Fail::Locked } else { Fail::Other(e.to_string()) })
}

fn schedule_on_reboot(path: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT};
        let w: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
        if unsafe { MoveFileExW(w.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) } == 0 {
            return Err(format!("Windows refused to schedule the deletion. This needs admin rights. ({})", std::io::Error::last_os_error()));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Err("Delete on reboot is only available on Windows.".into())
    }
}

fn record(status: &str, on_reboot: bool, related: Vec<String>) -> DeletionRecord {
    DeletionRecord { status: status.into(), at: chrono::Utc::now().to_rfc3339(), on_reboot, related }
}

fn note(store: &ScanHistoryStore, path: &str, sha: Option<&str>, rec: &DeletionRecord) {
    crate::diag::log(format!("{}: {}{}", rec.status, path, sha.filter(|s| !s.is_empty()).map(|s| format!(" (sha256 {})", s)).unwrap_or_default()));
    if let Err(e) = store.mark_deleted(path, sha, rec) {
        crate::diag::log(format!("delete: could not update scan history: {}", e));
    }
}

/// Permanently deletes a detected file. With on_reboot, schedules it instead.
pub fn delete_detection(data_dir: &Path, vault_dir: &Path, scan_id: &str, det_id: &str, include_family: bool, on_reboot: bool) -> Result<DeleteResult, String> {
    let (store, d) = find(data_dir, scan_id, det_id)?;
    let path = target(&d).to_string();
    if let Some(r) = blocked(&d, data_dir, vault_dir) {
        crate::diag::log(format!("delete refused: {}: {}", path, r));
        return Err(r);
    }
    let sha = d.archive_path.is_none().then_some(d.sha256.as_str()).filter(|s| s.len() == 64);
    if let Ok(bytes) = fs::read(&path) {
        if crate::selfguard::is_own_image(&bytes) {
            return Err("Vigil's own files can't be deleted.".into());
        }
        if sha.is_some_and(|s| !s.eq_ignore_ascii_case(&sha256_hex(&bytes))) {
            return Err("This file has changed since it was scanned. Scan it again before deleting.".into());
        }
    }
    let family = if include_family { deletable_family(&d, data_dir) } else { vec![] };
    let mut out = DeleteResult::default();
    if on_reboot {
        schedule_on_reboot(&path)?;
        out.scheduled = true;
    } else {
        match stop_and_remove(&path, &mut out.stopped) {
            Ok(()) => out.deleted = true,
            Err(Fail::Locked) => {
                crate::diag::log(format!("delete: file is locked: {}", path));
                out.locked = true;
                out.message = "Windows has this file locked.".into();
                return Ok(out);
            }
            Err(Fail::Other(e)) => {
                crate::diag::log(format!("delete failed: {}: {}", path, e));
                return Err(e);
            }
        }
    }
    for f in family {
        match stop_and_remove(&f, &mut out.stopped) {
            Ok(()) => {
                note(&store, &f, None, &record(DELETED, false, vec![]));
                out.related_deleted.push(f);
            }
            Err(Fail::Locked) => out.skipped.push(format!("{} (locked)", f)),
            Err(Fail::Other(e)) => out.skipped.push(format!("{} ({})", f, e)),
        }
    }
    let status = if on_reboot { ON_REBOOT } else { DELETED };
    note(&store, &path, sha, &record(status, on_reboot, out.related_deleted.clone()));
    out.message = status.into();
    Ok(out)
}

/// Permanently deletes one vault entry, optionally with the rest of its family group.
pub fn delete_vault_entry(data_dir: &Path, vault_dir: &Path, id: &str, include_family: bool) -> Result<DeleteResult, String> {
    let vault = QuarantineVault::new(PathBuf::from(vault_dir)).map_err(|e| e.to_string())?;
    let store = ScanHistoryStore::new(data_dir).map_err(|e| e.to_string())?;
    let all = vault.list().map_err(|e| e.to_string())?;
    let main = all.iter().find(|e| e.id == id).ok_or("That item is no longer in quarantine.")?;
    if let Some(r) = guard(&main.original_path, data_dir) {
        crate::diag::log(format!("delete refused: {}: {}", main.original_path, r));
        return Err(r);
    }
    vault.delete_permanently(id).map_err(|e| e.to_string())?;
    let mut out = DeleteResult { deleted: true, message: DELETED.into(), ..Default::default() };
    if let (true, Some(g)) = (include_family, &main.family_group_id) {
        for e in all.iter().filter(|e| e.id != id && e.family_group_id.as_ref() == Some(g)) {
            let r = match guard(&e.original_path, data_dir) {
                Some(r) => Err(r),
                None => vault.delete_permanently(&e.id).map(|_| ()).map_err(|e| e.to_string()),
            };
            match r {
                Ok(()) => {
                    note(&store, &e.original_path, Some(&e.original_sha256), &record(DELETED, false, vec![]));
                    out.related_deleted.push(e.original_path.clone());
                }
                Err(why) => out.skipped.push(format!("{} ({})", e.original_path, why)),
            }
        }
    }
    note(&store, &main.original_path, Some(&main.original_sha256), &record(DELETED, false, out.related_deleted.clone()));
    Ok(out)
}
