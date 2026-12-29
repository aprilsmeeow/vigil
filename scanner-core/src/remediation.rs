//! User-clicked remediation for running or locked detections:
//!   - Stop & Quarantine: lists running processes for a detected file, enforces strict
//!     protection safeguards (never kills anti-cheat, protected games, PPL, Windows system,
//!     or Vigil itself), terminates only user-confirmed processes, and quarantines the file.
//!   - Quarantine on Reboot: schedules MoveFileExW(MOVEFILE_DELAY_UNTIL_REBOOT) into
//!     <vault>/pending/<id>.staged, tracks pending entries in pending_reboot.json with
//!     cancellation support, and finalizes moved files into the reversible .qvault on next launch.

use crate::memory::should_skip_process;
use crate::models::{QuarantineEntry, SeverityLevel};
use crate::quarantine::{sha256_hex, QuarantineError, QuarantineVault};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

const PENDING_FILE: &str = "pending_reboot.json";
const PENDING_DIR: &str = "pending";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunningProcessInfo {
    pub pid: u32,
    pub name: String,
    pub exe_path: String,
    /// Non-None when this process is protected and must NEVER be terminated.
    pub protected_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StopAndQuarantineResult {
    pub terminated_pids: Vec<u32>,
    pub quarantined_entry: Option<QuarantineEntry>,
    /// True when the file remained locked even after stopping processes (offer Quarantine on reboot).
    pub still_locked: bool,
    pub blocked_reason: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingRebootEntry {
    pub id: String,
    pub original_path: String,
    pub file_name: String,
    pub staged_path: String,
    pub original_sha256: String,
    pub file_size: u64,
    pub classification_label: String,
    pub severity: SeverityLevel,
    pub description: String,
    pub scheduled_at: String,
    /// "pending_reboot" | "completed" | "cancelled" | "failed"
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingRebootFinalizeReport {
    pub finalized: Vec<QuarantineEntry>,
    pub still_pending: usize,
    pub failed: Vec<String>,
}

/// Pure safeguard check: returns Ok(()) if a process may be terminated on explicit user click,
/// or Err(reason) if it is protected (anti-cheat, protected game, PPL, system, or Vigil).
pub fn check_termination_allowed(
    process_name: &str,
    pid: u32,
    self_pid: u32,
    loaded_modules: &[String],
    is_protected_ppl: bool,
) -> Result<(), String> {
    if let Some(reason) = should_skip_process(
        process_name,
        pid,
        self_pid,
        loaded_modules,
        true, // ALWAYS protect anti-cheat & protected games during termination
        is_protected_ppl,
    ) {
        return Err(reason);
    }
    // Extra critical Windows user-mode processes that must never be killed
    const EXTRA_SYSTEM: &[&str] = &[
        "lsass.exe",
        "services.exe",
        "winlogon.exe",
        "explorer.exe",
        "dwm.exe",
        "svchost.exe",
        "fontdrvhost.exe",
        "sihost.exe",
        "taskhostw.exe",
        "msmpeng.exe",
        "securityhealthservice.exe",
    ];
    let low = process_name.to_ascii_lowercase();
    if EXTRA_SYSTEM.iter().any(|s| *s == low) {
        return Err(format!("Protected Windows system process ({})", process_name));
    }
    Ok(())
}

fn norm_path(p: &str) -> String {
    p.trim()
        .strip_prefix("\\\\?\\")
        .unwrap_or(p.trim())
        .replace('/', "\\")
        .to_ascii_lowercase()
}

/// Find running processes whose executable matches `file_path`.
pub fn find_running_processes_for_file(file_path: &str) -> Vec<RunningProcessInfo> {
    #[cfg(windows)]
    {
        windows_proc::find_for_file(file_path)
    }
    #[cfg(not(windows))]
    {
        preview_proc::find_for_file(file_path)
    }
}

/// User-confirmed Stop & Quarantine.
/// Refuses if any matching process is protected. Terminates matching processes, then quarantines.
pub fn stop_and_quarantine_file(
    vault: &QuarantineVault,
    file_path: &Path,
    classification_label: &str,
    severity: SeverityLevel,
    description: &str,
) -> StopAndQuarantineResult {
    let path_str = file_path.to_string_lossy().to_string();
    let procs = find_running_processes_for_file(&path_str);

    for p in &procs {
        if let Some(ref reason) = p.protected_reason {
            return StopAndQuarantineResult {
                terminated_pids: Vec::new(),
                quarantined_entry: None,
                still_locked: false,
                blocked_reason: Some(reason.clone()),
                message: format!(
                    "Refused to stop {} (PID {}): {}",
                    p.name, p.pid, reason
                ),
            };
        }
    }

    let mut terminated = Vec::new();
    for p in &procs {
        if terminate_pid(p.pid).is_ok() {
            terminated.push(p.pid);
        }
    }

    match vault.quarantine_file(file_path, classification_label, severity, description) {
        Ok(entry) => StopAndQuarantineResult {
            terminated_pids: terminated.clone(),
            quarantined_entry: Some(entry),
            still_locked: false,
            blocked_reason: None,
            message: if terminated.is_empty() {
                "File quarantined.".to_string()
            } else {
                format!(
                    "Stopped {} process(es) and moved file to quarantine.",
                    terminated.len()
                )
            },
        },
        Err(QuarantineError::Io(io_err)) => {
            let locked = matches!(
                io_err.kind(),
                std::io::ErrorKind::PermissionDenied
            ) || matches!(io_err.raw_os_error(), Some(32) | Some(33) | Some(5));
            StopAndQuarantineResult {
                terminated_pids: terminated,
                quarantined_entry: None,
                still_locked: locked,
                blocked_reason: None,
                message: if locked {
                    "File is still locked by Windows. You can schedule Quarantine on reboot.".to_string()
                } else {
                    format!("Quarantine failed: {}", io_err)
                },
            }
        }
        Err(e) => StopAndQuarantineResult {
            terminated_pids: terminated,
            quarantined_entry: None,
            still_locked: false,
            blocked_reason: None,
            message: format!("Quarantine failed: {}", e),
        },
    }
}

pub(crate) fn terminate_pid(pid: u32) -> Result<(), String> {
    #[cfg(windows)]
    {
        windows_proc::terminate(pid)
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Pending Reboot Quarantine Store
// ---------------------------------------------------------------------------

pub struct PendingRebootStore {
    vault_dir: PathBuf,
}

impl PendingRebootStore {
    pub fn new(vault_dir: impl Into<PathBuf>) -> Self {
        Self {
            vault_dir: vault_dir.into(),
        }
    }

    fn manifest_path(&self) -> PathBuf {
        self.vault_dir.join(PENDING_FILE)
    }

    pub fn pending_dir(&self) -> PathBuf {
        self.vault_dir.join(PENDING_DIR)
    }

    pub fn list(&self) -> Vec<PendingRebootEntry> {
        let p = self.manifest_path();
        let Ok(raw) = fs::read_to_string(&p) else {
            return Vec::new();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    fn save(&self, entries: &[PendingRebootEntry]) -> Result<(), String> {
        fs::create_dir_all(&self.vault_dir).map_err(|e| e.to_string())?;
        let tmp = self.vault_dir.join("pending_reboot.json.tmp");
        let json = serde_json::to_string_pretty(entries).map_err(|e| e.to_string())?;
        fs::write(&tmp, json).map_err(|e| e.to_string())?;
        fs::rename(&tmp, self.manifest_path()).map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Schedule a locked file to be moved into `<vault>/pending/<id>.staged` on next Windows reboot.
    pub fn schedule(
        &self,
        original_path: &Path,
        classification_label: &str,
        severity: SeverityLevel,
        description: &str,
    ) -> Result<PendingRebootEntry, String> {
        fs::create_dir_all(self.pending_dir()).map_err(|e| e.to_string())?;
        let orig_str = original_path.to_string_lossy().to_string();
        let file_name = original_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown")
            .to_string();

        // Read metadata/hash if possible (locked files may still allow shared read; if not, compute on finalize)
        let (file_size, original_sha256) = match fs::read(original_path) {
            Ok(bytes) => (bytes.len() as u64, sha256_hex(&bytes)),
            Err(_) => {
                let sz = fs::metadata(original_path).map(|m| m.len()).unwrap_or(0);
                (sz, "pending-reboot".to_string())
            }
        };

        let id = Uuid::new_v4().to_string();
        let staged_path = self.pending_dir().join(format!("{}.staged", id));
        let staged_str = staged_path.to_string_lossy().to_string();

        #[cfg(windows)]
        {
            windows_proc::schedule_move_on_reboot(&orig_str, &staged_str)?;
        }

        let entry = PendingRebootEntry {
            id,
            original_path: orig_str,
            file_name,
            staged_path: staged_str,
            original_sha256,
            file_size,
            classification_label: classification_label.to_string(),
            severity,
            description: description.to_string(),
            scheduled_at: Utc::now().to_rfc3339(),
            status: "pending_reboot".to_string(),
            note: Some("Windows will move this file before it starts on the next restart. Vigil will finish quarantining it when launched.".to_string()),
        };

        let mut list = self.list();
        // Replace any existing pending entry for the same original path
        let norm_orig = norm_path(&entry.original_path);
        list.retain(|e| norm_path(&e.original_path) != norm_orig);
        list.insert(0, entry.clone());
        self.save(&list)?;
        Ok(entry)
    }

    /// Cancel a pending reboot quarantine and remove its Windows PendingFileRenameOperations entry.
    pub fn cancel(&self, id: &str) -> Result<bool, String> {
        let mut list = self.list();
        let Some(pos) = list.iter().position(|e| e.id == id) else {
            return Ok(false);
        };
        let removed = list.remove(pos);
        #[cfg(windows)]
        {
            let _ = windows_proc::remove_pending_rename(&removed.original_path, &removed.staged_path);
        }
        let _ = fs::remove_file(&removed.staged_path);
        self.save(&list)?;
        Ok(true)
    }

    /// Called at Vigil startup: convert any staged files that Windows moved during reboot
    /// into normal reversible .qvault quarantine entries so Restore works normally.
    pub fn finalize_moved(&self, vault: &QuarantineVault) -> PendingRebootFinalizeReport {
        let entries = self.list();
        let mut remaining = Vec::new();
        let mut finalized = Vec::new();
        let mut failed = Vec::new();

        for mut entry in entries {
            if entry.status != "pending_reboot" {
                continue;
            }
            let staged = PathBuf::from(&entry.staged_path);
            if staged.exists() {
                match vault.quarantine_staged_file(
                    &staged,
                    &entry.original_path,
                    &entry.classification_label,
                    entry.severity,
                    &entry.description,
                ) {
                    Ok(q) => finalized.push(q),
                    Err(e) => {
                        let msg = format!("{}: {}", entry.file_name, e);
                        failed.push(msg.clone());
                        entry.note = Some(format!("Finalize failed: {}", e));
                        remaining.push(entry);
                    }
                }
            } else {
                remaining.push(entry);
            }
        }

        let still_pending = remaining.len();
        let _ = self.save(&remaining);
        PendingRebootFinalizeReport {
            finalized,
            still_pending,
            failed,
        }
    }
}

// ---------------------------------------------------------------------------
// Windows Process & Reboot Move Helpers
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod windows_proc {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT, MOVEFILE_REPLACE_EXISTING,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE,
        KEY_READ, KEY_WRITE, REG_MULTI_SZ,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    pub fn find_for_file(file_path: &str) -> Vec<RunningProcessInfo> {
        let target = norm_path(file_path);
        let self_pid = std::process::id();
        let mut out = Vec::new();

        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE {
            return out;
        }
        let mut pe: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        if unsafe { Process32FirstW(snap, &mut pe) } != 0 {
            loop {
                let pid = pe.th32ProcessID;
                let end = pe.szExeFile.iter().position(|&c| c == 0).unwrap_or(pe.szExeFile.len());
                let name = String::from_utf16_lossy(&pe.szExeFile[..end]);

                let mut exe_path = String::new();
                let mut is_ppl = false;
                let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
                if !h.is_null() {
                    let mut buf = vec![0u16; 1024];
                    let mut len = buf.len() as u32;
                    if unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) } != 0 {
                        exe_path = String::from_utf16_lossy(&buf[..len as usize]);
                    }
                    unsafe { CloseHandle(h) };
                } else if pid > 4 {
                    is_ppl = true;
                }

                if !exe_path.is_empty() && norm_path(&exe_path) == target {
                    let protected_reason =
                        check_termination_allowed(&name, pid, self_pid, &[], is_ppl).err();
                    out.push(RunningProcessInfo {
                        pid,
                        name,
                        exe_path,
                        protected_reason,
                    });
                }

                if unsafe { Process32NextW(snap, &mut pe) } == 0 {
                    break;
                }
            }
        }
        unsafe { CloseHandle(snap) };
        out
    }

    pub fn terminate(pid: u32) -> Result<(), String> {
        let h = unsafe { OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid) };
        if h.is_null() {
            return Err(format!(
                "Could not open PID {} for termination (error {})",
                pid,
                std::io::Error::last_os_error()
            ));
        }
        let ok = unsafe { TerminateProcess(h, 1) };
        if ok != 0 {
            unsafe { WaitForSingleObject(h, 3000) };
        }
        unsafe { CloseHandle(h) };
        if ok == 0 {
            return Err(format!(
                "TerminateProcess failed for PID {} (error {})",
                pid,
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    pub fn schedule_move_on_reboot(src: &str, dst: &str) -> Result<(), String> {
        let wsrc = wide(src);
        let wdst = wide(dst);
        let ok = unsafe {
            MoveFileExW(
                wsrc.as_ptr(),
                wdst.as_ptr(),
                MOVEFILE_DELAY_UNTIL_REBOOT | MOVEFILE_REPLACE_EXISTING,
            )
        };
        if ok == 0 {
            return Err(format!(
                "MoveFileExW(MOVEFILE_DELAY_UNTIL_REBOOT) failed (requires administrator rights): {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    pub fn remove_pending_rename(src: &str, dst: &str) -> Result<(), String> {
        let sub = wide("SYSTEM\\CurrentControlSet\\Control\\Session Manager");
        let val = wide("PendingFileRenameOperations");
        let mut hkey: HKEY = std::ptr::null_mut();
        if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.as_ptr(), 0, KEY_READ | KEY_WRITE, &mut hkey) } != 0 {
            return Err("Could not open Session Manager registry key (requires admin)".to_string());
        }
        let mut size = 0u32;
        let mut rtype = 0u32;
        let _ = unsafe {
            RegQueryValueExW(hkey, val.as_ptr(), std::ptr::null_mut(), &mut rtype, std::ptr::null_mut(), &mut size)
        };
        if size < 4 {
            unsafe { RegCloseKey(hkey) };
            return Ok(());
        }
        let mut buf = vec![0u8; size as usize];
        if unsafe {
            RegQueryValueExW(hkey, val.as_ptr(), std::ptr::null_mut(), &mut rtype, buf.as_mut_ptr(), &mut size)
        } != 0 {
            unsafe { RegCloseKey(hkey) };
            return Err("Failed reading PendingFileRenameOperations".to_string());
        }

        let units: Vec<u16> = buf
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let strings: Vec<String> = units
            .split(|&u| u == 0)
            .map(String::from_utf16_lossy)
            .collect();

        let src_norm = norm_path(src);
        let dst_norm = norm_path(dst);
        let mut kept: Vec<String> = Vec::new();
        let mut i = 0;
        while i + 1 < strings.len() {
            let a = &strings[i];
            let b = &strings[i + 1];
            if a.is_empty() && b.is_empty() {
                break;
            }
            let a_clean = a.trim_start_matches("\\??\\").trim_start_matches('!');
            let b_clean = b.trim_start_matches("\\??\\").trim_start_matches('!');
            if !(norm_path(a_clean) == src_norm && norm_path(b_clean) == dst_norm) {
                kept.push(a.clone());
                kept.push(b.clone());
            }
            i += 2;
        }

        let mut new_units: Vec<u16> = Vec::new();
        for s in kept {
            new_units.extend(s.encode_utf16());
            new_units.push(0);
        }
        new_units.push(0);
        let new_bytes: Vec<u8> = new_units.iter().flat_map(|u| u.to_le_bytes()).collect();
        let _ = unsafe {
            RegSetValueExW(
                hkey,
                val.as_ptr(),
                0,
                REG_MULTI_SZ,
                new_bytes.as_ptr(),
                new_bytes.len() as u32,
            )
        };
        unsafe { RegCloseKey(hkey) };
        Ok(())
    }
}

#[cfg(not(windows))]
mod preview_proc {
    use super::*;

    pub fn find_for_file(file_path: &str) -> Vec<RunningProcessInfo> {
        let low = file_path.to_ascii_lowercase();
        let name = file_path.rsplit(['\\', '/']).next().unwrap_or(file_path).to_string();
        if low.contains("family_dropper") || low.contains("watched_cheat") || low.contains("warthunder_esp") {
            vec![RunningProcessInfo {
                pid: 6148,
                name,
                exe_path: file_path.to_string(),
                protected_reason: None,
            }]
        } else {
            Vec::new()
        }
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_stop_quarantine_safeguards_block_protected_processes() {
        // Anti-cheat & War Thunder
        assert!(check_termination_allowed("aces.exe", 5000, 100, &[], false).is_err());
        assert!(check_termination_allowed("EasyAntiCheat_EOS.exe", 5001, 100, &[], false).is_err());
        assert!(check_termination_allowed("game.exe", 5002, 100, &["vgk.sys".into()], false).is_err());
        // System & PPL
        assert!(check_termination_allowed("csrss.exe", 400, 100, &[], false).is_err());
        assert!(check_termination_allowed("lsass.exe", 600, 100, &[], false).is_err());
        assert!(check_termination_allowed("custom.exe", 700, 100, &[], true).is_err());
        // Vigil self
        assert!(check_termination_allowed("Vigil.exe", 100, 100, &[], false).is_err());
        assert!(check_termination_allowed("vigil.exe", 999, 100, &[], false).is_err());
        // Normal unsigned malware process is allowed
        assert!(check_termination_allowed("dropper.exe", 4321, 100, &[], false).is_ok());
    }

    #[test]
    fn test_pending_reboot_state_machine_and_restore() {
        let dir = tempdir().unwrap();
        let vault_dir = dir.path().join("vault");
        let vault = QuarantineVault::new(&vault_dir).unwrap();
        let store = PendingRebootStore::new(&vault_dir);

        let orig = dir.path().join("locked_malware.exe");
        fs::write(&orig, b"MZ_LOCKED_PAYLOAD_12345").unwrap();

        let entry = store
            .schedule(&orig, "Malicious", SeverityLevel::High, "Locked test file")
            .unwrap();
        assert_eq!(entry.status, "pending_reboot");
        assert_eq!(store.list().len(), 1);

        // Before reboot (staged file doesn't exist yet): finalize keeps it pending
        let pre = store.finalize_moved(&vault);
        assert_eq!(pre.finalized.len(), 0);
        assert_eq!(pre.still_pending, 1);

        // Simulate Windows moving original -> staged during reboot
        fs::rename(&orig, &entry.staged_path).unwrap();
        assert!(!orig.exists());

        // On next Vigil startup: finalize neutralizes into .qvault and clears pending
        let post = store.finalize_moved(&vault);
        assert_eq!(post.finalized.len(), 1);
        assert_eq!(post.still_pending, 0);
        assert!(store.list().is_empty());

        // Restore must bring the file back to original_path with verified SHA-256
        let restored = vault.restore(&post.finalized[0].id).unwrap();
        assert!(restored.sha256_verified);
        assert_eq!(fs::read(&orig).unwrap(), b"MZ_LOCKED_PAYLOAD_12345");
    }

    #[test]
    fn test_pending_reboot_cancel() {
        let dir = tempdir().unwrap();
        let vault_dir = dir.path().join("vault");
        let store = PendingRebootStore::new(&vault_dir);
        let orig = dir.path().join("sample.exe");
        fs::write(&orig, b"hello").unwrap();

        let entry = store
            .schedule(&orig, "Malicious", SeverityLevel::Medium, "Cancel test")
            .unwrap();
        assert_eq!(store.list().len(), 1);
        assert!(store.cancel(&entry.id).unwrap());
        assert!(store.list().is_empty());
    }
}
