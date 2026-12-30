//! Lineage ("Family Tree") analysis for detections.
//!
//! Answers: does this detection create children, deploy itself, or deploy other malware?
//!
//! Static (scan time, cross-platform):
//!   - Embedded payloads: PE images hidden at a non-zero offset (resources / overlay / appended),
//!     packed archives embedded inside the file, and dropper indicators (process launch,
//!     download, injection, persistence and self-copy strings/imports).
//!   - Self-copies: other files on disk with the same SHA-256.
//!   - Siblings: other detections created within a short window in the same folder or typical
//!     drop folders (Temp, AppData, Startup, ProgramData) -> "likely dropped by".
//!   - Persistence links: startup audit entries whose target is the detection or a dropped file.
//!   - Process snapshot (Windows, read-only Toolhelp32): parent + child/descendant processes
//!     when the detection is currently running. Never terminates anything.
//!
//! Live (Sentry behavior monitoring): parent->child spawn edges and process->dropped-file
//! edges recorded from ETW-style events (see behavior.rs).
//!
//! Strictly observational: nothing here deletes, quarantines, or kills anything.

use crate::models::{
    Detection, LineageEdge, LineageGraph, LineageNode,
    SeverityLevel, StartupItem,
};
use crate::pe::parse_pe;
use crate::quarantine::sha256_hex;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;


/// Sibling correlation window (seconds).
pub const SIBLING_WINDOW_SECS: i64 = 180;
const MAX_HASH_BYTES: u64 = 64 * 1024 * 1024;
const MAX_EMBED_SCAN_BYTES: usize = 25 * 1024 * 1024;

pub fn norm(p: &str) -> String {
    p.replace('/', "\\").to_ascii_lowercase()
}

fn file_name_of(p: &str) -> String {
    Path::new(p)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(p)
        .to_string()
}

pub fn is_executable_type(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let lower = lower.split(" > ").next().unwrap_or(&lower).to_string();
    [".exe", ".dll", ".scr", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".com"]
        .iter()
        .any(|e| lower.ends_with(e))
}

pub fn is_drop_folder(path: &str) -> bool {
    let n = norm(path);
    // Match whole directory names only. A file in Documents (for example Documents\Cheats)
    // is never described as being in a typical drop folder.
    let parts: Vec<&str> = n.split('\\').collect();
    let dirs = if parts.len() > 1 { &parts[..parts.len() - 1] } else { &[] };
    if dirs.contains(&"documents") {
        return false;
    }
    dirs.iter()
        .any(|c| matches!(*c, "temp" | "tmp" | "appdata" | "startup" | "programdata"))
}

fn parent_dir(path: &str) -> String {
    let n = norm(path);
    match n.rfind('\\') {
        Some(i) => n[..i].to_string(),
        None => String::new(),
    }
}

fn file_time(path: &Path) -> Option<SystemTime> {
    let m = fs::metadata(path).ok()?;
    // Prefer modification time: on Linux, birth time is the time the file was written to this
    // disk (e.g. extracted/copied), and mtime is preserved by most droppers/extractors.
    m.modified().ok().or_else(|| m.created().ok())
}

fn rfc3339(t: SystemTime) -> String {
    let dt: DateTime<Utc> = t.into();
    dt.to_rfc3339()
}

fn secs_between(a: SystemTime, b: SystemTime) -> i64 {
    match a.duration_since(b) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    }
}

// ---------------------------------------------------------------------------
// Embedded payload + dropper indicator analysis
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct EmbeddedPayload {
    pub offset: usize,
    /// "pe" | "zip" | "rar" | "7z"
    pub kind: String,
    /// "resources/section" | "overlay/appended data"
    pub location: String,
    pub size: usize,
}

fn read_u32(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u16(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}

/// Validates an MZ header at 'off' that points to a PE signature with sane COFF fields.
fn valid_pe_at(d: &[u8], off: usize) -> bool {
    if d.get(off..off + 2) != Some(b"MZ") {
        return false;
    }
    let lfanew = match read_u32(d, off + 0x3C) {
        Some(v) => v as usize,
        None => return false,
    };
    if !(0x40..=0x1000).contains(&lfanew) {
        return false;
    }
    let pe = off + lfanew;
    if d.get(pe..pe + 4) != Some(b"PE\0\0") {
        return false;
    }
    let machine = read_u16(d, pe + 4).unwrap_or(0);
    let sections = read_u16(d, pe + 6).unwrap_or(0);
    matches!(machine, 0x014C | 0x8664 | 0x01C0 | 0x01C4 | 0xAA64 | 0x0200)
        && (1..=96).contains(&sections)
}

fn pe_image_end(d: &[u8]) -> Option<usize> {
    let pe = parse_pe(d)?;
    let end = pe
        .sections
        .iter()
        .map(|s| s.raw_offset as usize + s.raw_size as usize)
        .max()
        .unwrap_or(0);
    Some(end.min(d.len()))
}

/// Finds PE images and packed archives embedded at non-zero offsets.
pub fn find_embedded_payloads(data: &[u8]) -> Vec<EmbeddedPayload> {
    let mut out = Vec::new();
    if data.len() < 4 {
        return out;
    }
    let scan = &data[..data.len().min(MAX_EMBED_SCAN_BYTES)];
    let outer_is_pe = data.starts_with(b"MZ");
    let image_end = if outer_is_pe { pe_image_end(data) } else { None };
    let outer_is_archive = data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"Rar!")
        || data.starts_with(b"7z\xBC\xAF\x27\x1C");

    let mut i = 1usize;
    while i + 4 <= scan.len() {
        let b = scan[i];
        if b == b'M' && valid_pe_at(scan, i) {
            let location = match image_end {
                Some(end) if i >= end => "overlay/appended data",
                Some(_) => "resources/section",
                None => "embedded",
            };
            out.push(EmbeddedPayload {
                offset: i,
                kind: "pe".into(),
                location: location.into(),
                size: scan.len() - i,
            });
            i += 2;
        } else if !outer_is_archive {
            let kind = if scan[i..].starts_with(b"PK\x03\x04") {
                Some("zip")
            } else if scan[i..].starts_with(b"Rar!\x1A\x07") {
                Some("rar")
            } else if scan[i..].starts_with(b"7z\xBC\xAF\x27\x1C") {
                Some("7z")
            } else {
                None
            };
            if let Some(k) = kind {
                let location = match image_end {
                    Some(end) if i >= end => "overlay/appended data",
                    Some(_) => "resources/section",
                    None => "embedded",
                };
                out.push(EmbeddedPayload {
                    offset: i,
                    kind: k.into(),
                    location: location.into(),
                    size: scan.len() - i,
                });
            }
        }
        if out.len() >= 16 {
            break;
        }
        i += 1;
    }
    out
}

/// Dropper / deployment indicators found in imports or strings.
pub fn dropper_indicators(data: &[u8]) -> Vec<String> {
    let scan = &data[..data.len().min(4 * 1024 * 1024)];
    let mut text = String::from_utf8_lossy(scan).to_ascii_lowercase();
    // UTF-16LE -> ascii approximation
    let mut wide = Vec::with_capacity(scan.len() / 2);
    let mut i = 0;
    while i + 1 < scan.len() {
        if scan[i + 1] == 0 && (0x20..=0x7E).contains(&scan[i]) {
            wide.push(scan[i]);
        } else {
            wide.push(b'\n');
        }
        i += 2;
    }
    text.push('\n');
    text.push_str(&String::from_utf8_lossy(&wide).to_ascii_lowercase());

    let mut found = Vec::new();
    let mut add = |cond: bool, label: &str| {
        if cond && !found.iter().any(|f| f == label) {
            found.push(label.to_string());
        }
    };
    add(
        text.contains("createprocess"),
        "Launches processes (CreateProcess)",
    );
    add(text.contains("winexec"), "Launches programs (WinExec)");
    add(
        text.contains("shellexecute"),
        "Launches programs (ShellExecute)",
    );
    add(
        text.contains("urldownloadtofile"),
        "Downloads files from the internet (URLDownloadToFile)",
    );
    add(
        text.contains("writeprocessmemory") && text.contains("createremotethread"),
        "Injects code into other processes (WriteProcessMemory + CreateRemoteThread)",
    );
    add(
        text.contains("schtasks") && (text.contains("/create") || text.contains("create")),
        "Creates scheduled tasks (schtasks /create)",
    );
    add(
        text.contains("reg add") && text.contains("\\run"),
        "Adds a Run key autorun (reg add ...\\Run)",
    );
    let copies = text.contains("copyfile")
        || text.contains("copy-item")
        || text.contains("copy ")
        || text.contains("movefile")
        || text.contains("xcopy");
    let drop_loc = text.contains("appdata")
        || text.contains("%temp%")
        || text.contains("\\temp\\")
        || text.contains("startup")
        || text.contains("programdata");
    add(
        copies && drop_loc,
        "Copies itself/files into AppData, Temp, Startup or ProgramData",
    );
    add(
        text.contains("getmodulefilename") && copies && drop_loc,
        "Self-copy: reads its own path (GetModuleFileName) and copies it to a drop folder",
    );
    found
}

// ---------------------------------------------------------------------------
// Process snapshot
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcInfo {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub image_path: Option<String>,
    pub command_line: Option<String>,
    pub started_at: Option<String>,
}

/// Read-only process list. Windows: Toolhelp32 + QueryFullProcessImageNameW + GetProcessTimes.
/// Non-Windows preview: optional fixture '<sandbox>/.vigil_process_snapshot.json'.
pub fn snapshot_processes(sandbox_root: Option<&Path>) -> Vec<ProcInfo> {
    #[cfg(windows)]
    {
        let _ = sandbox_root;
        windows_snapshot::list_processes()
    }
    #[cfg(not(windows))]
    {
        let root = sandbox_root
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("/workspace/dev/preview-sandbox"));
        fs::read_to_string(root.join(".vigil_process_snapshot.json"))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }
}

/// Read-only process list for quick lookups. Anti-cheat and protected game processes
/// are listed by name only and are never opened.
#[cfg(windows)]
pub fn snapshot_processes_light() -> Vec<ProcInfo> {
    windows_snapshot::list_processes_filtered(true)
}

#[cfg(windows)]
mod windows_snapshot {
    use super::ProcInfo;
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, QueryFullProcessImageNameW,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    fn wide_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        OsString::from_wide(&buf[..len]).to_string_lossy().to_string()
    }

    fn filetime_to_rfc3339(ft: FILETIME) -> Option<String> {
        let ticks = ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64;
        if ticks == 0 {
            return None;
        }
        // 100ns ticks since 1601-01-01
        let unix_100ns = ticks.checked_sub(116_444_736_000_000_000)?;
        let secs = (unix_100ns / 10_000_000) as i64;
        let nanos = ((unix_100ns % 10_000_000) * 100) as u32;
        chrono::DateTime::from_timestamp(secs, nanos).map(|d| d.to_rfc3339())
    }

    pub fn list_processes() -> Vec<ProcInfo> {
        list_processes_filtered(false)
    }

    pub fn list_processes_filtered(skip_protected: bool) -> Vec<ProcInfo> {
        let mut out = Vec::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE {
                return out;
            }
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut ok = Process32FirstW(snap, &mut entry);
            while ok != 0 {
                let pid = entry.th32ProcessID;
                let mut info = ProcInfo {
                    pid,
                    parent_pid: entry.th32ParentProcessID,
                    name: wide_to_string(&entry.szExeFile),
                    image_path: None,
                    command_line: None,
                    started_at: None,
                };
                let skip = skip_protected
                    && crate::memory::should_skip_process(&info.name, pid, u32::MAX, &[], true, false)
                        .map(|r| r.starts_with("Anti-cheat"))
                        .unwrap_or(false);
                if pid > 4 && !skip {
                    let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                    if !h.is_null() {
                        let mut buf = [0u16; 1024];
                        let mut size = buf.len() as u32;
                        if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut size) != 0 {
                            info.image_path = Some(wide_to_string(&buf[..size as usize]));
                        }
                        let mut c: FILETIME = std::mem::zeroed();
                        let mut e: FILETIME = std::mem::zeroed();
                        let mut k: FILETIME = std::mem::zeroed();
                        let mut u: FILETIME = std::mem::zeroed();
                        if GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) != 0 {
                            info.started_at = filetime_to_rfc3339(c);
                        }
                        CloseHandle(h);
                    }
                }
                // Command line lives in the remote PEB; reading it needs PROCESS_VM_READ and
                // architecture-aware PEB parsing, so it is left unavailable (None) for now.
                out.push(info);
                ok = Process32NextW(snap, &mut entry);
            }
            CloseHandle(snap);
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Runtime (Sentry / ETW) lineage store
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeEdge {
    /// parent process image path
    pub parent_path: String,
    pub parent_pid: u32,
    /// "spawned" | "dropped"
    pub relation: String,
    pub child_path: String,
    pub child_pid: Option<u32>,
    pub child_command_line: Option<String>,
    pub timestamp: String,
    pub detail: String,
}

const RUNTIME_FILE: &str = "lineage_runtime.json";
const QUEUE_FILE: &str = "lineage_scan_queue.json";

pub fn load_runtime_edges(data_dir: &Path) -> Vec<RuntimeEdge> {
    let edges: Vec<RuntimeEdge> = fs::read_to_string(data_dir.join(RUNTIME_FILE))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    edges.into_iter().filter(|e| !is_bogus_open_drop(e)).collect()
}

/// Older versions recorded Kernel-File "Create" (ID 12, any open) as a drop, including opens by
/// Vigil itself. Those stored edges are hidden.
pub fn is_bogus_open_drop(e: &RuntimeEdge) -> bool {
    if e.relation != "dropped" {
        return false;
    }
    if e.detail.contains("Kernel-File Create)") {
        return true;
    }
    let parent = file_name_of(&e.parent_path).to_ascii_lowercase();
    parent == "vigil.exe" && e.detail.contains("Kernel-File")
}

pub fn record_runtime_edges(data_dir: &Path, edges: &[RuntimeEdge]) {
    if edges.is_empty() {
        return;
    }
    let _ = fs::create_dir_all(data_dir);
    let mut all = load_runtime_edges(data_dir);
    for e in edges {
        let dup = all.iter().any(|x| {
            norm(&x.parent_path) == norm(&e.parent_path)
                && norm(&x.child_path) == norm(&e.child_path)
                && x.relation == e.relation
                && x.timestamp == e.timestamp
        });
        if !dup {
            all.insert(0, e.clone());
        }
    }
    all.truncate(500);
    if let Ok(json) = serde_json::to_string_pretty(&all) {
        let p = data_dir.join(RUNTIME_FILE);
        let tmp = p.with_extension("json.tmp");
        if fs::write(&tmp, json).is_ok() {
            let _ = fs::rename(tmp, p);
        }
    }
}

/// Queue newly dropped executables for an on-demand scan (scan only; no automatic action).
pub fn queue_dropped_for_scan(data_dir: &Path, paths: &[String]) {
    if paths.is_empty() {
        return;
    }
    let _ = fs::create_dir_all(data_dir);
    let p = data_dir.join(QUEUE_FILE);
    let mut q: Vec<String> = fs::read_to_string(&p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    for x in paths {
        if !q.iter().any(|y| norm(y) == norm(x)) {
            q.push(x.clone());
        }
    }
    if let Ok(json) = serde_json::to_string_pretty(&q) {
        let _ = fs::write(&p, json);
    }
}

pub fn pending_scan_queue(data_dir: &Path) -> Vec<String> {
    fs::read_to_string(data_dir.join(QUEUE_FILE))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// Runs the queued on-demand scans of dropped executables and clears the queue.
/// Returns (scanned paths, detections). Never quarantines or modifies the files.
pub fn scan_queued_dropped_files(
    data_dir: &Path,
    yara: Option<&crate::yara::YaraEngine>,
) -> (Vec<String>, Vec<Detection>) {
    let q = pending_scan_queue(data_dir);
    let mut dets = Vec::new();
    for p in &q {
        let path = Path::new(p);
        if path.is_file() {
            let (d, _) = crate::scanner::scan_single_file_with_context(path, yara, &[]);
            if let Some(d) = d {
                dets.push(d);
            }
        }
    }
    let _ = fs::write(data_dir.join(QUEUE_FILE), "[]");
    (q, dets)
}

// ---------------------------------------------------------------------------
// Graph building
// ---------------------------------------------------------------------------

struct NodeKey;

impl NodeKey {
    fn file(p: &str) -> String {
        format!("file:{}", norm(p))
    }
    fn proc(pid: u32) -> String {
        format!("proc:{}", pid)
    }
    fn persist(id: &str) -> String {
        format!("persist:{}", id)
    }
    fn embedded(p: &str, off: usize) -> String {
        format!("embedded:{}@{}", norm(p), off)
    }
}

fn push_node(g: &mut LineageGraph, n: LineageNode) {
    if !g.nodes.iter().any(|x| x.id == n.id) {
        g.nodes.push(n);
    }
}

fn push_edge(g: &mut LineageGraph, e: LineageEdge) {
    if !g
        .edges
        .iter()
        .any(|x| x.from == e.from && x.to == e.to && x.relation == e.relation)
    {
        g.edges.push(e);
    }
}

fn file_node(path: &str, role: &str, detection_id: Option<String>) -> LineageNode {
    LineageNode {
        id: NodeKey::file(path),
        kind: "file".into(),
        label: file_name_of(path),
        path: Some(path.to_string()),
        pid: None,
        command_line: None,
        started_at: None,
        detection_id,
        role: role.into(),
        exists: Path::new(path).exists(),
        quarantined: false,
        quarantine_id: None,
    }
}

fn proc_node(p: &ProcInfo, role: &str) -> LineageNode {
    LineageNode {
        id: NodeKey::proc(p.pid),
        kind: "process".into(),
        label: format!("{} (PID {})", p.name, p.pid),
        path: p.image_path.clone(),
        pid: Some(p.pid),
        command_line: p.command_line.clone(),
        started_at: p.started_at.clone(),
        detection_id: None,
        role: role.into(),
        exists: true,
        quarantined: false,
        quarantine_id: None,
    }
}

fn recount(g: &mut LineageGraph) {
    let self_id = g.self_id.clone();
    let count = |rel: &str, from_self: bool| -> u32 {
        g.edges
            .iter()
            .filter(|e| e.relation == rel && (!from_self || e.from == self_id))
            .count() as u32
    };
    g.spawned_count = g
        .edges
        .iter()
        .filter(|e| {
            e.relation == "spawned"
                && (e.from == self_id
                    || g.nodes.iter().any(|n| n.id == e.from && n.role == "child" || n.id == e.from && n.role == "descendant"))
                && g.nodes.iter().any(|n| n.id == e.to && n.kind == "process")
        })
        .count() as u32;
    g.dropped_count = count("dropped", true);
    g.copies_count = count("copied_self", false);
    g.embedded_count = count("embedded", true);
    g.persistence_count = count("persists_via", false);
    g.likely_dropped_by_count = g
        .edges
        .iter()
        .filter(|e| e.relation == "dropped" && e.to == self_id)
        .count() as u32;
    g.is_self_replicating = g.copies_count > 0
        || g.dropper_indicators
            .iter()
            .any(|i| i.starts_with("Self-copy"));
    g.is_dropper = g.dropped_count > 0
        || g.embedded_count > 0
        || g.spawned_count > 0
        || !g.dropper_indicators.is_empty();
    g.can_deploy = g.is_dropper;

    let mut parts = Vec::new();
    if g.spawned_count > 0 {
        parts.push(format!("spawned {} child process(es)", g.spawned_count));
    }
    if g.dropped_count > 0 {
        parts.push(format!("dropped {} file(s)", g.dropped_count));
    }
    if g.embedded_count > 0 {
        parts.push(format!("carries {} embedded payload(s)", g.embedded_count));
    }
    if g.copies_count > 0 {
        parts.push(format!("{} identical copy(ies) on disk", g.copies_count));
    }
    if g.persistence_count > 0 {
        parts.push(format!("{} persistence link(s)", g.persistence_count));
    }
    if g.likely_dropped_by_count > 0 {
        parts.push("likely dropped by another detection".to_string());
    }
    g.summary = if parts.is_empty() {
        if g.dropper_indicators.is_empty() {
            "No children, dropped files, copies or persistence links found.".to_string()
        } else {
            format!(
                "Can deploy: {} dropper indicator(s), but no dropped files or children observed.",
                g.dropper_indicators.len()
            )
        }
    } else {
        format!("Family tree: {}.", parts.join(", "))
    };
}

/// Builds and attaches lineage graphs for every detection in a scan, then adjusts severity.
pub fn attach_lineage(
    detections: &mut [Detection],
    inventory: &[(PathBuf, u64)],
    startup_audit: &[StartupItem],
    sandbox_root: Option<&Path>,
    data_dir: Option<&Path>,
) {
    if detections.is_empty() {
        return;
    }
    let procs = snapshot_processes(sandbox_root);
    let runtime = data_dir.map(load_runtime_edges).unwrap_or_default();

    // Index detections by normalized path
    let det_by_path: HashMap<String, (String, String)> = detections
        .iter()
        .map(|d| {
            (
                norm(&d.file_path),
                (d.id.clone(), d.file_path.clone()),
            )
        })
        .collect();

    // Hash inventory lazily by size for self-copy detection
    let mut hash_cache: HashMap<PathBuf, Option<String>> = HashMap::new();

    struct StaticInfo {
        embedded: Vec<EmbeddedPayload>,
        indicators: Vec<String>,
        time: Option<SystemTime>,
    }
    let mut infos: Vec<StaticInfo> = Vec::with_capacity(detections.len());
    for d in detections.iter() {
        let disk_path = d
            .archive_path
            .clone()
            .unwrap_or_else(|| d.file_path.clone());
        let p = Path::new(&disk_path);
        let data = if d.archive_path.is_none() && p.is_file() {
            fs::read(p).unwrap_or_default()
        } else {
            Vec::new()
        };
        let skip = d.memory_info.is_some() || d.file_path.starts_with("memory://");
        infos.push(StaticInfo {
            embedded: if skip { vec![] } else { find_embedded_payloads(&data) },
            indicators: if skip { vec![] } else { dropper_indicators(&data) },
            time: if p.is_file() { file_time(p) } else { None },
        });
    }

    let mut graphs: Vec<LineageGraph> = Vec::with_capacity(detections.len());
    for (i, d) in detections.iter().enumerate() {
        let self_path = d.file_path.clone();
        let self_id = NodeKey::file(&self_path);
        let mut g = LineageGraph {
            self_id: self_id.clone(),
            nodes: vec![],
            edges: vec![],
            ..Default::default()
        };
        let mut sn = file_node(&self_path, "self", Some(d.id.clone()));
        sn.quarantined = d.quarantined;
        sn.quarantine_id = d.quarantine_id.clone();
        push_node(&mut g, sn);
        g.dropper_indicators = infos[i].indicators.clone();
        let self_time_str = infos[i].time.map(rfc3339);

        // Embedded payloads
        for ep in &infos[i].embedded {
            let id = NodeKey::embedded(&self_path, ep.offset);
            let kind_label = if ep.kind == "pe" {
                "Embedded PE executable".to_string()
            } else {
                format!("Embedded {} archive", ep.kind.to_uppercase())
            };
            push_node(
                &mut g,
                LineageNode {
                    id: id.clone(),
                    kind: "embedded".into(),
                    label: format!("{} @ 0x{:X}", kind_label, ep.offset),
                    path: Some(self_path.clone()),
                    pid: None,
                    command_line: None,
                    started_at: None,
                    detection_id: None,
                    role: "embedded".into(),
                    exists: true,
                    quarantined: false,
                    quarantine_id: None,
                },
            );
            push_edge(
                &mut g,
                LineageEdge {
                    from: self_id.clone(),
                    to: id,
                    relation: "embedded".into(),
                    source: "static".into(),
                    confidence: if ep.kind == "pe" { 90 } else { 75 },
                    timestamp: self_time_str.clone(),
                    reason: format!(
                        "{} found at offset 0x{:X} inside {} ({})",
                        kind_label, ep.offset, d.file_name, ep.location
                    ),
                },
            );
        }

        // Self-copies by SHA-256 (skip memory/driver pseudo paths)
        if d.archive_path.is_none() && !d.sha256.is_empty() && Path::new(&self_path).is_file() {
            for (cand, size) in inventory {
                if *size != d.file_size || *size == 0 || *size > MAX_HASH_BYTES {
                    continue;
                }
                let cs = cand.to_string_lossy().to_string();
                if norm(&cs) == norm(&self_path) {
                    continue;
                }
                let h = hash_cache
                    .entry(cand.clone())
                    .or_insert_with(|| fs::read(cand).ok().map(|b| sha256_hex(&b)))
                    .clone();
                if h.as_deref() == Some(d.sha256.as_str()) {
                    let other_det = det_by_path.get(&norm(&cs)).map(|x| x.0.clone());
                    push_node(&mut g, file_node(&cs, "copy", other_det));
                    push_edge(
                        &mut g,
                        LineageEdge {
                            from: self_id.clone(),
                            to: NodeKey::file(&cs),
                            relation: "copied_self".into(),
                            source: "static".into(),
                            confidence: 95,
                            timestamp: file_time(cand).map(rfc3339),
                            reason: format!(
                                "Identical SHA-256 ({}) — a copy of this file",
                                &d.sha256[..d.sha256.len().min(16)]
                            ),
                        },
                    );
                }
            }
        }
        graphs.push(g);
    }

    // Sibling correlation: "likely dropped by"
    for (i, a) in detections.iter().enumerate() {
        // Sibling "likely dropped by" needs file-deployment evidence: an embedded payload or a
        // file dropper indicator. Process-injection APIs alone deploy into memory, not files.
        let a_dropper = infos[i]
            .indicators
            .iter()
            .any(|x| !x.starts_with("Injects code"))
            || !infos[i].embedded.is_empty();
        if !a_dropper || a.archive_path.is_some() {
            continue;
        }
        let ta = match infos[i].time {
            Some(t) => t,
            None => continue,
        };
        for (j, b) in detections.iter().enumerate() {
            if i == j || b.archive_path.is_some() || a.sha256 == b.sha256 {
                continue;
            }
            let tb = match infos[j].time {
                Some(t) => t,
                None => continue,
            };
            let dt = secs_between(tb, ta).abs();
            if dt > SIBLING_WINDOW_SECS {
                continue;
            }
            let same_dir = parent_dir(&a.file_path) == parent_dir(&b.file_path);
            let b_drop = is_drop_folder(&b.file_path);
            if !(same_dir || b_drop) {
                continue;
            }
            // Don't mark a file as dropped by something created after it unless very close.
            // A dropped file cannot predate its dropper (allow 5s clock skew).
            if secs_between(tb, ta) < -5 {
                continue;
            }
            // Identical content means a copy, not a drop.
            if a.sha256 == b.sha256 {
                continue;
            }
            let mut conf: u8 = 55;
            let mut reasons = vec![format!("created {}s apart", dt)];
            if b_drop {
                conf += 12;
                reasons.push("in a typical drop folder (Temp/AppData/Startup/ProgramData)".into());
            }
            if same_dir {
                conf += 8;
                reasons.push("in the same folder".into());
            }
            if !infos[i].embedded.is_empty() {
                conf += 12;
                reasons.push(format!("{} carries an embedded payload", a.file_name));
            } else {
                conf += 6;
                reasons.push(format!("{} has dropper indicators", a.file_name));
            }
            let conf = conf.min(92);
            let reason = format!("Likely dropped by {}: {}", a.file_name, reasons.join(", "));

            // On the dropper's graph: dropped edge
            let ga = &mut graphs[i];
            push_node(ga, file_node(&b.file_path, "dropped", Some(b.id.clone())));
            push_edge(
                ga,
                LineageEdge {
                    from: NodeKey::file(&a.file_path),
                    to: NodeKey::file(&b.file_path),
                    relation: "dropped".into(),
                    source: "static".into(),
                    confidence: conf,
                    timestamp: Some(rfc3339(tb)),
                    reason: reason.clone(),
                },
            );
            // On the dropped file's graph: incoming "likely dropped by"
            let gb = &mut graphs[j];
            push_node(gb, file_node(&a.file_path, "dropper", Some(a.id.clone())));
            push_edge(
                gb,
                LineageEdge {
                    from: NodeKey::file(&a.file_path),
                    to: NodeKey::file(&b.file_path),
                    relation: "dropped".into(),
                    source: "static".into(),
                    confidence: conf,
                    timestamp: Some(rfc3339(tb)),
                    reason,
                },
            );
        }
    }

    // Runtime (ETW) edges from Sentry
    for re in &runtime {
        let parent_n = norm(&re.parent_path);
        for (i, d) in detections.iter().enumerate() {
            let dn = norm(&d.file_path);
            let child_n = norm(&re.child_path);
            if dn == parent_n {
                let g = &mut graphs[i];
                let self_id = g.self_id.clone();
                if re.relation == "spawned" {
                    let pid = re.child_pid.unwrap_or(0);
                    let id = if pid != 0 {
                        NodeKey::proc(pid)
                    } else {
                        NodeKey::file(&re.child_path)
                    };
                    let det = det_by_path.get(&child_n).map(|x| x.0.clone());
                    push_node(
                        g,
                        LineageNode {
                            id: id.clone(),
                            kind: "process".into(),
                            label: if pid != 0 {
                                format!("{} (PID {})", file_name_of(&re.child_path), pid)
                            } else {
                                file_name_of(&re.child_path)
                            },
                            path: Some(re.child_path.clone()),
                            pid: re.child_pid,
                            command_line: re.child_command_line.clone(),
                            started_at: Some(re.timestamp.clone()),
                            detection_id: det,
                            role: "child".into(),
                            exists: true,
                            quarantined: false,
                            quarantine_id: None,
                        },
                    );
                    push_edge(
                        g,
                        LineageEdge {
                            from: self_id,
                            to: id,
                            relation: "spawned".into(),
                            source: "etw".into(),
                            confidence: 95,
                            timestamp: Some(re.timestamp.clone()),
                            reason: re.detail.clone(),
                        },
                    );
                } else {
                    let det = det_by_path.get(&child_n).map(|x| x.0.clone());
                    push_node(g, file_node(&re.child_path, "dropped", det));
                    push_edge(
                        g,
                        LineageEdge {
                            from: self_id,
                            to: NodeKey::file(&re.child_path),
                            relation: "dropped".into(),
                            source: "etw".into(),
                            confidence: 95,
                            timestamp: Some(re.timestamp.clone()),
                            reason: re.detail.clone(),
                        },
                    );
                }
            } else if dn == child_n {
                // this detection was spawned/dropped by the parent
                let g = &mut graphs[i];
                let self_id = g.self_id.clone();
                let det = det_by_path.get(&parent_n).map(|x| x.0.clone());
                let pid_node = NodeKey::proc(re.parent_pid);
                push_node(
                    g,
                    LineageNode {
                        id: pid_node.clone(),
                        kind: "process".into(),
                        label: format!("{} (PID {})", file_name_of(&re.parent_path), re.parent_pid),
                        path: Some(re.parent_path.clone()),
                        pid: Some(re.parent_pid),
                        command_line: None,
                        started_at: None,
                        detection_id: det,
                        role: "parent".into(),
                        exists: true,
                        quarantined: false,
                        quarantine_id: None,
                    },
                );
                push_edge(
                    g,
                    LineageEdge {
                        from: pid_node,
                        to: self_id,
                        relation: if re.relation == "spawned" { "spawned" } else { "dropped" }.into(),
                        source: "etw".into(),
                        confidence: 95,
                        timestamp: Some(re.timestamp.clone()),
                        reason: re.detail.clone(),
                    },
                );
            }
        }
    }

    // Process snapshot: parent + descendants when running
    if !procs.is_empty() {
        for (i, d) in detections.iter().enumerate() {
            let dn = norm(&d.file_path);
            let fname = d.file_name.to_ascii_lowercase();
            let running: Vec<&ProcInfo> = procs
                .iter()
                .filter(|p| match &p.image_path {
                    Some(ip) => norm(ip) == dn,
                    None => p.name.to_ascii_lowercase() == fname && d.archive_path.is_none(),
                })
                .collect();
            for rp in running {
                let g = &mut graphs[i];
                let self_id = g.self_id.clone();
                // parent
                if let Some(pp) = procs.iter().find(|p| p.pid == rp.parent_pid && p.pid != rp.pid) {
                    push_node(g, proc_node(pp, "parent"));
                    push_edge(
                        g,
                        LineageEdge {
                            from: NodeKey::proc(pp.pid),
                            to: self_id.clone(),
                            relation: "spawned".into(),
                            source: "snapshot".into(),
                            confidence: 90,
                            timestamp: rp.started_at.clone(),
                            reason: format!(
                                "Process snapshot: {} (PID {}) is running and was started by {} (PID {})",
                                rp.name, rp.pid, pp.name, pp.pid
                            ),
                        },
                    );
                }
                // running instance node linked to the file
                let mut inst = proc_node(rp, "running_instance");
                inst.detection_id = Some(d.id.clone());
                push_node(g, inst);
                // descendants (BFS, depth-limited)
                let mut frontier = vec![rp.pid];
                let mut seen: HashSet<u32> = HashSet::new();
                seen.insert(rp.pid);
                let mut depth = 0;
                while !frontier.is_empty() && depth < 6 {
                    let mut next = Vec::new();
                    for pid in frontier {
                        let kids: Vec<&ProcInfo> = procs.iter().filter(|p| p.parent_pid == pid && !seen.contains(&p.pid)).collect();
                        for c in kids {
                            seen.insert(c.pid);
                            next.push(c.pid);
                            let cpath = c.image_path.clone().unwrap_or_else(|| c.name.clone());
                            let det = det_by_path.get(&norm(&cpath)).map(|x| x.0.clone());
                            let mut cn = proc_node(c, if depth == 0 { "child" } else { "descendant" });
                            cn.detection_id = det;
                            push_node(g, cn);
                            let from = if pid == rp.pid { self_id.clone() } else { NodeKey::proc(pid) };
                            push_edge(
                                g,
                                LineageEdge {
                                    from,
                                    to: NodeKey::proc(c.pid),
                                    relation: "spawned".into(),
                                    source: "snapshot".into(),
                                    confidence: 90,
                                    timestamp: c.started_at.clone(),
                                    reason: format!(
                                        "Process snapshot: child process {} (PID {}){}",
                                        c.name,
                                        c.pid,
                                        c.command_line
                                            .as_ref()
                                            .map(|cl| format!(" — {}", cl))
                                            .unwrap_or_default()
                                    ),
                                },
                            );
                        }
                    }
                    frontier = next;
                    depth += 1;
                }
            }
        }
    }

    // Persistence links: startup entries targeting the detection or its dropped files
    for i in 0..detections.len() {
        let mut targets: Vec<(String, bool)> = vec![(norm(&detections[i].file_path), true)];
        let self_id = graphs[i].self_id.clone();
        for e in &graphs[i].edges {
            if e.relation == "dropped" && e.from == self_id {
                if let Some(n) = graphs[i].nodes.iter().find(|n| n.id == e.to) {
                    if let Some(p) = &n.path {
                        targets.push((norm(p), false));
                    }
                }
            }
        }
        for item in startup_audit {
            let cmd = norm(&item.command);
            let tgt = item.target_path.as_deref().map(norm);
            for (t, is_self) in &targets {
                let hit = tgt.as_deref() == Some(t.as_str()) || (!t.is_empty() && cmd.contains(t.as_str()));
                if !hit {
                    continue;
                }
                let g = &mut graphs[i];
                let pid = NodeKey::persist(&item.id);
                push_node(
                    g,
                    LineageNode {
                        id: pid.clone(),
                        kind: "persistence".into(),
                        label: format!("{} — {}", item.name, item.source),
                        path: item.target_path.clone(),
                        pid: None,
                        command_line: Some(item.command.clone()),
                        started_at: None,
                        detection_id: None,
                        role: "persistence".into(),
                        exists: item.target_exists,
                        quarantined: false,
                        quarantine_id: None,
                    },
                );
                let from = if *is_self {
                    self_id.clone()
                } else {
                    format!("file:{}", t)
                };
                push_edge(
                    g,
                    LineageEdge {
                        from,
                        to: pid,
                        relation: "persists_via".into(),
                        source: "static".into(),
                        confidence: if item.suspicious { 90 } else { 80 },
                        timestamp: None,
                        reason: format!(
                            "Startup entry '{}' ({}) launches {}{}",
                            item.name,
                            item.source,
                            if *is_self { "this file" } else { "a file it likely dropped" },
                            if item.suspicious { " (flagged suspicious by the startup audit)" } else { "" }
                        ),
                    },
                );
                break;
            }
        }
    }

    for (d, mut g) in detections.iter_mut().zip(graphs.into_iter()) {
        recount(&mut g);
        apply_lineage_severity(d, &g);
        d.lineage = Some(g);
    }
}

/// Raises the behavior factor when a detection spawns children, drops executables, carries
/// embedded payloads, or has identical copies, and explains why in the reasoning text.
pub fn apply_lineage_severity(d: &mut Detection, g: &LineageGraph) {
    let mut bonus: u16 = 0;
    let mut why: Vec<String> = Vec::new();
    if g.spawned_count > 0 {
        bonus += 12;
        why.push(format!("spawned {} child process(es)", g.spawned_count));
    }
    let dropped_exe = g
        .edges
        .iter()
        .filter(|e| e.relation == "dropped" && e.from == g.self_id)
        .count();
    if dropped_exe > 0 {
        bonus += 12;
        why.push(format!("dropped {} file(s) (likely deployed other files)", dropped_exe));
    }
    if g.embedded_count > 0 {
        bonus += 10;
        why.push(format!("carries {} embedded payload(s)", g.embedded_count));
    }
    if g.copies_count > 0 {
        bonus += 6;
        why.push(format!("has {} identical copy(ies) on disk", g.copies_count));
    }
    if bonus == 0 && !g.dropper_indicators.is_empty() {
        bonus += 4;
        why.push(format!(
            "has {} dropper indicator(s) ({})",
            g.dropper_indicators.len(),
            g.dropper_indicators.join("; ")
        ));
    }
    if bonus == 0 {
        return;
    }
    if matches!(
        d.verdict,
        crate::models::ThreatVerdict::CleanCheat | crate::models::ThreatVerdict::Informational
    ) {
        return;
    }
    let sr = &mut d.severity_reasoning;
    let old = sr.behavior_risk.score;
    let new = (old as u16 + bonus).min(100) as u8;
    sr.behavior_risk.score = new;
    let note = format!(
        " Lineage: behavior risk raised {} → {} because this file {}.",
        old,
        new,
        why.join(", ")
    );
    sr.behavior_risk.explanation.push_str(&note);

    let base = (sr.signature_confidence.score as u32 * 45
        + new as u32 * 35
        + sr.file_location_risk.score as u32 * 20)
        / 100;
    let adjusted = (base as i32 + sr.authenticode_modifier as i32).clamp(0, 100) as u8;
    sr.composite_score = adjusted;
    let level = match adjusted {
        80..=100 => SeverityLevel::Critical,
        62..=79 => SeverityLevel::High,
        42..=61 => SeverityLevel::Medium,
        _ => SeverityLevel::Low,
    };
    d.severity = level;
    sr.summary = format!(
        "{} ({}/100) — derived from {}% signature confidence (45% wt), {}/100 behavior risk (35% wt), and {}/100 file location risk (20% wt).{}{}",
        level.display_label(),
        adjusted,
        sr.signature_confidence.score,
        new,
        sr.file_location_risk.score,
        if sr.authenticode_modifier != 0 {
            format!(" Adjusted {:+} pts by Authenticode ({}).", sr.authenticode_modifier, sr.authenticode_note)
        } else {
            String::new()
        },
        note
    );
}

/// Marks lineage nodes with their current quarantine state (vault entries by original path).
pub fn refresh_lineage_quarantine_state(
    detections: &mut [Detection],
    vault: &[crate::models::QuarantineEntry],
) {
    for d in detections.iter_mut() {
        if let Some(g) = d.lineage.as_mut() {
            for n in g.nodes.iter_mut() {
                if n.kind != "file" {
                    continue;
                }
                if let Some(p) = &n.path {
                    let hit = vault.iter().find(|q| norm(&q.original_path) == norm(p));
                    n.quarantined = hit.is_some();
                    n.quarantine_id = hit.map(|q| q.id.clone());
                    n.exists = Path::new(p).exists();
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Family quarantine (user-initiated only; reversible)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FamilyQuarantineResult {
    pub family_group_id: String,
    pub entries: Vec<crate::models::QuarantineEntry>,
    pub skipped: Vec<String>,
}

/// Quarantines the detection plus the user-selected related files into the reversible vault,
/// tagging them with one family group id so they can be restored together. Never automatic.
pub fn quarantine_family(
    vault: &crate::quarantine::QuarantineVault,
    root_path: &str,
    root_label: &str,
    root_severity: SeverityLevel,
    root_description: &str,
    related_paths: &[String],
) -> Result<FamilyQuarantineResult, String> {
    let group = uuid::Uuid::new_v4().to_string();
    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    let mut all: Vec<String> = vec![root_path.to_string()];
    for r in related_paths {
        if !all.iter().any(|a| norm(a) == norm(r)) {
            all.push(r.clone());
        }
    }
    for (idx, p) in all.iter().enumerate() {
        let path = Path::new(p);
        if !path.is_file() {
            skipped.push(format!("{} (not found on disk)", p));
            continue;
        }
        let label = if idx == 0 {
            root_label.to_string()
        } else {
            format!("Family of {}", file_name_of(root_path))
        };
        let desc = if idx == 0 {
            root_description.to_string()
        } else {
            format!("Quarantined with family of {} (Family Tree action)", file_name_of(root_path))
        };
        match vault.quarantine_file(path, label, root_severity, desc) {
            Ok(mut e) => {
                e.family_group_id = Some(group.clone());
                entries.push(e);
            }
            Err(e) => skipped.push(format!("{} ({})", p, e)),
        }
    }
    vault
        .set_family_group(&entries.iter().map(|e| e.id.clone()).collect::<Vec<_>>(), &group)
        .map_err(|e| e.to_string())?;
    Ok(FamilyQuarantineResult {
        family_group_id: group,
        entries,
        skipped,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FamilyRestoreResult {
    pub family_group_id: String,
    pub restored: Vec<crate::models::RestoreResult>,
    pub errors: Vec<String>,
}

pub fn restore_family(
    vault: &crate::quarantine::QuarantineVault,
    group: &str,
) -> Result<FamilyRestoreResult, String> {
    let entries = vault.list().map_err(|e| e.to_string())?;
    let mut restored = Vec::new();
    let mut errors = Vec::new();
    for e in entries.iter().filter(|e| e.family_group_id.as_deref() == Some(group)) {
        match vault.restore(&e.id) {
            Ok(r) => restored.push(r),
            Err(err) => errors.push(format!("{}: {}", e.original_path, err)),
        }
    }
    Ok(FamilyRestoreResult {
        family_group_id: group.to_string(),
        restored,
        errors,
    })
}

// ---------------------------------------------------------------------------
// Live Watch-mode (ETW) spawn / drop recording
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct RuntimeLineageOutcome {
    pub edges: Vec<RuntimeEdge>,
    /// Dropped executable paths (queued for an on-demand scan)
    pub dropped_paths: Vec<String>,
    /// Human-readable spawn/drop descriptions
    pub spawn_drop_notes: Vec<String>,
}

fn op_is_spawn(op: &str) -> bool {
    let o = op.to_ascii_lowercase();
    o == "processstart" || o == "process_start" || o == "spawn"
}

pub fn is_vigil_process(image_path: &str, process_name: &str) -> bool {
    let name = file_name_of(image_path).to_ascii_lowercase();
    let pn = process_name.to_ascii_lowercase();
    name == "vigil.exe" || pn == "vigil.exe" || name.starts_with("vigil_") && name.ends_with(".exe")
}

fn op_is_write(op: &str) -> bool {
    let o = op.to_ascii_lowercase();
    o.contains("create") || o.contains("write") || o.contains("rename") || o == "drop"
}

/// Extracts parent->child spawn edges and process->dropped-executable edges from behavior events,
/// records them in the runtime lineage store, queues dropped executables for an on-demand scan,
/// and appends spawn/drop rows to Watch Recent Activity. Observational only.
pub fn record_runtime_lineage_events(
    events: &mut [crate::models::BehaviorEvent],
    data_dir: &Path,
) -> RuntimeLineageOutcome {
    let mut out = RuntimeLineageOutcome::default();
    for ev in events.iter_mut() {
        if op_is_spawn(&ev.operation) {
            let child = ev.target_path.clone();
            out.edges.push(RuntimeEdge {
                parent_path: ev.image_path.clone(),
                parent_pid: ev.pid,
                relation: "spawned".into(),
                child_path: child.clone(),
                child_pid: ev.related_pid,
                child_command_line: ev.command_line.clone(),
                timestamp: ev.timestamp.clone(),
                detail: format!(
                    "Sentry (ETW Kernel-Process): {} (PID {}) started {}{}",
                    ev.process_name,
                    ev.pid,
                    file_name_of(&child),
                    ev.related_pid.map(|p| format!(" (PID {})", p)).unwrap_or_default()
                ),
            });
            out.spawn_drop_notes.push(format!(
                "Spawned: {} (PID {}) → {}",
                ev.process_name, ev.pid, child
            ));
        } else if op_is_write(&ev.operation) && is_executable_type(&ev.target_path) {
            // Writing its own image is not a "drop" of another file
            if norm(&ev.target_path) == norm(&ev.image_path) {
                continue;
            }
            // Plain "Create" was logged for every open (Kernel-File ID 12) before 1.2.9.
            if ev.operation.eq_ignore_ascii_case("Create") {
                continue;
            }
            // Vigil's own reads/opens and scans are not drops.
            if is_vigil_process(&ev.image_path, &ev.process_name) {
                continue;
            }
            out.edges.push(RuntimeEdge {
                parent_path: ev.image_path.clone(),
                parent_pid: ev.pid,
                relation: "dropped".into(),
                child_path: ev.target_path.clone(),
                child_pid: None,
                child_command_line: None,
                timestamp: ev.timestamp.clone(),
                detail: format!(
                    "Sentry (ETW Kernel-File {}): {} (PID {}) wrote executable {}",
                    ev.operation, ev.process_name, ev.pid, ev.target_path
                ),
            });
            out.spawn_drop_notes.push(format!(
                "Dropped: {} (PID {}) wrote {}",
                ev.process_name, ev.pid, ev.target_path
            ));
            if !out.dropped_paths.iter().any(|p| norm(p) == norm(&ev.target_path)) {
                out.dropped_paths.push(ev.target_path.clone());
            }
        }
    }
    record_runtime_edges(data_dir, &out.edges);
    queue_dropped_for_scan(data_dir, &out.dropped_paths);
    if let Ok(store) = crate::watch::WatchActivityStore::new(data_dir) {
        for (e, note) in out.edges.iter().zip(out.spawn_drop_notes.iter()) {
            store.append(crate::models::WatchActivityEntry {
                id: uuid::Uuid::new_v4().to_string(),
                timestamp: e.timestamp.clone(),
                kind: if e.relation == "spawned" { "spawn".into() } else { "drop".into() },
                file_path: e.child_path.clone(),
                summary: note.clone(),
                detection_id: None,
            });
        }
    }
    out
}

#[cfg(test)]
mod lineage_tests {
    use super::*;
    use crate::models::{BehaviorEvent, SeverityLevel};
    use crate::quarantine::QuarantineVault;
    use crate::scanner::{run_scan, ScanOptions};
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    use tempfile::tempdir;

    fn min_pe(payload: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 0x200];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        buf[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        buf[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        buf[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());
        buf[0x96..0x98].copy_from_slice(&0x0022u16.to_le_bytes());
        buf[0x98..0x9A].copy_from_slice(&0x20Bu16.to_le_bytes());
        buf[0xA8..0xAC].copy_from_slice(&0x1000u32.to_le_bytes());
        let sec = 0x188;
        buf[sec..sec + 8].copy_from_slice(b".text\0\0\0");
        let raw = payload.len() as u32;
        buf[sec + 8..sec + 12].copy_from_slice(&raw.to_le_bytes());
        buf[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[sec + 16..sec + 20].copy_from_slice(&raw.to_le_bytes());
        buf[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        buf[sec + 36..sec + 40].copy_from_slice(&0xE000_0020u32.to_le_bytes());
        buf.extend_from_slice(payload);
        buf
    }

    fn set_mtime(p: &Path, stamp: &str) {
        let ok = crate::proc::hidden_command("touch")
            .args(["-t", stamp])
            .arg(p)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(ok, "touch failed");
    }

    #[test]
    fn embedded_payload_and_dropper_indicators_detected() {
        let inner = min_pe(b"inner payload marker");
        let mut outer = min_pe(b"CreateProcessW URLDownloadToFileW schtasks /create");
        let overlay_off = outer.len() + 32;
        outer.extend_from_slice(&[0u8; 32]);
        outer.extend_from_slice(&inner);
        let found = find_embedded_payloads(&outer);
        assert_eq!(found.len(), 1, "{:?}", found);
        assert_eq!(found[0].kind, "pe");
        assert_eq!(found[0].offset, overlay_off);
        assert_eq!(found[0].location, "overlay/appended data");

        // A plain PE has no embedded payload; "MZ" text without a PE header is ignored.
        let mut plain = min_pe(b"hello");
        plain.extend_from_slice(b"MZ this is not a pe header");
        assert!(find_embedded_payloads(&plain).is_empty());

        // Embedded archive inside a non-archive carrier
        let mut carrier = min_pe(b"x");
        carrier.extend_from_slice(b"PK\x03\x04zipdata");
        assert!(find_embedded_payloads(&carrier).iter().any(|e| e.kind == "zip"));

        let ind = dropper_indicators(&outer);
        assert!(ind.iter().any(|i| i.contains("CreateProcess")));
        assert!(ind.iter().any(|i| i.contains("URLDownloadToFile")));
        assert!(ind.iter().any(|i| i.contains("schtasks")));
    }

    #[test]
    fn self_copy_sibling_and_persistence_links_in_scan_and_history() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("scan");
        let downloads = root.join("Downloads");
        let temp = root.join("AppData/Local/Temp");
        let pdata = root.join("ProgramData/Updater");
        for d in [&downloads, &temp, &pdata] {
            fs::create_dir_all(d).unwrap();
        }
        let payload = min_pe(b"stage2 unique payload DownloadString Invoke-Expression powershell");
        let mut dropper = min_pe(
            b"powershell.exe -WindowStyle Hidden DownloadString Invoke-Expression CreateProcessW URLDownloadToFileW",
        );
        dropper.extend_from_slice(&[0u8; 16]);
        dropper.extend_from_slice(&payload);
        let dp = downloads.join("family_dropper.exe");
        let cp = pdata.join("family_dropper_copy.exe");
        let pp = temp.join("stage2_payload.ps1");
        fs::write(&dp, &dropper).unwrap();
        fs::write(&cp, &dropper).unwrap();
        fs::write(&pp, b"powershell -enc AAAA DownloadString Invoke-Expression").unwrap();
        set_mtime(&dp, "202612281015.00");
        set_mtime(&cp, "202612281015.00");
        set_mtime(&pp, "202612281016.00");

        let data_dir = dir.path().join("data");
        let mut opts = ScanOptions::for_folder(&root, vec![]);
        opts.include_startup_audit = true;
        opts.startup_sandbox_root = Some(root.clone());
        opts.data_dir = Some(data_dir.clone());
        let rec = run_scan(&opts, Arc::new(AtomicBool::new(false)), |_| {});

        let d = rec
            .detections
            .iter()
            .find(|d| d.file_name == "family_dropper.exe")
            .expect("dropper detected");
        let g = d.lineage.as_ref().expect("lineage attached");
        assert!(g.embedded_count >= 1, "{}", g.summary);
        assert_eq!(g.copies_count, 1, "{}", g.summary);
        assert!(g.is_self_replicating);
        assert!(g.is_dropper);
        assert!(g.edges.iter().any(|e| e.relation == "embedded" && e.source == "static"));
        assert!(g.edges.iter().any(|e| e.relation == "copied_self" && e.confidence >= 90));
        assert!(
            d.severity_reasoning.behavior_risk.explanation.contains("Lineage:"),
            "{}",
            d.severity_reasoning.behavior_risk.explanation
        );

        // Persistence linking: synthetic startup entry targeting the dropper
        let item = StartupItem {
            id: "st1".into(),
            name: "DropperRun".into(),
            source: "HKCU\\...\\Run".into(),
            command: format!("\"{}\"", dp.to_string_lossy()),
            target_path: Some(dp.to_string_lossy().to_string()),
            target_exists: true,
            signature: Default::default(),
            suspicious: true,
            flags: vec![],
            detection_summary: None,
        };
        let mut dets = rec.detections.clone();
        let inv: Vec<(PathBuf, u64)> = vec![];
        attach_lineage(&mut dets, &inv, &[item], Some(&root), Some(&data_dir));
        let d2 = dets.iter().find(|d| d.file_name == "family_dropper.exe").unwrap();
        let g2 = d2.lineage.as_ref().unwrap();
        assert!(
            g2.edges
                .iter()
                .any(|e| e.relation == "persists_via" && e.from == g2.self_id),
            "{:?}",
            g2.edges
        );

        // Sibling correlation helper: payload created within window in Temp
        let p_det = rec.detections.iter().find(|x| x.file_name == "stage2_payload.ps1");
        if let Some(pd) = p_det {
            let pg = pd.lineage.as_ref().unwrap();
            let linked = pg.edges.iter().any(|e| e.relation == "dropped" && e.to == pg.self_id);
            assert!(linked, "payload should be linked as likely dropped: {:?}", pg.edges);
            assert!(g.dropped_count >= 1, "{}", g.summary);
        }

        // History persistence of lineage
        let store = crate::history::ScanHistoryStore::new(&data_dir).unwrap();
        store.save_record(rec.clone()).unwrap();
        let loaded = store.list().unwrap();
        let ld = loaded[0]
            .detections
            .iter()
            .find(|d| d.file_name == "family_dropper.exe")
            .unwrap();
        let lg = ld.lineage.as_ref().expect("lineage persisted in history");
        assert_eq!(lg.copies_count, 1);
        assert!(!lg.edges.is_empty());
    }

    fn ev(op: &str, image: &str, target: &str, child: Option<u32>) -> BehaviorEvent {
        BehaviorEvent {
            timestamp: Utc::now().to_rfc3339(),
            pid: 4242,
            process_name: file_name_of(image),
            image_path: image.to_string(),
            operation: op.to_string(),
            target_path: target.to_string(),
            outside_scope: false,
            private_data_category: None,
            detail: "test".into(),
            related_pid: child,
            command_line: None,
        }
    }

    #[test]
    fn etw_spawn_drop_edges_recorded_violation_and_dropped_files_quarantine_opt_in() {
        use crate::allowlist::AllowlistStore;
        use crate::behavior::evaluate_behavior_events;
        use crate::models::{AppSettings, BehaviorResponseAction};

        let dir = tempdir().unwrap();
        let data = dir.path().join("data");
        let vault = dir.path().join("vault");
        fs::create_dir_all(&data).unwrap();
        let loader = dir.path().join("watched_loader.exe");
        fs::write(&loader, min_pe(b"loader")).unwrap();
        let child = dir.path().join("Documents_child.exe");
        let dropped = dir.path().join("dropped_stage2.exe");
        fs::write(&child, min_pe(b"child")).unwrap();
        fs::write(&dropped, b"powershell DownloadString Invoke-Expression").unwrap();
        let ls = loader.to_string_lossy().to_string();

        let store = AllowlistStore::new(&data).unwrap();
        let mut entry = store
            .add_with_baseline(
                sha256_hex(&fs::read(&loader).unwrap()),
                Some(ls.clone()),
                "watched_loader.exe".into(),
                "test".into(),
                None,
                &[],
            )
            .unwrap();

        let mut settings = AppSettings::default();
        assert!(!settings.watch_quarantine_dropped_with_parent);
        let events = vec![
            ev("ProcessStart", &ls, &child.to_string_lossy(), Some(5000)),
            ev("FileCreate", &ls, &dropped.to_string_lossy(), None),
            ev("FileWrite", &ls, &dir.path().join("notes.txt").to_string_lossy(), None),
        ];
        let out = evaluate_behavior_events(&mut entry, events, &settings, &data, &vault, &[]);
        let det = out.detection.expect("dropped executable is a violation");
        assert!(!det.quarantined, "alert only by default");
        assert!(dropped.exists() && loader.exists());
        let edges = load_runtime_edges(&data);
        assert!(edges.iter().any(|e| e.relation == "spawned" && e.child_pid == Some(5000)));
        assert!(edges.iter().any(|e| e.relation == "dropped" && norm(&e.child_path) == norm(&dropped.to_string_lossy())));
        assert_eq!(edges.len(), 2, "txt write is not a dropped executable");
        let g = det.lineage.as_ref().expect("behavior detection has lineage");
        assert_eq!(g.spawned_count, 1);
        assert_eq!(g.dropped_count, 1);
        let acts = crate::watch::WatchActivityStore::new(&data).unwrap().list();
        assert!(acts.iter().any(|a| a.kind == "spawn"));
        assert!(acts.iter().any(|a| a.kind == "drop"));
        assert!(acts.iter().any(|a| a.kind == "drop_scan"));
        assert!(pending_scan_queue(&data).is_empty(), "queue drained by on-demand scan");

        // Opt-in auto-quarantine WITHOUT dropped-with-parent: only parent quarantined
        settings.watch_default_response_action = BehaviorResponseAction::AutoQuarantineOnViolation;
        let out = evaluate_behavior_events(
            &mut entry,
            vec![ev("FileCreate", &ls, &dropped.to_string_lossy(), None)],
            &settings,
            &data,
            &vault,
            &[],
        );
        assert!(out.detection.unwrap().quarantined);
        assert!(!loader.exists());
        assert!(dropped.exists(), "dropped file stays unless opt-in setting is on");

        // Restore parent, enable dropped-with-parent
        let v = QuarantineVault::new(&vault).unwrap();
        let qid = v.list().unwrap()[0].id.clone();
        v.restore(&qid).unwrap();
        settings.watch_quarantine_dropped_with_parent = true;
        let out = evaluate_behavior_events(
            &mut entry,
            vec![ev("FileCreate", &ls, &dropped.to_string_lossy(), None)],
            &settings,
            &data,
            &vault,
            &[],
        );
        assert!(out.detection.unwrap().quarantined);
        assert!(!dropped.exists(), "dropped file quarantined together with parent");
        let entries = v.list().unwrap();
        assert_eq!(entries.len(), 2);
        let grp = entries[0].family_group_id.clone().unwrap();
        assert!(entries.iter().all(|e| e.family_group_id.as_deref() == Some(grp.as_str())));
    }

    #[test]
    fn family_quarantine_and_restore_round_trip() {
        let dir = tempdir().unwrap();
        let a = dir.path().join("dropper.exe");
        let b = dir.path().join("dropped.exe");
        let c = dir.path().join("copy.exe");
        fs::write(&a, b"AAAA-dropper").unwrap();
        fs::write(&b, b"BBBB-dropped").unwrap();
        fs::write(&c, b"AAAA-dropper").unwrap();
        let vault = QuarantineVault::new(dir.path().join("vault")).unwrap();
        let res = quarantine_family(
            &vault,
            &a.to_string_lossy(),
            "Malicious",
            SeverityLevel::High,
            "test",
            &[b.to_string_lossy().to_string(), c.to_string_lossy().to_string()],
        )
        .unwrap();
        assert_eq!(res.entries.len(), 3);
        assert!(res.skipped.is_empty());
        assert!(!a.exists() && !b.exists() && !c.exists());
        let listed = vault.list().unwrap();
        assert!(listed
            .iter()
            .all(|e| e.family_group_id.as_deref() == Some(res.family_group_id.as_str())));

        let rr = restore_family(&vault, &res.family_group_id).unwrap();
        assert_eq!(rr.restored.len(), 3);
        assert!(rr.restored.iter().all(|r| r.sha256_verified));
        assert_eq!(fs::read(&a).unwrap(), b"AAAA-dropper");
        assert_eq!(fs::read(&b).unwrap(), b"BBBB-dropped");
        assert_eq!(fs::read(&c).unwrap(), b"AAAA-dropper");
        assert!(vault.list().unwrap().is_empty());
    }

    #[test]
    fn documents_cheats_is_not_a_typical_drop_folder() {
        assert!(!is_drop_folder(r"C:\Users\Adrian\Documents\Cheats\Nyx.dll"));
        assert!(is_drop_folder(r"C:\Users\Adrian\AppData\Local\Temp\a.exe"));
        assert!(!is_drop_folder(r"C:\Users\Adrian\Documents\TempNotes\a.dll"));
    }

    #[test]
    fn open_events_and_vigil_itself_are_not_recorded_as_drops() {
        let dir = tempdir().unwrap();
        let mut events = vec![
            BehaviorEvent {
                timestamp: "t".into(),
                pid: 620,
                process_name: "Vigil.exe".into(),
                image_path: r"C:\Program Files\Vigil\Vigil.exe".into(),
                operation: "CreateNewFile".into(),
                target_path: r"C:\Games\SteamWorkshop64.exe".into(),
                outside_scope: false,
                private_data_category: None,
                detail: String::new(),
                related_pid: None,
                command_line: None,
            },
            BehaviorEvent {
                timestamp: "t".into(),
                pid: 4,
                process_name: "svchost.exe".into(),
                image_path: r"C:\Windows\System32\svchost.exe".into(),
                operation: "Create".into(),
                target_path: r"C:\Games\SteamWorkshop64.exe".into(),
                outside_scope: false,
                private_data_category: None,
                detail: String::new(),
                related_pid: None,
                command_line: None,
            },
            BehaviorEvent {
                timestamp: "t2".into(),
                pid: 50,
                process_name: "dropper.exe".into(),
                image_path: r"C:\Users\a\Downloads\dropper.exe".into(),
                operation: "CreateNewFile".into(),
                target_path: r"C:\Users\a\AppData\Local\Temp\payload.exe".into(),
                outside_scope: false,
                private_data_category: None,
                detail: String::new(),
                related_pid: None,
                command_line: None,
            },
        ];
        record_runtime_lineage_events(&mut events, dir.path());
        let edges = load_runtime_edges(dir.path());
        assert_eq!(edges.len(), 1);
        assert!(edges[0].child_path.ends_with("payload.exe"));
    }

    #[test]
    fn stored_kernel_file_create_drops_are_hidden() {
        let bogus = RuntimeEdge {
            parent_path: r"C:\Windows\System32\svchost.exe".into(),
            parent_pid: 17404,
            relation: "dropped".into(),
            child_path: r"C:\Games\SteamWorkshop64.exe".into(),
            child_pid: None,
            child_command_line: None,
            timestamp: "t".into(),
            detail: "Sentry (ETW Kernel-File Create): svchost.exe (PID 17404) wrote executable C:\\Games\\SteamWorkshop64.exe".into(),
        };
        assert!(is_bogus_open_drop(&bogus));
        let real = RuntimeEdge {
            detail: "Sentry (ETW Kernel-File CreateNewFile): dropper.exe (PID 50) wrote executable C:\\Temp\\payload.exe".into(),
            ..bogus.clone()
        };
        assert!(!is_bogus_open_drop(&real));
    }

}
