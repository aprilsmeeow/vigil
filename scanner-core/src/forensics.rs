//! Read-only forensic History timeline & Path history for detections.
//!
//! All parsing, matching, correlation, and timeline-merging functions are pure and
//! unit-tested on every platform. Live Windows collectors live behind #[cfg(windows)]:
//!   - Prefetch (.pf MAM-compressed via ntdll!RtlDecompressBufferEx LZXPRESS Huffman)
//!   - Amcache.hve (read-only copy via VSS or direct copy + RegLoadAppKeyW)
//!   - ShimCache / AppCompatCache (HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache)
//!   - SRUM network usage (SRUDB.dat read-only; reports "not_available" honestly if unavailable)
//!   - Event logs via wevtapi!EvtQuery (Security 4688, System 7045, TaskScheduler 106/140, Defender 1116/1117, PowerShell 4104)
//!   - Recent files (RecentDocs, .lnk files in Recent, AutomaticDestinations jump lists)
//!   - Sensitive-file last-access correlation (explicitly labeled "correlation, not proof")
//!   - NTFS USN change journal (FSCTL_QUERY_USN_JOURNAL / FSCTL_READ_USN_JOURNAL + OpenFileById)
//!   - Zone.Identifier alternate data stream (HostUrl / ReferrerUrl)
//!   - Volume Shadow Copies (vssadmin list shadows + \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN)
//!   - Same-file matching by SHA-256 and NTFS file ID

use chrono::{DateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub const DEFAULT_CORRELATION_WINDOW_MINS: i64 = 15;
pub const USN_WINDOW_NOTE: &str =
    "The NTFS USN change journal is a fixed-size ring buffer; it typically covers days to a few weeks depending on drive activity. Older moves are only visible if captured by a Volume Shadow Copy or shortcut.";

// ---------------------------------------------------------------------------
// Public Models
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TimelineEntry {
    pub timestamp: Option<String>,
    pub title: String,
    pub detail: String,
    pub source: String,
    /// "high" | "medium" | "low" | "correlation"
    pub confidence: String,
    /// "execution" | "network" | "persistence" | "security" | "file_move" | "origin" | "correlation"
    pub category: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForensicSourceStatus {
    pub source: String,
    /// "ok" | "admin_required" | "not_found" | "not_available" | "error"
    pub status: String,
    pub count: usize,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DownloadOrigin {
    pub zone_id: Option<u32>,
    pub zone_label: String,
    pub host_url: Option<String>,
    pub referrer_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PathStep {
    /// "downloaded" | "created" | "renamed" | "moved" | "copied" | "shadow_copy" | "shortcut_ref" | "deleted" | "current"
    pub kind: String,
    pub timestamp: Option<String>,
    pub path: String,
    pub detail: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShadowCopyMatch {
    pub shadow_path: String,
    pub volume_label: String,
    pub created_at: Option<String>,
    pub file_size: u64,
    pub sha256_match: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SameFileMatch {
    pub path: String,
    /// "sha256" | "ntfs_file_id"
    pub match_kind: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PathHistory {
    pub steps: Vec<PathStep>,
    pub download_origin: Option<DownloadOrigin>,
    pub shadow_copies: Vec<ShadowCopyMatch>,
    pub same_file_matches: Vec<SameFileMatch>,
    pub journal_window_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SrumNetworkSummary {
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub window_days: u32,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DetectionHistory {
    pub file_path: String,
    pub file_name: String,
    pub sha256: String,
    pub collected_at: String,
    pub is_elevated: bool,
    pub entries: Vec<TimelineEntry>,
    pub sources: Vec<ForensicSourceStatus>,
    pub path_history: PathHistory,
    pub srum_network: Option<SrumNetworkSummary>,
    pub admin_required_note: Option<String>,
}

// ---------------------------------------------------------------------------
// Pure Helpers & Parsers
// ---------------------------------------------------------------------------

/// Convert a Windows FILETIME (100-ns intervals since 1601-01-01 UTC) to DateTime<Utc>.
pub fn filetime_to_utc(ft: u64) -> Option<DateTime<Utc>> {
    const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    if ft < EPOCH_DIFF_100NS {
        return None;
    }
    let since_unix = ft - EPOCH_DIFF_100NS;
    let secs = (since_unix / 10_000_000) as i64;
    let nanos = ((since_unix % 10_000_000) * 100) as u32;
    if !(788_918_400..=4_102_444_800).contains(&secs) {
        return None;
    }
    Utc.timestamp_opt(secs, nanos).single()
}

pub fn norm_win_path(p: &str) -> String {
    let trimmed = p.trim().trim_matches('"');
    let stripped = trimmed
        .strip_prefix("\\\\?\\")
        .or_else(|| trimmed.strip_prefix("\\??\\"))
        .unwrap_or(trimmed);
    stripped.replace('/', "\\").to_ascii_lowercase()
}

pub fn file_name_from_path(p: &str) -> String {
    p.rsplit(['\\', '/']).next().unwrap_or(p).to_string()
}

fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let bytes: [u8; 2] = data.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn read_u64_le(data: &[u8], off: usize) -> Option<u64> {
    let bytes: [u8; 8] = data.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

fn decode_utf16le_nul(bytes: &[u8]) -> String {
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        let u = u16::from_le_bytes([chunk[0], chunk[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units)
}

// --- 1. Prefetch Parser (SCCA v26/v30/v31 decompressed buffers) ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefetchInfo {
    pub version: u32,
    pub exe_name: String,
    pub prefetch_hash: u32,
    pub run_count: u32,
    pub last_run_times: Vec<DateTime<Utc>>,
}

/// Parse a decompressed Windows Prefetch buffer (starts with version u32 + "SCCA").
/// Supports Windows 8.1 (v26), Windows 10 (v30), and Windows 11 (v31).
pub fn parse_prefetch_decompressed(data: &[u8]) -> Option<PrefetchInfo> {
    if data.len() < 0xE0 {
        return None;
    }
    if &data[4..8] != b"SCCA" {
        return None;
    }
    let version = read_u32_le(data, 0)?;
    let exe_name = decode_utf16le_nul(&data[0x10..0x4C]);
    let prefetch_hash = read_u32_le(data, 0x4C)?;

    let mut last_run_times = Vec::new();
    for i in 0..8 {
        if let Some(ft) = read_u64_le(data, 0x80 + i * 8) {
            if let Some(dt) = filetime_to_utc(ft) {
                last_run_times.push(dt);
            }
        }
    }
    last_run_times.sort();
    last_run_times.dedup();

    let run_count = match version {
        26 => read_u32_le(data, 0xD0).unwrap_or(0),
        30 | 31 => {
            let c8 = read_u32_le(data, 0xC8).unwrap_or(0);
            let d0 = read_u32_le(data, 0xD0).unwrap_or(0);
            if c8 > 0 && c8 < 1_000_000 {
                c8
            } else if d0 > 0 && d0 < 1_000_000 {
                d0
            } else {
                last_run_times.len() as u32
            }
        }
        _ => read_u32_le(data, 0xC8)
            .or_else(|| read_u32_le(data, 0xD0))
            .unwrap_or(last_run_times.len() as u32),
    };

    Some(PrefetchInfo {
        version,
        exe_name,
        prefetch_hash,
        run_count,
        last_run_times,
    })
}

// --- 2. Zone.Identifier Parser ---

/// Parse Windows Zone.Identifier alternate data stream content.
pub fn parse_zone_identifier(content: &str) -> Option<DownloadOrigin> {
    let mut zone_id: Option<u32> = None;
    let mut host_url: Option<String> = None;
    let mut referrer_url: Option<String> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('[') || line.starts_with(';') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if val.is_empty() {
                continue;
            }
            match key.as_str() {
                "zoneid" => zone_id = val.parse::<u32>().ok(),
                "hosturl" => host_url = Some(val.to_string()),
                "referrerurl" => referrer_url = Some(val.to_string()),
                _ => {}
            }
        }
    }

    if zone_id.is_none() && host_url.is_none() && referrer_url.is_none() {
        return None;
    }

    let zone_label = match zone_id {
        Some(0) => "Local Computer".to_string(),
        Some(1) => "Local Intranet".to_string(),
        Some(2) => "Trusted Sites".to_string(),
        Some(3) => "Internet".to_string(),
        Some(4) => "Restricted Sites".to_string(),
        Some(n) => format!("Zone {}", n),
        None => "Unknown Zone".to_string(),
    };

    Some(DownloadOrigin {
        zone_id,
        zone_label,
        host_url,
        referrer_url,
    })
}

// --- 3. NTFS USN Journal Record Parser & Path Reconstruction ---

pub const USN_REASON_DATA_OVERWRITE: u32 = 0x0000_0001;
pub const USN_REASON_FILE_CREATE: u32 = 0x0000_0100;
pub const USN_REASON_FILE_DELETE: u32 = 0x0000_0200;
pub const USN_REASON_RENAME_OLD_NAME: u32 = 0x0000_1000;
pub const USN_REASON_RENAME_NEW_NAME: u32 = 0x0000_2000;
pub const USN_REASON_CLOSE: u32 = 0x8000_0000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsnRecordInfo {
    pub file_ref: u64,
    pub parent_ref: u64,
    pub usn: i64,
    pub timestamp: Option<DateTime<Utc>>,
    pub reason: u32,
    pub file_name: String,
}

/// Parse a single USN_RECORD_V2 from a byte slice.
/// Returns (parsed_record, record_length_bytes).
pub fn parse_usn_record_v2(buf: &[u8]) -> Option<(UsnRecordInfo, usize)> {
    if buf.len() < 60 {
        return None;
    }
    let record_len = read_u32_le(buf, 0)? as usize;
    if record_len < 60 || record_len > buf.len() {
        return None;
    }
    let major_ver = read_u16_le(buf, 4)?;
    if major_ver != 2 {
        return None;
    }
    let file_ref = read_u64_le(buf, 8)?;
    let parent_ref = read_u64_le(buf, 16)?;
    let usn = read_u64_le(buf, 24)? as i64;
    let ft = read_u64_le(buf, 32)?;
    let reason = read_u32_le(buf, 40)?;
    let name_len = read_u16_le(buf, 56)? as usize;
    let name_off = read_u16_le(buf, 58)? as usize;
    if name_off + name_len > record_len || name_len % 2 != 0 {
        return None;
    }
    let file_name = decode_utf16le_nul(&buf[name_off..name_off + name_len]);
    Some((
        UsnRecordInfo {
            file_ref,
            parent_ref,
            usn,
            timestamp: filetime_to_utc(ft),
            reason,
            file_name,
        },
        record_len,
    ))
}

/// Parse all USN_RECORD_V2 records from a DeviceIoControl output buffer (starting after the 8-byte next-USN header).
pub fn parse_usn_buffer(buf: &[u8]) -> Vec<UsnRecordInfo> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 60 <= buf.len() {
        let Some(rec_len) = read_u32_le(buf, off).map(|v| v as usize) else {
            break;
        };
        if rec_len < 60 || off + rec_len > buf.len() {
            break;
        }
        if let Some((rec, len)) = parse_usn_record_v2(&buf[off..off + rec_len]) {
            out.push(rec);
            off += len;
        } else {
            off += rec_len;
        }
    }
    out
}

fn join_parent_and_name(parent: Option<&String>, name: &str) -> String {
    match parent {
        Some(dir) if !dir.is_empty() => {
            let trimmed = dir.trim_end_matches(['\\', '/']);
            format!("{}\\{}", trimmed, name)
        }
        _ => name.to_string(),
    }
}

/// Reconstruct a clean, chronological vertical path journey from USN records,
/// download origin, Volume Shadow Copies, shortcut references, and same-file matches.
pub fn reconstruct_path_journey(
    records: &[UsnRecordInfo],
    parent_paths: &HashMap<u64, String>,
    current_path: &str,
    origin: Option<&DownloadOrigin>,
    shadow_copies: &[ShadowCopyMatch],
    lnk_paths: &[String],
    same_file: &[SameFileMatch],
) -> Vec<PathStep> {
    let mut steps: Vec<PathStep> = Vec::new();

    if let Some(orig) = origin {
        if let Some(url) = orig.host_url.as_deref().or(orig.referrer_url.as_deref()) {
            let mut detail = format!("Zone: {}", orig.zone_label);
            if let (Some(h), Some(r)) = (&orig.host_url, &orig.referrer_url) {
                if h != r {
                    detail.push_str(&format!(" · Referrer: {}", r));
                }
            }
            steps.push(PathStep {
                kind: "downloaded".to_string(),
                timestamp: None,
                path: url.to_string(),
                detail,
                source: "Zone.Identifier".to_string(),
            });
        }
    }

    let mut sorted = records.to_vec();
    sorted.sort_by_key(|r| r.usn);

    let mut prev_old: Option<(u64, String)> = None;
    for rec in &sorted {
        let ts = rec.timestamp.map(|t| t.to_rfc3339());
        let full = join_parent_and_name(parent_paths.get(&rec.parent_ref), &rec.file_name);

        if rec.reason & USN_REASON_FILE_CREATE != 0 {
            steps.push(PathStep {
                kind: "created".to_string(),
                timestamp: ts,
                path: full,
                detail: "File created on NTFS volume".to_string(),
                source: "USN Journal".to_string(),
            });
        } else if rec.reason & USN_REASON_RENAME_OLD_NAME != 0 {
            prev_old = Some((rec.parent_ref, full));
        } else if rec.reason & USN_REASON_RENAME_NEW_NAME != 0 {
            let (kind, detail) = if let Some((old_parent, old_full)) = prev_old.take() {
                if old_parent != rec.parent_ref {
                    ("moved", format!("Moved from {} to {}", old_full, full))
                } else {
                    (
                        "renamed",
                        format!("Renamed from {}", file_name_from_path(&old_full)),
                    )
                }
            } else {
                ("renamed", "Renamed or moved".to_string())
            };
            steps.push(PathStep {
                kind: kind.to_string(),
                timestamp: ts,
                path: full,
                detail,
                source: "USN Journal".to_string(),
            });
        } else if rec.reason & USN_REASON_FILE_DELETE != 0 {
            steps.push(PathStep {
                kind: "deleted".to_string(),
                timestamp: ts,
                path: full,
                detail: "Previous path removed".to_string(),
                source: "USN Journal".to_string(),
            });
        }
    }

    for sc in shadow_copies {
        steps.push(PathStep {
            kind: "shadow_copy".to_string(),
            timestamp: sc.created_at.clone(),
            path: sc.shadow_path.clone(),
            detail: format!(
                "Earlier copy in restore point ({}, {} bytes{})",
                sc.volume_label,
                sc.file_size,
                match sc.sha256_match {
                    Some(true) => ", identical SHA-256",
                    Some(false) => ", different content",
                    None => "",
                }
            ),
            source: "Volume Shadow Copy".to_string(),
        });
    }

    let cur_norm = norm_win_path(current_path);
    let mut seen_lnk = HashSet::new();
    for p in lnk_paths {
        let n = norm_win_path(p);
        if n != cur_norm && seen_lnk.insert(n) {
            steps.push(PathStep {
                kind: "shortcut_ref".to_string(),
                timestamp: None,
                path: p.clone(),
                detail: "Earlier path referenced by Windows shortcut / jump list".to_string(),
                source: "Recent / Jump List".to_string(),
            });
        }
    }

    for m in same_file {
        if norm_win_path(&m.path) != cur_norm {
            steps.push(PathStep {
                kind: "copied".to_string(),
                timestamp: None,
                path: m.path.clone(),
                detail: m.detail.clone(),
                source: if m.match_kind == "ntfs_file_id" {
                    "NTFS File ID".to_string()
                } else {
                    "SHA-256 Match".to_string()
                },
            });
        }
    }

    let last_same = steps
        .last()
        .map(|s| norm_win_path(&s.path) == cur_norm && s.kind != "deleted")
        .unwrap_or(false);
    if !last_same {
        steps.push(PathStep {
            kind: "current".to_string(),
            timestamp: None,
            path: current_path.to_string(),
            detail: "Current detected location".to_string(),
            source: "Scan".to_string(),
        });
    }

    steps
}

// --- 4. ShimCache / AppCompatCache Parser (Windows 10/11 "10ts") ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShimCacheEntry {
    pub path: String,
    pub last_modified: Option<DateTime<Utc>>,
}

/// Parse Windows 10/11 AppCompatCache binary blob (entries tagged "10ts").
pub fn parse_shimcache_win10(data: &[u8]) -> Vec<ShimCacheEntry> {
    let mut entries = Vec::new();
    if data.len() < 0x34 {
        return entries;
    }
    let header_len = read_u32_le(data, 0).unwrap_or(0) as usize;
    let mut pos = if header_len >= 0x20
        && header_len < data.len()
        && data.get(header_len..header_len + 4) == Some(b"10ts")
    {
        header_len
    } else {
        match data.windows(4).position(|w| w == b"10ts") {
            Some(idx) => idx,
            None => return entries,
        }
    };

    while pos + 14 <= data.len() && &data[pos..pos + 4] == b"10ts" {
        let Some(entry_data_size) = read_u32_le(data, pos + 8).map(|v| v as usize) else {
            break;
        };
        let entry_start = pos + 12;
        let entry_end = entry_start.saturating_add(entry_data_size);
        if entry_end > data.len() || entry_data_size < 10 {
            break;
        }
        let path_len = read_u16_le(data, entry_start).unwrap_or(0) as usize;
        let path_start = entry_start + 2;
        let path_end = path_start.saturating_add(path_len);
        if path_end + 8 <= entry_end && path_len % 2 == 0 {
            let path = decode_utf16le_nul(&data[path_start..path_end]);
            let ft = read_u64_le(data, path_end).unwrap_or(0);
            if !path.is_empty() {
                entries.push(ShimCacheEntry {
                    path,
                    last_modified: filetime_to_utc(ft),
                });
            }
        }
        pos = entry_end;
    }
    entries
}

// --- 5. Event Log XML Parsing & Filtering ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEventLog {
    pub channel: String,
    pub event_id: u32,
    pub timestamp: Option<String>,
    pub summary: String,
    pub raw_fields: String,
}

fn extract_xml_tag_value(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{}", tag);
    let start_idx = xml.find(&open)?;
    let after_open = &xml[start_idx + open.len()..];
    let gt = after_open.find('>')?;
    let body = &after_open[gt + 1..];
    let close = format!("</{}>", tag);
    let end = body.find(&close)?;
    Some(body[..end].trim().to_string())
}

fn extract_xml_attr(xml: &str, attr: &str) -> Option<String> {
    let needle_dq = format!("{}=\"", attr);
    let needle_sq = format!("{}='", attr);
    if let Some(i) = xml.find(&needle_dq) {
        let rest = &xml[i + needle_dq.len()..];
        let end = rest.find('"')?;
        return Some(rest[..end].to_string());
    }
    if let Some(i) = xml.find(&needle_sq) {
        let rest = &xml[i + needle_sq.len()..];
        let end = rest.find('\'')?;
        return Some(rest[..end].to_string());
    }
    None
}

fn extract_event_data_map(xml: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut rest = xml;
    while let Some(idx) = rest.find("<Data") {
        let slice = &rest[idx..];
        let Some(gt) = slice.find('>') else { break };
        let header = &slice[..gt];
        let after_gt = &slice[gt + 1..];
        let Some(close) = after_gt.find("</Data>") else {
            break;
        };
        let value = after_gt[..close].trim().to_string();
        if let Some(name) = extract_xml_attr(header, "Name") {
            map.insert(name, value);
        }
        rest = &after_gt[close + 7..];
    }
    map
}

/// Parse a Windows Event XML string rendered by EvtRender(EvtRenderEventXml).
pub fn parse_event_xml(xml: &str, channel: &str) -> Option<ParsedEventLog> {
    let event_id = extract_xml_tag_value(xml, "EventID")?
        .parse::<u32>()
        .ok()?;
    let timestamp = extract_xml_attr(xml, "SystemTime");
    let data = extract_event_data_map(xml);

    let summary = match event_id {
        4688 => {
            let proc_name = data.get("NewProcessName").cloned().unwrap_or_default();
            let parent = data.get("ParentProcessName").cloned().unwrap_or_default();
            let cmd = data.get("CommandLine").cloned().unwrap_or_default();
            if cmd.is_empty() {
                format!("Process created: {} (parent: {})", proc_name, parent)
            } else {
                format!("Process created: {} — cmd: {}", proc_name, cmd)
            }
        }
        7045 => {
            let svc = data.get("ServiceName").cloned().unwrap_or_default();
            let img = data.get("ImagePath").cloned().unwrap_or_default();
            format!("Service installed: {} ({})", svc, img)
        }
        106 | 140 => {
            let task = data.get("TaskName").cloned().unwrap_or_default();
            let action = if event_id == 106 { "registered" } else { "updated" };
            format!("Scheduled task {}: {}", action, task)
        }
        1116 | 1117 => {
            let threat = data
                .get("Threat Name")
                .cloned()
                .unwrap_or_else(|| "Threat".to_string());
            let path = data.get("Path").cloned().unwrap_or_default();
            let verb = if event_id == 1116 { "detected" } else { "acted on" };
            format!("Microsoft Defender {} {}: {}", verb, threat, path)
        }
        4104 => {
            let script = data
                .get("ScriptBlockText")
                .map(|s| {
                    let compact: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
                    if compact.len() > 160 {
                        format!("{}…", &compact[..160])
                    } else {
                        compact
                    }
                })
                .unwrap_or_default();
            format!("PowerShell script block referenced file: {}", script)
        }
        _ => format!("Event {} in {}", event_id, channel),
    };

    let raw_fields = data.values().cloned().collect::<Vec<_>>().join(" ");
    Some(ParsedEventLog {
        channel: channel.to_string(),
        event_id,
        timestamp,
        summary,
        raw_fields,
    })
}

/// Filter an event log record to those mentioning the detection's path, file name, or SHA-256 hash.
pub fn event_matches_detection(
    ev: &ParsedEventLog,
    file_path: &str,
    file_name: &str,
    sha256: &str,
) -> bool {
    let haystack = format!("{} {}", ev.summary, ev.raw_fields).to_ascii_lowercase();
    let norm_path = norm_win_path(file_path);
    if !norm_path.is_empty() && haystack.contains(&norm_path) {
        return true;
    }
    let name_low = file_name.trim().to_ascii_lowercase();
    if name_low.len() >= 4 && haystack.contains(&name_low) {
        return true;
    }
    let hash_low = sha256.trim().to_ascii_lowercase();
    if hash_low.len() >= 16 && haystack.contains(&hash_low) {
        return true;
    }
    false
}

// --- 6. Sensitive-File Access Correlation ---

/// Correlate sensitive-file last-access timestamps within ±window_minutes of known execution times.
/// Always labeled as correlation, never proof.
pub fn correlate_sensitive_access(
    run_times: &[DateTime<Utc>],
    sensitive_files: &[(String, String, DateTime<Utc>)],
    window_minutes: i64,
) -> Vec<TimelineEntry> {
    if run_times.is_empty() || sensitive_files.is_empty() {
        return Vec::new();
    }
    let window_secs = window_minutes.abs() * 60;
    let mut out = Vec::new();

    for (label, path, accessed) in sensitive_files {
        let mut best_delta: Option<i64> = None;
        for run in run_times {
            let delta = (*accessed - *run).num_seconds().abs();
            if delta <= window_secs && best_delta.map(|b| delta < b).unwrap_or(true) {
                best_delta = Some(delta);
            }
        }
        if let Some(delta) = best_delta {
            let mins = delta / 60;
            let secs = delta % 60;
            let delta_str = if mins > 0 {
                format!("{}m {}s", mins, secs)
            } else {
                format!("{}s", secs)
            };
            out.push(TimelineEntry {
                timestamp: Some(accessed.to_rfc3339()),
                title: format!("{} last accessed near execution", label),
                detail: format!("{} (within {} of a recorded run time)", path, delta_str),
                source: "Access Correlation".to_string(),
                confidence: "correlation".to_string(),
                category: "correlation".to_string(),
                note: Some(
                    "Correlation, not proof — Windows last-access timestamps can be disabled by NtfsDisableLastAccessUpdate or updated by browsers, backup tools, or antivirus.".to_string(),
                ),
            });
        }
    }
    out
}

// --- 7. Timeline Merge & Sort ---

/// Merge, deduplicate, and chronologically sort timeline entries (oldest first; undated at the end).
pub fn merge_and_sort_timeline(mut entries: Vec<TimelineEntry>) -> Vec<TimelineEntry> {
    let mut seen = HashSet::new();
    entries.retain(|e| {
        seen.insert((
            e.timestamp.clone(),
            e.source.clone(),
            e.title.clone(),
            e.detail.clone(),
        ))
    });

    entries.sort_by(|a, b| match (&a.timestamp, &b.timestamp) {
        (Some(ta), Some(tb)) => ta.cmp(tb).then_with(|| a.title.cmp(&b.title)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.title.cmp(&b.title),
    });
    entries
}

/// Extract printable Windows file paths (e.g. C:\...) from a binary .lnk or Jump List blob.
pub fn extract_paths_from_lnk_bytes(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    let mut i = 0usize;
    while i + 8 <= bytes.len() {
        let c0 = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
        let c1 = u16::from_le_bytes([bytes[i + 2], bytes[i + 3]]);
        let c2 = u16::from_le_bytes([bytes[i + 4], bytes[i + 5]]);
        if ((c0 >= b'A' as u16 && c0 <= b'Z' as u16) || (c0 >= b'a' as u16 && c0 <= b'z' as u16))
            && c1 == b':' as u16
            && c2 == b'\\' as u16
        {
            let mut units = Vec::new();
            let mut j = i;
            while j + 2 <= bytes.len() && units.len() < 260 {
                let u = u16::from_le_bytes([bytes[j], bytes[j + 1]]);
                if u < 0x20 || u == 0x7F || matches!(u as u8 as char, '<' | '>' | '"' | '|' | '?' | '*') {
                    break;
                }
                units.push(u);
                j += 2;
            }
            if units.len() >= 6 {
                let s = String::from_utf16_lossy(&units);
                let norm = norm_win_path(&s);
                if seen.insert(norm) {
                    out.push(s);
                }
            }
            i = j.max(i + 2);
        } else {
            i += 2;
        }
    }

    let mut k = 0usize;
    while k + 6 <= bytes.len() {
        if bytes[k].is_ascii_alphabetic() && bytes[k + 1] == b':' && bytes[k + 2] == b'\\' {
            let mut end = k;
            while end < bytes.len() && end - k < 260 {
                let b = bytes[end];
                if b < 0x20 || b >= 0x7F || matches!(b, b'<' | b'>' | b'"' | b'|' | b'?' | b'*') {
                    break;
                }
                end += 1;
            }
            if end - k >= 6 {
                if let Ok(s) = std::str::from_utf8(&bytes[k..end]) {
                    let norm = norm_win_path(s);
                    if seen.insert(norm) {
                        out.push(s.to_string());
                    }
                }
            }
            k = end.max(k + 1);
        } else {
            k += 1;
        }
    }

    out
}

/// Parse vssadmin list shadows output to extract shadow copy device paths and creation dates.
pub fn parse_vssadmin_shadows(output: &str) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    let mut current_date: Option<String> = None;
    for raw in output.lines() {
        let line = raw.trim();
        if let Some(idx) = line.find("creation time:") {
            let dt = line[idx + "creation time:".len()..].trim();
            if !dt.is_empty() {
                current_date = Some(dt.to_string());
            }
        } else if let Some(idx) = line.find("Shadow Copy Volume:") {
            let vol = line[idx + "Shadow Copy Volume:".len()..].trim();
            if !vol.is_empty() {
                out.push((vol.to_string(), current_date.clone()));
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Public Entry Point
// ---------------------------------------------------------------------------

pub fn collect_detection_history(
    file_path: &str,
    sha256: &str,
    known_detection_paths: &[(String, String)],
) -> DetectionHistory {
    #[cfg(windows)]
    {
        windows_impl::collect(file_path, sha256, known_detection_paths)
    }
    #[cfg(not(windows))]
    {
        preview_impl::collect(file_path, sha256, known_detection_paths)
    }
}

// ---------------------------------------------------------------------------
// Windows Implementation
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod windows_impl {
    use super::*;
    use std::ffi::OsStr;
    use std::fs;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, GetFinalPathNameByHandleW, OpenFileById,
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Ioctl::{FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_USN_JOURNAL};
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, HKEY,
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ,
    };

    const COMPRESSION_FORMAT_XPRESS_HUFF: u16 = 0x0004;

    #[link(name = "ntdll")]
    extern "system" {
        fn RtlGetCompressionWorkSpaceSize(
            compression_format_and_engine: u16,
            compress_buffer_work_space_size: *mut u32,
            compress_fragment_work_space_size: *mut u32,
        ) -> i32;

        fn RtlDecompressBufferEx(
            compression_format: u16,
            uncompressed_buffer: *mut u8,
            uncompressed_buffer_size: u32,
            compressed_buffer: *const u8,
            compressed_buffer_size: u32,
            final_uncompressed_size: *mut u32,
            work_space: *mut u8,
        ) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn RegLoadAppKeyW(
            lp_file: *const u16,
            phk_result: *mut HKEY,
            sam_desired: u32,
            dw_options: u32,
            reserved: u32,
        ) -> u32;
    }

    #[link(name = "wevtapi")]
    extern "system" {
        fn EvtQuery(session: isize, path: *const u16, query: *const u16, flags: u32) -> isize;
        fn EvtNext(
            result_set: isize,
            events_size: u32,
            events: *mut isize,
            timeout: u32,
            flags: u32,
            returned: *mut u32,
        ) -> i32;
        fn EvtRender(
            context: isize,
            fragment: isize,
            flags: u32,
            buffer_size: u32,
            buffer: *mut u8,
            buffer_used: *mut u32,
            property_count: *mut u32,
        ) -> i32;
        fn EvtClose(object: isize) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    fn is_admin() -> bool {
        fs::read_dir("C:\\Windows\\Prefetch").is_ok()
    }

    fn decompress_mam_prefetch(raw: &[u8]) -> Option<Vec<u8>> {
        if raw.len() >= 8 && &raw[4..8] == b"SCCA" {
            return Some(raw.to_vec());
        }
        if raw.len() < 12 || &raw[0..4] != b"MAM\x04" {
            return None;
        }
        let uncompressed_size = read_u32_le(raw, 4)? as usize;
        if uncompressed_size == 0 || uncompressed_size > 16 * 1024 * 1024 {
            return None;
        }
        let compressed = &raw[8..];
        let mut ws_size: u32 = 0;
        let mut frag_size: u32 = 0;
        let st = unsafe {
            RtlGetCompressionWorkSpaceSize(
                COMPRESSION_FORMAT_XPRESS_HUFF,
                &mut ws_size,
                &mut frag_size,
            )
        };
        if st != 0 {
            return None;
        }
        let mut workspace = vec![0u8; (ws_size.max(frag_size)).max(4096) as usize];
        let mut out = vec![0u8; uncompressed_size];
        let mut final_size: u32 = 0;
        let st2 = unsafe {
            RtlDecompressBufferEx(
                COMPRESSION_FORMAT_XPRESS_HUFF,
                out.as_mut_ptr(),
                out.len() as u32,
                compressed.as_ptr(),
                compressed.len() as u32,
                &mut final_size,
                workspace.as_mut_ptr(),
            )
        };
        if st2 != 0 {
            return None;
        }
        out.truncate(final_size as usize);
        Some(out)
    }

    fn collect_prefetch(
        file_name: &str,
        entries: &mut Vec<TimelineEntry>,
        run_times: &mut Vec<DateTime<Utc>>,
    ) -> ForensicSourceStatus {
        let dir = Path::new("C:\\Windows\\Prefetch");
        let Ok(rd) = fs::read_dir(dir) else {
            return ForensicSourceStatus {
                source: "Prefetch".to_string(),
                status: "admin_required".to_string(),
                count: 0,
                note: "Run Vigil as administrator to read C:\\Windows\\Prefetch.".to_string(),
            };
        };
        let prefix = format!("{}-", file_name.to_ascii_uppercase());
        let mut count = 0usize;
        for item in rd.flatten() {
            let name = item.file_name().to_string_lossy().to_ascii_uppercase();
            if name.starts_with(&prefix) && name.ends_with(".PF") {
                if let Ok(raw) = fs::read(item.path()) {
                    if let Some(decomp) = decompress_mam_prefetch(&raw) {
                        if let Some(pf) = parse_prefetch_decompressed(&decomp) {
                            for dt in &pf.last_run_times {
                                run_times.push(*dt);
                                count += 1;
                                entries.push(TimelineEntry {
                                    timestamp: Some(dt.to_rfc3339()),
                                    title: format!("Executed {} (Prefetch)", pf.exe_name),
                                    detail: format!(
                                        "Recorded run ({} total runs in {}, hash 0x{:08X})",
                                        pf.run_count,
                                        item.file_name().to_string_lossy(),
                                        pf.prefetch_hash
                                    ),
                                    source: "Prefetch".to_string(),
                                    confidence: "high".to_string(),
                                    category: "execution".to_string(),
                                    note: None,
                                });
                            }
                        }
                    }
                }
            }
        }
        ForensicSourceStatus {
            source: "Prefetch".to_string(),
            status: if count > 0 { "ok" } else { "not_found" }.to_string(),
            count,
            note: if count > 0 {
                format!("Found {} Prefetch execution timestamp(s).", count)
            } else {
                "No Prefetch records matched this executable.".to_string()
            },
        }
    }

    fn collect_shimcache(
        file_path: &str,
        file_name: &str,
        entries: &mut Vec<TimelineEntry>,
    ) -> ForensicSourceStatus {
        let subkey = wide("SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache");
        let val_name = wide("AppCompatCache");
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc != 0 {
            return ForensicSourceStatus {
                source: "ShimCache".to_string(),
                status: "admin_required".to_string(),
                count: 0,
                note: "Could not open AppCompatCache registry key (requires admin).".to_string(),
            };
        }
        let mut size: u32 = 0;
        let mut reg_type: u32 = 0;
        let _ = unsafe {
            RegQueryValueExW(
                hkey,
                val_name.as_ptr(),
                std::ptr::null_mut(),
                &mut reg_type,
                std::ptr::null_mut(),
                &mut size,
            )
        };
        let mut buf = vec![0u8; size as usize];
        let rc2 = if size > 0 {
            unsafe {
                RegQueryValueExW(
                    hkey,
                    val_name.as_ptr(),
                    std::ptr::null_mut(),
                    &mut reg_type,
                    buf.as_mut_ptr(),
                    &mut size,
                )
            }
        } else {
            1
        };
        unsafe { RegCloseKey(hkey) };
        if rc2 != 0 || buf.is_empty() {
            return ForensicSourceStatus {
                source: "ShimCache".to_string(),
                status: "not_found".to_string(),
                count: 0,
                note: "AppCompatCache value was empty or unreadable.".to_string(),
            };
        }
        let parsed = parse_shimcache_win10(&buf);
        let norm_target = norm_win_path(file_path);
        let name_low = file_name.to_ascii_lowercase();
        let mut count = 0usize;
        for item in parsed {
            let p_low = norm_win_path(&item.path);
            if p_low == norm_target || p_low.ends_with(&format!("\\{}", name_low)) {
                count += 1;
                entries.push(TimelineEntry {
                    timestamp: item.last_modified.map(|t| t.to_rfc3339()),
                    title: "Seen in Windows ShimCache".to_string(),
                    detail: format!("AppCompatCache entry for {}", item.path),
                    source: "ShimCache".to_string(),
                    confidence: "medium".to_string(),
                    category: "execution".to_string(),
                    note: Some("ShimCache timestamp reflects the file's last-modified time when Windows cached it.".to_string()),
                });
            }
        }
        ForensicSourceStatus {
            source: "ShimCache".to_string(),
            status: if count > 0 { "ok" } else { "not_found" }.to_string(),
            count,
            note: if count > 0 {
                format!("Matched {} ShimCache entry(s).", count)
            } else {
                "No matching entry in AppCompatCache.".to_string()
            },
        }
    }

    fn read_reg_string(hkey: HKEY, name: &str) -> Option<String> {
        let wname = wide(name);
        let mut size: u32 = 0;
        let mut rtype: u32 = 0;
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                wname.as_ptr(),
                std::ptr::null_mut(),
                &mut rtype,
                std::ptr::null_mut(),
                &mut size,
            )
        };
        if rc != 0 || size < 2 || size > 4096 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let rc2 = unsafe {
            RegQueryValueExW(
                hkey,
                wname.as_ptr(),
                std::ptr::null_mut(),
                &mut rtype,
                buf.as_mut_ptr(),
                &mut size,
            )
        };
        if rc2 != 0 {
            return None;
        }
        Some(decode_utf16le_nul(&buf))
    }

    fn collect_amcache(
        file_path: &str,
        file_name: &str,
        shadow_volumes: &[(String, Option<String>)],
        entries: &mut Vec<TimelineEntry>,
    ) -> ForensicSourceStatus {
        let tmp = std::env::temp_dir().join(format!("vigil_amcache_{}.hve", std::process::id()));
        let direct = Path::new("C:\\Windows\\AppCompat\\Programs\\Amcache.hve");
        let mut copied = fs::copy(direct, &tmp).is_ok();
        if !copied {
            for (vol, _) in shadow_volumes {
                let candidate = format!(
                    "{}\\Windows\\AppCompat\\Programs\\Amcache.hve",
                    vol.trim_end_matches('\\')
                );
                if fs::copy(&candidate, &tmp).is_ok() {
                    copied = true;
                    break;
                }
            }
        }
        if !copied {
            return ForensicSourceStatus {
                source: "Amcache".to_string(),
                status: "admin_required".to_string(),
                count: 0,
                note: "Amcache.hve is locked by Windows; requires admin and an accessible Volume Shadow Copy.".to_string(),
            };
        }

        let wtmp = wide(&tmp.to_string_lossy());
        let mut root_key: HKEY = std::ptr::null_mut();
        let rc = unsafe { RegLoadAppKeyW(wtmp.as_ptr(), &mut root_key, KEY_READ, 0, 0) };
        if rc != 0 || root_key.is_null() {
            let _ = fs::remove_file(&tmp);
            return ForensicSourceStatus {
                source: "Amcache".to_string(),
                status: "not_available".to_string(),
                count: 0,
                note: format!("Could not mount Amcache.hve read-only (Win32 error {}).", rc),
            };
        }

        let sub = wide("Root\\InventoryApplicationFile");
        let mut inv_key: HKEY = std::ptr::null_mut();
        let mut count = 0usize;
        if unsafe { RegOpenKeyExW(root_key, sub.as_ptr(), 0, KEY_READ, &mut inv_key) } == 0 {
            let norm_target = norm_win_path(file_path);
            let name_low = file_name.to_ascii_lowercase();
            let mut idx: u32 = 0;
            let mut name_buf = vec![0u16; 512];
            loop {
                let mut len = name_buf.len() as u32;
                let mut ft: windows_sys::Win32::Foundation::FILETIME = unsafe { std::mem::zeroed() };
                let r = unsafe {
                    RegEnumKeyExW(
                        inv_key,
                        idx,
                        name_buf.as_mut_ptr(),
                        &mut len,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        &mut ft,
                    )
                };
                if r != 0 {
                    break;
                }
                idx += 1;
                if idx > 50_000 {
                    break;
                }
                let sub_name = String::from_utf16_lossy(&name_buf[..len as usize]);
                let wsub = wide(&sub_name);
                let mut item_key: HKEY = std::ptr::null_mut();
                if unsafe { RegOpenKeyExW(inv_key, wsub.as_ptr(), 0, KEY_READ, &mut item_key) } == 0 {
                    let long_path = read_reg_string(item_key, "LowerCaseLongPath").unwrap_or_default();
                    let item_name = read_reg_string(item_key, "Name").unwrap_or_default();
                    let matched = (!long_path.is_empty() && norm_win_path(&long_path) == norm_target)
                        || item_name.eq_ignore_ascii_case(&name_low);
                    if matched {
                        let sha1 = read_reg_string(item_key, "FileId")
                            .map(|s| s.trim_start_matches("0000").to_string())
                            .unwrap_or_else(|| "unknown".to_string());
                        let publisher = read_reg_string(item_key, "Publisher")
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| "Unknown publisher".to_string());
                        let ft_u64 = ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);
                        count += 1;
                        entries.push(TimelineEntry {
                            timestamp: filetime_to_utc(ft_u64).map(|t| t.to_rfc3339()),
                            title: "First recorded in Windows Amcache".to_string(),
                            detail: format!(
                                "Path: {} · SHA-1: {} · Publisher: {}",
                                if long_path.is_empty() { &item_name } else { &long_path },
                                sha1,
                                publisher
                            ),
                            source: "Amcache".to_string(),
                            confidence: "high".to_string(),
                            category: "execution".to_string(),
                            note: None,
                        });
                    }
                    unsafe { RegCloseKey(item_key) };
                }
            }
            unsafe { RegCloseKey(inv_key) };
        }
        unsafe { RegCloseKey(root_key) };
        let _ = fs::remove_file(&tmp);

        ForensicSourceStatus {
            source: "Amcache".to_string(),
            status: if count > 0 { "ok" } else { "not_found" }.to_string(),
            count,
            note: if count > 0 {
                format!("Found {} Amcache inventory record(s).", count)
            } else {
                "No matching InventoryApplicationFile entry in Amcache.hve.".to_string()
            },
        }
    }

    fn collect_srum(
        shadow_volumes: &[(String, Option<String>)],
    ) -> (Option<SrumNetworkSummary>, ForensicSourceStatus) {
        let srum_path = Path::new("C:\\Windows\\System32\\sru\\SRUDB.dat");
        if !srum_path.exists() && shadow_volumes.is_empty() {
            return (
                None,
                ForensicSourceStatus {
                    source: "SRUM".to_string(),
                    status: "not_available".to_string(),
                    count: 0,
                    note: "SRUDB.dat was not found on this system.".to_string(),
                },
            );
        }
        (
            None,
            ForensicSourceStatus {
                source: "SRUM".to_string(),
                status: "not_available".to_string(),
                count: 0,
                note: "SRUM (SRUDB.dat) ESE read-only extraction requires offline log recovery and is not enabled in v1.1 to keep forensics strictly read-only.".to_string(),
            },
        )
    }

    fn query_event_channel(
        channel: &str,
        xpath: &str,
        file_path: &str,
        file_name: &str,
        sha256: &str,
        entries: &mut Vec<TimelineEntry>,
        run_times: &mut Vec<DateTime<Utc>>,
    ) -> Result<usize, u32> {
        const EVT_QUERY_CHANNEL_PATH: u32 = 0x1;
        const EVT_QUERY_REVERSE_DIRECTION: u32 = 0x200;
        const EVT_RENDER_EVENT_XML: u32 = 1;

        let wchan = wide(channel);
        let wquery = wide(xpath);
        let handle = unsafe {
            EvtQuery(
                0,
                wchan.as_ptr(),
                wquery.as_ptr(),
                EVT_QUERY_CHANNEL_PATH | EVT_QUERY_REVERSE_DIRECTION,
            )
        };
        if handle == 0 {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(1) as u32);
        }

        let mut matched = 0usize;
        let mut scanned = 0usize;
        let mut events = [0isize; 16];
        let mut buf = vec![0u8; 32 * 1024];

        while scanned < 500 {
            let mut returned: u32 = 0;
            let ok = unsafe {
                EvtNext(
                    handle,
                    events.len() as u32,
                    events.as_mut_ptr(),
                    500,
                    0,
                    &mut returned,
                )
            };
            if ok == 0 || returned == 0 {
                break;
            }
            for &ev_h in &events[..returned as usize] {
                scanned += 1;
                let mut used: u32 = 0;
                let mut props: u32 = 0;
                let rendered = unsafe {
                    EvtRender(
                        0,
                        ev_h,
                        EVT_RENDER_EVENT_XML,
                        buf.len() as u32,
                        buf.as_mut_ptr(),
                        &mut used,
                        &mut props,
                    )
                };
                if rendered != 0 && used >= 2 {
                    let xml = decode_utf16le_nul(&buf[..used as usize]);
                    if let Some(parsed) = parse_event_xml(&xml, channel) {
                        if event_matches_detection(&parsed, file_path, file_name, sha256) {
                            matched += 1;
                            if parsed.event_id == 4688 {
                                if let Some(ref ts) = parsed.timestamp {
                                    if let Ok(dt) = DateTime::parse_from_rfc3339(ts) {
                                        run_times.push(dt.with_timezone(&Utc));
                                    }
                                }
                            }
                            let category = match parsed.event_id {
                                4688 => "execution",
                                7045 | 106 | 140 => "persistence",
                                1116 | 1117 => "security",
                                _ => "execution",
                            };
                            entries.push(TimelineEntry {
                                timestamp: parsed.timestamp,
                                title: format!("Event {} ({})", parsed.event_id, channel),
                                detail: parsed.summary,
                                source: "Event Log".to_string(),
                                confidence: "high".to_string(),
                                category: category.to_string(),
                                note: None,
                            });
                        }
                    }
                }
                unsafe { EvtClose(ev_h) };
            }
        }
        unsafe { EvtClose(handle) };
        Ok(matched)
    }

    fn collect_event_logs(
        file_path: &str,
        file_name: &str,
        sha256: &str,
        entries: &mut Vec<TimelineEntry>,
        run_times: &mut Vec<DateTime<Utc>>,
    ) -> ForensicSourceStatus {
        let queries = [
            ("Security", "*[System[(EventID=4688)]]"),
            ("System", "*[System[(EventID=7045)]]"),
            (
                "Microsoft-Windows-TaskScheduler/Operational",
                "*[System[(EventID=106 or EventID=140)]]",
            ),
            (
                "Microsoft-Windows-Windows Defender/Operational",
                "*[System[(EventID=1116 or EventID=1117)]]",
            ),
            (
                "Microsoft-Windows-PowerShell/Operational",
                "*[System[(EventID=4104)]]",
            ),
        ];

        let mut total = 0usize;
        let mut denied = 0usize;
        for (chan, xpath) in queries {
            match query_event_channel(chan, xpath, file_path, file_name, sha256, entries, run_times) {
                Ok(n) => total += n,
                Err(5) => denied += 1,
                Err(_) => {}
            }
        }
        let status = if total > 0 {
            "ok"
        } else if denied == queries.len() {
            "admin_required"
        } else {
            "not_found"
        };
        ForensicSourceStatus {
            source: "Event Log".to_string(),
            status: status.to_string(),
            count: total,
            note: if total > 0 {
                format!("Matched {} Windows Event Log record(s).", total)
            } else if denied > 0 {
                "Some channels (e.g. Security 4688) require admin or Process Creation auditing.".to_string()
            } else {
                "No matching records in queried Windows Event Log channels.".to_string()
            },
        }
    }

    fn collect_recent_and_jumplists(
        file_name: &str,
        entries: &mut Vec<TimelineEntry>,
    ) -> (Vec<String>, ForensicSourceStatus) {
        let mut lnk_paths = Vec::new();
        let name_low = file_name.to_ascii_lowercase();

        let sub = wide("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs");
        let mut hkey: HKEY = std::ptr::null_mut();
        if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, KEY_READ, &mut hkey) } == 0 {
            let mut idx = 0u32;
            let mut vname = vec![0u16; 128];
            let mut vdata = vec![0u8; 2048];
            loop {
                let mut vname_len = vname.len() as u32;
                let mut vdata_len = vdata.len() as u32;
                let mut vtype = 0u32;
                let rc = unsafe {
                    RegEnumValueW(
                        hkey,
                        idx,
                        vname.as_mut_ptr(),
                        &mut vname_len,
                        std::ptr::null_mut(),
                        &mut vtype,
                        vdata.as_mut_ptr(),
                        &mut vdata_len,
                    )
                };
                if rc != 0 {
                    break;
                }
                idx += 1;
                if vdata_len >= 4 {
                    let s = decode_utf16le_nul(&vdata[..vdata_len as usize]);
                    if s.to_ascii_lowercase().contains(&name_low) {
                        entries.push(TimelineEntry {
                            timestamp: None,
                            title: "Listed in Windows RecentDocs".to_string(),
                            detail: format!("Explorer RecentDocs entry: {}", s),
                            source: "Recent / Jump List".to_string(),
                            confidence: "medium".to_string(),
                            category: "file_move".to_string(),
                            note: None,
                        });
                    }
                }
            }
            unsafe { RegCloseKey(hkey) };
        }

        if let Ok(appdata) = std::env::var("APPDATA") {
            let recent_dir = PathBuf::from(&appdata).join("Microsoft\\Windows\\Recent");
            let dirs = [recent_dir.clone(), recent_dir.join("AutomaticDestinations")];
            for d in dirs {
                if let Ok(rd) = fs::read_dir(&d) {
                    for item in rd.flatten().take(300) {
                        let p = item.path();
                        if !p.is_file() {
                            continue;
                        }
                        if let Ok(bytes) = fs::read(&p) {
                            for target in extract_paths_from_lnk_bytes(&bytes) {
                                if target.to_ascii_lowercase().contains(&name_low) {
                                    lnk_paths.push(target.clone());
                                    let mtime = item
                                        .metadata()
                                        .ok()
                                        .and_then(|m| m.modified().ok())
                                        .map(|t| DateTime::<Utc>::from(t).to_rfc3339());
                                    entries.push(TimelineEntry {
                                        timestamp: mtime,
                                        title: "Referenced by Windows shortcut / jump list".to_string(),
                                        detail: format!(
                                            "{} points to {}",
                                            item.file_name().to_string_lossy(),
                                            target
                                        ),
                                        source: "Recent / Jump List".to_string(),
                                        confidence: "medium".to_string(),
                                        category: "file_move".to_string(),
                                        note: None,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        let count = lnk_paths.len();
        (
            lnk_paths,
            ForensicSourceStatus {
                source: "Recent / Jump List".to_string(),
                status: if count > 0 { "ok" } else { "not_found" }.to_string(),
                count,
                note: if count > 0 {
                    format!("Found {} shortcut / jump list reference(s).", count)
                } else {
                    "No matching shortcuts or jump list entries found.".to_string()
                },
            },
        )
    }

    fn collect_sensitive_correlation(
        run_times: &[DateTime<Utc>],
        entries: &mut Vec<TimelineEntry>,
    ) -> ForensicSourceStatus {
        let mut candidates: Vec<(String, PathBuf)> = Vec::new();
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            let l = PathBuf::from(local);
            candidates.push(("Chrome Login Data".into(), l.join("Google\\Chrome\\User Data\\Default\\Login Data")));
            candidates.push(("Edge Login Data".into(), l.join("Microsoft\\Edge\\User Data\\Default\\Login Data")));
            candidates.push(("Brave Login Data".into(), l.join("BraveSoftware\\Brave-Browser\\User Data\\Default\\Login Data")));
        }
        if let Ok(roaming) = std::env::var("APPDATA") {
            let r = PathBuf::from(roaming);
            candidates.push(("Discord Local Storage".into(), r.join("discord\\Local Storage\\leveldb")));
            candidates.push(("Exodus Wallet".into(), r.join("Exodus\\exodus.wallet")));
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let p = PathBuf::from(profile);
            candidates.push(("SSH Private Key (id_rsa)".into(), p.join(".ssh\\id_rsa")));
            candidates.push(("SSH Private Key (id_ed25519)".into(), p.join(".ssh\\id_ed25519")));
        }

        let mut sensitive = Vec::new();
        for (label, path) in candidates {
            if let Ok(meta) = fs::metadata(&path) {
                if let Ok(acc) = meta.accessed() {
                    sensitive.push((label, path.to_string_lossy().to_string(), DateTime::<Utc>::from(acc)));
                }
            }
        }

        let correlated = correlate_sensitive_access(run_times, &sensitive, DEFAULT_CORRELATION_WINDOW_MINS);
        let count = correlated.len();
        entries.extend(correlated);
        ForensicSourceStatus {
            source: "Access Correlation".to_string(),
            status: if count > 0 { "ok" } else { "not_found" }.to_string(),
            count,
            note: if count > 0 {
                format!(
                    "{} sensitive store(s) had last-access times within ±{}m of execution (correlation, not proof).",
                    count, DEFAULT_CORRELATION_WINDOW_MINS
                )
            } else {
                "No sensitive-file last-access timestamps fell within ±15m of recorded runs (Windows last-access updates may also be disabled).".to_string()
            },
        }
    }

    fn get_ntfs_file_id(path: &str) -> Option<u64> {
        let wp = wide(path);
        let h = unsafe {
            CreateFileW(
                wp.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe { GetFileInformationByHandle(h, &mut info) };
        unsafe { CloseHandle(h) };
        if ok == 0 {
            return None;
        }
        Some(((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64))
    }

    fn resolve_frn_path(vol_handle: HANDLE, frn: u64) -> Option<String> {
        let desc = FILE_ID_DESCRIPTOR {
            dwSize: std::mem::size_of::<FILE_ID_DESCRIPTOR>() as u32,
            Type: 0,
            Anonymous: FILE_ID_DESCRIPTOR_0 { FileId: frn as i64 },
        };
        let h = unsafe {
            OpenFileById(
                vol_handle,
                &desc,
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                FILE_FLAG_BACKUP_SEMANTICS,
            )
        };
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 512];
        let len = unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, 0) };
        unsafe { CloseHandle(h) };
        if len == 0 || len as usize >= buf.len() {
            return None;
        }
        let raw = String::from_utf16_lossy(&buf[..len as usize]);
        Some(raw.strip_prefix("\\\\?\\").unwrap_or(&raw).to_string())
    }

    #[repr(C)]
    #[derive(Default)]
    struct UsnJournalDataV0 {
        usn_journal_id: u64,
        first_usn: i64,
        next_usn: i64,
        lowest_valid_usn: i64,
        max_usn: i64,
        maximum_size: u64,
        allocation_delta: u64,
    }

    #[repr(C)]
    struct ReadUsnJournalDataV0 {
        start_usn: i64,
        reason_mask: u32,
        return_only_on_close: u32,
        timeout: u64,
        bytes_to_wait_for: u64,
        usn_journal_id: u64,
    }

    fn collect_usn_journal(
        file_path: &str,
        entries: &mut Vec<TimelineEntry>,
    ) -> (Vec<UsnRecordInfo>, HashMap<u64, String>, ForensicSourceStatus) {
        let Some(target_frn) = get_ntfs_file_id(file_path) else {
            return (
                Vec::new(),
                HashMap::new(),
                ForensicSourceStatus {
                    source: "USN Journal".to_string(),
                    status: "not_found".to_string(),
                    count: 0,
                    note: "Could not read NTFS file ID for this file.".to_string(),
                },
            );
        };
        let drive = file_path.chars().next().unwrap_or('C');
        let vol_path = format!("\\\\.\\{}:", drive);
        let wvol = wide(&vol_path);
        let hvol = unsafe {
            CreateFileW(
                wvol.as_ptr(),
                0x8000_0000,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if hvol == INVALID_HANDLE_VALUE {
            return (
                Vec::new(),
                HashMap::new(),
                ForensicSourceStatus {
                    source: "USN Journal".to_string(),
                    status: "admin_required".to_string(),
                    count: 0,
                    note: "Run Vigil as administrator to read the NTFS USN change journal.".to_string(),
                },
            );
        }

        let mut jdata = UsnJournalDataV0::default();
        let mut bytes_ret: u32 = 0;
        let qok = unsafe {
            DeviceIoControl(
                hvol,
                FSCTL_QUERY_USN_JOURNAL,
                std::ptr::null(),
                0,
                &mut jdata as *mut _ as *mut _,
                std::mem::size_of::<UsnJournalDataV0>() as u32,
                &mut bytes_ret,
                std::ptr::null_mut(),
            )
        };
        if qok == 0 {
            unsafe { CloseHandle(hvol) };
            return (
                Vec::new(),
                HashMap::new(),
                ForensicSourceStatus {
                    source: "USN Journal".to_string(),
                    status: "not_available".to_string(),
                    count: 0,
                    note: "NTFS USN journal is not active on this volume.".to_string(),
                },
            );
        }

        let mut matched_recs = Vec::new();
        let mut parent_paths: HashMap<u64, String> = HashMap::new();
        let mut read_req = ReadUsnJournalDataV0 {
            start_usn: jdata.first_usn,
            reason_mask: USN_REASON_FILE_CREATE
                | USN_REASON_FILE_DELETE
                | USN_REASON_RENAME_OLD_NAME
                | USN_REASON_RENAME_NEW_NAME,
            return_only_on_close: 0,
            timeout: 0,
            bytes_to_wait_for: 0,
            usn_journal_id: jdata.usn_journal_id,
        };
        let mut out_buf = vec![0u8; 64 * 1024];
        for _ in 0..512 {
            let mut got: u32 = 0;
            let ok = unsafe {
                DeviceIoControl(
                    hvol,
                    FSCTL_READ_USN_JOURNAL,
                    &read_req as *const _ as *const _,
                    std::mem::size_of::<ReadUsnJournalDataV0>() as u32,
                    out_buf.as_mut_ptr() as *mut _,
                    out_buf.len() as u32,
                    &mut got,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 || got <= 8 {
                break;
            }
            let next_usn = read_u64_le(&out_buf, 0).unwrap_or(0) as i64;
            if next_usn <= read_req.start_usn {
                break;
            }
            read_req.start_usn = next_usn;

            for rec in parse_usn_buffer(&out_buf[8..got as usize]) {
                if rec.file_ref == target_frn {
                    if !parent_paths.contains_key(&rec.parent_ref) {
                        if let Some(p) = resolve_frn_path(hvol, rec.parent_ref) {
                            parent_paths.insert(rec.parent_ref, p);
                        }
                    }
                    matched_recs.push(rec);
                }
            }
        }
        unsafe { CloseHandle(hvol) };

        for rec in &matched_recs {
            let full = join_parent_and_name(parent_paths.get(&rec.parent_ref), &rec.file_name);
            let title = if rec.reason & USN_REASON_FILE_CREATE != 0 {
                "File created (USN Journal)"
            } else if rec.reason & USN_REASON_RENAME_NEW_NAME != 0 {
                "File renamed or moved (USN Journal)"
            } else if rec.reason & USN_REASON_FILE_DELETE != 0 {
                "File deleted (USN Journal)"
            } else {
                continue;
            };
            entries.push(TimelineEntry {
                timestamp: rec.timestamp.map(|t| t.to_rfc3339()),
                title: title.to_string(),
                detail: full,
                source: "USN Journal".to_string(),
                confidence: "high".to_string(),
                category: "file_move".to_string(),
                note: None,
            });
        }

        let count = matched_recs.len();
        (
            matched_recs,
            parent_paths,
            ForensicSourceStatus {
                source: "USN Journal".to_string(),
                status: if count > 0 { "ok" } else { "not_found" }.to_string(),
                count,
                note: if count > 0 {
                    format!("Found {} USN journal record(s) for this file.", count)
                } else {
                    "No USN records remained in the current journal window for this file.".to_string()
                },
            },
        )
    }

    fn collect_zone_identifier(
        file_path: &str,
        entries: &mut Vec<TimelineEntry>,
    ) -> (Option<DownloadOrigin>, ForensicSourceStatus) {
        let ads = format!("{}:Zone.Identifier", file_path);
        if let Ok(content) = fs::read_to_string(&ads) {
            if let Some(orig) = parse_zone_identifier(&content) {
                let detail = match (&orig.host_url, &orig.referrer_url) {
                    (Some(h), Some(r)) if h != r => format!("Downloaded from {} (referrer: {})", h, r),
                    (Some(h), _) => format!("Downloaded from {}", h),
                    (None, Some(r)) => format!("Referrer: {}", r),
                    (None, None) => format!("Zone: {}", orig.zone_label),
                };
                entries.push(TimelineEntry {
                    timestamp: None,
                    title: format!("Download origin ({})", orig.zone_label),
                    detail,
                    source: "Zone.Identifier".to_string(),
                    confidence: "high".to_string(),
                    category: "origin".to_string(),
                    note: None,
                });
                return (
                    Some(orig),
                    ForensicSourceStatus {
                        source: "Zone.Identifier".to_string(),
                        status: "ok".to_string(),
                        count: 1,
                        note: "Found Mark-of-the-Web download origin metadata.".to_string(),
                    },
                );
            }
        }
        (
            None,
            ForensicSourceStatus {
                source: "Zone.Identifier".to_string(),
                status: "not_found".to_string(),
                count: 0,
                note: "No Zone.Identifier alternate data stream present on this file.".to_string(),
            },
        )
    }

    fn list_shadow_volumes() -> Vec<(String, Option<String>)> {
        static CACHE: crate::cache::TtlCache<Vec<(String, Option<String>)>> =
            crate::cache::TtlCache::new(std::time::Duration::from_secs(60));
        CACHE.get_or_load(query_shadow_volumes)
    }

    fn query_shadow_volumes() -> Vec<(String, Option<String>)> {
        let out = crate::proc::output_timeout(
            crate::proc::hidden_command("vssadmin").args(["list", "shadows"]),
            std::time::Duration::from_secs(15),
        );
        match out {
            Ok(o) if o.status.success() => {
                let text = String::from_utf8_lossy(&o.stdout);
                parse_vssadmin_shadows(&text)
            }
            _ => Vec::new(),
        }
    }

    fn collect_shadow_copies(
        file_path: &str,
        sha256: &str,
        shadow_volumes: &[(String, Option<String>)],
    ) -> (Vec<ShadowCopyMatch>, ForensicSourceStatus) {
        if shadow_volumes.is_empty() {
            return (
                Vec::new(),
                ForensicSourceStatus {
                    source: "Volume Shadow Copies".to_string(),
                    status: "not_found".to_string(),
                    count: 0,
                    note: "No Volume Shadow Copies found (or admin required to list shadows).".to_string(),
                },
            );
        }
        let rel = if file_path.len() >= 3 && file_path.as_bytes()[1] == b':' {
            file_path[2..].trim_start_matches(['\\', '/'])
        } else {
            return (
                Vec::new(),
                ForensicSourceStatus {
                    source: "Volume Shadow Copies".to_string(),
                    status: "not_found".to_string(),
                    count: 0,
                    note: "File path has no drive prefix.".to_string(),
                },
            );
        };
        let mut matches = Vec::new();
        for (vol, created) in shadow_volumes {
            let candidate = format!("{}\\{}", vol.trim_end_matches('\\'), rel);
            if let Ok(meta) = fs::metadata(&candidate) {
                let sha_match = if meta.len() <= 32 * 1024 * 1024 && !sha256.is_empty() {
                    fs::read(&candidate)
                        .ok()
                        .map(|b| crate::quarantine::sha256_hex(&b).eq_ignore_ascii_case(sha256))
                } else {
                    None
                };
                matches.push(ShadowCopyMatch {
                    shadow_path: candidate,
                    volume_label: vol.clone(),
                    created_at: created.clone(),
                    file_size: meta.len(),
                    sha256_match: sha_match,
                });
            }
        }
        let count = matches.len();
        (
            matches,
            ForensicSourceStatus {
                source: "Volume Shadow Copies".to_string(),
                status: if count > 0 { "ok" } else { "not_found" }.to_string(),
                count,
                note: if count > 0 {
                    format!("Found {} earlier copy(s) in System Restore shadow copies.", count)
                } else {
                    "File did not exist at this path in available shadow copies.".to_string()
                },
            },
        )
    }

    pub fn collect(
        file_path: &str,
        sha256: &str,
        known_detection_paths: &[(String, String)],
    ) -> DetectionHistory {
        let file_name = file_name_from_path(file_path);
        let elevated = is_admin();
        let mut entries = Vec::new();
        let mut run_times = Vec::new();
        let mut sources = Vec::new();

        let shadow_volumes = if elevated { list_shadow_volumes() } else { Vec::new() };

        sources.push(collect_prefetch(&file_name, &mut entries, &mut run_times));
        sources.push(collect_amcache(file_path, &file_name, &shadow_volumes, &mut entries));
        sources.push(collect_shimcache(file_path, &file_name, &mut entries));
        let (srum_network, srum_status) = collect_srum(&shadow_volumes);
        sources.push(srum_status);
        sources.push(collect_event_logs(file_path, &file_name, sha256, &mut entries, &mut run_times));
        let (lnk_paths, lnk_status) = collect_recent_and_jumplists(&file_name, &mut entries);
        sources.push(lnk_status);
        sources.push(collect_sensitive_correlation(&run_times, &mut entries));

        let (usn_recs, parent_paths, usn_status) = collect_usn_journal(file_path, &mut entries);
        sources.push(usn_status);
        let (origin, zone_status) = collect_zone_identifier(file_path, &mut entries);
        sources.push(zone_status);
        let (shadow_copies, vss_status) = collect_shadow_copies(file_path, sha256, &shadow_volumes);
        sources.push(vss_status);

        let target_id = get_ntfs_file_id(file_path);
        let cur_norm = norm_win_path(file_path);
        let mut same_file = Vec::new();
        for (p, h) in known_detection_paths {
            if norm_win_path(p) == cur_norm {
                continue;
            }
            if !sha256.is_empty() && h.eq_ignore_ascii_case(sha256) {
                same_file.push(SameFileMatch {
                    path: p.clone(),
                    match_kind: "sha256".to_string(),
                    detail: "Identical SHA-256 fingerprint (copy or renamed file)".to_string(),
                });
            } else if let (Some(tid), Some(oid)) = (target_id, get_ntfs_file_id(p)) {
                if tid == oid {
                    same_file.push(SameFileMatch {
                        path: p.clone(),
                        match_kind: "ntfs_file_id".to_string(),
                        detail: format!("Same NTFS file ID (0x{:X}, hard link)", tid),
                    });
                }
            }
        }

        let steps = reconstruct_path_journey(
            &usn_recs,
            &parent_paths,
            file_path,
            origin.as_ref(),
            &shadow_copies,
            &lnk_paths,
            &same_file,
        );

        let admin_required_note = if !elevated {
            Some("Some forensic sources (Prefetch, Amcache, ShimCache, Security 4688, USN Journal, Volume Shadow Copies) require running Vigil as administrator.".to_string())
        } else {
            None
        };

        DetectionHistory {
            file_path: file_path.to_string(),
            file_name,
            sha256: sha256.to_string(),
            collected_at: Utc::now().to_rfc3339(),
            is_elevated: elevated,
            entries: merge_and_sort_timeline(entries),
            sources,
            path_history: PathHistory {
                steps,
                download_origin: origin,
                shadow_copies,
                same_file_matches: same_file,
                journal_window_note: USN_WINDOW_NOTE.to_string(),
            },
            srum_network,
            admin_required_note,
        }
    }
}

// ---------------------------------------------------------------------------
// Non-Windows Preview Implementation (for Linux UI preview & visual checks)
// ---------------------------------------------------------------------------

#[cfg(not(windows))]
mod preview_impl {
    use super::*;
    use chrono::Duration;

    pub fn collect(
        file_path: &str,
        sha256: &str,
        known_detection_paths: &[(String, String)],
    ) -> DetectionHistory {
        let file_name = file_name_from_path(file_path);
        let now = Utc::now();
        let t_dl = now - Duration::hours(6);
        let t_move = now - Duration::hours(6) + Duration::minutes(1);
        let t_run1 = now - Duration::hours(5) - Duration::minutes(40);
        let t_corr = t_run1 + Duration::seconds(42);
        let t_task = t_run1 + Duration::minutes(2);
        let t_run2 = now - Duration::minutes(28);

        let origin = DownloadOrigin {
            zone_id: Some(3),
            zone_label: "Internet".to_string(),
            host_url: Some("https://cdn-mods-example.invalid/releases/setup_v2.exe".to_string()),
            referrer_url: Some("https://mods-forum-example.invalid/thread/4821".to_string()),
        };

        let usn_recs = vec![
            UsnRecordInfo {
                file_ref: 0x10042,
                parent_ref: 1,
                usn: 100,
                timestamp: Some(t_dl),
                reason: USN_REASON_FILE_CREATE,
                file_name: "setup_v2.exe".to_string(),
            },
            UsnRecordInfo {
                file_ref: 0x10042,
                parent_ref: 1,
                usn: 110,
                timestamp: Some(t_move),
                reason: USN_REASON_RENAME_OLD_NAME,
                file_name: "setup_v2.exe".to_string(),
            },
            UsnRecordInfo {
                file_ref: 0x10042,
                parent_ref: 2,
                usn: 120,
                timestamp: Some(t_move),
                reason: USN_REASON_RENAME_NEW_NAME,
                file_name: file_name.clone(),
            },
        ];
        let mut parent_paths = HashMap::new();
        parent_paths.insert(1, "C:\\Users\\April\\Downloads".to_string());
        parent_paths.insert(2, "C:\\Users\\April\\AppData\\Local\\Temp".to_string());

        let shadow_copies = vec![ShadowCopyMatch {
            shadow_path: "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy3\\Users\\April\\Downloads\\setup_v2.exe".to_string(),
            volume_label: "ShadowCopy3".to_string(),
            created_at: Some((now - Duration::hours(4)).to_rfc3339()),
            file_size: 418_304,
            sha256_match: Some(true),
        }];

        let cur_norm = norm_win_path(file_path);
        let mut same_file: Vec<SameFileMatch> = known_detection_paths
            .iter()
            .filter(|(p, h)| norm_win_path(p) != cur_norm && !sha256.is_empty() && h.eq_ignore_ascii_case(sha256))
            .map(|(p, _)| SameFileMatch {
                path: p.clone(),
                match_kind: "sha256".to_string(),
                detail: "Identical SHA-256 fingerprint".to_string(),
            })
            .collect();
        if same_file.is_empty() {
            same_file.push(SameFileMatch {
                path: format!("C:\\Users\\April\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\{}", file_name),
                match_kind: "sha256".to_string(),
                detail: "Copied to Startup (matching SHA-256)".to_string(),
            });
        }

        let steps = reconstruct_path_journey(
            &usn_recs,
            &parent_paths,
            file_path,
            Some(&origin),
            &shadow_copies,
            &[],
            &same_file,
        );

        let mut entries = vec![
            TimelineEntry {
                timestamp: Some(t_dl.to_rfc3339()),
                title: "Download origin (Internet)".to_string(),
                detail: "Downloaded from https://cdn-mods-example.invalid/releases/setup_v2.exe".to_string(),
                source: "Zone.Identifier".to_string(),
                confidence: "high".to_string(),
                category: "origin".to_string(),
                note: None,
            },
            TimelineEntry {
                timestamp: Some(t_move.to_rfc3339()),
                title: "File renamed and moved (USN Journal)".to_string(),
                detail: format!("C:\\Users\\April\\Downloads\\setup_v2.exe → C:\\Users\\April\\AppData\\Local\\Temp\\{}", file_name),
                source: "USN Journal".to_string(),
                confidence: "high".to_string(),
                category: "file_move".to_string(),
                note: None,
            },
            TimelineEntry {
                timestamp: Some(t_run1.to_rfc3339()),
                title: "First recorded in Windows Amcache".to_string(),
                detail: format!("Path: {} · Unsigned · Preview sample", file_path),
                source: "Amcache".to_string(),
                confidence: "high".to_string(),
                category: "execution".to_string(),
                note: None,
            },
            TimelineEntry {
                timestamp: Some(t_run1.to_rfc3339()),
                title: format!("Executed {} (Prefetch)", file_name),
                detail: "Recorded run (4 total runs in Prefetch)".to_string(),
                source: "Prefetch".to_string(),
                confidence: "high".to_string(),
                category: "execution".to_string(),
                note: None,
            },
            TimelineEntry {
                timestamp: Some(t_task.to_rfc3339()),
                title: "Event 106 (TaskScheduler/Operational)".to_string(),
                detail: format!("Scheduled task registered: \\VigilSampleUpdater ({})", file_name),
                source: "Event Log".to_string(),
                confidence: "high".to_string(),
                category: "persistence".to_string(),
                note: None,
            },
            TimelineEntry {
                timestamp: Some(t_run2.to_rfc3339()),
                title: format!("Executed {} (Prefetch)", file_name),
                detail: "Most recent recorded run (4 total runs in Prefetch)".to_string(),
                source: "Prefetch".to_string(),
                confidence: "high".to_string(),
                category: "execution".to_string(),
                note: None,
            },
        ];

        entries.extend(correlate_sensitive_access(
            &[t_run1, t_run2],
            &[(
                "Chrome Login Data".to_string(),
                "C:\\Users\\April\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data".to_string(),
                t_corr,
            )],
            DEFAULT_CORRELATION_WINDOW_MINS,
        ));

        let sources = vec![
            ForensicSourceStatus { source: "Prefetch".into(), status: "ok".into(), count: 2, note: "Preview fixture: 4 total runs.".into() },
            ForensicSourceStatus { source: "Amcache".into(), status: "ok".into(), count: 1, note: "Preview fixture: first-seen inventory entry.".into() },
            ForensicSourceStatus { source: "ShimCache".into(), status: "not_found".into(), count: 0, note: "No AppCompatCache entry in preview.".into() },
            ForensicSourceStatus { source: "SRUM".into(), status: "not_available".into(), count: 0, note: "SRUM (SRUDB.dat) ESE read-only extraction is not enabled in v1.1.".into() },
            ForensicSourceStatus { source: "Event Log".into(), status: "ok".into(), count: 1, note: "Preview fixture: TaskScheduler 106.".into() },
            ForensicSourceStatus { source: "Recent / Jump List".into(), status: "not_found".into(), count: 0, note: "No shortcut references in preview.".into() },
            ForensicSourceStatus { source: "Access Correlation".into(), status: "ok".into(), count: 1, note: "1 sensitive store touched within ±15m (correlation, not proof).".into() },
            ForensicSourceStatus { source: "USN Journal".into(), status: "ok".into(), count: 3, note: "Preview fixture: create + rename/move records.".into() },
            ForensicSourceStatus { source: "Zone.Identifier".into(), status: "ok".into(), count: 1, note: "Preview fixture: Internet download origin.".into() },
            ForensicSourceStatus { source: "Volume Shadow Copies".into(), status: "ok".into(), count: 1, note: "Preview fixture: 1 earlier copy in ShadowCopy3.".into() },
        ];

        DetectionHistory {
            file_path: file_path.to_string(),
            file_name,
            sha256: sha256.to_string(),
            collected_at: now.to_rfc3339(),
            is_elevated: true,
            entries: merge_and_sort_timeline(entries),
            sources,
            path_history: PathHistory {
                steps,
                download_origin: Some(origin),
                shadow_copies,
                same_file_matches: same_file,
                journal_window_note: USN_WINDOW_NOTE.to_string(),
            },
            srum_network: None,
            admin_required_note: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn utc_to_filetime(dt: DateTime<Utc>) -> u64 {
        const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
        let secs = dt.timestamp() as u64;
        let nanos = dt.timestamp_subsec_nanos() as u64;
        EPOCH_DIFF_100NS + secs * 10_000_000 + nanos / 100
    }

    #[test]
    fn test_parse_prefetch_v30_synthetic() {
        let mut buf = vec![0u8; 0x100];
        buf[0..4].copy_from_slice(&30u32.to_le_bytes());
        buf[4..8].copy_from_slice(b"SCCA");
        let name: Vec<u8> = "DROPPER.EXE"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        buf[0x10..0x10 + name.len()].copy_from_slice(&name);
        buf[0x4C..0x50].copy_from_slice(&0xDEADBEEFu32.to_le_bytes());
        let t1 = Utc.with_ymd_and_hms(2026, 12, 20, 14, 30, 0).unwrap();
        let t2 = Utc.with_ymd_and_hms(2026, 12, 21, 9, 15, 0).unwrap();
        buf[0x80..0x88].copy_from_slice(&utc_to_filetime(t2).to_le_bytes());
        buf[0x88..0x90].copy_from_slice(&utc_to_filetime(t1).to_le_bytes());
        buf[0xC8..0xCC].copy_from_slice(&7u32.to_le_bytes());

        let pf = parse_prefetch_decompressed(&buf).expect("should parse v30 prefetch");
        assert_eq!(pf.version, 30);
        assert_eq!(pf.exe_name, "DROPPER.EXE");
        assert_eq!(pf.prefetch_hash, 0xDEADBEEF);
        assert_eq!(pf.run_count, 7);
        assert_eq!(pf.last_run_times, vec![t1, t2]);
    }

    #[test]
    fn test_parse_zone_identifier() {
        let ads = "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.com/dl\r\nHostUrl=https://cdn.example.com/app.exe\r\n";
        let orig = parse_zone_identifier(ads).expect("should parse Zone.Identifier");
        assert_eq!(orig.zone_id, Some(3));
        assert_eq!(orig.zone_label, "Internet");
        assert_eq!(orig.host_url.as_deref(), Some("https://cdn.example.com/app.exe"));
        assert_eq!(orig.referrer_url.as_deref(), Some("https://example.com/dl"));
    }

    fn make_usn_v2(file_ref: u64, parent_ref: u64, usn: i64, dt: DateTime<Utc>, reason: u32, name: &str) -> Vec<u8> {
        let name_bytes: Vec<u8> = name.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let rec_len = (60 + name_bytes.len() + 7) & !7;
        let mut buf = vec![0u8; rec_len];
        buf[0..4].copy_from_slice(&(rec_len as u32).to_le_bytes());
        buf[4..6].copy_from_slice(&2u16.to_le_bytes());
        buf[8..16].copy_from_slice(&file_ref.to_le_bytes());
        buf[16..24].copy_from_slice(&parent_ref.to_le_bytes());
        buf[24..32].copy_from_slice(&(usn as u64).to_le_bytes());
        buf[32..40].copy_from_slice(&utc_to_filetime(dt).to_le_bytes());
        buf[40..44].copy_from_slice(&reason.to_le_bytes());
        buf[56..58].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        buf[58..60].copy_from_slice(&60u16.to_le_bytes());
        buf[60..60 + name_bytes.len()].copy_from_slice(&name_bytes);
        buf
    }

    #[test]
    fn test_usn_parse_and_path_reconstruction() {
        let t1 = Utc.with_ymd_and_hms(2026, 12, 27, 14, 14, 0).unwrap();
        let t2 = Utc.with_ymd_and_hms(2026, 12, 27, 14, 15, 0).unwrap();
        let mut raw = Vec::new();
        raw.extend(make_usn_v2(42, 10, 1000, t1, USN_REASON_FILE_CREATE, "setup.exe"));
        raw.extend(make_usn_v2(42, 10, 1080, t2, USN_REASON_RENAME_OLD_NAME, "setup.exe"));
        raw.extend(make_usn_v2(42, 20, 1160, t2, USN_REASON_RENAME_NEW_NAME, "svchost_update.exe"));

        let parsed = parse_usn_buffer(&raw);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].file_name, "setup.exe");
        assert_eq!(parsed[2].file_name, "svchost_update.exe");

        let mut parents = HashMap::new();
        parents.insert(10, "C:\\Users\\April\\Downloads".to_string());
        parents.insert(20, "C:\\Users\\April\\AppData\\Local\\Temp".to_string());

        let origin = DownloadOrigin {
            zone_id: Some(3),
            zone_label: "Internet".to_string(),
            host_url: Some("https://bad.example/setup.exe".to_string()),
            referrer_url: None,
        };
        let steps = reconstruct_path_journey(
            &parsed,
            &parents,
            "C:\\Users\\April\\AppData\\Local\\Temp\\svchost_update.exe",
            Some(&origin),
            &[],
            &[],
            &[],
        );
        assert_eq!(steps.len(), 3);
        assert_eq!(steps[0].kind, "downloaded");
        assert_eq!(steps[1].kind, "created");
        assert_eq!(steps[1].path, "C:\\Users\\April\\Downloads\\setup.exe");
        assert_eq!(steps[2].kind, "moved");
        assert_eq!(steps[2].path, "C:\\Users\\April\\AppData\\Local\\Temp\\svchost_update.exe");
    }

    #[test]
    fn test_event_xml_parse_and_filter() {
        let xml = r#"<Event><System><EventID>4688</EventID><TimeCreated SystemTime="2026-12-27T18:00:00Z"/></System><EventData><Data Name="NewProcessName">C:\Users\April\Temp\dropper.exe</Data><Data Name="ParentProcessName">C:\Windows\explorer.exe</Data><Data Name="CommandLine">"C:\Users\April\Temp\dropper.exe" --silent</Data></EventData></Event>"#;
        let ev = parse_event_xml(xml, "Security").expect("should parse 4688 xml");
        assert_eq!(ev.event_id, 4688);
        assert_eq!(ev.timestamp.as_deref(), Some("2026-12-27T18:00:00Z"));
        assert!(event_matches_detection(&ev, "C:\\Users\\April\\Temp\\dropper.exe", "dropper.exe", "abcd"));
        assert!(!event_matches_detection(&ev, "C:\\Windows\\notepad.exe", "notepad.exe", "9999999999999999"));
    }

    #[test]
    fn test_timeline_merge_and_sort() {
        let e1 = TimelineEntry {
            timestamp: Some("2026-12-27T15:00:00Z".into()),
            title: "Later".into(),
            detail: "d".into(),
            source: "Prefetch".into(),
            confidence: "high".into(),
            category: "execution".into(),
            note: None,
        };
        let e2 = TimelineEntry {
            timestamp: Some("2026-12-27T14:00:00Z".into()),
            title: "Earlier".into(),
            detail: "d".into(),
            source: "USN Journal".into(),
            confidence: "high".into(),
            category: "file_move".into(),
            note: None,
        };
        let e3 = TimelineEntry {
            timestamp: None,
            title: "Undated".into(),
            detail: "d".into(),
            source: "Zone.Identifier".into(),
            confidence: "high".into(),
            category: "origin".into(),
            note: None,
        };
        let merged = merge_and_sort_timeline(vec![e1.clone(), e2.clone(), e3.clone(), e1]);
        assert_eq!(merged.len(), 3);
        assert_eq!(merged[0].title, "Earlier");
        assert_eq!(merged[1].title, "Later");
        assert_eq!(merged[2].title, "Undated");
    }

    #[test]
    fn test_access_correlation_window() {
        let run = Utc.with_ymd_and_hms(2026, 12, 27, 16, 0, 0).unwrap();
        let near = Utc.with_ymd_and_hms(2026, 12, 27, 16, 4, 30).unwrap();
        let far = Utc.with_ymd_and_hms(2026, 12, 27, 17, 30, 0).unwrap();
        let res = correlate_sensitive_access(
            &[run],
            &[
                ("Chrome Login Data".into(), "C:\\Chrome\\Login Data".into(), near),
                ("Discord".into(), "C:\\Discord\\leveldb".into(), far),
            ],
            15,
        );
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].confidence, "correlation");
        assert!(res[0].note.as_deref().unwrap_or("").contains("Correlation, not proof"));
    }
}
