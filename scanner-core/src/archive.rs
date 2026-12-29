//! Safe archive inspection (ZIP full recursive extraction + 7z/RAR header listing).
//! Enforces strict safety limits:
//! - Max nesting depth: 3
//! - Max entries per archive: 500
//! - Max uncompressed bytes per entry: 50 MB (and 100 MB total per archive)
//! - Zip-bomb ratio guard: rejects entries with compression ratio > 100:1 when uncompressed > 1 MB

use crate::models::ArchiveNotice;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use std::io::{Read, Write};
use std::path::Path;

pub const MAX_ARCHIVE_DEPTH: usize = 3;
pub const MAX_ARCHIVE_ENTRIES: usize = 500;
pub const MAX_ENTRY_UNCOMPRESSED: u64 = 50 * 1024 * 1024;
pub const MAX_TOTAL_UNCOMPRESSED: u64 = 100 * 1024 * 1024;
pub const MAX_BOMB_RATIO: u64 = 100;
pub const BOMB_SIZE_THRESHOLD: u64 = 1024 * 1024; // 1 MB

#[derive(Debug, Clone)]
pub struct ExtractedMember {
    pub display_path: String,
    pub inner_name: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ArchiveScanOutput {
    pub members: Vec<ExtractedMember>,
    pub notices: Vec<ArchiveNotice>,
}

pub fn is_supported_archive(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref(),
        Some("zip" | "7z" | "rar")
    )
}

pub fn inspect_archive(archive_path: &Path, data: &[u8]) -> ArchiveScanOutput {
    let ext = archive_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let display_root = archive_path.to_string_lossy().to_string();
    let mut output = ArchiveScanOutput {
        members: Vec::new(),
        notices: Vec::new(),
    };

    match ext.as_str() {
        "zip" => {
            let mut total_uncompressed = 0u64;
            extract_zip_recursive(
                &display_root,
                data,
                1,
                &mut total_uncompressed,
                &mut output,
            );
        }
        "rar" => {
            let entries = list_rar_entries(data);
            output.notices.push(ArchiveNotice {
                archive_path: display_root,
                format: "RAR".to_string(),
                status: "listed_not_extracted".to_string(),
                note: "RAR archive entries were listed from headers but not extracted (no native libunrar dependency in scan-only mode). Extract manually to scan contents.".to_string(),
                entries,
            });
        }
        "7z" => {
            let valid_magic = data.len() >= 6 && &data[0..6] == b"7z\xBC\xAF\x27\x1C";
            output.notices.push(ArchiveNotice {
                archive_path: display_root,
                format: "7Z".to_string(),
                status: "listed_not_extracted".to_string(),
                note: if valid_magic {
                    "7-Zip archive detected (listed but not extracted on this toolchain; extract manually to scan contents).".to_string()
                } else {
                    "File has .7z extension without a valid 7z header.".to_string()
                },
                entries: vec![],
            });
        }
        _ => {}
    }

    output
}

fn read_u16(data: &[u8], off: usize) -> Option<u16> {
    let s = data.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    let s = data.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn find_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let min_pos = data.len().saturating_sub(22 + 65535);
    let mut pos = data.len() - 22;
    loop {
        if &data[pos..pos + 4] == b"PK\x05\x06" {
            return Some(pos);
        }
        if pos == min_pos {
            break;
        }
        pos -= 1;
    }
    None
}

fn extract_zip_recursive(
    prefix: &str,
    data: &[u8],
    depth: usize,
    total_uncompressed: &mut u64,
    out: &mut ArchiveScanOutput,
) {
    if depth > MAX_ARCHIVE_DEPTH {
        out.notices.push(ArchiveNotice {
            archive_path: prefix.to_string(),
            format: "ZIP".to_string(),
            status: "depth_limit_reached".to_string(),
            note: format!(
                "Stopped extracting nested archive at depth {} (safety limit: {}).",
                depth, MAX_ARCHIVE_DEPTH
            ),
            entries: vec![],
        });
        return;
    }

    let Some(eocd) = find_eocd(data) else {
        out.notices.push(ArchiveNotice {
            archive_path: prefix.to_string(),
            format: "ZIP".to_string(),
            status: "invalid_archive".to_string(),
            note: "Not a valid ZIP archive (End of Central Directory missing).".to_string(),
            entries: vec![],
        });
        return;
    };

    let cd_count = read_u16(data, eocd + 10).unwrap_or(0) as usize;
    let cd_offset = read_u32(data, eocd + 16).unwrap_or(0) as usize;

    if cd_count > MAX_ARCHIVE_ENTRIES {
        out.notices.push(ArchiveNotice {
            archive_path: prefix.to_string(),
            format: "ZIP".to_string(),
            status: "entry_limit_exceeded".to_string(),
            note: format!(
                "Archive contains {} entries, exceeding safety limit of {}. Scanning first {} entries.",
                cd_count, MAX_ARCHIVE_ENTRIES, MAX_ARCHIVE_ENTRIES
            ),
            entries: vec![],
        });
    }

    let mut pos = cd_offset;
    for _ in 0..cd_count.min(MAX_ARCHIVE_ENTRIES) {
        if pos + 46 > data.len() || &data[pos..pos + 4] != b"PK\x01\x02" {
            break;
        }
        let method = read_u16(data, pos + 10).unwrap_or(0);
        let comp_size = read_u32(data, pos + 20).unwrap_or(0) as u64;
        let uncomp_size = read_u32(data, pos + 24).unwrap_or(0) as u64;
        let name_len = read_u16(data, pos + 28).unwrap_or(0) as usize;
        let extra_len = read_u16(data, pos + 30).unwrap_or(0) as usize;
        let comment_len = read_u16(data, pos + 32).unwrap_or(0) as usize;
        let local_off = read_u32(data, pos + 42).unwrap_or(0) as usize;

        if pos + 46 + name_len > data.len() {
            break;
        }
        let raw_name = String::from_utf8_lossy(&data[pos + 46..pos + 46 + name_len]).to_string();
        pos += 46 + name_len + extra_len + comment_len;

        if raw_name.ends_with('/') || raw_name.ends_with('\\') {
            continue;
        }

        let display_path = format!("{} > {}", prefix, raw_name);

        if uncomp_size > MAX_ENTRY_UNCOMPRESSED {
            out.notices.push(ArchiveNotice {
                archive_path: display_path,
                format: "ZIP".to_string(),
                status: "size_limit_exceeded".to_string(),
                note: format!(
                    "Skipped entry ({} bytes uncompressed exceeds {} MB limit).",
                    uncomp_size,
                    MAX_ENTRY_UNCOMPRESSED / (1024 * 1024)
                ),
                entries: vec![raw_name],
            });
            continue;
        }

        if uncomp_size > BOMB_SIZE_THRESHOLD
            && (comp_size == 0 || uncomp_size / comp_size.max(1) > MAX_BOMB_RATIO)
        {
            out.notices.push(ArchiveNotice {
                archive_path: display_path,
                format: "ZIP".to_string(),
                status: "zip_bomb_blocked".to_string(),
                note: format!(
                    "Blocked potential zip bomb: declared ratio {}:1 ({} -> {} bytes exceeds {}:1 safety cap).",
                    uncomp_size / comp_size.max(1),
                    comp_size,
                    uncomp_size,
                    MAX_BOMB_RATIO
                ),
                entries: vec![raw_name],
            });
            continue;
        }

        if total_uncompressed.saturating_add(uncomp_size) > MAX_TOTAL_UNCOMPRESSED {
            out.notices.push(ArchiveNotice {
                archive_path: display_path,
                format: "ZIP".to_string(),
                status: "total_size_limit_exceeded".to_string(),
                note: "Stopped archive extraction: cumulative uncompressed bytes exceeded 100 MB safety limit."
                    .to_string(),
                entries: vec![raw_name],
            });
            break;
        }

        if local_off + 30 > data.len() || &data[local_off..local_off + 4] != b"PK\x03\x04" {
            continue;
        }
        let l_name_len = read_u16(data, local_off + 26).unwrap_or(0) as usize;
        let l_extra_len = read_u16(data, local_off + 28).unwrap_or(0) as usize;
        let data_start = local_off + 30 + l_name_len + l_extra_len;
        let data_end = data_start.saturating_add(comp_size as usize);
        if data_end > data.len() {
            continue;
        }
        let comp_slice = &data[data_start..data_end];

        let extracted = match method {
            0 => comp_slice.to_vec(),
            8 => {
                let cap = MAX_ENTRY_UNCOMPRESSED.min(MAX_TOTAL_UNCOMPRESSED - *total_uncompressed);
                let mut decoder = DeflateDecoder::new(comp_slice).take(cap + 1);
                let mut buf = Vec::new();
                if decoder.read_to_end(&mut buf).is_err() {
                    continue;
                }
                if (buf.len() as u64) > cap
                    || ((buf.len() as u64) > BOMB_SIZE_THRESHOLD
                        && (buf.len() as u64) / comp_size.max(1) > MAX_BOMB_RATIO)
                {
                    out.notices.push(ArchiveNotice {
                        archive_path: display_path,
                        format: "ZIP".to_string(),
                        status: "zip_bomb_blocked".to_string(),
                        note: "Blocked potential zip bomb during decompression stream.".to_string(),
                        entries: vec![raw_name],
                    });
                    continue;
                }
                buf
            }
            _ => continue,
        };

        *total_uncompressed = total_uncompressed.saturating_add(extracted.len() as u64);

        if raw_name.to_ascii_lowercase().ends_with(".zip") {
            extract_zip_recursive(&display_path, &extracted, depth + 1, total_uncompressed, out);
        } else {
            out.members.push(ExtractedMember {
                display_path,
                inner_name: raw_name,
                bytes: extracted,
            });
        }
    }
}

fn list_rar_entries(data: &[u8]) -> Vec<String> {
    let mut entries = Vec::new();
    if data.len() > 20 && &data[0..7] == b"Rar!\x1A\x07\x00" {
        let mut pos = 7;
        while pos + 7 <= data.len() && entries.len() < 100 {
            let head_type = data[pos + 2];
            let head_size = read_u16(data, pos + 5).unwrap_or(0) as usize;
            if head_size < 7 || pos + head_size > data.len() {
                break;
            }
            if head_type == 0x74 && pos + 32 <= data.len() {
                let pack_size = read_u32(data, pos + 7).unwrap_or(0) as usize;
                let name_len = read_u16(data, pos + 26).unwrap_or(0) as usize;
                if pos + 32 + name_len <= data.len() {
                    let name = String::from_utf8_lossy(&data[pos + 32..pos + 32 + name_len]).to_string();
                    entries.push(name);
                }
                pos = pos.saturating_add(head_size).saturating_add(pack_size);
                continue;
            }
            pos = pos.saturating_add(head_size);
        }
    }
    entries
}

pub fn build_zip_archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central_dir = Vec::new();

    for &(name, raw) in entries {
        let local_offset = out.len() as u32;
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(raw).unwrap();
        let comp = encoder.finish().unwrap();
        let crc = crc32_simple(raw);

        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&comp);

        central_dir.extend_from_slice(b"PK\x01\x02");
        central_dir.extend_from_slice(&20u16.to_le_bytes());
        central_dir.extend_from_slice(&20u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&8u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&crc.to_le_bytes());
        central_dir.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        central_dir.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        central_dir.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u32.to_le_bytes());
        central_dir.extend_from_slice(&local_offset.to_le_bytes());
        central_dir.extend_from_slice(name.as_bytes());
    }

    let cd_offset = out.len() as u32;
    let cd_size = central_dir.len() as u32;
    out.extend_from_slice(&central_dir);

    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());

    out
}

fn crc32_simple(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}
