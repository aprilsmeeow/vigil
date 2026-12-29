//! Pure-Rust PE / PE32+ static binary inspector.
//! Parses DOS/COFF/Optional headers, sections, Shannon entropy, Import Directory Table,
//! overlay detection, and printable ASCII/UTF-16LE strings without executing the binary.

#[derive(Debug, Clone)]
pub struct PeSection {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_offset: u32,
    pub characteristics: u32,
    pub entropy: f64,
}

impl PeSection {
    pub fn is_executable(&self) -> bool {
        (self.characteristics & 0x2000_0000) != 0 || (self.characteristics & 0x0000_0020) != 0
    }

    pub fn is_writable(&self) -> bool {
        (self.characteristics & 0x8000_0000) != 0
    }
}

#[derive(Debug, Clone)]
pub struct PeImport {
    pub dll: String,
    pub functions: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct PeInfo {
    pub is_64bit: bool,
    pub is_dll: bool,
    pub entry_point_rva: u32,
    pub sections: Vec<PeSection>,
    pub imports: Vec<PeImport>,
    pub total_imported_functions: usize,
    pub max_section_entropy: f64,
    pub has_overlay: bool,
    pub overlay_size: usize,
}

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn read_u16(data: &[u8], off: usize) -> Option<u16> {
    let slice = data.get(off..off + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    let slice = data.get(off..off + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64(data: &[u8], off: usize) -> Option<u64> {
    let slice = data.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_cstring(data: &[u8], off: usize, max_len: usize) -> Option<String> {
    if off >= data.len() {
        return None;
    }
    let end = (off + max_len).min(data.len());
    let slice = &data[off..end];
    let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    if nul == 0 {
        return None;
    }
    let s = String::from_utf8_lossy(&slice[..nul]).to_string();
    Some(s)
}

fn rva_to_offset(sections: &[PeSection], rva: u32) -> Option<usize> {
    for sec in sections {
        let span = sec.virtual_size.max(sec.raw_size);
        if rva >= sec.virtual_address && rva < sec.virtual_address.saturating_add(span) {
            let delta = rva - sec.virtual_address;
            if delta < sec.raw_size {
                return Some((sec.raw_offset + delta) as usize);
            }
        }
    }
    None
}

pub fn parse_pe(data: &[u8]) -> Option<PeInfo> {
    if data.len() < 64 || &data[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = read_u32(data, 0x3C)? as usize;
    if e_lfanew + 24 > data.len() || &data[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return None;
    }

    let coff_off = e_lfanew + 4;
    let num_sections = read_u16(data, coff_off + 2)? as usize;
    let opt_header_size = read_u16(data, coff_off + 16)? as usize;
    let characteristics = read_u16(data, coff_off + 18)?;
    let is_dll = (characteristics & 0x2000) != 0;

    let opt_off = coff_off + 20;
    if opt_off + opt_header_size > data.len() || opt_header_size < 24 {
        return None;
    }

    let magic = read_u16(data, opt_off)?;
    let is_64bit = match magic {
        0x10B => false,
        0x20B => true,
        _ => return None,
    };

    let entry_point_rva = read_u32(data, opt_off + 16).unwrap_or(0);

    // Data directory 1 = Import Table
    let data_dir_off = if is_64bit { opt_off + 112 } else { opt_off + 96 };
    let import_dir_rva = if data_dir_off + 16 <= opt_off + opt_header_size {
        read_u32(data, data_dir_off + 8).unwrap_or(0)
    } else {
        0
    };

    let sec_table_off = opt_off + opt_header_size;
    let mut sections = Vec::with_capacity(num_sections.min(96));
    let mut max_end: usize = sec_table_off;
    let mut max_section_entropy: f64 = 0.0;

    for i in 0..num_sections.min(96) {
        let off = sec_table_off + i * 40;
        if off + 40 > data.len() {
            break;
        }
        let raw_name = &data[off..off + 8];
        let nul = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&raw_name[..nul]).to_string();
        let virtual_size = read_u32(data, off + 8).unwrap_or(0);
        let virtual_address = read_u32(data, off + 12).unwrap_or(0);
        let raw_size = read_u32(data, off + 16).unwrap_or(0);
        let raw_offset = read_u32(data, off + 20).unwrap_or(0);
        let sec_chars = read_u32(data, off + 36).unwrap_or(0);

        let sec_end = (raw_offset as usize).saturating_add(raw_size as usize);
        if sec_end > max_end {
            max_end = sec_end;
        }

        let entropy = if (raw_offset as usize) < data.len() && raw_size > 0 {
            let slice_end = sec_end.min(data.len()).min(raw_offset as usize + 4 * 1024 * 1024);
            shannon_entropy(&data[raw_offset as usize..slice_end])
        } else {
            0.0
        };
        if entropy > max_section_entropy {
            max_section_entropy = entropy;
        }

        sections.push(PeSection {
            name,
            virtual_size,
            virtual_address,
            raw_size,
            raw_offset,
            characteristics: sec_chars,
            entropy,
        });
    }

    let mut imports = Vec::new();
    let mut total_imported_functions = 0usize;

    if import_dir_rva != 0 {
        if let Some(mut desc_off) = rva_to_offset(&sections, import_dir_rva) {
            for _ in 0..256 {
                if desc_off + 20 > data.len() {
                    break;
                }
                let orig_first_thunk = read_u32(data, desc_off).unwrap_or(0);
                let name_rva = read_u32(data, desc_off + 12).unwrap_or(0);
                let first_thunk = read_u32(data, desc_off + 16).unwrap_or(0);
                if orig_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
                    break;
                }
                let dll_name = rva_to_offset(&sections, name_rva)
                    .and_then(|o| read_cstring(data, o, 256))
                    .unwrap_or_default();

                let thunk_rva = if orig_first_thunk != 0 {
                    orig_first_thunk
                } else {
                    first_thunk
                };

                let mut functions = Vec::new();
                if let Some(mut thunk_off) = rva_to_offset(&sections, thunk_rva) {
                    let step = if is_64bit { 8 } else { 4 };
                    for _ in 0..2048 {
                        if thunk_off + step > data.len() {
                            break;
                        }
                        let val = if is_64bit {
                            read_u64(data, thunk_off).unwrap_or(0)
                        } else {
                            read_u32(data, thunk_off).unwrap_or(0) as u64
                        };
                        if val == 0 {
                            break;
                        }
                        let is_ordinal = if is_64bit {
                            (val & (1u64 << 63)) != 0
                        } else {
                            (val & (1u64 << 31)) != 0
                        };
                        if is_ordinal {
                            functions.push(format!("Ordinal#{}", val & 0xFFFF));
                        } else {
                            let hint_rva = (val & 0x7FFF_FFFF) as u32;
                            if let Some(hint_off) = rva_to_offset(&sections, hint_rva) {
                                if let Some(fn_name) = read_cstring(data, hint_off + 2, 256) {
                                    functions.push(fn_name);
                                }
                            }
                        }
                        thunk_off += step;
                    }
                }

                total_imported_functions += functions.len();
                if !dll_name.is_empty() {
                    imports.push(PeImport {
                        dll: dll_name,
                        functions,
                    });
                }
                desc_off += 20;
            }
        }
    }

    let overlay_size = data.len().saturating_sub(max_end);
    let has_overlay = overlay_size > 1024;

    Some(PeInfo {
        is_64bit,
        is_dll,
        entry_point_rva,
        sections,
        imports,
        total_imported_functions,
        max_section_entropy,
        has_overlay,
        overlay_size,
    })
}

/// Extract printable ASCII strings (minimum length min_len) capped to keep memory bounded.
pub fn extract_ascii_strings(data: &[u8], min_len: usize, max_strings: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    for &b in data {
        if (0x20..=0x7E).contains(&b) {
            cur.push(b);
        } else {
            if cur.len() >= min_len {
                if let Ok(s) = String::from_utf8(cur.clone()) {
                    out.push(s);
                    if out.len() >= max_strings {
                        return out;
                    }
                }
            }
            cur.clear();
        }
    }
    if cur.len() >= min_len && out.len() < max_strings {
        if let Ok(s) = String::from_utf8(cur) {
            out.push(s);
        }
    }
    out
}

/// Extract printable UTF-16LE strings commonly embedded in Windows binaries.
pub fn extract_utf16le_strings(data: &[u8], min_len: usize, max_strings: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    let mut i = 0usize;
    while i + 1 < data.len() {
        let lo = data[i];
        let hi = data[i + 1];
        if hi == 0 && (0x20..=0x7E).contains(&lo) {
            cur.push(lo);
            i += 2;
        } else {
            if cur.len() >= min_len {
                if let Ok(s) = String::from_utf8(cur.clone()) {
                    out.push(s);
                    if out.len() >= max_strings {
                        return out;
                    }
                }
            }
            cur.clear();
            i += 2;
        }
    }
    if cur.len() >= min_len && out.len() < max_strings {
        if let Ok(s) = String::from_utf8(cur) {
            out.push(s);
        }
    }
    out
}
