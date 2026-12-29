//! User-mode Process Memory Scanner (Full & Custom scans only; never kills processes).
//! - Windows: enumerates processes via Toolhelp32, opens with PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
//!   walks regions with VirtualQueryEx, reads committed private/executable regions via ReadProcessMemory
//!   (with strict size caps), checks elevation without requesting UAC automatically.
//! - Non-Windows: provides realistic preview fixture processes (1 unbacked RWX shellcode/PE region,
//!   1 hollowed module, 1 anti-cheat process shown as skipped).

use crate::models::{
    ThreatVerdict,
    AuthenticodeInfo, ClassificationDetail, ClassificationKind, Detection, MemoryDetectionInfo,
    MemoryScanSummary, ResourceAccessReport, ResourceCapability, SkippedProcess,
};
use crate::pe::parse_pe;
use crate::quarantine::sha256_hex;
use crate::rules::{analyze_bytes_with_yara, BehaviorTag};
use crate::severity::compute_severity_with_signature;
use crate::yara::YaraEngine;
use std::path::Path;
use uuid::Uuid;

pub const MAX_REGION_READ_BYTES: usize = 4 * 1024 * 1024; // 4 MB cap per region
pub const MAX_PROCESS_READ_BYTES: usize = 32 * 1024 * 1024; // 32 MB cap per process

pub(crate) const ANTICHEAT_MARKERS: &[&str] = &[
    "easyanticheat",
    "eac_launcher",
    "battleye",
    "bedaisy",
    "beclient",
    "vanguard",
    "vgk",
    "vgc",
    "faceit",
    "xigncode",
    "x3.xem",
    "anticheat",
    "anti-cheat",
    "gameguard",
    "mhyprot",
    "robloxplayerbeta",
];

pub(crate) const PROTECTED_GAMES: &[&str] = &[
    "aces.exe", // War Thunder
    "valorant-win64-shipping.exe",
    "fortniteclient-win64-shipping.exe",
    "escapefromtarkov.exe",
    "r5apex.exe",
    "cs2.exe",
    "rainbowsix.exe",
    "robloxplayerbeta.exe",
    "league of legends.exe",
    "gta5.exe",
    "gta5_enhanced.exe",
    "cod.exe",
    "tslgame.exe",
    "rustclient.exe",
    "dayz_x64.exe",
    "destiny2.exe",
    "overwatch.exe",
    "deadbydaylight-win64-shipping.exe",
];

const PROTECTED_SYSTEM_PROCS: &[&str] = &[
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "lsaiso.exe",
    "secure system",
    "memcompression",
];

/// Decide whether a process must be skipped during user-mode memory scanning.
/// Always skips Vigil itself and protected/PPL system processes; skips anti-cheat and
/// protected games (including War Thunder aces.exe) when skip_anticheat is true.
pub fn should_skip_process(
    process_name: &str,
    pid: u32,
    self_pid: u32,
    loaded_modules: &[String],
    skip_anticheat: bool,
    is_protected_ppl: bool,
) -> Option<String> {
    if pid == self_pid || pid == 0 || pid == 4 {
        return Some("Vigil self-process or OS kernel pseudo-process".to_string());
    }
    let name_low = process_name.to_ascii_lowercase();
    if name_low.contains("vigil") {
        return Some("Vigil scanner process (self-excluded)".to_string());
    }
    if is_protected_ppl || PROTECTED_SYSTEM_PROCS.iter().any(|p| name_low == *p) {
        return Some("Protected / PPL Windows system process".to_string());
    }

    if skip_anticheat {
        for g in PROTECTED_GAMES {
            if name_low == *g {
                return Some(format!(
                    "Anti-cheat protected game ({}) — skipped by default (override in Settings)",
                    process_name
                ));
            }
        }
        for ac in ANTICHEAT_MARKERS {
            if name_low.contains(ac) {
                return Some(format!(
                    "Anti-cheat service/module ({}) — skipped by default",
                    process_name
                ));
            }
            if let Some(m) = loaded_modules
                .iter()
                .find(|m| m.to_ascii_lowercase().contains(ac))
            {
                return Some(format!(
                    "Process loads anti-cheat module '{}' — skipped by default",
                    m
                ));
            }
        }
    }

    None
}

#[derive(Debug, Clone)]
pub struct MemoryRegionInput {
    pub pid: u32,
    pub process_name: String,
    pub base_address: u64,
    pub region_size: u64,
    pub protection: String,
    pub is_executable: bool,
    pub is_rwx: bool,
    pub is_private: bool,
    pub backing_path: Option<String>,
    pub bytes: Vec<u8>,
    /// Optional on-disk PE bytes for the backing module so we can detect .text hollowing
    pub disk_image_bytes: Option<Vec<u8>>,
}

/// Extract the raw .text section slice of a PE image if present.
fn extract_pe_text_section(data: &[u8]) -> Option<&[u8]> {
    let pe = parse_pe(data)?;
    let sec = pe
        .sections
        .iter()
        .find(|s| s.name.eq_ignore_ascii_case(".text") || s.is_executable())?;
    let start = sec.raw_offset as usize;
    let end = start.saturating_add(sec.raw_size as usize).min(data.len());
    if start < end {
        Some(&data[start..end])
    } else {
        None
    }
}

/// Analyze a single captured memory region and emit a Detection if suspicious.
pub fn analyze_memory_region(
    region: &MemoryRegionInput,
    yara: Option<&YaraEngine>,
) -> Option<Detection> {
    let mut indicators: Vec<String> = Vec::new();
    let mut behavior_tags: Vec<BehaviorTag> = Vec::new();
    let mut yara_rules: Vec<String> = Vec::new();
    let mut score: u16 = 0;
    let mut kind = ClassificationKind::Malicious;
    let mut family: Option<String> = None;
    let mut is_hollowed = false;

    let is_unbacked = region.is_private && region.backing_path.is_none();

    // 1. Unbacked executable private memory (shellcode / reflective DLL)
    if is_unbacked && region.is_executable {
        // JIT compilers (browsers, Electron, .NET, Java) create this routinely, so it is
        // context only and never a finding by itself.
        score += 20;
        indicators.push(format!(
            "Unbacked executable private memory at 0x{:016X} ({}, {} bytes)",
            region.base_address, region.protection, region.region_size
        ));
        behavior_tags.push(BehaviorTag {
            tag: "unbacked_exec_memory",
            risk_points: 80,
            detail: "Executable private memory with no backing image on disk (shellcode or reflective DLL)"
                .to_string(),
        });
        family = Some("In-Memory Shellcode / Reflective Payload".to_string());
    }

    // 2. RWX region
    if region.is_rwx {
        score += 10;
        indicators.push(format!(
            "PAGE_EXECUTE_READWRITE (RWX) memory region at 0x{:016X}",
            region.base_address
        ));
        behavior_tags.push(BehaviorTag {
            tag: "rwx_memory",
            risk_points: 70,
            detail: "Simultaneously writable and executable memory page (RWX)".to_string(),
        });
    }

    // 3. In-memory MZ/PE header inside an unbacked region
    let has_mz_pe = region.bytes.len() >= 64
        && &region.bytes[0..2] == b"MZ"
        && parse_pe(&region.bytes).is_some();
    if is_unbacked && has_mz_pe {
        score += 50;
        indicators.push(
            "Valid MZ/PE image header discovered in unbacked private memory (reflective DLL / manual-mapped PE)"
                .to_string(),
        );
        family = Some("Reflective DLL / Manual-Mapped PE".to_string());
    }

    // 4. Module hollowing: backed module whose in-memory .text differs from disk image
    if let (Some(ref disk_bytes), Some(ref backing)) = (&region.disk_image_bytes, &region.backing_path) {
        if let (Some(mem_text), Some(disk_text)) = (
            extract_pe_text_section(&region.bytes),
            extract_pe_text_section(disk_bytes),
        ) {
            let cmp_len = mem_text.len().min(disk_text.len()).min(4096);
            if cmp_len >= 16 {
                let diff_bytes = mem_text[..cmp_len]
                    .iter()
                    .zip(disk_text[..cmp_len].iter())
                    .filter(|(a, b)| a != b)
                    .count();
                if diff_bytes >= cmp_len / 5 {
                    is_hollowed = true;
                    score += 78;
                    indicators.push(format!(
                        "Process hollowing / inline tampering: in-memory .text differs from '{}' ({}/{} bytes modified)",
                        backing, diff_bytes, cmp_len
                    ));
                    behavior_tags.push(BehaviorTag {
                        tag: "process_hollowing",
                        risk_points: 90,
                        detail: "Backed module .text section in memory diverges significantly from disk image"
                            .to_string(),
                    });
                    family = Some("Process Hollowing / Module Tampering".to_string());
                }
            }
        }
    }

    // 5. Static signature + YARA scan over memory bytes
    let synthetic_path = Path::new("memory_region.bin");
    let hit = analyze_bytes_with_yara(synthetic_path, &region.bytes, yara)
        .filter(|h| h.verdict == ThreatVerdict::Harmful);
    if let Some(hit) = hit {
        score = score.saturating_add(60);
        kind = hit.classification.kind;
        if family.is_none() {
            family = hit.classification.family;
        }
        indicators.extend(hit.classification.matched_indicators);
        yara_rules.extend(hit.classification.yara_rules);
        behavior_tags.extend(hit.behavior_tags);
    }

    if score < 50 {
        return None;
    }

    let confidence = score.min(99) as u8;
    let confidence_band = match confidence {
        90..=100 => "Very High",
        75..=89 => "High",
        55..=74 => "Moderate",
        _ => "Low",
    }
    .to_string();

    let base_hex = format!("0x{:016X}", region.base_address);
    let display_path = format!(
        "memory://{} (PID {}) @ {}",
        region.process_name, region.pid, base_hex
    );

    let (severity, severity_reasoning) = compute_severity_with_signature(
        kind,
        confidence,
        &behavior_tags,
        Path::new(&display_path),
        &AuthenticodeInfo::default(),
    );

    let lead = indicators
        .iter()
        .find(|i| !i.starts_with("Unbacked") && !i.starts_with("PAGE_EXECUTE"))
        .or(indicators.first())
        .cloned()
        .unwrap_or_default();
    let description = format!(
        "In-memory anomaly in {} (PID {}) at {} ({}): {}.",
        region.process_name,
        region.pid,
        base_hex,
        region.protection,
        lead
    );

    let sha256 = sha256_hex(&region.bytes);

    Some(Detection {
        id: Uuid::new_v4().to_string(),
        file_path: display_path.clone(),
        file_name: format!("{} [PID {}]", region.process_name, region.pid),
        file_size: region.region_size,
        sha256,
        description,
        classification: ClassificationDetail {
            kind,
            family,
            confidence,
            confidence_band,
            matched_indicators: indicators,
            yara_rules,
        },
        severity,
        severity_reasoning,
        resource_access: ResourceAccessReport {
            file_path: display_path,
            is_currently_running: true,
            can_access: vec![ResourceCapability {
                category: "Process Virtual Memory".to_string(),
                resource: format!("{} (PID {}) address space", region.process_name, region.pid),
                access_level: region.protection.clone(),
                evidence: format!("Region base {} ({} bytes)", base_hex, region.region_size),
            }],
            has_accessed: vec![],
            observation_note: "Detected via user-mode memory inspection (VirtualQueryEx / ReadProcessMemory). Vigil never kills running processes; you may quarantine a backing image on disk if one exists.".to_string(),
        },
        quarantined: false,
        quarantine_id: None,
        signature: AuthenticodeInfo::default(),
        archive_path: None,
        allowlisted: false,
        memory_info: Some(MemoryDetectionInfo {
            pid: region.pid,
            process_name: region.process_name.clone(),
            base_address: base_hex,
            region_size: region.region_size,
            protection: region.protection.clone(),
            backing_path: region.backing_path.clone(),
            is_rwx: region.is_rwx,
            is_unbacked,
            is_hollowed,
        }),
        driver_info: None,
        previously_marked_safe: false,
        allowlist_entry_id: None,
        safe_file_diffs: vec![],
            behavior_info: None,
            lineage: None,
            verdict: ThreatVerdict::Harmful,
            verdict_label: "Harmful (injected executable memory)".to_string(),
            harm_reasons: vec![],
            deletion: None,
    })
}

/// Run the user-mode memory scan. Returns (Detections, MemoryScanSummary, active_image_paths).
pub fn run_memory_scan(
    skip_anticheat: bool,
    yara: Option<&YaraEngine>,
    sandbox_root: Option<&Path>,
) -> (Vec<Detection>, MemoryScanSummary, Vec<String>) {
    #[cfg(windows)]
    {
        let _ = sandbox_root;
        run_windows_memory_scan(skip_anticheat, yara)
    }
    #[cfg(not(windows))]
    {
        run_preview_memory_scan(skip_anticheat, yara, sandbox_root)
    }
}

#[cfg(not(windows))]
fn run_preview_memory_scan(
    skip_anticheat: bool,
    yara: Option<&YaraEngine>,
    sandbox_root: Option<&Path>,
) -> (Vec<Detection>, MemoryScanSummary, Vec<String>) {
    let mut detections = Vec::new();
    let mut skipped = Vec::new();
    let self_pid = std::process::id();

    // Fixture 1: Anti-cheat protected game (War Thunder aces.exe with EasyAntiCheat)
    if let Some(reason) = should_skip_process(
        "aces.exe",
        8840,
        self_pid,
        &["EasyAntiCheat_EOS.dll".to_string()],
        skip_anticheat,
        false,
    ) {
        skipped.push(SkippedProcess {
            pid: 8840,
            process_name: "aces.exe".to_string(),
            reason,
        });
    }

    // Fixture 2: Protected PPL process
    skipped.push(SkippedProcess {
        pid: 612,
        process_name: "lsaiso.exe".to_string(),
        reason: "Protected / PPL Windows system process".to_string(),
    });

    // Fixture 3: Unbacked RWX shellcode / reflective PE region
    let reflective_pe = build_min_pe(b"OpenProcess VirtualAllocEx WriteProcessMemory CreateRemoteThread shellcode_stub");
    let r1 = MemoryRegionInput {
        pid: 4128,
        process_name: "svchost_helper.exe".to_string(),
        base_address: 0x0000_7FF6_A100_0000,
        region_size: reflective_pe.len() as u64,
        protection: "PAGE_EXECUTE_READWRITE (RWX)".to_string(),
        is_executable: true,
        is_rwx: true,
        is_private: true,
        backing_path: None,
        bytes: reflective_pe,
        disk_image_bytes: None,
    };
    if let Some(d) = analyze_memory_region(&r1, yara) {
        detections.push(d);
    }

    // Fixture 4: Hollowed module whose in-memory .text differs from on-disk image
    let disk_pe = build_min_pe(&vec![0x90u8; 512]);
    let mem_pe = build_min_pe(&vec![0xCCu8; 512]);
    let backing = sandbox_root
        .map(|r| r.join("Tools/packed_helper.exe").to_string_lossy().to_string())
        .unwrap_or_else(|| "/workspace/dev/preview-sandbox/Tools/packed_helper.exe".to_string());
    let r2 = MemoryRegionInput {
        pid: 5290,
        process_name: "updater_svc.exe".to_string(),
        base_address: 0x0000_7FF7_2200_0000,
        region_size: mem_pe.len() as u64,
        protection: "PAGE_EXECUTE_READ".to_string(),
        is_executable: true,
        is_rwx: false,
        is_private: false,
        backing_path: Some(backing.clone()),
        bytes: mem_pe,
        disk_image_bytes: Some(disk_pe),
    };
    if let Some(d) = analyze_memory_region(&r2, yara) {
        detections.push(d);
    }

    let summary = MemoryScanSummary {
        enabled: true,
        is_elevated: false,
        limited_coverage: true,
        processes_scanned: 2,
        regions_inspected: 14,
        findings_count: detections.len() as u32,
        skipped_processes: skipped,
    };

    (detections, summary, vec![backing])
}

#[cfg(not(windows))]
fn build_min_pe(payload: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; 0x200];
    buf[0..2].copy_from_slice(b"MZ");
    buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    buf[0x80..0x84].copy_from_slice(b"PE\0\0");
    buf[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    buf[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    buf[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());
    buf[0x96..0x98].copy_from_slice(&0x0022u16.to_le_bytes());
    buf[0x98..0x9A].copy_from_slice(&0x20Bu16.to_le_bytes());
    let sec_off = 0x188;
    buf[sec_off..sec_off + 8].copy_from_slice(b".text\0\0\0");
    let sz = payload.len() as u32;
    buf[sec_off + 8..sec_off + 12].copy_from_slice(&sz.to_le_bytes());
    buf[sec_off + 12..sec_off + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[sec_off + 16..sec_off + 20].copy_from_slice(&sz.to_le_bytes());
    buf[sec_off + 20..sec_off + 24].copy_from_slice(&0x200u32.to_le_bytes());
    buf[sec_off + 36..sec_off + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    buf.extend_from_slice(payload);
    buf
}

#[cfg(windows)]
fn is_process_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elev as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

#[cfg(windows)]
fn run_windows_memory_scan(
    skip_anticheat: bool,
    yara: Option<&YaraEngine>,
) -> (Vec<Detection>, MemoryScanSummary, Vec<String>) {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW,
        MODULEENTRY32W, PROCESSENTRY32W, TH32CS_SNAPMODULE, TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Memory::{
        VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_PRIVATE, PAGE_EXECUTE,
        PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
    };
    use windows_sys::Win32::System::ProcessStatus::GetMappedFileNameW;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
    };

    let elevated = is_process_elevated();
    let self_pid = std::process::id();
    let mut detections = Vec::new();
    let mut skipped = Vec::new();
    let mut active_images = Vec::new();
    let mut processes_scanned = 0u32;
    let mut regions_inspected = 0u64;

    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return (
                detections,
                MemoryScanSummary {
                    enabled: true,
                    is_elevated: elevated,
                    limited_coverage: !elevated,
                    ..Default::default()
                },
                active_images,
            );
        }

        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snap, &mut pe) != 0 {
            loop {
                let pid = pe.th32ProcessID;
                let nul = pe.szExeFile.iter().position(|&c| c == 0).unwrap_or(pe.szExeFile.len());
                let proc_name = OsString::from_wide(&pe.szExeFile[..nul])
                    .to_string_lossy()
                    .to_string();

                // Gather module names for anti-cheat detection
                let mut modules = Vec::new();
                let msnap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid);
                if msnap != INVALID_HANDLE_VALUE {
                    let mut me: MODULEENTRY32W = std::mem::zeroed();
                    me.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
                    if Module32FirstW(msnap, &mut me) != 0 {
                        loop {
                            let mn = me.szModule.iter().position(|&c| c == 0).unwrap_or(me.szModule.len());
                            modules.push(
                                OsString::from_wide(&me.szModule[..mn])
                                    .to_string_lossy()
                                    .to_string(),
                            );
                            let mp = me.szExePath.iter().position(|&c| c == 0).unwrap_or(me.szExePath.len());
                            let mpath = OsString::from_wide(&me.szExePath[..mp])
                                .to_string_lossy()
                                .to_string();
                            if !mpath.is_empty() && !active_images.contains(&mpath) {
                                active_images.push(mpath);
                            }
                            if Module32NextW(msnap, &mut me) == 0 {
                                break;
                            }
                        }
                    }
                    CloseHandle(msnap);
                }

                if let Some(reason) =
                    should_skip_process(&proc_name, pid, self_pid, &modules, skip_anticheat, false)
                {
                    skipped.push(SkippedProcess {
                        pid,
                        process_name: proc_name,
                        reason,
                    });
                } else {
                    let hproc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid);
                    if hproc.is_null() {
                        skipped.push(SkippedProcess {
                            pid,
                            process_name: proc_name,
                            reason: "Access denied (protected process or requires Administrator)".to_string(),
                        });
                    } else {
                        processes_scanned += 1;
                        let mut addr: usize = 0;
                        let mut proc_bytes_read: usize = 0;
                        let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();

                        while proc_bytes_read < MAX_PROCESS_READ_BYTES
                            && VirtualQueryEx(
                                hproc,
                                addr as *const _,
                                &mut mbi,
                                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                            ) != 0
                        {
                            let region_size = mbi.RegionSize;
                            let is_commit = mbi.State == MEM_COMMIT;
                            let prot = mbi.Protect;
                            let is_rwx = (prot & PAGE_EXECUTE_READWRITE) != 0;
                            let is_exec = is_rwx
                                || (prot & PAGE_EXECUTE) != 0
                                || (prot & PAGE_EXECUTE_READ) != 0
                                || (prot & PAGE_EXECUTE_WRITECOPY) != 0;
                            let is_private = mbi.Type == MEM_PRIVATE;

                            if is_commit && is_exec && region_size > 0 {
                                regions_inspected += 1;
                                let to_read = region_size
                                    .min(MAX_REGION_READ_BYTES)
                                    .min(MAX_PROCESS_READ_BYTES - proc_bytes_read);
                                let mut buf = vec![0u8; to_read];
                                let mut read_len: usize = 0;
                                if ReadProcessMemory(
                                    hproc,
                                    mbi.BaseAddress,
                                    buf.as_mut_ptr() as *mut _,
                                    to_read,
                                    &mut read_len,
                                ) != 0
                                    && read_len > 0
                                {
                                    buf.truncate(read_len);
                                    proc_bytes_read += read_len;

                                    let mut fname_buf = [0u16; 512];
                                    let fn_len = GetMappedFileNameW(
                                        hproc,
                                        mbi.BaseAddress,
                                        fname_buf.as_mut_ptr(),
                                        fname_buf.len() as u32,
                                    ) as usize;
                                    let backing_path = if fn_len > 0 {
                                        Some(
                                            OsString::from_wide(&fname_buf[..fn_len])
                                                .to_string_lossy()
                                                .to_string(),
                                        )
                                    } else {
                                        None
                                    };

                                    let prot_label = if is_rwx {
                                        "PAGE_EXECUTE_READWRITE (RWX)"
                                    } else if (prot & PAGE_EXECUTE_READ) != 0 {
                                        "PAGE_EXECUTE_READ"
                                    } else {
                                        "PAGE_EXECUTE"
                                    };

                                    let input = MemoryRegionInput {
                                        pid,
                                        process_name: proc_name.clone(),
                                        base_address: mbi.BaseAddress as u64,
                                        region_size: region_size as u64,
                                        protection: prot_label.to_string(),
                                        is_executable: is_exec,
                                        is_rwx,
                                        is_private,
                                        backing_path,
                                        bytes: buf,
                                        disk_image_bytes: None,
                                    };
                                    if let Some(det) = analyze_memory_region(&input, yara) {
                                        let same = detections.iter().filter(|d: &&Detection| d.memory_info.as_ref().is_some_and(|m| m.pid == input.pid)).count();
                                        if same < 3 {
                                            detections.push(det);
                                        }
                                    }
                                }
                            }

                            match addr.checked_add(region_size.max(4096)) {
                                Some(next) if next > addr => addr = next,
                                _ => break,
                            }
                        }
                        CloseHandle(hproc);
                    }
                }

                if Process32NextW(snap, &mut pe) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }

    let summary = MemoryScanSummary {
        enabled: true,
        is_elevated: elevated,
        limited_coverage: !elevated,
        processes_scanned,
        regions_inspected,
        findings_count: detections.len() as u32,
        skipped_processes: skipped,
    };

    (detections, summary, active_images)
}
