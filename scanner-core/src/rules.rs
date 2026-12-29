//! Static signature and heuristic classification engine.
//! Classifies suspicious files into:
//! - Malicious (viruses, trojans, stealers, droppers, EICAR, script cradles)
//! - CheatLoader (DLL injectors, manual mappers, game-memory trainers, anti-cheat bypass loaders)
//! - ObfuscatedPacked (Themida, WinLicense, VMProtect, UPX, Enigma, high-entropy packed PE)

use crate::models::{ClassificationDetail, ClassificationKind};
use crate::yara::YaraEngine;
use crate::pe::{extract_ascii_strings, extract_utf16le_strings, parse_pe, shannon_entropy, PeInfo};
use std::collections::HashSet;
use std::path::Path;

pub const EICAR_SIGNATURE: &[u8] =
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

#[derive(Debug, Clone)]
pub struct BehaviorTag {
    pub tag: &'static str,
    pub risk_points: u8,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct AnalysisHit {
    pub description: String,
    pub classification: ClassificationDetail,
    pub behavior_tags: Vec<BehaviorTag>,
    pub pe_info: Option<PeInfo>,
    pub extracted_strings: Vec<String>,
}

fn confidence_band(score: u8) -> String {
    match score {
        90..=100 => "Very High".to_string(),
        75..=89 => "High".to_string(),
        55..=74 => "Moderate".to_string(),
        _ => "Low".to_string(),
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn is_script_extension(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref(),
        Some("ps1" | "bat" | "cmd" | "vbs" | "js" | "jse" | "hta" | "wsf" | "py" | "sh")
    )
}

fn is_executable_or_library(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .as_deref(),
        Some("exe" | "dll" | "sys" | "scr" | "cpl" | "ocx" | "drv" | "com" | "bin")
    )
}

pub fn analyze_bytes(path: &Path, data: &[u8]) -> Option<AnalysisHit> {
    analyze_bytes_with_yara(path, data, None)
}

pub fn analyze_bytes_with_yara(
    path: &Path,
    data: &[u8],
    yara: Option<&YaraEngine>,
) -> Option<AnalysisHit> {
    if data.is_empty() {
        return None;
    }

    let pe_info = parse_pe(data);
    let inspect_slice = if data.len() > 2 * 1024 * 1024 {
        &data[..2 * 1024 * 1024]
    } else {
        data
    };

    let mut extracted_strings = extract_ascii_strings(inspect_slice, 4, 4000);
    if pe_info.is_some() {
        let wide = extract_utf16le_strings(inspect_slice, 4, 1500);
        extracted_strings.extend(wide);
    }

    let lower_strings: Vec<String> = extracted_strings
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let joined_lower = lower_strings.join("\n");

    let mut imported_funcs: HashSet<String> = HashSet::new();
    if let Some(ref pe) = pe_info {
        for imp in &pe.imports {
            for f in &imp.functions {
                imported_funcs.insert(f.to_ascii_lowercase());
            }
        }
    }

    // Helper: check if API appears in PE import table or embedded strings
    let has_api = |api: &str| -> bool {
        let low = api.to_ascii_lowercase();
        imported_funcs.contains(&low) || joined_lower.contains(&low)
    };

    // =========================================================================
    // 1. EICAR Standard Antivirus Test Signature (100% deterministic test hit)
    // =========================================================================
    if contains_bytes(data, EICAR_SIGNATURE) {
        return Some(AnalysisHit {
            description: "Matched the EICAR Standard Anti-Virus Test File signature (safe industry-standard malware test payload).".to_string(),
            classification: ClassificationDetail {
                kind: ClassificationKind::Malicious,
                family: Some("EICAR Test Signature".to_string()),
                confidence: 99,
                confidence_band: confidence_band(99),
                matched_indicators: vec![
                    "Exact match: EICAR-STANDARD-ANTIVIRUS-TEST-FILE signature".to_string(),
                ],
                yara_rules: vec![],
            },
            behavior_tags: vec![BehaviorTag {
                tag: "known_malware_signature",
                risk_points: 75,
                detail: "Matches standard antivirus malware test signature".to_string(),
            }],
            pe_info,
            extracted_strings,
        });
    }

    // =========================================================================
    // 2. Collect candidate scores for all 3 classification categories
    // =========================================================================
    let mut mal_score: u16 = 0;
    let mut mal_indicators: Vec<String> = Vec::new();
    let mut mal_family: Option<String> = None;

    let mut cheat_score: u16 = 0;
    let mut cheat_indicators: Vec<String> = Vec::new();
    let mut cheat_family: Option<String> = None;

    let mut pack_score: u16 = 0;
    let mut pack_indicators: Vec<String> = Vec::new();
    let mut pack_family: Option<String> = None;

    let mut behavior_tags: Vec<BehaviorTag> = Vec::new();

    // --- A. Packer / Obfuscator Detection (PE sections, strings, entropy, IAT) ---
    if let Some(ref pe) = pe_info {
        let known_packers: &[(&str, &str, u16)] = &[
            (".themida", "Themida / WinLicense", 65),
            (".winlice", "Themida / WinLicense", 65),
            (".oreans", "Themida / Oreans", 60),
            (".vmp0", "VMProtect", 65),
            (".vmp1", "VMProtect", 65),
            (".vmp2", "VMProtect", 65),
            ("upx0", "UPX Packer", 55),
            ("upx1", "UPX Packer", 55),
            (".enigma1", "Enigma Protector", 60),
            (".enigma2", "Enigma Protector", 60),
            (".aspack", "ASPack", 55),
            (".adata", "ASPack", 45),
            (".mpress1", "MPRESS", 55),
            (".mpress2", "MPRESS", 55),
            (".obsidiu", "Obsidium", 55),
        ];

        for sec in &pe.sections {
            let sec_low = sec.name.to_ascii_lowercase();
            for &(pat, fam, pts) in known_packers {
                if sec_low == pat || sec_low.starts_with(pat) {
                    pack_score += pts;
                    if pack_family.is_none() {
                        pack_family = Some(fam.to_string());
                    }
                    pack_indicators.push(format!(
                        "Known packer section '{}' ({}, entropy {:.2})",
                        sec.name, fam, sec.entropy
                    ));
                }
            }
            if sec.entropy >= 7.2 && sec.raw_size >= 512 {
                let pts = if sec.is_executable() { 35 } else { 25 };
                pack_score += pts;
                pack_indicators.push(format!(
                    "High Shannon entropy ({:.2}/8.0) in section '{}'",
                    sec.entropy, sec.name
                ));
            }
            if sec.is_executable() && sec.is_writable() && sec.raw_size >= 256 {
                pack_score += 15;
                pack_indicators.push(format!(
                    "RWX (readable/writable/executable) section '{}' typical of self-modifying stubs",
                    sec.name
                ));
            }
        }

        // String-level packer markers
        let string_packers: &[(&str, &str, u16)] = &[
            ("themida", "Themida / WinLicense", 30),
            ("oreans technologies", "Themida / WinLicense", 30),
            ("winlicense", "Themida / WinLicense", 30),
            ("vmprotect", "VMProtect", 30),
            ("upx!", "UPX Packer", 25),
            ("enigma protector", "Enigma Protector", 25),
        ];
        for &(marker, fam, pts) in string_packers {
            if joined_lower.contains(marker) {
                pack_score += pts;
                if pack_family.is_none() {
                    pack_family = Some(fam.to_string());
                }
                pack_indicators.push(format!("Embedded packer marker '{}' ({})", marker, fam));
            }
        }

        // Minimal IAT + dynamic resolution heuristic
        if pe.total_imported_functions > 0
            && pe.total_imported_functions <= 5
            && (has_api("LoadLibraryA") || has_api("LoadLibraryW"))
            && has_api("GetProcAddress")
            && pe.max_section_entropy >= 6.8
        {
            pack_score += 25;
            pack_indicators.push(format!(
                "Minimal Import Table ({} functions with LoadLibrary + GetProcAddress) indicating runtime API unpacking",
                pe.total_imported_functions
            ));
        }

        if pack_score >= 50 {
            behavior_tags.push(BehaviorTag {
                tag: "packing_obfuscation",
                risk_points: 45,
                detail: format!(
                    "Binary uses packing/virtualization ({}) that conceals static code inspection",
                    pack_family.as_deref().unwrap_or("High-Entropy Packer")
                ),
            });
        }
    }

    // --- B. Cheat Loader / Game-Memory Injector Heuristics ---
    let has_open_proc = has_api("OpenProcess") || has_api("NtOpenProcess");
    let has_alloc = has_api("VirtualAllocEx") || has_api("NtAllocateVirtualMemory");
    let has_write_mem = has_api("WriteProcessMemory") || has_api("NtWriteVirtualMemory");
    let has_read_mem = has_api("ReadProcessMemory") || has_api("NtReadVirtualMemory");
    let has_remote_thread = has_api("CreateRemoteThread")
        || has_api("NtCreateThreadEx")
        || has_api("RtlCreateUserThread");

    let injection_chain = has_open_proc && has_alloc && has_write_mem && has_remote_thread;
    let partial_mem_access = has_open_proc && (has_write_mem || has_read_mem);

    let game_targets = [
        "cs2.exe",
        "csgo.exe",
        "valorant-win64-shipping.exe",
        "escapefromtarkov.exe",
        "aces.exe",
        "fortniteclient-win64-shipping.exe",
        "r5apex.exe",
        "rainbowsix.exe",
        "easyanticheat",
        "battleye",
        "vgk.sys",
        "bedaisy.sys",
        "ricochet",
    ];
    let matched_games: Vec<&str> = game_targets
        .iter()
        .copied()
        .filter(|g| joined_lower.contains(g))
        .collect();

    let loader_terms = [
        "manualmap",
        "manual_map",
        "manual mapper",
        "kdmapper",
        "iqvw64e.sys",
        "dll injector",
        "inject_dll",
        "cheat loader",
        "aimbot",
        "wallhack",
        "esp_overlay",
        "triggerbot",
        "hw_spoofer",
        "hwid spoofer",
        "anticheat bypass",
        "anti-cheat bypass",
        "vulnerable driver",
    ];
    let matched_loader_terms: Vec<&str> = loader_terms
        .iter()
        .copied()
        .filter(|t| joined_lower.contains(t))
        .collect();

    if !matched_loader_terms.is_empty() {
        let pts = (matched_loader_terms.len() as u16 * 28).min(70);
        cheat_score += pts;
        cheat_family = Some("Game Cheat Loader / Injector".to_string());
        cheat_indicators.push(format!(
            "Cheat loader / bypass indicators: {}",
            matched_loader_terms.join(", ")
        ));
    }

    if !matched_games.is_empty() && (partial_mem_access || !matched_loader_terms.is_empty()) {
        cheat_score += 35;
        cheat_indicators.push(format!(
            "Targets game / anti-cheat processes: {}",
            matched_games.join(", ")
        ));
    }

    if injection_chain {
        behavior_tags.push(BehaviorTag {
            tag: "process_injection",
            risk_points: 75,
            detail: "Full remote process injection API chain (OpenProcess -> VirtualAllocEx -> WriteProcessMemory -> CreateRemoteThread)".to_string(),
        });
        if !matched_games.is_empty() || !matched_loader_terms.is_empty() {
            cheat_score += 40;
            cheat_indicators.push(
                "Remote DLL/shellcode injection chain paired with game/cheat loader artifacts"
                    .to_string(),
            );
        } else {
            mal_score += 48;
            mal_indicators.push(
                "Remote process injection API chain (OpenProcess + VirtualAllocEx + WriteProcessMemory + CreateRemoteThread)"
                    .to_string(),
            );
            if mal_family.is_none() {
                mal_family = Some("Process Injector / Trojan".to_string());
            }
        }
    } else if partial_mem_access && (!matched_games.is_empty() || !matched_loader_terms.is_empty()) {
        cheat_score += 25;
        cheat_indicators.push(
            "Cross-process memory manipulation APIs (OpenProcess + Read/WriteProcessMemory)"
                .to_string(),
        );
        behavior_tags.push(BehaviorTag {
            tag: "process_memory_tampering",
            risk_points: 55,
            detail: "Reads or writes another process's virtual memory".to_string(),
        });
    }

    // --- C. Malicious Signatures & Behavioral Heuristics ---
    // 1. Credential / Token Stealer patterns
    let stealer_markers = [
        r"\google\chrome\user data\default\login data",
        r"\microsoft\edge\user data\default\login data",
        r"discord\local storage\leveldb",
        "cryptunprotectdata",
        "lsass.exe",
        "minidumpwritedump",
        r"sam\domains\account",
    ];
    let matched_stealer: Vec<&str> = stealer_markers
        .iter()
        .copied()
        .filter(|m| joined_lower.contains(m))
        .collect();
    if matched_stealer.len() >= 2
        || (matched_stealer.len() == 1
            && (has_api("CryptUnprotectData") || has_api("MiniDumpWriteDump")))
    {
        mal_score += 60;
        mal_family = Some("Credential / Token Stealer".to_string());
        mal_indicators.push(format!(
            "Credential theft targets/APIs: {}",
            matched_stealer.join(", ")
        ));
        behavior_tags.push(BehaviorTag {
            tag: "credential_theft",
            risk_points: 85,
            detail: "Accesses browser credential stores, Discord tokens, or LSASS memory".to_string(),
        });
    }

    // 2. Ransomware / Shadow Copy Deletion patterns
    let ransom_markers = [
        "vssadmin delete shadows",
        "wmic shadowcopy delete",
        "bcdedit /set {default} recoveryenabled no",
        "your files have been encrypted",
        "wbadmin delete catalog",
    ];
    let matched_ransom: Vec<&str> = ransom_markers
        .iter()
        .copied()
        .filter(|m| joined_lower.contains(m))
        .collect();
    if !matched_ransom.is_empty() {
        mal_score += 70;
        mal_family = Some("Ransomware / Destructive Payload".to_string());
        mal_indicators.push(format!(
            "Ransomware / shadow-copy destruction command: {}",
            matched_ransom.join(", ")
        ));
        behavior_tags.push(BehaviorTag {
            tag: "destructive_ransomware",
            risk_points: 95,
            detail: "Attempts to delete Windows Volume Shadow Copies or disable recovery".to_string(),
        });
    }

    // 3. Persistence & Defense Evasion patterns
    let persistence_markers = [
        r"software\microsoft\windows\currentversion\run",
        "schtasks /create",
        "add-mppreference -exclusionpath",
        "set-mppreference -disablerealtimemonitoring",
    ];
    let matched_persist: Vec<&str> = persistence_markers
        .iter()
        .copied()
        .filter(|m| joined_lower.contains(m))
        .collect();
    if !matched_persist.is_empty() {
        let is_evasion = matched_persist.iter().any(|m| m.contains("mppreference"));
        mal_score += if is_evasion { 55 } else { 30 };
        mal_indicators.push(format!(
            "Persistence / security-tampering command: {}",
            matched_persist.join(", ")
        ));
        behavior_tags.push(BehaviorTag {
            tag: if is_evasion {
                "defense_evasion"
            } else {
                "persistence"
            },
            risk_points: if is_evasion { 80 } else { 55 },
            detail: "Configures autorun persistence or tampers with Windows Defender settings"
                .to_string(),
        });
    }

    // 4. Suspicious Script / PowerShell Download Cradle / Reverse Shell
    let script_like = is_script_extension(path) || !is_executable_or_library(path);
    if script_like || pe_info.is_some() {
        let has_ps_hidden = joined_lower.contains("powershell")
            && (joined_lower.contains("-encodedcommand")
                || joined_lower.contains(" -enc ")
                || joined_lower.contains("-windowstyle hidden")
                || joined_lower.contains("-w hidden"));
        let has_download_exec = (joined_lower.contains("downloadstring(")
            || joined_lower.contains("downloadfile(")
            || joined_lower.contains("urldownloadtofile")
            || joined_lower.contains("invoke-webrequest"))
            && (joined_lower.contains("invoke-expression")
                || joined_lower.contains("iex(")
                || joined_lower.contains("iex ")
                || joined_lower.contains("start-process")
                || has_api("ShellExecuteA")
                || has_api("ShellExecuteW")
                || has_api("WinExec"));
        let has_rev_shell = joined_lower.contains("net.sockets.tcpclient")
            && (joined_lower.contains("cmd.exe") || joined_lower.contains("getstream()"));

        if has_ps_hidden && has_download_exec {
            mal_score += 78;
            mal_family = Some("PowerShell Dropper / Cradle".to_string());
            mal_indicators.push(
                "Hidden/encoded PowerShell download-and-execute cradle detected".to_string(),
            );
            behavior_tags.push(BehaviorTag {
                tag: "network_dropper",
                risk_points: 85,
                detail: "Downloads and executes remote payload via hidden PowerShell".to_string(),
            });
        } else if has_download_exec {
            mal_score += 58;
            if mal_family.is_none() {
                mal_family = Some("Trojan Dropper".to_string());
            }
            mal_indicators
                .push("Remote payload download-and-execute pattern detected".to_string());
            behavior_tags.push(BehaviorTag {
                tag: "network_dropper",
                risk_points: 75,
                detail: "Fetches remote payload from network and invokes local execution"
                    .to_string(),
            });
        }

        if has_rev_shell {
            mal_score += 75;
            mal_family = Some("Reverse Shell Trojan".to_string());
            mal_indicators.push("TCP reverse shell socket + shell execution pattern".to_string());
            behavior_tags.push(BehaviorTag {
                tag: "network_c2",
                risk_points: 90,
                detail: "Opens outbound raw TCP socket wired to command shell".to_string(),
            });
        }
    }

    // 5. Keylogger API combo
    if (has_api("SetWindowsHookExA") || has_api("SetWindowsHookExW"))
        && has_api("GetAsyncKeyState")
        && (has_api("GetForegroundWindow") || has_api("GetWindowTextA") || has_api("GetWindowTextW"))
    {
        mal_score += 55;
        if mal_family.is_none() {
            mal_family = Some("Keylogger / Spyware".to_string());
        }
        mal_indicators.push(
            "Keylogging API triad (SetWindowsHookEx + GetAsyncKeyState + GetForegroundWindow)"
                .to_string(),
        );
        behavior_tags.push(BehaviorTag {
            tag: "keylogging",
            risk_points: 75,
            detail: "Hooks keyboard input and captures active window titles".to_string(),
        });
    }

    // 6. Anti-debug / evasion APIs add behavior context
    if has_api("IsDebuggerPresent")
        || has_api("CheckRemoteDebuggerPresent")
        || has_api("NtQueryInformationProcess")
    {
        behavior_tags.push(BehaviorTag {
            tag: "anti_debug",
            risk_points: 35,
            detail: "Contains anti-debugging / analysis evasion API calls".to_string(),
        });
    }

    // Overall file entropy check for raw high-entropy executable payloads without known sections
    if let Some(ref pe) = pe_info {
        let whole_entropy = shannon_entropy(inspect_slice);
        if whole_entropy >= 7.45 && pack_score < 50 {
            pack_score += 55;
            pack_indicators.push(format!(
                "Whole-binary Shannon entropy {:.2}/8.0 indicates encrypted or packed PE payload",
                whole_entropy
            ));
            if pack_family.is_none() {
                pack_family = Some("High-Entropy Packed PE".to_string());
            }
            behavior_tags.push(BehaviorTag {
                tag: "packing_obfuscation",
                risk_points: 45,
                detail: "High overall binary entropy consistent with packing or encryption"
                    .to_string(),
            });
        }
        let _ = pe;
    }

    // --- D. User YARA Rules ---
    let mut yara_rule_names: Vec<String> = Vec::new();
    if let Some(engine) = yara {
        for ym in engine.scan_bytes(data) {
            yara_rule_names.push(ym.rule_name.clone());
            let indicator = match &ym.description {
                Some(d) => format!("YARA rule '{}': {}", ym.rule_name, d),
                None => format!(
                    "YARA rule '{}' matched ({})",
                    ym.rule_name,
                    ym.matched_strings.join(", ")
                ),
            };
            let hint = ym
                .classification_hint
                .as_deref()
                .unwrap_or("malicious")
                .to_ascii_lowercase();
            if hint.contains("cheat") {
                cheat_score += 75;
                cheat_indicators.push(indicator);
                if cheat_family.is_none() {
                    cheat_family = Some(format!("YARA: {}", ym.rule_name));
                }
            } else if hint.contains("pack") || hint.contains("obfusc") {
                pack_score += 75;
                pack_indicators.push(indicator);
                if pack_family.is_none() {
                    pack_family = Some(format!("YARA: {}", ym.rule_name));
                }
            } else {
                mal_score += 80;
                mal_indicators.push(indicator);
                if mal_family.is_none() {
                    mal_family = Some(format!("YARA: {}", ym.rule_name));
                }
            }
            behavior_tags.push(BehaviorTag {
                tag: "yara_rule_match",
                risk_points: 72,
                detail: format!("Matched custom YARA rule '{}'", ym.rule_name),
            });
        }
    }

    // =========================================================================
    // 3. Pick winning classification if above detection threshold (50)
    // =========================================================================
    const THRESHOLD: u16 = 50;
    let best = [
        (ClassificationKind::Malicious, mal_score),
        (ClassificationKind::CheatLoader, cheat_score),
        (ClassificationKind::ObfuscatedPacked, pack_score),
    ]
    .into_iter()
    .max_by_key(|&(_, s)| s)?;

    if best.1 < THRESHOLD {
        return None;
    }

    let confidence = (best.1.min(99)) as u8;
    let (family, indicators, description) = match best.0 {
        ClassificationKind::Malicious => {
            let fam = mal_family.clone().unwrap_or_else(|| "Generic Malware / Trojan".to_string());
            let desc = format!(
                "Detected {} behavior with {} static indicator(s): {}.",
                fam,
                mal_indicators.len(),
                mal_indicators.first().cloned().unwrap_or_default()
            );
            (Some(fam), mal_indicators, desc)
        }
        ClassificationKind::CheatLoader => {
            let fam = cheat_family.clone().unwrap_or_else(|| "Cheat Loader / Injector".to_string());
            let desc = format!(
                "Identified {} heuristics ({} indicator(s)): {}.",
                fam,
                cheat_indicators.len(),
                cheat_indicators.first().cloned().unwrap_or_default()
            );
            (Some(fam), cheat_indicators, desc)
        }
        ClassificationKind::ObfuscatedPacked => {
            let fam = pack_family.clone().unwrap_or_else(|| "Packed / Obfuscated Binary".to_string());
            let desc = format!(
                "Binary is obfuscated or packed ({}): {}.",
                fam,
                pack_indicators.first().cloned().unwrap_or_default()
            );
            (Some(fam), pack_indicators, desc)
        }
    };

    Some(AnalysisHit {
        description,
        classification: ClassificationDetail {
            kind: best.0,
            family,
            confidence,
            confidence_band: confidence_band(confidence),
            matched_indicators: indicators,
            yara_rules: yara_rule_names,
        },
        behavior_tags,
        pe_info,
        extracted_strings,
    })
}
