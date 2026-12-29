//! Static signature and heuristic classification engine.
//! Classifies suspicious files into:
//! - Malicious (viruses, trojans, stealers, droppers, EICAR, script cradles)
//! - CheatLoader (DLL injectors, manual mappers, game-memory trainers, anti-cheat bypass loaders)
//! - ObfuscatedPacked (Themida, WinLicense, VMProtect, UPX, Enigma, high-entropy packed PE)
//!
//! Heuristics only run on executables and scripts, and generic indicators only count in
//! combination. Other file types get hash, EICAR and user-supplied YARA checks only.

use crate::models::{
    AuthenticodeInfo, CheatHarmReason, ClassificationDetail, ClassificationKind, SignatureStatus,
    ThreatVerdict,
};
use crate::pe::{extract_ascii_strings, extract_utf16le_strings, parse_pe, shannon_entropy, PeInfo};
use crate::yara::YaraEngine;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

/// EICAR test string, XOR-masked so Vigil's own binary never carries it in plain text.
const EICAR_MASKED: [u8; 68] = [2, 111, 21, 123, 10, 127, 26, 27, 10, 1, 110, 6, 10, 0, 2, 111, 110, 114, 10, 4, 115, 109, 25, 25, 115, 109, 39, 126, 31, 19, 25, 27, 8, 119, 9, 14, 27, 20, 30, 27, 8, 30, 119, 27, 20, 14, 19, 12, 19, 8, 15, 9, 119, 14, 31, 9, 14, 119, 28, 19, 22, 31, 123, 126, 18, 113, 18, 112];

pub fn eicar_signature() -> &'static [u8] {
    static S: OnceLock<Vec<u8>> = OnceLock::new();
    S.get_or_init(|| EICAR_MASKED.iter().map(|b| std::hint::black_box(*b) ^ 0x5A).collect())
}

#[cfg(test)]
pub static EICAR_SIGNATURE: std::sync::LazyLock<&'static [u8]> = std::sync::LazyLock::new(eicar_signature);

/// Indicator strings are stored compressed for the same reason.
const INDICATORS_GZ: &[u8] = include_bytes!("../data/indicators.txt.gz");

struct Indicators {
    words: Vec<String>,
    whole: Vec<bool>,
    ac: aho_corasick::AhoCorasick,
    /// pattern -> (indicator, is_wide)
    map: Vec<(usize, bool)>,
}

fn indicators() -> &'static Indicators {
    static I: OnceLock<Indicators> = OnceLock::new();
    I.get_or_init(|| {
        let mut s = String::new();
        let _ = flate2::read::GzDecoder::new(INDICATORS_GZ).read_to_string(&mut s);
        let (mut words, mut whole, mut pats, mut map) = (vec![], vec![], vec![], vec![]);
        for (i, line) in s.lines().enumerate() {
            let w = line.strip_prefix('~').unwrap_or(line).to_string();
            whole.push(line.starts_with('~'));
            pats.push(w.as_bytes().to_vec());
            map.push((i, false));
            pats.push(w.bytes().flat_map(|b| [b, 0]).collect());
            map.push((i, true));
            words.push(w);
        }
        let ac = aho_corasick::AhoCorasick::builder().ascii_case_insensitive(true).build(&pats).expect("indicator index");
        Indicators { words, whole, ac, map }
    })
}

struct Facts {
    seen: Vec<bool>,
    concrete_webhook: bool,
    concrete_telegram: bool,
}

fn digits_after(d: &[u8], at: usize, wide: bool) -> usize {
    let step = if wide { 2 } else { 1 };
    (at..d.len()).step_by(step).take(24).take_while(|&i| d[i].is_ascii_digit()).count()
}

impl Facts {
    fn collect(data: &[u8]) -> Facts {
        let ind = indicators();
        let mut f = Facts { seen: vec![false; ind.words.len()], concrete_webhook: false, concrete_telegram: false };
        for m in ind.ac.find_overlapping_iter(data) {
            let (i, wide) = ind.map[m.pattern().as_usize()];
            let w = ind.words[i].as_str();
            if w.ends_with("/webhooks/") && digits_after(data, m.end(), wide) >= 15 {
                f.concrete_webhook = true;
            } else if w.ends_with("telegram.org/bot") && digits_after(data, m.end(), wide) >= 8 {
                f.concrete_telegram = true;
            }
            if f.seen[i] {
                continue;
            }
            if ind.whole[i] {
                let step = if wide { 2 } else { 1 };
                let word = |p: usize| data[p].is_ascii_alphanumeric() && (!wide || data.get(p + 1) == Some(&0));
                if (m.start() >= step && word(m.start() - step)) || (m.end() < data.len() && word(m.end())) {
                    continue;
                }
            }
            f.seen[i] = true;
        }
        f
    }
    fn any(&self, ids: &[usize]) -> bool {
        ids.iter().any(|&i| self.seen[i])
    }
    fn first(&self, ids: &[usize]) -> Option<&'static str> {
        ids.iter().find(|&&i| self.seen[i]).map(|&i| indicators().words[i].as_str())
    }
    fn hits(&self, ids: &[usize]) -> Vec<&'static str> {
        ids.iter().filter(|&&i| self.seen[i]).map(|&i| indicators().words[i].as_str()).collect()
    }
}

#[derive(Default)]
struct Harm(Vec<CheatHarmReason>);
impl Harm {
    fn push(&mut self, cat: &str, summary: &str, evidence: String, sev: &str) {
        if !self.0.iter().any(|h| h.category == cat) {
            self.0.push(CheatHarmReason { category: cat.into(), summary: summary.into(), evidence, severity: sev.into() });
        }
    }
}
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
    pub verdict: ThreatVerdict,
    pub verdict_label: String,
    pub harm_reasons: Vec<CheatHarmReason>,
}

fn confidence_band(score: u8) -> String {
    match score {
        90..=100 => "Very High".to_string(),
        75..=89 => "High".to_string(),
        55..=74 => "Moderate".to_string(),
        _ => "Low".to_string(),
    }
}


fn norm_path(path: &Path) -> String {
    format!("\\{}", path.to_string_lossy().replace('/', "\\").to_ascii_lowercase().trim_start_matches('\\'))
}

fn ext_of(norm: &str) -> &str {
    let name = norm.rsplit('\\').next().unwrap_or("");
    name.rsplit_once('.').map(|(_, e)| e).unwrap_or("")
}

fn any_in(hay: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| hay.contains(n))
}

/// Places where scripts are ordinary library or web content.
fn is_library_location(norm: &str) -> bool {
    any_in(norm, &[
        "\\site-packages\\", "\\dist-packages\\", "\\node_modules\\", "\\__pycache__\\", "\\extensions\\",
        "\\wwwroot\\", "\\windowsapps\\", "\\windowspowershell\\v1.0\\modules\\", "\\powershell\\7\\modules\\",
        "\\solutionpackages\\", "\\resources\\app\\", "\\resources\\app.asar.unpacked\\", "\\code cache\\", "\\cache_data\\",
    ])
}

#[derive(Clone, Copy, PartialEq)]
enum FileClass { Pe, Script, Other }

fn classify_file(norm: &str, data: &[u8], is_pe: bool) -> FileClass {
    if is_pe {
        return FileClass::Pe;
    }
    if is_library_location(norm) {
        return FileClass::Other;
    }
    match ext_of(norm) {
        "ps1" | "psm1" | "bat" | "cmd" | "vbs" | "vbe" | "jse" | "wsf" | "wsh" | "hta" | "sct" | "lnk" | "au3" | "ahk" => FileClass::Script,
        // Large .js/.py files are nearly always web bundles or applications.
        "js" if data.len() <= 512 * 1024 => FileClass::Script,
        "py" | "pyw" if data.len() <= 1024 * 1024 => FileClass::Script,
        _ => FileClass::Other,
    }
}

/// Community rules additionally cover a few delivery formats.
fn community_rules_apply(class: FileClass, norm: &str, data: &[u8]) -> bool {
    if class != FileClass::Other {
        return true;
    }
    if is_library_location(norm) {
        return false;
    }
    match ext_of(norm) {
        "exe" | "dll" | "sys" | "scr" | "cpl" | "ocx" | "com" | "pif" | "msi" | "chm" | "one" | "rtf" | "doc" | "docm"
        | "xls" | "xlsm" | "xll" | "php" | "aspx" | "asp" | "jsp" | "jspx" | "reg" | "url" | "scf" | "inf" => true,
        "bin" | "dat" | "tmp" => data.len() <= 8 * 1024 * 1024 && !any_in(norm, &["\\cache", "\\user data\\", "\\ebwebview\\", "\\code cache"]),
        _ => false,
    }
}

fn path_words(norm: &str) -> Vec<&str> {
    norm.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).collect()
}

fn is_cheat_context(norm: &str) -> bool {
    let name = norm.rsplit('\\').next().unwrap_or("");
    any_in(name, &["injector", "cheat", "aimbot", "wallhack", "trainer", "spoofer", "kdmapper"])
        || path_words(norm).iter().any(|w| matches!(*w, "cheat" | "cheats" | "hacks" | "hack" | "aimbot" | "spoofer"))
}

fn is_game_context(norm: &str) -> bool {
    path_words(norm).iter().any(|w| matches!(*w, "minecraft" | "game" | "games" | "roblox" | "steamapps"))
}

fn is_crack_context(norm: &str) -> bool {
    path_words(norm).iter().any(|w| matches!(*w, "crack" | "cracked" | "cracks" | "keygen" | "keygenerator" | "kmsauto" | "kmspico" | "activator"))
}

fn is_risky_tool_name(norm: &str) -> bool {
    let name = norm.rsplit('\\').next().unwrap_or("");
    any_in(name, &["cloner", "grabber", "token login", "tokenlogin", "token_login", "nuker", "nitro gen", "nitro-gen", "nitro_gen", "stealer", "crypter", "selfbot", "self bot", "self_bot", "rat builder"])
}

fn is_odd_section(name: &str) -> bool {
    const STD: &[&str] = &[
        ".text", ".rdata", ".data", ".pdata", ".rsrc", ".reloc", ".idata", ".edata", ".bss", ".tls", ".crt",
        ".xdata", ".didat", ".gfids", ".00cfg", ".sdata", ".srdata", ".debug", ".ndata", ".itext", ".textbss",
        "code", "data", "bss", "text", ".init", ".orpc", ".rodata", ".buildid", ".detourc", ".detourd",
    ];
    let l = name.to_ascii_lowercase();
    !STD.contains(&l.as_str()) && !l.starts_with(".debug") && !l.starts_with('/')
}

/// True when the PE carries a version-info resource.
fn has_version_info(data: &[u8]) -> bool {
    let needle: Vec<u8> = "VS_VERSION_INFO".bytes().flat_map(|b| [b, 0]).collect();
    memchr::memmem::find(data, &needle).is_some()
}

/// Escalate a protected, anonymous executable sitting in a download or temp folder.
pub fn apply_context(hit: &mut AnalysisHit, path: &Path, data: &[u8], sig: &AuthenticodeInfo) {
    if hit.verdict != ThreatVerdict::Informational || sig.status != SignatureStatus::Unsigned {
        return;
    }
    let fam = hit.classification.family.clone().unwrap_or_default();
    if !any_in(&fam, &["VMProtect", "Themida", "Enigma", "Obsidium"]) {
        return;
    }
    let n = norm_path(path);
    if any_in(&n, &["\\downloads\\", "\\temp\\"]) && !has_version_info(data) {
        hit.verdict = ThreatVerdict::Suspicious;
        hit.verdict_label = format!("Suspicious ({})", fam);
        hit.description = format!("Heavily protected executable ({}) with no signature and no publisher or version information, found in a download or temp folder. Review before running.", fam);
        hit.classification.matched_indicators.push("Unsigned, no version information, located in Downloads or Temp".into());
    }
}

pub fn analyze_bytes(path: &Path, data: &[u8]) -> Option<AnalysisHit> {
    analyze_bytes_with_yara(path, data, None)
}

pub fn analyze_bytes_with_yara(path: &Path, data: &[u8], yara: Option<&YaraEngine>) -> Option<AnalysisHit> {
    analyze_in_context(path, path, data, yara)
}

/// Analyze bytes whose own name is 'path' but which live at 'location' (e.g. inside an archive).
pub fn analyze_in_context(path: &Path, location: &Path, data: &[u8], yara: Option<&YaraEngine>) -> Option<AnalysisHit> {
    if data.is_empty() {
        return None;
    }
    let norm = norm_path(path);
    let loc = if location == path { norm.clone() } else { format!("{}{}", norm_path(location), norm) };
    let pe_info = parse_pe(data);
    let is_pe = pe_info.is_some();
    let class = classify_file(&loc, data, is_pe);

    let strings = || {
        let s = &data[..data.len().min(2 * 1024 * 1024)];
        let mut v = extract_ascii_strings(s, 4, 4000);
        if is_pe {
            v.extend(extract_utf16le_strings(s, 4, 1500));
        }
        v
    };

    // =========================================================================
    // 1. EICAR Standard Antivirus Test Signature (100% deterministic test hit)
    // =========================================================================
    // Per the EICAR specification the test file starts with the signature and is at most 128 bytes.
    if data.len() <= 128 && data.starts_with(eicar_signature()) {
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
            extracted_strings: strings(),
            verdict: ThreatVerdict::Harmful,
            verdict_label: "Harmful (EICAR antivirus test file)".to_string(),
            harm_reasons: vec![CheatHarmReason {
                category: "known_malware".to_string(),
                summary: "EICAR antivirus test file".to_string(),
                evidence: "Matched EICAR standard anti-virus test signature".to_string(),
                severity: "harmful".to_string(),
            }],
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

    let mut strong = false; // evidence specific enough to survive a valid signature
    let mut weak_only = true; // every malicious contribution so far is circumstantial
    let heuristics = class != FileClass::Other;
    let facts = if heuristics {
        let body = &data[..data.len().min(6 * 1024 * 1024)];
        let mut facts = Facts::collect(body);
        if class == FileClass::Script && memchr::memmem::find(body, b"\\\\").is_some() {
            // Source code escapes backslashes in path literals.
            let unescaped = String::from_utf8_lossy(body).replace("\\\\", "\\");
            let more = Facts::collect(unescaped.as_bytes());
            facts.seen.iter_mut().zip(more.seen).for_each(|(a, b)| *a |= b);
        }
        facts
    } else {
        Facts { seen: vec![false; indicators().words.len()], concrete_webhook: false, concrete_telegram: false }
    };
    let f = &facts;
    let cheat_ctx = is_cheat_context(&loc);
    // A Java runtime's own libraries (e.g. attach.dll, which loads Java agents into a JVM)
    // legitimately use the remote-thread APIs; don't score them as injectors.
    let java_runtime_lib = is_pe && path.is_file() && crate::java_runtime::is_java_runtime_library(path, data);

    // --- A. Packer / Obfuscator Detection ---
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
            (".mpress1", "MPRESS", 55),
            (".mpress2", "MPRESS", 55),
            (".obsidiu", "Obsidium", 55),
        ];
        let mut packed_code = false;
        for sec in &pe.sections {
            let sec_low = sec.name.to_ascii_lowercase();
            for &(pat, fam, pts) in known_packers {
                if sec_low.starts_with(pat) {
                    pack_score += pts;
                    pack_family.get_or_insert_with(|| fam.to_string());
                    pack_indicators.push(format!("Known packer section '{}' ({}, entropy {:.2})", sec.name, fam, sec.entropy));
                }
            }
            // Compressed resources and data are normal; only packed code counts.
            if sec.is_executable() && sec.entropy >= 7.2 && sec.raw_size >= 4096 {
                packed_code = true;
                pack_indicators.push(format!("High Shannon entropy ({:.2}/8.0) in code section '{}'", sec.entropy, sec.name));
            }
        }
        if pack_family.is_none() {
            // VMProtect 3.x: original sections are emptied on disk and followed by
            // randomly named sections, one of which holds the encrypted payload.
            let emptied: Vec<&str> = pe.sections.iter()
                .filter(|s| s.raw_size == 0 && s.virtual_size > 0 && matches!(s.name.as_str(), ".text" | ".rdata" | ".data" | ".pdata"))
                .map(|s| s.name.as_str()).collect();
            let odd: Vec<&crate::pe::PeSection> = pe.sections.iter().filter(|s| is_odd_section(&s.name)).collect();
            let payload = odd.iter().filter(|s| s.raw_size >= 4096 && s.entropy >= 7.5 && s.is_executable())
                .max_by_key(|s| s.raw_size);
            if let (true, Some(big)) = (emptied.contains(&".text") && emptied.len() >= 2, payload) {
                pack_score += 80;
                pack_family = Some("VMProtect / Packed".to_string());
                pack_indicators = vec![
                    format!("Original sections are empty on disk ({})", emptied.join(", ")),
                    format!("Non-standard section names: {}", odd.iter().map(|s| s.name.as_str()).collect::<Vec<_>>().join(", ")),
                    format!("Encrypted payload in section '{}' ({:.1} MB, entropy {:.2}/8.0)", big.name, big.raw_size as f64 / 1048576.0, big.entropy),
                ];
                if pe.total_imported_functions <= 64 {
                    pack_indicators.push(format!("Unusually small import table ({} functions)", pe.total_imported_functions));
                }
            }
        }
        if pack_family.is_none() {
            let whole = if packed_code && !pe.is_dll && matches!(ext_of(&norm), "exe" | "scr" | "com" | "") { shannon_entropy(&data[..data.len().min(2 * 1024 * 1024)]) } else { 0.0 };
            if whole >= 7.2 {
                pack_score += 55;
                pack_family = Some("High-Entropy Packed PE".to_string());
                pack_indicators.push(format!("Whole-binary Shannon entropy {:.2}/8.0 indicates encrypted or packed code", whole));
            } else {
                pack_indicators.clear();
            }
        }
        if pack_score >= 50 {
            behavior_tags.push(BehaviorTag {
                tag: "packing_obfuscation",
                risk_points: 45,
                detail: format!("Binary uses packing/virtualization ({}) that conceals static code inspection", pack_family.as_deref().unwrap_or("High-Entropy Packer")),
            });
        }
    }

    // --- B. Cheat Loader / Game-Memory Injector Heuristics ---
    let has_open_proc = f.any(&[11] /* openprocess */);
    let has_write_mem = f.any(&[12, 13] /* writeprocessmemory|ntwritevirtualmemory */);
    let has_read_mem = f.any(&[14, 15] /* readprocessmemory|ntreadvirtualmemory */);
    let injection_chain = is_pe && has_open_proc && has_write_mem
        && f.any(&[16, 17] /* virtualallocex|ntallocatevirtualmemory */)
        && f.any(&[18, 19, 20] /* createremotethread|ntcreatethreadex|rtlcreateuserthread */);
    let partial_mem_access = is_pe && has_open_proc && (has_write_mem || has_read_mem);
    let matched_games = f.hits(&[21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32] /* ~cs2.exe|~csgo.exe|valorant-win64-shipping.exe|escapefromtarkov.exe|~aces.exe|fortniteclient-win64-shipping.exe|~r5apex.exe|rainbowsix.exe|easyanticheat|battleye|~vgk.sys|bedaisy.sys */);
    let loader_terms = f.hits(&[33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48] /* manualmap|manual_map|manual mapper|kdmapper|iqvw64e.sys|dll injector|inject_dll|cheat loader|aimbot|wallhack|esp_overlay|triggerbot|hw_spoofer|hwid spoofer|anticheat bypass|anti-cheat bypass */);
    let cheat_hint = !matched_games.is_empty() || !loader_terms.is_empty();
    let mut bare_injector = false;

    if is_pe || (heuristics && matches!(ext_of(&norm), "ahk" | "au3")) {
        if !loader_terms.is_empty() {
            cheat_score += (loader_terms.len() as u16 * 28).min(70);
            cheat_family = Some("Game Cheat Loader / Injector".to_string());
            cheat_indicators.push(format!("Cheat loader / bypass indicators: {}", loader_terms.join(", ")));
        }
        if !matched_games.is_empty() && (partial_mem_access || !loader_terms.is_empty()) {
            cheat_score += 35;
            cheat_indicators.push(format!("Targets game / anti-cheat processes: {}", matched_games.join(", ")));
        }
        if injection_chain && java_runtime_lib {
            // Recognized Java runtime library in a JDK/JRE layout: no injection scoring.
        } else if injection_chain {
            behavior_tags.push(BehaviorTag {
                tag: "process_injection",
                risk_points: 75,
                detail: "Full remote process injection API chain (OpenProcess -> VirtualAllocEx -> WriteProcessMemory -> CreateRemoteThread)".to_string(),
            });
            if cheat_hint || cheat_ctx || is_game_context(&loc) {
                cheat_score += if cheat_hint { 40 } else { 60 };
                cheat_family.get_or_insert_with(|| "Game Cheat Loader / Injector".to_string());
                cheat_indicators.push("Remote DLL injection chain in a game or cheat context".to_string());
            } else {
                // Debuggers, overlays and compatibility tools use the same APIs.
                bare_injector = true;
                mal_score += 25;
                mal_indicators.push("Remote process injection API chain (OpenProcess + VirtualAllocEx + WriteProcessMemory + CreateRemoteThread)".to_string());
                mal_family = Some("Process Injector / Trojan".to_string());
            }
        } else if partial_mem_access && cheat_hint && !java_runtime_lib {
            cheat_score += 25;
            cheat_indicators.push("Cross-process memory manipulation APIs (OpenProcess + Read/WriteProcessMemory)".to_string());
            behavior_tags.push(BehaviorTag { tag: "process_memory_tampering", risk_points: 55, detail: "Reads or writes another process's virtual memory".to_string() });
        }
        if cheat_ctx && pack_score >= 50 && cheat_score < 50 && pack_family.as_deref() != Some("High-Entropy Packed PE") {
            cheat_score = 60;
            cheat_family = Some(format!("Protected Cheat ({})", pack_family.as_deref().unwrap_or("packed")));
            cheat_indicators.push("Packed executable stored or named as a game cheat".to_string());
            cheat_indicators.extend(pack_indicators.iter().cloned());
        }
    }

    // --- C. Malicious combinations ---
    let mut harm = Harm::default();

    // ---- shared evidence ----
    let exfil_hook = f.any(&[49, 50, 51, 52, 53, 54] /* discord.com/api/webhooks/|discordapp.com/api/webhooks/|canary.discord.com/api/webhooks|ptb.discord.com/api/webhooks|discord.com/api/v9/webhooks/|discord.com/api/v10/webhooks/ */);
    let exfil_tg = f.any(&[55] /* api.telegram.org/bot */);
    let paste = f.first(&[56, 57, 58, 59, 60, 61, 62] /* pastebin.com/api/api_post|api.gofile.io/uploadfile|store1.gofile.io/uploadfile|gofile.io/uploadfile|transfer.sh/|hastebin.com/documents|api.anonfiles.com/upload */);
    let exfil = exfil_hook || exfil_tg;

    let discord_path = f.any(&[63, 64, 65, 66, 67, 68, 69] /* discord\local storage\leveldb|discord/local storage/leveldb|discordcanary\local storage\leveldb|discordptb\local storage\leveldb|lightcord\local storage\leveldb|discordcanary/local storage/leveldb|discordptb/local storage/leveldb */);
    let leveldb = discord_path || f.any(&[70, 71] /* local storage\leveldb|local storage/leveldb */);
    let tok_prefix = f.any(&[72] /* dqw4w9wgxcq: */);
    let tok_api = f.any(&[73, 74, 75, 76, 77] /* discord.com/api/v9/users/@me|discordapp.com/api/v9/users/@me|discord.com/api/v10/users/@me|discord.com/api/v8/users/@me|discordapp.com/api/v6/users/@me */);
    let tok_regex = f.any(&[0, 1, 2, 3] /* [\w-]{24}\.[\w-]{6}|[\w-]{24,26}\.[\w-]{6}|mfa\.[\w-]{84}|[\w-]{24}\.[\w-]{6}\.[\w-]{25,110} */);

    let dirs = f.hits(&[78, 79, 80, 81, 82, 83, 84, 85, 86, 87] /* chrome\user data|edge\user data|bravesoftware\brave-browser|opera software\opera stable|opera software\opera gx stable|firefox\profiles|yandexbrowser\user data|vivaldi\user data|chrome/user data|edge/user data */);
    let cred_db = f.first(&[88, 89, 90] /* login data|logins.json|key4.db */);
    let weak_db = f.first(&[91, 92, 93, 94] /* local state|web data|cookies.sqlite|\network\cookies */);
    let dpapi = f.any(&[4, 5, 6] /* cryptunprotectdata|protecteddata]::unprotect|win32_cryptunprotect */);
    let steal_sql = f.any(&[95, 96, 97, 98, 99] /* select origin_url, username_value, password_value|select action_url, username_value, password_value|password_value from logins|encrypted_value from cookies|select host_key, name, value, creation_utc */);
    let wallets = f.hits(&[100, 101, 102, 103, 104, 105, 106] /* wallet.dat|exodus.wallet|electrum\wallets|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|ethereum\keystore|atomic\local storage */);
    let tdata = f.any(&[107] /* telegram desktop\tdata */);

    let sensitive = discord_path || cred_db.is_some() || tok_prefix || steal_sql || !wallets.is_empty() || (leveldb && tok_api);

    // 1. Discord token theft
    let discord_theft = (discord_path && (tok_prefix || tok_api || tok_regex || exfil || (dpapi && cred_db.is_some())))
        || (tok_prefix && (leveldb || exfil || tok_api))
        || (tok_regex && (leveldb || tok_api || exfil));
    if discord_theft {
        let mut ev = Vec::new();
        if leveldb { ev.push("Discord Local Storage leveldb path"); }
        if tok_prefix || tok_api || tok_regex { ev.push("Discord token marker"); }
        if exfil { ev.push("exfiltration endpoint"); }
        if ev.len() < 2 { ev.push("credential decryption"); }
        harm.push("discord_token_theft", "steals Discord token", ev.join(" + "), "harmful");
    }

    // 2. Browser credential theft
    let browser_theft = (steal_sql && (dpapi || exfil || !dirs.is_empty()))
        || (cred_db.is_some() && !dirs.is_empty() && (dpapi || exfil || dirs.len() >= 2 || discord_path || !wallets.is_empty()))
        || (cred_db.is_some() && dpapi && (exfil || (weak_db.is_some() && (discord_path || !wallets.is_empty()))));
    if browser_theft {
        let mut ev = Vec::new();
        if let Some(d) = dirs.first() { ev.push(format!("browser profile '{}'", d)); }
        if let Some(d) = cred_db { ev.push(format!("credential store '{}'", d)); }
        if steal_sql { ev.push("credential extraction query".to_string()); }
        if dpapi { ev.push("DPAPI decryption".to_string()); }
        if exfil { ev.push("exfiltration endpoint".to_string()); }
        harm.push("browser_credential_theft", "steals browser passwords/cookies", ev.join(" + "), "harmful");
    }

    // 3. Exfiltration
    let theft_ctx = sensitive || (leveldb && dpapi) || (tdata && !wallets.is_empty()) || (dirs.len() >= 2 && weak_db.is_some());
    if exfil_hook {
        if theft_ctx {
            harm.push("webhook_exfil", "exfiltrates via Discord webhook", "Discord webhook endpoint paired with credential or token targets".into(), "harmful");
        } else if f.concrete_webhook {
            harm.push("webhook_exfil", "sends data to a Discord webhook", "Hard-coded Discord webhook URL with no credential targets".into(), "suspicious");
        }
    }
    if exfil_tg {
        if theft_ctx {
            harm.push("telegram_exfil", "exfiltrates via Telegram bot", "Telegram Bot API endpoint paired with credential or token targets".into(), "harmful");
        } else if f.concrete_telegram {
            harm.push("telegram_exfil", "sends data to a Telegram bot", "Hard-coded Telegram bot token with no credential targets".into(), "suspicious");
        }
    }
    if let Some(site) = paste {
        if discord_theft || browser_theft {
            harm.push("paste_exfil", "uploads data to paste/file-drop site", format!("Upload endpoint '{}' alongside credential theft", site), "harmful");
        } else if sensitive {
            harm.push("paste_exfil", "uploads data to paste/file-drop site", format!("Upload endpoint '{}'", site), "suspicious");
        }
    }

    // 4. RAT / stealer families and keyloggers
    let evasion = f.first(&[108, 109, 110, 111] /* add-mppreference -exclusionpath|add-mppreference -exclusionprocess|set-mppreference -disablerealtimemonitoring|set-mppreference -disableioavprotection */);
    let wipe = f.hits(&[112, 113, 114, 115, 116, 117] /* vssadmin delete shadows|vssadmin.exe delete shadows|wbadmin delete catalog|recoveryenabled no|wmic shadowcopy delete|bootstatuspolicy ignoreallfailures */);
    let ransom_note = f.first(&[118, 119, 120, 121, 122, 123] /* your files have been encrypted|all your files are encrypted|readme_decrypt|how_to_decrypt|how to decrypt files|files are encrypted with */);
    let persist = f.first(&[124, 125, 126, 127, 128] /* currentversion\run|schtasks /create|schtasks.exe /create|__eventfilter|start menu\programs\startup */);

    let fam = f.first(&[129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141] /* ~asyncrat|~quasarrat|~remcosrat|~njrat|~dcrat|~lummac2|~redlinestealer|~raccoonstealer|~vidarstealer|~stealc|~xworm|~warzonerat|~nanocore */);
    let keylog_api = f.any(&[142] /* setwindowshookex */) && f.any(&[143, 144, 145] /* getasynckeystate|getkeyboardstate|callnexthookex */);
    let keylog_word = f.any(&[146, 147, 148, 149, 150] /* ~keylogger|~keylog|keylog.txt|keystrokes.log|~keylogs */);
    let net_upload = exfil || f.any(&[151, 152, 153, 154, 155, 156] /* smtpclient|ftpwebrequest|uploadvalues|uploadstring|httpsendrequest|internetwritefile */);
    if let Some(fam) = fam.filter(|_| sensitive || exfil || evasion.is_some() || !wipe.is_empty() || keylog_word) {
        harm.push("rat_remote_access", "contains RAT/stealer payload", format!("Family marker '{}' with supporting malicious indicators", fam), "harmful");
    } else if is_pe && keylog_api && keylog_word && net_upload {
        harm.push("rat_remote_access", "keylogger with network exfiltration", "Keyboard hook APIs, keylogger markers and an upload channel".into(), "harmful");
    }

    // 5. Miners
    let stratum = f.any(&[157, 158, 159, 160] /* stratum+tcp://|stratum+ssl://|stratum+tls://|stratum2+tcp:// */);
    let miners = f.hits(&[161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172] /* ~xmrig|~randomx|~cryptonight|pool.supportxmr.com|~minexmr|nicehash.com|donate.v2.xmrig.com|--donate-level|xmrpool.eu|moneroocean.stream|c3pool.com|herominers.com */);
    if (stratum && !miners.is_empty()) || (miners.len() >= 3 && f.any(&[168, 167, 164, 170] /* --donate-level|donate.v2.xmrig.com|pool.supportxmr.com|moneroocean.stream */)) {
        harm.push("crypto_miner", "embeds a crypto miner", format!("{} with miner markers: {}", if stratum { "Stratum pool URL" } else { "Mining pool configuration" }, miners.join(", ")), "harmful");
    }

    // 6. Clippers
    let clip_rw = f.any(&[173] /* getclipboarddata */) && f.any(&[174] /* setclipboarddata */);
    let clip_watch = f.any(&[175, 176, 177] /* addclipboardformatlistener|setclipboardviewer|getclipboardsequencenumber */);
    let coins = f.hits(&[178, 179, 180, 181, 182, 183] /* ~bitcoin|~ethereum|~monero|~litecoin|~dogecoin|~trc20 */);
    let clip_word = f.any(&[184, 185, 186, 187] /* ~btcclipper|~coin_clipper|~cryptoclipper|~crypto_clipper */);
    let coin_regex = f.any(&[7, 8, 9, 10] /* (bc1||[13])[a-za-hj-np-z0-9]|[13][a-km-za-hj-np-z1-9]{25,34}|0x[a-fa-f0-9]{40}|4[0-9ab][1-9a-hj-np-km-z]{93} */);
    if is_pe && clip_rw && ((coin_regex && (clip_watch || clip_word || coins.len() >= 2)) || (clip_watch && clip_word && !coins.is_empty()) || (clip_watch && coins.len() >= 3)) {
        harm.push("crypto_clipper", "swaps crypto wallet addresses in clipboard", "Clipboard monitoring and rewriting combined with several wallet indicators".into(), "harmful");
    }

    // 7. Ransomware
    let wipe_n = wipe.len();
    let ransom = wipe_n >= 2 || (wipe_n == 1 && ransom_note.is_some());
    if ransom {
        let mut all = wipe.clone();
        all.extend(ransom_note);
        harm.push("ransomware_pattern", "ransomware / shadow-copy wiper pattern", format!("Matched: {}", all.join(", ")), "harmful");
    }

    // 8. Persistence
    if let Some(pm) = persist {
        harm.push("unnecessary_persistence", "adds startup persistence", format!("Persistence pattern '{}' (a cheat loader should not need auto-start)", pm), "suspicious");
    }

    macro_rules! flag {
        ($pts:expr, $is_strong:expr, $fam:expr, $ind:expr, $tag:expr, $risk:expr, $detail:expr) => {{
            mal_score += $pts;
            if $is_strong {
                weak_only = false;
            }
            if $is_strong || mal_family.is_none() || $pts >= 50 {
                mal_family = Some($fam.to_string());
            }
            if $pts >= 50 { mal_indicators.insert(0, String::from($ind)); } else { mal_indicators.push(String::from($ind)); }
            behavior_tags.push(BehaviorTag { tag: $tag, risk_points: $risk, detail: $detail.to_string() });
        }};
    }

    if (f.any(&[188, 189] /* sekurlsa::|lsadump:: */) && f.any(&[190, 191, 192] /* mimikatz|gentilkiwi|privilege::debug */))
        || (f.any(&[193] /* comsvcs.dll */) && f.any(&[194] /* minidump */) && f.any(&[195] /* lsass */))
    {
        flag!(70, true, "Credential / Token Stealer", "LSASS credential dumping pattern", "credential_theft", 85, "Dumps credentials from LSASS memory");
    }
    if ransom {
        flag!(70, true, "Ransomware / Destructive Payload", format!("Ransomware / shadow-copy destruction: {}", wipe.join(", ")), "destructive_ransomware", 95, "Attempts to delete Windows Volume Shadow Copies or disable recovery");
        strong = true;
    }
    if let Some(e) = evasion {
        flag!(50, false, "Defense Evasion", format!("Windows Defender tampering command: {}", e), "defense_evasion", 80, "Tampers with Windows Defender settings");
    }
    if persist.is_some() && (bare_injector || evasion.is_some()) {
        flag!(25, false, "Generic Malware / Trojan", "Autorun persistence alongside other risky behavior", "persistence", 55, "Configures autorun persistence");
    }

    if heuristics {
        let has_ps_hidden = f.any(&[196, 197] /* powershell|pwsh */) && f.any(&[198, 199, 200, 201, 202] /* -encodedcommand| -enc |-windowstyle hidden|-w hidden|-nop -w h */);
        let cradle = f.any(&[203, 204, 205] /* downloadstring|downloadfile|downloaddata */)
            && f.any(&[206, 207, 208, 209, 210, 211] /* invoke-expression|iex(|iex (|iex $|| iex|.invokescript( */)
            && (class == FileClass::Script || f.any(&[196, 212] /* powershell|net.webclient */));
        let rev_shell = f.any(&[213] /* net.sockets.tcpclient */) && f.any(&[214] /* getstream() */) && f.any(&[206, 215, 207] /* invoke-expression|iex $data|iex( */);
        if has_ps_hidden && cradle {
            flag!(78, true, "PowerShell Dropper / Cradle", "Hidden/encoded PowerShell download-and-execute cradle detected", "network_dropper", 85, "Downloads and executes remote payload via hidden PowerShell");
        } else if cradle {
            flag!(58, true, "Trojan Dropper", "PowerShell download-and-execute cradle detected", "network_dropper", 75, "Fetches remote payload from network and invokes local execution");
        }
        if rev_shell {
            flag!(75, true, "Reverse Shell Trojan", "TCP reverse shell socket + command execution pattern", "network_c2", 90, "Opens an interactive remote shell over a raw TCP socket");
        }
    }

    // Riskware: cracks and risky packed tools. Review-worthy, not confirmed malware.
    if is_pe {
        if is_crack_context(&loc) {
            flag!(55, false, "Riskware / Crack", "Executable named or stored as a software crack or key generator", "riskware", 55, "Cracks and key generators are a common carrier for malware");
        } else if is_risky_tool_name(&loc) && (pack_score >= 50 || shannon_entropy(&data[..data.len().min(2 * 1024 * 1024)]) >= 7.2) {
            flag!(55, false, "Riskware / Packed Tool", "Packed executable whose name suggests an account or token abuse tool", "riskware", 55, "Packed tool associated with account or token abuse");
        }
    }

    // --- D. Bundled & User YARA Rules ---
    let mut yara_rule_names: Vec<String> = Vec::new();
    let mut yara_harm: Vec<(String, String)> = Vec::new();
    let community_ok = community_rules_apply(class, &loc, data);
    if let Some(engine) = yara {
        let has_user_rules = engine.rules.len() > engine.bundled_rule_count;
        let hits = if heuristics || community_ok || has_user_rules { engine.scan_bytes(&data[..data.len().min(25 * 1024 * 1024)]) } else { Vec::new() };
        for ym in hits {
            if (ym.is_community && !community_ok) || (ym.is_bundled && !ym.is_community && !heuristics) {
                continue;
            }
            yara_rule_names.push(ym.rule_name.clone());
            if let Some(ref hc) = ym.harm_category {
                yara_harm.push((hc.clone(), ym.rule_name.clone()));
            }
            let indicator = match &ym.description {
                Some(d) => format!("YARA rule '{}': {}", ym.rule_name, d),
                None => format!("YARA rule '{}' matched ({})", ym.rule_name, ym.matched_strings.join(", ")),
            };
            let hint = ym.classification_hint.as_deref().unwrap_or("malicious").to_ascii_lowercase();
            if hint.contains("cheat") {
                cheat_score += 75;
                cheat_indicators.push(indicator);
                cheat_family.get_or_insert_with(|| format!("YARA: {}", ym.rule_name));
            } else if hint.contains("pack") || hint.contains("obfusc") {
                pack_score += 75;
                pack_indicators.push(indicator);
                pack_family.get_or_insert_with(|| format!("YARA: {}", ym.rule_name));
            } else {
                mal_score += 80;
                weak_only = false;
                if ym.is_community && ym.score >= 80 && ym.quality >= 80 {
                    strong = true;
                    behavior_tags.push(BehaviorTag { tag: FAMILY_TAG, risk_points: 80, detail: "High-confidence malware family signature".to_string() });
                }
                mal_indicators.insert(0, indicator);
                mal_family = Some(format!("YARA: {}", ym.rule_name));
            }
            if !ym.is_bundled {
                behavior_tags.push(BehaviorTag { tag: USER_RULE_TAG, risk_points: 72, detail: format!("Matched your YARA rule '{}'", ym.rule_name) });
            }
            behavior_tags.push(BehaviorTag { tag: "yara_rule_match", risk_points: 72, detail: format!("Matched YARA rule '{}'", ym.rule_name) });
        }
    }

    for (cat, rule_name) in &yara_harm {
        let (cat, summary) = match cat.as_str() {
            "discord_token_theft" => ("discord_token_theft", "steals Discord token"),
            "webhook_exfil" => ("webhook_exfil", "exfiltrates via Discord webhook"),
            "telegram_exfil" => ("telegram_exfil", "exfiltrates via Telegram bot"),
            "browser_credential_theft" => ("browser_credential_theft", "steals browser passwords/cookies"),
            "crypto_clipper" => ("crypto_clipper", "swaps crypto wallet addresses in clipboard"),
            "crypto_miner" => ("crypto_miner", "embeds a crypto miner"),
            "ransomware_pattern" => ("ransomware_pattern", "ransomware / shadow-copy wiper pattern"),
            "rat_stealer_family" => ("rat_remote_access", "contains RAT/stealer payload"),
            other => (other, "matched harmful YARA rule"),
        };
        harm.0.retain(|h| !(h.category == cat && h.severity != "harmful"));
        harm.push(cat, summary, format!("Matched Vigil YARA rule '{}'", rule_name), "harmful");
    }

    let mut harm_reasons = harm.0;
    let has_harmful_reason = harm_reasons.iter().any(|h| h.severity == "harmful");
    let has_suspicious_reason = harm_reasons.iter().any(|h| h.severity == "suspicious");
    if has_harmful_reason {
        mal_score += 75;
        weak_only = false;
        if harm_reasons.iter().filter(|h| h.severity == "harmful").count() >= 2 {
            strong = true;
        }
        for hr in harm_reasons.iter().filter(|h| h.severity == "harmful") {
            mal_indicators.push(format!("Cheat-harm check: {} ({})", hr.summary, hr.evidence));
            behavior_tags.push(BehaviorTag { tag: "cheat_harm_trait", risk_points: 88, detail: format!("Harmful trait: {} ({})", hr.summary, hr.evidence) });
            mal_family.get_or_insert_with(|| format!("Harmful Payload ({})", hr.summary));
        }
    } else if has_suspicious_reason && cheat_score >= 40 {
        for hr in &harm_reasons {
            cheat_indicators.push(format!("Suspicious trait: {} ({})", hr.summary, hr.evidence));
        }
    }
    if strong {
        behavior_tags.push(BehaviorTag { tag: STRONG_TAG, risk_points: 80, detail: "High-confidence or corroborated malicious evidence".to_string() });
    }

    // 3. Pick winning classification. Real malicious evidence outranks cheat and packer scores.
    const THRESHOLD: u16 = 50;
    let best = if mal_score >= THRESHOLD && (!weak_only || cheat_score < THRESHOLD || evasion.is_some()) {
        (ClassificationKind::Malicious, mal_score)
    } else if cheat_score >= THRESHOLD {
        (ClassificationKind::CheatLoader, cheat_score)
    } else if pack_score >= THRESHOLD {
        (ClassificationKind::ObfuscatedPacked, pack_score)
    } else {
        return None;
    };
    if best.0 != ClassificationKind::CheatLoader && !has_harmful_reason {
        harm_reasons.clear();
    }
    let extracted_strings = strings();

    let confidence = (best.1.min(99)) as u8;
    let primary_harm = harm_reasons
        .iter()
        .find(|h| h.severity == "harmful")
        .or_else(|| harm_reasons.first());

    let (family, indicators, description, verdict, verdict_label) = match best.0 {
        ClassificationKind::Malicious => {
            let fam = mal_family.clone().unwrap_or_else(|| "Generic Malware / Trojan".to_string());
            let vlabel = if let Some(ph) = primary_harm {
                format!("Harmful ({})", ph.summary)
            } else {
                format!("Harmful ({})", fam)
            };
            let desc = if cheat_score >= 45 && primary_harm.is_some() {
                format!(
                    "Cheat loader contains harmful payload — {} ({} indicator(s)).",
                    primary_harm.unwrap().summary,
                    mal_indicators.len()
                )
            } else {
                format!(
                    "Detected {} behavior with {} static indicator(s): {}.",
                    fam,
                    mal_indicators.len(),
                    mal_indicators.first().cloned().unwrap_or_default()
                )
            };
            if weak_only {
                (Some(fam.clone()), mal_indicators, desc, ThreatVerdict::Suspicious, format!("Suspicious ({})", fam))
            } else {
                (Some(fam), mal_indicators, desc, ThreatVerdict::Harmful, vlabel)
            }
        }
        ClassificationKind::CheatLoader => {
            let fam = cheat_family.clone().unwrap_or_else(|| "Cheat Loader / Injector".to_string());
            if has_harmful_reason {
                let ph = primary_harm.unwrap();
                let vlabel = format!("Harmful ({})", ph.summary);
                let desc = format!(
                    "Cheat loader exhibits harmful traits — {}: {}.",
                    ph.summary, ph.evidence
                );
                let mut all_ind = cheat_indicators;
                for hr in &harm_reasons {
                    all_ind.push(format!("Harmful: {} ({})", hr.summary, hr.evidence));
                }
                (Some(fam), all_ind, desc, ThreatVerdict::Harmful, vlabel)
            } else if has_suspicious_reason {
                let ph = primary_harm.unwrap();
                let vlabel = format!("Suspicious ({})", ph.summary);
                let desc = format!(
                    "Cheat loader with suspicious trait ({}) — review before allowing.",
                    ph.summary
                );
                (Some(fam), cheat_indicators, desc, ThreatVerdict::Suspicious, vlabel)
            } else {
                let desc = format!(
                    "Plain cheat / game loader ({}) with no harmful traits detected. Safe to Mark safe and watch with Sentry.",
                    fam
                );
                (
                    Some(fam),
                    cheat_indicators,
                    desc,
                    ThreatVerdict::CleanCheat,
                    "Cheat, looks clean".to_string(),
                )
            }
        }
        ClassificationKind::ObfuscatedPacked => {
            let fam = pack_family.clone().unwrap_or_else(|| "Packed / Obfuscated Binary".to_string());
            if has_harmful_reason {
                let ph = primary_harm.unwrap();
                let vlabel = format!("Harmful ({})", ph.summary);
                let desc = format!("Packed binary ({}) contains harmful trait: {}.", fam, ph.summary);
                (Some(fam), pack_indicators, desc, ThreatVerdict::Harmful, vlabel)
            } else {
                let desc = format!(
                    "Packed or obfuscated binary ({}) with no harmful traits detected. Packing alone is common in commercial apps and game cheats.",
                    fam
                );
                (
                    Some(fam),
                    pack_indicators,
                    desc,
                    ThreatVerdict::Informational,
                    "Packed (no harmful traits)".to_string(),
                )
            }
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
        verdict,
        verdict_label,
        harm_reasons,
    })
}

const STRONG_TAG: &str = "strong_evidence";
const FAMILY_TAG: &str = "family_signature";
const USER_RULE_TAG: &str = "user_yara_rule";

/// Install locations where a validly signed binary is expected.
pub fn is_known_good_location(path: &Path) -> bool {
    let n = norm_path(path);
    if any_in(&n, &["\\temp\\", "\\downloads\\", "\\users\\public\\", "\\windows\\tasks\\", "\\..\\"]) {
        return false;
    }
    let rest = n.get(3..).unwrap_or("");
    rest.starts_with("\\windows\\")
        || rest.starts_with("\\program files\\")
        || rest.starts_with("\\program files (x86)\\")
        || rest.starts_with("\\programdata\\")
        || any_in(&n, &["\\appdata\\local\\", "\\appdata\\roaming\\", "\\steamapps\\common\\", "\\windowsapps\\"])
}

/// Whether a detection should survive what is known about the file's signature.
/// Callers must not apply this to known-malware hash hits.
pub fn survives_trust(hit: &AnalysisHit, path: &Path, sig: &AuthenticodeInfo) -> bool {
    let tagged = |t: &str| hit.behavior_tags.iter().any(|b| b.tag == t);
    if tagged(USER_RULE_TAG) || tagged("known_malware_signature") || tagged("known_malware_hash") {
        return true;
    }
    match sig.status {
        SignatureStatus::Trusted => {
            if hit.verdict != ThreatVerdict::Harmful || !tagged(STRONG_TAG) {
                return false;
            }
            let signer = sig.signer.as_deref().unwrap_or("").to_ascii_lowercase();
            let platform_vendor = signer.contains("o=microsoft corporation") || signer.starts_with("microsoft ");
            // In install locations only a high-confidence family signature still counts.
            if platform_vendor || is_known_good_location(path) {
                return !platform_vendor && tagged(FAMILY_TAG);
            }
            true
        }
        // An unverified certificate (archive members) only silences circumstantial findings.
        SignatureStatus::SignedUnverified => hit.verdict == ThreatVerdict::Harmful,
        _ => true,
    }
}
