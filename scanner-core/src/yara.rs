//! Built-in YARA rule engine (pure Rust, zero C dependencies).
//! Loads Vigil's bundled GPL-3.0-compatible community YARA rules (curated from YARA-Forge Core)
//! plus Vigil's first-party cheat-harm YARA rules, alongside any user-configured rule folders.
//!
//! Supported subset:
//! - Rule syntax: 'rule <Name> [: TAG ...] { meta: ... strings: ... condition: ... }'
//! - Strings:
//!   - Text: '$a = "text" nocase wide ascii fullword'
//!   - Hex bytes with wildcards: '$b = { 4D 5A ?? 00 }'
//!   - Regex: '$c = /pattern/i'
//! - Conditions:
//!   - 'any of them', 'all of them', 'N of them'
//!   - 'any of ($prefix*)', 'all of ($prefix*)', 'N of ($prefix*)', 'N of ($a, $b, ...)'
//!   - String identifiers ('$a'), boolean 'and', 'or', 'not', parentheses
//!   - 'filesize < N [KB|MB]', 'filesize > N [KB|MB]'
//!   - 'uint16(offset) == 0x5A4D', 'uint32(offset) == 0x...'

use crate::yara_cond::{self, Cond};
use crate::models::{YaraLoadError, YaraRuleSummary, YaraStatusReport};
use regex::Regex;
use std::borrow::Cow;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub const YARA_SUPPORTED_SUBSET: &str = "Built-in YARA engine: text strings (nocase/wide/ascii/fullword), hex patterns with ?? wildcards, regex /.../i, conditions: any/all/N of them or ($prefix*), $id, and/or/not, parentheses, filesize (< / > KB/MB), uint16/uint32(off) == 0x...";

const BUNDLED_CHEAT_HARM_YAR_GZ: &[u8] = include_bytes!("../data/vigil_cheat_harm.yar.gz");
const BUNDLED_COMMUNITY_YAR_GZ: &[u8] = include_bytes!("../data/community_rules.yar.gz");

fn gunzip_to_string(gz_bytes: &[u8]) -> String {
    use std::io::Read;
    let mut decoder = flate2::read::GzDecoder::new(gz_bytes);
    let mut out = String::new();
    let _ = decoder.read_to_string(&mut out);
    out
}

#[derive(Debug, Clone)]
enum YaraPattern {
    Text {
        raw: String,
        raw_lower: Vec<u8>,
        wide_exact: Vec<u8>,
        nocase: bool,
        ascii: bool,
        wide: bool,
        fullword: bool,
    },
    Hex(Vec<Option<u8>>),
    Regex(Regex),
}

#[derive(Debug, Clone)]
pub struct YaraRule {
    pub name: String,
    pub file_path: String,
    pub description: Option<String>,
    pub classification_hint: Option<String>,
    pub harm_category: Option<String>,
    pub is_bundled: bool,
    /// YARA-Forge confidence score (0 when absent).
    pub score: u8,
    pub quality: u8,
    tags: String,
    /// Curated community rule (subject to file-type and trust gating).
    pub is_community: bool,
    requires_mz_header: bool,
    max_filesize: Option<u64>,
    has_regex: bool,
    strings: Vec<(String, YaraPattern)>,
    condition: Cond,
}

#[derive(Debug, Clone)]
pub struct YaraMatch {
    pub rule_name: String,
    pub description: Option<String>,
    pub classification_hint: Option<String>,
    pub harm_category: Option<String>,
    pub matched_strings: Vec<String>,
    pub is_bundled: bool,
    pub is_community: bool,
    pub score: u8,
    pub quality: u8,
}

#[derive(Debug, Clone, Default)]
pub struct YaraEngine {
    pub rules: Vec<YaraRule>,
    pub errors: Vec<YaraLoadError>,
    pub folders: Vec<String>,
    pub bundled_rule_count: usize,
    pub user_rule_count: usize,
    pub skipped_bundled_count: usize,
    index: std::sync::OnceLock<std::sync::Arc<MatchIndex>>,
}

impl YaraEngine {
    /// Load ONLY user folders (preserves backwards compatibility for folder-specific tests).
    pub fn load_from_folders(folders: &[String]) -> Self {
        let mut engine = YaraEngine {
            rules: Vec::new(),
            errors: Vec::new(),
            folders: folders.to_vec(),
            bundled_rule_count: 0,
            user_rule_count: 0,
            skipped_bundled_count: 0,
            index: std::sync::OnceLock::new(),
        };
        engine.append_user_folders(folders);
        engine
    }

    /// Shared engine for repeated use. Bundled rules are parsed once per process; the
    /// combined engine is rebuilt only when user folders or their rule files change.
    pub fn shared(folders: &[String]) -> std::sync::Arc<Self> {
        use crate::cache::{file_stamp, FileStamp, KeyedCache};
        type Key = (Vec<(String, bool)>, Vec<FileStamp>);
        static CACHE: KeyedCache<Key, YaraEngine> = KeyedCache::new();
        let mut key: Key = (Vec::new(), Vec::new());
        for folder in folders {
            let root = PathBuf::from(folder);
            let exists = root.exists();
            key.0.push((folder.clone(), exists));
            if !exists {
                continue;
            }
            for entry in WalkDir::new(&root).max_depth(4).into_iter().flatten() {
                let is_rule = entry
                    .path()
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| matches!(e.to_ascii_lowercase().as_str(), "yar" | "yara"))
                    .unwrap_or(false);
                if is_rule && entry.file_type().is_file() {
                    if let Some(stamp) = file_stamp(entry.path()) {
                        key.1.push(stamp);
                    }
                }
            }
        }
        CACHE.get_or_load(key, || Self::load_with_bundled(folders))
    }

    /// Load Vigil's bundled cheat-harm + GPL-3.0-compatible community YARA rules PLUS user folders.
    pub fn load_with_bundled(folders: &[String]) -> Self {
        static BUNDLED: std::sync::OnceLock<YaraEngine> = std::sync::OnceLock::new();
        let mut engine = BUNDLED.get_or_init(Self::parse_bundled).clone();
        engine.folders = folders.to_vec();
        if !folders.is_empty() {
            engine.append_user_folders(folders);
            engine.index = std::sync::OnceLock::new();
        }
        engine.match_index();
        engine
    }

    fn parse_bundled() -> Self {
        let mut engine = YaraEngine {
            rules: Vec::new(),
            errors: Vec::new(),
            folders: Vec::new(),
            bundled_rule_count: 0,
            user_rule_count: 0,
            skipped_bundled_count: 0,
            index: std::sync::OnceLock::new(),
        };

        let cheat_src = gunzip_to_string(BUNDLED_CHEAT_HARM_YAR_GZ);
        let (mut cheat_rules, cheat_skipped) =
            parse_yara_source_tolerant(&cheat_src, "bundled:vigil_cheat_harm.yar", true);
        engine.bundled_rule_count += cheat_rules.len();
        engine.skipped_bundled_count += cheat_skipped;
        engine.rules.append(&mut cheat_rules);

        let comm_src = gunzip_to_string(BUNDLED_COMMUNITY_YAR_GZ);
        let (mut comm_rules, mut comm_skipped) =
            parse_yara_source_tolerant(&comm_src, "bundled:community_rules.yar", true);
        let before = comm_rules.len();
        comm_rules.retain(|r| community_rule_rejection(r).is_none());
        comm_skipped += before - comm_rules.len();
        for r in &mut comm_rules {
            r.is_community = true;
        }
        engine.bundled_rule_count += comm_rules.len();
        engine.skipped_bundled_count += comm_skipped;
        engine.rules.append(&mut comm_rules);
        engine
    }

    fn append_user_folders(&mut self, folders: &[String]) {
        for folder in folders {
            let root = PathBuf::from(folder);
            if !root.exists() {
                self.errors.push(YaraLoadError {
                    file_path: folder.clone(),
                    error: "Rule folder does not exist".to_string(),
                });
                continue;
            }
            for entry in WalkDir::new(&root).max_depth(4).into_iter().flatten() {
                if !entry.file_type().is_file() {
                    continue;
                }
                let ext = entry
                    .path()
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|s| s.to_ascii_lowercase());
                if !matches!(ext.as_deref(), Some("yar" | "yara")) {
                    continue;
                }
                let path_str = entry.path().to_string_lossy().to_string();
                match fs::read_to_string(entry.path()) {
                    Ok(content) => match parse_rules(&content, &path_str, false) {
                        Ok((mut parsed, failed)) => {
                            self.user_rule_count += parsed.len();
                            self.rules.append(&mut parsed);
                            for e in failed {
                                self.errors.push(YaraLoadError {
                                    file_path: path_str.clone(),
                                    error: format!("Skipped rule that can't be evaluated: {}", e),
                                });
                            }
                        }
                        Err(e) => self.errors.push(YaraLoadError {
                            file_path: path_str,
                            error: e,
                        }),
                    },
                    Err(e) => self.errors.push(YaraLoadError {
                        file_path: path_str,
                        error: format!("Failed to read file: {}", e),
                    }),
                }
            }
        }
    }

    pub fn status_report(&self) -> YaraStatusReport {
        let mut summaries = Vec::new();
        let mut bundled_shown = 0usize;
        for r in &self.rules {
            if !r.is_bundled || bundled_shown < 50 {
                if r.is_bundled {
                    bundled_shown += 1;
                }
                summaries.push(YaraRuleSummary {
                    name: r.name.clone(),
                    file_path: r.file_path.clone(),
                    description: r.description.clone(),
                    classification_hint: r.classification_hint.clone(),
                    string_count: r.strings.len(),
                });
            }
        }

        YaraStatusReport {
            folders: self.folders.clone(),
            loaded_rules: summaries,
            errors: self.errors.clone(),
            supported_subset: YARA_SUPPORTED_SUBSET.to_string(),
            bundled_rule_count: self.bundled_rule_count,
            user_rule_count: self.user_rule_count,
            skipped_bundled_count: self.skipped_bundled_count,
        }
    }

    fn match_index(&self) -> &MatchIndex {
        self.index
            .get_or_init(|| std::sync::Arc::new(MatchIndex::build(&self.rules)))
    }

    /// Find every rule matching data. All literal strings are searched in a single
    /// Aho-Corasick pass; results are identical to evaluating each rule separately.
    pub fn scan_bytes(&self, data: &[u8]) -> Vec<YaraMatch> {
        let idx = self.match_index();
        let ac = match &idx.ac {
            Some(ac) if idx.rule_offsets.len() == self.rules.len() => ac,
            _ => return self.scan_bytes_naive(data),
        };
        let is_mz = data.len() >= 2 && data[0] == b'M' && data[1] == b'Z';
        let file_len = data.len() as u64;
        let eligible = |r: &YaraRule| {
            !(r.requires_mz_header && !is_mz) && !r.max_filesize.map(|m| file_len >= m).unwrap_or(false)
        };

        let mut found = vec![false; idx.total_strings];
        let mut touched = vec![false; self.rules.len()];
        for m in ac.find_overlapping_iter(data) {
            for atom in &idx.atoms[m.pattern().as_usize()] {
                let slot = idx.rule_offsets[atom.rule] + atom.string;
                if found[slot] {
                    continue;
                }
                let rule = &self.rules[atom.rule];
                if eligible(rule) && atom.verify(&rule.strings[atom.string].1, data, m.start()) {
                    found[slot] = true;
                    touched[atom.rule] = true;
                }
            }
        }

        let mut hits = Vec::new();
        let mut lossy: Option<Cow<'_, str>> = None;
        for (ri, rule) in self.rules.iter().enumerate() {
            if !touched[ri] && !idx.always[ri] {
                continue;
            }
            if !eligible(rule) {
                continue;
            }
            if rule.has_regex && lossy.is_none() {
                lossy = Some(String::from_utf8_lossy(data));
            }
            let base = idx.rule_offsets[ri];
            let hit = rule.evaluate_with(data, |si, pat| match pat {
                YaraPattern::Regex(re) => lossy.as_deref().map(|t| re.is_match(t)).unwrap_or(false),
                YaraPattern::Hex(seq) if seq.iter().all(|b| b.is_none()) => contains_hex_pattern(data, seq),
                _ => found[base + si],
            });
            if let Some(h) = hit {
                hits.push(h);
            }
        }
        hits
    }

    /// Reference implementation: evaluates every rule independently.
    fn scan_bytes_naive(&self, data: &[u8]) -> Vec<YaraMatch> {
        let mut hits = Vec::new();
        let is_mz = data.len() >= 2 && data[0] == b'M' && data[1] == b'Z';
        let file_len = data.len() as u64;
        let mut text_lossy_cache: Option<Cow<'_, str>> = None;

        for rule in &self.rules {
            if rule.requires_mz_header && !is_mz {
                continue;
            }
            if let Some(max_sz) = rule.max_filesize {
                if file_len >= max_sz {
                    continue;
                }
            }
            if rule.has_regex && text_lossy_cache.is_none() {
                text_lossy_cache = Some(String::from_utf8_lossy(data));
            }
            let lossy_ref = text_lossy_cache.as_deref();
            if let Some(m) = rule.evaluate(data, lossy_ref) {
                hits.push(m);
            }
        }
        hits
    }
}

fn strip_comments(src: &str) -> String {
    let mut out: Vec<u8> = Vec::with_capacity(src.len());
    let bytes = src.as_bytes();
    let mut i = 0;
    let mut in_quote = false;
    while i < bytes.len() {
        let c = bytes[i];
        if in_quote {
            out.push(c);
            if c == b'\\' && i + 1 < bytes.len() {
                out.push(bytes[i + 1]);
                i += 2;
                continue;
            }
            if c == b'"' || c == b'\n' {
                in_quote = false;
            }
            i += 1;
            continue;
        }
        if c == b'"' {
            in_quote = true;
        } else if c == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        } else if c == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        out.push(c);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse every rule block, returning the usable rules and the reasons others were rejected.
fn parse_rules(src: &str, file_path: &str, is_bundled: bool) -> Result<(Vec<YaraRule>, Vec<String>), String> {
    let clean = strip_comments(src);
    let rule_re = Regex::new(
        r"(?s)((?:(?:private|global)\s+)*)\brule\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^{]*)?\{(.*?)\n\s*\}",
    )
    .map_err(|e| e.to_string())?;
    let mut rules = Vec::new();
    let mut failed = Vec::new();
    for cap in rule_re.captures_iter(&clean) {
        let name = &cap[2];
        if !cap[1].trim().is_empty() {
            failed.push(format!("Rule '{}': private/global rules are not supported", name));
            continue;
        }
        match parse_single_rule(name, &cap[3], file_path, is_bundled) {
            Ok(rule) => rules.push(rule),
            Err(e) => failed.push(e),
        }
    }
    if rules.is_empty() && failed.is_empty() && !clean.trim().is_empty() {
        return Err("No valid YARA rule blocks found (expected 'rule Name { ... }')".to_string());
    }
    Ok((rules, failed))
}

pub fn parse_yara_source(src: &str, file_path: &str) -> Result<Vec<YaraRule>, String> {
    let (rules, failed) = parse_rules(src, file_path, false)?;
    match failed.into_iter().next() {
        Some(e) => Err(e),
        None => Ok(rules),
    }
}

pub fn parse_yara_source_tolerant(
    src: &str,
    file_path: &str,
    is_bundled: bool,
) -> (Vec<YaraRule>, usize) {
    match parse_rules(src, file_path, is_bundled) {
        Ok((rules, failed)) => (rules, failed.len()),
        Err(_) => (Vec::new(), 0),
    }
}

const MIN_COMMUNITY_SCORE: u8 = 70;
const MIN_COMMUNITY_QUALITY: u8 = 70;
/// A rule that can fire on one literal shorter than this is too weak to ship.
const MIN_SINGLE_LITERAL: usize = 12;

/// Community rules whose strings are ordinary WMI/registry lookups used by legitimate software.
const NOISY_COMMUNITY_RULES: &[&str] = &[
    "SEKOIA_Rat_Win_Reverserat",
    "TELEKOM_SECURITY_Get_Windows_Proxy_Configuration",
];

/// Why a bundled community rule is left out, if it is.
fn community_rule_rejection(r: &YaraRule) -> Option<&'static str> {
    if r.score < MIN_COMMUNITY_SCORE || r.quality < MIN_COMMUNITY_QUALITY {
        return Some("missing or low score/quality metadata");
    }
    if NOISY_COMMUNITY_RULES.contains(&r.name.as_str()) {
        return Some("known noisy rule");
    }
    let tags: Vec<String> = r.tags.split(',').map(|t| t.trim().to_ascii_uppercase()).filter(|t| !t.is_empty()).collect();
    let has_tag = |t: &str| tags.iter().any(|x| x == t);
    if has_tag("LOG") || has_tag("HACKTOOL") || has_tag("CAPABILITY") || has_tag("ARTIFACT") {
        return Some("non-detection tag");
    }
    if has_tag("MEMORY") && !has_tag("FILE") {
        return Some("memory-only rule");
    }
    let low = r.name.to_ascii_lowercase();
    let parts: Vec<&str> = low.split('_').collect();
    let noisy = [
        "susp", "suspicious", "generic", "gen", "hunting", "hunt", "indicator", "indicators", "pua",
        "hacktool", "tool", "informational", "log", "logs", "vuln", "memoryonly", "general", "possible",
    ];
    if parts.iter().any(|p| noisy.contains(p)) {
        return Some("heuristic, tool or hunting rule");
    }
    if parts.contains(&"hktl") && !low.contains("cobaltstrike") {
        return Some("hack tool rule");
    }
    if parts.iter().any(|p| matches!(*p, "linux" | "lnx" | "lin" | "macos" | "mac" | "elf" | "apk" | "android")) {
        return Some("non-Windows rule");
    }
    if r.condition.may_match_empty() {
        return Some("can match without any string");
    }
    let lens: Vec<usize> = r
        .strings
        .iter()
        .map(|(_, p)| match p {
            YaraPattern::Text { raw, .. } => raw.len(),
            YaraPattern::Hex(h) => h.iter().flatten().count(),
            YaraPattern::Regex(_) => 0,
        })
        .collect();
    if r.condition.weakest_single(&lens).is_some_and(|n| n < MIN_SINGLE_LITERAL) {
        return Some("fires on a single short string");
    }
    None
}

fn parse_single_rule(
    name: &str,
    body: &str,
    file_path: &str,
    is_bundled: bool,
) -> Result<YaraRule, String> {
    let mut section = "";
    let mut meta_lines = Vec::new();
    let mut string_lines = Vec::new();
    let mut cond_lines = Vec::new();

    for raw_line in body.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line == "meta:" {
            section = "meta";
            continue;
        } else if line == "strings:" {
            section = "strings";
            continue;
        } else if line == "condition:" {
            section = "condition";
            continue;
        }
        match section {
            "meta" => meta_lines.push(line.to_string()),
            "strings" => string_lines.push(line.to_string()),
            "condition" => cond_lines.push(line.to_string()),
            _ => {}
        }
    }

    if cond_lines.is_empty() {
        return Err(format!("Rule '{}' is missing a 'condition:' section", name));
    }

    let mut description = None;
    let mut classification_hint = None;
    let mut harm_category = None;
    let meta_re = Regex::new(r#"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"]*)""#).unwrap();
    for line in &meta_lines {
        if let Some(c) = meta_re.captures(line) {
            let k = c[1].to_ascii_lowercase();
            let v = c[2].to_string();
            if k == "description" || k == "desc" {
                description = Some(v);
            } else if k == "classification" || k == "category" {
                classification_hint = Some(v);
            } else if k == "harm_category" {
                harm_category = Some(v);
            }
        }
    }

    let (mut score, mut quality, mut tags) = (0u8, 0u8, String::new());
    for line in &meta_lines {
        if let Some((k, v)) = line.split_once('=') {
            let v = v.trim().trim_matches('"');
            match k.trim() {
                "score" => score = v.parse::<u32>().unwrap_or(0).min(100) as u8,
                "quality" => quality = v.parse::<u32>().unwrap_or(0).min(100) as u8,
                "tags" => tags = v.to_string(),
                _ => {}
            }
        }
    }

    let mut strings: Vec<(String, YaraPattern)> = Vec::new();
    let mut has_regex = false;
    for line in &string_lines {
        let (mut id, pat) = parse_string_def(line)?.ok_or_else(|| {
            format!("Rule '{}': unsupported multi-line string definition", name)
        })?;
        if matches!(pat, YaraPattern::Regex(_)) {
            has_regex = true;
        }
        // Anonymous '$' strings each need their own identity.
        if id == "$" {
            id = format!("$#{}", strings.len());
        } else if strings.iter().any(|(o, _)| *o == id) {
            return Err(format!("Rule '{}': duplicate string '{}'", name, id));
        }
        strings.push((id, pat));
    }

    let ids: Vec<String> = strings.iter().map(|(i, _)| i.clone()).collect();
    let condition = yara_cond::compile(&cond_lines.join(" "), &ids)
        .map_err(|e| format!("Rule '{}': {}", name, e))?;
    let (mut requires_mz_header, mut max_filesize) = (false, None);
    condition.preconditions(&mut requires_mz_header, &mut max_filesize);

    Ok(YaraRule {
        name: name.to_string(),
        file_path: file_path.to_string(),
        description,
        classification_hint,
        harm_category,
        is_bundled,
        score,
        quality,
        tags,
        is_community: false,
        requires_mz_header,
        max_filesize,
        has_regex,
        strings,
        condition,
    })
}

fn parse_string_def(line: &str) -> Result<Option<(String, YaraPattern)>, String> {
    if !line.starts_with('$') {
        return Ok(None);
    }
    let eq_pos = line
        .find('=')
        .ok_or_else(|| format!("Invalid string definition: {}", line))?;
    let id = line[..eq_pos].trim().to_string();
    let rhs = line[eq_pos + 1..].trim();

    if rhs.starts_with('"') {
        let bytes = rhs.as_bytes();
        let mut val: Vec<u8> = Vec::new();
        let mut i = 1;
        loop {
            match bytes.get(i) {
                None => return Err(format!("Unterminated string literal in {}", line)),
                Some(b'"') => break,
                Some(b'\\') => {
                    let e = *bytes.get(i + 1).ok_or_else(|| format!("Bad escape in {}", line))?;
                    i += 2;
                    match e {
                        b'n' => val.push(b'\n'),
                        b'r' => val.push(b'\r'),
                        b't' => val.push(b'\t'),
                        b'\\' | b'"' => val.push(e),
                        b'x' => {
                            let h = rhs.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok());
                            val.push(h.ok_or_else(|| format!("Bad hex escape in {}", line))?);
                            i += 2;
                        }
                        _ => return Err(format!("Unsupported escape in {}", line)),
                    }
                }
                Some(&b) => {
                    val.push(b);
                    i += 1;
                }
            }
        }
        if val.is_empty() {
            return Err(format!("Empty string in {}", line));
        }
        let raw = String::from_utf8(val).map_err(|_| format!("Unsupported binary escape in {}", line))?;
        let mods = rhs[i + 1..].to_ascii_lowercase();
        let (mut nocase, mut wide, mut has_ascii, mut fullword) = (false, false, false, false);
        for m in mods.split_whitespace() {
            match m {
                "nocase" => nocase = true,
                "wide" => wide = true,
                "ascii" => has_ascii = true,
                "fullword" => fullword = true,
                "private" => {}
                _ => return Err(format!("Unsupported string modifier '{}' in {}", m, line)),
            }
        }
        let ascii = has_ascii || !wide;
        let raw_lower: Vec<u8> = raw.bytes().map(|b| b.to_ascii_lowercase()).collect();
        let wide_exact: Vec<u8> = raw.bytes().flat_map(|b| [b, 0u8]).collect();
        return Ok(Some((
            id,
            YaraPattern::Text {
                raw,
                raw_lower,
                wide_exact,
                nocase,
                ascii,
                wide,
                fullword,
            },
        )));
    }

    if rhs.starts_with('{') {
        let close = rhs
            .find('}')
            .ok_or_else(|| format!("Unterminated hex pattern in {}", line))?;
        let inner = rhs[1..close].trim();
        let mut bytes = Vec::new();
        for tok in inner.split_whitespace() {
            if tok == "??" {
                bytes.push(None);
            } else if tok.len() != 2 {
                return Err(format!("Unsupported hex token '{}' in {}", tok, line));
            } else {
                let b = u8::from_str_radix(tok, 16)
                    .map_err(|_| format!("Invalid hex byte '{}' in {}", tok, line))?;
                bytes.push(Some(b));
            }
        }
        if !rhs[close + 1..].trim().is_empty() || bytes.is_empty() {
            return Err(format!("Unsupported hex pattern in {}", line));
        }
        return Ok(Some((id, YaraPattern::Hex(bytes))));
    }

    if rhs.starts_with('/') {
        let last_slash = rhs[1..]
            .rfind('/')
            .map(|p| p + 1)
            .ok_or_else(|| format!("Unterminated regex in {}", line))?;
        let pat_str = &rhs[1..last_slash];
        let flags = rhs[last_slash + 1..].trim();
        let mut fl = String::new();
        let letters: String = flags.chars().take_while(|c| !c.is_whitespace()).collect();
        for f in letters.chars() {
            if f != 'i' && f != 's' {
                return Err(format!("Unsupported regex flag in {}", line));
            }
            fl.push(f);
        }
        for m in flags[letters.len()..].split_whitespace() {
            match m {
                "nocase" => fl.push('i'),
                "ascii" | "private" => {}
                _ => return Err(format!("Unsupported regex modifier '{}' in {}", m, line)),
            }
        }
        let final_pat = if fl.is_empty() { pat_str.to_string() } else { format!("(?{}){}", fl, pat_str) };
        let re = Regex::new(&final_pat).map_err(|e| format!("Invalid regex in {}: {}", line, e))?;
        return Ok(Some((id, YaraPattern::Regex(re))));
    }

    Err(format!("Unsupported YARA string syntax: {}", line))
}

impl YaraRule {
    fn evaluate(&self, data: &[u8], text_lossy: Option<&str>) -> Option<YaraMatch> {
        self.evaluate_with(data, |_, pat| {
            match pat {
                YaraPattern::Text {
                    raw,
                    raw_lower,
                    wide_exact,
                    nocase,
                    ascii,
                    wide,
                    fullword,
                } => {
                    let mut hit = false;
                    if *ascii {
                        hit = if *nocase {
                            contains_ascii_nocase(data, raw_lower, *fullword)
                        } else {
                            contains_bytes_fw(data, raw.as_bytes(), *fullword)
                        };
                    }
                    if !hit && *wide {
                        hit = if *fullword {
                            contains_wide_fw(data, wide_exact, *nocase)
                        } else if *nocase {
                            contains_wide_nocase(data, raw_lower)
                        } else {
                            contains_bytes_fw(data, wide_exact, false)
                        };
                    }
                    hit
                }
                YaraPattern::Hex(seq) => contains_hex_pattern(data, seq),
                YaraPattern::Regex(re) => text_lossy.map(|t| re.is_match(t)).unwrap_or(false),
            }
        })
    }

    fn evaluate_with(&self, data: &[u8], mut test: impl FnMut(usize, &YaraPattern) -> bool) -> Option<YaraMatch> {
        let mut matches_map = Vec::with_capacity(self.strings.len());
        let mut matched_names = Vec::new();

        for (si, (id, pat)) in self.strings.iter().enumerate() {
            let matched = test(si, pat);
            matches_map.push(matched);
            if matched {
                matched_names.push(id.clone());
            }
        }

        if self.condition.eval(data, &matches_map) {
            Some(YaraMatch {
                rule_name: self.name.clone(),
                description: self.description.clone(),
                classification_hint: self.classification_hint.clone(),
                harm_category: self.harm_category.clone(),
                matched_strings: matched_names,
                is_bundled: self.is_bundled,
                is_community: self.is_community,
                score: self.score,
                quality: self.quality,
            })
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum AtomKind {
    Ascii,
    Wide,
    /// Offset of the fixed run inside a hex pattern.
    Hex(usize),
}

#[derive(Debug, Clone, Copy)]
struct Atom {
    rule: usize,
    string: usize,
    kind: AtomKind,
}

impl Atom {
    /// Confirm an occurrence reported by the case-insensitive automaton.
    fn verify(&self, pat: &YaraPattern, data: &[u8], at: usize) -> bool {
        let word_ok = |n: usize, fw: bool| {
            !fw || ((at == 0 || !is_word_byte(data[at - 1]))
                && (at + n == data.len() || !is_word_byte(data[at + n])))
        };
        match (pat, self.kind) {
            (YaraPattern::Text { raw, nocase, fullword, .. }, AtomKind::Ascii) => {
                let n = raw.len();
                (*nocase || &data[at..at + n] == raw.as_bytes()) && word_ok(n, *fullword)
            }
            (YaraPattern::Text { wide_exact, nocase, fullword, .. }, AtomKind::Wide) => {
                (*nocase || &data[at..at + wide_exact.len()] == wide_exact.as_slice())
                    && (!*fullword || wide_word_ok(data, at, wide_exact.len()))
            }
            (YaraPattern::Hex(seq), AtomKind::Hex(off)) => {
                let Some(start) = at.checked_sub(off) else { return false };
                let Some(w) = data.get(start..start + seq.len()) else { return false };
                w.iter().zip(seq).all(|(&b, p)| p.map(|e| e == b).unwrap_or(true))
            }
            _ => false,
        }
    }
}

/// Single-pass multi-pattern index over every rule's literal strings.
#[derive(Debug)]
struct MatchIndex {
    ac: Option<aho_corasick::AhoCorasick>,
    atoms: Vec<Vec<Atom>>,
    rule_offsets: Vec<usize>,
    total_strings: usize,
    /// Rules that must be evaluated even when no indexed literal matched.
    always: Vec<bool>,
}

impl MatchIndex {
    fn build(rules: &[YaraRule]) -> Self {
        let mut ids: HashMap<Vec<u8>, usize> = HashMap::new();
        let mut pats: Vec<Vec<u8>> = Vec::new();
        let mut atoms: Vec<Vec<Atom>> = Vec::new();
        let mut add = |bytes: &[u8], atom: Atom| {
            if bytes.is_empty() {
                return;
            }
            let key = bytes.to_ascii_lowercase();
            let id = *ids.entry(key.clone()).or_insert_with(|| {
                pats.push(key);
                atoms.push(Vec::new());
                pats.len() - 1
            });
            atoms[id].push(atom);
        };
        let mut rule_offsets = Vec::with_capacity(rules.len());
        let mut always = Vec::with_capacity(rules.len());
        let mut total = 0;
        for (ri, r) in rules.iter().enumerate() {
            rule_offsets.push(total);
            total += r.strings.len();
            let mut direct = r.has_regex || r.condition.may_match_empty();
            for (si, (_, p)) in r.strings.iter().enumerate() {
                let atom = |kind| Atom { rule: ri, string: si, kind };
                match p {
                    YaraPattern::Text { raw, wide_exact, ascii, wide, .. } => {
                        if *ascii {
                            add(raw.as_bytes(), atom(AtomKind::Ascii));
                        }
                        if *wide {
                            add(wide_exact, atom(AtomKind::Wide));
                        }
                    }
                    YaraPattern::Hex(seq) => {
                        let (mut best, mut best_len, mut cur) = (0, 0, 0);
                        for (i, b) in seq.iter().enumerate() {
                            cur = if b.is_some() { cur + 1 } else { 0 };
                            if cur > best_len {
                                best_len = cur;
                                best = i + 1 - cur;
                            }
                        }
                        if best_len == 0 {
                            direct = true;
                        } else {
                            let run: Vec<u8> = seq[best..best + best_len].iter().flatten().copied().collect();
                            add(&run, atom(AtomKind::Hex(best)));
                        }
                    }
                    YaraPattern::Regex(_) => {}
                }
            }
            always.push(direct);
        }
        let ac = aho_corasick::AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(&pats)
            .ok();
        Self { ac, atoms, rule_offsets, total_strings: total, always }
    }
}

fn wide_word_ok(d: &[u8], at: usize, n: usize) -> bool {
    let word = |i: usize| d.get(i + 1) == Some(&0) && is_word_byte(d[i]);
    !(at >= 2 && word(at - 2)) && !word(at + n)
}

fn contains_wide_fw(d: &[u8], w: &[u8], nocase: bool) -> bool {
    if w.is_empty() || w.len() > d.len() {
        return false;
    }
    (0..=d.len() - w.len()).any(|i| {
        let s = &d[i..i + w.len()];
        (if nocase { s.eq_ignore_ascii_case(w) } else { s == w }) && wide_word_ok(d, i, w.len())
    })
}

#[inline]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn contains_bytes_fw(haystack: &[u8], needle: &[u8], fullword: bool) -> bool {
    let nlen = needle.len();
    if nlen == 0 || nlen > haystack.len() {
        return false;
    }
    let first = needle[0];
    let last_idx = haystack.len() - nlen;
    let mut i = 0;
    while i <= last_idx {
        if haystack[i] == first && &haystack[i..i + nlen] == needle {
            if !fullword {
                return true;
            }
            let left_ok = i == 0 || !is_word_byte(haystack[i - 1]);
            let right_ok = i + nlen == haystack.len() || !is_word_byte(haystack[i + nlen]);
            if left_ok && right_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn contains_ascii_nocase(haystack: &[u8], needle_lower: &[u8], fullword: bool) -> bool {
    let nlen = needle_lower.len();
    if nlen == 0 || nlen > haystack.len() {
        return false;
    }
    let first_lo = needle_lower[0];
    let first_hi = first_lo.to_ascii_uppercase();
    let last_idx = haystack.len() - nlen;
    let mut i = 0;
    while i <= last_idx {
        let b = haystack[i];
        if b == first_lo || b == first_hi {
            if haystack[i..i + nlen]
                .iter()
                .zip(needle_lower.iter())
                .all(|(a, &nl)| a.to_ascii_lowercase() == nl)
            {
                if !fullword {
                    return true;
                }
                let left_ok = i == 0 || !is_word_byte(haystack[i - 1]);
                let right_ok = i + nlen == haystack.len() || !is_word_byte(haystack[i + nlen]);
                if left_ok && right_ok {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn contains_wide_nocase(haystack: &[u8], needle_lower: &[u8]) -> bool {
    let wlen = needle_lower.len() * 2;
    if wlen == 0 || wlen > haystack.len() {
        return false;
    }
    let first_lo = needle_lower[0];
    let first_hi = first_lo.to_ascii_uppercase();
    let last_idx = haystack.len() - wlen;
    let mut i = 0;
    while i <= last_idx {
        let b = haystack[i];
        if (b == first_lo || b == first_hi) && haystack[i + 1] == 0 {
            let w = &haystack[i..i + wlen];
            if needle_lower
                .iter()
                .enumerate()
                .all(|(idx, &nl)| w[idx * 2].to_ascii_lowercase() == nl && w[idx * 2 + 1] == 0)
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn contains_hex_pattern(haystack: &[u8], pattern: &[Option<u8>]) -> bool {
    let plen = pattern.len();
    if plen == 0 || plen > haystack.len() {
        return false;
    }
    let anchor = pattern.iter().enumerate().find_map(|(idx, b)| b.map(|v| (idx, v)));
    let last_idx = haystack.len() - plen;
    let mut i = 0;
    while i <= last_idx {
        if let Some((a_idx, a_val)) = anchor {
            if haystack[i + a_idx] != a_val {
                i += 1;
                continue;
            }
        }
        let w = &haystack[i..i + plen];
        if w.iter().zip(pattern.iter()).all(|(&b, p)| match p {
            Some(expected) => b == *expected,
            None => true,
        }) {
            return true;
        }
        i += 1;
    }
    false
}

pub fn validate_yara_file(path: &Path) -> Result<usize, String> {
    let content = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let rules = parse_yara_source(&content, &path.to_string_lossy())?;
    Ok(rules.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_community_and_cheat_harm_rules_load_cleanly() {
        let engine = YaraEngine::load_with_bundled(&[]);
        assert!(
            engine.bundled_rule_count >= 250,
            "Expected >= 250 bundled YARA rules, got {} (skipped {})",
            engine.bundled_rule_count,
            engine.skipped_bundled_count
        );
        for r in engine.rules.iter().filter(|r| r.is_community) {
            assert!(r.score >= 70 && r.quality >= 70, "{}", r.name);
            assert!(!r.name.contains("_SUSP_"), "{}", r.name);
        }
        let (_, cheat_skipped) = parse_yara_source_tolerant(&gunzip_to_string(BUNDLED_CHEAT_HARM_YAR_GZ), "t", true);
        assert_eq!(cheat_skipped, 0);

        let stealer_payload = b"MZ\x90\x00 discord\\Local Storage\\leveldb dQw4w9WgXcQ: https://discord.com/api/webhooks/123456/abcdef Login Data";
        let hits = engine.scan_bytes(stealer_payload);
        assert!(hits.iter().any(|h| h.rule_name == "Vigil_Discord_Token_Stealer"));
        assert!(hits.iter().any(|h| h.rule_name == "Vigil_Discord_Webhook_Exfiltration"));
    }

    #[test]
    fn anonymous_strings_count_separately_and_unsupported_never_matches() {
        let mut e = YaraEngine::default();
        e.rules = parse_yara_source(
            "rule anon {\nstrings:\n$ = \"alpha-one\"\n$ = \"beta-two\"\n$ = \"gamma\\\\\"\ncondition:\nall of them\n}\n",
            "t",
        )
        .unwrap();
        assert!(e.scan_bytes(b"only gamma\\ here").is_empty());
        assert_eq!(e.scan_bytes(b"alpha-one beta-two gamma\\").len(), 1);
        for c in ["not pe.is_dll", "not #a > 3", "$a or SomeOtherRule", "not $a at 0", "filesize < 1KB or for any i in (1..2) : (true)"] {
            let src = format!("rule u {{\nstrings:\n$a = \"zzzz\"\ncondition:\n{}\n}}\n", c);
            let (r, skipped) = parse_yara_source_tolerant(&src, "t", true);
            assert!(r.is_empty() && skipped == 1, "{}", c);
        }
    }

    fn summary(h: Vec<YaraMatch>) -> Vec<(String, Vec<String>)> {
        h.into_iter().map(|m| (m.rule_name, m.matched_strings)).collect()
    }

    #[test]
    fn indexed_matching_equals_naive_matching() {
        let engine = YaraEngine::load_with_bundled(&[]);
        let mut total = 0;
        // Build samples from the rules' own literals so many rules actually fire.
        for chunk in engine.rules.chunks(60) {
            let mut sample = b"MZ\x90\x00 ".to_vec();
            for r in chunk {
                for (i, (_, p)) in r.strings.iter().enumerate() {
                    match p {
                        YaraPattern::Text { raw, wide_exact, .. } => {
                            if i % 3 == 0 { sample.extend(raw.to_ascii_uppercase().bytes()) }
                            else if i % 3 == 1 { sample.extend(wide_exact) }
                            else { sample.extend(raw.bytes()) }
                        }
                        YaraPattern::Hex(seq) => sample.extend(seq.iter().map(|b| b.unwrap_or(0x41))),
                        YaraPattern::Regex(_) => {}
                    }
                    sample.push(b' ');
                }
            }
            let fast = summary(engine.scan_bytes(&sample));
            total += fast.len();
            assert_eq!(fast, summary(engine.scan_bytes_naive(&sample)));
        }
        assert!(total > 20, "only {} hits", total);

        let src = "rule a {\nstrings:\n$a = \"Word\" fullword\n$b = \"wide\" wide nocase\n$c = { ?? 41 ?? 42 }\n$d = /x[0-9]+/\ncondition:\nany of them\n}\nrule b {\nstrings:\n$a = \"zzz\"\ncondition:\nnot $a\n}\nrule c {\nstrings:\n$a = \"zzz\"\ncondition:\n$a or filesize < 1KB\n}\nrule d {\nstrings:\n$a = \"zzz\"\ncondition:\n0 of them\n}\n";
        let mut custom = YaraEngine::default();
        custom.rules = parse_yara_source(src, "t").unwrap();
        for s in [&b"Word"[..], b"xWordx", b"word", b"W\0I\0D\0E\0", b"\x01A\x02B", b"x42", b"zzz", b""] {
            assert_eq!(summary(custom.scan_bytes(s)), summary(custom.scan_bytes_naive(s)));
        }
    }
}
