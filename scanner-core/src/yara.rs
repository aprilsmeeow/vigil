//! Built-in YARA rule engine (pure Rust, zero C dependencies).
//! Supported subset:
//! - Rule syntax: 'rule <Name> { meta: ... strings: ... condition: ... }'
//! - Strings:
//!   - Text: '$a = "text" nocase wide ascii'
//!   - Hex bytes with wildcards: '$b = { 4D 5A ?? 00 }'
//!   - Regex: '$c = /pattern/i'
//! - Conditions:
//!   - 'any of them', 'all of them', 'N of them'
//!   - String identifiers ('$a'), boolean 'and', 'or', 'not', parentheses
//!   - 'filesize < N [KB|MB]', 'filesize > N [KB|MB]'
//!   - 'uint16(offset) == 0x5A4D', 'uint32(offset) == 0x...'

use crate::models::{YaraLoadError, YaraRuleSummary, YaraStatusReport};
use regex::Regex;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub const YARA_SUPPORTED_SUBSET: &str = "Built-in YARA engine: text strings (nocase/wide/ascii), hex patterns with ?? wildcards, regex /.../i, conditions: any of them, all of them, N of them, $id, and/or/not, parentheses, filesize (< / > KB/MB), uint16(off) == 0x..., uint32(off) == 0x...";

#[derive(Debug, Clone)]
enum YaraPattern {
    Text {
        raw: String,
        nocase: bool,
        ascii: bool,
        wide: bool,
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
    strings: Vec<(String, YaraPattern)>,
    condition: String,
}

#[derive(Debug, Clone)]
pub struct YaraMatch {
    pub rule_name: String,
    pub description: Option<String>,
    pub classification_hint: Option<String>,
    pub matched_strings: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct YaraEngine {
    pub rules: Vec<YaraRule>,
    pub errors: Vec<YaraLoadError>,
    pub folders: Vec<String>,
}

impl YaraEngine {
    pub fn load_from_folders(folders: &[String]) -> Self {
        let mut engine = YaraEngine {
            rules: Vec::new(),
            errors: Vec::new(),
            folders: folders.to_vec(),
        };

        for folder in folders {
            let root = PathBuf::from(folder);
            if !root.exists() {
                engine.errors.push(YaraLoadError {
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
                    Ok(content) => match parse_yara_source(&content, &path_str) {
                        Ok(mut parsed) => engine.rules.append(&mut parsed),
                        Err(e) => engine.errors.push(YaraLoadError {
                            file_path: path_str,
                            error: e,
                        }),
                    },
                    Err(e) => engine.errors.push(YaraLoadError {
                        file_path: path_str,
                        error: format!("Failed to read file: {}", e),
                    }),
                }
            }
        }
        engine
    }

    pub fn status_report(&self) -> YaraStatusReport {
        YaraStatusReport {
            folders: self.folders.clone(),
            loaded_rules: self
                .rules
                .iter()
                .map(|r| YaraRuleSummary {
                    name: r.name.clone(),
                    file_path: r.file_path.clone(),
                    description: r.description.clone(),
                    classification_hint: r.classification_hint.clone(),
                    string_count: r.strings.len(),
                })
                .collect(),
            errors: self.errors.clone(),
            supported_subset: YARA_SUPPORTED_SUBSET.to_string(),
        }
    }

    pub fn scan_bytes(&self, data: &[u8]) -> Vec<YaraMatch> {
        let mut hits = Vec::new();
        for rule in &self.rules {
            if let Some(m) = rule.evaluate(data) {
                hits.push(m);
            }
        }
        hits
    }
}

fn strip_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let bytes = src.as_bytes();
    let mut i = 0;
    let mut in_quote = false;
    while i < bytes.len() {
        if bytes[i] == b'"' && (i == 0 || bytes[i - 1] != b'\\') {
            in_quote = !in_quote;
            out.push('"');
            i += 1;
            continue;
        }
        if !in_quote && i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if !in_quote && i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

pub fn parse_yara_source(src: &str, file_path: &str) -> Result<Vec<YaraRule>, String> {
    let clean = strip_comments(src);
    let rule_re = Regex::new(r"(?s)rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^{]*)?\{(.*?)\n\s*\}")
        .map_err(|e| e.to_string())?;

    let mut rules = Vec::new();
    for cap in rule_re.captures_iter(&clean) {
        let name = cap[1].to_string();
        let body = &cap[2];
        let rule = parse_single_rule(&name, body, file_path)?;
        rules.push(rule);
    }

    if rules.is_empty() && !clean.trim().is_empty() {
        return Err("No valid YARA rule blocks found (expected 'rule Name { ... }')".to_string());
    }
    Ok(rules)
}

fn parse_single_rule(name: &str, body: &str, file_path: &str) -> Result<YaraRule, String> {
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
    let meta_re = Regex::new(r#"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"]*)""#).unwrap();
    for line in &meta_lines {
        if let Some(c) = meta_re.captures(line) {
            let k = c[1].to_ascii_lowercase();
            let v = c[2].to_string();
            if k == "description" || k == "desc" {
                description = Some(v);
            } else if k == "classification" || k == "category" {
                classification_hint = Some(v);
            }
        }
    }

    let mut strings = Vec::new();
    for line in &string_lines {
        if let Some((id, pat)) = parse_string_def(line)? {
            strings.push((id, pat));
        }
    }

    Ok(YaraRule {
        name: name.to_string(),
        file_path: file_path.to_string(),
        description,
        classification_hint,
        strings,
        condition: cond_lines.join(" "),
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
        let mut end = None;
        let bytes = rhs.as_bytes();
        let mut i = 1;
        while i < bytes.len() {
            if bytes[i] == b'"' && bytes[i - 1] != b'\\' {
                end = Some(i);
                break;
            }
            i += 1;
        }
        let end = end.ok_or_else(|| format!("Unterminated string literal in {}", line))?;
        let raw = rhs[1..end]
            .replace("\\n", "\n")
            .replace("\\r", "\r")
            .replace("\\t", "\t")
            .replace("\\\\", "\\")
            .replace("\\\"", "\"");
        let mods = rhs[end + 1..].to_ascii_lowercase();
        let nocase = mods.contains("nocase");
        let wide = mods.contains("wide");
        let ascii = mods.contains("ascii") || !wide;
        return Ok(Some((
            id,
            YaraPattern::Text {
                raw,
                nocase,
                ascii,
                wide,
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
            } else {
                let b = u8::from_str_radix(tok, 16)
                    .map_err(|_| format!("Invalid hex byte '{}' in {}", tok, line))?;
                bytes.push(Some(b));
            }
        }
        return Ok(Some((id, YaraPattern::Hex(bytes))));
    }

    if rhs.starts_with('/') {
        let last_slash = rhs[1..]
            .rfind('/')
            .map(|p| p + 1)
            .ok_or_else(|| format!("Unterminated regex in {}", line))?;
        let pat_str = &rhs[1..last_slash];
        let flags = &rhs[last_slash + 1..];
        let final_pat = if flags.contains('i') {
            format!("(?i){}", pat_str)
        } else {
            pat_str.to_string()
        };
        let re = Regex::new(&final_pat).map_err(|e| format!("Invalid regex in {}: {}", line, e))?;
        return Ok(Some((id, YaraPattern::Regex(re))));
    }

    Err(format!("Unsupported YARA string syntax: {}", line))
}

impl YaraRule {
    fn evaluate(&self, data: &[u8]) -> Option<YaraMatch> {
        let text_lossy = String::from_utf8_lossy(data);
        let mut matches_map: HashMap<String, bool> = HashMap::new();
        let mut matched_names = Vec::new();

        for (id, pat) in &self.strings {
            let matched = match pat {
                YaraPattern::Text {
                    raw,
                    nocase,
                    ascii,
                    wide,
                } => {
                    let mut hit = false;
                    if *ascii {
                        hit = if *nocase {
                            contains_ascii_nocase(data, raw.as_bytes())
                        } else {
                            contains_bytes(data, raw.as_bytes())
                        };
                    }
                    if !hit && *wide {
                        let wide_bytes: Vec<u8> = raw.bytes().flat_map(|b| [b, 0u8]).collect();
                        hit = if *nocase {
                            contains_wide_nocase(data, raw.as_bytes())
                        } else {
                            contains_bytes(data, &wide_bytes)
                        };
                    }
                    hit
                }
                YaraPattern::Hex(seq) => contains_hex_pattern(data, seq),
                YaraPattern::Regex(re) => re.is_match(&text_lossy),
            };
            matches_map.insert(id.clone(), matched);
            if matched {
                matched_names.push(id.clone());
            }
        }

        if eval_condition(&self.condition, data, &matches_map) {
            Some(YaraMatch {
                rule_name: self.name.clone(),
                description: self.description.clone(),
                classification_hint: self.classification_hint.clone(),
                matched_strings: matched_names,
            })
        } else {
            None
        }
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn contains_ascii_nocase(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.iter().zip(needle.iter()).all(|(a, b)| a.eq_ignore_ascii_case(b)))
}

fn contains_wide_nocase(haystack: &[u8], ascii_needle: &[u8]) -> bool {
    let wlen = ascii_needle.len() * 2;
    if wlen == 0 || wlen > haystack.len() {
        return false;
    }
    haystack.windows(wlen).any(|w| {
        ascii_needle
            .iter()
            .enumerate()
            .all(|(idx, &b)| w[idx * 2].eq_ignore_ascii_case(&b) && w[idx * 2 + 1] == 0)
    })
}

fn contains_hex_pattern(haystack: &[u8], pattern: &[Option<u8>]) -> bool {
    if pattern.is_empty() || pattern.len() > haystack.len() {
        return false;
    }
    haystack.windows(pattern.len()).any(|w| {
        w.iter()
            .zip(pattern.iter())
            .all(|(&b, p)| match p {
                Some(expected) => b == *expected,
                None => true,
            })
    })
}

fn eval_condition(expr: &str, data: &[u8], matches: &HashMap<String, bool>) -> bool {
    let s = expr.trim();
    if s.is_empty() {
        return false;
    }

    if s.starts_with('(') && s.ends_with(')') && is_balanced_outer_parens(s) {
        return eval_condition(&s[1..s.len() - 1], data, matches);
    }

    if let Some((lhs, rhs)) = split_top_level_kw(s, "or") {
        return eval_condition(lhs, data, matches) || eval_condition(rhs, data, matches);
    }

    if let Some((lhs, rhs)) = split_top_level_kw(s, "and") {
        return eval_condition(lhs, data, matches) && eval_condition(rhs, data, matches);
    }

    if let Some(rest) = s.strip_prefix("not ") {
        return !eval_condition(rest, data, matches);
    }

    let low = s.to_ascii_lowercase();
    let matched_count = matches.values().filter(|&&v| v).count();
    let total_count = matches.len();

    if low == "any of them" {
        return matched_count > 0;
    }
    if low == "all of them" {
        return total_count > 0 && matched_count == total_count;
    }
    if let Some(prefix) = low.strip_suffix(" of them") {
        if let Ok(n) = prefix.trim().parse::<usize>() {
            return matched_count >= n;
        }
    }

    if s.starts_with('$') {
        return *matches.get(s).unwrap_or(&false);
    }

    if low.starts_with("filesize") {
        let rest = low.trim_start_matches("filesize").trim();
        if let Some(rhs) = rest.strip_prefix("<=") {
            return parse_size_bytes(rhs).map(|lim| data.len() as u64 <= lim).unwrap_or(false);
        }
        if let Some(rhs) = rest.strip_prefix(">=") {
            return parse_size_bytes(rhs).map(|lim| data.len() as u64 >= lim).unwrap_or(false);
        }
        if let Some(rhs) = rest.strip_prefix('<') {
            return parse_size_bytes(rhs).map(|lim| (data.len() as u64) < lim).unwrap_or(false);
        }
        if let Some(rhs) = rest.strip_prefix('>') {
            return parse_size_bytes(rhs).map(|lim| (data.len() as u64) > lim).unwrap_or(false);
        }
    }

    if low.starts_with("uint16(") || low.starts_with("uint32(") {
        let is_32 = low.starts_with("uint32(");
        if let Some(close) = low.find(')') {
            let off_str = &low[7..close];
            let off = parse_int(off_str).unwrap_or(usize::MAX as u64) as usize;
            let rest = low[close + 1..].trim();
            if let Some(val_str) = rest.strip_prefix("==") {
                if let Some(expected) = parse_int(val_str) {
                    if is_32 {
                        if off + 4 <= data.len() {
                            let actual = u32::from_le_bytes([
                                data[off],
                                data[off + 1],
                                data[off + 2],
                                data[off + 3],
                            ]) as u64;
                            return actual == expected;
                        }
                    } else if off + 2 <= data.len() {
                        let actual = u16::from_le_bytes([data[off], data[off + 1]]) as u64;
                        return actual == expected;
                    }
                }
            }
        }
        return false;
    }

    false
}

fn is_balanced_outer_parens(s: &str) -> bool {
    let mut depth = 0i32;
    for (i, ch) in s.char_indices() {
        if ch == '(' {
            depth += 1;
        } else if ch == ')' {
            depth -= 1;
            if depth == 0 && i < s.len() - 1 {
                return false;
            }
        }
    }
    depth == 0
}

fn split_top_level_kw<'a>(s: &'a str, kw: &str) -> Option<(&'a str, &'a str)> {
    let bytes = s.as_bytes();
    let kw_len = kw.len();
    let mut depth = 0i32;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ if depth == 0 && i + kw_len <= bytes.len() => {
                let slice = &s[i..i + kw_len];
                if slice.eq_ignore_ascii_case(kw) {
                    let prev_ok = i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b')';
                    let next_ok = i + kw_len == bytes.len()
                        || bytes[i + kw_len].is_ascii_whitespace()
                        || bytes[i + kw_len] == b'(';
                    if prev_ok && next_ok {
                        return Some((s[..i].trim(), s[i + kw_len..].trim()));
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn parse_size_bytes(s: &str) -> Option<u64> {
    let t = s.trim().to_ascii_uppercase();
    if let Some(n) = t.strip_suffix("MB") {
        return n.trim().parse::<u64>().ok().map(|v| v * 1024 * 1024);
    }
    if let Some(n) = t.strip_suffix("KB") {
        return n.trim().parse::<u64>().ok().map(|v| v * 1024);
    }
    parse_int(&t)
}

fn parse_int(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

pub fn validate_yara_file(path: &Path) -> Result<usize, String> {
    let content = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let rules = parse_yara_source(&content, &path.to_string_lossy())?;
    Ok(rules.len())
}
