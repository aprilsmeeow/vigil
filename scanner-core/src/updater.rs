//! Manual "Check for updates" against the GitHub releases of aprilsmeeow/vigil.
//!
//! Nothing here runs on its own: the release check and the download only happen when the user
//! clicks. The only automatic step is cleanup of the update folder at startup.
//! Network access uses the system curl (Windows 10+ ships curl.exe), like the other on-demand lookups.

use crate::proc::hidden_command;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const LATEST_API: &str = "https://api.github.com/repos/aprilsmeeow/vigil/releases/latest";
pub const RELEASES_PAGE: &str = "https://github.com/aprilsmeeow/vigil/releases/latest";
pub const UPDATE_DIR_NAME: &str = "vigil-update";
const SUMS_ASSET: &str = "SHA256SUMS.txt";
const MAX_REDIRECTS: usize = 5;
const MAX_INSTALLER_BYTES: u64 = 300 * 1024 * 1024;

static CANCEL: AtomicBool = AtomicBool::new(false);
static BUSY: AtomicBool = AtomicBool::new(false);
/// Installer that passed its checksum check and is waiting to be started.
static VERIFIED: Mutex<Option<(PathBuf, String)>> = Mutex::new(None);

#[derive(Debug, Clone, Serialize)]
pub struct UpdateCheck {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
    pub notes_excerpt: String,
    /// Change bullets from the notes' changes section, plain text. Empty when there is no such
    /// section; the UI then shows notes_excerpt instead.
    pub notes_changes: Vec<String>,
    /// Change bullets beyond notes_changes, shown as "+N more".
    pub notes_more: usize,
    /// False when the release publishes no checksum for its installer; installing is then refused.
    pub checksum_available: bool,
    pub setup_name: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateProgress {
    pub downloaded: u64,
    pub total: u64,
    pub phase: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DownloadResult {
    pub version: String,
    pub setup_path: String,
    pub sha256: String,
    /// "SHA256SUMS.txt" or "release notes".
    pub checksum_source: String,
}

/// Error returned to the UI. offer_release_page tells it to show a link to the release.
#[derive(Debug, Clone, Serialize)]
pub struct UpdateError {
    pub message: String,
    pub offer_release_page: bool,
    pub release_url: String,
    pub cancelled: bool,
}

impl UpdateError {
    pub fn internal(message: String) -> Self {
        Self::new(message)
    }
    fn new(message: impl Into<String>) -> Self {
        Self { message: message.into(), offer_release_page: false, release_url: RELEASES_PAGE.into(), cancelled: false }
    }
    fn offer(mut self, url: &str) -> Self {
        self.offer_release_page = true;
        self.release_url = url.to_string();
        self
    }
}

// ---------------------------------------------------------------- pure helpers

/// Parses "v1.2.6" or "1.2.6" into numeric parts. Pre-release suffixes are rejected.
pub fn parse_version(s: &str) -> Option<Vec<u64>> {
    let s = s.trim();
    let s = s.strip_prefix('v').or_else(|| s.strip_prefix('V')).unwrap_or(s);
    if s.is_empty() || s.contains(['-', '+']) {
        return None;
    }
    let parts: Option<Vec<u64>> = s.split('.').map(|p| p.parse::<u64>().ok()).collect();
    let parts = parts?;
    if parts.len() > 4 {
        return None;
    }
    Some(parts)
}

pub fn is_newer(latest: &str, current: &str) -> bool {
    match (parse_version(latest), parse_version(current)) {
        (Some(mut a), Some(mut b)) => {
            let n = a.len().max(b.len());
            a.resize(n, 0);
            b.resize(n, 0);
            a > b
        }
        _ => false,
    }
}

fn host_of(url: &str) -> Option<(String, String)> {
    let rest = url.strip_prefix("https://")?;
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    if host.contains(['@', ':', '\\']) || url.chars().any(|c| c.is_control() || c == ' ') {
        return None;
    }
    Some((host.to_ascii_lowercase(), format!("/{}", path)))
}

/// URLs Vigil may request itself: the GitHub API for this repo, or this repo's release downloads.
pub fn allowed_request_url(url: &str) -> bool {
    let Some((host, path)) = host_of(url) else { return false };
    let path = path.split(['?', '#']).next().unwrap_or("").to_ascii_lowercase();
    if path.contains("..") || path.contains("%2e") {
        return false;
    }
    match host.as_str() {
        "api.github.com" => path.starts_with("/repos/aprilsmeeow/vigil/releases"),
        "github.com" => path.starts_with("/aprilsmeeow/vigil/releases/download/"),
        _ => false,
    }
}

/// Hosts GitHub may redirect a release download to. GitHub currently redirects to
/// release-assets.githubusercontent.com; objects.githubusercontent.com is the older host.
pub fn allowed_redirect_url(url: &str) -> bool {
    if allowed_request_url(url) {
        return true;
    }
    let Some((host, _)) = host_of(url) else { return false };
    matches!(host.as_str(), "objects.githubusercontent.com" | "release-assets.githubusercontent.com")
}

/// Resolves a possibly relative Location header against the current URL.
pub fn resolve_location(current: &str, location: &str) -> String {
    let loc = location.trim();
    if loc.starts_with("https://") || loc.starts_with("http://") {
        return loc.to_string();
    }
    if let Some(rest) = loc.strip_prefix('/') {
        if let Some((host, _)) = host_of(current) {
            return format!("https://{}/{}", host, rest);
        }
    }
    loc.to_string()
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Finds the SHA-256 for an asset in a SHA256SUMS.txt ("<hash>  <name>" or "<hash> *<name>").
pub fn hash_from_sums(sums: &str, asset: &str) -> Option<String> {
    for line in sums.lines() {
        let line = line.trim();
        let Some((hash, name)) = line.split_once(char::is_whitespace) else { continue };
        let name = name.trim().trim_start_matches('*').trim();
        let name = name.rsplit(['/', '\\']).next().unwrap_or(name);
        if is_hex64(hash) && name.eq_ignore_ascii_case(asset) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

/// Fallback for releases without SHA256SUMS.txt: a line of the release notes that names the
/// asset and contains exactly one 64-hex SHA-256.
pub fn hash_from_notes(notes: &str, asset: &str) -> Option<String> {
    let asset_low = asset.to_ascii_lowercase();
    for line in notes.lines() {
        if !line.to_ascii_lowercase().contains(&asset_low) {
            continue;
        }
        let hashes: Vec<String> = line
            .split(|c: char| !c.is_ascii_hexdigit())
            .filter(|t| is_hex64(t))
            .map(|t| t.to_ascii_lowercase())
            .collect();
        if hashes.len() == 1 {
            return Some(hashes[0].clone());
        }
    }
    None
}

/// Short plain-text excerpt of the release notes: the first bullet points or sentences.
pub fn notes_excerpt(notes: &str, max_chars: usize) -> String {
    let mut out: Vec<String> = Vec::new();
    for raw in notes.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("```") || line.starts_with("**Full Changelog") {
            continue;
        }
        let line = line.trim_start_matches(['-', '*', ' ']).replace("**", "").replace('`', "");
        if line.is_empty() {
            continue;
        }
        // Skip checksum lines.
        if line.split_whitespace().next().is_some_and(is_hex64) {
            continue;
        }
        out.push(line);
        if out.len() >= 4 {
            break;
        }
    }
    let mut s = out.join(" · ");
    if s.chars().count() > max_chars {
        s = s.chars().take(max_chars.saturating_sub(1)).collect::<String>().trim_end().to_string() + "…";
    }
    s
}

/// Most change bullets shown under "Vigil X is available."; the rest become "+N more".
pub const MAX_CHANGE_ITEMS: usize = 5;
/// Longest change bullet shown before it is shortened with "…".
pub const MAX_CHANGE_CHARS: usize = 110;

/// The changes listed in a release's notes, ready to show as a short bullet list.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChangeNotes {
    /// Up to MAX_CHANGE_ITEMS bullets, markdown removed, each shortened.
    pub items: Vec<String>,
    /// How many further change bullets were left out.
    pub more: usize,
}

/// A markdown heading ("## Changes") or a line that is only bold text ("**Changes**").
/// Returns the heading level and its text.
fn heading_of(line: &str) -> Option<(usize, String)> {
    let t = line.trim();
    if t.starts_with('#') {
        let level = t.chars().take_while(|c| *c == '#').count();
        if level <= 6 && t[level..].starts_with(' ') {
            let text = t[level..].trim().trim_end_matches('#').trim();
            return Some((level, text.to_string()));
        }
        return None;
    }
    if t.len() > 4 && t.starts_with("**") && t.ends_with("**") && !t[2..t.len() - 2].contains("**") {
        return Some((6, t[2..t.len() - 2].trim().to_string()));
    }
    None
}

fn is_changes_heading(text: &str) -> bool {
    let cleaned: String = text
        .to_lowercase()
        .chars()
        .filter(|c| !matches!(c, '\'' | '\u{2019}' | ':' | '*' | '\u{60}' | '#'))
        .collect();
    let s = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    matches!(
        s.as_str(),
        "changes"
            | "change"
            | "changelog"
            | "change log"
            | "whats changed"
            | "what changed"
            | "what has changed"
            | "whats new"
            | "what is new"
            | "what is changed"
            | "new in this release"
    ) || s.starts_with("changes in ")
        || s.starts_with("whats changed in ")
        || s.starts_with("what changed in ")
}

/// Text of a markdown list item ("- x", "* x", "+ x", "1. x", "1) x"), if the line is one.
fn bullet_text(line: &str) -> Option<&str> {
    let t = line.trim_start();
    for m in ["- ", "* ", "+ "] {
        if let Some(rest) = t.strip_prefix(m) {
            return Some(rest.trim());
        }
    }
    let digits = t.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits > 0 && digits <= 3 {
        let rest = &t[digits..];
        for m in [". ", ") "] {
            if let Some(r) = rest.strip_prefix(m) {
                return Some(r.trim());
            }
        }
    }
    None
}

/// Turns markdown into plain text: links keep their label, emphasis, code marks, HTML tags and
/// leading task boxes are removed, and whitespace is collapsed.
pub fn plain_text(md: &str) -> String {
    let chars: Vec<char> = md.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        // [label](url) or ![alt](url)
        let open = if c == '!' && chars.get(i + 1) == Some(&'[') { Some(i + 1) } else if c == '[' { Some(i) } else { None };
        if let Some(b) = open {
            if let Some(close) = (b + 1..chars.len()).find(|&j| chars[j] == ']') {
                if chars.get(close + 1) == Some(&'(') {
                    if let Some(end) = (close + 2..chars.len()).find(|&j| chars[j] == ')') {
                        let label: String = chars[b + 1..close].iter().collect();
                        out.push_str(&plain_text(&label));
                        i = end + 1;
                        continue;
                    }
                }
            }
        }
        // <https://...> autolinks and other <tags> are removed.
        if c == '<' {
            if let Some(end) = (i + 1..chars.len()).find(|&j| chars[j] == '>') {
                let inner: String = chars[i + 1..end].iter().collect();
                if inner.starts_with("http") || inner.chars().next().is_some_and(|f| f.is_ascii_alphabetic() || f == '/') {
                    i = end + 1;
                    continue;
                }
            }
        }
        if c == '\\' && i + 1 < chars.len() && chars[i + 1].is_ascii_punctuation() {
            out.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if c == '\u{60}' || c == '*' {
            i += 1;
            continue;
        }
        // Underscores only count as emphasis at word edges, so snake_case names survive.
        if c == '_' {
            let prev_word = i > 0 && chars[i - 1].is_alphanumeric();
            let next_word = chars.get(i + 1).is_some_and(|n| n.is_alphanumeric());
            if !(prev_word && next_word) {
                i += 1;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    let mut s = out.split_whitespace().collect::<Vec<_>>().join(" ");
    for task in ["[ ] ", "[x] ", "[X] "] {
        if let Some(r) = s.strip_prefix(task) {
            s = r.to_string();
        }
    }
    s
}

/// Shortens text to at most max characters, cutting at a word boundary and adding "…".
fn shorten(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let cut: String = s.chars().take(max.saturating_sub(1)).collect();
    let cut = match cut.rfind(' ') {
        Some(i) if i >= cut.len() / 2 => &cut[..i],
        _ => cut.as_str(),
    };
    let cut = cut.trim_end_matches(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ':' | '.' | '-' | '—'));
    format!("{}…", cut)
}

/// Reads the bullet list under the release notes' changes heading ("## Changes",
/// "## What's Changed", ...). Returns None when there is no such heading or it has no bullets,
/// so the caller can fall back to the plain excerpt.
pub fn changes_from_notes(notes: &str) -> Option<ChangeNotes> {
    let lines: Vec<&str> = notes.lines().collect();
    let (start, level) = lines.iter().enumerate().find_map(|(i, l)| {
        heading_of(l).filter(|(_, t)| is_changes_heading(t)).map(|(lv, _)| (i + 1, lv))
    })?;
    let mut bullets: Vec<String> = Vec::new();
    let mut in_code = false;
    let mut last_was_bullet = false;
    for line in &lines[start..] {
        let t = line.trim();
        if t.starts_with("\u{60}\u{60}\u{60}") || t.starts_with("~~~") {
            in_code = !in_code;
            last_was_bullet = false;
            continue;
        }
        if in_code {
            continue;
        }
        if let Some((lv, _)) = heading_of(line) {
            // A deeper subheading stays inside the section; anything else ends it.
            if lv <= level {
                break;
            }
            last_was_bullet = false;
            continue;
        }
        if t.starts_with("**Full Changelog") {
            break;
        }
        if let Some(body) = bullet_text(line) {
            let text = plain_text(body);
            if !text.is_empty() && !text.split_whitespace().next().is_some_and(is_hex64) {
                bullets.push(text);
            }
            last_was_bullet = true;
            continue;
        }
        // An indented line right after a bullet continues it.
        if last_was_bullet && !t.is_empty() && line.starts_with([' ', '\t']) {
            if let Some(last) = bullets.last_mut() {
                last.push(' ');
                last.push_str(&plain_text(t));
            }
            continue;
        }
        last_was_bullet = false;
    }
    if bullets.is_empty() {
        return None;
    }
    let more = bullets.len().saturating_sub(MAX_CHANGE_ITEMS);
    let items = bullets.iter().take(MAX_CHANGE_ITEMS).map(|b| shorten(b, MAX_CHANGE_CHARS)).collect();
    Some(ChangeNotes { items, more })
}

pub fn update_dir() -> PathBuf {
    std::env::temp_dir().join(UPDATE_DIR_NAME)
}

/// Deletes everything in the update folder. Called at every startup, which also removes the
/// installer left behind by an update (the installer is still running when Vigil exits).
pub fn cleanup_update_dir() {
    let dir = update_dir();
    if !dir.exists() {
        return;
    }
    let mut failed = 0;
    if let Ok(entries) = fs::read_dir(&dir) {
        for e in entries.flatten() {
            let p = e.path();
            let r = if p.is_dir() { fs::remove_dir_all(&p) } else { fs::remove_file(&p) };
            if r.is_err() {
                failed += 1;
            }
        }
    }
    let _ = fs::remove_dir(&dir);
    if failed > 0 {
        crate::diag::log(format!("update: {} leftover file(s) in {} could not be removed yet", failed, dir.display()));
    } else {
        crate::diag::log(format!("update: cleaned {}", dir.display()));
    }
}

fn remove_quietly(p: &Path) {
    if p.exists() {
        if let Err(e) = fs::remove_file(p) {
            crate::diag::log(format!("update: could not delete {}: {}", p.display(), e));
        }
    }
}

fn clear_update_files() {
    if let Ok(entries) = fs::read_dir(update_dir()) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                remove_quietly(&p);
            }
        }
    }
}

// ---------------------------------------------------------------- HTTP via curl

fn explorer_exe() -> PathBuf {
    #[cfg(windows)]
    if let Some((w, _)) = crate::proc::system_dirs() {
        return w.join("explorer.exe");
    }
    PathBuf::from("explorer.exe")
}

fn curl_bin() -> &'static str {
    if cfg!(windows) { "curl.exe" } else { "curl" }
}

struct Resp {
    status: u16,
    location: Option<String>,
    content_length: Option<u64>,
}

fn parse_headers(text: &str) -> Resp {
    let mut status = 0;
    let mut location = None;
    let mut content_length = None;
    for line in text.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix("HTTP/") {
            status = rest.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
            location = None;
            content_length = None;
        } else if let Some((k, v)) = l.split_once(':') {
            if k.eq_ignore_ascii_case("location") {
                location = Some(v.trim().to_string());
            } else if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().ok();
            }
        }
    }
    Resp { status, location, content_length }
}

fn net_error(code: Option<i32>, stderr: &str) -> UpdateError {
    let msg = match code {
        Some(6) => "Can't reach GitHub. Check your internet connection and try again.",
        Some(7) => "Couldn't connect to GitHub. Check your internet connection and try again.",
        Some(28) => "GitHub took too long to respond. Try again in a moment.",
        Some(35) | Some(60) => "The secure connection to GitHub failed.",
        _ => "Couldn't reach GitHub. Check your internet connection and try again.",
    };
    crate::diag::log(format!("update: curl failed ({:?}): {}", code, stderr.trim()));
    UpdateError::new(msg)
}

fn http_error(status: u16) -> UpdateError {
    match status {
        403 | 429 => UpdateError::new("GitHub is limiting requests right now. Wait a few minutes and try again."),
        404 => UpdateError::new("No published release was found on GitHub."),
        s if s >= 500 => UpdateError::new("GitHub is having trouble right now. Try again later."),
        s => UpdateError::new(format!("GitHub returned an unexpected response (HTTP {}).", s)),
    }
}

fn cancelled() -> UpdateError {
    UpdateError { message: "Download cancelled.".into(), offer_release_page: false, release_url: RELEASES_PAGE.into(), cancelled: true }
}

/// GET url into out, following redirects manually and checking every hop.
fn fetch(url: &str, out: &Path, max_time: u64, max_bytes: u64, mut progress: Option<&mut dyn FnMut(u64, u64)>) -> Result<(), UpdateError> {
    if !allowed_request_url(url) {
        crate::diag::log(format!("update: refused URL {}", url));
        return Err(UpdateError::new("Refused a download address that isn't a Vigil release on GitHub.").offer(RELEASES_PAGE));
    }
    let mut current = url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        if CANCEL.load(Ordering::SeqCst) {
            return Err(cancelled());
        }
        let headers = out.with_extension("headers");
        remove_quietly(out);
        let mut child = hidden_command(curl_bin())
            .args(["-sS", "--proto", "=https", "--max-time"])
            .arg(max_time.to_string())
            .arg("--max-filesize")
            .arg(max_bytes.to_string())
            .arg("-A")
            .arg(concat!("Vigil/", env!("CARGO_PKG_VERSION"), " (https://github.com/aprilsmeeow/vigil)"))
            .arg("-H")
            .arg("Accept: application/vnd.github+json, application/octet-stream;q=0.9, */*;q=0.8")
            .arg("-D")
            .arg(&headers)
            .arg("-o")
            .arg(out)
            .arg(&current)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                crate::diag::log(format!("update: could not start curl: {}", e));
                UpdateError::new("Couldn't start the download tool (curl).")
            })?;
        let started = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break Ok(s),
                Ok(None) => {}
                Err(e) => break Err(e),
            }
            if CANCEL.load(Ordering::SeqCst) || started.elapsed() > Duration::from_secs(max_time + 15) {
                let by_user = CANCEL.load(Ordering::SeqCst);
                let _ = child.kill();
                let _ = child.wait();
                remove_quietly(out);
                remove_quietly(&headers);
                return Err(if by_user { cancelled() } else { net_error(Some(28), "timeout") });
            }
            if let Some(p) = progress.as_deref_mut() {
                let got = fs::metadata(out).map(|m| m.len()).unwrap_or(0);
                let total = fs::read_to_string(&headers).ok().map(|h| parse_headers(&h).content_length.unwrap_or(0)).unwrap_or(0);
                p(got, total);
            }
            std::thread::sleep(Duration::from_millis(150));
        };
        let mut stderr = String::new();
        if let Some(mut e) = child.stderr.take() {
            let _ = e.read_to_string(&mut stderr);
        }
        let header_text = fs::read_to_string(&headers).unwrap_or_default();
        remove_quietly(&headers);
        let status = match status {
            Ok(s) => s,
            Err(e) => return Err(net_error(None, &e.to_string())),
        };
        if !status.success() {
            remove_quietly(out);
            return Err(net_error(status.code(), &stderr));
        }
        let resp = parse_headers(&header_text);
        if (300..400).contains(&resp.status) {
            remove_quietly(out);
            let Some(loc) = resp.location else {
                return Err(UpdateError::new("GitHub sent a redirect without a destination."));
            };
            let next = resolve_location(&current, &loc);
            if !allowed_redirect_url(&next) {
                crate::diag::log(format!("update: refused redirect to {}", next.split('?').next().unwrap_or("")));
                return Err(UpdateError::new("GitHub redirected the download to an unexpected address, so it was stopped.").offer(RELEASES_PAGE));
            }
            current = next;
            continue;
        }
        if resp.status != 200 {
            remove_quietly(out);
            crate::diag::log(format!("update: HTTP {} from {}", resp.status, current.split('?').next().unwrap_or("")));
            return Err(http_error(resp.status));
        }
        return Ok(());
    }
    Err(UpdateError::new("Too many redirects from GitHub."))
}

fn fetch_text(url: &str, max_time: u64) -> Result<String, UpdateError> {
    let dir = update_dir();
    fs::create_dir_all(&dir).map_err(|e| UpdateError::new(format!("Couldn't create the update folder: {}", e)))?;
    let tmp = dir.join(format!("fetch-{}.tmp", uuid::Uuid::new_v4().simple()));
    let r = fetch(url, &tmp, max_time, 8 * 1024 * 1024, None);
    let text = r.and_then(|_| fs::read_to_string(&tmp).map_err(|e| UpdateError::new(format!("Couldn't read GitHub's response: {}", e))));
    remove_quietly(&tmp);
    text
}

// ---------------------------------------------------------------- release parsing

struct Release {
    version: String,
    tag: String,
    url: String,
    notes: String,
    setup: Option<(String, String)>,
    sums: Option<String>,
}

fn latest_release() -> Result<Release, UpdateError> {
    let body = fetch_text(LATEST_API, 20)?;
    let v: serde_json::Value = serde_json::from_str(&body).map_err(|_| UpdateError::new("GitHub returned an unreadable response."))?;
    if v["draft"].as_bool().unwrap_or(false) || v["prerelease"].as_bool().unwrap_or(false) {
        return Err(UpdateError::new("The latest release on GitHub is a draft or pre-release, so it was skipped."));
    }
    let tag = v["tag_name"].as_str().unwrap_or("").to_string();
    if parse_version(&tag).is_none() {
        return Err(UpdateError::new(format!("The latest release has an unrecognized version name ({}).", tag)));
    }
    let version = tag.trim_start_matches(['v', 'V']).to_string();
    let url = v["html_url"]
        .as_str()
        .filter(|u| u.starts_with("https://github.com/aprilsmeeow/vigil/releases/"))
        .map(str::to_string)
        .unwrap_or_else(|| format!("https://github.com/aprilsmeeow/vigil/releases/tag/{}", tag));
    let mut setup = None;
    let mut sums = None;
    if let Some(assets) = v["assets"].as_array() {
        for a in assets {
            let name = a["name"].as_str().unwrap_or("");
            let dl = a["browser_download_url"].as_str().unwrap_or("");
            if !allowed_request_url(dl) {
                continue;
            }
            if name.to_ascii_lowercase().ends_with("x64-setup.exe") && !name.contains(['/', '\\']) {
                setup = Some((name.to_string(), dl.to_string()));
            } else if name == SUMS_ASSET {
                sums = Some(dl.to_string());
            }
        }
    }
    Ok(Release { version, tag, url, notes: v["body"].as_str().unwrap_or("").to_string(), setup, sums })
}

/// Returns (hash, source) for the setup asset.
fn expected_hash(rel: &Release, setup_name: &str) -> Result<(String, &'static str), UpdateError> {
    if let Some(sums_url) = &rel.sums {
        match fetch_text(sums_url, 20) {
            Ok(text) => {
                if let Some(h) = hash_from_sums(&text, setup_name) {
                    return Ok((h, "SHA256SUMS.txt"));
                }
                crate::diag::log(format!("update: {} has no entry for {}", SUMS_ASSET, setup_name));
            }
            Err(e) if e.cancelled => return Err(e),
            Err(e) => crate::diag::log(format!("update: could not fetch {}: {}", SUMS_ASSET, e.message)),
        }
    }
    if let Some(h) = hash_from_notes(&rel.notes, setup_name) {
        return Ok((h, "release notes"));
    }
    Err(UpdateError::new("This release doesn't publish a SHA-256 checksum for its installer, so Vigil won't install it. Download it from the release page and check it yourself.").offer(&rel.url))
}

fn sha256_file(p: &Path) -> std::io::Result<String> {
    let mut f = File::open(p)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

struct BusyGuard;
impl Drop for BusyGuard {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::SeqCst);
    }
}
fn begin() -> Result<BusyGuard, UpdateError> {
    if BUSY.swap(true, Ordering::SeqCst) {
        return Err(UpdateError::new("An update is already in progress."));
    }
    CANCEL.store(false, Ordering::SeqCst);
    Ok(BusyGuard)
}

// ---------------------------------------------------------------- public API

pub fn check() -> Result<UpdateCheck, UpdateError> {
    let _b = begin()?;
    crate::diag::log("update: checking GitHub for the latest release");
    let rel = latest_release().inspect_err(|e| crate::diag::log(format!("update: check failed: {}", e.message)))?;
    let current = env!("CARGO_PKG_VERSION").to_string();
    let newer = is_newer(&rel.version, &current);
    let changes = changes_from_notes(&rel.notes);
    let checksum_available = match &rel.setup {
        Some((name, _)) if newer => expected_hash(&rel, name).is_ok(),
        _ => false,
    };
    crate::diag::log(format!("update: current {}, latest {} ({}), checksum available: {}", current, rel.version, rel.tag, checksum_available));
    Ok(UpdateCheck {
        current_version: current,
        latest_version: rel.version,
        update_available: newer,
        release_url: rel.url,
        notes_excerpt: notes_excerpt(&rel.notes, 280),
        notes_changes: changes.as_ref().map(|c| c.items.clone()).unwrap_or_default(),
        notes_more: changes.as_ref().map(|c| c.more).unwrap_or(0),
        checksum_available,
        setup_name: rel.setup.map(|s| s.0),
    })
}

pub fn download(progress: &mut dyn FnMut(UpdateProgress)) -> Result<DownloadResult, UpdateError> {
    let _b = begin()?;
    *VERIFIED.lock().unwrap_or_else(|p| p.into_inner()) = None;
    let result = download_inner(progress);
    if let Err(e) = &result {
        crate::diag::log(format!("update: download stopped: {}", e.message));
        // Remove partial or rejected downloads right away.
        clear_update_files();
    }
    result
}

fn download_inner(progress: &mut dyn FnMut(UpdateProgress)) -> Result<DownloadResult, UpdateError> {
    let rel = latest_release()?;
    let current = env!("CARGO_PKG_VERSION");
    if !is_newer(&rel.version, current) {
        return Err(UpdateError::new("You're on the latest version."));
    }
    let Some((setup_name, setup_url)) = rel.setup.clone() else {
        return Err(UpdateError::new("The latest release has no Windows installer.").offer(&rel.url));
    };
    progress(UpdateProgress { downloaded: 0, total: 0, phase: "checksum".into() });
    let (want, source) = expected_hash(&rel, &setup_name)?;
    let dir = update_dir();
    fs::create_dir_all(&dir).map_err(|e| UpdateError::new(format!("Couldn't create the update folder: {}", e)))?;
    let dest = dir.join(&setup_name);
    crate::diag::log(format!("update: downloading {} {} to {}", rel.tag, setup_name, dest.display()));
    let mut report = |got: u64, total: u64| progress(UpdateProgress { downloaded: got, total, phase: "download".into() });
    fetch(&setup_url, &dest, 900, MAX_INSTALLER_BYTES, Some(&mut report))?;
    progress(UpdateProgress { downloaded: 0, total: 0, phase: "verify".into() });
    let got = sha256_file(&dest).map_err(|e| UpdateError::new(format!("Couldn't read the downloaded installer: {}", e)))?;
    let mut magic = [0u8; 2];
    let looks_exe = File::open(&dest).and_then(|mut f| f.read_exact(&mut magic)).is_ok() && &magic == b"MZ";
    if got != want || !looks_exe {
        remove_quietly(&dest);
        crate::diag::log(format!("update: SHA-256 mismatch for {} (expected {}, got {}); deleted", setup_name, want, got));
        return Err(UpdateError::new("The downloaded installer didn't match its published SHA-256, so it was deleted and won't be run. Try again later, or download it from the release page.").offer(&rel.url));
    }
    crate::diag::log(format!("update: {} verified (sha256 {}, from {})", setup_name, got, source));
    *VERIFIED.lock().unwrap_or_else(|p| p.into_inner()) = Some((dest.clone(), got.clone()));
    Ok(DownloadResult {
        version: rel.version,
        setup_path: dest.to_string_lossy().into_owned(),
        sha256: got,
        checksum_source: source.into(),
    })
}

pub fn cancel() {
    CANCEL.store(true, Ordering::SeqCst);
    crate::diag::log("update: cancel requested");
}

/// Starts the verified installer visibly. The caller then exits Vigil.
/// The installer file stays until the next startup, which deletes the update folder,
/// because the installer is still running (and may relaunch Vigil) when this process ends.
pub fn launch_installer() -> Result<(), UpdateError> {
    let verified = VERIFIED.lock().unwrap_or_else(|p| p.into_inner()).clone();
    let Some((path, want)) = verified.filter(|(p, _)| p.is_file()) else {
        return Err(UpdateError::new("No verified installer is ready."));
    };
    if !cfg!(windows) {
        return Err(UpdateError::new("Installing updates is only supported on Windows."));
    }
    if path.parent() != Some(update_dir().as_path()) {
        return Err(UpdateError::new("The installer is not in the update folder."));
    }
    let got = sha256_file(&path).unwrap_or_default();
    if got != want {
        remove_quietly(&path);
        crate::diag::log("update: installer changed after verification; deleted");
        return Err(UpdateError::new("The downloaded installer changed after it was checked, so it was deleted.").offer(RELEASES_PAGE));
    }
    // Started through Explorer so the installer (and the Vigil it relaunches) runs with the
    // user's normal rights even when Vigil itself is running elevated from the admin copy.
    hidden_command(explorer_exe())
        .arg(&path)
        .spawn()
        .map_err(|e| UpdateError::new(format!("Couldn't start the installer: {}", e)))?;
    crate::diag::log(format!("update: started installer {}; exiting Vigil", path.display()));
    Ok(())
}

pub fn discard() {
    if let Some((p, _)) = VERIFIED.lock().unwrap_or_else(|p| p.into_inner()).take() {
        remove_quietly(&p);
        crate::diag::log("update: downloaded installer discarded");
    }
}

/// Opens Vigil's GitHub issues page (for reporting false flags) in the default browser.
pub fn open_issues_page() -> Result<(), String> {
    if !cfg!(windows) {
        return Err("Opening links is only supported on Windows.".into());
    }
    hidden_command(explorer_exe())
        .arg("https://github.com/aprilsmeeow/vigil/issues")
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Opens the release page in the default browser.
pub fn open_release_page(url: &str) -> Result<(), String> {
    let url = if url.starts_with("https://github.com/aprilsmeeow/vigil/releases") && !url.contains(['"', ' ', '\'']) { url } else { RELEASES_PAGE };
    if !cfg!(windows) {
        return Err("Opening links is only supported on Windows.".into());
    }
    hidden_command(explorer_exe()).arg(url).spawn().map(|_| ()).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_numerically() {
        assert!(is_newer("v1.2.6", "1.2.5"));
        assert!(is_newer("1.10.0", "1.9.9"));
        assert!(!is_newer("v1.2.5", "1.2.5"));
        assert!(!is_newer("1.2.4", "1.2.5"));
        assert!(!is_newer("1.3.0-beta", "1.2.5"));
        assert!(!is_newer("garbage", "1.2.5"));
        assert_eq!(parse_version("v1.2"), Some(vec![1, 2]));
    }

    #[test]
    fn only_this_repos_github_urls_are_accepted() {
        assert!(allowed_request_url(LATEST_API));
        assert!(allowed_request_url("https://github.com/aprilsmeeow/vigil/releases/download/v1.2.6/Vigil_1.2.6_x64-setup.exe"));
        assert!(!allowed_request_url("http://github.com/aprilsmeeow/vigil/releases/download/v1.2.6/a.exe"));
        assert!(!allowed_request_url("https://github.com/evil/vigil/releases/download/v1/a.exe"));
        assert!(!allowed_request_url("https://github.com.evil.com/aprilsmeeow/vigil/releases/download/v1/a.exe"));
        assert!(!allowed_request_url("https://github.com/aprilsmeeow/vigil/../../evil"));
        assert!(!allowed_request_url("https://evil.com/aprilsmeeow/vigil/releases/download/v1/a.exe"));
        assert!(allowed_redirect_url("https://release-assets.githubusercontent.com/github-production-release-asset/1/x?sig=a"));
        assert!(allowed_redirect_url("https://objects.githubusercontent.com/x"));
        assert!(!allowed_redirect_url("https://evil.githubusercontent.com/x"));
        assert!(!allowed_redirect_url("https://release-assets.githubusercontent.com.evil.com/x"));
        assert_eq!(resolve_location("https://github.com/a", "/b"), "https://github.com/b");
    }

    #[test]
    fn checksums_parse_from_sums_and_notes() {
        let h = "1f389e9e7e5160dbec764bef9075ed0ac5f6d5a1f8c52d0bac684c7d6facfe11";
        let sums = format!("{}  Vigil_1.2.5_x64-setup.exe\n{}  Vigil_1.2.5_x64_portable.exe\n", h, "a".repeat(64));
        assert_eq!(hash_from_sums(&sums, "Vigil_1.2.5_x64-setup.exe").as_deref(), Some(h));
        assert_eq!(hash_from_sums(&format!("{} *Vigil_1.2.5_x64-setup.exe", h), "Vigil_1.2.5_x64-setup.exe").as_deref(), Some(h));
        assert_eq!(hash_from_sums(&sums, "Vigil_1.2.6_x64-setup.exe"), None);
        let notes = format!("## SHA-256 checksums\n\n```\n{}  Vigil_1.2.5_x64-setup.exe\n{}  Vigil_1.2.5_x64_portable.exe\n```\n", h.to_uppercase(), "b".repeat(64));
        assert_eq!(hash_from_notes(&notes, "Vigil_1.2.5_x64-setup.exe").as_deref(), Some(h));
        assert_eq!(hash_from_notes("no hashes here Vigil_1.2.5_x64-setup.exe", "Vigil_1.2.5_x64-setup.exe"), None);
    }

    #[test]
    fn excerpt_skips_headings_and_checksums() {
        let notes = "**Intro**\n\n## New\n\n- First thing\n- Second thing\n\n```\n1f389e9e7e5160dbec764bef9075ed0ac5f6d5a1f8c52d0bac684c7d6facfe11  a.exe\n```\n";
        assert_eq!(notes_excerpt(notes, 280), "Intro · First thing · Second thing");
    }

    #[test]
    fn headers_parse() {
        let r = parse_headers("HTTP/1.1 302 Found\r\nLocation: https://release-assets.githubusercontent.com/x\r\n\r\n");
        assert_eq!(r.status, 302);
        assert_eq!(r.location.as_deref(), Some("https://release-assets.githubusercontent.com/x"));
        let r = parse_headers("HTTP/2 200 \r\ncontent-length: 123\r\n");
        assert_eq!(r.content_length, Some(123));
    }

    #[test]
    fn changes_read_from_changes_heading_as_plain_text() {
        let notes = "## Changes\n\n- **Mark safe** now also watches the file.\n- The Dashboard says \u{60}Windows 11\u{60}.\n- See [the docs](https://example.com/x) for _details_.\n\n**Tagline**\n\n## Updating\n\n- Not a change\n";
        let c = changes_from_notes(notes).unwrap();
        assert_eq!(c.items, vec!["Mark safe now also watches the file.", "The Dashboard says Windows 11.", "See the docs for details."]);
        assert_eq!(c.more, 0);
    }

    #[test]
    fn changes_accept_other_headings_and_skip_text_before_them() {
        for h in ["## What's Changed", "### What changed:", "**Changes**", "## Changelog", "## Changes in 1.2.8"] {
            let notes = format!("**Free, lightweight Windows security.**\n\n{}\n\n* First\n* Second\n\n## Downloads\n\n- Vigil_setup.exe\n", h);
            let c = changes_from_notes(&notes).unwrap_or_else(|| panic!("no section for {}", h));
            assert_eq!(c.items, vec!["First", "Second"], "{}", h);
        }
    }

    #[test]
    fn changes_are_limited_and_shortened() {
        let long = "- Fixed a false positive where attach.dll, a standard library in the Java runtime bundled with Minecraft and CurseForge, was flagged as a clean cheat loader.";
        let mut notes = String::from("## Changes\n\n");
        notes.push_str(long);
        notes.push('\n');
        for i in 2..=7 {
            notes.push_str(&format!("- Change number {}\n", i));
        }
        let c = changes_from_notes(&notes).unwrap();
        assert_eq!(c.items.len(), MAX_CHANGE_ITEMS);
        assert_eq!(c.more, 2);
        assert!(c.items[0].chars().count() <= MAX_CHANGE_CHARS, "{}", c.items[0]);
        assert!(c.items[0].ends_with('…'));
        assert_eq!(c.items[1], "Change number 2");
    }

    #[test]
    fn changes_join_wrapped_bullets_and_ignore_code_blocks() {
        let notes = "## Changes\n\n1. First part\n   continued here\n2. Second\n\n\u{60}\u{60}\u{60}\n- not a bullet\n\u{60}\u{60}\u{60}\n\n## SHA-256 checksums\n\n- d176fd3959648cfbd10f2076505ea094e9182c0e5efb83b56922b1fc7bb7d801  a.exe\n";
        let c = changes_from_notes(notes).unwrap();
        assert_eq!(c.items, vec!["First part continued here", "Second"]);
    }

    #[test]
    fn changes_fall_back_when_there_is_no_section() {
        assert_eq!(changes_from_notes("**Intro**\n\n## New\n\n- First thing\n"), None);
        assert_eq!(changes_from_notes("## Changes\n\nJust a paragraph.\n\n## Downloads\n\n- a\n"), None);
        assert_eq!(changes_from_notes(""), None);
        // Old excerpt still works for those notes.
        assert_eq!(notes_excerpt("**Intro**\n\n## New\n\n- First thing\n", 280), "Intro · First thing");
    }

    #[test]
    fn changes_keep_snake_case_names() {
        let c = changes_from_notes("## Changes\n\n- Renamed my_file_name and __init__ stays readable\n").unwrap();
        assert_eq!(c.items, vec!["Renamed my_file_name and init stays readable"]);
    }
}
