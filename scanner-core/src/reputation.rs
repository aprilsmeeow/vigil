//! On-demand SHA-256 hash reputation lookup (VirusTotal API v3 & MalwareBazaar).
//! Never runs automatically and never intercepts network traffic — invoked only when the user
//! clicks "Check Hash Reputation" for a specific detection.

use crate::models::{AppSettings, ReputationLookupResponse, ReputationProviderResult};
use chrono::Utc;
use crate::proc::hidden_command;

pub fn lookup_hash_reputation(sha256: &str, settings: &AppSettings) -> ReputationLookupResponse {
    let clean_hash = sha256.trim().to_ascii_lowercase();
    let vt = lookup_virustotal(&clean_hash, settings.virustotal_api_key.trim());
    let mb = lookup_malwarebazaar(&clean_hash, settings.malwarebazaar_auth_key.trim());
    ReputationLookupResponse {
        sha256: clean_hash,
        checked_at: Utc::now().to_rfc3339(),
        providers: vec![vt, mb],
    }
}

fn lookup_virustotal(sha256: &str, api_key: &str) -> ReputationProviderResult {
    if api_key.is_empty() {
        return ReputationProviderResult {
            provider: "VirusTotal".to_string(),
            status: "no_key".to_string(),
            detection_ratio: None,
            malicious_count: None,
            total_engines: None,
            family_names: vec![],
            first_seen: None,
            permalink: None,
            message: "No VirusTotal API key configured. Add one in Settings > API Keys.".to_string(),
        };
    }

    let url = format!("https://www.virustotal.com/api/v3/files/{}", sha256);
    match run_curl_request(&virustotal_curl_args(&url), &format!("x-apikey: {}\n", api_key)) {
        Ok((status_code, body)) => parse_virustotal_response(sha256, status_code, &body),
        Err(err) => ReputationProviderResult {
            provider: "VirusTotal".to_string(),
            status: "error".to_string(),
            detection_ratio: None,
            malicious_count: None,
            total_engines: None,
            family_names: vec![],
            first_seen: None,
            permalink: None,
            message: format!("Network lookup failed: {}", err),
        },
    }
}

fn lookup_malwarebazaar(sha256: &str, auth_key: &str) -> ReputationProviderResult {
    if auth_key.is_empty() {
        return ReputationProviderResult {
            provider: "MalwareBazaar".to_string(),
            status: "no_key".to_string(),
            detection_ratio: None,
            malicious_count: None,
            total_engines: None,
            family_names: vec![],
            first_seen: None,
            permalink: None,
            message: "No MalwareBazaar Auth-Key configured. Add one in Settings > API Keys."
                .to_string(),
        };
    }

    let data = format!("query=get_info&hash={}", sha256);
    match run_curl_request(&malwarebazaar_curl_args(&data), &format!("Auth-Key: {}\n", auth_key)) {
        Ok((status_code, body)) => parse_malwarebazaar_response(sha256, status_code, &body),
        Err(err) => ReputationProviderResult {
            provider: "MalwareBazaar".to_string(),
            status: "error".to_string(),
            detection_ratio: None,
            malicious_count: None,
            total_engines: None,
            family_names: vec![],
            first_seen: None,
            permalink: None,
            message: format!("Network lookup failed: {}", err),
        },
    }
}

/// curl arguments for the VirusTotal lookup. The API key is NOT among them: the
/// "x-apikey" header is fed to curl on stdin via `-H @-`, so other processes cannot
/// read it from the process list.
fn virustotal_curl_args(url: &str) -> Vec<String> {
    ["-sS", "--max-time", "12", "-H", "@-", "-w", "\n%{http_code}", url]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

/// curl arguments for the MalwareBazaar lookup. The Auth-Key header goes through stdin.
fn malwarebazaar_curl_args(data: &str) -> Vec<String> {
    [
        "-sS",
        "--max-time",
        "12",
        "-X",
        "POST",
        "-H",
        "@-",
        "-d",
        data,
        "-w",
        "\n%{http_code}",
        "https://mb-api.abuse.ch/api/v1/",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// Run curl, writing `stdin_headers` (one header per line) to its standard input.
fn run_curl_request(args: &[String], stdin_headers: &str) -> Result<(u16, String), String> {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = hidden_command("curl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to invoke curl: {}", e))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_headers.as_bytes())
            .map_err(|e| format!("Failed to send request headers: {}", e))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("curl failed: {}", e))?;
    let raw = String::from_utf8_lossy(&out.stdout).to_string();
    if let Some((body, code_str)) = raw.rsplit_once('\n') {
        let code = code_str.trim().parse::<u16>().unwrap_or(0);
        Ok((code, body.to_string()))
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

pub fn parse_virustotal_response(
    sha256: &str,
    http_status: u16,
    body: &str,
) -> ReputationProviderResult {
    if http_status == 404 {
        return ReputationProviderResult {
            provider: "VirusTotal".to_string(),
            status: "not_found".to_string(),
            detection_ratio: None,
            malicious_count: None,
            total_engines: None,
            family_names: vec![],
            first_seen: None,
            permalink: None,
            message: "Hash not found in VirusTotal database.".to_string(),
        };
    }
    if http_status == 429 {
        return ReputationProviderResult {
            provider: "VirusTotal".to_string(),
            status: "rate_limited".to_string(),
            detection_ratio: None,
            malicious_count: None,
            total_engines: None,
            family_names: vec![],
            first_seen: None,
            permalink: None,
            message: "VirusTotal API rate limit reached (HTTP 429). Try again later.".to_string(),
        };
    }
    if http_status != 200 {
        return ReputationProviderResult {
            provider: "VirusTotal".to_string(),
            status: "error".to_string(),
            detection_ratio: None,
            malicious_count: None,
            total_engines: None,
            family_names: vec![],
            first_seen: None,
            permalink: None,
            message: format!("VirusTotal returned HTTP {}.", http_status),
        };
    }

    let val: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return ReputationProviderResult {
                provider: "VirusTotal".to_string(),
                status: "error".to_string(),
                detection_ratio: None,
                malicious_count: None,
                total_engines: None,
                family_names: vec![],
                first_seen: None,
                permalink: None,
                message: format!("Invalid JSON from VirusTotal: {}", e),
            }
        }
    };

    let attrs = &val["data"]["attributes"];
    let stats = &attrs["last_analysis_stats"];
    let malicious = stats["malicious"].as_u64().unwrap_or(0) as u32;
    let suspicious = stats["suspicious"].as_u64().unwrap_or(0) as u32;
    let undetected = stats["undetected"].as_u64().unwrap_or(0) as u32;
    let harmless = stats["harmless"].as_u64().unwrap_or(0) as u32;
    let total = malicious + suspicious + undetected + harmless;

    let mut families = Vec::new();
    if let Some(label) = attrs["popular_threat_classification"]["suggested_threat_label"].as_str() {
        families.push(label.to_string());
    }
    if let Some(arr) = attrs["popular_threat_classification"]["popular_threat_name"].as_array() {
        for item in arr.iter().take(4) {
            if let Some(v) = item["value"].as_str() {
                if !families.iter().any(|f| f == v) {
                    families.push(v.to_string());
                }
            }
        }
    }

    let first_seen = attrs["first_submission_date"]
        .as_i64()
        .and_then(|ts| chrono::DateTime::from_timestamp(ts, 0))
        .map(|dt| dt.to_rfc3339());

    ReputationProviderResult {
        provider: "VirusTotal".to_string(),
        status: "found".to_string(),
        detection_ratio: Some(format!("{}/{}", malicious, total)),
        malicious_count: Some(malicious),
        total_engines: Some(total),
        family_names: families,
        first_seen,
        permalink: Some(format!("https://www.virustotal.com/gui/file/{}", sha256)),
        message: format!("Flagged by {}/{} engines on VirusTotal.", malicious, total),
    }
}

pub fn parse_malwarebazaar_response(
    sha256: &str,
    http_status: u16,
    body: &str,
) -> ReputationProviderResult {
    if http_status == 429 {
        return ReputationProviderResult {
            provider: "MalwareBazaar".to_string(),
            status: "rate_limited".to_string(),
            detection_ratio: None,
            malicious_count: None,
            total_engines: None,
            family_names: vec![],
            first_seen: None,
            permalink: None,
            message: "MalwareBazaar API rate limit reached (HTTP 429).".to_string(),
        };
    }
    if http_status != 200 {
        return ReputationProviderResult {
            provider: "MalwareBazaar".to_string(),
            status: "error".to_string(),
            detection_ratio: None,
            malicious_count: None,
            total_engines: None,
            family_names: vec![],
            first_seen: None,
            permalink: None,
            message: format!("MalwareBazaar returned HTTP {}.", http_status),
        };
    }

    let val: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return ReputationProviderResult {
                provider: "MalwareBazaar".to_string(),
                status: "error".to_string(),
                detection_ratio: None,
                malicious_count: None,
                total_engines: None,
                family_names: vec![],
                first_seen: None,
                permalink: None,
                message: format!("Invalid JSON from MalwareBazaar: {}", e),
            }
        }
    };

    let qstatus = val["query_status"].as_str().unwrap_or("unknown");
    if qstatus == "hash_not_found" || qstatus == "no_results" {
        return ReputationProviderResult {
            provider: "MalwareBazaar".to_string(),
            status: "not_found".to_string(),
            detection_ratio: None,
            malicious_count: None,
            total_engines: None,
            family_names: vec![],
            first_seen: None,
            permalink: None,
            message: "Hash not found in MalwareBazaar.".to_string(),
        };
    }
    if qstatus != "ok" {
        return ReputationProviderResult {
            provider: "MalwareBazaar".to_string(),
            status: "error".to_string(),
            detection_ratio: None,
            malicious_count: None,
            total_engines: None,
            family_names: vec![],
            first_seen: None,
            permalink: None,
            message: format!("MalwareBazaar query status: {}", qstatus),
        };
    }

    let entry = &val["data"][0];
    let mut families = Vec::new();
    if let Some(sig) = entry["signature"].as_str() {
        if !sig.is_empty() {
            families.push(sig.to_string());
        }
    }
    if let Some(tags) = entry["tags"].as_array() {
        for t in tags.iter().take(4) {
            if let Some(ts) = t.as_str() {
                if !families.iter().any(|f| f == ts) {
                    families.push(ts.to_string());
                }
            }
        }
    }
    let first_seen = entry["first_seen"].as_str().map(|s| s.to_string());

    ReputationProviderResult {
        provider: "MalwareBazaar".to_string(),
        status: "found".to_string(),
        detection_ratio: Some("Known Malware Sample".to_string()),
        malicious_count: Some(1),
        total_engines: Some(1),
        family_names: families.clone(),
        first_seen,
        permalink: Some(format!("https://bazaar.abuse.ch/sample/{}/", sha256)),
        message: format!(
            "Confirmed sample in MalwareBazaar ({}).",
            if families.is_empty() {
                "unclassified".to_string()
            } else {
                families.join(", ")
            }
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curl_args_never_contain_the_api_key() {
        let vt_key = "vt-super-secret-key-1234";
        let args = virustotal_curl_args("https://www.virustotal.com/api/v3/files/abc");
        assert!(args.iter().all(|a| !a.contains(vt_key)), "{:?}", args);
        assert!(args.windows(2).any(|w| w[0] == "-H" && w[1] == "@-"));

        let mb_key = "mb-super-secret-key-5678";
        let args = malwarebazaar_curl_args("query=get_info&hash=abc");
        assert!(args.iter().all(|a| !a.contains(mb_key)), "{:?}", args);
        assert!(args.windows(2).any(|w| w[0] == "-H" && w[1] == "@-"));
        assert!(!args.iter().any(|a| a.starts_with("Auth-Key") || a.starts_with("x-apikey")));
    }
}
