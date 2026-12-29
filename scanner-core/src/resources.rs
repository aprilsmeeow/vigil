//! Resource Access Analyzer (strictly user-mode, scan-only).
//! Separates:
//! 1. "can_access": Statically derived capabilities from PE imports, embedded strings,
//!    manifest privilege hints, and path context.
//! 2. "has_accessed": Observed user-mode runtime & forensic evidence (file timestamps,
//!    Zone.Identifier ADS on Windows, user-mode running-process check on Windows, readable
//!    Prefetch filename presence if accessible). Never fabricates runtime traces.

use crate::models::{ObservedResourceAccess, ResourceAccessReport, ResourceCapability};
use crate::pe::PeInfo;
use chrono::{DateTime, Utc};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::SystemTime;

fn format_system_time(st: SystemTime) -> String {
    let dt: DateTime<Utc> = st.into();
    dt.to_rfc3339()
}

pub fn analyze_resource_access(
    file_path: &Path,
    pe_info: Option<&PeInfo>,
    extracted_strings: &[String],
) -> ResourceAccessReport {
    let mut can_access: Vec<ResourceCapability> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let mut add_cap = |category: &str, resource: &str, access_level: &str, evidence: String| {
        let key = format!("{}::{}", category, resource);
        if seen.insert(key) {
            can_access.push(ResourceCapability {
                category: category.to_string(),
                resource: resource.to_string(),
                access_level: access_level.to_string(),
                evidence,
            });
        }
    };

    let lower_strings: Vec<String> = extracted_strings
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let joined_lower = lower_strings.join("\n");

    let mut imported_funcs: HashSet<String> = HashSet::new();
    let mut imported_dlls: HashSet<String> = HashSet::new();
    if let Some(pe) = pe_info {
        for imp in &pe.imports {
            imported_dlls.insert(imp.dll.to_ascii_lowercase());
            for f in &imp.functions {
                imported_funcs.insert(f.to_ascii_lowercase());
            }
        }
    }

    let has_fn = |name: &str| -> bool {
        let l = name.to_ascii_lowercase();
        imported_funcs.contains(&l) || joined_lower.contains(&l)
    };

    // 1. Filesystem capabilities
    let fs_apis: Vec<&str> = [
        "CreateFileA",
        "CreateFileW",
        "WriteFile",
        "DeleteFileA",
        "DeleteFileW",
        "MoveFileExW",
        "CopyFileW",
        "FindFirstFileW",
    ]
    .into_iter()
    .filter(|a| has_fn(a))
    .collect();
    if !fs_apis.is_empty()
        || joined_lower.contains("out-file")
        || joined_lower.contains("set-content")
        || joined_lower.contains("downloadfile")
    {
        add_cap(
            "Filesystem",
            "User & Local Disk Files",
            "Read / Write / Delete",
            if !fs_apis.is_empty() {
                format!("API references: {}", fs_apis.join(", "))
            } else {
                "Script filesystem write/download commands".to_string()
            },
        );
    }

    // 2. Registry capabilities
    let reg_apis: Vec<&str> = [
        "RegOpenKeyExA",
        "RegOpenKeyExW",
        "RegSetValueExA",
        "RegSetValueExW",
        "RegCreateKeyExW",
        "RegDeleteValueW",
    ]
    .into_iter()
    .filter(|a| has_fn(a))
    .collect();
    if !reg_apis.is_empty()
        || joined_lower.contains("currentversion\\run")
        || joined_lower.contains("hkcu:")
        || joined_lower.contains("hklm:")
    {
        add_cap(
            "Registry",
            "Windows Registry (HKCU / HKLM Autorun & Config)",
            "Read / Modify",
            if !reg_apis.is_empty() {
                format!("Registry APIs: {}", reg_apis.join(", "))
            } else {
                "References Windows Registry Run / hive paths".to_string()
            },
        );
    }

    // 3. Network capabilities
    let net_apis: Vec<&str> = [
        "InternetOpenA",
        "InternetOpenW",
        "InternetOpenUrlA",
        "WinHttpOpen",
        "URLDownloadToFileA",
        "URLDownloadToFileW",
        "WSAStartup",
        "connect",
        "send",
        "recv",
    ]
    .into_iter()
    .filter(|a| has_fn(a))
    .collect();
    let has_net_dll = imported_dlls.contains("wininet.dll")
        || imported_dlls.contains("winhttp.dll")
        || imported_dlls.contains("ws2_32.dll")
        || imported_dlls.contains("urlmon.dll");
    let has_net_script = joined_lower.contains("http://")
        || joined_lower.contains("https://")
        || joined_lower.contains("net.sockets.tcpclient")
        || joined_lower.contains("downloadstring")
        || joined_lower.contains("invoke-webrequest");
    if !net_apis.is_empty() || has_net_dll || has_net_script {
        add_cap(
            "Network",
            "Outbound HTTP/HTTPS & Raw TCP Sockets",
            "Connect / Exfiltrate / Download",
            if !net_apis.is_empty() {
                format!("Network APIs: {}", net_apis.join(", "))
            } else if has_net_dll {
                "Imports Windows networking DLL (WinINet/WinHTTP/Winsock)".to_string()
            } else {
                "Contains URL or network socket commands".to_string()
            },
        );
    }

    // 4. Processes & Memory capabilities
    let proc_apis: Vec<&str> = [
        "OpenProcess",
        "NtOpenProcess",
        "VirtualAllocEx",
        "WriteProcessMemory",
        "ReadProcessMemory",
        "CreateRemoteThread",
        "NtCreateThreadEx",
        "CreateProcessA",
        "CreateProcessW",
        "ShellExecuteA",
        "ShellExecuteW",
    ]
    .into_iter()
    .filter(|a| has_fn(a))
    .collect();
    if !proc_apis.is_empty() || joined_lower.contains("start-process") {
        add_cap(
            "Processes & Memory",
            "Other Running Processes & Virtual Memory",
            "Inspect / Inject / Spawn",
            if !proc_apis.is_empty() {
                format!("Process/memory APIs: {}", proc_apis.join(", "))
            } else {
                "Spawns child processes via Start-Process".to_string()
            },
        );
    }

    // 5. Credentials & Crypto capabilities
    if has_fn("CryptUnprotectData")
        || joined_lower.contains("login data")
        || joined_lower.contains("leveldb")
        || joined_lower.contains("lsass.exe")
    {
        add_cap(
            "Credentials & Crypto",
            "Windows DPAPI, Browser Logins & Session Tokens",
            "Decrypt / Read",
            "References CryptUnprotectData, browser credential stores, or LSASS".to_string(),
        );
    }

    // 6. Input / System / Privilege capabilities
    if has_fn("SetWindowsHookExA")
        || has_fn("SetWindowsHookExW")
        || has_fn("GetAsyncKeyState")
    {
        add_cap(
            "Input & UI",
            "Keyboard State & Active Window Titles",
            "Capture / Hook",
            "References SetWindowsHookEx / GetAsyncKeyState".to_string(),
        );
    }

    if joined_lower.contains("requireadministrator") || joined_lower.contains("highestavailable") {
        add_cap(
            "System Privileges",
            "UAC Elevated Administrator Token",
            "Requested in Manifest",
            "Embedded manifest requests requireAdministrator / highestAvailable".to_string(),
        );
    }

    if joined_lower.contains("zwloaddriver")
        || joined_lower.contains("kdmapper")
        || joined_lower.contains("iqvw64e")
        || has_fn("DeviceIoControl")
    {
        add_cap(
            "System & Devices",
            "Kernel Driver I/O (DeviceIoControl / Driver Loading)",
            "Device Control",
            "References DeviceIoControl or driver-mapping utilities".to_string(),
        );
    }

    drop(add_cap);
    // Baseline capability: any executable/script on disk inherits current user context
    if can_access.is_empty() {
        can_access.push(ResourceCapability {
            category: "User Context".to_string(),
            resource: "Current Windows User Profile & Working Directory".to_string(),
            access_level: "Inherited Standard User Rights".to_string(),
            evidence: "Static analysis found no explicit privileged API imports; inherits launching user permissions".to_string(),
        });
    }

    // =========================================================================
    // Observed user-mode runtime & forensic evidence ("has_accessed")
    // =========================================================================
    let mut has_accessed: Vec<ObservedResourceAccess> = Vec::new();
    #[allow(unused_mut)]
    let mut is_currently_running = false;

    if let Ok(meta) = fs::metadata(file_path) {
        if let Ok(modified) = meta.modified() {
            has_accessed.push(ObservedResourceAccess {
                category: "Filesystem Metadata".to_string(),
                resource: file_path.to_string_lossy().to_string(),
                observed_at: Some(format_system_time(modified)),
                source: "File Metadata (mtime)".to_string(),
                detail: format!("File last modified on disk ({} bytes)", meta.len()),
            });
        }
        if let Ok(accessed) = meta.accessed() {
            has_accessed.push(ObservedResourceAccess {
                category: "Filesystem Metadata".to_string(),
                resource: file_path.to_string_lossy().to_string(),
                observed_at: Some(format_system_time(accessed)),
                source: "File Metadata (atime)".to_string(),
                detail: "Last recorded filesystem read/access timestamp".to_string(),
            });
        }
    }

    // Windows 11 user-mode forensic & live process inspection (no kernel driver / no service)
    #[cfg(windows)]
    {
        inspect_windows_user_mode(file_path, &mut is_currently_running, &mut has_accessed);
    }

    let observation_note = if is_currently_running {
        "User-mode inspection detected an active running process matching this binary. Capabilities above are statically derived; observed entries reflect user-mode metadata and active process checks (no kernel driver or background monitor)."
            .to_string()
    } else {
        "No active running process trace was observed for this file during this on-demand scan. Because Vigil is strictly scan-only (no kernel driver, background service, or real-time monitor), 'Resources It Has Accessed' shows only verifiable user-mode forensic metadata (timestamps, download zone, and running-process state)."
            .to_string()
    };

    ResourceAccessReport {
        file_path: file_path.to_string_lossy().to_string(),
        is_currently_running,
        can_access,
        has_accessed,
        observation_note,
    }
}

#[cfg(windows)]
fn inspect_windows_user_mode(
    file_path: &Path,
    is_currently_running: &mut bool,
    has_accessed: &mut Vec<ObservedResourceAccess>,
) {
    use std::process::Command;

    // 1. Check NTFS Zone.Identifier Alternate Data Stream (Mark-of-the-Web)
    let ads_path = format!("{}:Zone.Identifier", file_path.to_string_lossy());
    if let Ok(ads_content) = fs::read_to_string(&ads_path) {
        let host_url = ads_content
            .lines()
            .find(|l| l.starts_with("HostUrl="))
            .map(|l| l.trim_start_matches("HostUrl=").to_string());
        let zone_id = ads_content
            .lines()
            .find(|l| l.starts_with("ZoneId="))
            .map(|l| l.trim_start_matches("ZoneId=").to_string());
        has_accessed.push(ObservedResourceAccess {
            category: "Download Origin (MOTW)".to_string(),
            resource: host_url.unwrap_or_else(|| "Internet Zone".to_string()),
            observed_at: None,
            source: "NTFS Zone.Identifier ADS".to_string(),
            detail: format!(
                "Mark-of-the-Web present (ZoneId={})",
                zone_id.unwrap_or_else(|| "unknown".to_string())
            ),
        });
    }

    // 2. Check if an executable with this exact path is currently running (user-mode query)
    if let Some(fname) = file_path.file_name().and_then(|n| n.to_str()) {
        if let Ok(output) = Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!(
                    "Get-Process | Where-Object {{ $_.Path -eq '{}' }} | Select-Object -First 3 Id,ProcessName,StartTime | ConvertTo-Json -Compress",
                    file_path.to_string_lossy().replace('\'', "''")
                ),
            ])
            .output()
        {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
                if !stdout.is_empty() && stdout != "null" {
                    *is_currently_running = true;
                    has_accessed.push(ObservedResourceAccess {
                        category: "Active Process".to_string(),
                        resource: format!("Running process: {}", fname),
                        observed_at: Some(Utc::now().to_rfc3339()),
                        source: "Windows User-Mode Process Query".to_string(),
                        detail: format!("Live process instance observed: {}", stdout),
                    });
                }
            }
        }

        // 3. Check readable Windows Prefetch directory (if accessible without elevation)
        let pf_prefix = format!("{}-", fname.to_ascii_uppercase());
        if let Ok(entries) = fs::read_dir("C:\\Windows\\Prefetch") {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    if name.to_ascii_uppercase().starts_with(&pf_prefix) && name.ends_with(".pf") {
                        let ts = entry
                            .metadata()
                            .ok()
                            .and_then(|m| m.modified().ok())
                            .map(format_system_time);
                        has_accessed.push(ObservedResourceAccess {
                            category: "Execution Trace".to_string(),
                            resource: entry.path().to_string_lossy().to_string(),
                            observed_at: ts,
                            source: "Windows Prefetch".to_string(),
                            detail: format!("Prefetch artifact '{}' indicates prior execution", name),
                        });
                        break;
                    }
                }
            }
        }
    }
}
