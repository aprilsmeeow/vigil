//! User-mode Driver Audit (no kernel driver, read-only).
//! - Windows: enumerates loaded drivers via EnumDeviceDrivers + GetDeviceDriverFileNameW and
//!   driver services via OpenSCManagerW / EnumServicesStatusExW(SERVICE_DRIVER).
//! - Compares SHA-256 and driver names against a bundled offline LOLDrivers snapshot
//!   (plus optional user-triggered manual update from https://www.loldrivers.io/api/drivers.json).
//! - Flags vulnerable BYOVD/kdmapper drivers, unsigned drivers, out-of-System32\drivers paths,
//!   and missing .sys targets.

use crate::authenticode::verify_authenticode;
use crate::models::{
    AuthenticodeInfo, ClassificationDetail, ClassificationKind, Detection, DriverAuditItem,
    DriverDetectionInfo, LolDriversStatus, ResourceAccessReport, ResourceCapability,
    SignatureStatus, ThreatVerdict,
};
use crate::quarantine::sha256_hex;
use crate::rules::BehaviorTag;
use crate::severity::compute_severity_for_verdict;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use crate::proc::hidden_command;
use uuid::Uuid;

const BUNDLED_LOLDRIVERS_JSON: &str = include_str!("../data/loldrivers.json");
const LOLDRIVERS_CACHE_FILE: &str = "loldrivers_cache.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LolDriverEntry {
    pub name: String,
    pub family: String,
    pub category: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LolDriversCatalog {
    pub source: String,
    pub updated_at: String,
    pub drivers: Vec<LolDriverEntry>,
}

#[derive(Debug, Clone)]
pub struct LolDriversDb {
    pub source: String,
    pub updated_at: String,
    by_sha256: HashMap<String, LolDriverEntry>,
    by_name: HashMap<String, LolDriverEntry>,
}

impl LolDriversDb {
    /// Shared, process-wide instance. Rebuilt only when the on-disk cache file changes.
    pub fn shared(data_dir: Option<&Path>) -> std::sync::Arc<Self> {
        use crate::cache::{file_stamp, FileStamp, KeyedCache};
        static CACHE: KeyedCache<Option<FileStamp>, LolDriversDb> = KeyedCache::new();
        let key = data_dir.and_then(|d| file_stamp(&d.join(LOLDRIVERS_CACHE_FILE)));
        CACHE.get_or_load(key, || Self::load(data_dir))
    }

    pub fn load(data_dir: Option<&Path>) -> Self {
        if let Some(dir) = data_dir {
            let cache_path = dir.join(LOLDRIVERS_CACHE_FILE);
            if let Ok(raw) = fs::read_to_string(&cache_path) {
                if let Ok(cat) = serde_json::from_str::<LolDriversCatalog>(&raw) {
                    return Self::from_catalog(cat);
                }
            }
        }
        let bundled: LolDriversCatalog =
            serde_json::from_str(BUNDLED_LOLDRIVERS_JSON).unwrap_or(LolDriversCatalog {
                source: "Bundled offline LOLDrivers snapshot".to_string(),
                updated_at: "2026-12-28T00:00:00Z".to_string(),
                drivers: vec![],
            });
        Self::from_catalog(bundled)
    }

    fn from_catalog(cat: LolDriversCatalog) -> Self {
        let mut by_sha256 = HashMap::new();
        let mut by_name = HashMap::new();
        for d in cat.drivers {
            if !d.sha256.is_empty() {
                by_sha256.insert(d.sha256.to_ascii_lowercase(), d.clone());
            }
            if !d.name.is_empty() {
                by_name.insert(d.name.to_ascii_lowercase(), d);
            }
        }
        Self {
            source: cat.source,
            updated_at: cat.updated_at,
            by_sha256,
            by_name,
        }
    }

    pub fn status(&self) -> LolDriversStatus {
        LolDriversStatus {
            source: self.source.clone(),
            updated_at: self.updated_at.clone(),
            entry_count: self.by_sha256.len().max(self.by_name.len()),
        }
    }

    pub fn match_driver(&self, sha256: Option<&str>, name: &str) -> Option<LolDriverEntry> {
        if let Some(h) = sha256 {
            if let Some(found) = self.by_sha256.get(&h.to_ascii_lowercase()) {
                return Some(found.clone());
            }
        }
        let low = name.to_ascii_lowercase();
        self.by_name.get(&low).cloned()
    }
}

/// Manual user-triggered update from https://www.loldrivers.io/api/drivers.json (never runs automatically).
pub fn update_loldrivers_from_network(data_dir: &Path) -> Result<LolDriversStatus, String> {
    let out = hidden_command("curl")
        .args([
            "-sS",
            "--max-time",
            "20",
            "https://www.loldrivers.io/api/drivers.json",
        ])
        .output()
        .map_err(|e| format!("Failed to invoke curl: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "Failed to fetch LOLDrivers feed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let body = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value =
        serde_json::from_str(&body).map_err(|e| format!("Invalid LOLDrivers JSON: {}", e))?;
    let arr = parsed
        .as_array()
        .ok_or_else(|| "Unexpected LOLDrivers API format (expected JSON array)".to_string())?;

    let mut entries = Vec::new();
    for item in arr {
        let category = item["Category"]
            .as_str()
            .unwrap_or("vulnerable driver")
            .to_string();
        let desc = item["Commands"]["Description"]
            .as_str()
            .or_else(|| item["Id"].as_str())
            .unwrap_or("LOLDrivers entry")
            .to_string();
        if let Some(samples) = item["KnownVulnerableSamples"].as_array() {
            for s in samples {
                let fname = s["Filename"].as_str().unwrap_or("").to_string();
                let sha = s["SHA256"].as_str().unwrap_or("").to_ascii_lowercase();
                if !sha.is_empty() || !fname.is_empty() {
                    entries.push(LolDriverEntry {
                        name: fname,
                        family: desc.clone(),
                        category: category.clone(),
                        sha256: sha,
                    });
                }
            }
        }
    }

    if entries.is_empty() {
        return Err("LOLDrivers feed returned 0 valid driver entries".to_string());
    }

    let catalog = LolDriversCatalog {
        source: "loldrivers.io live update".to_string(),
        updated_at: Utc::now().to_rfc3339(),
        drivers: entries,
    };
    fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    let json = serde_json::to_string_pretty(&catalog).map_err(|e| e.to_string())?;
    fs::write(data_dir.join(LOLDRIVERS_CACHE_FILE), json).map_err(|e| e.to_string())?;

    let db = LolDriversDb::from_catalog(catalog);
    Ok(db.status())
}

#[derive(Debug, Clone)]
pub struct RawDriverEntry {
    pub name: String,
    pub service_name: Option<String>,
    pub file_path: Option<String>,
    pub is_loaded: bool,
    /// Optional precomputed hash for preview/synthetic fixtures when disk file isn't present
    pub synthetic_sha256: Option<String>,
    pub synthetic_signature: Option<AuthenticodeInfo>,
}

const KNOWN_CHEAT_DRIVER_NAMES: &[&str] = &[
    "iqvw64e.sys",
    "kdmapper",
    "capcom.sys",
    "rtcore64.sys",
    "dbutil_2_3.sys",
    "gdrv.sys",
    "ene.sys",
    "asio2.sys",
];

/// Evaluate a single driver entry against LOLDrivers, Authenticode, path policy, and existence.
pub fn evaluate_driver_entry(raw: RawDriverEntry, db: &LolDriversDb) -> DriverAuditItem {
    let mut flags = Vec::new();
    let mut file_exists = false;
    let mut sha256 = raw.synthetic_sha256.clone();
    let mut signature = raw.synthetic_signature.clone().unwrap_or_default();

    let low_name = raw.name.to_ascii_lowercase();
    let mut outside = false;
    let mut missing = false;
    if let Some(ref fp) = raw.file_path {
        let norm = fp.replace('/', "\\").to_ascii_lowercase();
        // Kernel images legitimately live in System32 itself and in DriverStore too.
        let in_system = norm.contains("\\windows\\system32\\") || norm.starts_with("system32\\");
        outside = !in_system;

        let p = Path::new(fp);
        if p.exists() && p.is_file() {
            file_exists = true;
            if let Ok(bytes) = fs::read(p) {
                sha256 = Some(sha256_hex(&bytes));
                if raw.synthetic_signature.is_none() {
                    signature = verify_authenticode(p, &bytes);
                }
            }
        } else if raw.synthetic_sha256.is_none() {
            missing = true;
        } else {
            file_exists = true;
        }
    } else {
        flags.push("Driver image path could not be resolved".to_string());
    }

    // A validly signed driver outside System32 is normal for many vendors.
    if outside && signature.status != SignatureStatus::Trusted {
        flags.push("Driver resides outside Windows\\System32\\drivers".to_string());
    }
    // dump_*.sys are in-memory crash-dump aliases; stale unloaded services are harmless leftovers.
    if missing && raw.is_loaded && !low_name.starts_with("dump_") {
        flags.push("Driver .sys file is missing on disk".to_string());
    }

    if matches!(
        signature.status,
        SignatureStatus::Unsigned | SignatureStatus::Invalid
    ) {
        flags.push(format!("Unsigned or invalid driver signature ({:?})", signature.status));
    }

    let mut is_loldriver = false;
    let mut loldriver_family = None;
    if let Some(m) = db.match_driver(sha256.as_deref(), &raw.name) {
        let exact = sha256.as_deref().is_some_and(|h| h.eq_ignore_ascii_case(&m.sha256));
        if exact || m.sha256.is_empty() {
            is_loldriver = true;
            loldriver_family = Some(m.family.clone());
            flags.push(format!("LOLDrivers vulnerable/BYOVD match: {}", m.family));
        } else if file_exists && signature.status != SignatureStatus::Trusted {
            // Same name, different build: usually a patched vendor driver.
            flags.push(format!("Shares a name with a known vulnerable driver ({})", m.family));
        }
    }

    if KNOWN_CHEAT_DRIVER_NAMES.iter().any(|k| low_name == *k || (*k == "kdmapper" && low_name.contains(k)))
        && !is_loldriver
        && file_exists
        && flags.iter().all(|f| !f.starts_with("Shares a name"))
    {
        flags.push("Known kdmapper / cheat-abused vulnerable driver name".to_string());
    }

    let suspicious = !flags.is_empty();
    DriverAuditItem {
        id: Uuid::new_v4().to_string(),
        name: raw.name,
        service_name: raw.service_name,
        file_path: raw.file_path,
        file_exists,
        is_loaded: raw.is_loaded,
        sha256,
        signature,
        is_loldriver,
        loldriver_family,
        suspicious,
        flags,
    }
}

/// Convert a flagged DriverAuditItem into a Threat Detection.
pub fn driver_item_to_detection(item: &DriverAuditItem) -> Option<Detection> {
    if !item.suspicious {
        return None;
    }

    let kind = if item.is_loldriver
        || item
            .flags
            .iter()
            .any(|f| f.to_ascii_lowercase().contains("kdmapper"))
    {
        ClassificationKind::CheatLoader
    } else {
        ClassificationKind::Malicious
    };

    let confidence: u8 = if item.is_loldriver { 94 } else { 78 };
    let family = item
        .loldriver_family
        .clone()
        .or_else(|| Some("Suspicious Kernel Driver".to_string()));

    let mut behavior_tags = vec![BehaviorTag {
        tag: "kernel_driver_risk",
        risk_points: if item.is_loldriver { 88 } else { 70 },
        detail: item.flags.join("; "),
    }];
    if item.is_loaded {
        behavior_tags.push(BehaviorTag {
            tag: "driver_currently_loaded",
            risk_points: 82,
            detail: "Driver is currently loaded in the Windows kernel".to_string(),
        });
    }

    let path_str = item
        .file_path
        .clone()
        .unwrap_or_else(|| format!("driver://{}", item.name));

    let drv_verdict = if item.is_loldriver {
        ThreatVerdict::Harmful
    } else {
        ThreatVerdict::Suspicious
    };
    let (severity, severity_reasoning) = compute_severity_for_verdict(
        kind,
        drv_verdict,
        confidence,
        &behavior_tags,
        Path::new(&path_str),
        &item.signature,
    );

    let description = format!(
        "Driver audit flagged '{}' ({}): {}.",
        item.name,
        if item.is_loaded { "currently loaded" } else { "unloaded service" },
        item.flags.join("; ")
    );

    Some(Detection {
        id: Uuid::new_v4().to_string(),
        file_path: path_str.clone(),
        file_name: item.name.clone(),
        file_size: item
            .file_path
            .as_deref()
            .and_then(|p| fs::metadata(p).ok())
            .map(|m| m.len())
            .unwrap_or(0),
        sha256: item.sha256.clone().unwrap_or_default(),
        description,
        classification: ClassificationDetail {
            kind,
            family,
            confidence,
            confidence_band: if confidence >= 90 {
                "Very High".to_string()
            } else {
                "High".to_string()
            },
            matched_indicators: item.flags.clone(),
            yara_rules: vec![],
        },
        severity,
        severity_reasoning,
        resource_access: ResourceAccessReport {
            file_path: path_str,
            is_currently_running: item.is_loaded,
            can_access: vec![ResourceCapability {
                category: "Kernel Mode (Ring 0)".to_string(),
                resource: "Physical Memory, Kernel Structures & Hardware I/O".to_string(),
                access_level: "Unrestricted Kernel Driver".to_string(),
                evidence: format!("Driver entry '{}'", item.name),
            }],
            has_accessed: vec![],
            observation_note: if item.is_loaded {
                "This driver is currently loaded. Quarantining a loaded .sys driver is unsafe; unload/disable the driver service first (sc stop / sc config start= disabled) before quarantining.".to_string()
            } else {
                "This driver is not currently loaded. You may safely quarantine its .sys image if present on disk.".to_string()
            },
        },
        quarantined: false,
        quarantine_id: None,
        signature: item.signature.clone(),
        archive_path: None,
        allowlisted: false,
        memory_info: None,
        driver_info: Some(DriverDetectionInfo {
            driver_name: item.name.clone(),
            service_name: item.service_name.clone(),
            is_loaded: item.is_loaded,
            is_loldriver: item.is_loldriver,
            loldriver_family: item.loldriver_family.clone(),
        }),
        previously_marked_safe: false,
        allowlist_entry_id: None,
        safe_file_diffs: vec![],
            behavior_info: None,
            lineage: None,
            verdict: if item.is_loldriver { ThreatVerdict::Harmful } else { ThreatVerdict::Suspicious },
            verdict_label: if item.is_loldriver { format!("Harmful (vulnerable driver: {})", item.name) } else { format!("Suspicious (unsigned driver: {})", item.name) },
            harm_reasons: vec![],
            deletion: None,
    })
}

/// Run the user-mode driver audit and return (all audited items, flagged detections).
pub fn run_driver_audit(
    data_dir: Option<&Path>,
    sandbox_root: Option<&Path>,
) -> (Vec<DriverAuditItem>, Vec<Detection>) {
    let db = LolDriversDb::shared(data_dir);
    let raw_entries = collect_driver_entries(sandbox_root);
    let items: Vec<DriverAuditItem> = raw_entries
        .into_iter()
        .map(|r| evaluate_driver_entry(r, &db))
        .collect();
    let detections: Vec<Detection> = items
        .iter()
        .filter_map(driver_item_to_detection)
        .collect();
    (items, detections)
}

fn collect_driver_entries(sandbox_root: Option<&Path>) -> Vec<RawDriverEntry> {
    #[cfg(windows)]
    {
        let _ = sandbox_root;
        collect_windows_drivers()
    }
    #[cfg(not(windows))]
    {
        preview_fixture_drivers(sandbox_root)
    }
}

pub fn preview_fixture_drivers(sandbox_root: Option<&Path>) -> Vec<RawDriverEntry> {
    let root = sandbox_root
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("/workspace/dev/preview-sandbox"));
    let unsigned_path = root.join("Tools/unsigned_driver.sys");

    vec![
        RawDriverEntry {
            name: "ntfs.sys".to_string(),
            service_name: Some("NTFS".to_string()),
            file_path: Some("C:\\Windows\\System32\\drivers\\ntfs.sys".to_string()),
            is_loaded: true,
            synthetic_sha256: Some("0000000000000000000000000000000000000000000000000000000000000001".to_string()),
            synthetic_signature: Some(AuthenticodeInfo {
                status: SignatureStatus::Trusted,
                signer: Some("Microsoft Windows".to_string()),
                detail: "Valid trusted Authenticode signature (Microsoft Windows)".to_string(),
                severity_modifier: -15,
            }),
        },
        RawDriverEntry {
            name: "iqvw64e.sys".to_string(),
            service_name: Some("iqvw64e".to_string()),
            file_path: Some("C:\\Windows\\Temp\\iqvw64e.sys".to_string()),
            is_loaded: true,
            synthetic_sha256: Some("7028199499b59546b315d23915a695537c2f9468941e35284e577952248101c1".to_string()),
            synthetic_signature: Some(AuthenticodeInfo {
                status: SignatureStatus::SignedUnverified,
                signer: Some("Intel Corporation".to_string()),
                detail: "Signed vulnerable BYOVD driver (kdmapper abuse)".to_string(),
                severity_modifier: 0,
            }),
        },
        RawDriverEntry {
            name: "unsigned_driver.sys".to_string(),
            service_name: Some("CustomUnsignedDrv".to_string()),
            file_path: Some(unsigned_path.to_string_lossy().to_string()),
            is_loaded: false,
            synthetic_sha256: None,
            synthetic_signature: None,
        },
        RawDriverEntry {
            name: "orphan_driver.sys".to_string(),
            service_name: Some("OrphanDrvSvc".to_string()),
            file_path: Some("C:\\Windows\\System32\\drivers\\orphan_driver.sys".to_string()),
            is_loaded: false,
            synthetic_sha256: None,
            synthetic_signature: None,
        },
    ]
}

/// Turn a kernel or service image path into a normal Win32 path.
pub fn resolve_driver_path(raw: &str, windir: &str) -> String {
    let t = raw.trim().trim_matches('"');
    let low = t.to_ascii_lowercase();
    for pre in ["\\systemroot\\", "%systemroot%\\", "%windir%\\"] {
        if low.starts_with(pre) {
            return format!("{}\\{}", windir, &t[pre.len()..]);
        }
    }
    if let Some(rest) = t.strip_prefix("\\??\\") {
        return rest.to_string();
    }
    if low.starts_with("system32\\") || low.starts_with("syswow64\\") {
        return format!("{}\\{}", windir, t);
    }
    t.to_string()
}

#[cfg(windows)]
fn collect_windows_drivers() -> Vec<RawDriverEntry> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::ProcessStatus::{EnumDeviceDrivers, GetDeviceDriverFileNameW};
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW,
        SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_DRIVER, SERVICE_STATE_ALL,
    };

    let windir = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    let services = crate::startup::registry::Key::open(
        crate::startup::registry::HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Services",
    );
    let mut out = Vec::new();
    let mut seen_names = std::collections::HashSet::new();

    // 1. Loaded drivers via EnumDeviceDrivers + GetDeviceDriverFileNameW
    unsafe {
        let mut bases: Vec<*mut std::ffi::c_void> = vec![std::ptr::null_mut(); 1024];
        let mut needed: u32 = 0;
        if EnumDeviceDrivers(
            bases.as_mut_ptr(),
            (bases.len() * std::mem::size_of::<*mut std::ffi::c_void>()) as u32,
            &mut needed,
        ) != 0
        {
            let count = (needed as usize / std::mem::size_of::<*mut std::ffi::c_void>())
                .min(bases.len());
            for &base in &bases[..count] {
                let mut name_buf = [0u16; 512];
                let len = GetDeviceDriverFileNameW(base, name_buf.as_mut_ptr(), name_buf.len() as u32)
                    as usize;
                if len > 0 {
                    let raw_path = OsString::from_wide(&name_buf[..len])
                        .to_string_lossy()
                        .to_string();
                    let resolved = resolve_driver_path(&raw_path, &windir);
                    let fname = Path::new(&resolved)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or(&resolved)
                        .to_string();
                    seen_names.insert(fname.to_ascii_lowercase());
                    out.push(RawDriverEntry {
                        name: fname,
                        service_name: None,
                        file_path: Some(resolved),
                        is_loaded: true,
                        synthetic_sha256: None,
                        synthetic_signature: None,
                    });
                }
            }
        }

        // 2. Driver services via read-only SCM EnumServicesStatusExW(SERVICE_DRIVER)
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ENUMERATE_SERVICE);
        if !scm.is_null() {
            let mut bytes_needed = 0u32;
            let mut services_returned = 0u32;
            let mut resume_handle = 0u32;
            let _ = EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_DRIVER,
                SERVICE_STATE_ALL,
                std::ptr::null_mut(),
                0,
                &mut bytes_needed,
                &mut services_returned,
                &mut resume_handle,
                std::ptr::null(),
            );
            if bytes_needed > 0 && bytes_needed < 8 * 1024 * 1024 {
                let mut buf = vec![0u8; bytes_needed as usize];
                if EnumServicesStatusExW(
                    scm,
                    SC_ENUM_PROCESS_INFO,
                    SERVICE_DRIVER,
                    SERVICE_STATE_ALL,
                    buf.as_mut_ptr(),
                    bytes_needed,
                    &mut bytes_needed,
                    &mut services_returned,
                    &mut resume_handle,
                    std::ptr::null(),
                ) != 0
                {
                    let slice = std::slice::from_raw_parts(
                        buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
                        services_returned as usize,
                    );
                    for svc in slice.iter().take(2048) {
                        if !svc.lpServiceName.is_null() {
                            let mut l = 0;
                            while *svc.lpServiceName.add(l) != 0 && l < 256 {
                                l += 1;
                            }
                            let svc_name = OsString::from_wide(std::slice::from_raw_parts(
                                svc.lpServiceName,
                                l,
                            ))
                            .to_string_lossy()
                            .to_string();
                            let image = services
                                .as_ref()
                                .and_then(|k| k.child(&svc_name))
                                .and_then(|k| k.any_string_value("ImagePath"))
                                .filter(|v| !v.trim().is_empty())
                                .unwrap_or_else(|| format!("System32\\drivers\\{}.sys", svc_name));
                            let candidate = resolve_driver_path(&image, &windir);
                            let sys_guess = Path::new(&candidate)
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or(&svc_name)
                                .to_string();
                            let is_running = svc.ServiceStatusProcess.dwCurrentState == 4;
                            // Windows registers many drivers whose files were never installed.
                            if (is_running || Path::new(&candidate).is_file())
                                && seen_names.insert(sys_guess.to_ascii_lowercase())
                            {
                                out.push(RawDriverEntry {
                                    name: sys_guess,
                                    service_name: Some(svc_name),
                                    file_path: Some(candidate),
                                    is_loaded: is_running,
                                    synthetic_sha256: None,
                                    synthetic_signature: None,
                                });
                            }
                        }
                    }
                }
            }
            CloseServiceHandle(scm);
        }
    }

    out
}
