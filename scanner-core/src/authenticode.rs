//! Authenticode signature verification & PE Security Directory inspection.
//! - On Windows: calls WinVerifyTrust in-process (embedded and catalog signatures) + signer subject.
//!   No child process is spawned, and results are cached per file version.
//! - On non-Windows (and for in-memory archive PEs): parses PE Optional Header Data Directory #4
//!   (Security Directory / WIN_CERTIFICATE) to detect embedded PKCS#7 signatures and signer CN.

use crate::models::{AuthenticodeInfo, SignatureStatus};
use std::path::Path;

fn read_u16(data: &[u8], off: usize) -> Option<u16> {
    let s = data.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    let s = data.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Inspect raw bytes (PE Security Directory #4) for an embedded Authenticode certificate.
pub fn inspect_pe_signature_bytes(data: &[u8]) -> AuthenticodeInfo {
    if data.len() < 64 || &data[0..2] != b"MZ" {
        return AuthenticodeInfo {
            status: SignatureStatus::NotApplicable,
            signer: None,
            detail: "Non-PE file (Authenticode not applicable)".to_string(),
            severity_modifier: 0,
        };
    }

    let e_lfanew = match read_u32(data, 0x3C) {
        Some(v) => v as usize,
        None => {
            return AuthenticodeInfo {
                status: SignatureStatus::Unsigned,
                signer: None,
                detail: "Unsigned PE binary".to_string(),
                severity_modifier: 0,
            }
        }
    };

    if e_lfanew + 24 > data.len() || &data[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return AuthenticodeInfo {
            status: SignatureStatus::NotApplicable,
            signer: None,
            detail: "Not a valid PE image".to_string(),
            severity_modifier: 0,
        };
    }

    let coff_off = e_lfanew + 4;
    let opt_size = read_u16(data, coff_off + 16).unwrap_or(0) as usize;
    let opt_off = coff_off + 20;
    if opt_off + opt_size > data.len() || opt_size < 128 {
        return AuthenticodeInfo {
            status: SignatureStatus::Unsigned,
            signer: None,
            detail: "Unsigned PE binary (no Security Directory)".to_string(),
            severity_modifier: 0,
        };
    }

    let magic = read_u16(data, opt_off).unwrap_or(0);
    let data_dir_off = match magic {
        0x10B => opt_off + 96,  // PE32
        0x20B => opt_off + 112, // PE32+
        _ => {
            return AuthenticodeInfo {
                status: SignatureStatus::NotApplicable,
                signer: None,
                detail: "Unknown PE optional header magic".to_string(),
                severity_modifier: 0,
            }
        }
    };

    // Data Directory index 4 = Security Directory (file offset, NOT RVA!)
    let sec_dir_off = data_dir_off + 4 * 8;
    if sec_dir_off + 8 > opt_off + opt_size {
        return AuthenticodeInfo {
            status: SignatureStatus::Unsigned,
            signer: None,
            detail: "Unsigned PE binary".to_string(),
            severity_modifier: 0,
        };
    }

    let cert_file_off = read_u32(data, sec_dir_off).unwrap_or(0) as usize;
    let cert_size = read_u32(data, sec_dir_off + 4).unwrap_or(0) as usize;

    if cert_file_off == 0 || cert_size < 8 {
        return AuthenticodeInfo {
            status: SignatureStatus::Unsigned,
            signer: None,
            detail: "Unsigned PE binary (no Authenticode certificate table)".to_string(),
            severity_modifier: 0,
        };
    }

    if cert_file_off + cert_size > data.len() {
        return AuthenticodeInfo {
            status: SignatureStatus::Invalid,
            signer: None,
            detail: "Malformed/truncated PE Security Directory certificate table".to_string(),
            severity_modifier: 10,
        };
    }

    let cert_blob = &data[cert_file_off..cert_file_off + cert_size];
    let signer = extract_signer_cn(cert_blob);

    AuthenticodeInfo {
        status: SignatureStatus::SignedUnverified,
        signer: signer.clone(),
        detail: match signer {
            Some(ref s) => format!(
                "Embedded Authenticode signature present (Signer: {}; OS trust chain not verified off-Windows)",
                s
            ),
            None => "Embedded Authenticode certificate present (OS trust chain not verified off-Windows)"
                .to_string(),
        },
        severity_modifier: 0,
    }
}

/// Extract a readable Common Name (CN) from a DER/PKCS#7 or synthetic certificate blob.
fn extract_signer_cn(blob: &[u8]) -> Option<String> {
    // 1. Standard X.509 OID for commonName (2.5.4.3): 06 03 55 04 03
    let cn_oid = [0x06u8, 0x03, 0x55, 0x04, 0x03];
    if let Some(pos) = blob.windows(cn_oid.len()).position(|w| w == cn_oid) {
        let val_start = pos + cn_oid.len();
        if val_start + 2 < blob.len() {
            let len = blob[val_start + 1] as usize;
            let text_start = val_start + 2;
            if len > 0 && len < 128 && text_start + len <= blob.len() {
                let s = String::from_utf8_lossy(&blob[text_start..text_start + len])
                    .trim()
                    .to_string();
                if !s.is_empty() && s.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
                    return Some(s);
                }
            }
        }
    }

    // 2. Fallback: look for "CN=" marker inside certificate bytes
    let text = String::from_utf8_lossy(blob);
    if let Some(idx) = text.find("CN=") {
        let rest = &text[idx + 3..];
        let cn: String = rest
            .chars()
            .take_while(|&c| c != ',' && c != '\0' && c != '\n' && c != '\r' && (c.is_ascii_graphic() || c == ' '))
            .take(96)
            .collect();
        let trimmed = cn.trim().to_string();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }

    None
}

/// Verify Authenticode signature for a file on disk.
/// On Windows uses WinVerifyTrust in-process; otherwise inspects PE bytes.
pub fn verify_authenticode(path: &Path, data: &[u8]) -> AuthenticodeInfo {
    let base = inspect_pe_signature_bytes(data);
    if base.status == SignatureStatus::NotApplicable {
        return base;
    }

    #[cfg(windows)]
    {
        use crate::cache::{file_stamp, TtlMap};
        static CACHE: TtlMap<AuthenticodeInfo> =
            TtlMap::new(std::time::Duration::from_secs(600), 4096);
        let key = file_stamp(path).map(|(p, len, m)| format!("{:?}|{}|{:?}", p, len, m));
        if let Some(hit) = key.as_deref().and_then(|k| CACHE.get(k)) {
            return hit;
        }
        let embedded = base.status != SignatureStatus::Unsigned;
        if let Some((code, subject)) = wintrust::verify(path, embedded) {
            let info = info_from_status(status_name(code), subject);
            if let Some(k) = key {
                CACHE.put(k, info.clone());
            }
            return info;
        }
    }

    let _ = path;
    base
}

const TRUST_E_NOSIGNATURE: u32 = 0x800B_0100;
const TRUST_E_SUBJECT_FORM_UNKNOWN: u32 = 0x800B_0003;
const TRUST_E_PROVIDER_UNKNOWN: u32 = 0x800B_0001;
const TRUST_E_BAD_DIGEST: u32 = 0x8009_6010;
const TRUST_E_EXPLICIT_DISTRUST: u32 = 0x800B_0111;

/// Map a WinVerifyTrust HRESULT onto the names Get-AuthenticodeSignature used.
#[cfg_attr(not(windows), allow(dead_code))]
fn status_name(code: u32) -> &'static str {
    match code {
        0 => "Valid",
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => "NotSigned",
        TRUST_E_BAD_DIGEST => "HashMismatch",
        TRUST_E_EXPLICIT_DISTRUST => "NotTrusted",
        _ => "UnknownError",
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn info_from_status(status_str: &str, subject: Option<String>) -> AuthenticodeInfo {
    match status_str {
        "Valid" => AuthenticodeInfo {
            status: SignatureStatus::Trusted,
            signer: subject.clone(),
            detail: format!(
                "Valid trusted Authenticode signature (WinVerifyTrust passed; Signer: {})",
                subject.as_deref().unwrap_or("Unknown")
            ),
            severity_modifier: -15,
        },
        "NotSigned" => AuthenticodeInfo {
            status: SignatureStatus::Unsigned,
            signer: None,
            detail: "Unsigned binary (WinVerifyTrust: NotSigned)".to_string(),
            severity_modifier: 0,
        },
        "HashMismatch" | "NotTrusted" | "UnknownError" => AuthenticodeInfo {
            status: SignatureStatus::Invalid,
            signer: subject,
            detail: format!("Invalid or untrusted Authenticode signature (WinVerifyTrust: {})", status_str),
            severity_modifier: 10,
        },
        other => AuthenticodeInfo {
            status: SignatureStatus::SignedUnverified,
            signer: subject,
            detail: format!("Authenticode status: {}", other),
            severity_modifier: 0,
        },
    }
}

#[cfg(windows)]
mod wintrust {
    use super::TRUST_E_NOSIGNATURE;
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Cryptography::Catalog::{
        CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
        CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
        CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
    };
    use windows_sys::Win32::Security::Cryptography::{
        CertNameToStrW, CERT_NAME_STR_REVERSE_FLAG, CERT_X500_NAME_STR, X509_ASN_ENCODING,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain,
        WTHelperProvDataFromStateData, WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2,
        WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_FILE_INFO, WTD_CHOICE_CATALOG,
        WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE,
        WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };

    type Verdict = (u32, Option<String>);

    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(Some(0)).collect()
    }

    /// Returns None when the file can't be opened, so the caller falls back to byte inspection.
    pub fn verify(path: &Path, has_embedded: bool) -> Option<Verdict> {
        let file = std::fs::File::open(path).ok()?;
        let wpath = wide(path.as_os_str());

        let embedded = if has_embedded {
            let v = unsafe { verify_embedded(&wpath) };
            if v.0 == 0 {
                return Some(v);
            }
            Some(v)
        } else {
            None
        };

        // Many Windows binaries and drivers are signed through a system catalog instead.
        let handle = file.as_raw_handle() as HANDLE;
        let mut catalog_failure = None;
        for alg in ["SHA256", "SHA1"] {
            if let Some(v) = unsafe { verify_catalog(&wpath, handle, alg) } {
                if v.0 == 0 {
                    return Some(v);
                }
                catalog_failure.get_or_insert(v);
            }
        }
        Some(embedded.or(catalog_failure).unwrap_or((TRUST_E_NOSIGNATURE, None)))
    }

    unsafe fn verify_embedded(wpath: &[u16]) -> Verdict {
        let mut info: WINTRUST_FILE_INFO = zeroed();
        info.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
        info.pcwszFilePath = wpath.as_ptr();
        let mut data: WINTRUST_DATA = zeroed();
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut info;
        run(&mut data)
    }

    unsafe fn verify_catalog(wpath: &[u16], handle: HANDLE, alg: &str) -> Option<Verdict> {
        let walg = wide(std::ffi::OsStr::new(alg));
        let mut admin: isize = 0;
        if CryptCATAdminAcquireContext2(&mut admin, null(), walg.as_ptr(), null(), 0) == 0 {
            return None;
        }
        let mut result = None;
        let mut hash = [0u8; 64];
        let mut len = hash.len() as u32;
        if CryptCATAdminCalcHashFromFileHandle2(admin, handle, &mut len, hash.as_mut_ptr(), 0) != 0
            && len > 0
            && (len as usize) <= hash.len()
        {
            let cat = CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), len, 0, null_mut());
            if cat != 0 {
                let mut ci: CATALOG_INFO = zeroed();
                ci.cbStruct = size_of::<CATALOG_INFO>() as u32;
                if CryptCATCatalogInfoFromContext(cat, &mut ci, 0) != 0 {
                    let tag = hex::encode_upper(&hash[..len as usize]);
                    let wtag = wide(std::ffi::OsStr::new(&tag));
                    let mut info: WINTRUST_CATALOG_INFO = zeroed();
                    info.cbStruct = size_of::<WINTRUST_CATALOG_INFO>() as u32;
                    info.pcwszCatalogFilePath = ci.wszCatalogFile.as_ptr();
                    info.pcwszMemberTag = wtag.as_ptr();
                    info.pcwszMemberFilePath = wpath.as_ptr();
                    info.hMemberFile = handle;
                    info.pbCalculatedFileHash = hash.as_mut_ptr();
                    info.cbCalculatedFileHash = len;
                    info.hCatAdmin = admin;
                    let mut data: WINTRUST_DATA = zeroed();
                    data.dwUnionChoice = WTD_CHOICE_CATALOG;
                    data.Anonymous.pCatalog = &mut info;
                    result = Some(run(&mut data));
                }
                CryptCATAdminReleaseCatalogContext(admin, cat, 0);
            }
        }
        CryptCATAdminReleaseContext(admin, 0);
        result
    }

    unsafe fn run(data: &mut WINTRUST_DATA) -> Verdict {
        data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwProvFlags = WTD_REVOCATION_CHECK_NONE;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let ptr = data as *mut WINTRUST_DATA as *mut c_void;
        let code = WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, ptr) as u32;
        let subject = signer_subject(data.hWVTStateData);
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, ptr);
        (code, subject)
    }

    unsafe fn signer_subject(state: HANDLE) -> Option<String> {
        if state.is_null() {
            return None;
        }
        let prov = WTHelperProvDataFromStateData(state);
        if prov.is_null() {
            return None;
        }
        let sgnr = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
        if sgnr.is_null() {
            return None;
        }
        let cert = WTHelperGetProvCertFromChain(sgnr, 0);
        if cert.is_null() || (*cert).pCert.is_null() {
            return None;
        }
        let info = (*(*cert).pCert).pCertInfo;
        if info.is_null() {
            return None;
        }
        let flags = CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG;
        let name = &(*info).Subject;
        let n = CertNameToStrW(X509_ASN_ENCODING, name, flags, null_mut(), 0);
        if n <= 1 {
            return None;
        }
        let mut buf = vec![0u16; n as usize];
        let written = CertNameToStrW(X509_ASN_ENCODING, name, flags, buf.as_mut_ptr(), n);
        let end = (written as usize).saturating_sub(1).min(buf.len());
        let s = String::from_utf16_lossy(&buf[..end]);
        (!s.is_empty()).then_some(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wintrust_codes_map_to_expected_statuses() {
        let ok = info_from_status(status_name(0), Some("CN=Test".into()));
        assert_eq!(ok.status, SignatureStatus::Trusted);
        assert_eq!(ok.severity_modifier, -15);
        assert_eq!(info_from_status(status_name(TRUST_E_NOSIGNATURE), None).status, SignatureStatus::Unsigned);
        let bad = info_from_status(status_name(TRUST_E_BAD_DIGEST), None);
        assert_eq!(bad.status, SignatureStatus::Invalid);
        assert!(bad.detail.contains("HashMismatch"));
        assert_eq!(info_from_status(status_name(0x800B_0109), None).status, SignatureStatus::Invalid);
    }
}
