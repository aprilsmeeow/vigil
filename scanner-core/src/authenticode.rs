//! Authenticode signature verification & PE Security Directory inspection.
//! - On Windows: uses user-mode PowerShell Get-AuthenticodeSignature (WinVerifyTrust) + signer subject.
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
/// On Windows uses WinVerifyTrust via user-mode Get-AuthenticodeSignature; otherwise inspects PE bytes.
pub fn verify_authenticode(path: &Path, data: &[u8]) -> AuthenticodeInfo {
    let base = inspect_pe_signature_bytes(data);
    if base.status == SignatureStatus::NotApplicable {
        return base;
    }

    #[cfg(windows)]
    {
        if let Some(win_info) = verify_windows_authenticode(path) {
            return win_info;
        }
    }

    let _ = path;
    base
}

#[cfg(windows)]
fn verify_windows_authenticode(path: &Path) -> Option<AuthenticodeInfo> {
    use std::process::Command;

    let escaped = path.to_string_lossy().replace('\'', "''");
    let script = format!(
        "$s = Get-AuthenticodeSignature -LiteralPath '{}'; [PSCustomObject]@{{ Status = $s.Status.ToString(); Subject = if ($s.SignerCertificate) {{ $s.SignerCertificate.Subject }} else {{ $null }} }} | ConvertTo-Json -Compress",
        escaped
    );

    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).ok()?;
    let status_str = parsed.get("Status")?.as_str()?;
    let subject = parsed
        .get("Subject")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let info = match status_str {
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
    };
    Some(info)
}
