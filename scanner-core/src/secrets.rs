//! Storage for the optional VirusTotal / MalwareBazaar API keys.
//!
//! On Windows the keys live in Windows Credential Manager (generic credentials
//! "Vigil/VirusTotal" and "Vigil/MalwareBazaar"), encrypted to the user's Windows
//! account. They are never written to settings.json. On other platforms (development
//! and preview builds only) the fallback is a separate `api-keys.json` file in the
//! app data folder, readable only by the owner.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiKeyKind {
    VirusTotal,
    MalwareBazaar,
}

impl ApiKeyKind {
    pub const ALL: [ApiKeyKind; 2] = [ApiKeyKind::VirusTotal, ApiKeyKind::MalwareBazaar];

    /// Credential Manager target name.
    pub fn target(self) -> &'static str {
        match self {
            ApiKeyKind::VirusTotal => "Vigil/VirusTotal",
            ApiKeyKind::MalwareBazaar => "Vigil/MalwareBazaar",
        }
    }

    #[cfg(not(windows))]
    fn fallback_field(self) -> &'static str {
        match self {
            ApiKeyKind::VirusTotal => "virustotal_api_key",
            ApiKeyKind::MalwareBazaar => "malwarebazaar_auth_key",
        }
    }
}

/// Mask used in front of the visible tail of a stored key.
pub const MASK_PREFIX: &str = "••••";

/// "••••" plus the last 4 characters; keys of 4 characters or fewer show only the mask.
pub fn mask_key(key: &str) -> String {
    let key = key.trim();
    if key.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = key.chars().collect();
    if chars.len() <= 4 {
        return MASK_PREFIX.to_string();
    }
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{}{}", MASK_PREFIX, tail)
}

/// True when a value coming back from the UI is a mask we produced (i.e. "unchanged").
pub fn is_masked_value(value: &str) -> bool {
    value.trim_start().starts_with(MASK_PREFIX) || value.trim_start().starts_with("****")
}

// ---------------------------------------------------------------- Windows

#[cfg(windows)]
mod platform {
    use super::ApiKeyKind;
    use std::path::Path;
    use windows_sys::Win32::Security::Credentials::{
        CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE,
        CRED_TYPE_GENERIC,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn read(_dir: &Path, kind: ApiKeyKind) -> Result<Option<String>, String> {
        read_named(_dir, kind.target())
    }

    pub fn read_named(_dir: &Path, target_name: &str) -> Result<Option<String>, String> {
        let target = wide(target_name);
        let mut cred: *mut CREDENTIALW = std::ptr::null_mut();
        let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred) };
        if ok == 0 || cred.is_null() {
            return Ok(None);
        }
        let value = unsafe {
            let c = &*cred;
            let bytes = if c.CredentialBlob.is_null() || c.CredentialBlobSize == 0 {
                Vec::new()
            } else {
                std::slice::from_raw_parts(c.CredentialBlob, c.CredentialBlobSize as usize).to_vec()
            };
            CredFree(cred as *const core::ffi::c_void);
            bytes
        };
        // Stored as UTF-16 (the Credential Manager convention for passwords).
        let units: Vec<u16> = value
            .chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect();
        let s = String::from_utf16_lossy(&units).trim_end_matches('\0').to_string();
        Ok(if s.is_empty() { None } else { Some(s) })
    }

    pub fn write(_dir: &Path, kind: ApiKeyKind, value: &str) -> Result<(), String> {
        write_named(_dir, kind.target(), value)
    }

    pub fn write_named(_dir: &Path, target_name: &str, value: &str) -> Result<(), String> {
        let mut target = wide(target_name);
        let mut user = wide("Vigil");
        let mut blob: Vec<u8> = value.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let cred = CREDENTIALW {
            Flags: 0,
            Type: CRED_TYPE_GENERIC,
            TargetName: target.as_mut_ptr(),
            Comment: std::ptr::null_mut(),
            LastWritten: unsafe { std::mem::zeroed() },
            CredentialBlobSize: blob.len() as u32,
            CredentialBlob: blob.as_mut_ptr(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            AttributeCount: 0,
            Attributes: std::ptr::null_mut(),
            TargetAlias: std::ptr::null_mut(),
            UserName: user.as_mut_ptr(),
        };
        let ok = unsafe { CredWriteW(&cred, 0) };
        if ok == 0 {
            return Err(format!(
                "Windows Credential Manager rejected {} (error {})",
                target_name,
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    pub fn delete(_dir: &Path, kind: ApiKeyKind) -> Result<(), String> {
        let target = wide(kind.target());
        let ok = unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) };
        if ok == 0 {
            // Not found is fine: the key is gone either way.
            if read(_dir, kind)?.is_none() {
                return Ok(());
            }
            return Err(format!(
                "Could not delete {} from Windows Credential Manager (error {})",
                kind.target(),
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- Non-Windows fallback

#[cfg(not(windows))]
mod platform {
    use super::ApiKeyKind;
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};

    fn file(dir: &Path) -> PathBuf {
        dir.join("api-keys.json")
    }

    fn load(dir: &Path) -> BTreeMap<String, String> {
        fs::read_to_string(file(dir))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn store(dir: &Path, map: &BTreeMap<String, String>) -> Result<(), String> {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let path = file(dir);
        if map.is_empty() {
            let _ = fs::remove_file(&path);
            return Ok(());
        }
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, serde_json::to_string_pretty(map).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, &path).map_err(|e| e.to_string())
    }

    pub fn read(dir: &Path, kind: ApiKeyKind) -> Result<Option<String>, String> {
        read_named(dir, kind.fallback_field())
    }

    pub fn read_named(dir: &Path, field: &str) -> Result<Option<String>, String> {
        Ok(load(dir)
            .get(field)
            .filter(|s| !s.is_empty())
            .cloned())
    }

    pub fn write(dir: &Path, kind: ApiKeyKind, value: &str) -> Result<(), String> {
        write_named(dir, kind.fallback_field(), value)
    }

    pub fn write_named(dir: &Path, field: &str, value: &str) -> Result<(), String> {
        let mut map = load(dir);
        map.insert(field.to_string(), value.to_string());
        store(dir, &map)
    }

    pub fn delete(dir: &Path, kind: ApiKeyKind) -> Result<(), String> {
        let mut map = load(dir);
        map.remove(kind.fallback_field());
        store(dir, &map)
    }
}

pub fn read_key(dir: &Path, kind: ApiKeyKind) -> Option<String> {
    platform::read(dir, kind).ok().flatten()
}

/// Store a key. An empty value deletes the stored credential.
pub fn write_key(dir: &Path, kind: ApiKeyKind, value: &str) -> Result<(), String> {
    let value = value.trim();
    if value.is_empty() {
        platform::delete(dir, kind)
    } else {
        platform::write(dir, kind, value)
    }
}

/// Apply a value submitted by the UI for one key:
/// - a masked value (starts with "••••") means "unchanged";
/// - an empty value deletes the stored credential;
/// - anything else replaces the stored credential.
pub fn apply_submitted_key(dir: &Path, kind: ApiKeyKind, submitted: &str) -> Result<(), String> {
    if is_masked_value(submitted) {
        return Ok(());
    }
    let submitted = submitted.trim();
    if submitted.is_empty() && read_key(dir, kind).is_none() {
        return Ok(());
    }
    write_key(dir, kind, submitted)
}

pub fn data_dir_of(settings_path: &Path) -> PathBuf {
    settings_path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Read or generate the per-install HMAC secret stored in Windows Credential Manager
/// (or local owner-only fallback on non-Windows).
pub fn read_or_create_integrity_secret(dir: &Path) -> Result<String, String> {
    #[cfg(windows)]
    let name = "Vigil/IntegrityHmacKey";
    #[cfg(not(windows))]
    let name = "integrity_hmac_key";

    if let Ok(Some(existing)) = platform::read_named(dir, name) {
        if !existing.is_empty() {
            return Ok(existing);
        }
    }
    let generated = format!("{}{}", uuid::Uuid::new_v4().simple(), uuid::Uuid::new_v4().simple());
    platform::write_named(dir, name, &generated)?;
    Ok(generated)
}
