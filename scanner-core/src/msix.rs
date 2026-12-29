//! Trust for files that belong to an installed MSIX/Appx package.
//!
//! Store/MSIX package files carry no embedded Authenticode signature: the package is signed
//! through AppxSignature.p7x, which signs AppxBlockMap.xml, which in turn holds a SHA-256 for
//! every 64 KiB block of every file. WinVerifyTrust on the bare file therefore says NotSigned.
//!
//! A file is treated as signed by the package publisher only when all of these hold:
//! - a package root (AppxManifest.xml + AppxBlockMap.xml + AppxSignature.p7x) is found above it,
//! - AppxSignature.p7x is a valid PKCS#7 signature whose certificate chains to a trusted root
//!   (checked with the Windows crypto APIs, in-process),
//! - the AXBM digest inside that signature equals SHA-256 of AppxBlockMap.xml,
//! - the file is listed in the block map and every block hash matches.
//! Anything missing or mismatching gives no trust.

use crate::models::{AuthenticodeInfo, SignatureStatus};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

const BLOCK: usize = 64 * 1024;
const MAX_BLOCKMAP: u64 = 64 * 1024 * 1024;
const MAX_SIGNATURE: u64 = 4 * 1024 * 1024;

type Stamp = (u64, Option<std::time::SystemTime>);

fn stamp(p: &Path) -> Option<Stamp> {
    let m = std::fs::metadata(p).ok()?;
    Some((m.len(), m.modified().ok()))
}

struct Package {
    publisher: String,
    signer: String,
    microsoft: bool,
    /// Lowercase relative path with backslashes -> block hashes.
    files: HashMap<String, Vec<[u8; 32]>>,
}

fn packages() -> &'static Mutex<HashMap<PathBuf, ((Option<Stamp>, Option<Stamp>, Option<Stamp>), Arc<Option<Package>>)>> {
    static PACKAGES: OnceLock<Mutex<HashMap<PathBuf, ((Option<Stamp>, Option<Stamp>, Option<Stamp>), Arc<Option<Package>>)>>> = OnceLock::new();
    PACKAGES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Finds the package root for a file: the nearest ancestor holding the three package files.
/// Stops at the package folder directly under WindowsApps, and after a few levels.
pub fn find_package_root(path: &Path) -> Option<PathBuf> {
    let mut dir = path.parent()?;
    for _ in 0..12 {
        if dir.join("AppxManifest.xml").is_file() && dir.join("AppxBlockMap.xml").is_file() && dir.join("AppxSignature.p7x").is_file() {
            return Some(dir.to_path_buf());
        }
        let parent = dir.parent()?;
        if parent.file_name().is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("WindowsApps")) {
            return None;
        }
        if parent == dir {
            return None;
        }
        dir = parent;
    }
    None
}

fn xml_unescape(s: &str) -> String {
    s.replace("&quot;", "\"").replace("&apos;", "'").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
}

fn attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let mut from = 0;
    while let Some(i) = tag[from..].find(name) {
        let at = from + i;
        let before_ok = at == 0 || tag.as_bytes()[at - 1].is_ascii_whitespace();
        let rest = &tag[at + name.len()..];
        let rest_trim = rest.trim_start();
        if before_ok && rest_trim.starts_with('=') {
            let v = rest_trim[1..].trim_start();
            let q = v.chars().next()?;
            if q == '"' || q == '\'' {
                let end = v[1..].find(q)?;
                return Some(&v[1..1 + end]);
            }
        }
        from = at + name.len();
    }
    None
}

fn b64(s: &str) -> Option<[u8; 32]> {
    let mut out = Vec::with_capacity(32);
    let mut buf = 0u32;
    let mut bits = 0;
    for c in s.trim().bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            b'\r' | b'\n' | b' ' => continue,
            _ => return None,
        } as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    out.try_into().ok()
}

fn norm_rel(s: &str) -> String {
    s.replace('/', "\\").trim_start_matches('\\').to_lowercase()
}

/// Parses AppxBlockMap.xml. Returns None if it isn't SHA-256 or is malformed.
pub fn parse_blockmap(xml: &str) -> Option<HashMap<String, Vec<[u8; 32]>>> {
    let head_end = xml.find("<File")?;
    let head = &xml[..head_end];
    let method = attr(head, "HashMethod")?;
    if !method.to_ascii_lowercase().ends_with("#sha256") {
        return None;
    }
    let mut files = HashMap::new();
    let mut rest = &xml[head_end..];
    while let Some(start) = rest.find("<File") {
        let after = &rest[start..];
        let tag_end = after.find('>')?;
        let tag = &after[..tag_end];
        let name = norm_rel(&xml_unescape(attr(tag, "Name")?));
        let self_closing = tag.ends_with('/');
        let (body, next) = if self_closing {
            ("", &after[tag_end + 1..])
        } else {
            let end = after.find("</File>")?;
            (&after[tag_end + 1..end], &after[end + 7..])
        };
        let mut blocks = Vec::new();
        let mut b = body;
        while let Some(i) = b.find("<Block") {
            let t = &b[i..];
            let e = t.find('>')?;
            let btag = &t[..e];
            // <BlockMap never appears here; guard anyway.
            if btag.starts_with("<Block") && btag[6..].starts_with(|c: char| c.is_ascii_whitespace() || c == '/' || c == '>') {
                blocks.push(b64(attr(btag, "Hash")?)?);
            }
            b = &t[e + 1..];
        }
        files.insert(name, blocks);
        rest = next;
    }
    Some(files)
}

/// Reads the Publisher attribute of the manifest's Identity element.
pub fn manifest_publisher(xml: &str) -> Option<String> {
    let i = xml.find("<Identity")?;
    let tag = &xml[i..i + xml[i..].find('>')?];
    attr(tag, "Publisher").map(xml_unescape)
}

/// Extracts the APPX digest table from AppxSignature.p7x.
pub fn p7x_digests(p7x: &[u8]) -> Option<HashMap<String, [u8; 32]>> {
    if !p7x.starts_with(b"PKCX") {
        return None;
    }
    let names: [&[u8; 4]; 5] = [b"AXPC", b"AXCD", b"AXCT", b"AXBM", b"AXCI"];
    let mut start = 4;
    while let Some(i) = p7x[start..].windows(4).position(|w| w == b"APPX") {
        let head = start + i;
        let mut off = head + 4;
        let mut out = HashMap::new();
        while off + 36 <= p7x.len() && names.iter().any(|n| p7x[off..off + 4] == n[..]) {
            let name = String::from_utf8_lossy(&p7x[off..off + 4]).to_string();
            let mut h = [0u8; 32];
            h.copy_from_slice(&p7x[off + 4..off + 36]);
            out.insert(name, h);
            off += 36;
        }
        if !out.is_empty() {
            return Some(out);
        }
        start = head + 1;
    }
    None
}

/// Checks the file's 64 KiB blocks against the block map entry.
pub fn file_matches_blocks(data: &[u8], blocks: &[[u8; 32]]) -> bool {
    let expected = data.len().div_ceil(BLOCK).max(if data.is_empty() { 0 } else { 1 });
    if blocks.len() != expected {
        return false;
    }
    data.chunks(BLOCK).zip(blocks).all(|(chunk, h)| Sha256::digest(chunk).as_slice() == h)
}

/// Result of verifying the package signature itself.
struct SigCheck {
    valid: bool,
    signer: String,
}

#[cfg(windows)]
fn verify_p7x_signature(p7x: &[u8]) -> SigCheck {
    use std::mem::{size_of, zeroed};
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Security::Cryptography::*;
    let fail = SigCheck { valid: false, signer: String::new() };
    if p7x.len() <= 4 {
        return fail;
    }
    unsafe {
        let blob = CRYPT_INTEGER_BLOB { cbData: (p7x.len() - 4) as u32, pbData: p7x[4..].as_ptr() as *mut u8 };
        let mut store: HCERTSTORE = null_mut();
        let mut msg: *mut core::ffi::c_void = null_mut();
        let ok = CryptQueryObject(
            CERT_QUERY_OBJECT_BLOB,
            &blob as *const _ as *const core::ffi::c_void,
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut store,
            &mut msg,
            null_mut(),
        );
        if ok == 0 || msg.is_null() {
            if !store.is_null() {
                CertCloseStore(store, 0);
            }
            return fail;
        }
        let mut signer: *mut CERT_CONTEXT = null_mut();
        let verified = CryptMsgGetAndVerifySigner(msg, 0, null(), 0, &mut signer, null_mut()) != 0 && !signer.is_null();
        let mut result = fail;
        if verified {
            let mut chain: *mut CERT_CHAIN_CONTEXT = null_mut();
            let para: CERT_CHAIN_PARA = zeroed();
            let mut para = para;
            para.cbSize = size_of::<CERT_CHAIN_PARA>() as u32;
            // Cache-only revocation: never waits on the network.
            let flags = CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY | CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL;
            if CertGetCertificateChain(0, signer, null(), store, &para, flags, null(), &mut chain) != 0 && !chain.is_null() {
                let mut ppara: CERT_CHAIN_POLICY_PARA = zeroed();
                ppara.cbSize = size_of::<CERT_CHAIN_POLICY_PARA>() as u32;
                let mut status: CERT_CHAIN_POLICY_STATUS = zeroed();
                status.cbSize = size_of::<CERT_CHAIN_POLICY_STATUS>() as u32;
                if CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_AUTHENTICODE, chain, &ppara, &mut status) != 0 && status.dwError == 0 {
                    let n = CertGetNameStringW(signer, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, null(), null_mut(), 0);
                    let mut buf = vec![0u16; n as usize];
                    let signer_name = if n > 1 {
                        CertGetNameStringW(signer, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, null(), buf.as_mut_ptr(), n);
                        String::from_utf16_lossy(&buf[..(n as usize - 1)])
                    } else {
                        String::new()
                    };
                    result = SigCheck { valid: true, signer: signer_name };
                }
                CertFreeCertificateChain(chain);
            }
        }
        if !signer.is_null() {
            CertFreeCertificateContext(signer);
        }
        CryptMsgClose(msg);
        if !store.is_null() {
            CertCloseStore(store, 0);
        }
        result
    }
}

/// Non-Windows builds (tests, preview) can't check the Windows trust store, so no package trust.
#[cfg(not(windows))]
fn verify_p7x_signature(_p7x: &[u8]) -> SigCheck {
    SigCheck { valid: false, signer: String::new() }
}

fn load_package(root: &Path, verify: &dyn Fn(&[u8]) -> SigCheck) -> Option<Package> {
    let bm_path = root.join("AppxBlockMap.xml");
    let p7x_path = root.join("AppxSignature.p7x");
    if std::fs::metadata(&bm_path).ok()?.len() > MAX_BLOCKMAP || std::fs::metadata(&p7x_path).ok()?.len() > MAX_SIGNATURE {
        return None;
    }
    let blockmap = std::fs::read(&bm_path).ok()?;
    let p7x = std::fs::read(&p7x_path).ok()?;
    let manifest = std::fs::read_to_string(root.join("AppxManifest.xml")).ok()?;
    let digests = p7x_digests(&p7x)?;
    let axbm = digests.get("AXBM")?;
    if Sha256::digest(&blockmap).as_slice() != axbm {
        return None;
    }
    let sig = verify(&p7x);
    if !sig.valid {
        return None;
    }
    let publisher = manifest_publisher(&manifest).unwrap_or_default();
    let files = parse_blockmap(&String::from_utf8_lossy(&blockmap))?;
    let signer_low = sig.signer.to_lowercase();
    let microsoft = signer_low == "microsoft corporation" || signer_low.starts_with("microsoft ");
    Some(Package { publisher, signer: sig.signer, microsoft, files })
}

fn load_cached(root: &Path, verify: &dyn Fn(&[u8]) -> SigCheck) -> Arc<Option<Package>> {
    let key = (stamp(&root.join("AppxManifest.xml")), stamp(&root.join("AppxBlockMap.xml")), stamp(&root.join("AppxSignature.p7x")));
    let mut map = packages().lock().unwrap_or_else(|p| p.into_inner());
    if let Some((k, v)) = map.get(root) {
        if *k == key {
            return Arc::clone(v);
        }
    }
    let v = Arc::new(load_package(root, verify));
    if map.len() > 512 {
        map.clear();
    }
    map.insert(root.to_path_buf(), (key, Arc::clone(&v)));
    v
}

fn check_with(path: &Path, data: &[u8], verify: &dyn Fn(&[u8]) -> SigCheck) -> Option<AuthenticodeInfo> {
    let root = find_package_root(path)?;
    let pkg = load_cached(&root, verify);
    let pkg = pkg.as_ref().as_ref()?;
    let rel = norm_rel(&path.strip_prefix(&root).ok()?.to_string_lossy());
    let blocks = pkg.files.get(&rel)?;
    // Hash the bytes that were scanned; if the scan read only part of a large file, read it fully.
    let full;
    let bytes: &[u8] = if std::fs::metadata(path).map(|m| m.len() as usize > data.len()).unwrap_or(false) {
        full = std::fs::read(path).ok()?;
        &full
    } else {
        data
    };
    if !file_matches_blocks(bytes, blocks) {
        return None;
    }
    let who = if pkg.publisher.is_empty() { pkg.signer.clone() } else { pkg.publisher.clone() };
    Some(AuthenticodeInfo {
        status: SignatureStatus::Trusted,
        signer: Some(if pkg.microsoft { format!("Microsoft Corporation (MSIX package publisher: {})", who) } else { format!("{} (MSIX package)", who) }),
        detail: format!(
            "Signed as part of an MSIX/Appx package (package signature valid; AppxBlockMap.xml matches the signature; file matches its block map entry; package signer: {})",
            if pkg.signer.is_empty() { "unknown" } else { &pkg.signer }
        ),
        severity_modifier: -15,
    })
}

/// If the file is an unsigned PE inside a validly signed MSIX/Appx package and matches the
/// package block map, returns a trusted signature record for it.
pub fn package_signature(path: &Path, data: &[u8], current: &AuthenticodeInfo) -> Option<AuthenticodeInfo> {
    if current.status != SignatureStatus::Unsigned {
        return None;
    }
    check_with(path, data, &verify_p7x_signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64enc(b: &[u8]) -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for c in b.chunks(3) {
            let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
            s.push(T[(n >> 18) as usize & 63] as char);
            s.push(T[(n >> 12) as usize & 63] as char);
            s.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
            s.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
        }
        s
    }

    fn blockmap_for(files: &[(&str, &[u8])]) -> String {
        let mut x = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?><BlockMap xmlns=\"http://schemas.microsoft.com/appx/2010/blockmap\" HashMethod=\"http://www.w3.org/2001/04/xmlenc#sha256\">");
        for (name, data) in files {
            x.push_str(&format!("<File Name=\"{}\" Size=\"{}\" LfhSize=\"40\">", name, data.len()));
            for c in data.chunks(BLOCK) {
                x.push_str(&format!("<Block Hash=\"{}\" Size=\"100\"/>", b64enc(&Sha256::digest(c))));
            }
            x.push_str("</File>");
        }
        x.push_str("</BlockMap>");
        x
    }

    fn p7x_for(blockmap: &str) -> Vec<u8> {
        let mut v = b"PKCX".to_vec();
        v.extend_from_slice(&[0x30, 0x82, 0x01, 0x00]);
        v.extend_from_slice(b"APPX");
        v.extend_from_slice(b"AXPC");
        v.extend_from_slice(&[1u8; 32]);
        v.extend_from_slice(b"AXBM");
        v.extend_from_slice(&Sha256::digest(blockmap.as_bytes()));
        v.extend_from_slice(b"AXCT");
        v.extend_from_slice(&[2u8; 32]);
        v
    }

    fn make_pkg(files: &[(&str, &[u8])]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("WindowsApps").join("Microsoft.Windows.DevHome_0.1700.597.0_x64__8wekyb3d8bbwe");
        std::fs::create_dir_all(root.join("DevHomeStub")).unwrap();
        for (name, data) in files {
            let mut fp = root.clone();
            for part in name.split('\\') {
                fp.push(part);
            }
            std::fs::write(fp, data).unwrap();
        }
        let bm = blockmap_for(files);
        std::fs::write(root.join("AppxBlockMap.xml"), &bm).unwrap();
        std::fs::write(root.join("AppxSignature.p7x"), p7x_for(&bm)).unwrap();
        std::fs::write(root.join("AppxManifest.xml"), r#"<?xml version="1.0"?><Package><Identity Name="Microsoft.Windows.DevHome" Publisher="CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US" Version="0.1700.597.0" /></Package>"#).unwrap();
        dir
    }

    fn ms(p7x: &[u8]) -> SigCheck {
        SigCheck { valid: p7x.starts_with(b"PKCX"), signer: "Microsoft Corporation".into() }
    }
    fn invalid(_: &[u8]) -> SigCheck {
        SigCheck { valid: false, signer: String::new() }
    }

    fn root_of(d: &tempfile::TempDir) -> PathBuf {
        d.path().join("WindowsApps").join("Microsoft.Windows.DevHome_0.1700.597.0_x64__8wekyb3d8bbwe")
    }

    #[test]
    fn package_file_matching_blockmap_is_trusted() {
        let exe: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();
        let stub = b"MZ stub".to_vec();
        let d = make_pkg(&[("DevHome.exe", &exe), ("DevHomeStub\\DevHome.exe", &stub)]);
        let root = root_of(&d);
        for rel in ["DevHome.exe", "DevHomeStub\\DevHome.exe"] {
            let mut p = root.clone();
            for part in rel.split('\\') {
                p.push(part);
            }
            let data = std::fs::read(&p).unwrap();
            let info = check_with(&p, &data, &ms).expect(rel);
            assert_eq!(info.status, SignatureStatus::Trusted);
            assert!(info.signer.unwrap().contains("Microsoft Corporation"));
        }
    }

    #[test]
    fn modified_or_unlisted_file_gets_no_trust() {
        let exe = b"MZ original content".to_vec();
        let d = make_pkg(&[("DevHome.exe", &exe)]);
        let root = root_of(&d);
        let p = root.join("DevHome.exe");
        std::fs::write(&p, b"MZ tampered content").unwrap();
        assert!(check_with(&p, &std::fs::read(&p).unwrap(), &ms).is_none());
        let q = root.join("Dropped.exe");
        std::fs::write(&q, b"MZ dropped").unwrap();
        assert!(check_with(&q, b"MZ dropped", &ms).is_none());
    }

    #[test]
    fn tampered_blockmap_or_invalid_signature_gets_no_trust() {
        let exe = b"MZ original content".to_vec();
        let d = make_pkg(&[("DevHome.exe", &exe)]);
        let root = root_of(&d);
        let p = root.join("DevHome.exe");
        assert!(check_with(&p, &exe, &invalid).is_none());
        // Change the block map (and the file) so the file matches the map, but not the signature.
        let evil = b"MZ evil".to_vec();
        std::fs::write(&p, &evil).unwrap();
        std::fs::write(root.join("AppxBlockMap.xml"), blockmap_for(&[("DevHome.exe", &evil)])).unwrap();
        packages().lock().unwrap().clear();
        assert!(check_with(&p, &evil, &ms).is_none());
    }

    #[test]
    fn files_outside_packages_are_ignored() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("WindowsApps").join("Loose.exe");
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"MZ").unwrap();
        assert!(find_package_root(&p).is_none());
        assert!(check_with(&p, b"MZ", &ms).is_none());
    }

    #[test]
    fn parsers_read_digests_manifest_and_blockmap() {
        let bm = blockmap_for(&[("a\\b.exe", b"xyz")]);
        let m = parse_blockmap(&bm).unwrap();
        assert_eq!(m.get("a\\b.exe").unwrap().len(), 1);
        let d = p7x_digests(&p7x_for(&bm)).unwrap();
        assert_eq!(d["AXBM"], Sha256::digest(bm.as_bytes()).as_slice());
        assert_eq!(
            manifest_publisher(r#"<Package><Identity Name="X" Publisher="CN=A &amp; B" Version="1"/></Package>"#).as_deref(),
            Some("CN=A & B")
        );
    }
}
