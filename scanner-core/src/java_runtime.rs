//! Recognizes a Java runtime's own native libraries so their normal Attach API
//! behavior (attach.dll loads a Java agent into another JVM with the classic
//! OpenProcess -> VirtualAllocEx -> WriteProcessMemory -> CreateRemoteThread chain)
//! is not mistaken for a cheat loader / injector.
//!
//! A file qualifies only when all of these hold:
//!   1. its name is a known JDK/JRE library or launcher,
//!   2. it sits in the runtime's `bin` folder (or `bin\server` / `bin\client`),
//!   3. its PE version info names a Java vendor/product (OpenJDK, Oracle, Eclipse
//!      Adoptium, Microsoft, Azul, Amazon, BellSoft, IBM, ...), and
//!   4. the surrounding folders really are a JDK/JRE image: `bin\java.exe` or
//!      `bin\javaw.exe`, plus `bin\server\jvm.dll` / `bin\client\jvm.dll`,
//!      `lib\modules`, `lib\rt.jar`, or a `release` file with JAVA_VERSION.
//!
//! Anything else dropped into a runtime folder (a random exe, a renamed library, a
//! library without Java version info) is scanned normally, and malware hash / YARA
//! signature hits are applied independently of this check.

use std::path::{Path, PathBuf};

/// Native libraries and launchers shipped in the `bin` folder of Windows JDK/JRE images
/// (Java 8 through current releases, including Mojang's bundled runtimes).
const KNOWN_JAVA_BINARIES: &[&str] = &[
    // libraries
    "attach.dll", "awt.dll", "awt_headless.dll", "dt_shmem.dll", "dt_socket.dll", "extnet.dll",
    "fontmanager.dll", "freetype.dll", "hprof.dll", "instrument.dll", "j2gss.dll", "j2pcsc.dll",
    "j2pkcs11.dll", "jaas.dll", "java.dll", "javaaccessbridge.dll", "javacpl.cpl", "javajpeg.dll",
    "jawt.dll", "jdwp.dll", "jfr.dll", "jimage.dll", "jli.dll", "jpackage.dll", "jsound.dll",
    "jsoundds.dll", "jsvml.dll", "jvm.dll", "lcms.dll", "le.dll", "management.dll",
    "management_agent.dll", "management_ext.dll", "mlib_image.dll", "net.dll", "nio.dll",
    "npt.dll", "prefs.dll", "rmi.dll", "saproc.dll", "splashscreen.dll", "sspi_bridge.dll",
    "sunmscapi.dll", "syslookup.dll", "unpack.dll", "verify.dll", "w2k_lsa_auth.dll",
    "windowsaccessbridge.dll", "windowsaccessbridge-32.dll", "windowsaccessbridge-64.dll",
    "zip.dll", "winfblookup.dll", "fallbacklookup.dll",
    // launchers
    "java.exe", "javaw.exe", "javaws.exe", "jcmd.exe", "jconsole.exe", "jdb.exe", "jfr.exe",
    "jhsdb.exe", "jinfo.exe", "jmap.exe", "jps.exe", "jstack.exe", "jstat.exe", "jstatd.exe",
    "keytool.exe", "kinit.exe", "klist.exe", "ktab.exe", "rmiregistry.exe", "jar.exe",
    "jarsigner.exe", "javac.exe", "javadoc.exe", "javap.exe", "jdeps.exe", "jlink.exe",
    "jmod.exe", "jshell.exe", "jrunscript.exe", "serialver.exe", "jpackage.exe",
];

/// Vendor / product strings found in the version resources of Java runtime binaries.
const JAVA_VENDOR_MARKERS: &[&str] = &[
    "OpenJDK",
    "Java(TM) Platform",
    "Java Platform SE",
    "Eclipse Adoptium",
    "Eclipse Temurin",
    "Eclipse Foundation",
    "Microsoft Build of OpenJDK",
    "Azul Systems",
    "Amazon.com Inc.",
    "BellSoft",
    "International Business Machines",
    "IBM Semeru",
    "GraalVM",
    "SapMachine",
    "Alibaba",
    "Tencent",
    "Liberica",
    "Zulu",
];

fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

/// True when the PE carries Java vendor/product version information.
pub fn has_java_version_info(data: &[u8]) -> bool {
    let needle = utf16le("VS_VERSION_INFO");
    let Some(start) = memchr::memmem::find(data, &needle) else { return false };
    // Version resources are small; only look at the resource that follows the header.
    let window = &data[start..data.len().min(start + 16 * 1024)];
    JAVA_VENDOR_MARKERS.iter().any(|m| {
        memchr::memmem::find(window, &utf16le(m)).is_some() || memchr::memmem::find(window, m.as_bytes()).is_some()
    })
}

fn lower_name(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default()
}

fn exists_ci(dir: &Path, name: &str) -> bool {
    if dir.join(name).exists() {
        return true;
    }
    // Case-insensitive fallback for odd casings.
    std::fs::read_dir(dir)
        .map(|rd| rd.flatten().any(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(name)))
        .unwrap_or(false)
}

/// Returns the runtime's `bin` folder for a file in `bin`, `bin\server` or `bin\client`.
fn bin_dir_of(path: &Path) -> Option<PathBuf> {
    let parent = path.parent()?;
    let pname = lower_name(parent);
    if pname == "bin" {
        return Some(parent.to_path_buf());
    }
    if pname == "server" || pname == "client" {
        let gp = parent.parent()?;
        if lower_name(gp) == "bin" {
            return Some(gp.to_path_buf());
        }
    }
    None
}

fn release_has_java_version(home: &Path) -> bool {
    let p = home.join("release");
    let Ok(meta) = std::fs::metadata(&p) else { return false };
    if !meta.is_file() || meta.len() > 64 * 1024 {
        return false;
    }
    std::fs::read(&p)
        .map(|b| memchr::memmem::find(&b, b"JAVA_VERSION=").is_some())
        .unwrap_or(false)
}

/// True when `bin` belongs to a real JDK/JRE image on disk.
fn is_java_image(bin: &Path) -> bool {
    if !(exists_ci(bin, "java.exe") || exists_ci(bin, "javaw.exe")) {
        return false;
    }
    if bin.join("server").join("jvm.dll").exists()
        || bin.join("client").join("jvm.dll").exists()
        || exists_ci(bin, "jvm.dll")
    {
        return true;
    }
    let Some(home) = bin.parent() else { return false };
    home.join("lib").join("modules").exists()
        || home.join("lib").join("rt.jar").exists()
        || release_has_java_version(home)
}

/// True when `path` is one of a Java runtime's own binaries, verified by name,
/// version info and the on-disk JDK/JRE layout.
pub fn is_java_runtime_library(path: &Path, data: &[u8]) -> bool {
    let name = lower_name(path);
    if !KNOWN_JAVA_BINARIES.contains(&name.as_str()) {
        return false;
    }
    if !data.starts_with(b"MZ") || !has_java_version_info(data) {
        return false;
    }
    // attach.dll is the one JDK library that uses the injection-style API chain, so also
    // require its own Attach API entry points; a different DLL merely renamed to
    // attach.dll does not qualify.
    if name == "attach.dll"
        && memchr::memmem::find(data, b"Java_sun_tools_attach_").is_none()
        && memchr::memmem::find(data, b"sun/tools/attach/").is_none()
    {
        return false;
    }
    let Some(bin) = bin_dir_of(path) else { return false };
    // Layout checks need the real folders; files that are not on disk (e.g. archive
    // members addressed by their inner name) are not exempted.
    if !path.is_file() {
        return false;
    }
    is_java_image(&bin)
}
