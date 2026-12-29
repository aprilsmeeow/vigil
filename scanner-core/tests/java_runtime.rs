//! Java runtime libraries (attach.dll and friends) must not be classed as cheat loaders,
//! while anything else in or around a runtime folder is still scanned normally.

use scanner_core::java_runtime::is_java_runtime_library;
use scanner_core::models::{ClassificationKind, ThreatVerdict};
use scanner_core::rules::analyze_bytes_with_yara;
use scanner_core::scanner::scan_single_file_full;
use scanner_core::yara::YaraEngine;
use std::fs;
use std::path::{Path, PathBuf};

fn pe(payload: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 0x400];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    b[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    b[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    b[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());
    b[0x96..0x98].copy_from_slice(&0x22u16.to_le_bytes());
    b[0x98..0x9A].copy_from_slice(&0x20Bu16.to_le_bytes());
    let o = 0x188;
    b[o..o + 5].copy_from_slice(b".text");
    b[o + 8..o + 12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    b[o + 12..o + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    b[o + 16..o + 20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    b[o + 20..o + 24].copy_from_slice(&0x400u32.to_le_bytes());
    b[o + 36..o + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    b.extend_from_slice(payload);
    b
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

fn strings(list: &[&str]) -> Vec<u8> {
    list.join("\0").into_bytes()
}

/// Version resource like the one in Mojang's / OpenJDK's Windows binaries.
fn version_info(description: &str) -> Vec<u8> {
    let mut v = utf16("VS_VERSION_INFO");
    v.extend(utf16("CompanyName"));
    v.extend(utf16("Microsoft"));
    v.extend(utf16("FileDescription"));
    v.extend(utf16(description));
    v.extend(utf16("ProductName"));
    v.extend(utf16("OpenJDK Platform 17.0.21.1"));
    v
}

const INJECTION: &[&str] = &["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "LoadLibraryA"];

fn attach_like(with_version: bool, with_attach_api: bool) -> Vec<u8> {
    let mut payload = strings(INJECTION);
    if with_attach_api {
        payload.extend(strings(&["Java_sun_tools_attach_VirtualMachineImpl_enqueue", "jvm.dll not loaded by target process"]));
    }
    if with_version {
        payload.extend(version_info("OpenJDK Platform binary"));
    }
    pe(&payload)
}

/// Builds <root>/Documents/curseforge/minecraft/runtime/java-runtime-beta/windows-x64/java-runtime-beta
fn mojang_runtime(root: &Path) -> PathBuf {
    let rt = root.join("Documents/curseforge/minecraft/runtime/java-runtime-beta/windows-x64/java-runtime-beta");
    fs::create_dir_all(rt.join("bin/server")).unwrap();
    fs::create_dir_all(rt.join("lib")).unwrap();
    fs::write(rt.join("bin/java.exe"), pe(b"launcher")).unwrap();
    fs::write(rt.join("bin/javaw.exe"), pe(b"launcher")).unwrap();
    fs::write(rt.join("bin/server/jvm.dll"), pe(b"jvm")).unwrap();
    fs::write(rt.join("lib/modules"), b"jimage").unwrap();
    fs::write(rt.join("release"), b"JAVA_VERSION=\"17.0.21.1\"\n").unwrap();
    rt
}

fn hit(path: &Path) -> Option<scanner_core::rules::AnalysisHit> {
    let data = fs::read(path).unwrap();
    analyze_bytes_with_yara(path, &data, Some(&YaraEngine::shared(&[])))
}

#[test]
fn java_attach_dll_in_runtime_is_not_a_cheat_loader() {
    let dir = tempfile::tempdir().unwrap();
    let rt = mojang_runtime(dir.path());
    let attach = rt.join("bin/attach.dll");
    fs::write(&attach, attach_like(true, true)).unwrap();
    assert!(is_java_runtime_library(&attach, &fs::read(&attach).unwrap()));
    assert!(hit(&attach).is_none(), "attach.dll in a Java runtime must not be flagged: {:?}", hit(&attach).map(|h| h.verdict_label));
    let (det, _) = scan_single_file_full(&attach, Some(&YaraEngine::shared(&[])), None, &[]);
    assert!(det.is_none());

    // Other runtime libraries with the same APIs are covered too.
    for name in ["jdwp.dll", "instrument.dll", "saproc.dll"] {
        let p = rt.join("bin").join(name);
        fs::write(&p, attach_like(true, false)).unwrap();
        assert!(hit(&p).is_none(), "{} flagged", name);
    }
    let jvm = rt.join("bin/server/jvm.dll");
    fs::write(&jvm, attach_like(true, false)).unwrap();
    assert!(hit(&jvm).is_none(), "bin/server/jvm.dll flagged");
}

#[test]
fn java_runtime_layout_variants_are_recognized() {
    let dir = tempfile::tempdir().unwrap();
    // Java 8 style: no lib/modules, rt.jar instead, release file absent.
    let jre = dir.path().join("Games/minecraft/jre-legacy");
    fs::create_dir_all(jre.join("bin/server")).unwrap();
    fs::create_dir_all(jre.join("lib")).unwrap();
    fs::write(jre.join("bin/javaw.exe"), pe(b"launcher")).unwrap();
    fs::write(jre.join("lib/rt.jar"), b"rt").unwrap();
    let a = jre.join("bin/attach.dll");
    fs::write(&a, attach_like(true, true)).unwrap();
    assert!(is_java_runtime_library(&a, &fs::read(&a).unwrap()));
    assert!(hit(&a).is_none());

    // Only a release file with JAVA_VERSION next to bin/java.exe.
    let jdk = dir.path().join("Games/minecraft/jdk");
    fs::create_dir_all(jdk.join("bin")).unwrap();
    fs::write(jdk.join("bin/java.exe"), pe(b"launcher")).unwrap();
    fs::write(jdk.join("release"), b"IMPLEMENTOR=\"Eclipse Adoptium\"\nJAVA_VERSION=\"21.0.13\"\n").unwrap();
    let b = jdk.join("bin/attach.dll");
    fs::write(&b, attach_like(true, true)).unwrap();
    assert!(hit(&b).is_none());
}

#[test]
fn copies_and_droppings_are_still_scanned() {
    let dir = tempfile::tempdir().unwrap();
    let rt = mojang_runtime(dir.path());
    let mc = dir.path().join("Documents/curseforge/minecraft");

    // Same attach.dll copied outside any runtime: still flagged.
    let copy = mc.join("attach.dll");
    fs::write(&copy, attach_like(true, true)).unwrap();
    let h = hit(&copy).expect("copy outside runtime should still be flagged");
    assert_eq!(h.classification.kind, ClassificationKind::CheatLoader);

    // A bin folder that is not a Java runtime.
    let fake_bin = mc.join("bin");
    fs::create_dir_all(&fake_bin).unwrap();
    let in_fake = fake_bin.join("attach.dll");
    fs::write(&in_fake, attach_like(true, true)).unwrap();
    assert!(hit(&in_fake).is_some(), "bin folder without a Java runtime must not exempt");

    // Random dropped exe inside the runtime's bin folder.
    let dropped = rt.join("bin/helper.exe");
    fs::write(&dropped, pe(&strings(INJECTION))).unwrap();
    let h = hit(&dropped).expect("dropped exe in runtime bin must still be scanned");
    assert_eq!(h.classification.kind, ClassificationKind::CheatLoader);

    // Injector renamed to a known library name but without Java version info.
    let renamed = rt.join("bin/jdwp.dll");
    fs::write(&renamed, pe(&strings(INJECTION))).unwrap();
    assert!(hit(&renamed).is_some(), "known name without Java version info must still be scanned");

    // Injector with copied Java version info but renamed to attach.dll without Attach API exports.
    let fake_attach = rt.join("bin/attach.dll");
    fs::write(&fake_attach, attach_like(true, false)).unwrap();
    assert!(hit(&fake_attach).is_some(), "attach.dll without Attach API markers must still be scanned");

    // attach.dll with Attach API markers but no Java version info.
    fs::write(&fake_attach, attach_like(false, true)).unwrap();
    assert!(hit(&fake_attach).is_some());

    // Runtime folder missing java.exe/javaw.exe is not a runtime.
    fs::remove_file(rt.join("bin/java.exe")).unwrap();
    fs::remove_file(rt.join("bin/javaw.exe")).unwrap();
    fs::write(&fake_attach, attach_like(true, true)).unwrap();
    assert!(hit(&fake_attach).is_some(), "layout without java.exe/javaw.exe must not exempt");
}

#[test]
fn harmful_traits_in_runtime_library_still_flag() {
    let dir = tempfile::tempdir().unwrap();
    let rt = mojang_runtime(dir.path());
    let attach = rt.join("bin/attach.dll");
    let mut payload = strings(INJECTION);
    payload.extend(strings(&[
        "Java_sun_tools_attach_VirtualMachineImpl_enqueue",
        r"discord\Local Storage\leveldb",
        "dQw4w9WgXcQ:",
        "https://discord.com/api/webhooks/123456789012345678/abcdef",
        r"\Google\Chrome\User Data\Default\Login Data",
        "CryptUnprotectData",
    ]));
    payload.extend(version_info("OpenJDK Platform binary"));
    fs::write(&attach, pe(&payload)).unwrap();
    assert!(is_java_runtime_library(&attach, &fs::read(&attach).unwrap()));
    let h = hit(&attach).expect("stealer traits inside a runtime library must still flag");
    assert_eq!(h.verdict, ThreatVerdict::Harmful, "{}", h.verdict_label);
}
